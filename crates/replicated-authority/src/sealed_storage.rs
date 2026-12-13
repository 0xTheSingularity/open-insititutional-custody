//! Class C sealing for the Commonware storage that marshal writes (RFC 0003
//! §8.1: D2 blocks carry intents, candidates and grants, which are "encrypted
//! at rest").
//!
//! [`SealedContext`] wraps a runtime context and replaces only its
//! [`Storage`]: every other capability (spawning, clocks, metrics, buffer
//! pools, randomness) is the wrapped context's own. `runtime::start` hands it
//! to the finalized-block archive and to marshal (whose notarized, verified
//! and finalized block caches live under `<partition>-marshal-cache-*`). The
//! certificate archive, the Simplex vote journal and the equivocation journal
//! hold only digests and signatures (Class P) and stay on the plain context;
//! the follower journal seals its own records.
//!
//! Blob layout. A sealed blob starts with the 16-byte [`BLOB_HEADER`]; the
//! logical bytes follow in [`CHUNK`]-byte chunks. Chunk `i` owns two slots of
//! [`SLOT`] bytes at `16 + i * 2 * SLOT`. A slot is
//! `u32 LE length || sha256(sealed) || sealed || zeros` with
//! `sealed = oic_at_rest::seal(key, purpose, index || version || len || data)`,
//! where `purpose` names the partition and blob, so a chunk cannot be moved
//! to another blob or position without failing authentication. Writes carry
//! the version plus one and always go to the slot not holding the current
//! version. A chunk written since the last sync is synced before it is
//! written again, because its other slot may hold its only durable version.
//! A failed or torn write therefore damages only the slot it targeted: the
//! current version stays readable through the handle, and after a crash
//! the synced bytes of that chunk survive (Commonware's `Blob` durability
//! contract). Reads use the authenticated slot with the higher version; a
//! chunk with no authenticated slot reads as zeros, which is what an
//! unsynced extension leaves behind, and the logical length ends at the last
//! authenticated chunk. Only a slot whose record does not match its keyless
//! SHA-256 counts as torn or never written. A slot whose record matches holds
//! exactly the bytes a write produced, so if it then fails to open, whatever
//! the key backend reports (a PKCS#11 device fault can look like a failed
//! tag), the read fails (`ReadFailed`, or `BlobCorrupt` for a record that
//! opens but does not belong at its position) instead of reading as absent
//! data and returning an older version. Nothing ever returns
//! bytes that did not authenticate under the key. Storage costs about twice
//! the logical size.
//!
//! A [`SealedContext`] cannot tell a wrong key from chunks that were never
//! written (both fail authentication), so it is built only from the
//! [`Admission`] that [`admit`] returns. `admit` keeps a durable sealed
//! marker in `<partition>-at-rest` and refuses (`RecoveryRequired`) storage
//! written before sealing or under another key, instead of letting marshal
//! fail on an unreadable blob. The admission is also what lets a blob's
//! torn first header be repaired: a short blob that holds only a prefix of
//! [`BLOB_HEADER`] (or zeros where its bytes did not land) is an interrupted
//! creation, not plaintext from before sealing, only in a partition known to
//! have held nothing but sealed blobs: the admitted partition or a
//! `<partition>-*` child that holds a durable sealed partition marker (in
//! `<partition>-at-rest`). The context writes that marker, and syncs it,
//! before a partition's first blob, and only into a partition it finds
//! empty. Anywhere else such a blob is refused and left unchanged.
//!
//! Opening a blob syncs it once, so a version that a previous process wrote
//! but did not sync, and that this process can read, is durable before any
//! rewrite targets the slot holding the version before it.
//!
//! Not audited; never use with real funds.

use commonware_runtime::{
    Blob as _, BlobVersion, BufferPool, BufferPooler, Clock, Error, Handle, IoBufs, IoBufsMut,
    Metrics, Name, ReadOptions, Spawner, Storage, Supervisor, WriteOptions, signal::Signal,
    telemetry::metrics::{Metric, Registered},
};
use commonware_cryptography::{Hasher as _, Sha256};
use oic_at_rest::AtRestKey;
use oic_domain_types::{ErrorCode, OicError, OicResult};
use rand_core_commonware::{TryCryptoRng, TryRng};
use std::{
    collections::BTreeSet,
    future::Future,
    ops::RangeInclusive,
    sync::Arc,
    time::{Duration, SystemTime},
};

/// Logical bytes per sealed chunk.
pub const CHUNK: usize = 4096;
/// First bytes of every sealed blob. Plaintext written before sealing never
/// starts with it.
pub const BLOB_HEADER: &[u8; 16] = b"OIC/SEALEDBLOB/1";
const RECORD_HEADER: usize = 8 + 8 + 4;
/// Room for the at-rest format overhead: 52 bytes for a software key; a
/// `KeyProtection` backend whose output exceeds this is refused on write.
const SEAL_BUDGET: usize = 128;
/// Physical bytes of one slot.
pub const SLOT: usize = 4 + DIGEST + RECORD_HEADER + CHUNK + SEAL_BUDGET;
/// Bytes of the keyless SHA-256 of a slot's sealed record.
const DIGEST: usize = 32;
const PAIR: u64 = 2 * SLOT as u64;
const HEADER: u64 = BLOB_HEADER.len() as u64;
/// The largest logical length whose sealed layout still has a
/// representable physical offset; larger writes and resizes are refused
/// with `OffsetOverflow` before touching the blob.
pub const MAX_LOGICAL: u64 = (u64::MAX - HEADER) / PAIR * CHUNK as u64;
const MARKER_PURPOSE: &str = "OIC/AT_REST/d2-storage-marker/v1";
const MARKER: &[u8] = b"marker";
const PARTITION_MARKER_PURPOSE: &str = "OIC/AT_REST/d2-partition-marker/v1";
/// A partition marker for partition `x` is the blob named this prefix
/// followed by `x`, in `<partition>-at-rest`.
const PARTITION_MARKER_PREFIX: &[u8] = b"partition:";

/// A runtime context whose [`Storage`] seals every blob under an at-rest key;
/// see the module docs. Children and spawned tasks keep the sealing.
#[derive(Clone)]
pub struct SealedContext<E> {
    inner: E,
    key: AtRestKey,
    /// What admission established, shared by every clone and child.
    admitted: Arc<Admitted>,
}

/// The evidence that lets a torn first header be repaired (module docs).
struct Admitted {
    partition: String,
    /// Partitions known to hold a partition marker. The lock also orders
    /// the marker check before the partition's first blob is created.
    marked: tokio::sync::Mutex<BTreeSet<String>>,
}

/// What [`admit`] returns: proof that one partition's D2 storage was
/// admitted for sealing under one key. Only `admit` makes one.
#[derive(Clone)]
pub struct Admission {
    key: AtRestKey,
    partition: Arc<str>,
}

/// Shows the partition only, never the key.
impl std::fmt::Debug for Admission {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Admission").field("partition", &self.partition).finish_non_exhaustive()
    }
}

impl<E> SealedContext<E> {
    /// Seal every blob that `inner`'s storage would hold under the admitted key.
    pub fn new(inner: E, admission: &Admission) -> Self {
        let admitted = Admitted {
            partition: admission.partition.to_string(),
            marked: tokio::sync::Mutex::new(BTreeSet::new()),
        };
        Self { inner, key: admission.key.clone(), admitted: Arc::new(admitted) }
    }

    fn wrap(&self, inner: E) -> Self {
        Self { inner, key: self.key.clone(), admitted: self.admitted.clone() }
    }
}

impl<E: Storage> SealedContext<E> {
    /// Whether a torn first header in `partition` may be repaired: true only
    /// for the admitted partition or one of its children that holds a
    /// partition marker. A partition without one gets it here, before its
    /// first blob is created, if and only if it is still empty, so a
    /// partition that held anything before a sealed context first touched
    /// it (such as plaintext from before sealing, in any epoch's cache)
    /// never gets one. Admission's own scan is not this evidence: with an
    /// existing admission marker it does not look at the data.
    async fn repairable(&self, partition: &str) -> Result<bool, Error> {
        let admitted = &*self.admitted;
        let marker_partition = format!("{}-at-rest", admitted.partition);
        let child = partition.strip_prefix(&*admitted.partition).is_some_and(|rest| rest.is_empty() || rest.starts_with('-'));
        if !child || partition == marker_partition {
            return Ok(false);
        }
        let mut marked = admitted.marked.lock().await;
        if marked.contains(partition) {
            return Ok(true);
        }
        let name = [PARTITION_MARKER_PREFIX, partition.as_bytes()].concat();
        let mut has_marker = false;
        if scan_names(&self.inner, &marker_partition).await?.contains(&name) {
            let (blob, len) = self.inner.open(&marker_partition, &name).await?;
            let bytes = if len == 0 { Vec::new() } else { blob.read_at(0, len as usize, ReadOptions::default()).await?.coalesce().as_ref().to_vec() };
            // A marker that does not match its hash is a torn creation: it
            // was synced before any blob of the partition was created, so
            // the scan below decides. A complete marker that does not open,
            // for any reason, fails the open and is never rewritten.
            if let Some(record) = marker_record(&bytes) {
                let content = oic_at_rest::open(&self.key, PARTITION_MARKER_PURPOSE, record).map_err(|_| Error::ReadFailed)?;
                if content.as_slice() != partition.as_bytes() {
                    return Err(Error::BlobCorrupt(marker_partition, hex(&name), "partition marker names another partition".into()));
                }
                // A readable marker may not be durable yet (its write's sync
                // failed): sync it before it grants repair.
                blob.sync().await?;
                has_marker = true;
            }
        }
        if !has_marker {
            if !scan_names(&self.inner, partition).await?.is_empty() {
                return Ok(false);
            }
            let sealed = oic_at_rest::seal(&self.key, PARTITION_MARKER_PURPOSE, partition.as_bytes()).map_err(|_| Error::WriteFailed)?;
            let (blob, _) = self.inner.open(&marker_partition, &name).await?;
            blob.resize(0).await?;
            blob.write_at(0, IoBufs::from(marker_bytes(&sealed)), WriteOptions::SYNC).await?;
            blob.sync().await?;
        }
        marked.insert(partition.to_string());
        Ok(true)
    }
}

impl<E: Supervisor> Supervisor for SealedContext<E> {
    fn name(&self) -> Name {
        self.inner.name()
    }

    fn child(&self, label: &'static str) -> Self {
        self.wrap(self.inner.child(label))
    }

    fn with_attribute(self, key: &'static str, value: impl std::fmt::Display) -> Self {
        Self { inner: self.inner.with_attribute(key, value), key: self.key, admitted: self.admitted }
    }
}

impl<E: Spawner> Spawner for SealedContext<E> {
    fn shared(self, blocking: bool) -> Self {
        Self { inner: self.inner.shared(blocking), key: self.key, admitted: self.admitted }
    }

    fn dedicated(self) -> Self {
        Self { inner: self.inner.dedicated(), key: self.key, admitted: self.admitted }
    }

    fn spawn<F, Fut, T>(self, f: F) -> Handle<T>
    where
        F: FnOnce(Self) -> Fut + Send + 'static,
        Fut: Future<Output = T> + Send + 'static,
        T: Send + 'static,
    {
        let (key, admitted) = (self.key, self.admitted);
        self.inner.spawn(move |inner| f(Self { inner, key, admitted }))
    }

    fn stop(self, value: i32, timeout: Option<Duration>) -> impl Future<Output = Result<(), Error>> + Send {
        self.inner.stop(value, timeout)
    }

    fn stopped(&self) -> Signal {
        self.inner.stopped()
    }
}

impl<E: Metrics> Metrics for SealedContext<E> {
    fn register<N: Into<String>, H: Into<String>, M: Metric>(&self, name: N, help: H, metric: M) -> Registered<M> {
        self.inner.register(name, help, metric)
    }

    fn encode(&self) -> String {
        self.inner.encode()
    }
}

impl<E: Clock> governor::clock::Clock for SealedContext<E> {
    type Instant = SystemTime;

    fn now(&self) -> SystemTime {
        self.inner.current()
    }
}

impl<E: Clock> governor::clock::ReasonablyRealtime for SealedContext<E> {}

impl<E: Clock> Clock for SealedContext<E> {
    fn current(&self) -> SystemTime {
        self.inner.current()
    }

    fn sleep(&self, duration: Duration) -> impl Future<Output = ()> + Send + 'static {
        self.inner.sleep(duration)
    }

    fn sleep_until(&self, deadline: SystemTime) -> impl Future<Output = ()> + Send + 'static {
        self.inner.sleep_until(deadline)
    }
}

impl<E: BufferPooler> BufferPooler for SealedContext<E> {
    fn network_buffer_pool(&self) -> &BufferPool {
        self.inner.network_buffer_pool()
    }

    fn storage_buffer_pool(&self) -> &BufferPool {
        self.inner.storage_buffer_pool()
    }
}

impl<E: TryRng> TryRng for SealedContext<E> {
    type Error = E::Error;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        self.inner.try_next_u32()
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        self.inner.try_next_u64()
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        self.inner.try_fill_bytes(dest)
    }
}

impl<E: TryCryptoRng> TryCryptoRng for SealedContext<E> {}

impl<E: Storage> Storage for SealedContext<E> {
    type Blob = SealedBlob<E::Blob>;

    /// Opens the wrapped blob and checks [`BLOB_HEADER`]. A blob that holds
    /// anything else (such as plaintext from before sealing) is refused with
    /// `BlobCorrupt` and never modified; the only exception is a torn first
    /// header inside the admitted partition (see the module docs).
    async fn open_versioned(
        &self,
        partition: &str,
        name: &[u8],
        versions: RangeInclusive<BlobVersion>,
    ) -> Result<(Self::Blob, u64, BlobVersion), Error> {
        let repairable = self.repairable(partition).await?;
        let (inner, physical, version) = self.inner.open_versioned(partition, name, versions).await?;
        let blob = SealedBlob::open(inner, physical, self.key.clone(), partition, name, repairable).await?;
        let len = blob.state.lock().await.logical;
        Ok((blob, len, version))
    }

    async fn remove(&self, partition: &str, name: Option<&[u8]>) -> Result<(), Error> {
        self.inner.remove(partition, name).await
    }

    async fn scan(&self, partition: &str) -> Result<Vec<Vec<u8>>, Error> {
        self.inner.scan(partition).await
    }
}

struct State {
    logical: u64,
    physical: u64,
    /// Chunks written since the last completed sync. Such a chunk's other
    /// slot may hold its only durable version, so it is rewritten only
    /// after a sync clears this set.
    unsynced: BTreeSet<u64>,
    /// The blob may extend past `physical` with bytes a failed write or
    /// resize, or a crash, left behind (possibly a complete authenticated
    /// slot of an incomplete pair). They are cut off before the blob grows
    /// or a resize returns, so they never become readable.
    dirty: bool,
    /// A write or resize failed after it may have changed chunks, so
    /// authenticated data may lie past `logical` (a failed append's first
    /// chunks, or the old tail of a shrink whose tail rewrite failed). The
    /// blob is cut back to `logical` before the next write or sync, so a
    /// later write never carries those bytes into its chunk and a reopen
    /// after a successful sync reports the length this handle reported.
    ragged: bool,
}

struct Chunk {
    slot: u8,
    version: u64,
    data: Vec<u8>,
}

/// A blob of a [`SealedContext`]. Clones share one lock, so reads never
/// observe a half-applied write or resize.
#[derive(Clone)]
pub struct SealedBlob<B> {
    inner: B,
    key: AtRestKey,
    purpose: Arc<str>,
    partition: Arc<str>,
    name: Arc<str>,
    state: Arc<tokio::sync::Mutex<State>>,
}

impl<B: commonware_runtime::Blob> SealedBlob<B> {
    async fn open(inner: B, physical: u64, key: AtRestKey, partition: &str, name: &[u8], admitted: bool) -> Result<Self, Error> {
        let name = hex(name);
        let blob = Self {
            inner,
            key,
            purpose: format!("OIC/AT_REST/d2-storage/v1/{partition}/{name}").into(),
            partition: partition.into(),
            name: name.into(),
            state: Arc::new(tokio::sync::Mutex::new(State { logical: 0, physical, unsynced: BTreeSet::new(), dirty: false, ragged: false })),
        };
        let present = blob.read_physical(0, physical.min(HEADER) as usize).await?;
        if present != BLOB_HEADER[..] {
            // Creation writes the header with SYNC before any chunk, so a
            // blob without a whole header is either new, a torn creation
            // (no longer than the header, each byte the header's or a zero
            // where it did not land), or not a sealed blob. A torn creation
            // is repaired only inside the admitted partition, whose
            // admission rules out plaintext written before sealing.
            let torn = physical <= HEADER && present.iter().zip(BLOB_HEADER).all(|(byte, header)| *byte == 0 || byte == header);
            if physical != 0 && !(torn && admitted) {
                return Err(blob.corrupt("not a sealed blob (plaintext written before at-rest sealing?)"));
            }
            blob.inner.write_at(0, IoBufs::from(BLOB_HEADER.to_vec()), WriteOptions::SYNC).await?;
            blob.state.lock().await.physical = HEADER;
            return Ok(blob);
        }
        // A previous process may have written versions it never synced that
        // this one can read: make them durable before a rewrite reuses the
        // slot of the version before them.
        blob.inner.sync().await?;
        let mut state = blob.state.lock().await;
        // Only whole pairs count; a trailing partial pair is an interrupted
        // extension whose bytes are cut off before the blob grows.
        let whole = HEADER + (physical - HEADER) / PAIR * PAIR;
        if whole != physical {
            state.physical = whole;
            state.dirty = true;
        }
        let mut index = (physical - HEADER) / PAIR;
        while index > 0 {
            index -= 1;
            if let Some(chunk) = blob.read_chunk(&state, index).await? {
                state.logical = index * CHUNK as u64 + chunk.data.len() as u64;
                break;
            }
        }
        drop(state);
        Ok(blob)
    }

    fn corrupt(&self, detail: &str) -> Error {
        Error::BlobCorrupt(self.partition.to_string(), self.name.to_string(), detail.to_string())
    }

    /// Cut off bytes a failed write or resize, or a crash, may have left
    /// past the recorded physical end.
    async fn settle(&self, state: &mut State) -> Result<(), Error> {
        if state.dirty {
            self.inner.resize(state.physical).await?;
            state.dirty = false;
        }
        Ok(())
    }

    async fn read_physical(&self, offset: u64, len: usize) -> Result<Vec<u8>, Error> {
        if len == 0 {
            return Ok(Vec::new());
        }
        Ok(self.inner.read_at(offset, len, ReadOptions::default()).await?.coalesce().as_ref().to_vec())
    }

    /// The authenticated content of chunk `index` with the higher version,
    /// or `None` when neither slot authenticates (or the pair is incomplete).
    async fn read_chunk(&self, state: &State, index: u64) -> Result<Option<Chunk>, Error> {
        let start = HEADER + index * PAIR;
        if start + PAIR > state.physical {
            return Ok(None);
        }
        let pair = self.read_physical(start, PAIR as usize).await?;
        let mut best: Option<Chunk> = None;
        for slot in 0..2u8 {
            let bytes = &pair[slot as usize * SLOT..(slot as usize + 1) * SLOT];
            let Some(chunk) = self.open_slot(index, slot, bytes)? else { continue };
            if best.as_ref().is_none_or(|best| chunk.version > best.version) {
                best = Some(chunk);
            }
        }
        Ok(best)
    }

    /// The chunk in one slot; `None` only when the slot is empty or its
    /// record does not match its keyless SHA-256 (torn or never written). A
    /// complete record that does not open, for any reason the key backend
    /// gives, is an error, never absent data (module docs).
    fn open_slot(&self, index: u64, slot: u8, bytes: &[u8]) -> Result<Option<Chunk>, Error> {
        let len = u32::from_le_bytes(bytes[..4].try_into().expect("slot holds a length")) as usize;
        if len == 0 || len > SLOT - 4 - DIGEST {
            return Ok(None);
        }
        let record = &bytes[4 + DIGEST..4 + DIGEST + len];
        if Sha256::hash(&[record]).as_ref() != &bytes[4..4 + DIGEST] {
            return Ok(None);
        }
        let plain = oic_at_rest::open(&self.key, &self.purpose, record).map_err(|_| Error::ReadFailed)?;
        if plain.len() < RECORD_HEADER || u64::from_le_bytes(plain[..8].try_into().expect("8 bytes")) != index {
            return Err(self.corrupt("a sealed chunk record is stored at another position"));
        }
        let version = u64::from_le_bytes(plain[8..16].try_into().expect("8 bytes"));
        let data_len = u32::from_le_bytes(plain[16..20].try_into().expect("4 bytes")) as usize;
        if data_len > CHUNK || plain.len() != RECORD_HEADER + data_len {
            return Err(self.corrupt("a sealed chunk record has an invalid length"));
        }
        Ok(Some(Chunk { slot, version, data: plain[RECORD_HEADER..].to_vec() }))
    }

    /// Seal `data` as the next version of chunk `index` into the slot not
    /// holding `current`, syncing first when this chunk was written since
    /// the last sync. A pair that does not exist yet is written whole.
    async fn write_chunk(&self, state: &mut State, index: u64, current: Option<&Chunk>, data: &[u8]) -> Result<(), Error> {
        let version = current.map_or(1, |chunk| chunk.version + 1);
        // The write never targets the slot holding `current`, so a failed or
        // torn write leaves `current` readable. If this chunk was written
        // since the last sync, the target slot may hold its only durable
        // version: sync first, which makes `current` durable instead.
        if state.unsynced.contains(&index) {
            self.inner.sync().await?;
            state.unsynced.clear();
        }
        let slot = current.map_or(0, |chunk| 1 - chunk.slot);
        // Recorded before writing: even a failed write leaves this slot
        // unreliable, and the other one must stay untouched.
        state.unsynced.insert(index);
        let mut plain = Vec::with_capacity(RECORD_HEADER + data.len());
        plain.extend_from_slice(&index.to_le_bytes());
        plain.extend_from_slice(&version.to_le_bytes());
        plain.extend_from_slice(&(data.len() as u32).to_le_bytes());
        plain.extend_from_slice(data);
        let sealed = oic_at_rest::seal(&self.key, &self.purpose, &plain).map_err(|_| Error::WriteFailed)?;
        if sealed.len() > SLOT - 4 - DIGEST {
            return Err(self.corrupt("at-rest key output exceeds the sealed slot size"));
        }
        let mut bytes = Vec::with_capacity(SLOT);
        bytes.extend_from_slice(&(sealed.len() as u32).to_le_bytes());
        bytes.extend_from_slice(Sha256::hash(&[&sealed]).as_ref());
        bytes.extend_from_slice(&sealed);
        bytes.resize(SLOT, 0);
        let start = HEADER + index * PAIR;
        if start + PAIR > state.physical {
            let mut whole = vec![0u8; PAIR as usize];
            whole[slot as usize * SLOT..(slot as usize + 1) * SLOT].copy_from_slice(&bytes);
            self.settle(state).await?;
            // A failed extension may land part of the pair past `physical`.
            state.dirty = true;
            self.inner.write_at(start, IoBufs::from(whole), WriteOptions::default()).await?;
            state.physical = start + PAIR;
            state.dirty = false;
        } else {
            self.inner.write_at(start + slot as u64 * SLOT as u64, IoBufs::from(bytes), WriteOptions::default()).await?;
        }
        Ok(())
    }

    async fn read_plain(&self, offset: u64, len: usize) -> Result<Vec<u8>, Error> {
        let state = self.state.lock().await;
        let end = offset.checked_add(len as u64).ok_or(Error::OffsetOverflow)?;
        if end > state.logical {
            return Err(Error::BlobInsufficientLength);
        }
        let mut out = vec![0u8; len];
        let mut position = offset;
        while position < end {
            let index = position / CHUNK as u64;
            let chunk_start = index * CHUNK as u64;
            let take_end = end.min(chunk_start + CHUNK as u64);
            if let Some(chunk) = self.read_chunk(&state, index).await? {
                // Bytes past a short chunk's data are zeros.
                let from = (position - chunk_start) as usize;
                let to = ((take_end - chunk_start) as usize).min(chunk.data.len());
                if from < to {
                    let at = (position - offset) as usize;
                    out[at..at + to - from].copy_from_slice(&chunk.data[from..to]);
                }
            }
            position = take_end;
        }
        Ok(out)
    }
}

impl<B: commonware_runtime::Blob> commonware_runtime::Blob for SealedBlob<B> {
    async fn read_at(&self, offset: u64, len: usize, _options: ReadOptions) -> Result<IoBufsMut, Error> {
        Ok(IoBufsMut::from(self.read_plain(offset, len).await?))
    }

    /// Fills the caller's buffers in place, keeping their chunk layout, as
    /// Commonware's `Blob` contract requires (chunk by chunk from the first,
    /// each up to its capacity); panics when they cannot hold `len` bytes.
    async fn read_at_buf(
        &self,
        offset: u64,
        len: usize,
        bufs: impl Into<IoBufsMut> + Send,
        _options: ReadOptions,
    ) -> Result<IoBufsMut, Error> {
        use bytes::BufMut as _;
        let mut bufs = bufs.into();
        assert!(bufs.capacity() >= len, "read_at_buf: {len} bytes exceed the buffers' capacity {}", bufs.capacity());
        let plain = self.read_plain(offset, len).await?;
        if bufs.len() == len {
            bufs.copy_from_slice(&plain);
            return Ok(bufs);
        }
        if bufs.is_empty() {
            bufs.put_slice(&plain);
            return Ok(bufs);
        }
        Ok(refill(bufs, &plain))
    }

    async fn write_at(&self, offset: u64, bufs: impl Into<IoBufs> + Send, options: WriteOptions) -> Result<(), Error> {
        let buf = bufs.into().coalesce();
        let data = buf.as_ref();
        if data.is_empty() {
            return Ok(());
        }
        let end = offset.checked_add(data.len() as u64).ok_or(Error::OffsetOverflow)?;
        if end > MAX_LOGICAL {
            return Err(Error::OffsetOverflow);
        }
        let mut state = self.state.lock().await;
        self.reconcile(&mut state).await?;
        let mut position = offset;
        while position < end {
            let index = position / CHUNK as u64;
            let chunk_start = index * CHUNK as u64;
            let take_end = end.min(chunk_start + CHUNK as u64);
            let written = async {
                let current = self.read_chunk(&state, index).await?;
                let mut content = current.as_ref().map(|chunk| chunk.data.clone()).unwrap_or_default();
                let from = (position - chunk_start) as usize;
                let to = (take_end - chunk_start) as usize;
                if content.len() < to {
                    content.resize(to, 0);
                }
                content[from..to].copy_from_slice(&data[(position - offset) as usize..(take_end - offset) as usize]);
                self.write_chunk(&mut state, index, current.as_ref(), &content).await
            }
            .await;
            if let Err(error) = written {
                // Chunks this write stored before failing may extend past
                // the reported length.
                state.ragged = true;
                return Err(error);
            }
            position = take_end;
        }
        state.logical = state.logical.max(end);
        if options.contains(WriteOptions::SYNC) {
            self.inner.sync().await?;
            state.unsynced.clear();
        }
        Ok(())
    }

    /// The new last chunk is read before the physical blob changes, so a
    /// key failure leaves the blob as it was. Shrinking then drops whole
    /// pairs and rewrites the new last chunk; growing extends with zero pairs
    /// and writes the new last chunk. Once the physical blob changed, the
    /// handle's length is at most the new one even if the rewrite fails, so
    /// it never reports bytes it no longer has, and the failed rewrite left
    /// the chunk's current version readable (see `write_chunk`). A resize to
    /// the length the handle already reports still rewrites a last chunk
    /// whose stored length differs, so retrying a failed resize completes
    /// it. A crash between the steps leaves a prefix of the old content,
    /// never bytes that were not written.
    async fn resize(&self, len: u64) -> Result<(), Error> {
        if len > MAX_LOGICAL {
            return Err(Error::OffsetOverflow);
        }
        let mut state = self.state.lock().await;
        // Growing past a failed append's chunks would make them readable.
        self.reconcile(&mut state).await?;
        let cut = self.cut(&mut state, len).await;
        // A shrink that failed after it cut whole pairs reports the shorter
        // length while the last chunk may still hold its longer data.
        state.ragged |= cut.is_err();
        cut
    }

    /// Holds the lock across the sync so no write lands between the sync
    /// and clearing the unsynced slots it made durable. A failed write's
    /// chunks past the reported length are cut off first (`State::ragged`).
    async fn sync(&self) -> Result<(), Error> {
        let mut state = self.state.lock().await;
        self.reconcile(&mut state).await?;
        self.inner.sync().await?;
        state.unsynced.clear();
        Ok(())
    }

    /// Completes the sync before returning the handle, so the unsynced
    /// slots it covers are known durable when they are released.
    async fn start_sync(&self) -> Handle<()> {
        Handle::ready(self.sync().await)
    }
}

impl<B: commonware_runtime::Blob> SealedBlob<B> {
    /// Cut the blob back to the length it reports after a failed write
    /// (`State::ragged`).
    async fn reconcile(&self, state: &mut State) -> Result<(), Error> {
        if state.ragged {
            let len = state.logical;
            self.cut(state, len).await?;
        }
        Ok(())
    }

    /// [`commonware_runtime::Blob::resize`] under the held lock.
    async fn cut(&self, state: &mut State, len: u64) -> Result<(), Error> {
        let chunks = len.div_ceil(CHUNK as u64);
        let tail = match chunks {
            0 => None,
            _ => Some((chunks - 1, self.read_chunk(state, chunks - 1).await?)),
        };
        let physical = HEADER + chunks * PAIR;
        // Compared with the physical length itself, not with a shrink of the
        // reported length: a failed append can leave authenticated pairs past
        // it, and a resize must remove them too. Bytes past the recorded end
        // are cut off first, so growing never brings them back.
        self.settle(state).await?;
        if state.physical != physical {
            state.dirty = true;
            let resized = self.inner.resize(physical).await;
            if resized.is_err() && physical > state.physical {
                return resized;
            }
            // A shrink that failed may have cut the blob anywhere above
            // `physical`: report no more than it, and cut again later.
            state.physical = physical;
            state.unsynced.retain(|&index| index < chunks);
            state.logical = state.logical.min(len);
            resized?;
            state.dirty = false;
        }
        if let Some((index, current)) = tail {
            let needed = (len - index * CHUNK as u64) as usize;
            if current.as_ref().map(|chunk| chunk.data.len()) != Some(needed) {
                let mut content = current.as_ref().map(|chunk| chunk.data.clone()).unwrap_or_default();
                content.resize(needed, 0);
                self.write_chunk(state, index, current.as_ref(), &content).await?;
            }
        }
        state.logical = len;
        state.ragged = false;
        Ok(())
    }
}

/// Admit `partition`'s D2 storage for sealing under `key` before any sealed
/// blob is opened, and return the [`Admission`] a [`SealedContext`] is built
/// from. Fresh storage gets a sealed marker in `<partition>-at-rest`; an
/// existing marker is synced before admission, so a marker that became
/// readable but not durable is never trusted ahead of sealed data. Refuses
/// with `RecoveryRequired` when the marker was sealed under another key, or
/// when D2 data exists without a marker: that storage was written before
/// marshal partitions were sealed, so its block archives hold Class C
/// plaintext. The data check covers the block archive, marshal's metadata
/// and the marshal block caches of `epoch` and of epoch 0 (which marshal
/// opens at start when it has no saved epoch range). Refusal modifies
/// nothing. See `d2_storage_is_sealed_at_rest_and_refuses_plaintext_and_foreign_keys`
/// in `tests/runtime.rs`.
pub async fn admit<E: Storage>(context: &E, key: &AtRestKey, partition: &str, epoch: commonware_consensus::types::Epoch) -> OicResult<Admission> {
    let marker_partition = format!("{partition}-at-rest");
    let has_marker = names(context, &marker_partition).await?.iter().any(|name| name == MARKER);
    let mut data = false;
    for data_partition in data_partitions(partition, epoch) {
        data |= !names(context, &data_partition).await?.is_empty();
    }
    let admission = Admission { key: key.clone(), partition: partition.into() };
    if has_marker {
        let (blob, len) = context.open(&marker_partition, MARKER).await.map_err(unavailable)?;
        let bytes = if len == 0 { Vec::new() } else { blob.read_at(0, len as usize, ReadOptions::default()).await.map_err(unavailable)?.coalesce().as_ref().to_vec() };
        // A complete marker (its hash matches) is never rewritten: one that
        // does not open, whatever the key backend reports, refuses admission.
        if let Some(record) = marker_record(&bytes) {
            let content = oic_at_rest::open(key, MARKER_PURPOSE, record).map_err(|error| match error.code {
                ErrorCode::RecoveryRequired => {
                    OicError::new(ErrorCode::RecoveryRequired, format!("D2 storage {partition} is sealed under a different at-rest key"))
                }
                _ => error,
            })?;
            if content.as_slice() != partition.as_bytes() {
                return Err(OicError::new(ErrorCode::RecoveryRequired, format!("D2 storage {partition} holds the marker of another partition")));
            }
            blob.sync().await.map_err(unavailable)?;
            return Ok(admission);
        }
        if data {
            return Err(OicError::new(ErrorCode::RecoveryRequired, format!("D2 storage {partition} has a torn admission marker beside data")));
        }
        // The marker is made durable before any data, so a torn marker
        // beside empty partitions is an interrupted creation: write it again.
    } else if data {
        return Err(OicError::new(
            ErrorCode::RecoveryRequired,
            format!(
                "D2 storage {partition} was written before its block archives were sealed at rest and holds Class C plaintext; \
                 it cannot be opened sealed. Move its block-content partitions aside and provision them again, keeping the \
                 -votes and -equivocations journals in place; that recovers a node only while its retained finalized floor \
                 is genesis (see docs/signer-network.md). Never lower the retained floor"
            ),
        ));
    }
    let sealed = oic_at_rest::seal(key, MARKER_PURPOSE, partition.as_bytes())?;
    let (blob, _) = context.open(&marker_partition, MARKER).await.map_err(unavailable)?;
    blob.resize(0).await.map_err(unavailable)?;
    blob.write_at(0, IoBufs::from(marker_bytes(&sealed)), WriteOptions::SYNC).await.map_err(unavailable)?;
    blob.sync().await.map_err(unavailable)?;
    Ok(admission)
}

/// A marker blob: the keyless SHA-256 of the sealed marker, then the marker.
fn marker_bytes(sealed: &[u8]) -> Vec<u8> {
    [Sha256::hash(&[sealed]).as_ref(), sealed].concat()
}

/// The sealed marker in `bytes`, or `None` when they do not match its hash
/// (a torn or interrupted write).
fn marker_record(bytes: &[u8]) -> Option<&[u8]> {
    let (digest, record) = bytes.split_at_checked(DIGEST)?;
    (!record.is_empty() && Sha256::hash(&[record]).as_ref() == digest).then_some(record)
}

/// The partitions under `partition` that hold D2 block data when the
/// runtime starts: the finalized-block archive, marshal's metadata, and the
/// marshal block caches of epoch 0 and `epoch`.
fn data_partitions(partition: &str, epoch: commonware_consensus::types::Epoch) -> BTreeSet<String> {
    let mut out: BTreeSet<String> = ["", "-blocks-metadata", "-blocks-table", "-blocks-keys", "-blocks-values", "-blocks-ordinal", "-marshal-application-metadata", "-marshal-cache-metadata"]
        .iter()
        .map(|suffix| format!("{partition}{suffix}"))
        .collect();
    for epoch in [commonware_consensus::types::Epoch::zero(), epoch] {
        for cache in ["verified", "notarized", "certified", "notarizations", "finalizations"] {
            for part in ["metadata", "key", "value"] {
                out.insert(format!("{partition}-marshal-cache-cache-{epoch}-{cache}-{part}"));
            }
        }
    }
    out
}

async fn names<E: Storage>(context: &E, partition: &str) -> OicResult<Vec<Vec<u8>>> {
    scan_names(context, partition).await.map_err(unavailable)
}

/// The blob names in `partition`; a partition that does not exist is empty.
async fn scan_names<E: Storage>(context: &E, partition: &str) -> Result<Vec<Vec<u8>>, Error> {
    match context.scan(partition).await {
        Ok(names) => Ok(names),
        Err(Error::PartitionMissing(_)) => Ok(Vec::new()),
        Err(error) => Err(error),
    }
}

fn unavailable(error: impl std::fmt::Display) -> OicError {
    OicError::new(ErrorCode::AuthorityUnavailable, format!("D2 storage: {error}"))
}

/// `plain` written into `bufs` (partly initialized, several chunks) the way
/// Commonware's own blobs do it: every chunk keeps its allocation and is
/// filled up to its capacity, first chunk first. Commonware's per-chunk
/// length setter is crate-private, so each chunk is taken back out through
/// the public freeze and unique-owner conversion, which recovers its
/// capacity. A chunk that comes back without its storage (an empty chunk
/// beside initialized ones, or a shared one) cannot be filled in place;
/// then the bytes are returned in a new buffer.
fn refill(bufs: IoBufsMut, plain: &[u8]) -> IoBufsMut {
    use bytes::BufMut as _;
    let mut frozen = bufs.freeze();
    let mut lens = Vec::new();
    frozen.for_each_chunk(|chunk| lens.push(chunk.len()));
    let mut chunks = Vec::with_capacity(lens.len());
    for len in lens {
        match frozen.split_to(len).try_into_single().ok().and_then(|chunk| chunk.try_into_mut().ok()) {
            Some(chunk) => chunks.push(chunk),
            None => return IoBufsMut::from(plain.to_vec()),
        }
    }
    if chunks.iter().map(|chunk| chunk.capacity()).sum::<usize>() < plain.len() {
        return IoBufsMut::from(plain.to_vec());
    }
    let mut at = 0;
    for chunk in &mut chunks {
        let take = (plain.len() - at).min(chunk.capacity());
        chunk.clear();
        chunk.put_slice(&plain[at..at + take]);
        at += take;
    }
    IoBufsMut::from(chunks)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_runtime::{Runner as _, deterministic};

    async fn raw(context: &deterministic::Context, partition: &str, name: &[u8]) -> Vec<u8> {
        let (blob, len) = context.open(partition, name).await.unwrap();
        blob.read_at(0, len as usize, ReadOptions::default()).await.unwrap().coalesce().as_ref().to_vec()
    }

    /// A sealed context over partition `p`, admitted first.
    async fn sealed_context(context: &deterministic::Context, key: AtRestKey) -> SealedContext<deterministic::Context> {
        let admission = admit(context, &key, "p", commonware_consensus::types::Epoch::zero()).await.unwrap();
        SealedContext::new(context.child("sealed"), &admission)
    }

    async fn raw_write(context: &deterministic::Context, partition: &str, name: &[u8], bytes: Vec<u8>) {
        let (inner, _) = context.open(partition, name).await.unwrap();
        inner.write_at(0, bytes, WriteOptions::SYNC).await.unwrap();
    }

    async fn read(blob: &impl commonware_runtime::Blob, offset: u64, len: usize) -> Vec<u8> {
        blob.read_at(offset, len, ReadOptions::default()).await.unwrap().coalesce().as_ref().to_vec()
    }

    /// Bytes written across a chunk boundary survive a reopen, never reach
    /// the disk in clear, and a torn rewrite of a chunk leaves the version
    /// written before it readable, never unauthenticated bytes.
    #[test]
    fn sealed_blobs_round_trip_hide_plaintext_and_survive_a_torn_rewrite() {
        deterministic::Runner::default().start(|context| async move {
            let key = AtRestKey::from_bytes([9; 32]);
            let sealed = sealed_context(&context, key.clone()).await;
            let secret = b"counterparty 0xfeed sends 1000 units".to_vec();
            let (blob, len) = sealed.open("p", b"b").await.unwrap();
            assert_eq!(len, 0);
            blob.write_at(CHUNK as u64 - 10, secret.clone(), WriteOptions::SYNC).await.unwrap();
            drop(blob);

            let (blob, len) = sealed.open("p", b"b").await.unwrap();
            assert_eq!(len, CHUNK as u64 - 10 + secret.len() as u64);
            assert_eq!(read(&blob, CHUNK as u64 - 10, secret.len()).await, secret);
            assert_eq!(read(&blob, 0, 8).await, vec![0; 8], "unwritten bytes read as zeros");
            let disk = raw(&context, "p", b"b").await;
            assert!(disk.starts_with(BLOB_HEADER));
            assert!(!disk.windows(10).any(|w| w == &secret[..10]), "plaintext reached the disk");

            // Rewrite chunk 1, then tear that write: the slot it went to is
            // garbage, as if the crash came mid-write.
            let rewrite = b"counterparty 0xbeef".to_vec();
            blob.write_at(CHUNK as u64, rewrite.clone(), WriteOptions::SYNC).await.unwrap();
            assert_eq!(read(&blob, CHUNK as u64, rewrite.len()).await, rewrite);
            drop(blob);
            let after = raw(&context, "p", b"b").await;
            let pair = HEADER as usize + PAIR as usize;
            let torn = (0..2).map(|slot| pair + slot * SLOT).find(|&at| after[at..at + SLOT] != disk[at..at + SLOT]).unwrap();
            let (inner, _) = context.open("p", b"b").await.unwrap();
            inner.write_at(torn as u64 + 40, vec![0xA5; 64], WriteOptions::SYNC).await.unwrap();
            drop(inner);
            let (blob, _) = sealed.open("p", b"b").await.unwrap();
            assert_eq!(read(&blob, CHUNK as u64 - 10, secret.len()).await, secret, "the torn rewrite left the previous version");

            // Another blob name cannot open these chunks (purpose binding):
            // complete records that do not open fail the open, never read as
            // absent.
            let (inner, _) = context.open("p", b"moved").await.unwrap();
            inner.write_at(0, disk.clone(), WriteOptions::SYNC).await.unwrap();
            drop(inner);
            assert!(matches!(sealed.open("p", b"moved").await.err().unwrap(), Error::ReadFailed), "moved chunks do not authenticate");
            assert_eq!(raw(&context, "p", b"moved").await, disk, "the refused blob was not modified");
        });
    }

    #[test]
    fn plaintext_blobs_are_refused_and_left_untouched() {
        deterministic::Runner::default().start(|context| async move {
            let sealed = sealed_context(&context, AtRestKey::from_bytes([9; 32])).await;
            let (inner, _) = context.open("p", b"legacy").await.unwrap();
            inner.write_at(0, b"plaintext block bytes".to_vec(), WriteOptions::SYNC).await.unwrap();
            drop(inner);
            assert!(matches!(sealed.open("p", b"legacy").await.err().unwrap(), Error::BlobCorrupt(..)));
            assert_eq!(raw(&context, "p", b"legacy").await, b"plaintext block bytes");
        });
    }

    #[test]
    fn resize_truncates_and_extends_with_zeros() {
        deterministic::Runner::default().start(|context| async move {
            let sealed = sealed_context(&context, AtRestKey::from_bytes([9; 32])).await;
            let (blob, _) = sealed.open("p", b"r").await.unwrap();
            let data: Vec<u8> = (0..3 * CHUNK).map(|i| (i % 251) as u8 + 1).collect();
            blob.write_at(0, data.clone(), WriteOptions::default()).await.unwrap();
            blob.resize(CHUNK as u64 + 7).await.unwrap();
            blob.sync().await.unwrap();
            drop(blob);
            let (blob, len) = sealed.open("p", b"r").await.unwrap();
            assert_eq!(len, CHUNK as u64 + 7);
            assert_eq!(read(&blob, 0, len as usize).await, data[..CHUNK + 7]);
            blob.resize(2 * CHUNK as u64 + 3).await.unwrap();
            blob.sync().await.unwrap();
            drop(blob);
            let (blob, len) = sealed.open("p", b"r").await.unwrap();
            assert_eq!(len, 2 * CHUNK as u64 + 3);
            let mut expected = data[..CHUNK + 7].to_vec();
            expected.resize(2 * CHUNK + 3, 0);
            assert_eq!(read(&blob, 0, len as usize).await, expected);
            blob.resize(0).await.unwrap();
            blob.sync().await.unwrap();
            drop(blob);
            assert_eq!(sealed.open("p", b"r").await.unwrap().1, 0);
        });
    }

    /// Codex and CodeRabbit review on PR #105: a rewrite never targets the
    /// slot holding the chunk's newest version. Two rewrites between syncs
    /// sync before the second, so the slot it overwrites held only an older
    /// version, and a crash that tears it still reads the newest one synced.
    #[test]
    fn rewrites_never_overwrite_the_slot_holding_the_newest_version() {
        deterministic::Runner::default().start(|context| async move {
            let sealed = sealed_context(&context, AtRestKey::from_bytes([9; 32])).await;
            let (blob, _) = sealed.open("p", b"s").await.unwrap();
            blob.write_at(0, b"synced version".to_vec(), WriteOptions::SYNC).await.unwrap();
            blob.write_at(0, b"second version".to_vec(), WriteOptions::default()).await.unwrap();
            blob.write_at(0, b"third  version".to_vec(), WriteOptions::default()).await.unwrap();
            assert_eq!(read(&blob, 0, 14).await, b"third  version");
            drop(blob);

            // Crash: the slot the third version went to (the first version's)
            // is torn. Reusing the second version's unsynced slot instead
            // would leave neither slot readable here.
            let (inner, _) = context.open("p", b"s").await.unwrap();
            inner.write_at(HEADER + 30, vec![0x5A; 40], WriteOptions::SYNC).await.unwrap();
            drop(inner);
            let (blob, len) = sealed.open("p", b"s").await.unwrap();
            assert_eq!(len, 14);
            assert_eq!(read(&blob, 0, 14).await, b"second version");

            // Once a sync made a newer version durable, the older slot is reused.
            blob.write_at(0, b"fourth version".to_vec(), WriteOptions::SYNC).await.unwrap();
            blob.write_at(0, b"fifth  version".to_vec(), WriteOptions::SYNC).await.unwrap();
            assert_eq!(read(&blob, 0, 14).await, b"fifth  version");
        });
    }

    /// Codex review on PR #105: a key backend that fails (a PKCS#11 token
    /// error) must fail reads and reopen, never read as absent data.
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    /// A key whose `open` fails like a removed PKCS#11 token while `.1` is set.
    struct Flaky(AtRestKey, AtomicBool);
    impl oic_at_rest::KeyProtection for Flaky {
        fn describe(&self) -> String {
            "test:flaky".into()
        }
        fn seal(&self, aad: &[u8], plaintext: &[u8]) -> OicResult<Vec<u8>> {
            oic_at_rest::KeyProtection::seal(&self.0, aad, plaintext)
        }
        fn open(&self, aad: &[u8], sealed: &[u8]) -> OicResult<zeroize::Zeroizing<Vec<u8>>> {
            if self.1.load(Ordering::SeqCst) {
                return Err(OicError::new(ErrorCode::AuthorityUnavailable, "token removed"));
            }
            oic_at_rest::KeyProtection::open(&self.0, aad, sealed)
        }
    }

    #[test]
    fn key_backend_failures_fail_reads_instead_of_reading_as_absent() {
        deterministic::Runner::default().start(|context| async move {
            let backend = Arc::new(Flaky(AtRestKey::from_bytes([9; 32]), AtomicBool::new(false)));
            let sealed = sealed_context(&context, AtRestKey::protected(backend.clone())).await;
            let (blob, _) = sealed.open("p", b"f").await.unwrap();
            blob.write_at(0, vec![7u8; CHUNK + 100], WriteOptions::SYNC).await.unwrap();
            backend.1.store(true, Ordering::SeqCst);
            assert!(matches!(blob.read_at(0, 10, ReadOptions::default()).await.err().unwrap(), Error::ReadFailed));
            assert!(matches!(blob.write_at(5, vec![1u8; 3], WriteOptions::default()).await.err().unwrap(), Error::ReadFailed));
            drop(blob);
            assert!(matches!(sealed.open("p", b"f").await.err().unwrap(), Error::ReadFailed));
            backend.1.store(false, Ordering::SeqCst);
            let (blob, len) = sealed.open("p", b"f").await.unwrap();
            assert_eq!(len, CHUNK as u64 + 100);
            assert_eq!(read(&blob, 0, len as usize).await, vec![7u8; CHUNK + 100], "nothing was lost or rewritten");
        });
    }

    /// CodeRabbit review on PR #105: a crash during a blob's first header
    /// write can leave a full-length header with only some bytes landed.
    /// That is repaired only in a partition holding a partition marker,
    /// which a sealed context writes before the partition's first blob and
    /// only into an empty partition. A header-shaped or plaintext blob
    /// anywhere else (outside the admitted prefix, in a child that already
    /// held data, or in an epoch cache that only a later admission names),
    /// or one with foreign bytes, is refused and left as it was, also after
    /// a restart.
    #[test]
    fn a_torn_first_header_is_repaired_only_inside_the_admitted_partition() {
        deterministic::Runner::default().start(|context| async move {
            let key = AtRestKey::from_bytes([9; 32]);
            let sealed = sealed_context(&context, key.clone()).await;
            let mut torn = vec![0u8; BLOB_HEADER.len()];
            torn[15] = BLOB_HEADER[15];
            torn[3] = BLOB_HEADER[3];
            for partition in ["p", "p-blocks-values"] {
                let (blob, _) = sealed.open(partition, b"first").await.unwrap();
                blob.write_at(0, b"sealed".to_vec(), WriteOptions::SYNC).await.unwrap();
            }
            raw_write(&context, "p", b"torn", torn).await;
            raw_write(&context, "p-blocks-values", b"prefix", b"OIC".to_vec()).await;
            let (blob, len) = sealed.open("p", b"torn").await.unwrap();
            assert_eq!(len, 0);
            blob.write_at(0, b"after repair".to_vec(), WriteOptions::SYNC).await.unwrap();
            drop(blob);
            assert_eq!(read(&sealed.open("p", b"torn").await.unwrap().0, 0, 12).await, b"after repair");
            assert!(raw(&context, "p", b"torn").await.starts_with(BLOB_HEADER));
            assert_eq!(sealed.open("p-blocks-values", b"prefix").await.unwrap().1, 0, "a marked child is repairable too");

            // Unmarked or outside the admitted prefix, or with a byte the
            // header does not have: nothing is rewritten. `p-legacy` held a
            // blob before the context first opened one there, and the epoch
            // 3 cache only appears in an admission at epoch 3, which (its
            // marker already existing) does not look at the data.
            let cache = "p-marshal-cache-cache-3-verified-value";
            for partition in ["q", "pq", "p-legacy", cache] {
                raw_write(&context, partition, b"prefix", b"OIC".to_vec()).await;
            }
            let mut foreign = BLOB_HEADER.to_vec();
            foreign[0] = b'X';
            raw_write(&context, "p", b"foreign", foreign.clone()).await;
            let refused = |partition: &'static str, name: &'static [u8], bytes: Vec<u8>| (partition, name, bytes);
            let cases = [
                refused("q", b"prefix", b"OIC".to_vec()),
                refused("pq", b"prefix", b"OIC".to_vec()),
                refused("p-legacy", b"prefix", b"OIC".to_vec()),
                refused(cache, b"prefix", b"OIC".to_vec()),
                refused("p", b"foreign", foreign),
            ];
            sealed.open("p-legacy", b"new").await.unwrap();
            let at_epoch_3 = SealedContext::new(context.child("epoch3"), &admit(&context, &key, "p", commonware_consensus::types::Epoch::new(3)).await.unwrap());
            for (partition, name, bytes) in &cases {
                for context_ in [&sealed, &at_epoch_3] {
                    assert!(matches!(context_.open(partition, name).await.err().unwrap(), Error::BlobCorrupt(..)), "{partition}");
                }
                assert_eq!(&raw(&context, partition, name).await, bytes, "{partition} was modified");
            }
            assert_eq!(read(&at_epoch_3.open("p-blocks-values", b"first").await.unwrap().0, 0, 6).await, b"sealed");
        });
    }

    /// A blob whose writes stay unsynced until `sync`, which fails while
    /// `fail_sync` is set, and whose unsynced bytes a later open still sees
    /// (as a file system shows them), unlike the deterministic runtime.
    #[derive(Clone)]
    struct Visible<B> {
        inner: B,
        len: Arc<std::sync::atomic::AtomicU64>,
        fail_sync: Arc<AtomicBool>,
    }

    impl<B: commonware_runtime::Blob> commonware_runtime::Blob for Visible<B> {
        async fn read_at_buf(&self, offset: u64, len: usize, bufs: impl Into<IoBufsMut> + Send, options: ReadOptions) -> Result<IoBufsMut, Error> {
            self.inner.read_at_buf(offset, len, bufs, options).await
        }

        async fn read_at(&self, offset: u64, len: usize, options: ReadOptions) -> Result<IoBufsMut, Error> {
            self.inner.read_at(offset, len, options).await
        }

        async fn write_at(&self, offset: u64, bufs: impl Into<IoBufs> + Send, options: WriteOptions) -> Result<(), Error> {
            let bytes = bufs.into().coalesce().as_ref().to_vec();
            let end = offset + bytes.len() as u64;
            self.inner.write_at(offset, bytes, WriteOptions::default()).await?;
            self.len.fetch_max(end, Ordering::SeqCst);
            if options.contains(WriteOptions::SYNC) {
                return self.sync().await;
            }
            Ok(())
        }

        async fn resize(&self, len: u64) -> Result<(), Error> {
            self.inner.resize(len).await?;
            self.len.store(len, Ordering::SeqCst);
            Ok(())
        }

        async fn sync(&self) -> Result<(), Error> {
            if self.fail_sync.load(Ordering::SeqCst) {
                return Err(Error::WriteFailed);
            }
            self.inner.sync().await
        }

        async fn start_sync(&self) -> Handle<()> {
            Handle::ready(self.sync().await)
        }
    }

    /// Storage over the deterministic context that hands back the handle it
    /// already opened, so unsynced bytes stay visible across opens.
    struct VisibleStorage {
        inner: deterministic::Context,
        open: std::sync::Mutex<std::collections::BTreeMap<(String, Vec<u8>), (Visible<<deterministic::Context as Storage>::Blob>, BlobVersion)>>,
        fail_sync: Arc<AtomicBool>,
    }

    impl Storage for VisibleStorage {
        type Blob = Visible<<deterministic::Context as Storage>::Blob>;

        async fn open_versioned(&self, partition: &str, name: &[u8], versions: RangeInclusive<BlobVersion>) -> Result<(Self::Blob, u64, BlobVersion), Error> {
            let key = (partition.to_string(), name.to_vec());
            if let Some((blob, version)) = self.open.lock().unwrap().get(&key) {
                return Ok((blob.clone(), blob.len.load(Ordering::SeqCst), *version));
            }
            let (inner, len, version) = self.inner.open_versioned(partition, name, versions).await?;
            let blob = Visible { inner, len: Arc::new(std::sync::atomic::AtomicU64::new(len)), fail_sync: self.fail_sync.clone() };
            self.open.lock().unwrap().insert(key, (blob.clone(), version));
            Ok((blob, len, version))
        }

        async fn remove(&self, partition: &str, name: Option<&[u8]>) -> Result<(), Error> {
            self.inner.remove(partition, name).await
        }

        async fn scan(&self, partition: &str) -> Result<Vec<Vec<u8>>, Error> {
            self.inner.scan(partition).await
        }
    }

    /// A key backend that cannot tell a failed tag from a device fault (as
    /// SoftHSM2 reports both as CKR_GENERAL_ERROR) and answers
    /// `RecoveryRequired` for a valid record while `ambiguous` is set.
    struct Ambiguous(AtRestKey, AtomicBool);
    impl oic_at_rest::KeyProtection for Ambiguous {
        fn describe(&self) -> String {
            "test:ambiguous".into()
        }
        fn seal(&self, aad: &[u8], plaintext: &[u8]) -> OicResult<Vec<u8>> {
            oic_at_rest::KeyProtection::seal(&self.0, aad, plaintext)
        }
        fn open(&self, aad: &[u8], sealed: &[u8]) -> OicResult<zeroize::Zeroizing<Vec<u8>>> {
            if self.1.load(Ordering::SeqCst) {
                return Err(OicError::new(ErrorCode::RecoveryRequired, "general error"));
            }
            oic_at_rest::KeyProtection::open(&self.0, aad, sealed)
        }
    }

    /// CodeRabbit review on PR #105: a complete record that the key backend
    /// reports as not opening (an ambiguous PKCS#11 failure) fails the read;
    /// it never reads as an absent slot, which would return the chunk's
    /// older version from the other slot.
    #[test]
    fn a_complete_record_that_does_not_open_fails_the_read_instead_of_reading_an_older_version() {
        deterministic::Runner::default().start(|context| async move {
            let backend = Arc::new(Ambiguous(AtRestKey::from_bytes([9; 32]), AtomicBool::new(false)));
            let sealed = sealed_context(&context, AtRestKey::protected(backend.clone())).await;
            let (blob, _) = sealed.open("p", b"a").await.unwrap();
            blob.write_at(0, b"older".to_vec(), WriteOptions::SYNC).await.unwrap();
            blob.write_at(0, b"newer".to_vec(), WriteOptions::SYNC).await.unwrap();
            backend.1.store(true, Ordering::SeqCst);
            assert!(matches!(blob.read_at(0, 5, ReadOptions::default()).await.err().unwrap(), Error::ReadFailed));
            drop(blob);
            assert!(matches!(sealed.open("p", b"a").await.err().unwrap(), Error::ReadFailed));
            backend.1.store(false, Ordering::SeqCst);
            assert_eq!(read(&sealed.open("p", b"a").await.unwrap().0, 0, 5).await, b"newer");
        });
    }

    /// CodeRabbit review on PR #105: a key backend failure while reading a
    /// complete admission marker, including one reported as
    /// `RecoveryRequired` (an ambiguous PKCS#11 decrypt failure), refuses
    /// admission and never rewrites the marker, even with no data beside it.
    /// Only a marker that does not match its hash (a torn creation) is
    /// written again.
    #[test]
    fn admission_never_rewrites_a_complete_marker_that_does_not_open() {
        deterministic::Runner::default().start(|context| async move {
            let flaky = Arc::new(Flaky(AtRestKey::from_bytes([9; 32]), AtomicBool::new(false)));
            let ambiguous = Arc::new(Ambiguous(AtRestKey::from_bytes([9; 32]), AtomicBool::new(false)));
            let epoch = commonware_consensus::types::Epoch::zero();
            admit(&context, &AtRestKey::protected(flaky.clone()), "p", epoch).await.unwrap();
            let marker = raw(&context, "p-at-rest", MARKER).await;
            flaky.1.store(true, Ordering::SeqCst);
            ambiguous.1.store(true, Ordering::SeqCst);
            for key in [AtRestKey::protected(flaky.clone()), AtRestKey::protected(ambiguous.clone()), AtRestKey::from_bytes([8; 32])] {
                assert!(admit(&context, &key, "p", epoch).await.is_err());
                assert_eq!(raw(&context, "p-at-rest", MARKER).await, marker, "the marker was rewritten");
            }
            flaky.1.store(false, Ordering::SeqCst);
            admit(&context, &AtRestKey::protected(flaky.clone()), "p", epoch).await.unwrap();

            // A torn marker beside empty partitions is written again.
            raw_write(&context, "p-at-rest", MARKER, marker[..10].to_vec()).await;
            admit(&context, &AtRestKey::protected(flaky), "p", epoch).await.unwrap();
            assert_eq!(raw(&context, "p-at-rest", MARKER).await.len(), marker.len());
        });
    }

    /// CodeRabbit follow-up on PR #105: a partition marker whose write
    /// became readable but whose sync failed must be synced before a retry
    /// lets it grant repair. Otherwise a crash after the partition's first
    /// blob loses the marker, and a torn first header there is refused.
    #[test]
    fn a_readable_but_unsynced_partition_marker_is_synced_before_it_grants_repair() {
        let key = AtRestKey::from_bytes([9; 32]);
        let first = key.clone();
        let (_, checkpoint) = deterministic::Runner::default().start_and_recover(|context| async move {
            let admission = admit(&context, &first, "p", commonware_consensus::types::Epoch::zero()).await.unwrap();
            let fail_sync = Arc::new(AtomicBool::new(true));
            let storage = VisibleStorage { inner: context.child("visible"), open: Default::default(), fail_sync: fail_sync.clone() };
            let sealed = SealedContext::new(storage, &admission);
            assert!(sealed.open("p-x", b"first").await.is_err(), "the marker sync fails");
            fail_sync.store(false, Ordering::SeqCst);
            drop(sealed.open("p-x", b"first").await.unwrap());
            drop(sealed);
            // The crash interrupts a rewrite of the first header.
            let mut torn = BLOB_HEADER.to_vec();
            torn[..8].fill(0);
            raw_write(&context, "p-x", b"first", torn).await;
        });
        deterministic::Runner::from(checkpoint).start(|context| async move {
            let sealed = sealed_context(&context, key).await;
            assert_eq!(sealed.open("p-x", b"first").await.unwrap().1, 0, "the marker survived the crash");
        });
    }

    /// An admission marker whose write became readable but whose sync
    /// failed is synced when a retried `admit` finds it valid. Otherwise
    /// data written after admission can outlive the marker in a crash, and
    /// the next start refuses that storage as written before sealing.
    #[test]
    fn a_readable_but_unsynced_admission_marker_is_synced_before_admission() {
        let key = AtRestKey::from_bytes([9; 32]);
        let first = key.clone();
        let epoch = commonware_consensus::types::Epoch::zero();
        let (_, checkpoint) = deterministic::Runner::default().start_and_recover(|context| async move {
            let fail_sync = Arc::new(AtomicBool::new(true));
            let storage = VisibleStorage { inner: context.child("visible"), open: Default::default(), fail_sync: fail_sync.clone() };
            assert!(admit(&storage, &first, "p", epoch).await.is_err(), "the marker sync fails");
            fail_sync.store(false, Ordering::SeqCst);
            admit(&storage, &first, "p", epoch).await.unwrap();
            drop(storage);
            // Data written and synced after admission; then a crash.
            raw_write(&context, "p-blocks-values", b"block", vec![7; 32]).await;
        });
        deterministic::Runner::from(checkpoint).start(|context| async move {
            admit(&context, &key, "p", epoch).await.expect("the admission marker survived the crash");
        });
    }

    /// Opening a sealed blob syncs a version a previous process wrote but
    /// did not sync, and that this process reads, before a rewrite targets
    /// the slot holding the version before it. Otherwise a crash that tears
    /// that rewrite loses both versions.
    #[test]
    fn reopening_a_blob_makes_a_readable_unsynced_version_durable_before_a_rewrite() {
        let key = AtRestKey::from_bytes([9; 32]);
        let first = key.clone();
        let (_, checkpoint) = deterministic::Runner::default().start_and_recover(|context| async move {
            let admission = admit(&context, &first, "p", commonware_consensus::types::Epoch::zero()).await.unwrap();
            let storage = VisibleStorage { inner: context.child("visible"), open: Default::default(), fail_sync: Arc::new(AtomicBool::new(false)) };
            let sealed = SealedContext::new(storage, &admission);
            // A previous process: version 1 synced (slot 0), version 2 not (slot 1).
            let (blob, _) = sealed.open("p", b"r").await.unwrap();
            blob.write_at(0, b"first  version".to_vec(), WriteOptions::SYNC).await.unwrap();
            blob.write_at(0, b"second version".to_vec(), WriteOptions::default()).await.unwrap();
            drop(blob);
            // This process reads version 2 and rewrites the chunk into slot 0.
            let (blob, len) = sealed.open("p", b"r").await.unwrap();
            assert_eq!(len, 14);
            assert_eq!(read(&blob, 0, 14).await, b"second version");
            blob.write_at(0, b"third  version".to_vec(), WriteOptions::default()).await.unwrap();
            drop(blob);
            drop(sealed);
            // The crash tears that rewrite of slot 0.
            let (inner, _) = context.open("p", b"r").await.unwrap();
            inner.write_at(HEADER + 30, vec![0x5A; 40], WriteOptions::SYNC).await.unwrap();
        });
        deterministic::Runner::from(checkpoint).start(|context| async move {
            let sealed = sealed_context(&context, key).await;
            let (blob, len) = sealed.open("p", b"r").await.unwrap();
            assert_eq!(len, 14, "the chunk was lost");
            assert_eq!(read(&blob, 0, 14).await, b"second version");
        });
    }

    /// A blob one of whose writes lands only its first half and then fails,
    /// as a device error or crash mid-write can leave it.
    #[derive(Clone)]
    struct Tearing<B> {
        inner: B,
        /// When `n` > 0, the `n`th next write is torn.
        armed: Arc<AtomicUsize>,
    }

    impl<B: commonware_runtime::Blob> commonware_runtime::Blob for Tearing<B> {
        async fn read_at_buf(&self, offset: u64, len: usize, bufs: impl Into<IoBufsMut> + Send, options: ReadOptions) -> Result<IoBufsMut, Error> {
            self.inner.read_at_buf(offset, len, bufs, options).await
        }

        async fn read_at(&self, offset: u64, len: usize, options: ReadOptions) -> Result<IoBufsMut, Error> {
            self.inner.read_at(offset, len, options).await
        }

        async fn write_at(&self, offset: u64, bufs: impl Into<IoBufs> + Send, options: WriteOptions) -> Result<(), Error> {
            let bytes = bufs.into().coalesce().as_ref().to_vec();
            if self.armed.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1)) == Ok(1) {
                self.inner.write_at(offset, bytes[..bytes.len() / 2].to_vec(), options).await?;
                return Err(Error::WriteFailed);
            }
            self.inner.write_at(offset, bytes, options).await
        }

        async fn resize(&self, len: u64) -> Result<(), Error> {
            self.inner.resize(len).await
        }

        async fn sync(&self) -> Result<(), Error> {
            self.inner.sync().await
        }

        async fn start_sync(&self) -> Handle<()> {
            self.inner.start_sync().await
        }
    }

    /// CodeRabbit follow-up on PR #105: a rewrite of a chunk written since
    /// the last sync that fails partway, from `write_at` or from the tail
    /// rewrite of a shrink after the blob was truncated, leaves the handle
    /// reading every byte it reports, and a reopen reads a prefix of what
    /// was written. (Rewriting the unsynced slot in place lost the chunk.)
    /// A resize after a failed append also removes the chunks that landed.
    #[test]
    fn a_failed_rewrite_of_an_unsynced_chunk_keeps_its_bytes() {
        deterministic::Runner::default().start(|context| async move {
            let key = AtRestKey::from_bytes([9; 32]);
            let sealed = sealed_context(&context, key.clone()).await;
            drop(sealed.open("p", b"t").await.unwrap());
            drop(sealed.open("p", b"u").await.unwrap());
            let armed = Arc::new(AtomicUsize::new(0));
            async fn open(context: &deterministic::Context, key: &AtRestKey, name: &[u8], armed: Arc<AtomicUsize>) -> SealedBlob<Tearing<<deterministic::Context as Storage>::Blob>> {
                let (inner, physical) = context.open("p", name).await.unwrap();
                SealedBlob::open(Tearing { inner, armed }, physical, key.clone(), "p", name, true).await.unwrap()
            }
            let blob = open(&context, &key, b"t", armed.clone()).await;
            let pattern: Vec<u8> = (0..CHUNK + 100).map(|i| (i % 251) as u8 + 1).collect();

            // write_at: the first version of chunk 0 is unsynced; its rewrite tears.
            blob.write_at(0, pattern.clone(), WriteOptions::default()).await.unwrap();
            armed.store(1, Ordering::SeqCst);
            assert!(blob.write_at(10, vec![0xEE; 20], WriteOptions::default()).await.is_err());
            assert_eq!(read(&blob, 0, pattern.len()).await, pattern);

            // Shrink: the blob is truncated to one pair, then the tail rewrite tears.
            blob.write_at(0, pattern.clone(), WriteOptions::default()).await.unwrap();
            armed.store(1, Ordering::SeqCst);
            assert!(blob.resize(50).await.is_err());
            assert_eq!(read(&blob, 0, 50).await, pattern[..50]);
            blob.resize(50).await.unwrap();
            blob.sync().await.unwrap();
            assert_eq!(read(&blob, 0, 50).await, pattern[..50]);
            drop(blob);
            let blob = open(&context, &key, b"t", armed.clone()).await;
            assert_eq!(blob.state.lock().await.logical, 50);
            assert_eq!(read(&blob, 0, 50).await, pattern[..50]);

            // Codex review: an append to an empty blob whose first chunk lands
            // and whose second fails reports nothing; resizing to that length
            // removes the landed chunk, so a reopen does not bring it back.
            let blob = open(&context, &key, b"u", armed.clone()).await;
            armed.store(2, Ordering::SeqCst);
            assert!(blob.write_at(0, pattern.clone(), WriteOptions::default()).await.is_err());
            blob.resize(0).await.unwrap();
            blob.sync().await.unwrap();
            drop(blob);
            let blob = open(&context, &key, b"u", armed).await;
            assert_eq!(blob.state.lock().await.logical, 0);
        });
    }

    /// Codex review on PR #105: bytes a failed extension left past the
    /// recorded end (here a complete authenticated slot of an incomplete
    /// pair), in this handle or found at open after a crash, are cut off
    /// before the blob grows, so a grown blob reads zeros there.
    #[test]
    fn a_failed_extension_never_becomes_readable_when_the_blob_grows() {
        deterministic::Runner::default().start(|context| async move {
            let key = AtRestKey::from_bytes([9; 32]);
            let sealed = sealed_context(&context, key.clone()).await;
            let secret = vec![0x42u8; 64];

            // In one handle: the first pair's write lands only slot 0.
            drop(sealed.open("p", b"v").await.unwrap());
            let (inner, physical) = context.open("p", b"v").await.unwrap();
            let armed = Arc::new(AtomicUsize::new(1));
            let blob = SealedBlob::open(Tearing { inner, armed }, physical, key.clone(), "p", b"v", true).await.unwrap();
            assert!(blob.write_at(0, secret.clone(), WriteOptions::default()).await.is_err());
            blob.resize(0).await.unwrap();
            blob.resize(2 * CHUNK as u64).await.unwrap();
            assert_eq!(read(&blob, 0, 2 * CHUNK).await, vec![0; 2 * CHUNK], "a discarded chunk became readable");

            // At open: a crash left slot 0 of an incomplete first pair.
            let (blob, _) = sealed.open("p", b"w").await.unwrap();
            blob.write_at(0, secret.clone(), WriteOptions::SYNC).await.unwrap();
            drop(blob);
            let (inner, _) = context.open("p", b"w").await.unwrap();
            inner.resize(HEADER + SLOT as u64).await.unwrap();
            inner.sync().await.unwrap();
            drop(inner);
            let (blob, len) = sealed.open("p", b"w").await.unwrap();
            assert_eq!(len, 0);
            blob.resize(2 * CHUNK as u64).await.unwrap();
            assert_eq!(read(&blob, 0, 2 * CHUNK).await, vec![0; 2 * CHUNK], "a discarded chunk became readable");
        });
    }

    /// Codex review on PR #105: an append to an empty blob whose first chunk
    /// lands and whose second fails leaves that chunk authenticated past the
    /// reported length. A later write, sync or growing resize cuts it off
    /// first, so the failed append's bytes never become readable and a
    /// reopen reports the length the handle reported (a one-byte write used
    /// to keep the chunk's 4096 stored bytes, and a reopen reported them).
    #[test]
    fn a_failed_append_never_outlives_a_later_write_sync_or_resize() {
        deterministic::Runner::default().start(|context| async move {
            let key = AtRestKey::from_bytes([9; 32]);
            let sealed = sealed_context(&context, key.clone()).await;
            let pattern: Vec<u8> = (0..CHUNK + 100).map(|i| (i % 251) as u8 + 1).collect();
            let armed = Arc::new(AtomicUsize::new(0));
            async fn failed_append(context: &deterministic::Context, sealed: &SealedContext<deterministic::Context>, key: &AtRestKey, name: &[u8], armed: &Arc<AtomicUsize>, pattern: &[u8]) -> SealedBlob<Tearing<<deterministic::Context as Storage>::Blob>> {
                drop(sealed.open("p", name).await.unwrap());
                let (inner, physical) = context.open("p", name).await.unwrap();
                let blob = SealedBlob::open(Tearing { inner, armed: armed.clone() }, physical, key.clone(), "p", name, true).await.unwrap();
                armed.store(2, Ordering::SeqCst);
                assert!(blob.write_at(0, pattern.to_vec(), WriteOptions::default()).await.is_err());
                assert_eq!(blob.state.lock().await.logical, 0);
                blob
            }

            // A one-byte write at offset 0.
            let blob = failed_append(&context, &sealed, &key, b"x", &armed, &pattern).await;
            blob.write_at(0, vec![7], WriteOptions::SYNC).await.unwrap();
            assert_eq!(read(&blob, 0, 1).await, [7]);
            drop(blob);
            let (blob, len) = sealed.open("p", b"x").await.unwrap();
            assert_eq!(len, 1);
            assert_eq!(read(&blob, 0, 1).await, [7]);

            // A write past the failed append's first chunk.
            let blob = failed_append(&context, &sealed, &key, b"y", &armed, &pattern).await;
            blob.write_at(CHUNK as u64 + 50, vec![8], WriteOptions::SYNC).await.unwrap();
            drop(blob);
            let (blob, len) = sealed.open("p", b"y").await.unwrap();
            assert_eq!(len, CHUNK as u64 + 51);
            let mut expected = vec![0; CHUNK + 50];
            expected.push(8);
            assert_eq!(read(&blob, 0, CHUNK + 51).await, expected, "the failed append became readable");

            // A sync alone.
            let blob = failed_append(&context, &sealed, &key, b"z", &armed, &pattern).await;
            blob.sync().await.unwrap();
            drop(blob);
            assert_eq!(sealed.open("p", b"z").await.unwrap().1, 0);

            // A resize that grows.
            let blob = failed_append(&context, &sealed, &key, b"q", &armed, &pattern).await;
            blob.resize(2 * CHUNK as u64).await.unwrap();
            assert_eq!(read(&blob, 0, 2 * CHUNK).await, vec![0; 2 * CHUNK], "the failed append became readable");
        });
    }

    /// Codex review on PR #105: a shrink that cuts whole pairs and then
    /// fails to rewrite the new last chunk reports the shorter length while
    /// that chunk still holds its longer data. A later growing resize reads
    /// zeros past the shorter length, here and after a reopen (bytes 3000
    /// to 4095 used to come back).
    #[test]
    fn a_failed_shrink_never_brings_back_the_cut_bytes() {
        deterministic::Runner::default().start(|context| async move {
            let key = AtRestKey::from_bytes([9; 32]);
            let sealed = sealed_context(&context, key.clone()).await;
            drop(sealed.open("p", b"s").await.unwrap());
            let (inner, physical) = context.open("p", b"s").await.unwrap();
            let armed = Arc::new(AtomicUsize::new(0));
            let blob = SealedBlob::open(Tearing { inner, armed: armed.clone() }, physical, key.clone(), "p", b"s", true).await.unwrap();
            let pattern: Vec<u8> = (0..CHUNK + 100).map(|i| (i % 251) as u8 + 1).collect();
            blob.write_at(0, pattern.clone(), WriteOptions::SYNC).await.unwrap();
            armed.store(1, Ordering::SeqCst);
            assert!(blob.resize(3000).await.is_err());
            assert_eq!(blob.state.lock().await.logical, 3000);
            blob.resize(CHUNK as u64 + 100).await.unwrap();
            let mut expected = pattern[..3000].to_vec();
            expected.resize(CHUNK + 100, 0);
            assert_eq!(read(&blob, 0, CHUNK + 100).await, expected, "cut bytes came back");
            blob.sync().await.unwrap();
            drop(blob);
            let (blob, len) = sealed.open("p", b"s").await.unwrap();
            assert_eq!(len, CHUNK as u64 + 100);
            assert_eq!(read(&blob, 0, CHUNK + 100).await, expected, "cut bytes came back after a reopen");
        });
    }

    /// CodeRabbit review on PR #105: a write or resize whose sealed layout
    /// has no representable physical offset is refused with
    /// `OffsetOverflow` before the blob changes (it used to overflow
    /// `index * PAIR`). Sparse writes below the limit still work.
    #[test]
    fn offsets_past_the_sealed_layout_are_refused_without_touching_the_blob() {
        deterministic::Runner::default().start(|context| async move {
            let sealed = sealed_context(&context, AtRestKey::from_bytes([9; 32])).await;
            let (blob, _) = sealed.open("p", b"o").await.unwrap();
            blob.write_at(3, b"abc".to_vec(), WriteOptions::SYNC).await.unwrap();
            let before = raw(&context, "p", b"o").await;
            for offset in [1u64 << 63, MAX_LOGICAL, u64::MAX - 1] {
                assert!(matches!(blob.write_at(offset, vec![1u8], WriteOptions::SYNC).await.err().unwrap(), Error::OffsetOverflow), "{offset}");
            }
            assert!(matches!(blob.resize(1 << 63).await.err().unwrap(), Error::OffsetOverflow));
            assert!(matches!(blob.resize(MAX_LOGICAL + 1).await.err().unwrap(), Error::OffsetOverflow));
            blob.sync().await.unwrap();
            assert_eq!(raw(&context, "p", b"o").await, before);
            assert_eq!(read(&blob, 0, 6).await, b"\0\0\0abc");
            blob.write_at(5 * CHUNK as u64 + 1, b"sparse".to_vec(), WriteOptions::SYNC).await.unwrap();
            assert_eq!(read(&blob, 5 * CHUNK as u64 + 1, 6).await, b"sparse");
        });
    }

    /// CodeRabbit review on PR #105: `read_at_buf` returns the caller's own
    /// buffers with their chunk layout, as Commonware's `Blob` contract and
    /// its runtime tests require, including when `len` fills only the
    /// first of several initialized chunks.
    #[test]
    fn read_at_buf_fills_the_callers_buffers_in_place() {
        use commonware_runtime::{Buf as _, IoBufMut};
        deterministic::Runner::default().start(|context| async move {
            let sealed = sealed_context(&context, AtRestKey::from_bytes([9; 32])).await;
            let (blob, _) = sealed.open("p", b"v").await.unwrap();
            blob.write_at(0, b"hello world".to_vec(), WriteOptions::SYNC).await.unwrap();

            let (a, b) = (IoBufMut::zeroed(4), IoBufMut::zeroed(7));
            let (pa, pb) = (a.as_ref().as_ptr(), b.as_ref().as_ptr());
            let mut out = blob.read_at_buf(0, 11, IoBufsMut::from(vec![a, b]), ReadOptions::default()).await.unwrap();
            assert!(!out.is_single());
            assert_eq!((out.chunk().as_ptr(), out.chunk()), (pa, &b"hell"[..]));
            out.advance(4);
            assert_eq!((out.chunk().as_ptr(), out.chunk()), (pb, &b"o world"[..]));

            let (a, b) = (IoBufMut::zeroed(2), IoBufMut::zeroed(2));
            let pa = a.as_ref().as_ptr();
            let out = blob.read_at_buf(6, 2, IoBufsMut::from(vec![a, b]), ReadOptions::default()).await.unwrap();
            assert!(!out.is_single(), "the caller's layout is kept");
            assert_eq!((out.chunk().as_ptr(), out.remaining()), (pa, 2));
            assert_eq!(out.chunk(), b"wo");

            let (a, b) = (IoBufMut::with_capacity(3), IoBufMut::with_capacity(8));
            let pa = a.as_ref().as_ptr();
            let mut out = blob.read_at_buf(0, 11, IoBufsMut::from(vec![a, b]), ReadOptions::default()).await.unwrap();
            assert_eq!((out.chunk().as_ptr(), out.chunk()), (pa, &b"hel"[..]));
            out.advance(3);
            assert_eq!(out.chunk(), b"lo world");

            let single = IoBufMut::zeroed(5);
            let ps = single.as_ref().as_ptr();
            let out = blob.read_at_buf(6, 5, single, ReadOptions::default()).await.unwrap();
            assert_eq!((out.chunk().as_ptr(), out.chunk()), (ps, &b"world"[..]));
        });
    }

    /// CodeRabbit review on PR #105: a shrink whose key fails must not make
    /// bytes the handle still reports read as zeros. The new last chunk is
    /// read before the blob is truncated, so the failure changes nothing.
    #[test]
    fn a_failed_shrink_keeps_every_byte_the_handle_reports() {
        deterministic::Runner::default().start(|context| async move {
            let backend = Arc::new(Flaky(AtRestKey::from_bytes([9; 32]), AtomicBool::new(false)));
            let sealed = sealed_context(&context, AtRestKey::protected(backend.clone())).await;
            let (blob, _) = sealed.open("p", b"shrink").await.unwrap();
            let data: Vec<u8> = (0..3 * CHUNK).map(|i| (i % 251) as u8 + 1).collect();
            blob.write_at(0, data.clone(), WriteOptions::SYNC).await.unwrap();
            backend.1.store(true, Ordering::SeqCst);
            assert!(matches!(blob.resize(CHUNK as u64 + 7).await.err().unwrap(), Error::ReadFailed));
            backend.1.store(false, Ordering::SeqCst);
            assert_eq!(read(&blob, 2 * CHUNK as u64, CHUNK).await, data[2 * CHUNK..], "the third chunk survived the failed shrink");
            blob.resize(CHUNK as u64 + 7).await.unwrap();
            assert_eq!(read(&blob, 0, CHUNK + 7).await, data[..CHUNK + 7]);
            assert!(matches!(blob.read_at(0, CHUNK + 8, ReadOptions::default()).await.err().unwrap(), Error::BlobInsufficientLength));
        });
    }

    /// CodeRabbit review on PR #105: admission must find D2 data in the
    /// marshal block caches too. Marshal opens epoch 0's caches at start
    /// when it has no saved epoch range, and the runtime's pinned epoch is
    /// where it writes, so a legacy blob restored into either is refused and
    /// no marker is written.
    #[test]
    fn admission_refuses_legacy_marshal_cache_blobs_and_writes_no_marker() {
        use commonware_consensus::types::Epoch;
        deterministic::Runner::default().start(|context| async move {
            let key = AtRestKey::from_bytes([9; 32]);
            for (prefix, partition) in [("a", "a-marshal-cache-cache-0-verified-value"), ("b", "b-marshal-cache-cache-3-notarized-key")] {
                let (inner, _) = context.open(partition, b"0").await.unwrap();
                inner.write_at(0, b"plaintext block".to_vec(), WriteOptions::SYNC).await.unwrap();
                drop(inner);
                let refused = admit(&context, &key, prefix, Epoch::new(3)).await.err().expect("legacy cache admitted");
                assert_eq!(refused.code, ErrorCode::RecoveryRequired, "{partition}");
                assert!(
                    matches!(context.scan(&format!("{prefix}-at-rest")).await, Err(Error::PartitionMissing(_))),
                    "a refused admission created {prefix}-at-rest"
                );
            }
        });
    }
}
