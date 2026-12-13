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
//! `u32 LE length || oic_at_rest::seal(key, purpose, index || version || len || data) || zeros`,
//! where `purpose` names the partition and blob, so a chunk cannot be moved
//! to another blob or position without failing authentication. A rewrite
//! goes to the slot not holding the current version, with the version plus
//! one, so a torn write damages only the slot it was writing and the
//! previously written bytes of that chunk survive (Commonware's `Blob`
//! durability contract). Reads use the authenticated slot with the higher
//! version; a chunk with no authenticated slot reads as zeros, which is what
//! an unsynced extension leaves behind, and the logical length ends at the
//! last authenticated chunk. Nothing ever returns bytes that did not
//! authenticate under the key. Storage costs about twice the logical size.
//!
//! A [`SealedContext`] cannot tell a wrong key from chunks that were never
//! written (both fail authentication), so [`admit`] runs before any sealed
//! blob is opened. It keeps a sealed marker
//! in `<partition>-at-rest` and refuses (`RecoveryRequired`) storage written
//! before sealing or under another key, instead of letting marshal fail on
//! an unreadable blob.
//!
//! Not audited; never use with real funds.

use commonware_runtime::{
    Blob as _, BlobVersion, BufferPool, BufferPooler, Clock, Error, Handle, IoBufs, IoBufsMut,
    Metrics, Name, ReadOptions, Spawner, Storage, Supervisor, WriteOptions, signal::Signal,
    telemetry::metrics::{Metric, Registered},
};
use oic_at_rest::AtRestKey;
use oic_domain_types::{ErrorCode, OicError, OicResult};
use rand_core_commonware::{TryCryptoRng, TryRng};
use std::{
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
pub const SLOT: usize = 4 + RECORD_HEADER + CHUNK + SEAL_BUDGET;
const PAIR: u64 = 2 * SLOT as u64;
const HEADER: u64 = BLOB_HEADER.len() as u64;
const MARKER_PURPOSE: &str = "OIC/AT_REST/d2-storage-marker/v1";
const MARKER: &[u8] = b"marker";

/// A runtime context whose [`Storage`] seals every blob under an at-rest key;
/// see the module docs. Children and spawned tasks keep the sealing.
#[derive(Clone)]
pub struct SealedContext<E> {
    inner: E,
    key: AtRestKey,
}

impl<E> SealedContext<E> {
    /// Seal every blob that `inner`'s storage would hold under `key`.
    pub fn new(inner: E, key: AtRestKey) -> Self {
        Self { inner, key }
    }

    fn wrap(&self, inner: E) -> Self {
        Self { inner, key: self.key.clone() }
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
        Self { inner: self.inner.with_attribute(key, value), key: self.key }
    }
}

impl<E: Spawner> Spawner for SealedContext<E> {
    fn shared(self, blocking: bool) -> Self {
        Self { inner: self.inner.shared(blocking), key: self.key }
    }

    fn dedicated(self) -> Self {
        Self { inner: self.inner.dedicated(), key: self.key }
    }

    fn spawn<F, Fut, T>(self, f: F) -> Handle<T>
    where
        F: FnOnce(Self) -> Fut + Send + 'static,
        Fut: Future<Output = T> + Send + 'static,
        T: Send + 'static,
    {
        let key = self.key;
        self.inner.spawn(move |inner| f(Self { inner, key }))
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
    /// `BlobCorrupt` and never modified.
    async fn open_versioned(
        &self,
        partition: &str,
        name: &[u8],
        versions: RangeInclusive<BlobVersion>,
    ) -> Result<(Self::Blob, u64, BlobVersion), Error> {
        let (inner, physical, version) = self.inner.open_versioned(partition, name, versions).await?;
        let blob = SealedBlob::open(inner, physical, self.key.clone(), partition, name).await?;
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
    async fn open(inner: B, physical: u64, key: AtRestKey, partition: &str, name: &[u8]) -> Result<Self, Error> {
        let name = hex(name);
        let blob = Self {
            inner,
            key,
            purpose: format!("OIC/AT_REST/d2-storage/v1/{partition}/{name}").into(),
            partition: partition.into(),
            name: name.into(),
            state: Arc::new(tokio::sync::Mutex::new(State { logical: 0, physical })),
        };
        let present = blob.read_physical(0, physical.min(HEADER) as usize).await?;
        if physical < HEADER {
            // Creation writes the header with SYNC before returning, so a
            // shorter blob is a torn creation only if it is a header prefix.
            if present != BLOB_HEADER[..present.len()] {
                return Err(blob.corrupt("not a sealed blob (plaintext written before at-rest sealing?)"));
            }
            blob.inner.write_at(0, IoBufs::from(BLOB_HEADER.to_vec()), WriteOptions::SYNC).await?;
            blob.state.lock().await.physical = HEADER;
            return Ok(blob);
        }
        if present != BLOB_HEADER[..] {
            return Err(blob.corrupt("not a sealed blob (plaintext written before at-rest sealing?)"));
        }
        let mut state = blob.state.lock().await;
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
            let Some(chunk) = self.open_slot(index, slot, bytes) else { continue };
            if best.as_ref().is_none_or(|best| chunk.version > best.version) {
                best = Some(chunk);
            }
        }
        Ok(best)
    }

    fn open_slot(&self, index: u64, slot: u8, bytes: &[u8]) -> Option<Chunk> {
        let len = u32::from_le_bytes(bytes[..4].try_into().ok()?) as usize;
        if len == 0 || len > SLOT - 4 {
            return None;
        }
        let plain = oic_at_rest::open(&self.key, &self.purpose, &bytes[4..4 + len]).ok()?;
        if plain.len() < RECORD_HEADER || u64::from_le_bytes(plain[..8].try_into().ok()?) != index {
            return None;
        }
        let version = u64::from_le_bytes(plain[8..16].try_into().ok()?);
        let data_len = u32::from_le_bytes(plain[16..20].try_into().ok()?) as usize;
        if data_len > CHUNK || plain.len() != RECORD_HEADER + data_len {
            return None;
        }
        Some(Chunk { slot, version, data: plain[RECORD_HEADER..].to_vec() })
    }

    /// Seal `data` as the next version of chunk `index`, into the slot not
    /// holding `current`. A pair that does not exist yet is written whole.
    async fn write_chunk(&self, state: &mut State, index: u64, current: Option<&Chunk>, data: &[u8]) -> Result<(), Error> {
        let (slot, version) = match current {
            Some(chunk) => (1 - chunk.slot, chunk.version + 1),
            None => (0, 1),
        };
        let mut plain = Vec::with_capacity(RECORD_HEADER + data.len());
        plain.extend_from_slice(&index.to_le_bytes());
        plain.extend_from_slice(&version.to_le_bytes());
        plain.extend_from_slice(&(data.len() as u32).to_le_bytes());
        plain.extend_from_slice(data);
        let sealed = oic_at_rest::seal(&self.key, &self.purpose, &plain).map_err(|_| Error::WriteFailed)?;
        if sealed.len() > SLOT - 4 {
            return Err(self.corrupt("at-rest key output exceeds the sealed slot size"));
        }
        let mut bytes = Vec::with_capacity(SLOT);
        bytes.extend_from_slice(&(sealed.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&sealed);
        bytes.resize(SLOT, 0);
        let start = HEADER + index * PAIR;
        if start + PAIR > state.physical {
            let mut whole = vec![0u8; PAIR as usize];
            whole[slot as usize * SLOT..(slot as usize + 1) * SLOT].copy_from_slice(&bytes);
            self.inner.write_at(start, IoBufs::from(whole), WriteOptions::default()).await?;
            state.physical = start + PAIR;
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

    async fn read_at_buf(
        &self,
        offset: u64,
        len: usize,
        bufs: impl Into<IoBufsMut> + Send,
        _options: ReadOptions,
    ) -> Result<IoBufsMut, Error> {
        use bytes::BufMut as _;
        let plain = self.read_plain(offset, len).await?;
        // Fill the caller's buffers from their start when they can hold
        // `len` bytes; otherwise return the bytes in a fresh buffer.
        let bufs = match bufs.into().try_into_single() {
            Ok(mut single) if single.capacity() >= len => {
                // SAFETY: length zero needs no initialized bytes; put_slice
                // then initializes exactly the bytes it exposes.
                unsafe { single.set_len(0) };
                single.put_slice(&plain);
                return Ok(IoBufsMut::from(single));
            }
            Ok(single) => IoBufsMut::from(single),
            Err(many) => many,
        };
        if bufs.is_empty() && bufs.capacity() >= len {
            let mut bufs = bufs;
            bufs.put_slice(&plain);
            return Ok(bufs);
        }
        Ok(IoBufsMut::from(plain))
    }

    async fn write_at(&self, offset: u64, bufs: impl Into<IoBufs> + Send, options: WriteOptions) -> Result<(), Error> {
        let buf = bufs.into().coalesce();
        let data = buf.as_ref();
        if data.is_empty() {
            return Ok(());
        }
        let mut state = self.state.lock().await;
        let end = offset.checked_add(data.len() as u64).ok_or(Error::OffsetOverflow)?;
        let mut position = offset;
        while position < end {
            let index = position / CHUNK as u64;
            let chunk_start = index * CHUNK as u64;
            let take_end = end.min(chunk_start + CHUNK as u64);
            let current = self.read_chunk(&state, index).await?;
            let mut content = current.as_ref().map(|chunk| chunk.data.clone()).unwrap_or_default();
            let from = (position - chunk_start) as usize;
            let to = (take_end - chunk_start) as usize;
            if content.len() < to {
                content.resize(to, 0);
            }
            content[from..to].copy_from_slice(&data[(position - offset) as usize..(take_end - offset) as usize]);
            self.write_chunk(&mut state, index, current.as_ref(), &content).await?;
            position = take_end;
        }
        state.logical = state.logical.max(end);
        drop(state);
        if options.contains(WriteOptions::SYNC) {
            self.inner.sync().await?;
        }
        Ok(())
    }

    /// Shrinking drops whole pairs first and then rewrites the new last
    /// chunk; growing extends with zero pairs first and then writes the new
    /// last chunk. A crash between the two steps leaves a prefix of the old
    /// content, never bytes that were not written.
    async fn resize(&self, len: u64) -> Result<(), Error> {
        let mut state = self.state.lock().await;
        if len == state.logical {
            return Ok(());
        }
        let chunks = len.div_ceil(CHUNK as u64);
        if len < state.logical {
            let physical = HEADER + chunks * PAIR;
            if state.physical > physical {
                self.inner.resize(physical).await?;
                state.physical = physical;
            }
        } else {
            let physical = HEADER + chunks * PAIR;
            if state.physical < physical {
                self.inner.resize(physical).await?;
                state.physical = physical;
            }
        }
        if chunks > 0 {
            let index = chunks - 1;
            let needed = (len - index * CHUNK as u64) as usize;
            let current = self.read_chunk(&state, index).await?;
            if current.as_ref().map(|chunk| chunk.data.len()) != Some(needed) {
                let mut content = current.as_ref().map(|chunk| chunk.data.clone()).unwrap_or_default();
                content.resize(needed, 0);
                self.write_chunk(&mut state, index, current.as_ref(), &content).await?;
            }
        }
        state.logical = len;
        Ok(())
    }

    async fn sync(&self) -> Result<(), Error> {
        self.inner.sync().await
    }

    async fn start_sync(&self) -> Handle<()> {
        self.inner.start_sync().await
    }
}

/// Admit `partition`'s D2 storage for sealing under `key` before any sealed
/// blob is opened. Fresh storage gets a sealed marker in
/// `<partition>-at-rest`. Refuses with `RecoveryRequired` when the marker
/// was sealed under another key, or when D2 data exists without a marker:
/// that storage was written before marshal partitions were sealed, so its
/// block archives hold Class C plaintext. Refusal modifies nothing. See
/// `d2_storage_is_sealed_at_rest_and_refuses_plaintext_and_foreign_keys`
/// in `tests/runtime.rs`.
pub async fn admit<E: Storage>(context: &E, key: &AtRestKey, partition: &str) -> OicResult<()> {
    let marker_partition = format!("{partition}-at-rest");
    let has_marker = names(context, &marker_partition).await?.iter().any(|name| name == MARKER);
    let mut data = false;
    for suffix in ["", "-blocks-metadata", "-blocks-table", "-blocks-keys", "-blocks-values", "-blocks-ordinal", "-marshal-application-metadata", "-marshal-cache-metadata"] {
        data |= !names(context, &format!("{partition}{suffix}")).await?.is_empty();
    }
    if has_marker {
        let (blob, len) = context.open(&marker_partition, MARKER).await.map_err(unavailable)?;
        let bytes = if len == 0 { Vec::new() } else { blob.read_at(0, len as usize, ReadOptions::default()).await.map_err(unavailable)?.coalesce().as_ref().to_vec() };
        if oic_at_rest::open(key, MARKER_PURPOSE, &bytes).is_ok_and(|content| content.as_slice() == partition.as_bytes()) {
            return Ok(());
        }
        if data {
            return Err(OicError::new(ErrorCode::RecoveryRequired, format!("D2 storage {partition} is sealed under a different at-rest key")));
        }
        // The marker is written before any data, so an unreadable marker
        // beside empty partitions is a torn creation: write it again.
    } else if data {
        return Err(OicError::new(
            ErrorCode::RecoveryRequired,
            format!(
                "D2 storage {partition} was written before its block archives were sealed at rest and holds Class C plaintext; \
                 it cannot be opened sealed. Move it aside and provision this node's D2 storage again"
            ),
        ));
    }
    let sealed = oic_at_rest::seal(key, MARKER_PURPOSE, partition.as_bytes())?;
    let (blob, _) = context.open(&marker_partition, MARKER).await.map_err(unavailable)?;
    blob.resize(0).await.map_err(unavailable)?;
    blob.write_at(0, IoBufs::from(sealed), WriteOptions::SYNC).await.map_err(unavailable)?;
    blob.sync().await.map_err(unavailable)
}

async fn names<E: Storage>(context: &E, partition: &str) -> OicResult<Vec<Vec<u8>>> {
    match context.scan(partition).await {
        Ok(names) => Ok(names),
        Err(Error::PartitionMissing(_)) => Ok(Vec::new()),
        Err(error) => Err(unavailable(error)),
    }
}

fn unavailable(error: impl std::fmt::Display) -> OicError {
    OicError::new(ErrorCode::AuthorityUnavailable, format!("D2 storage: {error}"))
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
            let sealed = SealedContext::new(context.child("sealed"), key.clone());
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

            // Another blob name cannot open these chunks (purpose binding).
            let (inner, _) = context.open("p", b"moved").await.unwrap();
            inner.write_at(0, disk.clone(), WriteOptions::SYNC).await.unwrap();
            drop(inner);
            assert_eq!(sealed.open("p", b"moved").await.unwrap().1, 0, "moved chunks do not authenticate");
        });
    }

    #[test]
    fn plaintext_blobs_are_refused_and_left_untouched() {
        deterministic::Runner::default().start(|context| async move {
            let (inner, _) = context.open("p", b"legacy").await.unwrap();
            inner.write_at(0, b"plaintext block bytes".to_vec(), WriteOptions::SYNC).await.unwrap();
            drop(inner);
            let sealed = SealedContext::new(context.child("sealed"), AtRestKey::from_bytes([9; 32]));
            assert!(matches!(sealed.open("p", b"legacy").await.err().unwrap(), Error::BlobCorrupt(..)));
            assert_eq!(raw(&context, "p", b"legacy").await, b"plaintext block bytes");
        });
    }

    #[test]
    fn resize_truncates_and_extends_with_zeros() {
        deterministic::Runner::default().start(|context| async move {
            let sealed = SealedContext::new(context.child("sealed"), AtRestKey::from_bytes([9; 32]));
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
}
