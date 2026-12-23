//! # Finalized-state binding of the isolated signer (uvm O05, #2148)
//!
//! **Not audited; never use with real funds.**
//!
//! The node reads every record that authorizes one co-sign at one
//! authenticated finalized cut and sends the signer sidecar a [`Binding`].
//! The sidecar checks the binding with this module before a
//! [`crate::CosignValidator`] writes to its ledger, and again before every
//! round:
//!
//! * [`Binding::encode`] and [`Binding::decode`] are the canonical wire form
//!   at [`BINDING_VERSION`]. Every field is mandatory: digests carry an exact
//!   length, ids and the proof are bounded, and unknown versions and
//!   trailing bytes are refused. [`check_frame_len`] bounds the socket frame.
//! * [`CutVerifier`] authenticates the cut and the owner's signed order it
//!   holds. [`crate::finalized_cut::Release0Cut`] is the production
//!   verifier: an ECDSA V2 gateway certificate over the interop root, a
//!   logical-state branch to the cut account, then O02's
//!   [`crate::release0::verify`] over the cut's records (D99).
//! * [`Committee::admit`] admits only members of the provisioned validator
//!   roster, at the binding's key epoch, each once, at least `threshold` of
//!   them. A user party is not a member, so it contributes no rounds.
//!   [`Admitted::check_peer`] checks every round message the same way, and
//!   [`Admitted::check_relayed`] a relayed package.
//! * [`check_bound_candidate`] refuses a candidate whose exact native bytes
//!   differ from [`Binding::candidate_commitment`], before
//!   [`crate::check_candidate`] runs and before any ledger write.
//! * [`OpenBinding::recheck`] accepts a round's fresh binding only at or
//!   after the cut it last accepted, with the same immutable identities, and
//!   before the expiry.
//! * [`enable_profile`] enables exactly one EVM signing profile, and only
//!   when its share, committee, executor and generation agree.
//!
//! Verify: `cargo test --locked -p oic-cosign --test o05_finalized_binding`

use crate::release0::SignedOrder;
use crate::{check_candidate, CheckedCandidate, CosignAbort, FinalizedReservation};
use oic_adapter_api::{ChainAdapter, VerifyContext};
use oic_crypto_provider::{length_prefixed, NativeNonceSlot, PeerMessage, RootId};
use oic_domain_types::*;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fmt;

/// Wire version of [`Binding`]. The sidecar socket carries version 2 today;
/// a binding is the record of its next version, and version 2 signing
/// requests are refused by callers that require a binding.
pub const BINDING_VERSION: u16 = 3;
/// Largest socket frame either endpoint accepts, as today (1 MiB).
pub const MAX_FRAME_LEN: usize = 1 << 20;
/// Largest finality proof a binding may carry. Provisional until O02 fixes
/// its proof format (decision recorded under uvm#2469).
pub const MAX_PROOF_LEN: usize = 64 * 1024;
/// Largest committee, matching the sidecar's participant limit.
pub const MAX_COMMITTEE: usize = 16;
/// Length every digest field must carry.
pub const DIGEST_LEN: usize = 32;

const BINDING_TAG: &[u8] = b"OIC/O05/BINDING/v3";
/// Tag of [`candidate_binding_commitment`]; v2 commits to O02's candidate
/// digest instead of the raw bytes (D96).
const CANDIDATE_TAG: &[u8] = b"OIC/O05/CANDIDATE/v2";
const COMMITTEE_TAG: &[u8] = b"OIC/O05/COMMITTEE/v1";

fn sha256(bytes: &[u8]) -> Hash32 {
    Hash32(Sha256::digest(bytes).into())
}

/// The one finalized cut every record of a binding was read at: the durable
/// and head heights, read under one lock, and the state commitment the cut
/// is authenticated by.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FinalizedCut {
    pub durable: u64,
    pub head: u64,
    pub state_commitment: Hash32,
}

/// Everything that authorizes one co-sign, read at one finalized cut.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Binding {
    /// Destination chain.
    pub network: NetworkId,
    /// The wallet's root id.
    pub wallet: RootId,
    /// The reserved operation.
    pub operation: OperationFamilyId,
    /// The cut every field below was read at.
    pub cut: FinalizedCut,
    /// Height whose block committed the reservation.
    pub reservation_height: u64,
    /// Validators refuse once the head reaches this height.
    pub expiry_height: u64,
    /// Revision of the wallet's authority (grants, mandate) at the cut.
    pub authority_revision: u64,
    /// Key epoch the session signs under, independent of signer generation.
    pub key_epoch: Epoch,
    /// [`Committee::id`] of the roster that may sign.
    pub committee: Hash32,
    /// The executor key the committee signs with.
    pub executor: KeyId,
    /// Digest of the signed order the operation serves.
    pub order_digest: Hash32,
    /// [`candidate_binding_commitment`] of the one authorized candidate.
    pub candidate_commitment: Hash32,
    /// The native replay slot the transaction spends.
    pub nonce_slot: NativeNonceSlot,
    /// Proof that authenticates the cut, checked by a [`CutVerifier`].
    pub proof: Bytes,
}

/// Why a binding, a committee or a candidate was refused. Every variant
/// except [`BindingRefusal::Cosign`] is decided before any ledger write.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BindingRefusal {
    /// The frame is longer than [`MAX_FRAME_LEN`].
    Frame { len: usize },
    /// The binding's version is not [`BINDING_VERSION`].
    Version(u16),
    /// The bytes end inside a field.
    Truncated,
    /// Bytes follow the last field.
    Trailing,
    /// A digest field is not [`DIGEST_LEN`] bytes.
    DigestLength(&'static str),
    /// An id or the proof exceeds its bound.
    TooLong(&'static str),
    /// A field is not a valid id.
    Malformed(&'static str),
    /// The binding does not hash to the commitment it arrived with.
    Commitment,
    /// The cut verifier refused the proof.
    Unverified(OicError),
    /// The head is below the durable height.
    Cut,
    /// The reservation is above the durable height.
    NotFinal {
        reservation_height: u64,
        durable_height: u64,
    },
    /// The head reached the expiry.
    Expired {
        expiry_height: u64,
        head_height: u64,
    },
    /// A round's binding is older than, or conflicts with, the cut already
    /// accepted.
    Stale {
        accepted: FinalizedCut,
        offered: FinalizedCut,
    },
    /// A round's binding changed an identity fixed at open.
    Changed(&'static str),
    /// The binding does not describe the sidecar's reservation.
    Reservation(&'static str),
    /// The candidate's bytes are not the authorized ones.
    CandidateCommitment,
    /// The owner's signed order does not authorize this binding or payload.
    Order(&'static str),
    /// The committee refused the participants or a message.
    Committee(CommitteeRefusal),
    /// The co-sign engine refused or failed.
    Cosign(CosignAbort),
    /// The executed-mandate check refused a K02 call (D119).
    Mandate(crate::mandate::MandateRefusal),
    /// The K02 call does not match the reserved spot binding.
    Spot(crate::spot::SpotField),
}

impl BindingRefusal {
    /// Whether the refusal was decided before this party wrote to its ledger.
    pub fn before_ledger(&self) -> bool {
        match self {
            BindingRefusal::Cosign(abort) => abort.before_ledger(),
            _ => true,
        }
    }
}

impl fmt::Display for BindingRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BindingRefusal::Frame { len } => write!(f, "frame of {len} bytes exceeds {MAX_FRAME_LEN}"),
            BindingRefusal::Version(v) => write!(f, "binding version {v} is not {BINDING_VERSION}"),
            BindingRefusal::Truncated => f.write_str("binding is truncated"),
            BindingRefusal::Trailing => f.write_str("bytes follow the binding"),
            BindingRefusal::DigestLength(field) => write!(f, "{field} is not a {DIGEST_LEN}-byte digest"),
            BindingRefusal::TooLong(field) => write!(f, "{field} exceeds its bound"),
            BindingRefusal::Malformed(field) => write!(f, "{field} is not a valid id"),
            BindingRefusal::Commitment => f.write_str("binding does not match its commitment"),
            BindingRefusal::Unverified(e) => write!(f, "finalized cut not authenticated: {e}"),
            BindingRefusal::Cut => f.write_str("head is below the durable height"),
            BindingRefusal::NotFinal { reservation_height, durable_height } => {
                write!(f, "reservation at height {reservation_height} is above the durable height {durable_height}")
            }
            BindingRefusal::Expired { expiry_height, head_height } => write!(f, "reservation expired at height {expiry_height} (head {head_height})"),
            BindingRefusal::Stale { accepted, offered } => write!(
                f,
                "cut durable {} head {} is older than or conflicts with accepted durable {} head {}",
                offered.durable, offered.head, accepted.durable, accepted.head
            ),
            BindingRefusal::Changed(field) => write!(f, "{field} changed since the session opened"),
            BindingRefusal::Reservation(field) => write!(f, "binding {field} differs from the reservation"),
            BindingRefusal::CandidateCommitment => f.write_str("candidate bytes are not the authorized candidate"),
            BindingRefusal::Mandate(m) => write!(f, "{m}"),
            BindingRefusal::Spot(field) => write!(f, "spot binding {field:?} differs from the reservation"),
            BindingRefusal::Order(field) => write!(f, "owner's order refused: {field}"),
            BindingRefusal::Committee(r) => write!(f, "committee refused: {r}"),
            BindingRefusal::Cosign(a) => write!(f, "{a}"),
        }
    }
}

impl std::error::Error for BindingRefusal {}

/// Refuse a frame longer than [`MAX_FRAME_LEN`] before reading it.
pub fn check_frame_len(len: usize) -> Result<(), BindingRefusal> {
    if len > MAX_FRAME_LEN {
        return Err(BindingRefusal::Frame { len });
    }
    Ok(())
}

struct Writer(Vec<u8>);

impl Writer {
    fn u16(&mut self, v: u16) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }
    fn u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }
    fn digest(&mut self, h: &Hash32) {
        self.0.push(DIGEST_LEN as u8);
        self.0.extend_from_slice(&h.0);
    }
    /// An id of at most [`MAX_ID_LEN`] bytes, the bound [`Reader::text`]
    /// enforces; `unchecked` ids and the free-form slot account can exceed it.
    fn text(&mut self, field: &'static str, s: &str) -> Result<(), BindingRefusal> {
        if s.len() > MAX_ID_LEN {
            return Err(BindingRefusal::TooLong(field));
        }
        self.u16(s.len() as u16);
        self.0.extend_from_slice(s.as_bytes());
        Ok(())
    }
    fn bytes(&mut self, b: &[u8]) -> Result<(), BindingRefusal> {
        if b.len() > MAX_PROOF_LEN {
            return Err(BindingRefusal::TooLong("proof"));
        }
        self.0.extend_from_slice(&(b.len() as u32).to_be_bytes());
        self.0.extend_from_slice(b);
        Ok(())
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], BindingRefusal> {
        if self.0.len() < n {
            return Err(BindingRefusal::Truncated);
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(head)
    }
    fn u16(&mut self) -> Result<u16, BindingRefusal> {
        Ok(u16::from_be_bytes(
            self.take(2)?.try_into().expect("two bytes"),
        ))
    }
    fn u32(&mut self) -> Result<u32, BindingRefusal> {
        Ok(u32::from_be_bytes(
            self.take(4)?.try_into().expect("four bytes"),
        ))
    }
    fn u64(&mut self) -> Result<u64, BindingRefusal> {
        Ok(u64::from_be_bytes(
            self.take(8)?.try_into().expect("eight bytes"),
        ))
    }
    fn digest(&mut self, field: &'static str) -> Result<Hash32, BindingRefusal> {
        if self.take(1)?[0] as usize != DIGEST_LEN {
            return Err(BindingRefusal::DigestLength(field));
        }
        Ok(Hash32(
            self.take(DIGEST_LEN)?.try_into().expect("digest length"),
        ))
    }
    fn text(&mut self, field: &'static str) -> Result<&'a str, BindingRefusal> {
        let len = self.u16()? as usize;
        if len > MAX_ID_LEN {
            return Err(BindingRefusal::TooLong(field));
        }
        std::str::from_utf8(self.take(len)?).map_err(|_| BindingRefusal::Malformed(field))
    }
    fn id<T>(
        &mut self,
        field: &'static str,
        parse: impl Fn(&str) -> Option<T>,
    ) -> Result<T, BindingRefusal> {
        let s = self.text(field)?;
        parse(s).ok_or(BindingRefusal::Malformed(field))
    }
}

impl Binding {
    /// The canonical encoding: fields in declaration order, big-endian
    /// integers, digests as `u8 32 || bytes`, ids as `u16 len || UTF-8`, the
    /// proof as `u32 len || bytes`, after a `u16` version. Refuses what
    /// [`Binding::decode`] would refuse to read back: an id or slot account
    /// over [`MAX_ID_LEN`], an empty slot account, or a proof over
    /// [`MAX_PROOF_LEN`].
    pub fn encode(&self) -> Result<Vec<u8>, BindingRefusal> {
        if self.nonce_slot.account.is_empty() {
            return Err(BindingRefusal::Malformed("nonce_slot.account"));
        }
        let mut w = Writer(Vec::with_capacity(512 + self.proof.0.len()));
        w.u16(BINDING_VERSION);
        w.text("network", self.network.as_str())?;
        w.digest(&self.wallet.0);
        w.text("operation", self.operation.as_str())?;
        w.u64(self.cut.durable);
        w.u64(self.cut.head);
        w.digest(&self.cut.state_commitment);
        w.u64(self.reservation_height);
        w.u64(self.expiry_height);
        w.u64(self.authority_revision);
        w.u64(self.key_epoch.0);
        w.digest(&self.committee);
        w.text("executor", self.executor.as_str())?;
        w.digest(&self.order_digest);
        w.digest(&self.candidate_commitment);
        w.text("nonce_slot.network", self.nonce_slot.network.as_str())?;
        w.text("nonce_slot.account", &self.nonce_slot.account)?;
        w.u64(self.nonce_slot.nonce);
        w.bytes(&self.proof.0)?;
        Ok(w.0)
    }

    /// Decode exactly one binding. Refuses another version, a wrong digest
    /// length, an oversized id or proof, a short read and trailing bytes;
    /// no field has a default.
    pub fn decode(bytes: &[u8]) -> Result<Binding, BindingRefusal> {
        check_frame_len(bytes.len())?;
        let mut r = Reader(bytes);
        let version = r.u16()?;
        if version != BINDING_VERSION {
            return Err(BindingRefusal::Version(version));
        }
        let network = r.id("network", |s| NetworkId::new(s))?;
        let wallet = RootId(r.digest("wallet")?);
        let operation = r.id("operation", |s| OperationFamilyId::new(s))?;
        let durable = r.u64()?;
        let head = r.u64()?;
        let state_commitment = r.digest("state_commitment")?;
        let reservation_height = r.u64()?;
        let expiry_height = r.u64()?;
        let authority_revision = r.u64()?;
        let key_epoch = Epoch(r.u64()?);
        let committee = r.digest("committee")?;
        let executor = r.id("executor", |s| KeyId::new(s))?;
        let order_digest = r.digest("order_digest")?;
        let candidate_commitment = r.digest("candidate_commitment")?;
        let slot_network = r.id("nonce_slot.network", |s| NetworkId::new(s))?;
        let account = r.text("nonce_slot.account")?.to_string();
        if account.is_empty() {
            return Err(BindingRefusal::Malformed("nonce_slot.account"));
        }
        let nonce = r.u64()?;
        let proof_len = r.u32()? as usize;
        if proof_len > MAX_PROOF_LEN {
            return Err(BindingRefusal::TooLong("proof"));
        }
        let proof = Bytes(r.take(proof_len)?.to_vec());
        if !r.0.is_empty() {
            return Err(BindingRefusal::Trailing);
        }
        Ok(Binding {
            network,
            wallet,
            operation,
            cut: FinalizedCut {
                durable,
                head,
                state_commitment,
            },
            reservation_height,
            expiry_height,
            authority_revision,
            key_epoch,
            committee,
            executor,
            order_digest,
            candidate_commitment,
            nonce_slot: NativeNonceSlot {
                network: slot_network,
                account,
                nonce,
            },
            proof,
        })
    }

    /// `SHA-256(lp(tag) || lp(encode()))`: what both endpoints log and
    /// compare. Refuses what [`Binding::encode`] refuses.
    pub fn commitment(&self) -> Result<Hash32, BindingRefusal> {
        Ok(sha256(&length_prefixed(&[BINDING_TAG, &self.encode()?])))
    }

    /// [`Binding::decode`], then refuse unless the binding hashes to
    /// `commitment`.
    pub fn decode_committed(bytes: &[u8], commitment: &Hash32) -> Result<Binding, BindingRefusal> {
        let binding = Binding::decode(bytes)?;
        if binding.commitment()? != *commitment {
            return Err(BindingRefusal::Commitment);
        }
        Ok(binding)
    }

    /// The checks that need no other input: the cut is ordered, the
    /// reservation is durable, the head is below the expiry and the slot is
    /// on the binding's network.
    pub fn check_open(&self) -> Result<(), BindingRefusal> {
        if self.cut.head < self.cut.durable {
            return Err(BindingRefusal::Cut);
        }
        if self.reservation_height > self.cut.durable {
            return Err(BindingRefusal::NotFinal {
                reservation_height: self.reservation_height,
                durable_height: self.cut.durable,
            });
        }
        if self.cut.head >= self.expiry_height {
            return Err(BindingRefusal::Expired {
                expiry_height: self.expiry_height,
                head_height: self.cut.head,
            });
        }
        if self.nonce_slot.network != self.network {
            return Err(BindingRefusal::Reservation("nonce_slot.network"));
        }
        Ok(())
    }

    /// Refuse unless the binding describes `reservation`, the sidecar's own
    /// reading of the same record.
    pub fn check_reservation(
        &self,
        reservation: &FinalizedReservation,
    ) -> Result<(), BindingRefusal> {
        let e = &reservation.expectation;
        let differs = [
            ("wallet", self.wallet != e.wallet),
            ("operation", self.operation != e.operation),
            ("network", self.network != e.network),
            ("nonce_slot", self.nonce_slot != e.nonce_slot),
            (
                "reservation_height",
                self.reservation_height != e.reservation_height,
            ),
            ("expiry_height", self.expiry_height != e.expiry_height),
        ];
        match differs.iter().find(|(_, d)| *d) {
            Some((field, _)) => Err(BindingRefusal::Reservation(field)),
            None => Ok(()),
        }
    }
}

/// The wallet owner's signed order a cut authenticates, with the owner's
/// enrolled 20-byte Ethereum address, the executor and the candidate digest
/// the reservation's certified binding names, all from the same cut.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthenticatedOrder {
    pub order: SignedOrder,
    pub owner: [u8; 20],
    /// O02's [`crate::release0::candidate_digest`] of the one candidate the
    /// certified reservation binding authorizes (D96).
    pub candidate_digest: Hash32,
    /// The certified binding's executor: the chain address the executor key
    /// signs from.
    pub executor: Bytes,
}

/// Authenticates a binding's cut: its state commitment is finalized and
/// commits to every field. [`crate::finalized_cut::Release0Cut`] is the
/// production implementation; tests use a keyed stand-in.
pub trait CutVerifier: Send + Sync {
    fn verify(&self, binding: &Binding) -> OicResult<()>;

    /// Authenticate the cut as [`CutVerifier::verify`] does and return the
    /// owner's signed order it authenticates, which
    /// [`crate::finalized_executor::check_executor_candidate`] checks
    /// against the binding and the derived payload. The default
    /// authenticates no order and refuses, so an executor co-sign fails
    /// closed under a verifier that cannot read orders.
    fn authenticated_order(&self, binding: &Binding) -> OicResult<AuthenticatedOrder> {
        self.verify(binding)?;
        Err(OicError::new(
            ErrorCode::InvalidRequest,
            "this cut verifier authenticates no owner order",
        ))
    }
}

/// `SHA-256(lp(tag) || lp(chain profile) || lp(adapter) || lp(adapter
/// version) || lp(operation) || lp(candidate digest))`: the exact candidate
/// a binding authorizes, where the candidate digest is O02's
/// [`crate::release0::candidate_digest`] of the native unsigned bytes, the
/// digest a reservation's committed binding names (decision D96). A fee
/// change within the ceiling changes the native bytes and therefore the
/// commitment.
pub fn candidate_binding_commitment(candidate: &Candidate) -> Hash32 {
    sha256(&length_prefixed(&[
        CANDIDATE_TAG,
        candidate.chain_profile_id.as_str().as_bytes(),
        candidate.adapter_id.as_str().as_bytes(),
        candidate.adapter_version.as_bytes(),
        candidate.operation_family_id.as_str().as_bytes(),
        &crate::release0::candidate_digest(candidate).0,
    ]))
}

/// The pre-ledger checks of a bound co-sign, in order: the cut verifies,
/// the binding is open and describes `reservation`, the candidate's bytes
/// are the committed ones, then [`check_candidate`]. Writes nothing.
pub fn check_bound_candidate(
    adapter: &dyn ChainAdapter,
    candidate: &Candidate,
    ctx: &VerifyContext<'_>,
    reservation: &FinalizedReservation,
    binding: &Binding,
    verifier: &dyn CutVerifier,
) -> Result<CheckedCandidate, BindingRefusal> {
    verifier
        .verify(binding)
        .map_err(BindingRefusal::Unverified)?;
    binding.check_open()?;
    binding.check_reservation(reservation)?;
    if candidate_binding_commitment(candidate) != binding.candidate_commitment {
        return Err(BindingRefusal::CandidateCommitment);
    }
    check_candidate(adapter, candidate, ctx, reservation).map_err(BindingRefusal::Cosign)
}

/// A session's binding: the identities fixed at open and the newest cut
/// accepted since.
#[derive(Clone, Debug)]
pub struct OpenBinding {
    opened: Binding,
    accepted: FinalizedCut,
}

impl OpenBinding {
    /// Verify and check `binding` and fix it for the session.
    pub fn open(
        binding: Binding,
        verifier: &dyn CutVerifier,
    ) -> Result<OpenBinding, BindingRefusal> {
        verifier
            .verify(&binding)
            .map_err(BindingRefusal::Unverified)?;
        binding.check_open()?;
        Ok(OpenBinding {
            accepted: binding.cut,
            opened: binding,
        })
    }

    pub fn binding(&self) -> &Binding {
        &self.opened
    }

    /// The newest cut accepted.
    pub fn accepted(&self) -> FinalizedCut {
        self.accepted
    }

    /// Accept a round's `fresh` binding, or refuse it without changing the
    /// accepted cut. Refuses an unverified proof; a cut older than the
    /// accepted one, or another commitment at the same heights; any changed
    /// identity (a wallet rotation shows as `authority_revision`, a committee
    /// rotation as `committee`); and a head at or past the expiry.
    pub fn recheck(
        &mut self,
        fresh: &Binding,
        verifier: &dyn CutVerifier,
    ) -> Result<(), BindingRefusal> {
        verifier.verify(fresh).map_err(BindingRefusal::Unverified)?;
        let (a, o) = (self.accepted, fresh.cut);
        if o.durable < a.durable
            || o.head < a.head
            || (o.durable == a.durable
                && o.head == a.head
                && o.state_commitment != a.state_commitment)
        {
            return Err(BindingRefusal::Stale {
                accepted: a,
                offered: o,
            });
        }
        let b = &self.opened;
        let changed = [
            ("network", b.network != fresh.network),
            ("wallet", b.wallet != fresh.wallet),
            ("operation", b.operation != fresh.operation),
            (
                "reservation_height",
                b.reservation_height != fresh.reservation_height,
            ),
            ("expiry_height", b.expiry_height != fresh.expiry_height),
            (
                "authority_revision",
                b.authority_revision != fresh.authority_revision,
            ),
            ("key_epoch", b.key_epoch != fresh.key_epoch),
            ("committee", b.committee != fresh.committee),
            ("executor", b.executor != fresh.executor),
            ("order_digest", b.order_digest != fresh.order_digest),
            (
                "candidate_commitment",
                b.candidate_commitment != fresh.candidate_commitment,
            ),
            ("nonce_slot", b.nonce_slot != fresh.nonce_slot),
        ];
        if let Some((field, _)) = changed.iter().find(|(_, c)| *c) {
            return Err(BindingRefusal::Changed(field));
        }
        fresh.check_open()?;
        self.accepted = o;
        Ok(())
    }
}

/// Why a committee refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CommitteeRefusal {
    /// The roster itself is invalid.
    Invalid(&'static str),
    /// The binding names another committee.
    WrongCommittee,
    /// The binding or a message names another executor key.
    WrongExecutor,
    /// The binding's key epoch is not the committee's.
    WrongEpoch { binding: Epoch, committee: Epoch },
    /// The participant is not a member.
    Unknown(ParticipantId),
    /// The participant appears twice.
    Duplicate(ParticipantId),
    /// The participant or message is at another key epoch.
    MixedEpoch {
        participant: ParticipantId,
        epoch: Epoch,
    },
    /// Fewer than `threshold` participants.
    Insufficient { have: usize, need: usize },
}

impl fmt::Display for CommitteeRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CommitteeRefusal::Invalid(why) => write!(f, "invalid committee: {why}"),
            CommitteeRefusal::WrongCommittee => f.write_str("binding names another committee"),
            CommitteeRefusal::WrongExecutor => f.write_str("another executor key"),
            CommitteeRefusal::WrongEpoch { binding, committee } => write!(
                f,
                "binding key epoch {} is not committee epoch {}",
                binding.0, committee.0
            ),
            CommitteeRefusal::Unknown(p) => write!(f, "{p} is not a committee member"),
            CommitteeRefusal::Duplicate(p) => write!(f, "{p} appears twice"),
            CommitteeRefusal::MixedEpoch { participant, epoch } => {
                write!(f, "{participant} is at key epoch {}", epoch.0)
            }
            CommitteeRefusal::Insufficient { have, need } => {
                write!(f, "{have} participants, {need} needed")
            }
        }
    }
}

/// One participant a session names, with the key epoch it signs under.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Seat {
    pub participant: ParticipantId,
    pub key_epoch: Epoch,
}

/// The provisioned validator roster of one executor key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Committee {
    members: Vec<ParticipantId>,
    threshold: usize,
    key_epoch: Epoch,
    executor: KeyId,
}

impl Committee {
    /// A roster of 1..=[`MAX_COMMITTEE`] distinct members with
    /// `1 <= threshold <= members`. Members are kept sorted.
    pub fn new(
        members: Vec<ParticipantId>,
        threshold: usize,
        key_epoch: Epoch,
        executor: KeyId,
    ) -> Result<Committee, CommitteeRefusal> {
        let set: BTreeSet<ParticipantId> = members.iter().cloned().collect();
        if set.len() != members.len() {
            return Err(CommitteeRefusal::Invalid("duplicate member"));
        }
        if set.is_empty() || set.len() > MAX_COMMITTEE {
            return Err(CommitteeRefusal::Invalid("member count out of range"));
        }
        if threshold == 0 || threshold > set.len() {
            return Err(CommitteeRefusal::Invalid("threshold out of range"));
        }
        Ok(Committee {
            members: set.into_iter().collect(),
            threshold,
            key_epoch,
            executor,
        })
    }

    pub fn members(&self) -> &[ParticipantId] {
        &self.members
    }
    pub fn threshold(&self) -> usize {
        self.threshold
    }
    pub fn key_epoch(&self) -> Epoch {
        self.key_epoch
    }
    pub fn executor(&self) -> &KeyId {
        &self.executor
    }

    /// `SHA-256(lp(tag, executor, u64 epoch, u64 threshold, members...))`.
    /// A rotation of members, threshold, epoch or executor changes it.
    pub fn id(&self) -> Hash32 {
        let epoch = self.key_epoch.0.to_be_bytes();
        let threshold = (self.threshold as u64).to_be_bytes();
        let mut fields: Vec<&[u8]> = vec![
            COMMITTEE_TAG,
            self.executor.as_str().as_bytes(),
            &epoch,
            &threshold,
        ];
        fields.extend(self.members.iter().map(|m| m.as_str().as_bytes()));
        sha256(&length_prefixed(&fields))
    }

    /// Admit `seats` for `binding`: the binding names this committee, its
    /// executor and key epoch; every seat is a member at that epoch, named
    /// once; and at least `threshold` seats remain. Checks run in that order
    /// and stop at the first refusal.
    pub fn admit(&self, binding: &Binding, seats: &[Seat]) -> Result<Admitted, CommitteeRefusal> {
        if binding.committee != self.id() {
            return Err(CommitteeRefusal::WrongCommittee);
        }
        if binding.executor != self.executor {
            return Err(CommitteeRefusal::WrongExecutor);
        }
        if binding.key_epoch != self.key_epoch {
            return Err(CommitteeRefusal::WrongEpoch {
                binding: binding.key_epoch,
                committee: self.key_epoch,
            });
        }
        let mut seen = BTreeSet::new();
        for seat in seats {
            if self.members.binary_search(&seat.participant).is_err() {
                return Err(CommitteeRefusal::Unknown(seat.participant.clone()));
            }
            if !seen.insert(seat.participant.clone()) {
                return Err(CommitteeRefusal::Duplicate(seat.participant.clone()));
            }
            if seat.key_epoch != self.key_epoch {
                return Err(CommitteeRefusal::MixedEpoch {
                    participant: seat.participant.clone(),
                    epoch: seat.key_epoch,
                });
            }
        }
        if seen.len() < self.threshold {
            return Err(CommitteeRefusal::Insufficient {
                have: seen.len(),
                need: self.threshold,
            });
        }
        Ok(Admitted {
            participants: seats.iter().map(|s| s.participant.clone()).collect(),
            key_epoch: self.key_epoch,
            executor: self.executor.clone(),
        })
    }
}

/// An admitted validator subset, in session order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Admitted {
    pub participants: Vec<ParticipantId>,
    pub key_epoch: Epoch,
    pub executor: KeyId,
}

impl Admitted {
    /// Refuse a round message from or to a party outside the subset, at
    /// another key epoch, or for another key.
    pub fn check_peer(&self, m: &PeerMessage) -> Result<(), CommitteeRefusal> {
        if !self.participants.contains(&m.from) {
            return Err(CommitteeRefusal::Unknown(m.from.clone()));
        }
        if let Some(to) = m.to.as_ref().filter(|to| !self.participants.contains(to)) {
            return Err(CommitteeRefusal::Unknown(to.clone()));
        }
        self.check_key(m)
    }

    /// Refuse a relayed package (FROST round 2) unless it is addressed to a
    /// party of the subset, at the session's key epoch and key. A relay is
    /// not a signer, so its sender is not checked; each backend checks the
    /// package against its own round-1 commitments.
    pub fn check_relayed(&self, m: &PeerMessage) -> Result<(), CommitteeRefusal> {
        match &m.to {
            Some(to) if self.participants.contains(to) => self.check_key(m),
            Some(to) => Err(CommitteeRefusal::Unknown(to.clone())),
            None => Err(CommitteeRefusal::Unknown(m.from.clone())),
        }
    }

    fn check_key(&self, m: &PeerMessage) -> Result<(), CommitteeRefusal> {
        if m.key_epoch != self.key_epoch {
            return Err(CommitteeRefusal::MixedEpoch {
                participant: m.from.clone(),
                epoch: m.key_epoch,
            });
        }
        if m.key_id != self.executor {
            return Err(CommitteeRefusal::WrongExecutor);
        }
        Ok(())
    }
}

/// The identity of a sealed share: what the profile expects and what the
/// store holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShareIdentity {
    pub key_id: KeyId,
    pub key_epoch: Epoch,
    pub participant: ParticipantId,
    /// Digest of the sealed share bytes.
    pub sealed_digest: Hash32,
}

/// One isolated signing profile, as provisioned.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SigningProfile {
    /// Must be [`EVM_ADAPTER`].
    pub adapter: AdapterId,
    pub network: NetworkId,
    /// [`Committee::id`] of the approved roster.
    pub committee: Hash32,
    /// Signer generation the profile was provisioned for.
    pub generation: Epoch,
    pub share: ShareIdentity,
}

/// The only adapter a Release-0 isolated profile may enable.
pub const EVM_ADAPTER: &str = "evm";

/// Why no profile was enabled.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProfileRefusal {
    NoProfile,
    SeveralProfiles(usize),
    NotEvm,
    CommitteeMismatch,
    ExecutorMismatch,
    KeyEpochMismatch,
    NotMember,
    MissingShare,
    ShareMismatch(&'static str),
    /// The profile's generation is older than the ledger's.
    Superseded {
        profile: Epoch,
        ledger: Epoch,
    },
}

impl fmt::Display for ProfileRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

/// Enable the single EVM profile of `profiles`, or refuse. The profile must
/// name `committee`, its share must be the committee's executor key at the
/// committee's epoch held by a member, the stored share must be exactly
/// that share, and the profile's generation must not be older than the
/// ledger's `ledger_generation`.
pub fn enable_profile<'p>(
    profiles: &'p [SigningProfile],
    committee: &Committee,
    stored: Option<&ShareIdentity>,
    ledger_generation: Epoch,
) -> Result<&'p SigningProfile, ProfileRefusal> {
    let profile = match profiles {
        [] => return Err(ProfileRefusal::NoProfile),
        [one] => one,
        many => return Err(ProfileRefusal::SeveralProfiles(many.len())),
    };
    if profile.adapter.as_str() != EVM_ADAPTER {
        return Err(ProfileRefusal::NotEvm);
    }
    if profile.committee != committee.id() {
        return Err(ProfileRefusal::CommitteeMismatch);
    }
    let share = &profile.share;
    if share.key_id != *committee.executor() {
        return Err(ProfileRefusal::ExecutorMismatch);
    }
    if share.key_epoch != committee.key_epoch() {
        return Err(ProfileRefusal::KeyEpochMismatch);
    }
    if !committee.members().contains(&share.participant) {
        return Err(ProfileRefusal::NotMember);
    }
    let stored = stored.ok_or(ProfileRefusal::MissingShare)?;
    let differs = [
        ("key_id", stored.key_id != share.key_id),
        ("key_epoch", stored.key_epoch != share.key_epoch),
        ("participant", stored.participant != share.participant),
        ("sealed_digest", stored.sealed_digest != share.sealed_digest),
    ];
    if let Some((field, _)) = differs.iter().find(|(_, d)| *d) {
        return Err(ProfileRefusal::ShareMismatch(field));
    }
    if profile.generation < ledger_generation {
        return Err(ProfileRefusal::Superseded {
            profile: profile.generation,
            ledger: ledger_generation,
        });
    }
    Ok(profile)
}
