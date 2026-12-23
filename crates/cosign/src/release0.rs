//! Release 0 (O02, 0xTheSingularity/uvm#2135): a validator executor signs an
//! EVM transfer only for a finalized ETO reservation whose complete
//! authorization it verified first. **Not audited; never use with real funds.**
//!
//! The pieces, in the order a validator uses them:
//!
//! 1. [`ReservationBinding`] (O02.01) is the versioned commitment ETO stores
//!    with a reservation: identity root, wallet revision, mandate, signed
//!    order, operation, predecessor effect, grant, executor and its epoch,
//!    UTH mapping, native nonce slot and exact candidate digest.
//! 2. [`AuthorizationBundle`] (O02.05) carries the eight records of one
//!    finalized cut (order, authority, grant, epoch, invocation, nonce-slot
//!    claim, candidate commitment, reservation). [`verify`] (O02.06) checks
//!    them against a [`FinalizedCut`] the validator read from its own
//!    finality source, then checks the binding against every record. Every
//!    failure is a typed [`Refusal`] and nothing is written.
//! 3. [`check_executor_candidate`] (O02.07) decodes the native bytes with
//!    the pinned adapter, compares every authorized field, recomputes the
//!    candidate digest and derives the signing payload locally.
//! 4. [`ExecutorValidator::open`] (O02.09) runs 2 and 3, checks the roster,
//!    records the digest-bound nonce claim in its ledger (O02.08), and only
//!    then starts the backend session for the executor key. No user party
//!    and no client round take part. [`ExecutorValidator::advance`] checks
//!    every message's sender, session, key and epoch, and verifies a fresh
//!    bundle at a fresh cut that must commit to the same binding; an
//!    authorization failure aborts the session.
//!    [`ExecutorValidator::complete`] assembles the shares, verifies the
//!    signature and records it in the ledger.
//! 5. [`recover_session`] (O02.10) revalidates after a restart and reads the
//!    ledger: a completed signature is returned, never signed again.
//!    [`recover_reservation`] (O02.04) decides between waiting, recovering a
//!    reservation and a fresh invocation after a lost acknowledgment.
//!
//! The order is EIP-712 typed data (decision D81, pinned later by F01.02,
//! uvm#2268): the same `ExecutorOrder` struct and domain the oic-o01
//! executor path verifies, signed once by the wallet owner's Ethereum key.
//! The binding layout (D80) and candidate digest (D82) are approved
//! defaults; F01.02 may still replace the order's provisional version.
//!
//! Verify: `cargo test --locked -p oic-cosign --test o02_release0`

use crate::mandate::{check_mandate, ExecutedMandate, K02Inputs, MandateRefusal, OrderView};
use crate::spot::{check_binding, SpotBinding, SpotField};
use crate::{reserved_intent, CosignAbort, CosignExpectation, CosignTarget, EtoHeights, Field, FinalizedReservation};
use oic_adapter_api::{AuthorizationTarget, ChainAdapter, VerifyContext};
use oic_canonical_encoding::{canonical_bytes, domain_hash, sha256};
use sha3::{Digest, Keccak256};
use oic_crypto_provider::*;
use oic_domain_types::*;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;

/// Version byte of the only [`ReservationBinding`] layout this code reads
/// (decision D80).
pub const BINDING_VERSION: u8 = 1;
/// Domain of [`ReservationBinding::commitment`].
pub const BINDING_DOMAIN: &str = "OIC/R0/RESERVATION-BINDING/v1";
/// Domain of [`candidate_digest`]: SHA-256 over the exact unsigned native
/// bytes, the same on every chain (decision D82).
pub const CANDIDATE_DOMAIN: &str = "OIC/R0/CANDIDATE/v1";
/// EIP-712 domain type of the executor order: no chain id, so one order
/// covers actions on several chains (as the Solana order account's domain).
pub const ORDER_DOMAIN_TYPE: &str = "EIP712Domain(string name,string version)";
/// EIP-712 domain name, shared with oic-o01's executor path.
pub const ORDER_DOMAIN_NAME: &str = "UVM Executor Order";
/// EIP-712 domain version; provisional until F01.02 (uvm#2268) freezes it.
pub const ORDER_DOMAIN_VERSION: &str = "0-provisional";
/// EIP-712 type of [`ExecutorOrder`], with its referenced type appended.
pub const ORDER_TYPE: &str = "ExecutorOrder(string operation,bytes32 wallet,uint64 walletRevision,bytes32 mandate,bytes32 uihRoot,string grantId,uint64 actionExpiryHeight,ExecutorAction[] actions)ExecutorAction(uint8 role,bytes32 executor,bytes32 payloadDigest,bytes32 nonceSlot)";
/// EIP-712 type of [`OrderAction`].
pub const ACTION_TYPE: &str = "ExecutorAction(uint8 role,bytes32 executor,bytes32 payloadDigest,bytes32 nonceSlot)";
/// EIP-712 type a native nonce slot is hashed under.
pub const NONCE_SLOT_TYPE: &str = "NonceSlot(string network,string account,uint64 nonce)";
/// Domain of [`payload_digest`], shared with oic-o01's executor path.
pub const PAYLOAD_DOMAIN: &str = "oic-cosign/executor-payload/v1";
/// [`OrderAction::role`] of an EVM transaction (0 is the invocation, 2 Solana).
pub const ROLE_EVM: u8 = 1;
/// Domain of a record digest inside a finalized cut.
pub const RECORD_DOMAIN: &str = "OIC/R0/CUT-RECORD/v1";
/// Domain of a finalized cut's state root.
pub const CUT_DOMAIN: &str = "OIC/R0/FINALIZED-CUT/v1";

fn domain_sha256(domain: &str, parts: &[&[u8]]) -> Hash32 {
    let mut buf = Vec::new();
    buf.extend_from_slice(&(domain.len() as u32).to_be_bytes());
    buf.extend_from_slice(domain.as_bytes());
    for p in parts {
        buf.extend_from_slice(p);
    }
    sha256(&buf)
}

fn keccak(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Keccak256::new();
    parts.iter().for_each(|p| h.update(p));
    h.finalize().into()
}

fn uint_word(v: u64) -> [u8; 32] {
    let mut w = [0; 32];
    w[24..].copy_from_slice(&v.to_be_bytes());
    w
}

/// The digest an [`OrderAction`] names for a payload:
/// `domain_hash(PAYLOAD_DOMAIN, payload)`, as oic-o01 defines it.
pub fn payload_digest(payload: &NativeSigningPayload) -> OicResult<Hash32> {
    domain_hash(PAYLOAD_DOMAIN, payload)
}

/// One action the order approves.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrderAction {
    /// 0 invocation, [`ROLE_EVM`], 2 Solana.
    pub role: u8,
    /// oic-o01's enrollment digest of the executor that must sign. This
    /// module does not hold the enrollment; the executor path checks it.
    pub executor: Hash32,
    /// [`payload_digest`] of the exact payload to sign.
    pub payload_digest: Hash32,
    /// The native replay slot the action spends; `None` hashes as zero.
    pub nonce_slot: Option<NativeNonceSlot>,
}

/// What the wallet owner signs once (EIP-712 `ExecutorOrder`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutorOrder {
    pub operation: OperationFamilyId,
    pub wallet: RootId,
    pub wallet_revision: u64,
    pub mandate: Hash32,
    pub uih_root: Hash32,
    /// Lowercase hex (64 characters, no `0x`) of the 32-byte grant hash.
    pub grant_id: String,
    /// Head height at which the actions expire.
    pub action_expiry_height: u64,
    pub actions: Vec<OrderAction>,
}

/// `hashStruct` of a nonce slot, or zero for none.
pub fn nonce_slot_hash(slot: Option<&NativeNonceSlot>) -> [u8; 32] {
    match slot {
        None => [0; 32],
        Some(s) => keccak(&[
            &keccak(&[NONCE_SLOT_TYPE.as_bytes()]),
            &keccak(&[s.network.as_str().as_bytes()]),
            &keccak(&[s.account.as_bytes()]),
            &uint_word(s.nonce),
        ]),
    }
}

impl OrderAction {
    /// EIP-712 `hashStruct(ExecutorAction)`.
    pub fn struct_hash(&self) -> [u8; 32] {
        keccak(&[
            &keccak(&[ACTION_TYPE.as_bytes()]),
            &uint_word(u64::from(self.role)),
            &self.executor.0,
            &self.payload_digest.0,
            &nonce_slot_hash(self.nonce_slot.as_ref()),
        ])
    }
}

impl ExecutorOrder {
    /// EIP-712 `hashStruct(ExecutorOrder)`.
    pub fn struct_hash(&self) -> [u8; 32] {
        let actions: Vec<u8> = self.actions.iter().flat_map(|a| a.struct_hash()).collect();
        keccak(&[
            &keccak(&[ORDER_TYPE.as_bytes()]),
            &keccak(&[self.operation.as_str().as_bytes()]),
            &self.wallet.0 .0,
            &uint_word(self.wallet_revision),
            &self.mandate.0,
            &self.uih_root.0,
            &keccak(&[self.grant_id.as_bytes()]),
            &uint_word(self.action_expiry_height),
            &keccak(&[&actions]),
        ])
    }

    /// The digest the owner signs:
    /// `keccak256(0x19 0x01 || domainSeparator || hashStruct(order))`.
    pub fn digest(&self) -> Hash32 {
        Hash32(keccak(&[b"\x19\x01", &order_domain_separator(), &self.struct_hash()]))
    }
}

/// The EIP-712 domain separator of [`ORDER_DOMAIN_NAME`] and [`ORDER_DOMAIN_VERSION`].
pub fn order_domain_separator() -> [u8; 32] {
    keccak(&[
        &keccak(&[ORDER_DOMAIN_TYPE.as_bytes()]),
        &keccak(&[ORDER_DOMAIN_NAME.as_bytes()]),
        &keccak(&[ORDER_DOMAIN_VERSION.as_bytes()]),
    ])
}

/// The Ethereum address that signed `digest`: `signature` is 65 bytes
/// `r || s || v` with `v` 27 or 28, and a high `s` is refused so each order
/// has one signature (OpenZeppelin `ECDSA.recover`, Solana `order::recover_address`).
pub fn recover_order_signer(digest: &Hash32, signature: &[u8]) -> Option<[u8; 20]> {
    let [rs @ .., v] = signature else { return None };
    if signature.len() != 65 {
        return None;
    }
    let recid = k256::ecdsa::RecoveryId::from_byte(v.checked_sub(27).filter(|r| *r < 2)?)?;
    let sig = k256::ecdsa::Signature::from_slice(rs).ok()?;
    if sig.normalize_s().is_some() {
        return None;
    }
    let key = k256::ecdsa::VerifyingKey::recover_from_prehash(&digest.0, &sig, recid).ok()?;
    let point = key.to_encoded_point(false);
    keccak(&[&point.as_bytes()[1..]])[12..].try_into().ok()
}

/// `SHA256(u32be(len(CANDIDATE_DOMAIN)) || CANDIDATE_DOMAIN || native_unsigned_bytes)`.
pub fn candidate_digest(candidate: &Candidate) -> Hash32 {
    domain_sha256(CANDIDATE_DOMAIN, &[candidate.native_unsigned_bytes.as_slice()])
}

// ---------------------------------------------------------------------------
// O02.01: the versioned reservation binding
// ---------------------------------------------------------------------------

/// What one reservation authorizes, as ETO commits it (O02.01,
/// 0xTheSingularity/uvm#2337).
///
/// Encoding v1 ([`Self::encode`]), big-endian, `str` = `u16be(len) || utf8`,
/// `bytes` = `u16be(len) || bytes`:
///
/// | # | Field | Encoding |
/// |---|---|---|
/// | 0 | version | `u8` = 1 |
/// | 1 | `uih_root` | 32 |
/// | 2 | `wallet` | 32 |
/// | 3 | `wallet_revision` | `u64` |
/// | 4 | `mandate` | 32 |
/// | 5 | `signed_order_digest` | 32 |
/// | 6 | `operation` | `str` |
/// | 7 | `predecessor_effect` | 32 (zero: none) |
/// | 8 | `grant` | 32 |
/// | 9 | `executor` | `bytes` |
/// | 10 | `executor_epoch` | `u64` |
/// | 11 | `uth_mapping` | 32 |
/// | 12 | `nonce_slot.network` | `str` |
/// | 13 | `nonce_slot.account` | `str` |
/// | 14 | `nonce_slot.nonce` | `u64` |
/// | 15 | `candidate_digest` | 32 |
///
/// [`Self::decode`] refuses another version, a short or long record, an
/// invalid identifier and an incomplete commitment (a zero hash anywhere but
/// `predecessor_effect`, or an empty executor).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReservationBinding {
    pub uih_root: Hash32,
    pub wallet: RootId,
    pub wallet_revision: u64,
    pub mandate: Hash32,
    pub signed_order_digest: Hash32,
    pub operation: OperationFamilyId,
    pub predecessor_effect: Hash32,
    pub grant: Hash32,
    pub executor: Bytes,
    pub executor_epoch: u64,
    pub uth_mapping: Hash32,
    pub nonce_slot: NativeNonceSlot,
    pub candidate_digest: Hash32,
}

impl ReservationBinding {
    /// The v1 bytes. Fails only for a field longer than `u16::MAX` bytes,
    /// which [`Self::decode`] could not read back.
    pub fn encode(&self) -> OicResult<Vec<u8>> {
        let mut out = vec![BINDING_VERSION];
        let var = |out: &mut Vec<u8>, b: &[u8]| -> OicResult<()> {
            let len = u16::try_from(b.len()).map_err(|_| OicError::invalid_request("binding field longer than 65535 bytes"))?;
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(b);
            Ok(())
        };
        out.extend_from_slice(&self.uih_root.0);
        out.extend_from_slice(&self.wallet.0 .0);
        out.extend_from_slice(&self.wallet_revision.to_be_bytes());
        out.extend_from_slice(&self.mandate.0);
        out.extend_from_slice(&self.signed_order_digest.0);
        var(&mut out, self.operation.as_str().as_bytes())?;
        out.extend_from_slice(&self.predecessor_effect.0);
        out.extend_from_slice(&self.grant.0);
        var(&mut out, self.executor.as_slice())?;
        out.extend_from_slice(&self.executor_epoch.to_be_bytes());
        out.extend_from_slice(&self.uth_mapping.0);
        var(&mut out, self.nonce_slot.network.as_str().as_bytes())?;
        var(&mut out, self.nonce_slot.account.as_bytes())?;
        out.extend_from_slice(&self.nonce_slot.nonce.to_be_bytes());
        out.extend_from_slice(&self.candidate_digest.0);
        Ok(out)
    }

    /// Read v1 bytes. `UnsupportedCapability` for another version,
    /// `InvalidRequest` for anything malformed or incomplete.
    pub fn decode(bytes: &[u8]) -> OicResult<ReservationBinding> {
        let mut r = Reader(bytes);
        let version = r.take(1)?[0];
        if version != BINDING_VERSION {
            return Err(OicError::unsupported(format!("reservation binding version {version} is not supported")));
        }
        let id = |s: String, what: &str| OicError::invalid_request(format!("reservation binding {what} {s:?} is not a valid identifier"));
        let binding = ReservationBinding {
            uih_root: r.hash()?,
            wallet: RootId(r.hash()?),
            wallet_revision: r.u64()?,
            mandate: r.hash()?,
            signed_order_digest: r.hash()?,
            operation: {
                let s = r.str()?;
                OperationFamilyId::new(s.clone()).ok_or_else(|| id(s, "operation"))?
            },
            predecessor_effect: r.hash()?,
            grant: r.hash()?,
            executor: Bytes(r.var()?.to_vec()),
            executor_epoch: r.u64()?,
            uth_mapping: r.hash()?,
            nonce_slot: NativeNonceSlot {
                network: {
                    let s = r.str()?;
                    NetworkId::new(s.clone()).ok_or_else(|| id(s, "network"))?
                },
                account: r.str()?,
                nonce: r.u64()?,
            },
            candidate_digest: r.hash()?,
        };
        if !r.0.is_empty() {
            return Err(OicError::invalid_request("reservation binding has trailing bytes"));
        }
        binding.complete()?;
        Ok(binding)
    }

    fn complete(&self) -> OicResult<()> {
        let zero = [
            ("uih_root", self.uih_root),
            ("wallet", self.wallet.0),
            ("mandate", self.mandate),
            ("signed_order_digest", self.signed_order_digest),
            ("grant", self.grant),
            ("uth_mapping", self.uth_mapping),
            ("candidate_digest", self.candidate_digest),
        ]
        .into_iter()
        .find(|(_, h)| *h == Hash32::ZERO);
        if let Some((field, _)) = zero {
            return Err(OicError::invalid_request(format!("reservation binding is incomplete: {field} is zero")));
        }
        if self.executor.as_slice().is_empty() || self.nonce_slot.account.is_empty() {
            return Err(OicError::invalid_request("reservation binding is incomplete: no executor account"));
        }
        Ok(())
    }

    /// `SHA256(u32be(len(BINDING_DOMAIN)) || BINDING_DOMAIN || encode())`.
    pub fn commitment(&self) -> OicResult<Hash32> {
        Ok(domain_sha256(BINDING_DOMAIN, &[&self.encode()?]))
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> OicResult<&'a [u8]> {
        if self.0.len() < n {
            return Err(OicError::invalid_request("reservation binding is truncated"));
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(head)
    }
    fn hash(&mut self) -> OicResult<Hash32> {
        Ok(Hash32(self.take(32)?.try_into().map_err(|_| OicError::internal("split"))?))
    }
    fn u64(&mut self) -> OicResult<u64> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().map_err(|_| OicError::internal("split"))?))
    }
    fn var(&mut self) -> OicResult<&'a [u8]> {
        let len = u16::from_be_bytes(self.take(2)?.try_into().map_err(|_| OicError::internal("split"))?);
        self.take(usize::from(len))
    }
    fn str(&mut self) -> OicResult<String> {
        String::from_utf8(self.var()?.to_vec()).map_err(|_| OicError::invalid_request("reservation binding string is not UTF-8"))
    }
}

// ---------------------------------------------------------------------------
// O02.05: the records of one finalized cut
// ---------------------------------------------------------------------------

/// The order the wallet owner signed once, offline afterwards.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedOrder {
    pub order: ExecutorOrder,
    /// 65 bytes `r || s || v` over [`ExecutorOrder::digest`].
    pub signature: Bytes,
}

/// The wallet's authority at one revision.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorityRevision {
    pub wallet: RootId,
    pub revision: u64,
    /// 20-byte Ethereum address of the enrolled owner who signs orders.
    pub owner: Bytes,
    pub mandate: Hash32,
    /// Set when this revision or an ancestor was revoked.
    pub revoked: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum GrantStatus {
    Open,
    Revoked,
    Settled,
}

/// The invocation grant naming the executor.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Grant {
    pub wallet: RootId,
    pub grant: Hash32,
    pub executor: Bytes,
    pub status: GrantStatus,
}

/// The executor's current epoch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutorEpoch {
    pub executor: Bytes,
    pub epoch: u64,
}

/// The validator invocation that admitted the reservation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvocationProof {
    pub wallet: RootId,
    pub mandate: Hash32,
    /// [`ReservationBinding::commitment`] the invocation authorized.
    pub binding: Hash32,
    /// Consensus slot the invocation landed in: the reservation's height.
    pub slot: u64,
    pub payer: Bytes,
}

/// ETO's nonce-slot record for the operation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NonceSlotClaim {
    pub wallet: RootId,
    pub slot: NativeNonceSlot,
    pub operation: OperationFamilyId,
}

/// ETO's candidate commitment for the operation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CandidateCommitment {
    pub wallet: RootId,
    pub operation: OperationFamilyId,
    pub digest: Hash32,
}

/// The reservation and its encoded binding.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReservationRecord {
    /// [`ReservationBinding::encode`] output.
    pub binding: Bytes,
    pub network: NetworkId,
    pub asset: AssetKind,
    pub recipient: Bytes,
    pub amount: Amount,
    pub fee_ceiling: Amount,
    /// Height of the block that committed the reservation.
    pub height: u64,
    /// Validators refuse at this head height and later.
    pub expiry_height: u64,
    /// `false` once settled.
    pub open: bool,
    /// Set for a K02 `OrderAccount` call (D119): what the reservation binds
    /// beside the candidate. Its executor co-sign is
    /// [`check_spot_candidate`]; `asset`, `recipient` and `amount` are not
    /// read. Absent from the record's encoding when `None`, so transfer
    /// records keep their digests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spot: Option<SpotBinding>,
}

/// The eight record kinds of a cut, in state-root order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum RecordKind {
    Order,
    Authority,
    Grant,
    Epoch,
    Invocation,
    NonceClaim,
    Candidate,
    Reservation,
}

impl RecordKind {
    pub const ALL: [RecordKind; 8] = [
        RecordKind::Order,
        RecordKind::Authority,
        RecordKind::Grant,
        RecordKind::Epoch,
        RecordKind::Invocation,
        RecordKind::NonceClaim,
        RecordKind::Candidate,
        RecordKind::Reservation,
    ];
    /// The byte that tags this kind in the state root.
    pub fn tag(self) -> u8 {
        self as u8 + 1
    }
}

/// A record with the cut it was read from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stamped<T> {
    pub height: u64,
    pub state_root: Hash32,
    pub record: T,
}

/// A complete set of records, before sealing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Records {
    pub order: SignedOrder,
    pub authority: AuthorityRevision,
    pub grant: Grant,
    pub epoch: ExecutorEpoch,
    pub invocation: InvocationProof,
    pub nonce_claim: NonceSlotClaim,
    pub candidate: CandidateCommitment,
    pub reservation: ReservationRecord,
}

/// The records of one finalized cut, as a requester presents them. A
/// missing record is `None`.
///
/// The state root is
/// `SHA256(u32be(len(CUT_DOMAIN)) || CUT_DOMAIN || u64be(height) || (tag || record_digest)*8)`
/// over [`RecordKind::ALL`], where `record_digest` is
/// `SHA256(u32be(len(RECORD_DOMAIN)) || RECORD_DOMAIN || canonical CBOR of the record)`.
/// It stands in for ETO's authenticated state commitment until O05 wires
/// the production proof.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizationBundle {
    pub height: u64,
    pub state_root: Hash32,
    pub order: Option<Stamped<SignedOrder>>,
    pub authority: Option<Stamped<AuthorityRevision>>,
    pub grant: Option<Stamped<Grant>>,
    pub epoch: Option<Stamped<ExecutorEpoch>>,
    pub invocation: Option<Stamped<InvocationProof>>,
    pub nonce_claim: Option<Stamped<NonceSlotClaim>>,
    pub candidate: Option<Stamped<CandidateCommitment>>,
    pub reservation: Option<Stamped<ReservationRecord>>,
}

/// The digest of one record inside a cut.
pub fn record_digest<T: Serialize>(record: &T) -> OicResult<Hash32> {
    Ok(domain_sha256(RECORD_DOMAIN, &[&canonical_bytes(record)?]))
}

/// The state root of a cut at `height` holding records with these digests,
/// in [`RecordKind::ALL`] order.
pub fn cut_root(height: u64, digests: &[Hash32; 8]) -> Hash32 {
    let mut parts: Vec<u8> = height.to_be_bytes().to_vec();
    for (kind, d) in RecordKind::ALL.iter().zip(digests) {
        parts.push(kind.tag());
        parts.extend_from_slice(&d.0);
    }
    domain_sha256(CUT_DOMAIN, &[&parts])
}

impl Records {
    /// Digests in [`RecordKind::ALL`] order.
    pub fn digests(&self) -> OicResult<[Hash32; 8]> {
        Ok([
            record_digest(&self.order)?,
            record_digest(&self.authority)?,
            record_digest(&self.grant)?,
            record_digest(&self.epoch)?,
            record_digest(&self.invocation)?,
            record_digest(&self.nonce_claim)?,
            record_digest(&self.candidate)?,
            record_digest(&self.reservation)?,
        ])
    }
}

impl AuthorizationBundle {
    /// Seal `records` as the cut at `height` (what a finalized ETO state
    /// read yields; fixtures and tests build bundles with it).
    pub fn seal(height: u64, records: Records) -> OicResult<AuthorizationBundle> {
        let state_root = cut_root(height, &records.digests()?);
        fn st<T>(height: u64, state_root: Hash32, record: T) -> Option<Stamped<T>> {
            Some(Stamped { height, state_root, record })
        }
        Ok(AuthorizationBundle {
            height,
            state_root,
            order: st(height, state_root, records.order),
            authority: st(height, state_root, records.authority),
            grant: st(height, state_root, records.grant),
            epoch: st(height, state_root, records.epoch),
            invocation: st(height, state_root, records.invocation),
            nonce_claim: st(height, state_root, records.nonce_claim),
            candidate: st(height, state_root, records.candidate),
            reservation: st(height, state_root, records.reservation),
        })
    }

    /// The complete records, after checking each is present and stamped
    /// with this bundle's cut.
    fn records(&self) -> Result<Records, Refusal> {
        fn need<T: Clone>(b: &AuthorizationBundle, kind: RecordKind, s: &Option<Stamped<T>>) -> Result<T, Refusal> {
            let s = s.as_ref().ok_or(Refusal::Missing(kind))?;
            if s.height != b.height || s.state_root != b.state_root {
                return Err(Refusal::MixedSnapshot(kind));
            }
            Ok(s.record.clone())
        }
        Ok(Records {
            order: need(self, RecordKind::Order, &self.order)?,
            authority: need(self, RecordKind::Authority, &self.authority)?,
            grant: need(self, RecordKind::Grant, &self.grant)?,
            epoch: need(self, RecordKind::Epoch, &self.epoch)?,
            invocation: need(self, RecordKind::Invocation, &self.invocation)?,
            nonce_claim: need(self, RecordKind::NonceClaim, &self.nonce_claim)?,
            candidate: need(self, RecordKind::Candidate, &self.candidate)?,
            reservation: need(self, RecordKind::Reservation, &self.reservation)?,
        })
    }
}

/// The cut a validator trusts, read from its own finality source (never
/// from the requester), with ETO's heights from the same read.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FinalizedCut {
    pub height: u64,
    pub state_root: Hash32,
    pub durable: u64,
    pub head: u64,
}

impl FinalizedCut {
    pub fn heights(&self) -> EtoHeights {
        EtoHeights { durable: self.durable, head: self.head }
    }
}

// ---------------------------------------------------------------------------
// O02.06: authorization before mutation
// ---------------------------------------------------------------------------

/// Why a Release 0 co-sign stopped. Every variant except [`Refusal::Claim`]
/// and [`Refusal::Session`] is decided before any ledger write.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    Missing(RecordKind),
    /// The record is stamped with another height or state root.
    MixedSnapshot(RecordKind),
    /// The records do not recompute the trusted state root, or the bundle
    /// names another cut.
    Unauthenticated,
    NotFinal { height: u64, durable_height: u64 },
    Expired { expiry_height: u64, head_height: u64 },
    /// The reservation's binding is undecodable, unsupported or incomplete.
    Binding(OicError),
    /// A record belongs to another wallet.
    WrongOwner(RecordKind),
    /// The order's digest is not the binding's, or a field of the order
    /// differs from the binding.
    OrderDiffers(&'static str),
    BadOrderSignature,
    StaleRevision { bound: u64, current: u64 },
    Revoked,
    MandateMismatch,
    GrantMismatch,
    GrantNotOpen(GrantStatus),
    ExecutorMismatch,
    WrongEpoch { bound: u64, current: u64 },
    InvocationMismatch,
    SlotMismatch,
    CandidateMismatch,
    ReservationNotOpen,
    /// The session's participants are not an enrolled quorum of the executor key.
    Roster(String),
    /// The candidate failed a field or adapter check.
    Candidate(CosignAbort),
    /// The executed-mandate check refused a K02 call (D119).
    Mandate(MandateRefusal),
    /// The K02 call does not match the reserved spot binding.
    Spot(SpotField),
    /// The ledger refused or failed the digest-bound claim.
    Claim(OicError),
    /// The backend refused or failed the session.
    Session(OicError),
    /// A round message from outside the session, or for another session,
    /// key or key epoch. The session stays open.
    Sender(String),
    /// The round's fresh authorization commits to another binding than the
    /// one the session opened for.
    BindingChanged,
    /// Assembling, checking or recording the completed signature failed.
    Completion(OicError),
}

impl Refusal {
    /// A stable code for refusal transcripts.
    pub fn code(&self) -> String {
        match self {
            Refusal::Missing(k) => format!("missing:{k:?}"),
            Refusal::MixedSnapshot(k) => format!("mixed-snapshot:{k:?}"),
            Refusal::Unauthenticated => "unauthenticated".into(),
            Refusal::NotFinal { .. } => "not-final".into(),
            Refusal::Expired { .. } => "expired".into(),
            Refusal::Binding(e) => format!("binding:{:?}", e.code),
            Refusal::WrongOwner(k) => format!("wrong-owner:{k:?}"),
            Refusal::OrderDiffers(field) => format!("order-differs:{field}"),
            Refusal::BadOrderSignature => "bad-order-signature".into(),
            Refusal::StaleRevision { .. } => "stale-revision".into(),
            Refusal::Revoked => "revoked".into(),
            Refusal::MandateMismatch => "mandate-mismatch".into(),
            Refusal::GrantMismatch => "grant-mismatch".into(),
            Refusal::GrantNotOpen(s) => format!("grant-not-open:{s:?}"),
            Refusal::ExecutorMismatch => "executor-mismatch".into(),
            Refusal::WrongEpoch { .. } => "wrong-epoch".into(),
            Refusal::InvocationMismatch => "invocation-mismatch".into(),
            Refusal::SlotMismatch => "slot-mismatch".into(),
            Refusal::CandidateMismatch => "candidate-mismatch".into(),
            Refusal::ReservationNotOpen => "reservation-not-open".into(),
            Refusal::Roster(_) => "roster".into(),
            Refusal::Candidate(CosignAbort::Differs(f)) => format!("differs:{f:?}"),
            Refusal::Candidate(_) => "candidate".into(),
            Refusal::Mandate(m) => format!("mandate:{}", m.code()),
            Refusal::Spot(f) => format!("spot:{f:?}"),
            Refusal::Claim(e) => format!("claim:{:?}", e.code),
            Refusal::Session(e) => format!("session:{:?}", e.code),
            Refusal::Sender(_) => "sender".into(),
            Refusal::BindingChanged => "binding-changed".into(),
            Refusal::Completion(e) => format!("completion:{:?}", e.code),
        }
    }

    /// Whether this was decided before the party wrote to its ledger. For
    /// a refusal of [`ExecutorValidator::advance`] the claim already exists.
    pub fn before_ledger(&self) -> bool {
        !matches!(self, Refusal::Claim(_) | Refusal::Session(_) | Refusal::Completion(_))
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "release 0 co-sign refused: {}", self.code())
    }
}

impl std::error::Error for Refusal {}

/// A reservation whose complete authorization checked out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Authorization {
    pub binding: ReservationBinding,
    pub commitment: Hash32,
    /// The reservation in the form [`crate::check_candidate`] uses.
    pub reservation: FinalizedReservation,
    /// The order's one EVM action.
    pub action: OrderAction,
}

/// Check `bundle` against the cut the validator trusts, then the binding
/// against every record. Writes nothing.
///
/// Order: presence and one cut; authentication against `cut`; finality and
/// expiry (`head >= expiry` refuses, so expiry exactly at the head height
/// is refused); binding decode; ownership; authority (revoked, revision,
/// mandate); the EIP-712 order (digest, signer, every bound field, one EVM
/// action at the bound slot); grant; executor epoch; invocation;
/// nonce-slot claim; candidate commitment.
pub fn verify(bundle: &AuthorizationBundle, cut: &FinalizedCut) -> Result<Authorization, Refusal> {
    let r = bundle.records()?;
    if bundle.height != cut.height || bundle.state_root != cut.state_root {
        return Err(Refusal::Unauthenticated);
    }
    let digests = r.digests().map_err(|_| Refusal::Unauthenticated)?;
    if cut_root(bundle.height, &digests) != cut.state_root {
        return Err(Refusal::Unauthenticated);
    }
    if cut.height > cut.durable {
        return Err(Refusal::NotFinal { height: cut.height, durable_height: cut.durable });
    }
    let res = &r.reservation;
    if res.height > cut.height {
        return Err(Refusal::NotFinal { height: res.height, durable_height: cut.durable });
    }
    if cut.head >= res.expiry_height {
        return Err(Refusal::Expired { expiry_height: res.expiry_height, head_height: cut.head });
    }
    if !res.open {
        return Err(Refusal::ReservationNotOpen);
    }
    let b = ReservationBinding::decode(res.binding.as_slice()).map_err(Refusal::Binding)?;
    let commitment = b.commitment().map_err(Refusal::Binding)?;
    for (kind, owner) in [
        (RecordKind::Order, r.order.order.wallet),
        (RecordKind::Authority, r.authority.wallet),
        (RecordKind::Grant, r.grant.wallet),
        (RecordKind::Invocation, r.invocation.wallet),
        (RecordKind::NonceClaim, r.nonce_claim.wallet),
        (RecordKind::Candidate, r.candidate.wallet),
    ] {
        if owner != b.wallet {
            return Err(Refusal::WrongOwner(kind));
        }
    }
    let a = &r.authority;
    if a.revoked {
        return Err(Refusal::Revoked);
    }
    if a.revision != b.wallet_revision {
        return Err(Refusal::StaleRevision { bound: b.wallet_revision, current: a.revision });
    }
    if a.mandate != b.mandate {
        return Err(Refusal::MandateMismatch);
    }
    let o = &r.order.order;
    let digest = o.digest();
    if digest != b.signed_order_digest {
        return Err(Refusal::OrderDiffers("digest"));
    }
    match recover_order_signer(&digest, r.order.signature.as_slice()) {
        Some(signer) if signer[..] == *a.owner.as_slice() => {}
        _ => return Err(Refusal::BadOrderSignature),
    }
    let differs = [
        ("operation", o.operation != b.operation),
        ("wallet-revision", o.wallet_revision != b.wallet_revision),
        ("mandate", o.mandate != b.mandate),
        ("uih-root", o.uih_root != b.uih_root),
        ("grant", o.grant_id != b.grant.to_hex()),
    ];
    if let Some((field, _)) = differs.iter().find(|(_, d)| *d) {
        return Err(Refusal::OrderDiffers(field));
    }
    if cut.head >= o.action_expiry_height {
        return Err(Refusal::Expired { expiry_height: o.action_expiry_height, head_height: cut.head });
    }
    let action = match o.actions.iter().filter(|x| x.role == ROLE_EVM).collect::<Vec<_>>().as_slice() {
        [one] if one.nonce_slot.as_ref() == Some(&b.nonce_slot) => (*one).clone(),
        _ => return Err(Refusal::OrderDiffers("evm-action")),
    };
    if r.grant.grant != b.grant || r.grant.executor != b.executor {
        return Err(Refusal::GrantMismatch);
    }
    if r.grant.status != GrantStatus::Open {
        return Err(Refusal::GrantNotOpen(r.grant.status));
    }
    if r.epoch.executor != b.executor {
        return Err(Refusal::ExecutorMismatch);
    }
    if r.epoch.epoch != b.executor_epoch {
        return Err(Refusal::WrongEpoch { bound: b.executor_epoch, current: r.epoch.epoch });
    }
    let inv = &r.invocation;
    if inv.mandate != b.mandate || inv.binding != commitment || inv.slot != res.height {
        return Err(Refusal::InvocationMismatch);
    }
    if r.nonce_claim.slot != b.nonce_slot || r.nonce_claim.operation != b.operation || res.network != b.nonce_slot.network {
        return Err(Refusal::SlotMismatch);
    }
    if r.candidate.operation != b.operation || r.candidate.digest != b.candidate_digest {
        return Err(Refusal::CandidateMismatch);
    }
    let reservation = FinalizedReservation {
        expectation: CosignExpectation {
            wallet: b.wallet,
            operation: b.operation.clone(),
            network: res.network.clone(),
            asset: res.asset.clone(),
            target: match &res.spot {
                Some(spot) => CosignTarget::Spot(Box::new(spot.clone())),
                None => CosignTarget::Recipient(res.recipient.clone()),
            },
            amount: res.amount,
            fee_ceiling: res.fee_ceiling,
            nonce_slot: b.nonce_slot.clone(),
            expiry_height: res.expiry_height,
            reservation_height: res.height,
        },
        heights: cut.heights(),
    };
    Ok(Authorization { binding: b, commitment, reservation, action })
}

// ---------------------------------------------------------------------------
// O02.07: the exact EVM (or any adapter's) signing payload
// ---------------------------------------------------------------------------

/// What a checked candidate lets the executor key sign.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecutorCandidate {
    /// The one payload for the executor key, derived by the adapter.
    pub payload: NativeSigningPayload,
    /// The claim to record before the first share.
    pub claim: BoundNonceClaim,
}

/// Check `candidate` against an [`Authorization`] for the executor key in
/// `ctx` (O02.07, 0xTheSingularity/uvm#2343).
///
/// In order: the wallet in `ctx` is the bound executor and its key epoch is
/// the bound epoch; the operation; the adapter decodes the native bytes
/// (a candidate without bytes, only a digest, is refused here); network,
/// asset, recipient, amount and worst-case fee; the adapter verifies the
/// bytes against the exact reserved intent and re-derives the payload; the
/// nonce slot the bytes spend; the candidate digest; and last the order
/// action's payload digest of the derived payload. Writes nothing.
pub fn check_executor_candidate(
    adapter: &dyn ChainAdapter,
    candidate: &Candidate,
    ctx: &VerifyContext<'_>,
    auth: &Authorization,
) -> Result<ExecutorCandidate, Refusal> {
    let b = &auth.binding;
    let e = &auth.reservation.expectation;
    let differs = |f: Field| Refusal::Candidate(CosignAbort::Differs(f));
    if ctx.wallet.address != b.executor {
        return Err(Refusal::ExecutorMismatch);
    }
    if ctx.key.key_epoch.0 != b.executor_epoch {
        return Err(Refusal::WrongEpoch { bound: b.executor_epoch, current: ctx.key.key_epoch.0 });
    }
    if candidate.operation_family_id != b.operation {
        return Err(differs(Field::Operation));
    }
    let decoded = adapter.decode_candidate(candidate, ctx).map_err(|err| Refusal::Candidate(CosignAbort::Adapter(err)))?;
    if decoded.network_id() != &e.network {
        return Err(differs(Field::Network));
    }
    if decoded.asset() != &e.asset {
        return Err(differs(Field::Asset));
    }
    match &e.target {
        CosignTarget::Recipient(r) if !decoded.is_cancellation() && decoded.recipient() == r => {}
        _ => return Err(differs(Field::Target)),
    }
    if decoded.amount() != e.amount {
        return Err(differs(Field::Amount));
    }
    if decoded.max_native_fee() > e.fee_ceiling {
        return Err(differs(Field::FeeCeiling));
    }
    let intent = reserved_intent(candidate, ctx, e);
    let verified = adapter
        .verify_candidate(candidate, &AuthorizationTarget::Intent(&intent), ctx)
        .map_err(|err| Refusal::Candidate(CosignAbort::Adapter(err)))?;
    let payload = match verified.signing_payloads.iter().filter(|p| p.required_key_id == ctx.key.key_id).collect::<Vec<_>>().as_slice() {
        [one] => (*one).clone(),
        _ => return Err(Refusal::Candidate(CosignAbort::Adapter(OicError::unsupported("the executor signs exactly one payload")))),
    };
    let slot = NativeNonceSlot::from_resources(&verified.claims.resources).map_err(|err| Refusal::Candidate(CosignAbort::Adapter(err)))?;
    if slot != b.nonce_slot {
        return Err(differs(Field::NonceSlot));
    }
    let digest = candidate_digest(candidate);
    if digest != b.candidate_digest {
        return Err(Refusal::CandidateMismatch);
    }
    if payload_digest(&payload).ok() != Some(auth.action.payload_digest) {
        return Err(Refusal::OrderDiffers("payload"));
    }
    Ok(ExecutorCandidate { payload, claim: BoundNonceClaim { slot, operation: b.operation.clone(), candidate_digest: digest } })
}

/// Check a K02 `OrderAccount` candidate against an [`Authorization`] whose
/// reservation carries a [`SpotBinding`] (D119), for the executor key in
/// `ctx`.
///
/// In order: the wallet in `ctx` is the bound executor at the bound epoch;
/// the operation and network; the executed-mandate check
/// ([`check_mandate`]) over the bytes and the order [`verify`] authorized,
/// whose EVM action must name the mandate's digest (D100) and the slot
/// the bytes spend; the worst-case fee; the bound slot and candidate
/// digest; and last the spot binding the candidate presents against the
/// reserved one ([`check_binding`]). `inputs` may come from the requester:
/// the reserved binding pins the digests of its profile, manifest and
/// order. Writes nothing.
pub fn check_spot_candidate(candidate: &Candidate, ctx: &VerifyContext<'_>, auth: &Authorization, inputs: Option<&K02Inputs>) -> Result<ExecutorCandidate, Refusal> {
    let b = &auth.binding;
    let e = &auth.reservation.expectation;
    let differs = |f: Field| Refusal::Candidate(CosignAbort::Differs(f));
    let CosignTarget::Spot(reserved) = &e.target else {
        return Err(differs(Field::Target));
    };
    if ctx.wallet.address != b.executor {
        return Err(Refusal::ExecutorMismatch);
    }
    if ctx.key.key_epoch.0 != b.executor_epoch {
        return Err(Refusal::WrongEpoch { bound: b.executor_epoch, current: ctx.key.key_epoch.0 });
    }
    if candidate.operation_family_id != b.operation {
        return Err(differs(Field::Operation));
    }
    if ctx.profile.network_id != e.network {
        return Err(differs(Field::Network));
    }
    let inputs = inputs.ok_or(Refusal::Mandate(MandateRefusal::Adapter(OicError::invalid_request("a spot reservation needs the K02 call's inputs"))))?;
    // `verify` matched the order's digest, mandate, grant (D107) and its one
    // EVM action at the bound slot to the binding.
    let grant = b.grant.to_hex();
    let action = crate::mandate::OrderAction { payload_digest: &auth.action.payload_digest, nonce_slot: auth.action.nonce_slot.as_ref() };
    let view = OrderView { digest: b.signed_order_digest, mandate: &b.mandate, grant_id: &grant, evm_actions: vec![action] };
    let checked = check_mandate(candidate, ctx, ExecutedMandate::EvmK02(inputs), &view).map_err(Refusal::Mandate)?;
    if checked.worst_case_fee > e.fee_ceiling.0 {
        return Err(differs(Field::FeeCeiling));
    }
    if checked.nonce_slot != b.nonce_slot {
        return Err(differs(Field::NonceSlot));
    }
    if checked.candidate_digest != b.candidate_digest {
        return Err(Refusal::CandidateMismatch);
    }
    check_binding(reserved, &checked.binding(b.signed_order_digest, b.wallet_revision, b.executor_epoch)).map_err(Refusal::Spot)?;
    let claim = BoundNonceClaim { slot: checked.nonce_slot, operation: b.operation.clone(), candidate_digest: checked.candidate_digest };
    Ok(ExecutorCandidate { payload: checked.payload, claim })
}

// ---------------------------------------------------------------------------
// O02.09: the validator executor
// ---------------------------------------------------------------------------

/// What a coordinator asks one validator to sign for the executor.
#[derive(Clone, Debug)]
pub struct ExecutorRequest<'a> {
    pub session_id: SigningSessionId,
    pub bundle: &'a AuthorizationBundle,
    pub candidate: &'a Candidate,
    /// The validators taking part, in session order. No user party.
    pub participants: Vec<ParticipantId>,
    /// The K02 call's inputs, for a spot reservation ([`check_spot_candidate`]).
    pub k02: Option<&'a K02Inputs>,
}

/// What a validator keeps for one session it opened.
struct Session {
    participants: Vec<ParticipantId>,
    key_id: KeyId,
    key_epoch: Epoch,
    public_key: PublicKey,
    /// [`ReservationBinding::commitment`] the session opened for.
    commitment: Hash32,
    claim: BoundNonceClaim,
    payload: NativeSigningPayload,
    /// Set once this validator released its share; only [`ExecutorValidator::complete`] follows.
    shared: bool,
}

/// One validator of the executor key (O02.09, 0xTheSingularity/uvm#2345).
pub struct ExecutorValidator<'a> {
    pub provider: &'a dyn CryptoProvider,
    pub adapter: &'a dyn ChainAdapter,
    pub ledger: &'a dyn OneTimeStateLedger,
    pub generation: Epoch,
    sessions: std::sync::Mutex<BTreeMap<SigningSessionId, Session>>,
}

impl<'a> ExecutorValidator<'a> {
    pub fn new(provider: &'a dyn CryptoProvider, adapter: &'a dyn ChainAdapter, ledger: &'a dyn OneTimeStateLedger, generation: Epoch) -> Self {
        ExecutorValidator { provider, adapter, ledger, generation, sessions: Default::default() }
    }

    fn sessions(&self) -> std::sync::MutexGuard<'_, BTreeMap<SigningSessionId, Session>> {
        self.sessions.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Verify the bundle against `cut` (this validator's own read), check
    /// the candidate and the roster, record the digest-bound claim, and only
    /// then start the backend session for `ctx.key`. Returns its first step.
    ///
    /// When this validator's ledger already records a signature for the
    /// exact claim (a session completed before a restart or a lost reply),
    /// returns [`ProtocolStep::Complete`] with it and starts no session: the
    /// candidate is never signed again.
    pub fn open(&self, request: &ExecutorRequest<'_>, cut: &FinalizedCut, ctx: &VerifyContext<'_>) -> Result<ProtocolStep, Refusal> {
        let auth = verify(request.bundle, cut)?;
        let checked = match &auth.reservation.expectation.target {
            CosignTarget::Spot(_) => check_spot_candidate(request.candidate, ctx, &auth, request.k02)?,
            _ => check_executor_candidate(self.adapter, request.candidate, ctx, &auth)?,
        };
        roster(ctx.key, &request.participants)?;
        if let Some(held) = self.ledger.bound_nonce(&checked.claim.slot).map_err(Refusal::Claim)? {
            if let (true, Some(signature)) = (held.claim == checked.claim, held.signature) {
                return Ok(ProtocolStep::Complete(signature));
            }
        }
        self.ledger.claim_bound_nonce(&checked.claim).map_err(Refusal::Claim)?;
        let step = self
            .provider
            .start_signing_session(&request.session_id, &ctx.key.key_id, &checked.payload, &request.participants, self.ledger, self.generation)
            .map_err(Refusal::Session)?;
        let step = session_step(step)?;
        self.sessions().insert(
            request.session_id.clone(),
            Session {
                participants: request.participants.clone(),
                key_id: ctx.key.key_id.clone(),
                key_epoch: ctx.key.key_epoch,
                public_key: ctx.key.public_key.clone(),
                commitment: auth.commitment,
                claim: checked.claim,
                payload: checked.payload,
                shared: false,
            },
        );
        Ok(step)
    }

    /// Feed one peer message, with this round's fresh authorization: a
    /// bundle and cut this validator read itself, never the requester's.
    ///
    /// Every round checks, before the backend sees the message: the
    /// message's session, key and key epoch are the session's and its
    /// sender is one of the session's participants ([`Refusal::Sender`];
    /// the session stays open, so an outsider cannot end it); then the
    /// fresh bundle passes [`verify`] (revocation, revision, grant status,
    /// executor epoch, reservation still open, expiry against the fresh
    /// head) and commits to the same binding the session opened for
    /// ([`Refusal::BindingChanged`]). Any authorization failure aborts the
    /// session and no share leaves; the digest-bound claim stays.
    pub fn advance(&self, session_id: &SigningSessionId, message: &PeerMessage, fresh: &AuthorizationBundle, cut: &FinalizedCut) -> Result<ProtocolStep, Refusal> {
        let commitment = {
            let sessions = self.sessions();
            let s = sessions
                .get(session_id)
                .filter(|s| !s.shared)
                .ok_or_else(|| Refusal::Session(OicError::new(ErrorCode::NotFound, format!("no executor session {session_id} in progress"))))?;
            if message.session_id != *session_id || message.key_id != s.key_id || message.key_epoch != s.key_epoch {
                return Err(Refusal::Sender(format!("message for session {} key {} epoch {}", message.session_id, message.key_id, message.key_epoch)));
            }
            if !s.participants.contains(&message.from) {
                return Err(Refusal::Sender(format!("{} is not a participant of session {session_id}", message.from)));
            }
            s.commitment
        };
        let live = verify(fresh, cut).and_then(|auth| if auth.commitment == commitment { Ok(()) } else { Err(Refusal::BindingChanged) });
        if let Err(refusal) = live {
            self.abort(session_id);
            return Err(refusal);
        }
        let step = match self.provider.advance_protocol(session_id, message, self.ledger).map_err(Refusal::Session).and_then(session_step) {
            Ok(step) => step,
            Err(refusal) => {
                self.abort(session_id);
                return Err(refusal);
            }
        };
        match &step {
            ProtocolStep::Share(_) => {
                if let Some(s) = self.sessions().get_mut(session_id) {
                    s.shared = true;
                }
            }
            ProtocolStep::Complete(signature) => self.record(session_id, signature)?,
            _ => {}
        }
        Ok(step)
    }

    /// Assemble the session's signature from every participant's share,
    /// check it under the executor key over the session's payload, and
    /// record it with the digest-bound claim in this validator's ledger
    /// before returning it. From then on [`Self::open`] for the same claim
    /// returns this signature instead of signing again, across restarts.
    /// Call it on a validator that released its share in the session.
    pub fn complete(&self, session_id: &SigningSessionId, shares: &[(ParticipantId, Bytes)]) -> Result<SignatureBytes, Refusal> {
        if !self.sessions().get(session_id).is_some_and(|s| s.shared) {
            return Err(Refusal::Completion(OicError::new(ErrorCode::NotFound, format!("no shared executor session {session_id}"))));
        }
        let signature = self.provider.aggregate(session_id, shares).map_err(Refusal::Completion)?;
        self.record(session_id, &signature)?;
        Ok(signature)
    }

    /// Check `signature` and record it; the session ends either way.
    fn record(&self, session_id: &SigningSessionId, signature: &SignatureBytes) -> Result<(), Refusal> {
        let s = self
            .sessions()
            .remove(session_id)
            .ok_or_else(|| Refusal::Completion(OicError::new(ErrorCode::NotFound, format!("no executor session {session_id}"))))?;
        self.provider.verify_result(&s.public_key, &s.payload, signature).map_err(Refusal::Completion)?;
        self.ledger.record_bound_signature(&s.claim, signature).map_err(Refusal::Completion)
    }

    /// Stop a session that will not finish. The digest-bound claim stays.
    pub fn abort(&self, session_id: &SigningSessionId) {
        if self.sessions().remove(session_id).is_some() {
            let _ = self.provider.abort_session(session_id, "abandoned by the executor driver");
        }
    }
}

/// The participants must be distinct enrolled validators of the executor
/// key, number at least its threshold, and hold no user party. The backend
/// refuses a session that does not include its own participant.
fn roster(key: &KeyDescriptor, participants: &[ParticipantId]) -> Result<(), Refusal> {
    let distinct: std::collections::BTreeSet<&ParticipantId> = participants.iter().collect();
    if distinct.len() != participants.len() {
        return Err(Refusal::Roster("a participant repeats".into()));
    }
    if let Some(p) = participants.iter().find(|p| is_user_participant(p) || !key.participants.contains(p)) {
        return Err(Refusal::Roster(format!("{p} is not an enrolled validator of {}", key.key_id)));
    }
    if participants.len() < usize::from(key.threshold) {
        return Err(Refusal::Roster(format!("{} participants are below the threshold {}", participants.len(), key.threshold)));
    }
    Ok(())
}

fn session_step(step: ProtocolStep) -> Result<ProtocolStep, Refusal> {
    match step {
        ProtocolStep::Aborted(reason) => Err(Refusal::Session(OicError::new(ErrorCode::Internal, reason))),
        step => Ok(step),
    }
}

// ---------------------------------------------------------------------------
// O02.10: recovery after an interruption
// ---------------------------------------------------------------------------

/// Where a restarted coordinator stands for one checked candidate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Resume {
    /// No claim at the slot in this ledger: start a session.
    Fresh,
    /// Claimed for exactly these bytes, no recorded result: the outcome is
    /// uncertain. Run a session again for the same bytes only; the nonce is
    /// never freed.
    Claimed,
    /// Completed before the interruption: return this signature, never sign again.
    Completed(SignatureBytes),
}

/// Revalidate a request after a restart, then read `ledger` (O02.10,
/// 0xTheSingularity/uvm#2346). Validators record a completed signature in
/// their own ledgers ([`ExecutorValidator::complete`]) and answer a later
/// [`ExecutorValidator::open`] with it, so the no-second-signature rule
/// holds even when the coordinator's ledger missed the result. Authorization is checked
/// again first, so a revoked or expired reservation stops recovery even
/// when a claim exists. A claim at the slot for other bytes or another
/// operation is refused ([`Refusal::Claim`] with `ResourceConflict`).
pub fn recover_session(
    adapter: &dyn ChainAdapter,
    ledger: &dyn OneTimeStateLedger,
    bundle: &AuthorizationBundle,
    cut: &FinalizedCut,
    candidate: &Candidate,
    ctx: &VerifyContext<'_>,
) -> Result<(ExecutorCandidate, Resume), Refusal> {
    let auth = verify(bundle, cut)?;
    let checked = check_executor_candidate(adapter, candidate, ctx, &auth)?;
    let resume = match ledger.bound_nonce(&checked.claim.slot).map_err(Refusal::Claim)? {
        None => Resume::Fresh,
        Some(held) if held.claim != checked.claim => {
            return Err(Refusal::Claim(OicError::resource_conflict("the slot is bound to another operation or other bytes")))
        }
        Some(held) => held.signature.map_or(Resume::Claimed, Resume::Completed),
    };
    Ok((checked, resume))
}

// ---------------------------------------------------------------------------
// O02.04: a lost invocation acknowledgment
// ---------------------------------------------------------------------------

/// What authenticated finalized evidence says about one operation's
/// reservation, read by wallet and stable operation id.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReservationLookup {
    /// No evidence could be read.
    Unavailable,
    /// No reservation for the operation in any block through `through`.
    Absent { through: u64 },
    /// A reservation with this binding commitment is finalized.
    Present { through: u64, commitment: Hash32 },
}

/// The recovery decision for an invocation whose reply never came.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReservationRecovery {
    /// Evidence is missing or behind the target slot: submit nothing.
    Wait,
    /// The original reservation committed: reuse it, no second debit.
    Recover,
    /// Absence is proven through the target slot: one fresh invocation for
    /// the same operation and candidate is permitted at a later slot.
    FreshInvocation,
    /// Another binding committed for the operation: stop.
    Conflict,
}

/// Decide after a timeout on the invocation that targeted `target_slot`
/// with binding `expected` (O02.04, 0xTheSingularity/uvm#2340). Stateless:
/// a restarted driver that kept `(operation, expected, target_slot)` decides
/// the same way. A duplicate-admission refusal from ETO is answered by
/// looking the reservation up and calling this, never by another invocation.
pub fn recover_reservation(target_slot: u64, expected: &Hash32, lookup: &ReservationLookup) -> ReservationRecovery {
    match *lookup {
        ReservationLookup::Present { commitment, .. } if commitment == *expected => ReservationRecovery::Recover,
        ReservationLookup::Present { .. } => ReservationRecovery::Conflict,
        ReservationLookup::Absent { through } if through >= target_slot => ReservationRecovery::FreshInvocation,
        ReservationLookup::Absent { .. } | ReservationLookup::Unavailable => ReservationRecovery::Wait,
    }
}
