//! # The production cut verifier (uvm O05, #2148; decisions D98, D99)
//!
//! **Not audited; never use with real funds.**
//!
//! [`Release0Cut`] is the [`CutVerifier`] a signer sidecar runs. Its trust
//! root is a [`CutAnchor`] from the sidecar's configuration (D98): the ETO
//! network id and the ECDSA validator set of one epoch, whose commitment is
//! uvm's `ecdsa_validator_set_commitment_v2`, as
//! `hilsa_getValidatorSet {scheme: "ecdsa"}` serves it.
//!
//! The cut is authenticated with the trust D51 uses for receipts (D99, no
//! consensus change). A binding's proof is a [`CutProof`]:
//!
//! 1. a destination ECDSA V2 gateway certificate (`HILSA_GATEWAY_CERT_V2`,
//!    [`gateway_certificate_digest_v2`]) over the interop root of ETO block
//!    `H`, signed by members of the anchored roster holding more than two
//!    thirds of its stake;
//! 2. the root's opening ([`InteropOpening`]), whose `eto_state` is the
//!    certified schema-v1 logical-state root of block `H`;
//! 3. a 256-sibling logical-state branch from that root to the
//!    reservation's cut account ([`cut_account_key`], owned by the CAP
//!    program), whose data names the height and state root of the cut's
//!    records ([`CutRecord`]);
//! 4. those records ([`AuthorizationBundle`]), which O02's
//!    [`release0::verify`] checks against the cut `{records height, records
//!    root, durable H, head}`.
//!
//! Then every binding field must equal the authorization: wallet,
//! operation, network, nonce slot, reservation and expiry heights,
//! authority revision, key epoch and order digest. The binding's
//! `cut.durable` is `H`, its `cut.state_commitment` is the certified interop
//! root hash, and its `cut.head` is at least `H`.
//!
//! The logical-state hashing ports uvm `runtime/src/logical_state.rs`
//! (schema v1) and is pinned to its golden roots. The cut account is a
//! proposed layout: no uvm producer writes it yet.
//!
//! Verify: `cargo test --locked -p oic-cosign --test o05_release0_cut`

use crate::finalized::{AuthenticatedOrder, Binding, CutVerifier};
use crate::release0::{self, AuthorizationBundle, FinalizedCut};
use oic_domain_types::*;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use sha3::{Digest, Keccak256};
use std::collections::BTreeSet;

/// Domain tag of the roster commitment, as uvm's
/// `ecdsa_validator_set_commitment_v2`.
pub const SET_TAG: &[u8] = b"HILSA_ECDSA_SET_V2";
/// Domain tag of the destination ECDSA V2 statement.
pub const GATEWAY_CERT_TAG: &[u8] = b"HILSA_GATEWAY_CERT_V2";
/// Domain tag of the interop root hash.
pub const INTEROP_ROOT_TAG: &[u8] = b"HILSA_INTEROP_ROOT_V1";
/// Largest roster an anchor may hold.
pub const MAX_ROSTER: usize = 256;
/// Depth of the logical-state tree, and siblings in a branch.
pub const LOGICAL_STATE_DEPTH: usize = 256;
/// The only logical-state schema version accepted.
pub const LOGICAL_STATE_SCHEMA_VERSION: u16 = 1;
/// uvm's `CAP_PROGRAM_ID`: owner of the cut account.
pub const CAP_PROGRAM_ID: [u8; 32] = {
    let mut id = [0xff; 32];
    id[31] = 0x08;
    id
};
/// Terminated domain that opens the cut account's data.
pub const CUT_ACCOUNT_DOMAIN: &[u8] = b"R0_COSIGN_CUT_V1\0";
/// Terminated domain of [`cut_account_key`].
pub const CUT_KEY_DOMAIN: &[u8] = b"R0_COSIGN_CUT_KEY_V1\0";

const SCHEMA_DOMAIN: &[u8] = b"eto.logical-state.schema\0";
const LEAF_DOMAIN: &[u8] = b"eto.logical-state.leaf\0";
const INTERNAL_DOMAIN: &[u8] = b"eto.logical-state.internal\0";
const EMPTY_DOMAIN: &[u8] = b"eto.logical-state.empty\0";
const SCHEMA_DESCRIPTION_V1: &[u8] = b"hash=sha256;framing=u64be-domain-length|domain|each(u64be-field-length|field);domains=eto.logical-state.{schema,leaf,internal,empty}\\0;depth=256;path=raw-pubkey-msb-first;account=u16be-version|pubkey32|u64be-lamports|u64be-data-length|data|owner32|u8-executable|u64be-rent-epoch;empty=H(empty,schema,u16be-depth);leaf=H(leaf,schema,account);internal=H(internal,schema,u16be-depth,left,right);both-empty-parent=empty-at-parent-depth";

fn keccak(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Keccak256::new();
    parts.iter().for_each(|p| h.update(p));
    h.finalize().into()
}

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    parts.iter().for_each(|p| h.update(p));
    h.finalize().into()
}

fn word(v: u64) -> [u8; 32] {
    let mut w = [0; 32];
    w[24..].copy_from_slice(&v.to_be_bytes());
    w
}

fn refused(why: impl Into<String>) -> OicError {
    OicError::new(ErrorCode::InvalidRequest, why.into())
}

// ─── the anchor (D98) ────────────────────────────────────────────────────────

/// One roster member: its Ethereum address and stake.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnchorValidator {
    /// 20-byte address, `0x`-prefixed hex in JSON.
    pub eth_address: Bytes,
    pub stake: u64,
}

/// The sidecar's trust root for one validator-set epoch. Load it from
/// configuration (JSON shown) and build the verifier with
/// [`Release0Cut::new`]:
///
/// ```json
/// {
///   "networkId": "<64 hex: SHA-256 of the ETO genesis document>",
///   "epoch": 1,
///   "setCommitment": "<64 hex: ecdsa_validator_set_commitment_v2>",
///   "validators": [{ "eth_address": "0x<40 hex>", "stake": 250000 }]
/// }
/// ```
///
/// Signature indices in a [`CutProof`] are positions in `validators`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CutAnchor {
    pub network_id: Hash32,
    pub epoch: u64,
    pub set_commitment: Hash32,
    /// In installed (signer-index) order; the commitment depends on it.
    pub validators: Vec<AnchorValidator>,
}

impl CutAnchor {
    /// `keccak(SET_TAG || word(n))`, then `c = keccak(c || address ||
    /// word(stake))` for each validator in order.
    pub fn commitment(&self) -> Hash32 {
        let mut c = keccak(&[SET_TAG, &word(self.validators.len() as u64)]);
        for v in &self.validators {
            c = keccak(&[&c, v.eth_address.as_slice(), &word(v.stake)]);
        }
        Hash32(c)
    }
}

// ─── the certificate (D99) ───────────────────────────────────────────────────

/// The destination a gateway certificate was signed for. Any destination
/// does: the quorum signs the same root for each.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayDestination {
    /// Hilsa catalog chain id.
    pub dst: u32,
    /// EIP-155 chain id of the destination EVM.
    pub domain_chain_id: u64,
    /// 20-byte `HilsaGateway` address.
    pub gateway: Bytes,
}

/// uvm's `gateway_certificate_digest_v2`: `keccak("\x19Ethereum Signed
/// Message:\n32" || keccak(GATEWAY_CERT_TAG || network_id || word(chain id) ||
/// gateway || u32be(dst) || u64be(epoch) || set_commitment || root))`.
pub fn gateway_certificate_digest_v2(
    network_id: &Hash32,
    destination: &GatewayDestination,
    epoch: u64,
    set_commitment: &Hash32,
    root: &Hash32,
) -> Hash32 {
    let statement = keccak(&[
        GATEWAY_CERT_TAG,
        &network_id.0,
        &word(destination.domain_chain_id),
        destination.gateway.as_slice(),
        &destination.dst.to_be_bytes(),
        &epoch.to_be_bytes(),
        &set_commitment.0,
        &root.0,
    ]);
    Hash32(keccak(&[b"\x19Ethereum Signed Message:\n32", &statement]))
}

/// The interop-root preimage the certificate's root opens (uvm
/// `GatewayOpening`; a zero history root).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InteropOpening {
    pub eto_block: u64,
    /// The certified schema-v1 logical-state root of `eto_block`.
    pub eto_state: Hash32,
    pub chains_root: Hash32,
    pub outbox_root: Hash32,
    pub registries_root: Hash32,
}

impl InteropOpening {
    /// `SHA-256(INTEROP_ROOT_TAG || u64be(eto_block) || eto_state ||
    /// chains_root || outbox_root || registries_root)`.
    pub fn root_hash(&self) -> Hash32 {
        Hash32(sha256(&[
            INTEROP_ROOT_TAG,
            &self.eto_block.to_be_bytes(),
            &self.eto_state.0,
            &self.chains_root.0,
            &self.outbox_root.0,
            &self.registries_root.0,
        ]))
    }
}

/// The address `signature` (65 bytes `r || s || v`, `v` 0, 1, 27 or 28)
/// recovers to over `digest`, as uvm's `recover_eth_address`.
pub fn recover_eth_address(digest: &Hash32, signature: &[u8]) -> Option<[u8; 20]> {
    let [rs @ .., v] = signature else { return None };
    if signature.len() != 65 {
        return None;
    }
    let v = match v {
        0 | 1 => *v,
        27 | 28 => v - 27,
        _ => return None,
    };
    let sig = k256::ecdsa::Signature::from_slice(rs).ok()?;
    let key = k256::ecdsa::VerifyingKey::recover_from_prehash(
        &digest.0,
        &sig,
        k256::ecdsa::RecoveryId::from_byte(v)?,
    )
    .ok()?;
    let point = key.to_encoded_point(false);
    keccak(&[&point.as_bytes()[1..]])[12..].try_into().ok()
}

// ─── logical state (uvm schema v1) ───────────────────────────────────────────

/// One logical-state account, in uvm's `Account` field order.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogicalAccount {
    pub lamports: u64,
    pub data: Bytes,
    pub owner: Hash32,
    pub executable: bool,
    pub rent_epoch: u64,
}

fn tagged_hash(domain: &[u8], fields: &[&[u8]]) -> Hash32 {
    let mut h = Sha256::new();
    h.update((domain.len() as u64).to_be_bytes());
    h.update(domain);
    for f in fields {
        h.update((f.len() as u64).to_be_bytes());
        h.update(f);
    }
    Hash32(h.finalize().into())
}

/// The schema-v1 descriptor digest.
pub fn logical_schema_digest() -> Hash32 {
    tagged_hash(
        SCHEMA_DOMAIN,
        &[
            &LOGICAL_STATE_SCHEMA_VERSION.to_be_bytes(),
            &(LOGICAL_STATE_DEPTH as u16).to_be_bytes(),
            SCHEMA_DESCRIPTION_V1,
        ],
    )
}

/// The empty subtree hash at `depth` (0 is the root, 256 a leaf).
pub fn logical_empty_hash(depth: usize) -> Hash32 {
    tagged_hash(
        EMPTY_DOMAIN,
        &[&logical_schema_digest().0, &(depth as u16).to_be_bytes()],
    )
}

/// The leaf hash of `account` at `key`.
pub fn logical_leaf_hash(key: &Hash32, account: &LogicalAccount) -> Hash32 {
    let mut encoded = Vec::with_capacity(91 + account.data.as_slice().len());
    encoded.extend_from_slice(&LOGICAL_STATE_SCHEMA_VERSION.to_be_bytes());
    encoded.extend_from_slice(&key.0);
    encoded.extend_from_slice(&account.lamports.to_be_bytes());
    encoded.extend_from_slice(&(account.data.as_slice().len() as u64).to_be_bytes());
    encoded.extend_from_slice(account.data.as_slice());
    encoded.extend_from_slice(&account.owner.0);
    encoded.push(u8::from(account.executable));
    encoded.extend_from_slice(&account.rent_epoch.to_be_bytes());
    tagged_hash(LEAF_DOMAIN, &[&logical_schema_digest().0, &encoded])
}

/// The parent at `depth` of `left` and `right`; two empty children give the
/// empty hash at `depth`.
pub fn logical_parent_hash(depth: usize, left: &Hash32, right: &Hash32) -> Hash32 {
    let empty = logical_empty_hash(depth + 1);
    if *left == empty && *right == empty {
        return logical_empty_hash(depth);
    }
    tagged_hash(
        INTERNAL_DOMAIN,
        &[
            &logical_schema_digest().0,
            &(depth as u16).to_be_bytes(),
            &left.0,
            &right.0,
        ],
    )
}

/// The root `siblings` (root to leaf, exactly 256) reconstruct for
/// `account` at `key`, as uvm's `verify_logical_state_proof`.
pub fn logical_root(key: &Hash32, account: &LogicalAccount, siblings: &[Hash32]) -> Option<Hash32> {
    if siblings.len() != LOGICAL_STATE_DEPTH {
        return None;
    }
    let mut current = logical_leaf_hash(key, account);
    for depth in (0..LOGICAL_STATE_DEPTH).rev() {
        let bit = (key.0[depth / 8] >> (7 - depth % 8)) & 1;
        let sibling = &siblings[depth];
        current = if bit == 0 {
            logical_parent_hash(depth, &current, sibling)
        } else {
            logical_parent_hash(depth, sibling, &current)
        };
    }
    Some(current)
}

// ─── the cut account ─────────────────────────────────────────────────────────

/// The logical-state key of the cut account of `(wallet, operation)`:
/// `SHA-256(CUT_KEY_DOMAIN || wallet || u16be(len) || operation)`. A
/// hash-derived key has no signer, so only its owner program writes it.
pub fn cut_account_key(wallet: &Hash32, operation: &OperationFamilyId) -> Hash32 {
    let op = operation.as_str().as_bytes();
    Hash32(sha256(&[
        CUT_KEY_DOMAIN,
        &wallet.0,
        &(op.len() as u16).to_be_bytes(),
        op,
    ]))
}

/// What the cut account holds: the height and state root of the
/// reservation's records ([`release0::cut_root`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CutRecord {
    pub height: u64,
    pub state_root: Hash32,
}

impl CutRecord {
    /// `CUT_ACCOUNT_DOMAIN || u64be(height) || state_root`.
    pub fn encode(&self) -> Vec<u8> {
        [
            CUT_ACCOUNT_DOMAIN,
            &self.height.to_be_bytes(),
            &self.state_root.0,
        ]
        .concat()
    }

    pub fn decode(bytes: &[u8]) -> Option<CutRecord> {
        let rest = bytes.strip_prefix(CUT_ACCOUNT_DOMAIN)?;
        if rest.len() != 40 {
            return None;
        }
        Some(CutRecord {
            height: u64::from_be_bytes(rest[..8].try_into().ok()?),
            state_root: Hash32(rest[8..].try_into().ok()?),
        })
    }
}

// ─── the proof and the verifier ──────────────────────────────────────────────

/// One signature of the certificate: the signer's index in the anchor's
/// roster and its 65-byte `r || s || v`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexedSignature {
    pub index: u32,
    pub signature: Bytes,
}

/// What a node puts in [`Binding::proof`] (canonical CBOR).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CutProof {
    pub opening: InteropOpening,
    pub destination: GatewayDestination,
    /// Strictly ascending by index.
    pub signatures: Vec<IndexedSignature>,
    /// The cut account at `opening.eto_block`.
    pub account: LogicalAccount,
    /// Root to leaf, exactly [`LOGICAL_STATE_DEPTH`].
    pub siblings: Vec<Hash32>,
    /// The records the account's [`CutRecord`] names.
    pub bundle: AuthorizationBundle,
}

impl CutProof {
    pub fn encode(&self) -> OicResult<Bytes> {
        Ok(Bytes(oic_canonical_encoding::canonical_bytes(self)?))
    }

    pub fn decode(bytes: &[u8]) -> OicResult<CutProof> {
        oic_canonical_encoding::from_canonical_bytes(bytes)
    }
}

/// The production [`CutVerifier`], anchored on one validator-set epoch.
#[derive(Clone, Debug)]
pub struct Release0Cut {
    anchor: CutAnchor,
    total_stake: u128,
}

impl Release0Cut {
    /// Refuses an anchor whose roster is empty or over [`MAX_ROSTER`],
    /// holds an address that is not 20 bytes, is zero or appears twice, a
    /// zero stake, or does not hash to its `set_commitment`.
    pub fn new(anchor: CutAnchor) -> OicResult<Release0Cut> {
        if anchor.validators.is_empty() || anchor.validators.len() > MAX_ROSTER {
            return Err(refused("anchor roster size is out of range"));
        }
        let mut seen = BTreeSet::new();
        for v in &anchor.validators {
            if v.eth_address.as_slice().len() != 20 || v.eth_address.as_slice() == [0; 20] {
                return Err(refused("anchor address is not a 20-byte non-zero address"));
            }
            if !seen.insert(v.eth_address.as_slice()) {
                return Err(refused("anchor address appears twice"));
            }
            if v.stake == 0 {
                return Err(refused("anchor validator has no stake"));
            }
        }
        if anchor.commitment() != anchor.set_commitment {
            return Err(refused("anchor roster does not hash to its set commitment"));
        }
        let total_stake = anchor.validators.iter().map(|v| v.stake as u128).sum();
        Ok(Release0Cut {
            anchor,
            total_stake,
        })
    }

    pub fn anchor(&self) -> &CutAnchor {
        &self.anchor
    }

    /// The digest this anchor's validators sign for `root` at `destination`.
    pub fn digest(&self, destination: &GatewayDestination, root: &Hash32) -> Hash32 {
        gateway_certificate_digest_v2(
            &self.anchor.network_id,
            destination,
            self.anchor.epoch,
            &self.anchor.set_commitment,
            root,
        )
    }

    fn certified(&self, proof: &CutProof) -> OicResult<()> {
        if proof.destination.gateway.as_slice().len() != 20 {
            return Err(refused("gateway is not a 20-byte address"));
        }
        let digest = self.digest(&proof.destination, &proof.opening.root_hash());
        let mut last: Option<u32> = None;
        let mut signed: u128 = 0;
        for s in &proof.signatures {
            if last.is_some_and(|l| s.index <= l) {
                return Err(refused(format!(
                    "certificate indices are not strictly ascending at {}",
                    s.index
                )));
            }
            last = Some(s.index);
            let member = self
                .anchor
                .validators
                .get(s.index as usize)
                .ok_or_else(|| {
                    refused(format!("signer {} is not in the anchored roster", s.index))
                })?;
            if recover_eth_address(&digest, s.signature.as_slice()).map(|a| a.to_vec())
                != Some(member.eth_address.0.clone())
            {
                return Err(refused(format!(
                    "signature {} does not recover to its roster member",
                    s.index
                )));
            }
            signed += member.stake as u128;
        }
        if signed * 3 <= self.total_stake * 2 {
            return Err(refused(format!(
                "root signed by {signed} of {} stake, more than two thirds needed",
                self.total_stake
            )));
        }
        Ok(())
    }

    fn authorize(&self, binding: &Binding) -> OicResult<AuthenticatedOrder> {
        let proof = CutProof::decode(binding.proof.as_slice())?;
        self.certified(&proof)?;
        let o = &proof.opening;
        let b = &binding.cut;
        if b.durable != o.eto_block || b.state_commitment != o.root_hash() || b.head < b.durable {
            return Err(refused("binding cut is not the certified root"));
        }
        let key = cut_account_key(&binding.wallet.0, &binding.operation);
        if logical_root(&key, &proof.account, &proof.siblings) != Some(o.eto_state) {
            return Err(refused("cut account is not in the certified logical state"));
        }
        if proof.account.owner.0 != CAP_PROGRAM_ID {
            return Err(refused("cut account is not owned by the CAP program"));
        }
        let record = CutRecord::decode(proof.account.data.as_slice())
            .ok_or_else(|| refused("cut account data is malformed"))?;
        // The certified block is durable; the binding's head can only be later.
        let cut = FinalizedCut {
            height: record.height,
            state_root: record.state_root,
            durable: o.eto_block,
            head: b.head,
        };
        let auth = release0::verify(&proof.bundle, &cut).map_err(|r| refused(r.to_string()))?;
        let (a, e) = (&auth.binding, &auth.reservation.expectation);
        let differs = [
            ("wallet", binding.wallet != a.wallet),
            ("operation", binding.operation != a.operation),
            ("network", binding.network != e.network),
            ("nonce_slot", binding.nonce_slot != a.nonce_slot),
            (
                "reservation_height",
                binding.reservation_height != e.reservation_height,
            ),
            ("expiry_height", binding.expiry_height != e.expiry_height),
            (
                "authority_revision",
                binding.authority_revision != a.wallet_revision,
            ),
            ("key_epoch", binding.key_epoch.0 != a.executor_epoch),
            (
                "order_digest",
                binding.order_digest != a.signed_order_digest,
            ),
        ];
        if let Some((field, _)) = differs.iter().find(|(_, d)| *d) {
            return Err(refused(format!(
                "binding {field} differs from the finalized authorization"
            )));
        }
        // `release0::verify` refused a missing order or authority record.
        let (Some(order), Some(authority)) = (proof.bundle.order, proof.bundle.authority) else {
            return Err(refused("cut has no order or authority record"));
        };
        let owner = authority
            .record
            .owner
            .as_slice()
            .try_into()
            .map_err(|_| refused("owner is not a 20-byte address"))?;
        Ok(AuthenticatedOrder {
            order: order.record,
            owner,
            candidate_digest: a.candidate_digest,
            executor: a.executor.clone(),
        })
    }
}

impl CutVerifier for Release0Cut {
    fn verify(&self, binding: &Binding) -> OicResult<()> {
        self.authorize(binding).map(|_| ())
    }

    fn authenticated_order(&self, binding: &Binding) -> OicResult<AuthenticatedOrder> {
        self.authorize(binding)
    }
}
