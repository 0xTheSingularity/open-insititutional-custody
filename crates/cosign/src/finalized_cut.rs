//! # The production cut verifier (uvm O05, #2148)
//!
//! **Not audited; never use with real funds.**
//!
//! [`Release0Cut`] is the [`CutVerifier`] a signer sidecar runs. Its trust
//! root is a [`CutAnchor`] from the sidecar's configuration: the ETO network
//! id and the ECDSA validator set of one epoch (generation), the same roster
//! and keys that sign destination ECDSA V2 certificates. Its commitment is
//! uvm's `ecdsa_validator_set_commitment_v2`, so the anchor's
//! `setCommitment` is what `hilsa_getValidatorSet {scheme: "ecdsa"}` serves.
//!
//! A binding's proof is a [`CutProof`]: the finalized cut, the validators'
//! signatures over [`cut_certificate_digest`], and the cut's eight records
//! ([`AuthorizationBundle`]). [`Release0Cut`] refuses, before any signer
//! work:
//!
//! * a proof that is not a canonical [`CutProof`];
//! * a certificate whose signatures do not each recover (65 bytes, `v` 27
//!   or 28, low `s`) to a roster member, strictly ascending by address, with
//!   signed stake above two thirds of the roster's;
//! * a binding whose cut is not the certified cut;
//! * anything O02's [`release0::verify`] refuses about the records:
//!   missing or mixed records, a root they do not recompute, finality,
//!   expiry, a closed reservation, revocation, the owner's EIP-712 order
//!   and signature, grant, executor epoch, invocation, nonce claim and
//!   candidate record;
//! * a binding field that differs from that authorization: wallet,
//!   operation, network, nonce slot, reservation and expiry heights,
//!   authority revision, key epoch and order digest.
//!
//! It cannot compare `binding.candidate_commitment` with O02's candidate
//! digest without the candidate (decision D96 is open). The executor check
//! binds the candidate's bytes to the commitment and the owner's order to
//! the payload derived from them.
//!
//! The cut statement ([`CUT_CERT_TAG`]) is new: no uvm node signs it yet.
//!
//! Verify: `cargo test --locked -p oic-cosign --test o05_release0_cut`

use crate::finalized::{AuthenticatedOrder, Binding, CutVerifier};
use crate::release0::{self, recover_order_signer, AuthorizationBundle, FinalizedCut};
use oic_domain_types::*;
use serde::{Deserialize, Serialize};
use sha3::{Digest, Keccak256};
use std::collections::BTreeSet;

/// Domain tag of the roster commitment, as uvm's
/// `ecdsa_validator_set_commitment_v2`.
pub const SET_TAG: &[u8] = b"HILSA_ECDSA_SET_V2";
/// Domain tag of the cut statement the validators sign.
pub const CUT_CERT_TAG: &[u8] = b"OIC_ETO_CUT_CERT_V1";
/// Largest roster an anchor may hold.
pub const MAX_ROSTER: usize = 256;

fn keccak(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Keccak256::new();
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
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CutAnchor {
    pub network_id: Hash32,
    pub epoch: u64,
    pub set_commitment: Hash32,
    /// In installed order; the commitment depends on it.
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

/// The EIP-191 digest validators sign for `cut`:
/// `keccak("\x19Ethereum Signed Message:\n32" || keccak(CUT_CERT_TAG ||
/// network_id || u64be(epoch) || set_commitment || word(height) ||
/// word(durable) || word(head) || state_root))`.
pub fn cut_certificate_digest(
    network_id: &Hash32,
    epoch: u64,
    set_commitment: &Hash32,
    cut: &FinalizedCut,
) -> Hash32 {
    let statement = keccak(&[
        CUT_CERT_TAG,
        &network_id.0,
        &epoch.to_be_bytes(),
        &set_commitment.0,
        &word(cut.height),
        &word(cut.durable),
        &word(cut.head),
        &cut.state_root.0,
    ]);
    Hash32(keccak(&[b"\x19Ethereum Signed Message:\n32", &statement]))
}

/// What a node puts in [`Binding::proof`] (canonical CBOR).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CutProof {
    /// The cut every record was read at; the binding's cut is `height =
    /// durable`, `head`, `state_root`.
    pub cut: FinalizedCut,
    /// 65-byte `r || s || v` signatures over [`cut_certificate_digest`],
    /// strictly ascending by signer address.
    pub signatures: Vec<Bytes>,
    /// The cut's records.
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
    /// holds an address that is not 20 bytes or appears twice, a zero
    /// stake, or does not hash to its `set_commitment`.
    pub fn new(anchor: CutAnchor) -> OicResult<Release0Cut> {
        if anchor.validators.is_empty() || anchor.validators.len() > MAX_ROSTER {
            return Err(refused("anchor roster size is out of range"));
        }
        let mut seen = BTreeSet::new();
        for v in &anchor.validators {
            if v.eth_address.as_slice().len() != 20 {
                return Err(refused("anchor address is not 20 bytes"));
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

    /// The digest this anchor's validators sign for `cut`.
    pub fn digest(&self, cut: &FinalizedCut) -> Hash32 {
        cut_certificate_digest(
            &self.anchor.network_id,
            self.anchor.epoch,
            &self.anchor.set_commitment,
            cut,
        )
    }

    fn certified(&self, proof: &CutProof) -> OicResult<()> {
        let digest = self.digest(&proof.cut);
        let mut last: Option<[u8; 20]> = None;
        let mut signed: u128 = 0;
        for (i, sig) in proof.signatures.iter().enumerate() {
            let signer = recover_order_signer(&digest, sig.as_slice())
                .ok_or_else(|| refused(format!("cut signature {i} does not recover")))?;
            if last.is_some_and(|l| signer <= l) {
                return Err(refused(format!(
                    "cut signatures are not strictly ascending at {i}"
                )));
            }
            last = Some(signer);
            let member = self
                .anchor
                .validators
                .iter()
                .find(|v| v.eth_address.as_slice() == signer)
                .ok_or_else(|| {
                    refused(format!("cut signature {i} is not from the anchored roster"))
                })?;
            signed += member.stake as u128;
        }
        if signed * 3 <= self.total_stake * 2 {
            return Err(refused(format!(
                "cut signed by {signed} of {} stake, more than two thirds needed",
                self.total_stake
            )));
        }
        Ok(())
    }

    fn authorize(&self, binding: &Binding) -> OicResult<AuthenticatedOrder> {
        let proof = CutProof::decode(binding.proof.as_slice())?;
        self.certified(&proof)?;
        let cut = proof.cut;
        let b = &binding.cut;
        if cut.height != b.durable
            || cut.durable != b.durable
            || cut.head != b.head
            || cut.state_root != b.state_commitment
        {
            return Err(refused("binding cut is not the certified cut"));
        }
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
