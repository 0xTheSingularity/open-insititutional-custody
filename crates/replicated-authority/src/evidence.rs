//! Attributable D2 equivocation evidence (RFC 0003 §6.3, §9, N15).
//!
//! Simplex reports three kinds of replica fault: two notarizes for different
//! proposals in one view (`ConflictingNotarize`), two finalizes for different
//! proposals in one view (`ConflictingFinalize`), and a nullify plus a finalize
//! in one view (`NullifyFinalize`). Each is a pair of ordinary ed25519 votes,
//! so anyone holding the committee's public keys can check it offline. This
//! module turns such an activity into a portable [`EquivocationEvidence`] and
//! verifies one against a [`FinalityTrust`].
//!
//! The record is Class P: votes carry only a round, a parent view and a block
//! digest, never commands or payload content.

use crate::FinalityTrust;
use commonware_codec::{Decode, Encode};
use commonware_consensus::{
    Epochable, Viewable,
    simplex::{
        scheme::ed25519::Scheme,
        types::{Activity, Attributable},
    },
};
use commonware_cryptography::{
    certificate::{Scheme as _, Verifier as _},
    sha256::Digest,
};
use commonware_parallel::Sequential;
use oic_canonical_encoding::domain_hash;
use oic_domain_types::*;
use rand_core_commonware::CryptoRng;
use serde::{Deserialize, Serialize};

/// A Simplex activity of the D2 authority committee.
pub type AuthorityActivity = Activity<Scheme, Digest>;

/// Which simplex fault an [`EquivocationEvidence`] proves.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EquivocationKind {
    /// Two notarize votes for different proposals in one view.
    ConflictingNotarize,
    /// Two finalize votes for different proposals in one view.
    ConflictingFinalize,
    /// A nullify and a finalize vote in one view.
    NullifyFinalize,
}

/// Portable, offline-checkable proof that one D2 replica equivocated.
///
/// What it is for: a replica keeps every verified fault its consensus engine
/// observes (`runtime::Running::equivocations`), and an export bundle carries
/// them so an auditor can attribute the fault to a roster node without
/// trusting the exporter.
///
/// How to use it:
/// 1. Build one from a simplex activity with [`EquivocationEvidence::from_activity`];
///    it returns `Ok(None)` for activities that are not faults.
/// 2. Check one you received with [`EquivocationEvidence::verify`] against a
///    [`FinalityTrust`] built from the independently committed genesis roster.
///
/// `epoch`, `view`, `kind` and `replica` are a readable index; `verify`
/// recomputes all four from `activity` and refuses a record whose index
/// disagrees. The test `replicated_runtime_keeps_and_exports_equivocation_evidence`
/// in `tests/runtime.rs` shows the whole path (N15).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EquivocationEvidence {
    /// Which fault this is.
    pub kind: EquivocationKind,
    /// Consensus epoch of the fault.
    pub epoch: u64,
    /// Consensus view of the fault.
    pub view: u64,
    /// The roster node whose consensus key signed both votes.
    pub replica: NodeId,
    /// Commonware codec encoding of the [`AuthorityActivity`].
    pub activity: Bytes,
}

impl EquivocationEvidence {
    /// Convert a simplex activity into evidence after verifying both votes.
    ///
    /// Returns `Ok(None)` for every activity that is not one of the three
    /// fault kinds. Refuses with `InvalidSignature` when the fault is from
    /// another epoch or either vote does not verify under `trust` (Simplex
    /// reports faults before it has checked the second vote, so an
    /// unverified report proves nothing), and with `PeerNotAdmitted` when the
    /// signer index has no roster node.
    pub fn from_activity<R: CryptoRng>(trust: &FinalityTrust, rng: &mut R, activity: &AuthorityActivity) -> OicResult<Option<Self>> {
        let (kind, epoch, view, signer) = match activity {
            Activity::ConflictingNotarize(fault) => (EquivocationKind::ConflictingNotarize, fault.epoch(), fault.view(), fault.signer()),
            Activity::ConflictingFinalize(fault) => (EquivocationKind::ConflictingFinalize, fault.epoch(), fault.view(), fault.signer()),
            Activity::NullifyFinalize(fault) => (EquivocationKind::NullifyFinalize, fault.epoch(), fault.view(), fault.signer()),
            _ => return Ok(None),
        };
        if epoch != trust.epoch() || !activity.verify(rng, &trust.verifier(), &Sequential) {
            return Err(OicError::invalid_signature("equivocation votes do not verify under the active committee"));
        }
        let key = trust
            .verifier()
            .participants()
            .get(usize::from(signer))
            .cloned()
            .ok_or_else(|| OicError::new(ErrorCode::PeerNotAdmitted, "equivocation signer is outside the committee"))?;
        Ok(Some(Self {
            kind,
            epoch: epoch.get(),
            view: view.get(),
            replica: trust.replica(&key)?,
            activity: Bytes(activity.encode().to_vec()),
        }))
    }

    /// Verify this record against `trust` and return the decoded activity.
    ///
    /// Decodes `activity` with the committee's codec limits, re-derives the
    /// fault through [`Self::from_activity`] and requires the result to equal
    /// `self`. Errors: `InvalidRequest` for undecodable bytes or an index that
    /// disagrees with the votes, `InvalidSignature` for votes that do not
    /// verify, and `PeerNotAdmitted` for a signer outside the roster.
    pub fn verify<R: CryptoRng>(&self, trust: &FinalityTrust, rng: &mut R) -> OicResult<AuthorityActivity> {
        let activity = AuthorityActivity::decode_cfg(self.activity.as_slice(), &trust.verifier().certificate_codec_config())
            .map_err(|_| OicError::invalid_request("equivocation activity does not decode"))?;
        match Self::from_activity(trust, rng, &activity)? {
            Some(derived) if &derived == self => Ok(activity),
            _ => Err(OicError::invalid_request("equivocation record does not match its votes")),
        }
    }

    /// Stable identity used to keep each fault once: `OIC/D2_EQUIVOCATION/v1`
    /// over the canonical record.
    pub fn hash(&self) -> OicResult<Hash32> {
        domain_hash("OIC/D2_EQUIVOCATION/v1", self)
    }
}
