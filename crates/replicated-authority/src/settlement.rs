//! Chain-settlement evidence a D2 replica can verify (RFC 0003 §5 step 8,
//! §6.3, gap 0003-02). Not audited; never use with real funds.
//!
//! A replica has no chain connection and must not trust a proposer's claim
//! that a transaction finalized. D2 therefore settles a reservation only on a
//! quorum of signed observations from independently pinned chain observers:
//!
//! 1. Pin the observers in [`crate::Registry::settlement`] as a
//!    [`SettlementTrust`]: each observer's node id and Ed25519 public key and
//!    the number of distinct observers that must agree. The registry is part
//!    of the genesis state hash, so changing observers is a new deployment.
//! 2. Each observer reads the chain through its own evidence sources, runs
//!    the pinned adapter's `observe` (or `prove_invalidation`), and signs an
//!    [`ObservationAttestationBody`] with [`sign_observation`] only when its
//!    own reading equals the observation. `oic-service-signer-net`'s
//!    `settle::ChainObserver` does exactly this.
//! 3. Submit `Command::RecordObservation` with the observation and the
//!    attestations. Every replica checks them with
//!    [`SettlementTrust::verify_quorum`] before applying the same
//!    `record_observation` transition D1 runs, so the ledger entries, fee
//!    attribution and sibling invalidation are identical to D1.
//!
//! An observer that signs two contradicting settlements for one candidate
//! has lied about an irreversible chain fact. [`ObserverEquivocation`] pairs
//! the two signed attestations; anyone can check it offline with
//! [`ObserverEquivocation::verify`], and `Command::ReportObserverEquivocation`
//! orders it, keeps it in the replicated state and quarantines the family.
//!
//! `tests/contracts.rs::d2_settles_only_on_an_observer_quorum_like_d1` and
//! `observer_equivocation_is_ordered_attributable_evidence` show the replica
//! rules.

use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use oic_canonical_encoding::domain_hash;
use oic_domain_types::*;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Domain tag of [`observation_attestation_hash`].
pub const OBSERVATION_ATTESTATION_DOMAIN: &str = "OIC/D2_OBSERVATION_ATTESTATION/v1";

/// One pinned chain observer: its roster node id and the Ed25519 key it signs
/// observations with. Use a key that is not its transport, consensus or
/// attestation key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SettlementObserver {
    pub observer: NodeId,
    pub verifying_key: PublicKey,
}

/// The chain observers D2 replicas trust for settlement, and how many must
/// agree.
///
/// How to choose it: run observers in different trust domains with different
/// chain providers, and set `threshold` above the number of observers you
/// assume may lie or share a lying provider. A threshold of one trusts every
/// single observer with the settled ledger. [`Self::validate`] refuses an
/// empty set, duplicate ids or keys, non-Ed25519 keys, and a threshold of
/// zero or above the set size.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SettlementTrust {
    pub observers: Vec<SettlementObserver>,
    pub threshold: u16,
}

/// What one observer signs: that, reading the chain itself, it saw
/// `observation` for `candidate_id` of `operation_family_id` at
/// `attested_at` (its own clock, informational only).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObservationAttestationBody {
    pub institution_id: InstitutionId,
    pub environment_id: EnvironmentId,
    pub operation_family_id: OperationFamilyId,
    pub candidate_id: CandidateId,
    pub observation: ChainObservation,
    pub observer: NodeId,
    pub attested_at: UnixSeconds,
    /// For `DefinitivelyInvalidated` only: `sha256` of every signed
    /// transaction whose invalidation the observer proved, sorted. Replicas
    /// accept the attestation only when it contains the signed-transaction
    /// hash `Command::RecordSignature` ordered for the target candidate, so
    /// proving an expired sibling cannot release a live replacement. Empty
    /// (and omitted from the encoding) for `Finalized`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub proven_transactions: Vec<Hash32>,
}

/// A signed [`ObservationAttestationBody`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObservationAttestation {
    pub body: ObservationAttestationBody,
    pub signature: SignatureBytes,
}

/// Two attestations by one observer for one candidate whose settlements
/// cannot both be true (see [`settlements_conflict`]).
///
/// Build it from a retained attestation and a new one with
/// [`ObserverEquivocation::new`]; check it with [`ObserverEquivocation::verify`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObserverEquivocation {
    pub first: ObservationAttestation,
    pub second: ObservationAttestation,
}

/// The hash an observer signs: `domain_hash(OBSERVATION_ATTESTATION_DOMAIN, body)`.
pub fn observation_attestation_hash(body: &ObservationAttestationBody) -> OicResult<Hash32> {
    domain_hash(OBSERVATION_ATTESTATION_DOMAIN, body)
}

/// Sign `body` with an observer's key. Call it only after the observer's own
/// chain reading produced exactly `body.observation`; signing is the
/// observer's claim that the chain shows it.
pub fn sign_observation(key: &SigningKey, body: ObservationAttestationBody) -> OicResult<ObservationAttestation> {
    let hash = observation_attestation_hash(&body)?;
    let signature = SignatureBytes { scheme: SchemeId::Ed25519Pure, bytes: Bytes(key.sign(hash.as_ref()).to_bytes().to_vec()) };
    Ok(ObservationAttestation { body, signature })
}

/// Whether two observations report the same settlement.
///
/// Two `Finalized` observations agree when their stable settlement facts
/// agree: transaction id, inclusion block (height and hash), execution
/// result and fee paid. Their `effects_hash` and commitment label are
/// ignored because they depend on when the evidence was read: the EVM
/// adapter hashes the receipt item including its confirmation count, which
/// grows with every block. Any other pair agrees only when equal. Replicas
/// use this to match attestations to the ordered observation, and observers
/// to compare their own reading with the one they are asked to sign.
pub fn same_settlement(a: &ChainObservation, b: &ChainObservation) -> bool {
    use ChainObservation::*;
    match (a, b) {
        (
            Finalized { tx_id, state, execution_success, fee_paid, .. },
            Finalized { tx_id: tx_b, state: state_b, execution_success: success_b, fee_paid: fee_b, .. },
        ) => tx_id == tx_b && state.height == state_b.height && state.hash == state_b.hash && execution_success == success_b && fee_paid == fee_b,
        _ => a == b,
    }
}

/// Whether two observations of one candidate are contradicting settlements:
/// two `Finalized` results that are not [`same_settlement`], or `Finalized`
/// against `DefinitivelyInvalidated`. Two invalidation proofs may name
/// different states and reasons and are not a contradiction; lifecycle-only
/// observations never are.
pub fn settlements_conflict(a: &ChainObservation, b: &ChainObservation) -> bool {
    use ChainObservation::*;
    match (a, b) {
        (Finalized { .. }, Finalized { .. }) => !same_settlement(a, b),
        (Finalized { .. }, DefinitivelyInvalidated { .. }) | (DefinitivelyInvalidated { .. }, Finalized { .. }) => true,
        _ => false,
    }
}

/// Whether D2 needs an observer quorum to order `observation`: true for the
/// observations that settle or release exposure (`Finalized`,
/// `DefinitivelyInvalidated`).
pub fn needs_quorum(observation: &ChainObservation) -> bool {
    matches!(observation, ChainObservation::Finalized { .. } | ChainObservation::DefinitivelyInvalidated { .. })
}

fn ed25519(key: &PublicKey) -> OicResult<VerifyingKey> {
    if key.scheme != SchemeId::Ed25519Pure {
        return Err(OicError::invalid_signature("observer key must be Ed25519Pure"));
    }
    let bytes: [u8; 32] = key.bytes.as_slice().try_into().map_err(|_| OicError::invalid_signature("observer key must be 32 bytes"))?;
    VerifyingKey::from_bytes(&bytes).map_err(|_| OicError::invalid_signature("observer key is not a valid Ed25519 point"))
}

impl SettlementTrust {
    /// Refuse a trust configuration that could not mean what it says; see
    /// the type docs.
    pub fn validate(&self) -> OicResult<()> {
        let ids: BTreeSet<_> = self.observers.iter().map(|o| &o.observer).collect();
        let keys: BTreeSet<_> = self.observers.iter().map(|o| o.verifying_key.bytes.as_slice()).collect();
        if self.observers.is_empty() || ids.len() != self.observers.len() || keys.len() != self.observers.len() {
            return Err(OicError::invalid_request("settlement observers must be non-empty with distinct ids and keys"));
        }
        if self.threshold == 0 || usize::from(self.threshold) > self.observers.len() {
            return Err(OicError::invalid_request("settlement threshold must be between one and the observer count"));
        }
        for observer in &self.observers {
            ed25519(&observer.verifying_key)?;
        }
        Ok(())
    }

    /// Check one attestation: signed by the pinned key of the observer it
    /// names, for this institution and environment. `PeerNotAdmitted` for an
    /// observer that is not pinned, `InvalidSignature` for a bad signature,
    /// `ScopeMismatch` for another institution or environment.
    pub fn verify(&self, attestation: &ObservationAttestation, institution: &InstitutionId, environment: &EnvironmentId) -> OicResult<()> {
        let body = &attestation.body;
        if &body.institution_id != institution || &body.environment_id != environment {
            return Err(OicError::scope("observation attestation names another institution or environment"));
        }
        let observer = self
            .observers
            .iter()
            .find(|o| o.observer == body.observer)
            .ok_or_else(|| OicError::new(ErrorCode::PeerNotAdmitted, "observation attestor is not a pinned settlement observer"))?;
        if attestation.signature.scheme != SchemeId::Ed25519Pure {
            return Err(OicError::invalid_signature("observation attestation must use Ed25519Pure"));
        }
        let signature = Signature::from_slice(attestation.signature.bytes.as_slice()).map_err(|_| OicError::invalid_signature("malformed observation attestation"))?;
        ed25519(&observer.verifying_key)?
            .verify_strict(observation_attestation_hash(body)?.as_ref(), &signature)
            .map_err(|_| OicError::invalid_signature("observation attestation signature does not verify"))
    }

    /// Require at least `threshold` distinct pinned observers to have signed
    /// `observation` ([`same_settlement`]) for this family and candidate.
    /// Every supplied
    /// attestation must verify and match (a mismatching one is refused, not
    /// skipped), so a command cannot hide a dissenting observer behind a
    /// quorum.
    pub fn verify_quorum(
        &self,
        attestations: &[ObservationAttestation],
        institution: &InstitutionId,
        environment: &EnvironmentId,
        family_id: &OperationFamilyId,
        candidate_id: &CandidateId,
        observation: &ChainObservation,
    ) -> OicResult<()> {
        self.validate()?;
        let mut signers = BTreeSet::new();
        for attestation in attestations {
            self.verify(attestation, institution, environment)?;
            let body = &attestation.body;
            if &body.operation_family_id != family_id || &body.candidate_id != candidate_id || !same_settlement(&body.observation, observation) {
                return Err(OicError::scope("an observation attestation is for another candidate or observation"));
            }
            if !signers.insert(&body.observer) {
                return Err(OicError::invalid_request("two attestations from one observer"));
            }
        }
        if signers.len() < usize::from(self.threshold) {
            return Err(OicError::unverifiable(format!(
                "settlement needs {} distinct pinned observers; {} attested",
                self.threshold,
                signers.len()
            )));
        }
        Ok(())
    }
}

impl ObserverEquivocation {
    /// Pair two attestations; refuses (`InvalidRequest`) a pair that is not a
    /// contradiction by one observer about one candidate, so a caller cannot
    /// build evidence [`Self::verify`] would reject for that reason. The pair
    /// is stored in a canonical order, so one equivocation has one form.
    pub fn new(a: ObservationAttestation, b: ObservationAttestation) -> OicResult<Self> {
        let (first, second) = if oic_canonical_encoding::canonical_bytes(&a)? <= oic_canonical_encoding::canonical_bytes(&b)? { (a, b) } else { (b, a) };
        let evidence = Self { first, second };
        evidence.check_shape()?;
        Ok(evidence)
    }

    fn check_shape(&self) -> OicResult<()> {
        let (a, b) = (&self.first.body, &self.second.body);
        if a.observer != b.observer || a.operation_family_id != b.operation_family_id || a.candidate_id != b.candidate_id {
            return Err(OicError::invalid_request("equivocation needs one observer and one candidate"));
        }
        if !settlements_conflict(&a.observation, &b.observation) {
            return Err(OicError::invalid_request("the two observations do not contradict each other"));
        }
        if oic_canonical_encoding::canonical_bytes(&self.first)? > oic_canonical_encoding::canonical_bytes(&self.second)? {
            return Err(OicError::invalid_request("equivocation evidence is not in canonical order"));
        }
        Ok(())
    }

    /// Check the evidence offline against the pinned observer set and return
    /// the observer it attributes the lie to. Both attestations must verify
    /// under that observer's pinned key; see [`Self::new`] for the shape.
    pub fn verify(&self, trust: &SettlementTrust, institution: &InstitutionId, environment: &EnvironmentId) -> OicResult<NodeId> {
        trust.validate()?;
        trust.verify(&self.first, institution, environment)?;
        trust.verify(&self.second, institution, environment)?;
        self.check_shape()?;
        Ok(self.first.body.observer.clone())
    }
}
