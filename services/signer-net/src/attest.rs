//! Verification attestations over the network (RFC 0003 §5 step 2, §5.1, §7,
//! N22): the verifier side that answers `VerificationRequest`s, and the gateway
//! side that requires an attestation quorum before a coordinator reserves.
//!
//! How to use it:
//! 1. On every verifier (a signer node's network process or a dedicated
//!    verifier node), build an [`Attestor`] with the node's roster attestation
//!    key and an `oic_signer::PolicyVerifier`, and install
//!    [`Attestor::handler`] with [`crate::Bridge::with_verifier`]. The bridge
//!    answers each channel-10 `VerificationRequest` with a signed
//!    `VerificationReply` on channel 11.
//! 2. On the gateway, open a [`QuarantineStore`], build a
//!    [`NetworkAttestationGate`] over the gateway's [`crate::Gateway`] with the
//!    per-vault [`AttestationRequirement`]s, and install it with
//!    `SigningCoordinator::with_attestation_gate`. Before each reservation the
//!    gate asks every member of the required verification committee and
//!    refuses the job unless an `Allow` quorum is reached.
//!
//! Verifier disagreement on identical inputs quarantines them: the gate writes
//! both signed attestations to the store (fsynced) and refuses them with
//! `AttestationDisagreement`, now and after a restart. Attestations are
//! defense in depth: signers still verify every envelope themselves.
//!
//! `tests/network.rs::networked_lifecycle_reaches_chain_finality` reserves only
//! after a 2-of-3 attestation quorum, and
//! `tests/network.rs::verifier_disagreement_quarantines_before_reservation`
//! shows N22.

use crate::Gateway;
use ed25519_dalek::SigningKey;
use oic_authorization_state::Clock;
use oic_domain_types::*;
use oic_membership::{
    AttestationQuorum, AttestationRequirement, SignedRoster, VerificationAttestation, VerificationAttestationBody, VerificationDecision,
    VerificationInputs, roster_hash, sign_attestation,
};
use oic_peer_wire::{MAX_BODY_LEN, VerificationReply, VerificationRequest};
use oic_policy_kernel::Decision;
use oic_service_coordinator::AttestationGate;
use oic_signer::{PolicyVerifier, SigningMaterials};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::{self, OpenOptions},
    io::Write,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

/// The input snapshot a verifier attests to for `body` under the active
/// `roster`. Both sides derive it themselves: the verifier from the body it
/// verified, the gateway from the body it is about to reserve.
pub fn verification_inputs(roster: &SignedRoster, body: &AuthorizationEnvelopeBody) -> OicResult<VerificationInputs> {
    Ok(VerificationInputs {
        institution_id: roster.body.institution_id.clone(),
        environment_id: roster.body.environment_id.clone(),
        roster_epoch: roster.body.roster_epoch,
        roster_hash: roster_hash(&roster.body)?,
        adapter_id: body.adapter_id.clone(),
        adapter_version: body.adapter_version.clone(),
        intent_hash: body.intent_hash,
        candidate_id: body.candidate_id.clone(),
        candidate_revision: body.candidate_revision,
        decoded_operation_hash: body.decoded_operation_hash,
        evidence_bundle_hash: body.evidence_bundle_hash,
        policy_id: body.policy_id.clone(),
        policy_epoch: body.policy_epoch,
        policy_hash: body.policy_hash,
    })
}

/// Answers channel-10 [`VerificationRequest`]s with signed attestations.
///
/// Build it with [`Attestor::new`] and pass [`Attestor::handler`] to
/// [`crate::Bridge::with_verifier`]. For each request from an admitted gateway
/// it runs `PolicyVerifier::evaluate` at its own clock and signs the decision,
/// valid for `validity_seconds`. It refuses (a `VerificationReply` error with a
/// stable code and no detail) a body that fails any binding check, so it never
/// attests to inputs a signer would reject.
pub struct Attestor {
    node_id: NodeId,
    roster: SignedRoster,
    verifier: PolicyVerifier,
    key: SigningKey,
    clock: Arc<dyn Clock>,
    validity_seconds: u64,
}

impl Attestor {
    /// `roster` must be the validated active roster. Refused when `node_id` is
    /// not in it, `key` is not the node's roster attestation key, or
    /// `validity_seconds` is zero.
    pub fn new(
        roster: SignedRoster,
        node_id: NodeId,
        verifier: PolicyVerifier,
        key: SigningKey,
        clock: Arc<dyn Clock>,
        validity_seconds: u64,
    ) -> OicResult<Self> {
        let node = roster.node(&node_id).ok_or_else(|| OicError::new(ErrorCode::PeerNotAdmitted, "attestor is not in the roster"))?;
        let own = PublicKey { scheme: SchemeId::Ed25519Pure, bytes: key.verifying_key().to_bytes().to_vec().into() };
        if node.attestation_key.as_ref() != Some(&own) {
            return Err(OicError::invalid_request("attestation key differs from the roster attestation key"));
        }
        if validity_seconds == 0 {
            return Err(OicError::invalid_request("attestation validity must be positive"));
        }
        Ok(Self { node_id, roster, verifier, key, clock, validity_seconds })
    }

    /// The bridge handler for this attestor.
    pub fn handler(self) -> crate::VerifierHandler {
        let attestor = Arc::new(self);
        Arc::new(move |from: &NodeId, frame: &[u8]| attestor.handle(from, frame))
    }

    /// Answer one channel-10 frame from `authenticated_sender` with an encoded
    /// channel-11 [`VerificationReply`]. A sender that may not use channels 10
    /// and 11 with this node is `PeerNotAdmitted` and a frame that is not a
    /// `VerificationRequest` is `InvalidRequest`; neither gets a reply.
    pub fn handle(&self, authenticated_sender: &NodeId, frame: &[u8]) -> OicResult<Vec<u8>> {
        if !self.roster.allows(10, authenticated_sender, &self.node_id) || !self.roster.allows(11, &self.node_id, authenticated_sender) {
            return Err(OicError::new(ErrorCode::PeerNotAdmitted, "verification request sender not admitted"));
        }
        let epoch = self.roster.body.roster_epoch;
        let request = VerificationRequest::decode(frame, epoch, MAX_BODY_LEN).map_err(|_| OicError::invalid_request("invalid verification request"))?;
        let reply = match self.attest(&request.body, &request.materials) {
            Ok(attestation) => VerificationReply { request_id: request.request_id, result: Ok(attestation) },
            Err(error) => VerificationReply::refused(request.request_id, error.code),
        };
        reply.encode(epoch, MAX_BODY_LEN).map_err(|_| OicError::internal("verification reply cannot be encoded"))
    }

    fn attest(&self, body: &AuthorizationEnvelopeBody, materials: &SigningMaterials) -> OicResult<VerificationAttestation> {
        let now = self.clock.now();
        let evaluation = self.verifier.evaluate(body, materials, now)?;
        let build = self.verifier.adapters().get(&body.adapter_id).ok_or_else(|| OicError::unsupported("adapter not pinned"))?.manifest().verifier_build_hash;
        let node = self.roster.node(&self.node_id).ok_or_else(|| OicError::new(ErrorCode::PeerNotAdmitted, "attestor left the roster"))?;
        if !node.approved_build_hashes.contains(&build) {
            return Err(OicError::unsupported("verifier build is not approved for this node"));
        }
        let decision = match evaluation.decision {
            Decision::Allow { .. } => VerificationDecision::Allow,
            Decision::Deny { .. } => VerificationDecision::Deny,
            Decision::RequireApprovals { .. } => VerificationDecision::RequireApprovals,
        };
        let reason_codes = evaluation
            .decision
            .reasons()
            .iter()
            .filter_map(|reason| serde_json::to_value(reason).ok().and_then(|value| value.as_str().map(str::to_owned)))
            .collect();
        let expires_at = UnixSeconds(now.0.checked_add(self.validity_seconds).ok_or_else(|| OicError::internal("attestation expiry overflow"))?);
        sign_attestation(
            &self.key,
            VerificationAttestationBody {
                inputs: verification_inputs(&self.roster, body)?,
                node_id: self.node_id.clone(),
                verifier_build_hash: build,
                decision,
                reason_codes,
                attested_at: now,
                expires_at,
            },
        )
    }
}

/// Two signed, valid attestations that disagree on identical inputs (N22).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuarantineRecord {
    /// The inputs both attestations cover.
    pub inputs: VerificationInputs,
    /// One attestation.
    pub first: VerificationAttestation,
    /// The attestation that disagrees with it.
    pub second: VerificationAttestation,
}

/// Durable record of quarantined verification inputs: one JSON line per
/// [`QuarantineRecord`], appended and fsynced before the gate refuses.
///
/// Open it with [`QuarantineStore::open`] (a missing file is an empty store; a
/// malformed line is `RecoveryRequired`, never an empty store). The store has
/// no removal: quarantined inputs stay refused until an operator investigates
/// the recorded attestations, which are the alert evidence. A new candidate
/// revision has different inputs and is not affected.
pub struct QuarantineStore {
    path: PathBuf,
    records: Mutex<Vec<QuarantineRecord>>,
}

impl QuarantineStore {
    /// Open (or start) the JSON-lines file at `path`; see the type docs for
    /// what a missing or malformed file means.
    pub fn open(path: impl Into<PathBuf>) -> OicResult<Self> {
        let path = path.into();
        let records = match fs::read_to_string(&path) {
            Ok(text) => text
                .lines()
                .map(|line| serde_json::from_str(line).map_err(|_| OicError::new(ErrorCode::RecoveryRequired, "malformed quarantine record")))
                .collect::<OicResult<Vec<_>>>()?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(_) => return Err(OicError::new(ErrorCode::RecoveryRequired, "quarantine store unreadable")),
        };
        Ok(Self { path, records: Mutex::new(records) })
    }

    /// Whether `inputs` are quarantined.
    pub fn contains(&self, inputs: &VerificationInputs) -> bool {
        self.records.lock().expect("quarantine store").iter().any(|record| &record.inputs == inputs)
    }

    /// Every quarantine record, oldest first.
    pub fn records(&self) -> Vec<QuarantineRecord> {
        self.records.lock().expect("quarantine store").clone()
    }

    /// Append `record` durably; it is visible to [`Self::contains`] only after
    /// the write is fsynced. An I/O failure is `Internal` and records nothing.
    pub fn record(&self, record: QuarantineRecord) -> OicResult<()> {
        let mut records = self.records.lock().expect("quarantine store");
        if records.iter().any(|known| known.inputs == record.inputs) {
            return Ok(());
        }
        let mut line = serde_json::to_vec(&record).map_err(|_| OicError::internal("quarantine record cannot be encoded"))?;
        line.push(b'\n');
        let io = |_| OicError::internal("quarantine record could not be written");
        let mut file = OpenOptions::new().create(true).append(true).open(&self.path).map_err(io)?;
        file.write_all(&line).map_err(io)?;
        file.sync_all().map_err(io)?;
        records.push(record);
        Ok(())
    }
}

static NEXT_REQUEST_ID: AtomicU64 = AtomicU64::new(1);

/// The gateway's [`AttestationGate`] over channels 10 and 11.
///
/// For a body whose vault has an [`AttestationRequirement`], `require` asks
/// every member of the requirement's verification committee once, in roster
/// order, and checks each answer with `oic_membership::AttestationQuorum`
/// against inputs it derives itself ([`verification_inputs`]). It returns
/// `Ok` only for a reached `Allow` quorum; `ApprovalRequired` when the quorum
/// is not met or requires approvals, `PolicyDenied` for a `Deny` quorum, and
/// `AttestationDisagreement` when two verifiers disagree (the inputs are then
/// recorded in the [`QuarantineStore`] first) or the inputs were quarantined
/// before. Vaults without a requirement pass unchecked.
///
/// The requirement is gateway configuration keyed by vault rather than a
/// policy-rule field: RFC 0003 §19.9 leaves open whether it belongs in the
/// kernel or at the authority. Unreachable verifiers count as missing
/// attestations. `require` blocks; call it off the network reactor.
pub struct NetworkAttestationGate {
    gateway: Gateway,
    roster: SignedRoster,
    requirements: BTreeMap<VaultId, AttestationRequirement>,
    quarantine: Arc<QuarantineStore>,
    clock: Arc<dyn Clock>,
}

impl NetworkAttestationGate {
    /// `roster` must be the validated active roster the gateway's transport
    /// runs; each requirement must name a verification committee in it whose
    /// threshold it does not weaken (checked here, `InvalidRequest` otherwise).
    pub fn new(
        gateway: Gateway,
        roster: SignedRoster,
        requirements: BTreeMap<VaultId, AttestationRequirement>,
        quarantine: Arc<QuarantineStore>,
        clock: Arc<dyn Clock>,
    ) -> OicResult<Self> {
        for requirement in requirements.values() {
            // The quorum constructor checks the requirement against the roster;
            // only the roster binding of these inputs matters for that check.
            AttestationQuorum::new(&roster, roster_bound_inputs(&roster)?, requirement.clone())?;
        }
        Ok(Self { gateway, roster, requirements, quarantine, clock })
    }
}

fn roster_bound_inputs(roster: &SignedRoster) -> OicResult<VerificationInputs> {
    Ok(VerificationInputs {
        institution_id: roster.body.institution_id.clone(),
        environment_id: roster.body.environment_id.clone(),
        roster_epoch: roster.body.roster_epoch,
        roster_hash: roster_hash(&roster.body)?,
        adapter_id: AdapterId::unchecked("requirement-check"),
        adapter_version: String::new(),
        intent_hash: Hash32::ZERO,
        candidate_id: CandidateId::unchecked("requirement-check"),
        candidate_revision: 0,
        decoded_operation_hash: Hash32::ZERO,
        evidence_bundle_hash: Hash32::ZERO,
        policy_id: PolicyId::unchecked("requirement-check"),
        policy_epoch: Epoch(0),
        policy_hash: Hash32::ZERO,
    })
}

impl AttestationGate for NetworkAttestationGate {
    fn require(&self, body: &AuthorizationEnvelopeBody, materials: &SigningMaterials) -> OicResult<()> {
        let Some(requirement) = self.requirements.get(&body.vault_id) else { return Ok(()) };
        let inputs = verification_inputs(&self.roster, body)?;
        let quarantined = || OicError::new(ErrorCode::AttestationDisagreement, "verification input is quarantined");
        if self.quarantine.contains(&inputs) {
            return Err(quarantined());
        }
        let mut quorum = AttestationQuorum::new(&self.roster, inputs.clone(), requirement.clone())?;
        let members = &self
            .roster
            .body
            .committees
            .iter()
            .find(|committee| committee.committee_id == requirement.committee_id)
            .ok_or_else(|| OicError::invalid_request("unknown attestation committee"))?
            .members;
        for member in members {
            let request = VerificationRequest {
                request_id: NEXT_REQUEST_ID.fetch_add(1, Ordering::Relaxed),
                body: body.clone(),
                materials: materials.clone(),
            };
            let Ok(Ok(attestation)) = self.gateway.verify(member, &request).map(|reply| reply.result) else { continue };
            if let Err(error) = quorum.add(attestation, self.clock.now())
                && error.code == ErrorCode::AttestationDisagreement
            {
                let (first, second) = quorum.conflict().expect("disagreement keeps both attestations");
                self.quarantine.record(QuarantineRecord { inputs, first: first.clone(), second: second.clone() })?;
                return Err(quarantined());
            }
        }
        quorum.require_allow(self.clock.now())
    }
}
