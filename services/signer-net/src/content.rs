//! Content-addressed gateway store for Class C request content and the
//! verification attestations about it (RFC 0003 §2 Gateway, §8.1, §13.2).
//!
//! What it is for: a gateway keeps every intent, candidate, and evidence
//! bundle it accepted under the hash that binds it elsewhere (the intent hash
//! a grant signs, the candidate hash the node API names, the evidence hash a
//! candidate commits), encrypted at rest, and keeps the verifier attestations
//! it received for each candidate. Every write is journaled.
//!
//! How to use it:
//!
//! 1. Open it with [`ContentStore::open`] on the gateway, with the node's
//!    at-rest key (`oic_at_rest::AtRestKey::load`), its validated roster, its
//!    node id, and its signed per-node journal.
//! 2. Store a request with [`ContentStore::put_request`]; it returns the
//!    three content hashes. The node API's `POST /v1/node/requests` calls it.
//! 3. Read content back by hash with [`ContentStore::intent`],
//!    [`ContentStore::candidate`], and [`ContentStore::evidence`].
//! 4. For a signing session, [`ContentStore::put_materials`] stores the
//!    nine objects and returns their [`MaterialRefs`]; the gateway sends
//!    those refs in `SessionControl::Open`, and the signer fetches the
//!    objects back with [`ContentStore::materials`] over the content channel
//!    (`crate::Bridge` does both).
//! 5. Record an attestation received from a verifier with
//!    [`ContentStore::record_attestation`]; list them with
//!    [`ContentStore::attestations`] (`GET /v1/node/requests/{candidate_hash}/attestations`).
//!
//! The test `services/signer-net/tests/operator.rs::gateway_content_store_is_sealed_content_addressed_and_journaled`
//! shows the whole sequence.

use oic_adapter_api::evidence_hash;
use oic_at_rest::AtRestKey;
use oic_audit::AuditLog;
use oic_canonical_encoding::{canonical_bytes, from_canonical_bytes};
use oic_domain_types::*;
use oic_membership::{Role, SignedRoster, VerificationAttestation, attestation_hash, roster_hash, verify_attestation};
use oic_peer_wire::MaterialRefs;
use oic_policy_kernel::{asset_hash, chain_wallet_hash, destination_hash, intent_hash, key_descriptor_hash, policy_hash, vault_hash};
use oic_signer::SigningMaterials;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    collections::BTreeMap,
    io::Write as _,
    os::unix::fs::{DirBuilderExt as _, PermissionsExt as _},
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

/// Purpose label authenticated into every sealed content record.
pub const CONTENT_PURPOSE: &str = "OIC/AT_REST/gateway-content/v1";

pub use oic_peer_wire::candidate_hash;

/// Gateway intake body (`POST /v1/node/requests`). Class C: never logged.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IntakeRequest {
    /// The intent being signed for.
    pub intent: Intent,
    /// The built candidate.
    pub candidate: Candidate,
    /// The evidence it was built from.
    pub evidence: EvidenceBundle,
}

impl std::fmt::Debug for IntakeRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("IntakeRequest([REDACTED])")
    }
}

/// The content hashes under which [`ContentStore::put_request`] stored a request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntakeReceipt {
    /// Content hash of the intent.
    pub intent_hash: Hash32,
    /// Content hash of the candidate; attestations are read under it.
    pub candidate_hash: Hash32,
    /// Content hash of the evidence bundle.
    pub evidence_hash: Hash32,
}

/// What [`ContentStore::record_attestation`] did with an attestation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttestationRecord {
    /// Verified and stored.
    New,
    /// The same signed attestation was already stored.
    Duplicate,
    /// Verified and stored, but another verifier attested a different
    /// decision on identical inputs (RFC 0003 N22). Journaled as
    /// `attestation.disagreement` and counted.
    Disagreement,
}

/// See the module documentation.
pub struct ContentStore {
    dir: PathBuf,
    key: AtRestKey,
    roster: SignedRoster,
    node_id: NodeId,
    journal: Arc<dyn AuditLog>,
    disagreements: AtomicU64,
    writes: Mutex<()>,
}

fn recovery(detail: &str) -> OicError {
    OicError::new(ErrorCode::RecoveryRequired, format!("gateway content store: {detail}"))
}

impl ContentStore {
    /// Open (or create, mode 0700) the store directory `dir`.
    ///
    /// Refuses with `PeerNotAdmitted` when `node_id` is not a gateway in
    /// `roster`, and with `InvalidRequest` when an existing `dir` is
    /// accessible to group or other. `roster` must already be validated
    /// (the transport's [`oic_node::StatsReader::roster`] is).
    pub fn open(dir: impl Into<PathBuf>, key: AtRestKey, roster: SignedRoster, node_id: NodeId, journal: Arc<dyn AuditLog>) -> OicResult<Self> {
        let dir = dir.into();
        if !roster.node(&node_id).is_some_and(|node| node.roles.contains(&Role::Gateway)) {
            return Err(OicError::new(ErrorCode::PeerNotAdmitted, "content store runs on a roster gateway"));
        }
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir.join("attestations")).map_err(|_| recovery("directory not created"))?;
        if std::fs::metadata(&dir).map_err(|_| recovery("directory unreadable"))?.permissions().mode() & 0o077 != 0 {
            return Err(OicError::invalid_request("content store directory must not be accessible to group or other"));
        }
        Ok(Self { dir, key, roster, node_id, journal, disagreements: AtomicU64::new(0), writes: Mutex::new(()) })
    }

    /// Validate and store one request; idempotent for identical content.
    ///
    /// Refuses with `ScopeMismatch` when the intent names another institution
    /// or environment than the roster, the candidate names another intent, or
    /// the candidate's `evidence_bundle_hash` is not the evidence's hash.
    /// Writes each object sealed, then journals `gateway.request_stored` with
    /// the three hashes. Storing is not verification: signers still verify
    /// everything locally (R2).
    pub fn put_request(&self, request: &IntakeRequest) -> OicResult<IntakeReceipt> {
        let body = &self.roster.body;
        if request.intent.institution_id != body.institution_id || request.intent.environment_id != body.environment_id {
            return Err(OicError::scope("intent belongs to another institution or environment"));
        }
        if request.candidate.intent_id != request.intent.intent_id {
            return Err(OicError::scope("candidate is for another intent"));
        }
        let receipt = IntakeReceipt {
            intent_hash: intent_hash(&request.intent)?,
            candidate_hash: candidate_hash(&request.candidate)?,
            evidence_hash: evidence_hash(&request.evidence)?,
        };
        if request.candidate.evidence_bundle_hash != receipt.evidence_hash {
            return Err(OicError::scope("candidate commits to different evidence"));
        }
        let _writes = self.writes.lock().map_err(|_| recovery("poisoned"))?;
        self.write(&format!("intent-{}", receipt.intent_hash), &request.intent)?;
        self.write(&format!("candidate-{}", receipt.candidate_hash), &request.candidate)?;
        self.write(&format!("evidence-{}", receipt.evidence_hash), &request.evidence)?;
        self.journal(
            "gateway.request_stored",
            BTreeMap::from([("intent".into(), receipt.intent_hash), ("candidate".into(), receipt.candidate_hash), ("evidence".into(), receipt.evidence_hash)]),
            "",
        )?;
        Ok(receipt)
    }

    /// The stored intent whose intent hash is `hash`, if any.
    pub fn intent(&self, hash: Hash32) -> OicResult<Option<Intent>> {
        self.read(&format!("intent-{hash}"), hash, intent_hash)
    }

    /// The stored candidate whose [`candidate_hash`] is `hash`, if any.
    pub fn candidate(&self, hash: Hash32) -> OicResult<Option<Candidate>> {
        self.read(&format!("candidate-{hash}"), hash, candidate_hash)
    }

    /// The stored evidence bundle whose evidence hash is `hash`, if any.
    pub fn evidence(&self, hash: Hash32) -> OicResult<Option<EvidenceBundle>> {
        self.read(&format!("evidence-{hash}"), hash, evidence_hash)
    }

    /// Store every object of a signing session under its content hash and
    /// return the hashes. Idempotent; journals `gateway.materials_stored`
    /// with the candidate, intent, and policy hashes.
    pub fn put_materials(&self, materials: &SigningMaterials) -> OicResult<MaterialRefs> {
        let refs = MaterialRefs::of(materials)?;
        let _writes = self.writes.lock().map_err(|_| recovery("poisoned"))?;
        self.write(&format!("intent-{}", refs.intent), &materials.intent)?;
        self.write(&format!("candidate-{}", refs.candidate), &materials.candidate)?;
        self.write(&format!("vault-{}", refs.vault), &materials.vault)?;
        self.write(&format!("wallet-{}", refs.wallet), &materials.wallet)?;
        self.write(&format!("key-{}", refs.key), &materials.key)?;
        self.write(&format!("asset-{}", refs.asset), &materials.asset)?;
        self.write(&format!("destination-{}", refs.destination), &materials.destination)?;
        self.write(&format!("policy-{}", refs.policy), &materials.policy)?;
        self.write(&format!("evidence-{}", refs.evidence), &materials.evidence)?;
        self.journal(
            "gateway.materials_stored",
            BTreeMap::from([("candidate".into(), refs.candidate), ("intent".into(), refs.intent), ("policy".into(), refs.policy)]),
            "",
        )?;
        Ok(refs)
    }

    /// The signing materials named by `refs`, each read back and checked
    /// against its hash. `NotFound` when any object is not stored;
    /// `RecoveryRequired` when a stored record does not open or match.
    pub fn materials(&self, refs: &MaterialRefs) -> OicResult<SigningMaterials> {
        let missing = || OicError::new(ErrorCode::NotFound, "signing material is not stored");
        Ok(SigningMaterials {
            intent: self.intent(refs.intent)?.ok_or_else(missing)?,
            candidate: self.candidate(refs.candidate)?.ok_or_else(missing)?,
            vault: self.read(&format!("vault-{}", refs.vault), refs.vault, vault_hash)?.ok_or_else(missing)?,
            wallet: self.read(&format!("wallet-{}", refs.wallet), refs.wallet, chain_wallet_hash)?.ok_or_else(missing)?,
            key: self.read(&format!("key-{}", refs.key), refs.key, key_descriptor_hash)?.ok_or_else(missing)?,
            asset: self.read(&format!("asset-{}", refs.asset), refs.asset, asset_hash)?.ok_or_else(missing)?,
            destination: self.read(&format!("destination-{}", refs.destination), refs.destination, destination_hash)?.ok_or_else(missing)?,
            policy: self.read(&format!("policy-{}", refs.policy), refs.policy, policy_hash)?.ok_or_else(missing)?,
            evidence: self.evidence(refs.evidence)?.ok_or_else(missing)?,
        })
    }

    /// Verify and store an attestation about the stored candidate `candidate_hash`.
    ///
    /// Refuses with `NotFound` when the candidate (or the intent its inputs
    /// name) is not stored; with `ScopeMismatch` when the attested inputs do
    /// not bind that candidate, intent, evidence, and adapter; and with the
    /// `oic_membership::verify_attestation` error when the attestor is not a
    /// roster verifier on an approved build, the attestation is expired, or
    /// its signature fails. Journals `attestation.recorded`, or
    /// `attestation.disagreement` as well when it conflicts with a stored one.
    /// Recording is evidence, not authorization (R2).
    pub fn record_attestation(&self, candidate_hash: Hash32, attestation: &VerificationAttestation, now: UnixSeconds) -> OicResult<AttestationRecord> {
        let candidate = self.candidate(candidate_hash)?.ok_or_else(|| OicError::new(ErrorCode::NotFound, "candidate is not stored"))?;
        let inputs = &attestation.body.inputs;
        let intent = self.intent(inputs.intent_hash)?.ok_or_else(|| OicError::new(ErrorCode::NotFound, "attested intent is not stored"))?;
        if intent.intent_id != candidate.intent_id
            || inputs.candidate_id != candidate.candidate_id
            || inputs.candidate_revision != candidate.candidate_revision
            || inputs.evidence_bundle_hash != candidate.evidence_bundle_hash
            || inputs.adapter_id != candidate.adapter_id
            || inputs.adapter_version != candidate.adapter_version
            || inputs.roster_hash != roster_hash(&self.roster.body)?
        {
            return Err(OicError::scope("attestation does not bind the stored candidate"));
        }
        verify_attestation(attestation, &self.roster, inputs, now)?;
        let hash = attestation_hash(&attestation.body)?;
        let _writes = self.writes.lock().map_err(|_| recovery("poisoned"))?;
        let existing = self.list(candidate_hash)?;
        if existing.iter().any(|a| a == attestation) {
            return Ok(AttestationRecord::Duplicate);
        }
        let conflict = existing.iter().find(|a| a.body.inputs == *inputs && a.body.decision != attestation.body.decision);
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(self.attestation_dir(candidate_hash)).map_err(|_| recovery("directory not created"))?;
        self.write(&format!("attestations/{candidate_hash}/{hash}"), attestation)?;
        let detail = format!("attestor={}", attestation.body.node_id);
        self.journal("attestation.recorded", BTreeMap::from([("candidate".into(), candidate_hash), ("attestation".into(), hash)]), &detail)?;
        let Some(conflict) = conflict else { return Ok(AttestationRecord::New) };
        self.disagreements.fetch_add(1, Ordering::Relaxed);
        self.journal(
            "attestation.disagreement",
            BTreeMap::from([("candidate".into(), candidate_hash), ("first".into(), attestation_hash(&conflict.body)?), ("second".into(), hash)]),
            &format!("first={} second={}", conflict.body.node_id, attestation.body.node_id),
        )?;
        Ok(AttestationRecord::Disagreement)
    }

    /// Every attestation stored for `candidate_hash`, ordered by attestation hash.
    pub fn attestations(&self, candidate_hash: Hash32) -> OicResult<Vec<VerificationAttestation>> {
        let _writes = self.writes.lock().map_err(|_| recovery("poisoned"))?;
        self.list(candidate_hash)
    }

    /// Disagreements recorded since this store was opened.
    pub fn attestation_disagreements(&self) -> u64 {
        self.disagreements.load(Ordering::Relaxed)
    }

    fn attestation_dir(&self, candidate_hash: Hash32) -> PathBuf {
        self.dir.join("attestations").join(candidate_hash.to_hex())
    }

    fn list(&self, candidate_hash: Hash32) -> OicResult<Vec<VerificationAttestation>> {
        let entries = match std::fs::read_dir(self.attestation_dir(candidate_hash)) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(vec![]),
            Err(_) => return Err(recovery("attestations unreadable")),
        };
        let mut names = entries
            .map(|entry| entry.ok().and_then(|e| e.file_name().to_str().and_then(Hash32::from_hex)).ok_or_else(|| recovery("unexpected file")))
            .collect::<OicResult<Vec<_>>>()?;
        names.sort();
        names
            .into_iter()
            .map(|hash| {
                self.read(&format!("attestations/{candidate_hash}/{hash}"), hash, |a: &VerificationAttestation| attestation_hash(&a.body))?
                    .ok_or_else(|| recovery("attestation vanished"))
            })
            .collect()
    }

    fn journal(&self, action: &str, commitments: BTreeMap<String, Hash32>, detail: &str) -> OicResult<()> {
        self.journal.append(self.node_id.as_str(), action, commitments, Epoch(0), detail).map(|_| ()).map_err(|_| recovery("journal append failed"))
    }

    /// Sealed atomic write. An existing record is kept: its name is its hash.
    fn write<T: Serialize>(&self, name: &str, value: &T) -> OicResult<()> {
        let path = self.dir.join(name);
        if path.exists() {
            return Ok(());
        }
        let sealed = oic_at_rest::seal(&self.key, CONTENT_PURPOSE, &canonical_bytes(value)?)?;
        let temporary = path.with_extension("tmp");
        let mut file = std::fs::OpenOptions::new().write(true).create(true).truncate(true).open(&temporary).map_err(|_| recovery("write failed"))?;
        file.write_all(&sealed).and_then(|_| file.sync_all()).map_err(|_| recovery("write failed"))?;
        std::fs::rename(&temporary, &path).map_err(|_| recovery("write failed"))?;
        std::fs::File::open(path.parent().unwrap_or(&self.dir)).and_then(|d| d.sync_all()).map_err(|_| recovery("write failed"))
    }

    /// Open a sealed record and check it still hashes to its name.
    fn read<T: DeserializeOwned>(&self, name: &str, hash: Hash32, hasher: impl Fn(&T) -> OicResult<Hash32>) -> OicResult<Option<T>> {
        let bytes = match std::fs::read(self.dir.join(name)) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(recovery("record unreadable")),
        };
        let value: T = from_canonical_bytes(&oic_at_rest::open(&self.key, CONTENT_PURPOSE, &bytes)?).map_err(|_| recovery("record undecodable"))?;
        if hasher(&value)? != hash {
            return Err(recovery("record does not match its content hash"));
        }
        Ok(Some(value))
    }
}
