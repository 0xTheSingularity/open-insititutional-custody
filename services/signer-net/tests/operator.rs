//! Gateway content store and the gateway routes of the D1 operator API
//! (RFC 0003 §2, §8.1, §9, §13.2), on a real Commonware transport.
#[path = "../../coordinator/tests/common/mod.rs"]
mod common;

use axum::{body::Body, http::Request, http::StatusCode};
use common::*;
use commonware_runtime::{Runner as _, Supervisor as _, tokio as runtime};
use ed25519_dalek::{Signer as _, SigningKey};
use oic_adapter_api::decoded_operation_hash;
use oic_at_rest::AtRestKey;
use oic_audit::{AuditLog, AuditLogConfig, FileAuditLog};
use oic_canonical_encoding::sha256;
use oic_domain_types::*;
use oic_membership::{
    Activation, AdminTrust, ChannelSpec, Committee, CommitteeKind, Node, PeerClass, Role, RosterBody, SignedRoster, TrustDomain,
    VerificationAttestation, VerificationAttestationBody, VerificationDecision, VerificationInputs, roster_hash, sign_attestation,
};
use oic_node::{Config, Transport};
use oic_service_builder::build;
use oic_service_signer_net::{
    content::{AttestationRecord, ContentStore, IntakeRequest, candidate_hash},
    operator::OperatorApi,
};
use std::{collections::BTreeMap, net::TcpListener, os::unix::fs::PermissionsExt as _, sync::Arc};
use tower::ServiceExt as _;

const GATEWAY: usize = 1;
const TOKEN: &str = "gateway-operator-token-0123456789abcdef";

fn node_id(n: usize) -> NodeId {
    NodeId::unchecked(format!("operator-{n}"))
}
fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}
fn public(key: &SigningKey) -> PublicKey {
    PublicKey { scheme: SchemeId::Ed25519Pure, bytes: key.verifying_key().to_bytes().to_vec().into() }
}

/// Authority, gateway, and two verifiers whose attestation keys are seeds 32 and 33.
fn roster(world: &World) -> (SignedRoster, AdminTrust) {
    let build = oic_adapter_evm::verifier_build_hash();
    let nodes: Vec<_> = [Role::Authority, Role::Gateway, Role::Verifier, Role::Verifier]
        .into_iter()
        .enumerate()
        .map(|(n, role)| Node {
            node_id: node_id(n),
            domain_id: TrustDomainId::unchecked(format!("domain-{n}")),
            roles: vec![role],
            transport_key: public(&key(100 + n as u8)),
            consensus_key: None,
            attestation_key: (role == Role::Verifier).then(|| public(&key(30 + n as u8))),
            address: TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap(),
            peer_class: PeerClass::Primary,
            participant_keys: BTreeMap::new(),
            required_attestation: None,
            approved_build_hashes: if role == Role::Verifier { vec![build] } else { vec![] },
            signer_instance_generation: Epoch(0),
        })
        .collect();
    let all = vec![Role::Gateway, Role::Authority, Role::Verifier];
    let body = RosterBody {
        institution_id: inst(),
        environment_id: env_id(),
        roster_epoch: 0,
        previous_roster_hash: Hash32::ZERO,
        genesis_hash: Hash32::ZERO,
        commonware_release: "2026.9.0".into(),
        wire_version: 1,
        trust_domains: nodes
            .iter()
            .map(|n| TrustDomain {
                domain_id: n.domain_id.clone(),
                administrators: vec![CredentialId::unchecked("domain-admin")],
                failure_domain_notes: "Independent operator/IAM/hardware/backup".into(),
            })
            .collect(),
        nodes,
        committees: vec![Committee {
            committee_id: CommitteeId::unchecked("authority"),
            kind: CommitteeKind::AuthorityD1,
            members: vec![node_id(0)],
            threshold: 1,
        }, Committee {
            committee_id: CommitteeId::unchecked("verifiers"),
            kind: CommitteeKind::Verification,
            members: vec![node_id(2), node_id(3)],
            threshold: 2,
        }],
        channel_acl: vec![ChannelSpec { channel: 0, sender_roles: all.clone(), receiver_roles: all, max_message_size: 4096, quota: 100 }],
        tolerated_domain_compromises: 1,
        activation: Activation { not_before: UnixSeconds(1), authority_commit_reference: None },
    };
    let hash = roster_hash(&body).unwrap();
    let signatures = world.admins[..2]
        .iter()
        .map(|(id, key)| CredentialSignature {
            credential_id: id.clone(),
            signature: SignatureBytes { scheme: SchemeId::Ed25519Pure, bytes: key.sign(hash.as_ref()).to_bytes().to_vec().into() },
        })
        .collect();
    (
        SignedRoster { body, signatures },
        AdminTrust { threshold: 2, credentials: world.admins.iter().map(|(id, key)| (id.clone(), public(key))).collect() },
    )
}

fn attestation(roster: &SignedRoster, request: &IntakeRequest, verifier: usize, decision: VerificationDecision, decoded: Hash32) -> VerificationAttestation {
    let candidate = &request.candidate;
    sign_attestation(
        &key(30 + verifier as u8),
        VerificationAttestationBody {
            inputs: VerificationInputs {
                institution_id: inst(),
                environment_id: env_id(),
                roster_epoch: 0,
                roster_hash: roster_hash(&roster.body).unwrap(),
                adapter_id: candidate.adapter_id.clone(),
                adapter_version: candidate.adapter_version.clone(),
                intent_hash: oic_policy_kernel::intent_hash(&request.intent).unwrap(),
                candidate_id: candidate.candidate_id.clone(),
                candidate_revision: candidate.candidate_revision,
                decoded_operation_hash: decoded,
                evidence_bundle_hash: candidate.evidence_bundle_hash,
                policy_id: policy_id(),
                policy_epoch: Epoch(1),
                policy_hash: Hash32([5; 32]),
            },
            node_id: node_id(verifier),
            verifier_build_hash: oic_adapter_evm::verifier_build_hash(),
            decision,
            reason_codes: vec![],
            attested_at: now(),
            expires_at: UnixSeconds(now().0 + 60),
        },
    )
    .unwrap()
}

#[test]
fn gateway_content_store_is_sealed_content_addressed_and_journaled() {
    let world = World::new();
    let evm = evm_chain(&world);
    let chain = &evm.chain;
    let policy = world.sign_policy(policy(1, vec![rule(&chain.asset.asset_id, 1, 1_000_000_000)]));
    let intent = chain.intent("content-store", 1_000, 1_000_000_000_000_000, ApprovalMode::ExactCandidate);
    let built = build(chain.adapter.as_ref(), &chain.inputs(&intent, &policy, "candidate-content")).unwrap();
    let request = IntakeRequest { intent: intent.clone(), candidate: built.candidate.clone(), evidence: evidence_for(chain, &intent, &policy, &built) };
    let decoded = decoded_operation_hash(&built.decoded).unwrap();

    let (roster, admins) = roster(&world);
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let journal = Arc::new(
        FileAuditLog::open(dir.path().join("net-audit"), Some(0), AuditLogConfig::new(KeyId::unchecked("net-audit"), key(9), world.clock.clone()))
            .unwrap(),
    );
    let store = Arc::new(
        ContentStore::open(dir.path().join("content"), AtRestKey::from_bytes([3; 32]), roster.clone(), node_id(GATEWAY), journal.clone()).unwrap(),
    );
    // Only a roster gateway runs the store.
    assert_eq!(
        ContentStore::open(dir.path().join("other"), AtRestKey::from_bytes([3; 32]), roster.clone(), node_id(2), journal.clone()).err().unwrap().code,
        ErrorCode::PeerNotAdmitted
    );
    let config = runtime::Config::default();
    let storage = config.storage_directory().to_owned();
    runtime::Runner::new(config).start(|context| async move {
        let hash = roster_hash(&roster.body).unwrap();
        let (generation, build_hash) = oic_node::unmeasured_identity(&roster, &node_id(GATEWAY)).unwrap();
        let transport = Transport::start(
            context.child("gateway"),
            Config {
                roster: roster.clone(),
                admins: admins.clone(),
                previous: None,
                institution_id: inst(),
                environment_id: env_id(),
                genesis_hash: hash,
                committed_roster_hash: hash,
                now: now(),
                node_id: node_id(GATEWAY),
                transport_key: key(100 + GATEWAY as u8),
                generation,
                build_hash,
                journal: Some(journal.clone()),
            },
        )
        .unwrap();
        let router = OperatorApi::new(transport.stats_reader(), journal.clone(), vec![sha256(TOKEN.as_bytes())])
            .unwrap()
            .with_content(store.clone())
            .with_admins(admins)
            .router();
        let call = |method: &'static str, path: String, body: String| {
            let router = router.clone();
            async move {
                let request = Request::builder().method(method).uri(path).header("authorization", format!("Bearer {TOKEN}")).body(Body::from(body)).unwrap();
                let response = router.oneshot(request).await.unwrap();
                let status = response.status();
                (status, axum::body::to_bytes(response.into_body(), 1 << 22).await.unwrap())
            }
        };

        // POST /v1/node/requests stores all three objects under their hashes.
        let (status, body) = call("POST", "/v1/node/requests".into(), serde_json::to_string(&request).unwrap()).await;
        assert_eq!(status, StatusCode::CREATED, "{}", String::from_utf8_lossy(&body));
        let receipt: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let candidate = candidate_hash(&request.candidate).unwrap();
        assert_eq!(receipt["candidate_hash"], candidate.to_hex());
        assert_eq!(store.candidate(candidate).unwrap().unwrap(), request.candidate);
        assert_eq!(store.intent(oic_policy_kernel::intent_hash(&intent).unwrap()).unwrap().unwrap(), intent);
        // Idempotent for identical content.
        assert_eq!(call("POST", "/v1/node/requests".into(), serde_json::to_string(&request).unwrap()).await.0, StatusCode::CREATED);
        // Evidence other than what the candidate committed to is refused.
        let mut stale = request.clone();
        stale.evidence.observed_at = UnixSeconds(stale.evidence.observed_at.0 + 1);
        assert_eq!(call("POST", "/v1/node/requests".into(), serde_json::to_string(&stale).unwrap()).await.0, StatusCode::FORBIDDEN);
        // A candidate for another intent is refused.
        let mut foreign = request.clone();
        foreign.candidate.intent_id = IntentId::unchecked("some-other-intent");
        assert_eq!(call("POST", "/v1/node/requests".into(), serde_json::to_string(&foreign).unwrap()).await.0, StatusCode::FORBIDDEN);

        // Class C is sealed at rest: no stored file contains the intent's external reference.
        let marker = intent.external_reference.as_bytes();
        let mut files = 0;
        for entry in std::fs::read_dir(dir.path().join("content")).unwrap() {
            let path = entry.unwrap().path();
            if path.is_file() {
                files += 1;
                let bytes = std::fs::read(&path).unwrap();
                assert!(oic_at_rest::is_sealed(&bytes) && !bytes.windows(marker.len()).any(|w| w == marker), "{path:?}");
            }
        }
        assert_eq!(files, 3);
        // Another key cannot read it.
        let other = ContentStore::open(dir.path().join("content"), AtRestKey::from_bytes([4; 32]), roster.clone(), node_id(GATEWAY), journal.clone()).unwrap();
        assert_eq!(other.candidate(candidate).unwrap_err().code, ErrorCode::RecoveryRequired);

        // Attestations: verified, deduplicated, and a disagreement on identical inputs is recorded (N22).
        let allow = attestation(&roster, &request, 2, VerificationDecision::Allow, decoded);
        assert_eq!(store.record_attestation(candidate, &allow, now()).unwrap(), AttestationRecord::New);
        assert_eq!(store.record_attestation(candidate, &allow, now()).unwrap(), AttestationRecord::Duplicate);
        let mut forged = attestation(&roster, &request, 3, VerificationDecision::Deny, decoded);
        forged.body.reason_codes.push("tampered after signing".into());
        assert_eq!(store.record_attestation(candidate, &forged, now()).unwrap_err().code, ErrorCode::InvalidSignature);
        let deny = attestation(&roster, &request, 3, VerificationDecision::Deny, decoded);
        assert_eq!(store.record_attestation(candidate, &deny, now()).unwrap(), AttestationRecord::Disagreement);
        assert_eq!(store.attestation_disagreements(), 1);
        assert_eq!(store.record_attestation(Hash32([9; 32]), &allow, now()).unwrap_err().code, ErrorCode::NotFound);

        let (status, body) = call("GET", format!("/v1/node/requests/{candidate}/attestations"), String::new()).await;
        assert_eq!(status, StatusCode::OK);
        let listed: Vec<VerificationAttestation> = serde_json::from_slice(&body).unwrap();
        assert_eq!(listed.len(), 2);
        assert!(listed.contains(&allow) && listed.contains(&deny));
        assert_eq!(call("GET", format!("/v1/node/requests/{}/attestations", Hash32([9; 32])), String::new()).await.0, StatusCode::NOT_FOUND);

        let (_, metrics) = call("GET", "/v1/node/metrics".into(), String::new()).await;
        assert!(String::from_utf8(metrics.to_vec()).unwrap().contains("oic_attestation_disagreements_total 1"));
        let (_, health) = call("GET", "/v1/node/health".into(), String::new()).await;
        let health: serde_json::Value = serde_json::from_slice(&health).unwrap();
        assert_eq!(health["attestation_disagreements"], 1);
        assert!(health["signer_core"].is_null());
        // A signer-only route on a gateway answers 404.
        assert_eq!(call("POST", "/v1/node/halt".into(), "{}".into()).await.0, StatusCode::NOT_FOUND);

        // POST /v1/node/roster/proposals validates an unsigned successor and
        // returns the hash the admins sign; it never applies it.
        let mut proposal = roster.body.clone();
        proposal.roster_epoch = 1;
        proposal.previous_roster_hash = hash;
        proposal.genesis_hash = hash;
        proposal.activation = Activation { not_before: UnixSeconds(now().0 + 3600), authority_commit_reference: Some(Hash32([7; 32])) };
        let (status, body) = call("POST", "/v1/node/roster/proposals".into(), serde_json::to_string(&proposal).unwrap()).await;
        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        let answer: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(answer["roster_hash"], roster_hash(&proposal).unwrap().to_hex());
        assert_eq!(serde_json::from_value::<RosterBody>(answer["body"].clone()).unwrap(), proposal);
        assert_eq!(transport.stats_reader().roster().body.roster_epoch, 0, "a proposal is not applied");
        // An epoch skip or a body that is not JSON is 400; another institution's roster is 403.
        let mut skip = proposal.clone();
        skip.roster_epoch = 2;
        assert_eq!(call("POST", "/v1/node/roster/proposals".into(), serde_json::to_string(&skip).unwrap()).await.0, StatusCode::BAD_REQUEST);
        let mut foreign = proposal.clone();
        foreign.institution_id = InstitutionId::unchecked("institution-b");
        assert_eq!(call("POST", "/v1/node/roster/proposals".into(), serde_json::to_string(&foreign).unwrap()).await.0, StatusCode::FORBIDDEN);
        assert_eq!(call("POST", "/v1/node/roster/proposals".into(), "not json".into()).await.0, StatusCode::BAD_REQUEST);

        // Every write is in the signed per-node journal, in order.
        let actions: Vec<_> = journal.events_since(0, 64).unwrap().into_iter().map(|e| e.body.action).collect();
        assert_eq!(
            actions,
            [
                "node.roster_applied",
                "gateway.request_stored",
                "gateway.request_stored",
                "attestation.recorded",
                "attestation.recorded",
                "attestation.disagreement",
                "roster.proposed"
            ]
        );
        transport.shutdown().await.unwrap();
    });
    let _ = std::fs::remove_dir_all(storage);
}

/// The evidence bundle the candidate was built on: the chain source returns
/// the same latest evidence until the simulator advances.
fn evidence_for(chain: &Chain, intent: &Intent, policy: &PolicyBundle, built: &oic_service_builder::BuiltCandidate) -> EvidenceBundle {
    let evidence = chain.inputs(intent, policy, "again").evidence;
    assert_eq!(oic_adapter_api::evidence_hash(&evidence).unwrap(), built.candidate.evidence_bundle_hash);
    evidence
}
