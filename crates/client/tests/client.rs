//! How `oic-client` drives a real API server over TCP: create, approve and
//! submit a transfer whose rule needs an automated co-signer, where the
//! co-signer callback answers with `cosigner_approve` or `cosigner_reject`.
//! Not audited; never use with real funds.
//!
//! Verify: `cargo test -p oic-client`.

#[path = "../../../services/coordinator/tests/common/mod.rs"]
mod common;
use common::*;
use ed25519_dalek::{Signer as _, SigningKey};
use oic_authorization_state::{CheckKind, CheckOutcome, CredentialChange};
use oic_canonical_encoding::sha256;
use oic_client::*;
use oic_domain_types::*;
use oic_service_api::{router, Api, ApiCredential, ApiStore, Catalog, CheckEndpoint, PreSignChecks, Scope};
use oic_service_broadcaster::*;
use oic_service_coordinator::InMemoryOperationStore;
use oic_service_reconciler::*;
use std::{
    io::{Read, Write},
    net::TcpListener,
    sync::Arc,
};

const COSIGNER: &str = "risk-engine";

fn cosigner_key() -> SigningKey {
    SigningKey::from_bytes(&[63; 32])
}

/// A loopback co-signer callback that answers every request with `answer`.
fn callback(answer: impl Fn(&CosignerRequest) -> CosignerResponse + Send + Sync + 'static) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/cosign", listener.local_addr().unwrap());
    let answer = Arc::new(answer);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut buf = Vec::new();
            let mut chunk = [0u8; 8192];
            let (head_end, len) = loop {
                let n = stream.read(&mut chunk).unwrap_or(0);
                if n == 0 {
                    break (0, 0);
                }
                buf.extend_from_slice(&chunk[..n]);
                if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&buf[..i]).to_ascii_lowercase();
                    let len = head.lines().find_map(|l| l.strip_prefix("content-length:").map(|v| v.trim().parse().unwrap())).unwrap_or(0);
                    break (i + 4, len);
                }
            };
            if head_end == 0 {
                continue;
            }
            while buf.len() < head_end + len {
                let n = stream.read(&mut chunk).unwrap_or(0);
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
            }
            let request: CosignerRequest = serde_json::from_slice(&buf[head_end..head_end + len]).unwrap();
            let body = serde_json::to_vec(&answer(&request)).unwrap();
            let _ = write!(stream, "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n", body.len());
            let _ = stream.write_all(&body);
        }
    });
    url
}

/// Serve an API over a real TCP port on a background runtime; return its origin.
fn serve(world: &World, c: &Chain, client: Arc<dyn ChainClient>, dir: &std::path::Path, cosigner_url: String) -> String {
    let mut catalog = Catalog::default();
    catalog.vaults.insert(vault_id(), vault());
    catalog.wallets.insert(c.wallet.chain_wallet_id.clone(), c.wallet.clone());
    catalog.keys.insert(c.key.key_id.clone(), c.key.clone());
    catalog.assets.insert(c.asset.asset_id.clone(), c.asset.clone());
    catalog.destinations.insert((c.destination.destination_id.clone(), c.destination.version), c.destination.clone());
    catalog.profiles.insert(c.profile.chain_profile_id.clone(), c.profile.clone());
    catalog.adapters.insert(c.profile.adapter_id.clone(), c.adapter.clone());
    catalog.evidence.insert(c.profile.chain_profile_id.clone(), c.source.clone());
    catalog.participants.insert(c.key.key_id.clone(), c.nodes.iter().take(c.key.threshold as usize).map(|n| n.id.clone()).collect());
    let mut broadcaster = Broadcaster::new(world.authority.clone(), Arc::new(MemorySubmissionStore::new()), world.clock.clone());
    broadcaster.register_network(c.profile.clone(), c.adapter.clone(), client).unwrap();
    let mut checks = PreSignChecks::default();
    checks.cosigners.insert(CredentialId::unchecked(COSIGNER), CheckEndpoint { url: cosigner_url, token: None });
    let api = Arc::new(Api {
            scan_movers: Default::default(),
        store: Arc::new(ApiStore::open(dir.join("api.sqlite"), inst(), env_id()).unwrap()),
        coordinator: Arc::new(coordinator(world, c, in_process(&c.nodes), Arc::new(InMemoryOperationStore::new()))),
        broadcaster: Arc::new(broadcaster),
        reconciler: Arc::new(Reconciler::open(Arc::new(OperationsStore::memory()), inst(), env_id(), KeyId::unchecked("events"), SigningKey::from_bytes(&[44; 32])).unwrap()),
        catalog,
        credentials: [("proposer", "proposer-1", vec![Scope::Read, Scope::Propose, Scope::Submit]), ("approver", "approver-1", vec![Scope::Read, Scope::Approve])]
            .into_iter()
            .map(|(t, id, scopes)| ApiCredential { token_hash: sha256(t.as_bytes()), credential_id: CredentialId::unchecked(id), vaults: vec![vault_id()], scopes })
            .collect(),
        approvers: world.approver_credentials(),
        clock: world.clock.clone(),
        users: None,
        tokens: Default::default(),
        checks,
        ceremonies: None,
        signer_domains: None,
        wallet_locks: Default::default(),
    });
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    listener.set_nonblocking(true).unwrap();
    std::thread::spawn(move || {
        tokio::runtime::Runtime::new().unwrap().block_on(async move {
            let listener = tokio::net::TcpListener::from_std(listener).unwrap();
            axum::serve(listener, router(api)).await.unwrap();
        })
    });
    origin
}

fn setup(answer: impl Fn(&CosignerRequest) -> CosignerResponse + Send + Sync + 'static) -> (World, Chain, String, tempfile::TempDir) {
    let mut world = World::new();
    world.approvers.push((CredentialId::unchecked(COSIGNER), cosigner_key(), ApprovalRole::Automated));
    for credential in world.approver_credentials() {
        let proposal = CredentialChange { institution_id: inst(), environment_id: env_id(), credential_id: credential.credential_id.clone(), previous_change: 0, credential: Some(credential) };
        let hash = proposal.hash().unwrap();
        let signatures = world.admins[..2]
            .iter()
            .map(|(id, key)| CredentialSignature { credential_id: id.clone(), signature: SignatureBytes { scheme: SchemeId::Ed25519Pure, bytes: Bytes(key.sign(&hash.0).to_bytes().to_vec()) } })
            .collect();
        world.authority.change_credential(proposal, signatures).unwrap();
    }
    let evm = evm_chain(&world);
    let mut r = rule(&evm.chain.asset.asset_id, 1, 10_000_000);
    r.cosigner = Some(CredentialId::unchecked(COSIGNER));
    world.authority.set_policy(&world.sign_policy(policy(1, vec![r]))).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let origin = serve(&world, &evm.chain, Arc::new(EvmSimulatorClient::new(evm.sim.clone())), dir.path(), callback(answer));
    (world, evm.chain, origin, dir)
}

/// An approving co-signer answer from `cosigner_approve` lets the submit
/// sign, for an exact-candidate and a bounded-transfer intent; a reject from
/// `cosigner_reject` is final and lands in the audit log. The API checks
/// both answers against the co-signer's enrolled key.
#[test]
fn cosigner_answers_verify_against_the_enrolled_key() {
    for (approve, mode) in [(true, ApprovalMode::ExactCandidate), (true, ApprovalMode::BoundedDirectTransfer), (false, ApprovalMode::ExactCandidate)] {
        let (world, c, origin, _dir) = setup(move |req| {
            if approve {
                cosigner_approve(req, &cosigner_key(), "grant-cosigner", UnixSeconds(T0), 3600).unwrap()
            } else {
                cosigner_reject(req, &cosigner_key(), "velocity limit").unwrap()
            }
        });
        let proposer = Client::new(&origin, "proposer").unwrap();
        let approver = Client::new(&origin, "approver").unwrap();
        for remote in ["http://custody.example", "http://localhost:pw@custody.example", "ftp://127.0.0.1"] {
            assert_eq!(Client::new(remote, "t").err().map(|e| e.code), Some(ErrorCode::InvalidRequest), "{remote}");
        }
        assert_eq!(proposer.transfer(&IntentId::unchecked("..")).unwrap_err().code, ErrorCode::InvalidRequest, "dot segment");
        assert_eq!(proposer.wallet(c.wallet.chain_wallet_id.as_str()).unwrap(), c.wallet);
        let intent = c.intent("client-1", 123_456, 10_000_000_000_000_000, mode);
        let id = intent.intent_id.clone();
        let created = proposer.create_transfer(&intent, "client-1").unwrap();
        assert_eq!(proposer.submit(&id).unwrap_err().code, ErrorCode::ApprovalRequired, "no human grant yet");
        let human = match &created.built.template {
            Some(template) => world.bounded_grant(&created.built, template.clone(), 0),
            None => world.exact_grant(&created.built, 0),
        };
        approver.approve(&id, &human).unwrap();
        if approve {
            let signed = proposer.submit(&id).unwrap_or_else(|e| panic!("{mode:?}: {e:?}"));
            assert!(signed.issuance.is_some());
            let cosigned = signed.approvals.iter().find(|g| g.body.approver_credential_id.as_str() == COSIGNER).expect("co-signer grant");
            assert_eq!(matches!(cosigned.body.scope, GrantScope::BoundedDirectTransfer { .. }), mode == ApprovalMode::BoundedDirectTransfer);
        } else {
            let e = proposer.submit(&id).unwrap_err();
            assert_eq!(e.code, ErrorCode::PolicyDenied, "{e:?}");
            assert!(e.detail.contains("velocity limit"), "{e:?}");
            let checks = proposer.checks(&id).unwrap();
            assert_eq!(checks.iter().map(|c| (c.verdict.kind, c.verdict.outcome)).collect::<Vec<_>>(), vec![(CheckKind::Cosigner, CheckOutcome::Fail)]);
            assert!(proposer.transfer(&id).unwrap().issuance.is_none());
        }
    }
}
