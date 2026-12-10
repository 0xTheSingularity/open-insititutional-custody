//! The super wallet device core against real FROST Ed25519 validators (not
//! audited; never use with real funds).
//!
//! Shows: `register` output verifies; PRF and wallet secrets give the
//! `A_u` an independent derivation predicts; a hedged wallet is refused; a
//! device session driven through the API's JSON steps (open, stubbed
//! passkey assertion, release) co-signs with 2 of 3 validators a signature
//! `verify_strict` accepts under `X_u`; tampered open steps are refused;
//! lifecycle signatures and sealed deals are accepted by the validators.
//!
//! Verify: `cargo test -p oic-super-wallet-device --test device`
use curve25519_dalek::{EdwardsPoint, Scalar};
use oic_crypto_provider::*;
use oic_crypto_provider_frost_ed25519::user_share::{user_round1_commitments, verify_approval_passkey, SealedUserDeal, UserKeyView, UserRegistration, UserShareKey, USER_PROTOCOL_VERSION};
use oic_crypto_provider_frost_ed25519::{build_signing_package, run_dkg, FrostEd25519Provider};
use oic_domain_types::*;
use oic_one_time_state_ledger::InMemoryLedger;
use oic_service_api as api;
use oic_super_wallet_device::wire::{self, PendingUserStep};
use oic_super_wallet_device::{
    enrollment_message, identity_keys, inspect_open, opened_reply, parse_root, prf_salt, root_from_address, root_from_solana_wallet, DeviceSession,
    UserSecret,
};
use rand::rngs::StdRng;
use rand::SeedableRng;
use serde::de::DeserializeOwned;
use sha2::{Digest, Sha256, Sha512};
use std::collections::BTreeMap;
use std::sync::Arc;

const NET: &str = "net-ed25519";
const WALLET: &str = "7EcDhSYGxXyscszYEp35KHN8vvw3svAuLKTzXwCFLtV";
const DEVNET: &str = "solana-devnet";
const NOW: u64 = 1_700_000_100;
const T0: u64 = 1_800_000_000;
const DAY: u64 = 86_400;

fn rng(seed: u64) -> StdRng {
    StdRng::seed_from_u64(seed)
}
fn pid(s: &str) -> ParticipantId {
    ParticipantId::unchecked(s)
}
fn net() -> KeyId {
    KeyId::unchecked(NET)
}
fn root() -> RootId {
    RootId::from_canonical_address(WALLET).unwrap()
}
fn prf(byte: u8) -> UserSecret {
    UserSecret::from_prf_output(root(), [byte; 32])
}

// ---------------------------------------------------------------------------
// Independent derivations (no call into the code under test)
// ---------------------------------------------------------------------------

fn lp(fields: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for f in fields {
        out.extend_from_slice(&(f.len() as u32).to_be_bytes());
        out.extend_from_slice(f);
    }
    out
}

/// `A_u = H_c("SW/share/v1" || "ed25519" || root || s) * G`.
fn expected_point(root: &RootId, secret: &[u8]) -> [u8; 32] {
    let digest: [u8; 64] = Sha512::digest(lp(&[b"SW/share/v1", b"ed25519", root.as_bytes(), secret])).into();
    EdwardsPoint::mul_base(&Scalar::from_bytes_mod_order_wide(&digest)).compress().to_bytes()
}

fn sha256_concat(tag: &str, data: &[u8]) -> [u8; 32] {
    Sha256::new().chain_update(tag.as_bytes()).chain_update(data).finalize().into()
}

fn dalek_verify(key: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let vk = ed25519_dalek::VerifyingKey::from_bytes(key.try_into().unwrap()).unwrap();
    vk.verify_strict(msg, &ed25519_dalek::Signature::from_slice(sig).unwrap()).is_ok()
}

// ---------------------------------------------------------------------------
// Validators (as crates/crypto-provider-frost-ed25519/tests/user_share.rs)
// ---------------------------------------------------------------------------

struct Network {
    vs: Vec<FrostEd25519Provider>,
    descriptor: KeyDescriptor,
}

impl Network {
    /// `n` validators `v1..vn` holding a `t`-of-`n` network key from the real DKG.
    fn new(n: usize, t: u16) -> Network {
        let names: Vec<ParticipantId> = (1..=n).map(|i| pid(&format!("v{i}"))).collect();
        let vs: Vec<FrostEd25519Provider> = names
            .iter()
            .enumerate()
            .map(|(i, p)| {
                let v = FrostEd25519Provider::new(p.clone(), [9; 32], Box::new(rng(100 + i as u64))).unwrap();
                v.set_identity_key([100 + i as u8; 32]);
                v
            })
            .collect();
        let ceremony = KeygenCeremony {
            key_id: net(),
            key_epoch: Epoch(1),
            institution_id: InstitutionId::unchecked("inst"),
            environment_id: EnvironmentId::unchecked("dev"),
            participants: names,
            threshold: t,
            networks: vec![NetworkId::unchecked(DEVNET)],
            recovery_profile: "dkg".into(),
        };
        let dkg = run_dkg(&vs.iter().collect::<Vec<_>>(), &ceremony).unwrap();
        for a in &vs {
            for b in &vs {
                if a.participant() != b.participant() {
                    a.set_peer_identity(b.participant(), b.identity_public_key().unwrap()).unwrap();
                }
            }
        }
        Network { vs, descriptor: dkg.descriptor }
    }

    fn committee(&self) -> Vec<ParticipantId> {
        self.vs.iter().map(|v| v.participant().clone()).collect()
    }

    /// `GET /v1/user-networks/{id}` as the API returns it.
    fn api_network(&self) -> api::UserNetwork {
        api::UserNetwork {
            network_key_id: net(),
            committee: self.committee(),
            threshold: self.descriptor.threshold,
            validator_identities: self.vs.iter().map(|v| (v.participant().clone(), Bytes(v.identity_public_key().unwrap().to_vec()))).collect(),
        }
    }

    fn identities(&self) -> BTreeMap<ParticipantId, [u8; 32]> {
        let wire: wire::UserNetwork = through_json(&self.api_network());
        identity_keys(&wire.validator_identities).unwrap()
    }

    /// Every validator applies `f`; all must return the same view.
    fn agreed(&self, f: impl Fn(&FrostEd25519Provider) -> OicResult<UserKeyView>) -> UserKeyView {
        let views: Vec<UserKeyView> = self.vs.iter().map(|v| f(v).unwrap()).collect();
        assert!(views.windows(2).all(|w| w[0] == w[1]), "validators agree on the view");
        views[0].clone()
    }

    /// Register the `registration` JSON a device produced.
    fn enroll(&self, registration_json: &str) -> UserKeyView {
        let reg: UserRegistration = serde_json::from_str(registration_json).unwrap();
        self.agreed(|v| v.register_user(&net(), &reg))
    }
}

/// Serialize `value` and parse the JSON as `T` (one hop across the wire).
fn through_json<S: serde::Serialize, T: DeserializeOwned>(value: &S) -> T {
    serde_json::from_str(&serde_json::to_string(value).unwrap()).unwrap()
}

// ---------------------------------------------------------------------------
// An open step, built as the API builds it (its own types), then sent as JSON
// ---------------------------------------------------------------------------

fn golden<T: DeserializeOwned>(file: &str, name: &str) -> T {
    let path = format!("{}/../../tests/golden-vectors/vectors/{file}.json", env!("CARGO_MANIFEST_DIR"));
    let all: Vec<serde_json::Value> = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let v = all.into_iter().find(|v| v["name"] == name).unwrap_or_else(|| panic!("no vector {name}"));
    serde_json::from_value(v["input"].clone()).unwrap()
}

/// One session the API would relay: the open step, the payload and the
/// party the validators sign for.
struct Job {
    session: SigningSessionId,
    step: api::PendingUserStep,
    body_hash: Hash32,
    message: Vec<u8>,
    party: UserParty,
    validators: Vec<ParticipantId>,
}

/// An internally consistent open step for `view`'s user key with
/// `validators` co-signing at Solana blockhash `[n; 32]`. Admin signatures
/// and the receipt signature are placeholders: the device does not check
/// them (the validators do).
fn job(n: &Network, view: &UserKeyView, name: &str, nonce: u8, validators: &[&str]) -> Job {
    let session = SigningSessionId::unchecked(format!("session-{name}"));
    let user = view.user_key_id();
    let key = user_key_descriptor(&n.descriptor, &user, view.address_public_key()).unwrap();
    let intent: Intent = golden("intent", "intent-solana-sol-bounded-transfer");
    let destination: CounterpartyDestination = golden("destination", "destination-solana-admin-signed");
    let policy: PolicyBundle = golden("policy", "policy-bundle-admin-signed");
    let evidence: EvidenceBundle = golden("evidence", "evidence-solana-devnet");
    let mut candidate: Candidate = golden("candidate", "candidate-solana-sol-legacy");
    candidate.candidate_id = CandidateId::unchecked(format!("cand-{name}"));
    candidate.operation_family_id = OperationFamilyId::unchecked(format!("fam-{name}"));
    let message = candidate.native_unsigned_bytes.0.clone();
    let payload = NativeSigningPayload {
        payload_index: 0,
        scheme_id: SchemeId::Ed25519Pure,
        message_or_digest: Bytes(message.clone()),
        required_key_id: user.key_id(),
        native_signing_context: "solana-message-legacy".into(),
    };
    candidate.signing_payloads = vec![payload.clone()];
    let vault = Vault {
        vault_id: intent.vault_id.clone(),
        institution_id: intent.institution_id.clone(),
        environment_id: intent.environment_id.clone(),
        tier: VaultTier::Operating,
        policy_id: policy.policy_id.clone(),
        display_name: "Super wallet".into(),
    };
    let wallet = ChainWallet {
        chain_wallet_id: intent.chain_wallet_id.clone(),
        vault_id: intent.vault_id.clone(),
        chain_profile_id: intent.chain_profile_id.clone(),
        network_id: NetworkId::unchecked(DEVNET),
        key_id: key.key_id.clone(),
        key_epoch: key.key_epoch,
        address: view.address_key.clone(),
        address_display: bs58::encode(view.address_key.as_slice()).into_string(),
        active: true,
    };
    let asset = Asset {
        asset_id: AssetId::unchecked("devnet-sol"),
        network_id: NetworkId::unchecked(DEVNET),
        asset: AssetKind::Native,
        decimals: 9,
        symbol: "SOL".into(),
        behavior: AssetBehaviorProfile::Standard,
    };
    let resource = NativeResource::SolanaBlockhash { network_id: NetworkId::unchecked(DEVNET), fee_payer: view.address_key.clone(), blockhash: Bytes(vec![nonce; 32]) };
    let validators: Vec<ParticipantId> = validators.iter().map(|v| pid(v)).collect();
    let mut participant_set = validators.clone();
    participant_set.push(user_participant_id(&view.root_id));

    let mut body: AuthorizationEnvelopeBody = golden("authorization", "envelope-body-evm-erc20-exact-candidate");
    body.vault_id = vault.vault_id.clone();
    body.chain_wallet_id = wallet.chain_wallet_id.clone();
    body.intent_id = intent.intent_id.clone();
    body.intent_hash = oic_policy_kernel::intent_hash(&intent).unwrap();
    body.operation_family_id = candidate.operation_family_id.clone();
    body.candidate_id = candidate.candidate_id.clone();
    body.candidate_revision = candidate.candidate_revision;
    body.chain_profile_id = wallet.chain_profile_id.clone();
    body.key_id = key.key_id.clone();
    body.key_epoch = key.key_epoch;
    body.public_key_hash = oic_signer::public_key_hash(&key.public_key).unwrap();
    body.adapter_id = candidate.adapter_id.clone();
    body.adapter_version = candidate.adapter_version.clone();
    body.policy_id = policy.policy_id.clone();
    body.policy_hash = oic_policy_kernel::policy_hash(&policy).unwrap();
    body.native_unsigned_bytes = candidate.native_unsigned_bytes.clone();
    body.native_signing_payloads = vec![payload.clone()];
    body.evidence_bundle_hash = candidate.evidence_bundle_hash;
    body.destination_hash = oic_policy_kernel::destination_hash(&destination).unwrap();
    body.asset_hash = oic_policy_kernel::asset_hash(&asset).unwrap();
    body.wallet_hash = oic_policy_kernel::chain_wallet_hash(&wallet).unwrap();
    body.vault_hash = oic_policy_kernel::vault_hash(&vault).unwrap();
    body.key_descriptor_hash = oic_policy_kernel::key_descriptor_hash(&key).unwrap();
    body.resource_reservations = vec![resource.clone()];
    body.issuance_deadline = UnixSeconds(NOW + 300);
    body.signer_session_id = session.clone();
    body.participant_set = participant_set;
    let body_hash = oic_signer::envelope_body_hash(&body).unwrap();
    let envelope = AuthorizationEnvelope { authorization_state_receipt: receipt(ReceiptKind::Reserved, &session, &body, body_hash), body };

    let party = UserParty::new(user, NativeNonceSlot::from_resources(&[resource]).unwrap(), candidate.operation_family_id.clone());
    let statement = user_session_approval_hash(&session, &view.network_key_id, &party, &message, &validators);
    let materials = oic_signer::SigningMaterials { intent, candidate, vault, wallet, key, asset, destination, policy, evidence };
    let step = api::PendingUserStep { session_id: session.clone(), step: api::UserStep::Open { envelope, materials, now: UnixSeconds(NOW), statement } };
    Job { session, step, body_hash, message, party, validators }
}

fn receipt(kind: ReceiptKind, session: &SigningSessionId, body: &AuthorizationEnvelopeBody, body_hash: Hash32) -> AuthorityReceipt {
    let mut r: AuthorityReceiptBody = golden("authority_receipt", "receipt-reserved");
    r.kind = kind;
    r.envelope_body_hash = body_hash;
    r.signer_session_id = session.clone();
    r.candidate_id = body.candidate_id.clone();
    r.candidate_revision = body.candidate_revision;
    r.issued_at = UnixSeconds(NOW);
    r.expires_at = UnixSeconds(NOW + 300);
    AuthorityReceipt { body: r, authority_key_id: KeyId::unchecked("authority"), signature: SignatureBytes { scheme: SchemeId::Ed25519Pure, bytes: Bytes(vec![0; 64]) } }
}

/// The device's parse of an API step (what the console hands to `open`/`release`).
fn device_step(step: &api::PendingUserStep) -> PendingUserStep {
    through_json(step)
}

/// A stubbed passkey assertion; the API, not the device, verifies it.
fn stub_assertion() -> oic_webauthn::Assertion<'static> {
    oic_webauthn::Assertion { authenticator_data: &[0x11; 37], client_data_json: b"{\"type\":\"webauthn.get\"}", signature: &[0x30, 0x06, 2, 1, 1, 2, 1, 1] }
}

/// Run one session: the validators of `job` co-sign with the device built
/// from `secret`, the API's JSON steps in between; returns the aggregated
/// signature (checked against `X_u` by the caller).
fn run_session(n: &Network, secret: &UserSecret, view: &UserKeyView, job: &Job) -> SignatureBytes {
    let device_ledger = Arc::new(InMemoryLedger::new());
    let mut device = DeviceSession::new(secret, through_json(view), device_ledger, Box::new(rng(7))).unwrap();

    // open: the device answers with round 1 and the statement; the passkey
    // assertion (stubbed) goes into the API's `opened` reply.
    let opened = device.open(&device_step(&job.step)).unwrap();
    let api::UserStep::Open { statement, .. } = &job.step.step else { unreachable!() };
    assert_eq!(opened.statement, *statement, "the device recomputes the API's statement");
    let reply: api::UserReply = through_json(&opened_reply(opened.round1.clone(), stub_assertion()).unwrap());
    let api::UserReply::Opened { round1, assertion } = reply else { panic!("not an opened reply") };
    assert!(assertion.is_some());
    let user_round1: PeerMessage = round1.into();

    // The validators start their side and exchange round 1 with the user.
    let vs: Vec<&FrostEd25519Provider> = n.vs.iter().filter(|v| job.validators.contains(v.participant())).collect();
    let ledgers: BTreeMap<ParticipantId, InMemoryLedger> = vs.iter().map(|v| (v.participant().clone(), InMemoryLedger::new())).collect();
    let mut participants = job.validators.clone();
    participants.push(job.party.participant.clone());
    let payload = &job.step_payload();
    let mut round1 = Vec::new();
    for v in &vs {
        match v.start_user_signing_session(&job.session, &net(), payload, &participants, &job.party, &ledgers[v.participant()], Epoch(1)).unwrap() {
            ProtocolStep::Send(m) => round1.extend(m),
            other => panic!("unexpected {other:?}"),
        }
    }
    round1.push(user_round1);
    for m in &round1 {
        for v in vs.iter().filter(|v| *v.participant() != m.from) {
            assert_eq!(v.advance_protocol(&job.session, m, &ledgers[v.participant()]).unwrap(), ProtocolStep::Waiting);
        }
    }
    let commitments: Vec<(ParticipantId, Bytes)> = round1.iter().map(|m| (m.from.clone(), user_round1_commitments(m).unwrap())).collect();
    let package = build_signing_package(&commitments, &job.message).unwrap();
    let round2 = |to: &ParticipantId| PeerMessage {
        session_id: job.session.clone(),
        key_id: net(),
        key_epoch: Epoch(1),
        from: pid("coordinator"),
        from_generation: Epoch(1),
        to: Some(to.clone()),
        round: 2,
        sequence: 1,
        protocol_version: USER_PROTOCOL_VERSION.into(),
        payload: package.clone(),
    };
    let mut shares = Vec::new();
    for v in &vs {
        match v.advance_protocol(&job.session, &round2(v.participant()), &ledgers[v.participant()]).unwrap() {
            ProtocolStep::Share(s) => shares.push((v.participant().clone(), s)),
            other => panic!("unexpected {other:?}"),
        }
    }

    // release: the validators' round-1 messages then the package, as the
    // API buffers them, with the authority's release receipt.
    let mut messages: Vec<api::UserRoundMessage> = round1.iter().filter(|m| m.from != job.party.participant).map(api::UserRoundMessage::from).collect();
    messages.push((&round2(&job.party.participant)).into());
    let api::UserStep::Open { envelope, .. } = &job.step.step else { unreachable!() };
    let release = api::PendingUserStep {
        session_id: job.session.clone(),
        step: api::UserStep::Release { messages, release_receipt: receipt(ReceiptKind::Release, &job.session, &envelope.body, job.body_hash), now: UnixSeconds(NOW + 1) },
    };
    let reply: api::UserReply = through_json(&device.release(&device_step(&release)).unwrap());
    let api::UserReply::Released { share } = reply else { panic!("not a released reply") };
    shares.push((job.party.participant.clone(), share));
    vs[0].aggregate(&job.session, &shares).unwrap()
}

impl Job {
    fn step_payload(&self) -> NativeSigningPayload {
        let api::UserStep::Open { envelope, .. } = &self.step.step else { unreachable!() };
        envelope.body.native_signing_payloads[0].clone()
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// Verify: `cargo test -p oic-super-wallet-device --test device prf_salt_and_roots_match_an_independent_derivation`
#[test]
fn prf_salt_and_roots_match_an_independent_derivation() {
    let solana = root_from_solana_wallet(WALLET).unwrap();
    assert_eq!(solana.0 .0, sha256_concat("SW/root/v1", WALLET.as_bytes()));
    let evm = "0x1111111111111111111111111111111111111111";
    assert_eq!(root_from_address(evm).unwrap().0 .0, sha256_concat("SW/root/v1", evm.as_bytes()));
    assert_eq!(prf_salt(&solana), sha256_concat("SW/prf/v1", solana.as_bytes()));
    assert_eq!(parse_root(&solana.to_hex()).unwrap(), solana);
    assert!(parse_root(&solana.to_hex().to_uppercase()).is_err());
    assert!(root_from_solana_wallet("not-base58-0OIl").is_err());
    assert!(root_from_solana_wallet("1111").is_err(), "a base58 string that is not 32 bytes is refused");
}

/// Verify: `cargo test -p oic-super-wallet-device --test device register_output_verifies_and_both_sources_give_the_derived_point`
#[test]
fn register_output_verifies_and_both_sources_give_the_derived_point() {
    // Passkey PRF source.
    let secret = prf(9);
    let expected = expected_point(&root(), &[9; 32]);
    assert_eq!(secret.user_point().unwrap(), expected);
    assert_eq!(UserShareKey::derive(&root(), &ShareSecret::from_prf_output([9; 32])).unwrap().user_point(), expected);
    let reg: UserRegistration = through_json(&secret.register(&mut rng(1)).unwrap());
    reg.verify().unwrap();
    assert_eq!((reg.root_id, reg.user_point.as_slice()), (root(), expected.as_slice()));
    let mut forged = reg.clone();
    forged.root_id = root_from_address("0x1111111111111111111111111111111111111111").unwrap();
    assert!(forged.verify().is_err(), "the proof is bound to the root id");
    assert!(!format!("{secret:?}").contains(&hex::encode([9u8; 32])), "Debug is redacted");

    // Wallet source: a Solana wallet signs M(W) twice (Ed25519 is deterministic).
    let wallet = ed25519_dalek::SigningKey::from_bytes(&[21; 32]);
    let address = bs58::encode(wallet.verifying_key().as_bytes()).into_string();
    let wroot = root_from_solana_wallet(&address).unwrap();
    let m = enrollment_message("wallet.singularity.example", "https://wallet.singularity.example", "Solana", &address, "devnet").unwrap();
    let sig = ed25519_dalek::Signer::sign(&wallet, m.as_bytes()).to_bytes();
    let from_wallet = UserSecret::from_ed25519_wallet(wroot, &address, m.as_bytes(), &sig, &sig).unwrap();
    assert_eq!(from_wallet.user_point().unwrap(), expected_point(&wroot, &sig));
    through_json::<_, UserRegistration>(&from_wallet.register(&mut rng(2)).unwrap()).verify().unwrap();
}

/// A second valid Ed25519 signature of `msg` with another nonce, as a
/// hedged or threshold wallet produces.
fn hedged_signature(key: &ed25519_dalek::SigningKey, msg: &[u8]) -> [u8; 64] {
    let r = Scalar::from_bytes_mod_order_wide(&Sha512::digest(b"another nonce").into());
    let big_r = EdwardsPoint::mul_base(&r).compress().to_bytes();
    let k = Scalar::from_bytes_mod_order_wide(&Sha512::new().chain_update(big_r).chain_update(key.verifying_key().as_bytes()).chain_update(msg).finalize().into());
    let s = r + k * key.to_scalar();
    [big_r, s.to_bytes()].concat().try_into().unwrap()
}

/// Verify: `cargo test -p oic-super-wallet-device --test device a_hedged_wallet_is_refused`
#[test]
fn a_hedged_wallet_is_refused() {
    let wallet = ed25519_dalek::SigningKey::from_bytes(&[22; 32]);
    let address = bs58::encode(wallet.verifying_key().as_bytes()).into_string();
    let wroot = root_from_solana_wallet(&address).unwrap();
    let m = enrollment_message("wallet.singularity.example", "https://wallet.singularity.example", "Solana", &address, "devnet").unwrap();
    let first = ed25519_dalek::Signer::sign(&wallet, m.as_bytes()).to_bytes();
    let second = hedged_signature(&wallet, m.as_bytes());
    assert_ne!(first, second);
    assert!(dalek_verify(wallet.verifying_key().as_bytes(), m.as_bytes(), &second), "both signatures are valid");
    let err = UserSecret::from_ed25519_wallet(wroot, &address, m.as_bytes(), &first, &second).unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidRequest);
    assert!(err.detail.contains("twice with different results"), "{}", err.detail);
    // A signature that does not verify is refused before the comparison.
    let err = UserSecret::from_ed25519_wallet(wroot, &address, m.as_bytes(), &first, &[7; 64]).unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidSignature);
}

/// Verify: `cargo test -p oic-super-wallet-device --test device device_signs_with_two_of_three_validators_under_x_u`
#[test]
fn device_signs_with_two_of_three_validators_under_x_u() {
    let n = Network::new(3, 2);
    let secret = prf(1);
    let view = n.enroll(&serde_json::to_string(&secret.register(&mut rng(3)).unwrap()).unwrap());

    for (name, chosen, nonce) in [("a", ["v1", "v2"], 1u8), ("b", ["v2", "v3"], 2), ("c", ["v1", "v3"], 3)] {
        let job = job(&n, &view, name, nonce, &chosen);
        let signature = run_session(&n, &secret, &view, &job);
        assert!(dalek_verify(view.address_key.as_slice(), &job.message, signature.bytes.as_slice()), "verify_strict accepts it under X_u");
        assert!(!dalek_verify(n.descriptor.public_key.bytes.as_slice(), &job.message, signature.bytes.as_slice()), "not under X_net");
    }

    // abort: the nonces are wiped and a later release finds nothing.
    let mut device = DeviceSession::new(&secret, view.clone(), Arc::new(InMemoryLedger::new()), Box::new(rng(8))).unwrap();
    let aborted = job(&n, &view, "aborted", 9, &["v1", "v2"]);
    device.open(&device_step(&aborted.step)).unwrap();
    assert_eq!(device.open(&device_step(&aborted.step)).unwrap_err().code, ErrorCode::Conflict, "a session opens once");
    let reply: api::UserReply = through_json(&device.abort(&aborted.session));
    assert_eq!(reply, api::UserReply::Aborted);
    let release = api::PendingUserStep {
        session_id: aborted.session.clone(),
        step: api::UserStep::Release { messages: vec![], release_receipt: receipt(ReceiptKind::Release, &aborted.session, &body_of(&aborted), aborted.body_hash), now: UnixSeconds(NOW) },
    };
    assert_eq!(device.release(&device_step(&release)).unwrap_err().code, ErrorCode::NotFound);

    // A secret whose A_u is not the view's builds no session.
    assert_eq!(DeviceSession::new(&prf(2), view, Arc::new(InMemoryLedger::new()), Box::new(rng(9))).unwrap_err().code, ErrorCode::ScopeMismatch);
}

fn body_of(job: &Job) -> AuthorizationEnvelopeBody {
    let api::UserStep::Open { envelope, .. } = &job.step.step else { unreachable!() };
    envelope.body.clone()
}

/// Verify: `cargo test -p oic-super-wallet-device --test device a_tampered_open_step_is_refused`
#[test]
fn a_tampered_open_step_is_refused() {
    let n = Network::new(3, 2);
    let secret = prf(1);
    let view = n.enroll(&serde_json::to_string(&secret.register(&mut rng(3)).unwrap()).unwrap());
    let good = job(&n, &view, "good", 1, &["v1", "v2"]);
    inspect_open(&view, &device_step(&good.step)).unwrap();

    let refused = |edit: &dyn Fn(&mut api::PendingUserStep)| {
        let mut step = good.step.clone();
        edit(&mut step);
        let mut device = DeviceSession::new(&secret, view.clone(), Arc::new(InMemoryLedger::new()), Box::new(rng(4))).unwrap();
        device.open(&device_step(&step)).unwrap_err().code
    };
    assert_eq!(refused(&|s| *open(s).2 = Hash32([0xab; 32])), ErrorCode::ScopeMismatch, "a statement for another session");
    assert_eq!(refused(&|s| open(s).1.wallet.address = Bytes(vec![1; 32])), ErrorCode::ScopeMismatch, "a wallet that is not at X_u");
    assert_eq!(refused(&|s| open(s).1.destination.address_display = "elsewhere".into()), ErrorCode::ScopeMismatch, "a destination the envelope does not commit to");
    assert_eq!(refused(&|s| open(s).0.body.participant_set.retain(|p| !p.as_str().starts_with("sw-user:"))), ErrorCode::ScopeMismatch, "no user party");
    assert_eq!(refused(&|s| open(s).0.body.participant_set.retain(|p| p.as_str() != "v2")), ErrorCode::ScopeMismatch, "fewer than t validators");
    assert_eq!(refused(&|s| open(s).0.authorization_state_receipt.body.signer_session_id = SigningSessionId::unchecked("other")), ErrorCode::ScopeMismatch, "a receipt for another session");
    assert_eq!(refused(&|s| s.session_id = SigningSessionId::unchecked("other")), ErrorCode::ScopeMismatch, "a step for another session");
}

/// Verify: `cargo test -p oic-super-wallet-device --test device wire_types_match_the_api`
#[test]
fn wire_types_match_the_api() {
    let n = Network::new(3, 2);
    let secret = prf(1);
    let view = n.enroll(&serde_json::to_string(&secret.register(&mut rng(3)).unwrap()).unwrap());
    let open = job(&n, &view, "wire", 1, &["v1", "v2"]).step;
    let message = api::UserRoundMessage {
        session_id: open.session_id.clone(),
        key_id: net(),
        key_epoch: Epoch(1),
        from: pid("v1"),
        from_generation: Epoch(1),
        to: None,
        round: 1,
        sequence: 1,
        protocol_version: USER_PROTOCOL_VERSION.into(),
        payload: Bytes(vec![1, 2, 3]),
    };
    let release = api::PendingUserStep {
        session_id: open.session_id.clone(),
        step: api::UserStep::Release { messages: vec![message.clone()], release_receipt: receipt(ReceiptKind::Release, &open.session_id, &body_of_step(&open), Hash32([1; 32])), now: UnixSeconds(NOW) },
    };
    let abort = api::PendingUserStep { session_id: open.session_id.clone(), step: api::UserStep::Abort };
    for step in [open, release, abort] {
        let device: PendingUserStep = through_json(&step);
        assert_eq!(serde_json::to_value(&device).unwrap(), serde_json::to_value(&step).unwrap());
    }
    for reply in [
        wire::UserReply::Opened { round1: through_json(&message), assertion: Some(Bytes(vec![9])) },
        wire::UserReply::Released { share: Bytes(vec![8; 32]) },
        wire::UserReply::Refused { error: OicError::scope("no") },
        wire::UserReply::Aborted,
    ] {
        let api_reply: api::UserReply = through_json(&reply);
        assert_eq!(serde_json::to_value(&api_reply).unwrap(), serde_json::to_value(&reply).unwrap());
    }
    let network: wire::UserNetwork = through_json(&n.api_network());
    assert_eq!(serde_json::to_value(&network).unwrap(), serde_json::to_value(n.api_network()).unwrap());
}

/// The envelope, materials and statement of an API open step, to tamper with.
fn open(s: &mut api::PendingUserStep) -> (&mut AuthorizationEnvelope, &mut oic_signer::SigningMaterials, &mut Hash32) {
    match &mut s.step {
        api::UserStep::Open { envelope, materials, statement, .. } => (envelope, materials, statement),
        _ => unreachable!(),
    }
}

fn body_of_step(step: &api::PendingUserStep) -> AuthorizationEnvelopeBody {
    let api::UserStep::Open { envelope, .. } = &step.step else { unreachable!() };
    envelope.body.clone()
}

/// Enroll the primary with a sealed backup (second passkey) and a sealed
/// company escrow, as the device deals them before `POST /v1/users`.
fn enroll_with_recovery(n: &Network, primary: &UserSecret, backup: &UserSecret, escrow: &UserSecret, primary_delay_seconds: u64) -> UserKeyView {
    let network: wire::UserNetwork = through_json(&n.api_network());
    let ids = identity_keys(&network.validator_identities).unwrap();
    let exit = ExitAuthority { primary_delay_seconds, backup_delay_seconds: 7 * DAY };
    let consent = EscrowConsent { holder: "Singularity escrow".into(), delay_seconds: 3 * DAY };
    let sealed_backup = primary.backup_deal(backup, RecoveryFactor::PasskeyPrf, &exit, &network.committee, network.threshold, &ids, &mut rng(30)).unwrap();
    let sealed_escrow = primary.escrow_deal(escrow, &consent, &network.committee, network.threshold, &ids, &mut rng(31)).unwrap();
    // What the API receives: `POST /v1/users` with both sealed deals.
    let request: api::UserEnrollmentRequest = through_json(&serde_json::json!({
        "network_key_id": net(),
        "registration": primary.register(&mut rng(32)).unwrap(),
        "backup": sealed_backup,
        "escrow": sealed_escrow,
    }));
    n.agreed(|v| v.register_user_with_sealed_recovery(&net(), &request.registration, request.escrow.as_ref(), request.backup.as_ref()))
}

/// Verify: `cargo test -p oic-super-wallet-device --test device lifecycle_signatures_reach_the_validators`
#[test]
fn lifecycle_signatures_reach_the_validators() {
    let n = Network::new(3, 2);
    let (primary, backup, escrow) = (prf(1), prf(2), prf(3));
    let view = enroll_with_recovery(&n, &primary, &backup, &escrow, 0);
    assert!(view.backup.is_some() && view.escrow.is_some());
    let sig = |b: Bytes| -> Bytes { through_json(&b) };

    // Escrow: the holder requests, the user cancels, then withdraws consent.
    let holder = UserShareKey::derive(&root(), &ShareSecret::from_prf_output([3; 32])).unwrap();
    let request = holder.sign_escrow_request(&view, &mut rng(40)).unwrap();
    let view = n.agreed(|v| v.request_escrow_recovery(&net(), &root(), &request, T0));
    let wrong = backup.sign_escrow_cancel(&view, &mut rng(41)).unwrap();
    assert_eq!(n.vs[0].cancel_escrow_recovery(&net(), &root(), &wrong).unwrap_err().code, ErrorCode::InvalidSignature, "only the current share cancels");
    let cancel = sig(primary.sign_escrow_cancel(&view, &mut rng(42)).unwrap());
    let view = n.agreed(|v| v.cancel_escrow_recovery(&net(), &root(), &cancel));
    let withdraw = sig(primary.sign_escrow_withdrawal(&view, &mut rng(43)).unwrap());
    let view = n.agreed(|v| v.withdraw_escrow_consent(&net(), &root(), &withdraw));
    assert!(view.escrow.is_none());

    // Agent: the user grants, the backup factor lowers.
    let capability = AgentCapability { networks: vec![NetworkId::unchecked(DEVNET)], max_sessions: 5 };
    let grant = sig(primary.sign_agent_capability(&view, &capability, &mut rng(44)).unwrap());
    for v in &n.vs {
        v.grant_agent_capability(&net(), &root(), &capability, &grant).unwrap();
    }
    let view = n.agreed(|v| v.user_view(&net(), &root()));
    let change = AgentCapabilityChange::Lower(AgentCapability { max_sessions: 1, ..capability });
    let lower = sig(backup.sign_agent_change(&view, &change, &mut rng(45)).unwrap());
    let view = n.agreed(|v| v.change_agent_capability(&net(), &root(), &change, &lower));
    assert_eq!(view.agent.as_ref().unwrap().capability.max_sessions, 1);

    // Backup: request, the primary cancels, request again, unseal after the delay.
    let proof = sig(backup.sign_backup_request(&view, &mut rng(46)).unwrap());
    let view = n.agreed(|v| v.request_backup_recovery(&net(), &root(), &proof, T0));
    let cancel = sig(primary.sign_backup_cancel(&view, &mut rng(47)).unwrap());
    let view = n.agreed(|v| v.cancel_backup_recovery(&net(), &root(), &cancel));
    let proof = sig(backup.sign_backup_request(&view, &mut rng(48)).unwrap());
    let view = n.agreed(|v| v.request_backup_recovery(&net(), &root(), &proof, T0));
    assert_eq!(primary.backup_unseal_mask(&view).unwrap_err().code, ErrorCode::ScopeMismatch, "only the backup factor unseals");
    let mask = *backup.backup_unseal_mask(&view).unwrap();
    let recovered = n.agreed(|v| v.complete_backup_recovery(&net(), &root(), &mask, T0 + 7 * DAY));
    assert_eq!(recovered.user_point.as_slice(), backup.user_point().unwrap().as_slice());

    // The recovered factor binds a new approval passkey; the lost primary cannot.
    let passkey = [2u8; 33];
    let bound = sig(backup.sign_approval_passkey(&recovered, &passkey, &mut rng(50)).unwrap());
    verify_approval_passkey(&recovered, &passkey, bound.as_slice()).unwrap();
    let lost = primary.sign_approval_passkey(&recovered, &passkey, &mut rng(51));
    assert!(lost.map_or(true, |s| verify_approval_passkey(&recovered, &passkey, s.as_slice()).is_err()), "only the current share binds a passkey");

    // A view for another root id is refused before any signing.
    let mut foreign = recovered.clone();
    foreign.root_id = root_from_address("0x1111111111111111111111111111111111111111").unwrap();
    assert_eq!(backup.sign_backup_cancel(&foreign, &mut rng(49)).unwrap_err().code, ErrorCode::ScopeMismatch);
}

/// Verify: `cargo test -p oic-super-wallet-device --test device sealed_deals_open_at_the_validators`
#[test]
fn sealed_deals_open_at_the_validators() {
    let n = Network::new(3, 2);
    let (old, new) = (prf(1), prf(4));
    let view = n.enroll(&serde_json::to_string(&old.register(&mut rng(3)).unwrap()).unwrap());
    let ids = n.identities();

    // Rotation, delivered sealed as the API relays it.
    let deal: SealedUserDeal = through_json(&old.rotation(&new, &view, &ids, &mut rng(50)).unwrap());
    assert!(deal.sealed_shares.values().all(|s| s.as_slice().len() == 80));
    let rotated = n.agreed(|v| v.accept_sealed_user_deal_at(&net(), &deal, T0));
    assert_eq!(rotated.user_point.as_slice(), new.user_point().unwrap().as_slice());
    assert_eq!(rotated.address_key, view.address_key, "the address does not change");
    let job = job(&n, &rotated, "rotated", 5, &["v2", "v3"]);
    let signature = run_session(&n, &new, &rotated, &job);
    assert!(dalek_verify(rotated.address_key.as_slice(), &job.message, signature.bytes.as_slice()), "the new share signs under X_u");
    let other_root = UserSecret::from_prf_output(root_from_address("0x1111111111111111111111111111111111111111").unwrap(), [5; 32]);
    assert_eq!(new.rotation(&other_root, &rotated, &ids, &mut rng(51)).unwrap_err().code, ErrorCode::ScopeMismatch);

    // Opt-in network delegation.
    let deal: SealedUserDeal = through_json(&new.network_delegation(&rotated, &ids, &mut rng(52)).unwrap());
    let delegated = n.agreed(|v| v.accept_sealed_user_deal_at(&net(), &deal, T0));
    assert!(delegated.network_delegated);
}

/// A rotation held by the 24 h primary delay (a backup is enrolled) is
/// cancelled with the current share's signature, the new share cannot cancel
/// it, and the escrow holder's request from a `UserSecret` starts a pending
/// escrow recovery. Not audited; never use with real funds.
///
/// Verify: `cargo test -p oic-super-wallet-device --test device held_rotation_is_cancelled_and_the_holder_requests_escrow`
#[test]
fn held_rotation_is_cancelled_and_the_holder_requests_escrow() {
    let n = Network::new(3, 2);
    let (primary, backup, escrow, new) = (prf(1), prf(2), prf(3), prf(4));
    let view = enroll_with_recovery(&n, &primary, &backup, &escrow, DAY);
    let ids = n.identities();
    let deal: SealedUserDeal = through_json(&primary.rotation(&new, &view, &ids, &mut rng(60)).unwrap());
    let held = n.agreed(|v| v.accept_sealed_user_deal_at(&net(), &deal, T0));
    assert!(held.pending_rotation.is_some(), "a backup makes the rotation wait");
    assert_eq!(held.user_point, view.user_point, "the old share is still current");
    let forged: Bytes = through_json(&new.sign_rotation_cancel(&held, &mut rng(61)).unwrap());
    assert_eq!(n.vs[0].cancel_user_rotation(&net(), &root(), &forged).unwrap_err().code, ErrorCode::InvalidSignature, "only the current share cancels");
    let cancel: Bytes = through_json(&primary.sign_rotation_cancel(&held, &mut rng(62)).unwrap());
    let cancelled = n.agreed(|v| v.cancel_user_rotation(&net(), &root(), &cancel));
    assert!(cancelled.pending_rotation.is_none());
    assert_eq!(primary.sign_rotation_cancel(&cancelled, &mut rng(63)).unwrap_err().code, ErrorCode::NotFound);

    let request: Bytes = through_json(&escrow.sign_escrow_request(&cancelled, &mut rng(64)).unwrap());
    let pending = n.agreed(|v| v.request_escrow_recovery(&net(), &root(), &request, T0));
    assert!(pending.escrow.as_ref().and_then(|e| e.pending).is_some(), "the holder's request starts the delay");
}
