//! Co-signing a Solana transfer for a super wallet user key over 2-of-3
//! FROST(Ed25519). Not audited; never use with real funds.
//!
//! The wallet address is the user's address key `X_u` from the real DKG
//! and user registration. Signatures are checked with `ed25519-dalek`
//! `verify_strict`, not with the code under test.
//!
//! Verify: `cargo test --locked -p oic-cosign --test solana_frost`
mod common;

use common::*;
use oic_adapter_api::{ChainAdapter, ChainProfile};
use oic_adapter_solana::address::to_base58;
use oic_adapter_solana::evidence::*;
use oic_adapter_solana::SolanaAdapter;
use oic_cosign::frost::FrostUser;
use oic_cosign::*;
use oic_crypto_provider::*;
use oic_crypto_provider_frost_ed25519::user_share::{FrostEd25519UserSigner, UserKeyView, UserShareKey};
use oic_crypto_provider_frost_ed25519::{run_dkg, FrostEd25519Provider};
use oic_domain_types::*;
use oic_one_time_state_ledger::{FileHighWater, FileLedger, InMemoryLedger};
use rand::rngs::StdRng;
use rand::SeedableRng;
use std::collections::BTreeMap;
use std::sync::Arc;

const NET: &str = "net-ed25519";
const W: &str = "7EcDhSYGxXyscszYEp35KHN8vvw3svAuLKTzXwCFLtV";
const DEVNET: &str = "solana-devnet";
const BLOCKHASH: [u8; 32] = [0xbb; 32];
const FEE: u128 = 5_000;

fn root() -> RootId {
    RootId::from_canonical_address(W).unwrap()
}

/// Three validators with a 2-of-3 network key, the user registered under
/// it, and the user's signer.
struct Net {
    vs: Vec<FrostEd25519Provider>,
    user: FrostEd25519UserSigner,
    registry: Registry,
}

fn net() -> Net {
    let vs: Vec<FrostEd25519Provider> = (1..=3)
        .map(|i| {
            let p = FrostEd25519Provider::new(pid(&format!("v{i}")), [9; 32], Box::new(StdRng::seed_from_u64(100 + i))).unwrap();
            p.set_identity_key([i as u8; 32]);
            p
        })
        .collect();
    let refs: Vec<&FrostEd25519Provider> = vs.iter().collect();
    let dkg = run_dkg(
        &refs,
        &KeygenCeremony {
            key_id: KeyId::unchecked(NET),
            key_epoch: Epoch(1),
            institution_id: InstitutionId::unchecked("inst"),
            environment_id: EnvironmentId::unchecked("dev"),
            participants: vs.iter().map(|v| v.participant().clone()).collect(),
            threshold: 2,
            networks: vec![NetworkId::unchecked(DEVNET)],
            recovery_profile: "dkg".into(),
        },
    )
    .unwrap();
    for a in &vs {
        for b in vs.iter().filter(|b| b.participant() != a.participant()) {
            a.set_peer_identity(b.participant(), b.identity_public_key().unwrap()).unwrap();
        }
    }
    let share = UserShareKey::derive(&root(), &ShareSecret::from_prf_output([4; 32])).unwrap();
    let registration = share.register(&root(), &mut StdRng::seed_from_u64(7)).unwrap();
    let views: Vec<UserKeyView> = vs.iter().map(|v| v.register_user(&KeyId::unchecked(NET), &registration).unwrap()).collect();
    let identities: BTreeMap<ParticipantId, [u8; 32]> = vs.iter().map(|v| (v.participant().clone(), v.identity_public_key().unwrap())).collect();
    let user = FrostEd25519UserSigner::new(share, views[0].clone(), Box::new(StdRng::seed_from_u64(8))).unwrap().with_validator_identities(&identities).unwrap();
    let key = user_key_descriptor(&dkg.descriptor, &UserKeyId::new(root(), SchemeId::Ed25519Pure), views[0].address_public_key()).unwrap();
    Net { registry: registry(key), vs, user }
}

fn registry(key: KeyDescriptor) -> Registry {
    let profile = ChainProfile {
        evidence_sources: Vec::new(),
        chain_profile_id: ChainProfileId::unchecked("solana-devnet-v1"),
        adapter_id: AdapterId::unchecked("solana"),
        network_id: NetworkId::unchecked(DEVNET),
        network_binding: Bytes(vec![0x6e; 32]),
        display_name: "Solana devnet".into(),
        accepted_versions: vec![oic_adapter_solana::VERSION_LEGACY.into(), oic_adapter_solana::VERSION_V0.into()],
        finality_commitment: "finalized".into(),
        finality_depth: 32,
        max_evidence_age_seconds: 120,
        accepted_trust_levels: vec![EvidenceTrustLevel::DevelopmentSimulator],
    };
    let address = key.public_key.bytes.as_slice().to_vec();
    let recipient = [0x5a; 32];
    let mut items = BTreeMap::new();
    items.insert(KEY_GENESIS_HASH.to_string(), Bytes(vec![0x6e; 32]));
    items.insert(KEY_RECENT_BLOCKHASH.to_string(), Bytes(BLOCKHASH.to_vec()));
    items.insert(KEY_BLOCKHASH_LAST_VALID_HEIGHT.to_string(), Bytes(1_150u64.to_le_bytes().to_vec()));
    items.insert(KEY_LAMPORTS_PER_SIGNATURE.to_string(), Bytes((FEE as u64).to_le_bytes().to_vec()));
    items.insert(KEY_RENT_TOKEN_ACCOUNT.to_string(), Bytes(2_039_280u64.to_le_bytes().to_vec()));
    Registry {
        wallet: wallet(&profile, &key, address.clone(), to_base58(&address)),
        destination: destination(&profile, recipient.to_vec(), to_base58(&recipient)),
        evidence: evidence(&profile, items),
        asset: Asset {
            asset_id: AssetId::unchecked("devnet-sol"),
            network_id: profile.network_id.clone(),
            asset: AssetKind::Native,
            decimals: 9,
            symbol: "SOL".into(),
            behavior: AssetBehaviorProfile::Standard,
        },
        profile,
        key,
    }
}

/// The slot a recent-blockhash transaction spends: fee payer `@` blockhash.
fn slot(registry: &Registry) -> NativeNonceSlot {
    NativeNonceSlot { network: NetworkId::unchecked(DEVNET), account: format!("{}@{}", registry.wallet.address_display, to_base58(&BLOCKHASH)), nonce: 0 }
}

/// The transfer candidate of operation `op-1`.
fn candidate(registry: &Registry) -> Candidate {
    candidate_for(registry, "op-1")
}

fn candidate_for(registry: &Registry, operation: &str) -> Candidate {
    SolanaAdapter.build_candidate(&registry.build_ctx("cand-1", 1, operation, AMOUNT, 10_000_000)).unwrap()
}

fn validator<'a>(provider: &'a FrostEd25519Provider, ledger: &'a dyn OneTimeStateLedger, source: &'a dyn ReservationSource, registry: &'a Registry) -> LocalValidator<'a> {
    LocalValidator {
        participant: provider.participant().clone(),
        validator: CosignValidator::new(provider, &SolanaAdapter, ledger, source, Epoch(1)),
        ctx: registry.ctx(),
    }
}

fn request<'a>(candidate: &'a Candidate, session: &str, operation: &str, net: &Net) -> SessionRequest<'a> {
    SessionRequest {
        session_id: SigningSessionId::unchecked(session),
        wallet: root(),
        operation: op(operation),
        candidate,
        participants: vec![net.vs[0].participant().clone(), net.vs[1].participant().clone(), net.user.participant().clone()],
    }
}

/// The Ed25519 signature in a signed one-signer Solana transaction must
/// verify over the unsigned message under the wallet address.
fn assert_signed_by_wallet(signed: &[u8], message: &[u8], wallet: &[u8]) {
    assert_eq!(signed[0], 1, "one signature");
    assert_eq!(&signed[65..], message, "the signed message is the candidate's");
    let key = ed25519_dalek::VerifyingKey::from_bytes(wallet.try_into().unwrap()).unwrap();
    let sig = ed25519_dalek::Signature::from_slice(&signed[1..65]).unwrap();
    key.verify_strict(message, &sig).expect("the wallet address key signed the transaction");
}

#[test]
fn each_field_that_differs_from_the_reservation_is_refused_before_the_ledger() {
    let net = net();
    let r = &net.registry;
    let c = candidate(r);
    let good = reservation(root(), "op-1", r, slot(r), FEE);

    type Change = fn(&mut FinalizedReservation);
    let changes: Vec<(&str, Change, CosignAbort)> = vec![
        ("wallet", |x| x.expectation.wallet = RootId::from_canonical_address("someone-else").unwrap(), CosignAbort::Differs(Field::Wallet)),
        ("operation", |x| x.expectation.operation = op("op-2"), CosignAbort::Differs(Field::Operation)),
        (
            "network",
            |x| {
                x.expectation.network = NetworkId::unchecked("solana-mainnet");
                x.expectation.nonce_slot.network = NetworkId::unchecked("solana-mainnet");
            },
            CosignAbort::Differs(Field::Network),
        ),
        (
            "asset",
            |x| x.expectation.asset = AssetKind::SplToken { mint: Bytes(vec![0xc0; 32]), token_program: Bytes(vec![6; 32]) },
            CosignAbort::Differs(Field::Asset),
        ),
        ("recipient", |x| x.expectation.target = CosignTarget::Recipient(Bytes(vec![0x5b; 32])), CosignAbort::Differs(Field::Target)),
        (
            "program",
            |x| x.expectation.target = CosignTarget::Program { program: Bytes(vec![0x5a; 32]), calldata_hash: Hash32([0; 32]) },
            CosignAbort::Differs(Field::Target),
        ),
        ("amount", |x| x.expectation.amount = Amount(AMOUNT - 1), CosignAbort::Differs(Field::Amount)),
        ("fee ceiling", |x| x.expectation.fee_ceiling = Amount(FEE - 1), CosignAbort::Differs(Field::FeeCeiling)),
        ("nonce slot", |x| x.expectation.nonce_slot.account.push('x'), CosignAbort::Differs(Field::NonceSlot)),
        (
            "not durable",
            |x| x.expectation.reservation_height = HEIGHTS.durable + 1,
            CosignAbort::NotFinal { reservation_height: HEIGHTS.durable + 1, durable_height: HEIGHTS.durable },
        ),
        (
            "expired",
            |x| x.expectation.expiry_height = HEIGHTS.head,
            CosignAbort::Expired { expiry_height: HEIGHTS.head, head_height: HEIGHTS.head },
        ),
    ];
    for (name, change, expected) in changes {
        let mut bad = good.clone();
        change(&mut bad);
        // Validator side: its own source holds the differing record.
        let ledger = CountingLedger::default();
        let source = Always(bad.clone());
        let v = validator(&net.vs[0], &ledger, &source, r);
        let abort = v.open(&request(&c, &format!("s-{name}"), "op-1", &net)).unwrap_err();
        assert_eq!(abort, expected, "{name}");
        assert!(abort.before_ledger(), "{name}");
        assert_eq!(ledger.writes(), 0, "{name}: the validator wrote nothing");

        // User side: the driver refuses before any validator or its own ledger.
        let user_ledger = CountingLedger::default();
        let validator_ledger = CountingLedger::default();
        let source = Always(good.clone());
        let links = [validator(&net.vs[0], &validator_ledger, &source, r), validator(&net.vs[1], &validator_ledger, &source, r)];
        let links: Vec<&dyn ValidatorLink> = links.iter().map(|l| l as &dyn ValidatorLink).collect();
        let driver = CosignDriver { user: &FrostUser(&net.user), ledger: &user_ledger, adapter: &SolanaAdapter, threshold: 2 };
        let refused = driver.sign(&format!("u-{name}"), &c, &r.ctx(), &bad, &links).unwrap_err();
        assert_eq!(refused.aborts, vec![AbortEvidence { session_id: None, party: net.user.participant().clone(), abort: expected.clone() }], "{name}");
        assert_eq!((user_ledger.writes(), validator_ledger.writes()), (0, 0), "{name}: nothing was written");
    }

    // No reservation at all.
    let ledger = CountingLedger::default();
    let empty = Reservations::default();
    let v = validator(&net.vs[0], &ledger, &empty, r);
    assert_eq!(v.open(&request(&c, "s-none", "op-1", &net)).unwrap_err(), CosignAbort::NoReservation);
    assert_eq!(ledger.writes(), 0);

    // The boundaries themselves are accepted: a fee exactly at the ceiling,
    // a reservation exactly at the durable height, and a head one below expiry.
    let mut edge = good.clone();
    edge.expectation.reservation_height = HEIGHTS.durable;
    edge.expectation.expiry_height = HEIGHTS.head + 1;
    let source = Always(edge);
    let v = validator(&net.vs[0], &ledger, &source, r);
    assert!(matches!(v.open(&request(&c, "s-edge", "op-1", &net)), Ok(ProtocolStep::Send(_))));
}

#[test]
fn two_of_three_validators_and_the_user_sign_a_solana_transfer() {
    let net = net();
    let r = &net.registry;
    let c = candidate(r);
    let reserved = reservation(root(), "op-1", r, slot(r), FEE);
    let source = Reservations::of(&[&reserved]);
    let ledgers: Vec<InMemoryLedger> = (0..3).map(|_| InMemoryLedger::new()).collect();
    let down = Offline(net.vs[0].participant().clone());
    let v2 = validator(&net.vs[1], &ledgers[1], &source, r);
    let v3 = validator(&net.vs[2], &ledgers[2], &source, r);
    let user_ledger = InMemoryLedger::new();
    let driver = CosignDriver { user: &FrostUser(&net.user), ledger: &user_ledger, adapter: &SolanaAdapter, threshold: 2 };

    let signed = driver.sign("sol-op-1", &c, &r.ctx(), &reserved, &[&down, &v2, &v3]).unwrap();

    assert_eq!(signed.validators, vec![net.vs[1].participant().clone(), net.vs[2].participant().clone()], "retried without the offline validator");
    assert_eq!(signed.aborts.len(), 1);
    assert_eq!(signed.aborts[0].party, *net.vs[0].participant());
    assert_signed_by_wallet(signed.transaction.signed_bytes.as_slice(), c.native_unsigned_bytes.as_slice(), r.wallet.address.as_slice());
    // Every signer bound the slot to this operation: another operation there is refused.
    for ledger in [&ledgers[1], &ledgers[2], &user_ledger] {
        assert_eq!(ledger.claim_native_nonce(&slot(r), &op("op-2")).unwrap_err().code, ErrorCode::ResourceConflict);
    }
}

#[test]
fn a_crash_after_the_claim_does_not_bring_the_record_back() {
    let net = net();
    let r = &net.registry;
    let c = candidate(r);
    let reserved = reservation(root(), "op-1", r, slot(r), FEE);
    let other = reservation(root(), "op-2", r, slot(r), FEE);
    let source = Reservations::of(&[&reserved, &other]);
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("v1.ledger");
    std::fs::create_dir(dir.path().join("witness")).unwrap();
    let mark = || -> Arc<dyn oic_one_time_state_ledger::ExternalHighWater> { Arc::new(FileHighWater::new(dir.path().join("witness/v1.hwm"))) };

    let before = {
        let ledger = FileLedger::open_fenced(&log, mark()).unwrap();
        let backup = std::fs::read(&log).unwrap_or_default();
        // v1 opens op-1: the claim is written, then v1 stops before any share leaves.
        let v1 = validator(&net.vs[0], &ledger, &source, r);
        assert!(matches!(v1.open(&request(&c, "crash-1", "op-1", &net)), Ok(ProtocolStep::Send(_))));
        backup
    };

    // Restarted from its own disk, v1 still holds the claim.
    let ledger = FileLedger::open_fenced(&log, mark()).unwrap();
    let provider = &net.vs[0];
    let v1 = validator(provider, &ledger, &source, r);
    let c2 = candidate_for(r, "op-2");
    match v1.open(&request(&c2, "crash-2", "op-2", &net)) {
        Err(CosignAbort::SlotClaimed(e)) => assert_eq!(e.code, ErrorCode::ResourceConflict),
        other => panic!("op-2 at op-1's slot must be refused, got {other:?}"),
    }
    // The same operation is still welcome: the user retries and signs with v1.
    let v2_ledger = InMemoryLedger::new();
    let v2 = validator(&net.vs[1], &v2_ledger, &source, r);
    let user_ledger = InMemoryLedger::new();
    let driver = CosignDriver { user: &FrostUser(&net.user), ledger: &user_ledger, adapter: &SolanaAdapter, threshold: 2 };
    let signed = driver.sign("sol-retry", &c, &r.ctx(), &reserved, &[&v1, &v2]).unwrap();
    assert_signed_by_wallet(signed.transaction.signed_bytes.as_slice(), c.native_unsigned_bytes.as_slice(), r.wallet.address.as_slice());
    drop(v1);
    drop(ledger);

    // Restoring the ledger from before the claim does not bring the slot
    // back: the fenced ledger refuses to open behind its high-water mark.
    std::fs::write(&log, before).unwrap();
    let err = FileLedger::open_fenced(&log, mark()).err().expect("a rolled-back ledger must not open");
    assert_eq!(err.code, ErrorCode::RecoveryRequired);
}

/// Opens its session but never sends a message.
struct Silent<'a>(LocalValidator<'a>);

impl ValidatorLink for Silent<'_> {
    fn participant(&self) -> &ParticipantId {
        self.0.participant()
    }
    fn open(&self, request: &SessionRequest<'_>) -> Result<ProtocolStep, CosignAbort> {
        self.0.open(request).map(|_| ProtocolStep::Waiting)
    }
    fn advance(&self, _session_id: &SigningSessionId, _message: &PeerMessage) -> Result<ProtocolStep, CosignAbort> {
        Ok(ProtocolStep::Waiting)
    }
    fn abort(&self, session_id: &SigningSessionId) {
        self.0.abort(session_id)
    }
}

/// Fails in round 2 and names a party outside the session as the culprit.
struct Framer<'a>(LocalValidator<'a>);

impl ValidatorLink for Framer<'_> {
    fn participant(&self) -> &ParticipantId {
        self.0.participant()
    }
    fn open(&self, request: &SessionRequest<'_>) -> Result<ProtocolStep, CosignAbort> {
        self.0.open(request)
    }
    fn advance(&self, session_id: &SigningSessionId, message: &PeerMessage) -> Result<ProtocolStep, CosignAbort> {
        if message.round == 2 {
            return Err(CosignAbort::Session(OicError::misbehaving(vec![pid("ghost")], "blames someone else")));
        }
        self.0.advance(session_id, message)
    }
    fn abort(&self, session_id: &SigningSessionId) {
        self.0.abort(session_id)
    }
}

#[test]
fn a_validator_that_fails_mid_session_is_left_out_of_the_retry() {
    let net = net();
    let r = &net.registry;
    let c = candidate(r);
    let reserved = reservation(root(), "op-1", r, slot(r), FEE);
    let source = Reservations::of(&[&reserved]);

    for (name, misbehaves) in [("silent", true), ("framer", false)] {
        let ledgers: Vec<InMemoryLedger> = (0..3).map(|_| InMemoryLedger::new()).collect();
        let v1 = validator(&net.vs[0], &ledgers[0], &source, r);
        let bad: Box<dyn ValidatorLink> = if misbehaves { Box::new(Silent(v1)) } else { Box::new(Framer(v1)) };
        let v2 = validator(&net.vs[1], &ledgers[1], &source, r);
        let v3 = validator(&net.vs[2], &ledgers[2], &source, r);
        let user_ledger = InMemoryLedger::new();
        let driver = CosignDriver { user: &FrostUser(&net.user), ledger: &user_ledger, adapter: &SolanaAdapter, threshold: 2 };

        let signed = driver.sign(&format!("sol-{name}"), &c, &r.ctx(), &reserved, &[bad.as_ref(), &v2, &v3]).unwrap();

        assert_eq!(signed.validators, vec![net.vs[1].participant().clone(), net.vs[2].participant().clone()], "{name}");
        let blamed: Vec<&ParticipantId> = signed.aborts.iter().map(|a| &a.party).collect();
        assert_eq!(blamed, vec![net.vs[0].participant()], "{name}: only the misbehaving validator is blamed");
        assert_signed_by_wallet(signed.transaction.signed_bytes.as_slice(), c.native_unsigned_bytes.as_slice(), r.wallet.address.as_slice());
        // v2's session of the failed first attempt was aborted, not left open.
        let first = SigningSessionId::unchecked(format!("sol-{name}/1"));
        let poke = PeerMessage {
            session_id: first.clone(),
            key_id: KeyId::unchecked(NET),
            key_epoch: Epoch(1),
            from: net.vs[2].participant().clone(),
            from_generation: Epoch(1),
            to: None,
            round: 1,
            sequence: 9,
            protocol_version: oic_crypto_provider_frost_ed25519::user_share::USER_PROTOCOL_VERSION.into(),
            payload: Bytes(vec![]),
        };
        assert!(matches!(net.vs[1].advance_protocol(&first, &poke, &ledgers[1]), Ok(ProtocolStep::Aborted(_))), "{name}");
    }
}

/// The first two lookups (the opens) see the head before expiry; every
/// later one sees it at expiry.
struct Ticking(FinalizedReservation, std::sync::atomic::AtomicUsize);

impl ReservationSource for Ticking {
    fn finalized(&self, _wallet: &RootId, _operation: &OperationFamilyId) -> OicResult<Option<FinalizedReservation>> {
        let mut r = self.0.clone();
        if self.1.fetch_add(1, std::sync::atomic::Ordering::SeqCst) >= 2 {
            r.heights.head = r.expectation.expiry_height;
        }
        Ok(Some(r))
    }
}

#[test]
fn a_session_opened_before_expiry_releases_no_share_after_it() {
    let net = net();
    let r = &net.registry;
    let c = candidate(r);
    let reserved = reservation(root(), "op-1", r, slot(r), FEE);
    let source = Ticking(reserved.clone(), Default::default());
    let ledgers: Vec<InMemoryLedger> = (0..2).map(|_| InMemoryLedger::new()).collect();
    let v1 = validator(&net.vs[0], &ledgers[0], &source, r);
    let v2 = validator(&net.vs[1], &ledgers[1], &source, r);
    let user_ledger = InMemoryLedger::new();
    let driver = CosignDriver { user: &FrostUser(&net.user), ledger: &user_ledger, adapter: &SolanaAdapter, threshold: 2 };

    let refused = driver.sign("sol-late", &c, &r.ctx(), &reserved, &[&v1, &v2]).unwrap_err();

    assert!(!refused.aborts.is_empty());
    for a in &refused.aborts {
        assert_eq!(a.abort, CosignAbort::Expired { expiry_height: EXPIRY, head_height: EXPIRY }, "{a:?}");
    }
}
