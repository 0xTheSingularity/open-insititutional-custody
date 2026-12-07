//! Scheme-independent super wallet pieces. Expected values are recomputed
//! here with `sha2` directly, not through the code under test.
//! Run: `cargo test -p oic-crypto-provider --test user_share`.

use oic_crypto_provider::*;
use oic_domain_types::*;
use sha2::{Digest, Sha256};

const ADDR: &str = "7EcDhSYGxXyscszYEp35KHN8vvw3svAuLKTzXwCFLtV";

fn root() -> RootId {
    RootId::from_canonical_address(ADDR).unwrap()
}

#[test]
fn root_id_and_prf_salt_match_an_independent_sha256() {
    let mut expected = Sha256::new();
    expected.update(b"SW/root/v1");
    expected.update(ADDR.as_bytes());
    let expected: [u8; 32] = expected.finalize().into();
    assert_eq!(root().as_bytes(), &expected);

    let mut salt = Sha256::new();
    salt.update(b"SW/prf/v1");
    salt.update(expected);
    let salt: [u8; 32] = salt.finalize().into();
    assert_eq!(prf_salt(&root()), salt);

    for bad in ["", "has space", "line\nbreak", &"x".repeat(129)] {
        assert_eq!(RootId::from_canonical_address(bad).unwrap_err().code, ErrorCode::InvalidRequest, "{bad:?}");
    }
}

#[test]
fn user_key_id_round_trips_and_rejects_foreign_strings() {
    for scheme in [SchemeId::Ed25519Pure, SchemeId::EcdsaSecp256k1Keccak256Prehashed, SchemeId::SchnorrBip340] {
        let k = UserKeyId::new(root(), scheme);
        let id = k.key_id();
        assert!(id.as_str().len() <= MAX_ID_LEN);
        assert!(KeyId::new(id.as_str()).is_some(), "key id must be a valid KeyId");
        assert_eq!(UserKeyId::parse(&id).unwrap(), k);
    }
    let hex = root().to_hex();
    for bad in [
        "frost-key-1".to_string(),
        format!("sw-user-key/ed25519_pure/{}", &hex[..63]),
        format!("sw-user-key/ed25519_pure/{}", hex.to_uppercase()),
        format!("sw-user-key/unknown/{hex}"),
    ] {
        assert!(UserKeyId::parse(&KeyId::unchecked(bad.clone())).is_err(), "{bad}");
    }
    // Different schemes give different key ids for the same root.
    assert_ne!(UserKeyId::new(root(), SchemeId::Ed25519Pure).key_id(), UserKeyId::new(root(), SchemeId::SchnorrBip340).key_id());
}

#[test]
fn nonce_slots_differ_by_chain_account_and_nonce() {
    let base = NativeNonceSlot { network: NetworkId::unchecked("solana-devnet"), account: "acct".into(), nonce: 5 };
    let mut other_chain = base.clone();
    other_chain.network = NetworkId::unchecked("solana-mainnet");
    let mut other_account = base.clone();
    other_account.account = "acct2".into();
    let mut other_nonce = base.clone();
    other_nonce.nonce = 6;
    let ids = [&base, &other_chain, &other_account, &other_nonce].map(|s| s.slot_id());
    for i in 0..ids.len() {
        for j in i + 1..ids.len() {
            assert_ne!(ids[i], ids[j]);
        }
    }
    // Length prefixing: moving bytes between network and account changes the id.
    let a = NativeNonceSlot { network: NetworkId::unchecked("ab"), account: "c".into(), nonce: 1 };
    let b = NativeNonceSlot { network: NetworkId::unchecked("a"), account: "bc".into(), nonce: 1 };
    assert_ne!(a.slot_id(), b.slot_id());
}

#[test]
fn nonce_slot_from_resources_keeps_solana_blockhash_and_nonce_value_apart() {
    let net = NetworkId::unchecked("solana-devnet");
    let payer = Bytes(vec![1; 32]);
    let hash = |b: u8| Bytes(vec![b; 32]);
    let blockhash = |h: Bytes| NativeResource::SolanaBlockhash { network_id: net.clone(), fee_payer: payer.clone(), blockhash: h };
    let a = NativeNonceSlot::from_resources(&[blockhash(hash(2))]).unwrap();
    // Blockhash slots join the base58 fee payer and blockhash with '@'.
    let b58 = |b: &Bytes| bs58::encode(b.as_slice()).into_string();
    assert_eq!(a.account, format!("{}@{}", b58(&payer), b58(&hash(2))));
    assert_eq!((a.network.clone(), a.nonce), (net.clone(), 0));
    // A new blockhash is a new slot; a durable nonce with the same bytes is another slot.
    assert_ne!(a.slot_id(), NativeNonceSlot::from_resources(&[blockhash(hash(3))]).unwrap().slot_id());
    let durable = NativeResource::SolanaDurableNonce { network_id: net.clone(), nonce_account: payer.clone(), nonce_value: hash(2) };
    let d = NativeNonceSlot::from_resources(&[durable]).unwrap();
    assert_eq!(d.account, format!("{}/{}", b58(&payer), b58(&hash(2))));
    assert_ne!(d.slot_id(), a.slot_id());
    let xrpl = NativeResource::XrplSequence { network_id: NetworkId::unchecked("xrpl"), account: Bytes(vec![0xab; 20]), sequence: 7 };
    let x = NativeNonceSlot::from_resources(&[xrpl]).unwrap();
    assert_eq!((x.account.as_str(), x.nonce), ("abababababababababababababababababababab", 7));
    // Zero or several resources: a user session cannot name one slot.
    assert_eq!(NativeNonceSlot::from_resources(&[]).unwrap_err().code, ErrorCode::UnsupportedCapability);
    assert_eq!(NativeNonceSlot::from_resources(&[blockhash(hash(2)), blockhash(hash(3))]).unwrap_err().code, ErrorCode::UnsupportedCapability);
}

#[test]
fn user_key_descriptor_names_the_network_key_and_keeps_its_committee() {
    let network = KeyDescriptor {
        key_id: KeyId::unchecked("key-sol"),
        key_epoch: Epoch(3),
        scheme: SchemeId::Ed25519Pure,
        public_key: PublicKey { scheme: SchemeId::Ed25519Pure, bytes: Bytes(vec![1; 32]) },
        backend_id: "frost-ed25519".into(),
        backend_commit: "pin".into(),
        participants: vec![ParticipantId::unchecked("p1"), ParticipantId::unchecked("p2")],
        threshold: 2,
        institution_id: InstitutionId::unchecked("inst"),
        environment_id: EnvironmentId::unchecked("dev"),
        networks: vec![NetworkId::unchecked("solana-devnet")],
        recovery_profile: "dkg".into(),
    };
    let user = UserKeyId::new(root(), SchemeId::Ed25519Pure);
    let x_u = PublicKey { scheme: SchemeId::Ed25519Pure, bytes: Bytes(vec![9; 32]) };
    let d = user_key_descriptor(&network, &user, x_u.clone()).unwrap();
    assert_eq!(d.key_id, user.key_id());
    assert_eq!(d.public_key, x_u);
    assert_eq!((d.key_epoch, &d.participants, d.threshold), (Epoch(3), &network.participants, 2));
    assert_eq!(d.recovery_profile, "sw-user-share/v1;network-key=key-sol");
    assert_eq!(user_key_network(&d), Some(network.key_id.clone()));
    // The network key itself is not a user key; a foreign scheme is refused.
    assert_eq!(user_key_network(&network), None);
    let ecdsa = UserKeyId::new(root(), SchemeId::EcdsaSecp256k1Keccak256Prehashed);
    assert_eq!(user_key_descriptor(&network, &ecdsa, x_u).unwrap_err().code, ErrorCode::ScopeMismatch);
}

#[test]
fn user_party_participant_is_marked_and_bound_to_the_root() {
    let slot = NativeNonceSlot { network: NetworkId::unchecked("solana-devnet"), account: "a".into(), nonce: 0 };
    let party = UserParty::new(UserKeyId::new(root(), SchemeId::Ed25519Pure), slot, OperationFamilyId::unchecked("op-1"));
    assert_eq!(party.participant.as_str(), format!("sw-user:{}", root().to_hex()));
    assert!(is_user_participant(&party.participant));
    assert!(!is_user_participant(&ParticipantId::unchecked("validator-1")));
}

#[test]
fn wallet_share_secret_refuses_differing_or_empty_signatures() {
    assert_eq!(ShareSecret::from_wallet_signatures(b"same", b"same").unwrap().as_bytes(), b"same");
    assert_eq!(ShareSecret::from_wallet_signatures(b"one", b"two").unwrap_err().code, ErrorCode::InvalidRequest);
    assert_eq!(ShareSecret::from_wallet_signatures(b"", b"").unwrap_err().code, ErrorCode::InvalidRequest);
    let prf = ShareSecret::from_prf_output([3; 32]);
    assert_eq!(prf.as_bytes(), &[3; 32]);
    assert_eq!(format!("{prf:?}"), "ShareSecret([REDACTED])");
}

#[test]
fn enrollment_message_is_deterministic_eip4361_and_refuses_injection() {
    let m = enrollment_message("wallet.singularity.example", "https://wallet.singularity.example", "Solana", ADDR, "devnet").unwrap();
    assert_eq!(m, enrollment_message("wallet.singularity.example", "https://wallet.singularity.example", "Solana", ADDR, "devnet").unwrap());
    let lines: Vec<&str> = m.lines().collect();
    assert_eq!(lines[0], "wallet.singularity.example wants you to sign in with your Solana account:");
    assert_eq!(lines[1], ADDR);
    assert!(lines[3].contains("SW/enroll/v1") && lines[3].contains("WARNING"));
    assert_eq!(lines[5], "URI: https://wallet.singularity.example");
    assert_eq!(lines[6], "Version: 1");
    assert_eq!(lines[7], "Chain ID: devnet");
    assert_eq!(lines[8], format!("Nonce: {}", &root().to_hex()[..16]));
    assert_eq!(lines[9], "Issued At: 2026-01-01T00:00:00Z");
    assert!(enrollment_message("evil\nURI: x", "u", "Solana", ADDR, "1").is_err());
    assert!(enrollment_message("d", "u", "Bitcoin", ADDR, "1").is_err());
}

#[test]
fn approval_hash_binds_every_session_field() {
    let slot = NativeNonceSlot { network: NetworkId::unchecked("solana-devnet"), account: "a".into(), nonce: 0 };
    let party = UserParty::new(UserKeyId::new(root(), SchemeId::Ed25519Pure), slot.clone(), OperationFamilyId::unchecked("op-1"));
    let v = |s: &[&str]| s.iter().map(|x| ParticipantId::unchecked(*x)).collect::<Vec<_>>();
    let session = SigningSessionId::unchecked("s1");
    let net = KeyId::unchecked("net");
    let base = user_session_approval_hash(&session, &net, &party, b"msg", &v(&["a", "b"]));
    // Validator order does not matter; membership does.
    assert_eq!(base, user_session_approval_hash(&session, &net, &party, b"msg", &v(&["b", "a"])));
    assert_ne!(base, user_session_approval_hash(&session, &net, &party, b"msg", &v(&["a", "c"])));
    assert_ne!(base, user_session_approval_hash(&SigningSessionId::unchecked("s2"), &net, &party, b"msg", &v(&["a", "b"])));
    assert_ne!(base, user_session_approval_hash(&session, &KeyId::unchecked("net2"), &party, b"msg", &v(&["a", "b"])));
    assert_ne!(base, user_session_approval_hash(&session, &net, &party, b"msg2", &v(&["a", "b"])));
    let mut moved = party.clone();
    moved.nonce_slot.nonce = 1;
    assert_ne!(base, user_session_approval_hash(&session, &net, &moved, b"msg", &v(&["a", "b"])));
    let mut other_op = party.clone();
    other_op.operation = OperationFamilyId::unchecked("op-2");
    assert_ne!(base, user_session_approval_hash(&session, &net, &other_op, b"msg", &v(&["a", "b"])));
}

#[test]
fn recovery_factors_the_quorum_could_rebuild_are_refused() {
    let consent = EscrowConsent { holder: "Singularity Custody Ltd".into(), delay_seconds: 3 * 86_400 };
    assert!(check_recovery_factor(RecoveryFactor::SecondWallet, None).is_ok());
    assert!(check_recovery_factor(RecoveryFactor::PasskeyPrf, None).is_ok());
    // Never allowed, consent or not.
    for f in [RecoveryFactor::QuorumDecryptable, RecoveryFactor::FrostRepair] {
        assert_eq!(check_recovery_factor(f, None).unwrap_err().code, ErrorCode::PolicyDenied, "{f:?}");
        assert_eq!(check_recovery_factor(f, Some(&consent)).unwrap_err().code, ErrorCode::PolicyDenied, "{f:?}");
    }
    // Company escrow: refused without the user's opt-in, allowed with it.
    assert_eq!(check_recovery_factor(RecoveryFactor::CompanyEscrow, None).unwrap_err().code, ErrorCode::PolicyDenied);
    check_recovery_factor(RecoveryFactor::CompanyEscrow, Some(&consent)).unwrap();
    // The consent itself must name a holder and a delay of at least 24 hours.
    let short = EscrowConsent { delay_seconds: MIN_ESCROW_DELAY_SECONDS - 1, ..consent.clone() };
    assert_eq!(check_recovery_factor(RecoveryFactor::CompanyEscrow, Some(&short)).unwrap_err().code, ErrorCode::InvalidRequest);
    let minimum = EscrowConsent { delay_seconds: MIN_ESCROW_DELAY_SECONDS, ..consent.clone() };
    check_recovery_factor(RecoveryFactor::CompanyEscrow, Some(&minimum)).unwrap();
    for holder in ["", "line\nbreak"] {
        let bad = EscrowConsent { holder: holder.into(), ..consent.clone() };
        assert_eq!(bad.check().unwrap_err().code, ErrorCode::InvalidRequest, "{holder:?}");
    }
}

#[test]
fn default_trait_methods_refuse_user_parties() {
    struct NoNonces;
    impl OneTimeStateLedger for NoNonces {
        fn allocate(&self, _: &KeyId, _: Epoch, _: Epoch, _: &SigningSessionId) -> OicResult<OneTimeStateRecord> {
            Err(OicError::internal("unused"))
        }
        fn consume(&self, _: &str, _: Hash32) -> OicResult<()> {
            Err(OicError::internal("unused"))
        }
        fn get(&self, _: &str) -> OicResult<Option<OneTimeStateRecord>> {
            Ok(None)
        }
        fn tombstone_generations_before(&self, _: &KeyId, _: Epoch) -> OicResult<u64> {
            Ok(0)
        }
    }
    let slot = NativeNonceSlot { network: NetworkId::unchecked("n"), account: "a".into(), nonce: 0 };
    assert_eq!(NoNonces.claim_native_nonce(&slot, &OperationFamilyId::unchecked("op")).unwrap_err().code, ErrorCode::UnsupportedCapability);
}

fn lp(fields: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for f in fields {
        out.extend_from_slice(&(f.len() as u32).to_be_bytes());
        out.extend_from_slice(f);
    }
    out
}

#[test]
fn ac31_exit_authority_orders_the_primary_before_a_strictly_slower_backup() {
    // Owner-delegated defaults: W after 24 h, the backup after 7 days.
    assert_eq!(ExitAuthority::default(), ExitAuthority { primary_delay_seconds: 86_400, backup_delay_seconds: 604_800 });
    ExitAuthority::default().check().unwrap();
    ExitAuthority { primary_delay_seconds: 0, backup_delay_seconds: 1 }.check().unwrap();
    for (p, b) in [(0, 0), (86_400, 86_400), (86_401, 86_400), (u64::MAX, u64::MAX)] {
        let exit = ExitAuthority { primary_delay_seconds: p, backup_delay_seconds: b };
        assert_eq!(exit.check().unwrap_err().code, ErrorCode::InvalidRequest, "{p} / {b}");
    }
    // Only user-held factors are backups; the name each statement binds is stable.
    assert_eq!(RecoveryFactor::SecondWallet.as_str(), "second_wallet");
    assert_eq!(RecoveryFactor::PasskeyPrf.as_str(), "passkey_prf");
    assert_eq!(RECOVER_CONTEXT, "SW/recover/v1");
}

/// No ETO acceptance criterion was assigned to agent capability lowering;
/// this test is named by behavior.
#[test]
fn agent_capability_can_only_be_lowered_and_each_change_binds_the_current_cap() {
    let n = |s: &str| NetworkId::unchecked(s);
    let cap = AgentCapability { networks: vec![n("dev"), n("main")], max_sessions: 5 };
    for ok in [
        AgentCapability { networks: vec![n("dev")], max_sessions: 5 },
        AgentCapability { networks: vec![n("dev"), n("main")], max_sessions: 4 },
        AgentCapability { networks: vec![n("main"), n("dev")], max_sessions: 0 },
        AgentCapability { networks: vec![], max_sessions: 5 },
    ] {
        cap.check_lowering(&ok).unwrap();
    }
    for wider in [
        AgentCapability { networks: vec![n("dev"), n("main")], max_sessions: 6 },
        AgentCapability { networks: vec![n("dev"), n("other")], max_sessions: 5 },
        AgentCapability { networks: vec![n("other")], max_sessions: 1 },
    ] {
        assert_eq!(cap.check_lowering(&wider).unwrap_err().code, ErrorCode::PolicyDenied, "{wider:?}");
    }
    for same in [
        AgentCapability { networks: vec![n("main"), n("dev")], max_sessions: 5 },
        AgentCapability { networks: vec![n("dev"), n("main"), n("dev")], max_sessions: 5 },
    ] {
        assert_eq!(cap.check_lowering(&same).unwrap_err().code, ErrorCode::InvalidRequest, "{same:?}");
    }

    // Statement: independent encoding, and every field changes it.
    let lower = AgentCapability { networks: vec![n("dev")], max_sessions: 1 };
    let revoke = AgentCapabilityChange::Revoke.statement(&root(), &[1; 32], &cap);
    assert_eq!(revoke, lp(&[b"SW/agent-capability-change/v1", root().as_bytes(), &[1; 32], &cap.statement(&root()), b"revoke", b""]));
    let base = AgentCapabilityChange::Lower(lower.clone()).statement(&root(), &[1; 32], &cap);
    assert_eq!(base, lp(&[b"SW/agent-capability-change/v1", root().as_bytes(), &[1; 32], &cap.statement(&root()), b"lower", &lower.statement(&root())]));
    let other_root = RootId::from_canonical_address("other-wallet").unwrap();
    for other in [
        revoke,
        AgentCapabilityChange::Lower(AgentCapability { max_sessions: 2, ..lower.clone() }).statement(&root(), &[1; 32], &cap),
        AgentCapabilityChange::Lower(lower.clone()).statement(&root(), &[2; 32], &cap),
        AgentCapabilityChange::Lower(lower.clone()).statement(&root(), &[1; 32], &AgentCapability { max_sessions: 4, ..cap.clone() }),
        AgentCapabilityChange::Lower(lower.clone()).statement(&other_root, &[1; 32], &cap),
    ] {
        assert_ne!(base, other);
    }
}
