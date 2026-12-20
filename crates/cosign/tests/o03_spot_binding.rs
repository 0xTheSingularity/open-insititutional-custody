//! O03.02 (0xTheSingularity/uvm#2448): a validator binds each share to one
//! finalized spot reservation and one immutable candidate. Not audited;
//! never use with real funds.
//!
//! EVM fixtures over 2-of-3 cggmp24, as in `evm_cggmp24.rs`: one commitment
//! changed at a time must fail before the nonce claim (no session, ledger
//! sequence unchanged), and an executor epoch change during a round must
//! end the session with the claim retained across a ledger restart.
//!
//! Verify: `cargo test --locked -p oic-cosign --test o03_spot_binding`

mod common;

use common::*;
use k256::elliptic_curve::sec1::ToEncodedPoint;
use oic_adapter_api::{ChainAdapter, ChainProfile};
use oic_adapter_evm::evidence::*;
use oic_adapter_evm::{network_binding, transfer_call, EvmAdapter, EvmFeeModel, VERSION_TYPE2};
use oic_cosign::release0::candidate_digest;
use oic_cosign::spot::*;
use oic_cosign::*;
use oic_crypto_provider::*;
use oic_crypto_provider_cggmp24_secp256k1::user_share::{run_user_aux, Cggmp24UserSigner, UserShareKey};
use oic_crypto_provider_cggmp24_secp256k1::{run_dkg, Cggmp24Secp256k1Provider, Primes};
use oic_domain_types::*;
use oic_one_time_state_ledger::FileLedger;
use rand::rngs::StdRng;
use rand::SeedableRng;
use sha3::{Digest, Keccak256};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

const EVM: SchemeId = SchemeId::EcdsaSecp256k1Keccak256Prehashed;
const NET: &str = "key-evm-net";
const NETWORK: &str = "evm-11155111";
const W: &str = "0x8ba1f109551bd432803012645ac136ddd64dba72";
const CHAIN_ID: u64 = 11_155_111;
const NONCE: u64 = 5;
const FEE_CEILING: u128 = 10u128.pow(16);
const DEST: [u8; 20] = [0xde; 20];
const EPOCH: u64 = 3;

fn root() -> RootId {
    RootId::from_canonical_address(W).unwrap()
}

fn identity_seed(name: &str) -> [u8; 32] {
    let mut seed = [0x40; 32];
    seed[..name.len()].copy_from_slice(name.as_bytes());
    seed
}

fn identity_public(name: &str) -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(&identity_seed(name)).verifying_key().to_bytes()
}

struct Enrolled {
    v1: Cggmp24Secp256k1Provider,
    key: KeyDescriptor,
}

/// The same 2-of-3 network key and user registration as `evm_cggmp24.rs`;
/// only validator v1 is needed here.
fn enrolled() -> Enrolled {
    let names = ["v1", "v2", "v3"];
    let mut vs: Vec<Cggmp24Secp256k1Provider> = names
        .iter()
        .enumerate()
        .map(|(i, n)| {
            let p = Cggmp24Secp256k1Provider::for_scheme(EVM, pid(n), [0x61 + i as u8; 32], Box::new(StdRng::seed_from_u64(50 + i as u64))).unwrap();
            p.set_identity_key(identity_seed(n));
            p
        })
        .collect();
    let refs: Vec<&Cggmp24Secp256k1Provider> = vs.iter().collect();
    let primes: Vec<Primes> = serde_json::from_str(include_str!("../../crypto-provider-cggmp24-secp256k1/tests/fixtures/primes-128.json")).unwrap();
    let dkg = run_dkg(
        &refs,
        &KeygenCeremony {
            key_id: KeyId::unchecked(NET),
            key_epoch: Epoch(1),
            institution_id: InstitutionId::unchecked("inst"),
            environment_id: EnvironmentId::unchecked("dev"),
            participants: names.iter().map(|n| pid(n)).collect(),
            threshold: 2,
            networks: vec![NetworkId::unchecked(NETWORK)],
            recovery_profile: "dkg".into(),
        },
        primes.clone(),
    )
    .unwrap();
    let share = UserShareKey::derive(EVM, &root(), &ShareSecret::from_prf_output([9; 32])).unwrap();
    let registration = share.register(&root(), &mut StdRng::seed_from_u64(7)).unwrap();
    let views: Vec<_> = vs.iter().map(|v| v.register_user(&KeyId::unchecked(NET), &registration).unwrap()).collect();
    let user = Cggmp24UserSigner::new(share, views[0].clone(), Box::new(StdRng::seed_from_u64(8))).unwrap();
    user.set_identity_key(identity_seed("user"));
    for v in &vs {
        for n in names.iter().filter(|n| **n != v.participant().as_str()) {
            v.set_peer_identity(&pid(n), identity_public(n)).unwrap();
        }
        v.set_peer_identity(user.participant(), identity_public("user")).unwrap();
    }
    let mut user_primes: Vec<Primes> = serde_json::from_str(include_str!("../../crypto-provider-cggmp24-secp256k1/tests/fixtures/primes-user-128.json")).unwrap();
    run_user_aux(&refs, &user, 1, primes, user_primes.swap_remove(0)).unwrap();
    let key = user_key_descriptor(&dkg.descriptor, &UserKeyId::new(root(), EVM), views[0].address_public_key()).unwrap();
    Enrolled { v1: vs.swap_remove(0), key }
}

fn evm_address(key: &[u8]) -> [u8; 20] {
    let pk = k256::PublicKey::from_sec1_bytes(key).unwrap();
    Keccak256::digest(&pk.to_encoded_point(false).as_bytes()[1..])[12..].try_into().unwrap()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn registry(key: &KeyDescriptor) -> Registry {
    let profile = ChainProfile {
        evidence_sources: Vec::new(),
        chain_profile_id: ChainProfileId::unchecked("evm-sepolia-v1"),
        adapter_id: AdapterId::unchecked("evm"),
        network_id: NetworkId::unchecked(NETWORK),
        network_binding: network_binding(CHAIN_ID, [0x25; 32], EvmFeeModel::L1).unwrap(),
        display_name: "Sepolia".into(),
        accepted_versions: vec![VERSION_TYPE2.into()],
        finality_commitment: "finalized".into(),
        finality_depth: 2,
        max_evidence_age_seconds: 120,
        accepted_trust_levels: vec![EvidenceTrustLevel::DevelopmentSimulator],
    };
    let sender = evm_address(key.public_key.bytes.as_slice());
    let mut items = BTreeMap::new();
    items.insert(nonce_key(&sender), Bytes(NONCE.to_be_bytes().to_vec()));
    items.insert(KEY_BASE_FEE.to_string(), Bytes(10_000_000_000u128.to_be_bytes().to_vec()));
    items.insert(KEY_PRIORITY_FEE.to_string(), Bytes(1_000_000_000u128.to_be_bytes().to_vec()));
    items.insert(KEY_CHAIN_ID.to_string(), Bytes(CHAIN_ID.to_be_bytes().to_vec()));
    items.insert(KEY_GENESIS_HASH.to_string(), Bytes(vec![0x25; 32]));
    items.insert(code_key(&sender), Bytes(EMPTY_CODE_HASH.to_vec()));
    let inventory = AllowanceInventory { owner: Bytes(sender.to_vec()), as_of_height: 1000, as_of_hash: Bytes(vec![7; 32]), entries: vec![] };
    items.insert(allowances_key(&sender), Bytes(oic_canonical_encoding::canonical_bytes(&inventory).unwrap()));
    let call = transfer_call(&AssetKind::Native, &DEST, AMOUNT).unwrap();
    let estimate = GasEstimate { from: Bytes(sender.to_vec()), to: Bytes(call.to.to_vec()), value: Amount(call.value), data: Bytes(call.data), gas: 54_166 };
    items.insert(KEY_GAS_ESTIMATE.to_string(), Bytes(oic_canonical_encoding::canonical_bytes(&estimate).unwrap()));
    Registry {
        wallet: wallet(&profile, key, sender.to_vec(), format!("0x{}", hex(&sender))),
        destination: destination(&profile, DEST.to_vec(), format!("0x{}", hex(&DEST))),
        evidence: evidence(&profile, items),
        asset: Asset {
            asset_id: AssetId::unchecked("sepolia-eth"),
            network_id: profile.network_id.clone(),
            asset: AssetKind::Native,
            decimals: 18,
            symbol: "ETH".into(),
            behavior: AssetBehaviorProfile::Standard,
        },
        profile,
        key: key.clone(),
    }
}

fn slot(registry: &Registry) -> NativeNonceSlot {
    NativeNonceSlot { network: NetworkId::unchecked(NETWORK), account: format!("0x{}", hex(registry.wallet.address.as_slice())), nonce: NONCE }
}

/// The validator's own view of spot bindings and the live executor epoch.
struct Bindings {
    reserved: Mutex<Option<SpotBinding>>,
    epoch: AtomicU64,
}

impl SpotBindingSource for Bindings {
    fn reserved(&self, _wallet: &RootId, _operation: &OperationFamilyId) -> OicResult<Option<SpotBinding>> {
        Ok(self.reserved.lock().unwrap().clone())
    }
    fn current_executor_epoch(&self) -> OicResult<u64> {
        Ok(self.epoch.load(Ordering::SeqCst))
    }
}

fn binding(candidate: &Candidate, funded: &[u8]) -> SpotBinding {
    SpotBinding {
        order_digest: Hash32([0x0d; 32]),
        mandate_digest: Hash32([0x3a; 32]),
        wallet_revision: 12,
        executor_epoch: EPOCH,
        funded_account: Bytes(funded.to_vec()),
        uth_manifest_digest: Hash32([0x4d; 32]),
        profile_digest: Hash32([0x9f; 32]),
        permitted_action: "UniswapV3ExactInputSingle".into(),
        candidate_digest: candidate_digest(candidate),
    }
}

fn request<'c>(session: &str, candidate: &'c Candidate) -> SessionRequest<'c> {
    SessionRequest {
        session_id: SigningSessionId::unchecked(session),
        wallet: root(),
        operation: op("op-a"),
        candidate,
        participants: vec![pid("v1"), pid("v2"), user_participant_id(&root())],
    }
}

#[test]
fn altered_commitments_fail_before_the_claim_and_an_epoch_change_ends_the_round() {
    let e = enrolled();
    let r = registry(&e.key);
    let candidate = EvmAdapter.build_candidate(&r.build_ctx("cand-1", 1, "op-a", AMOUNT, FEE_CEILING)).unwrap();
    let reserved = binding(&candidate, r.wallet.address.as_slice());
    // The binding compares O02's candidate digest (D96), which the EVM spot verifier computes too.
    assert_eq!(oic_adapter_evm::spot::CANDIDATE_DOMAIN, oic_cosign::release0::CANDIDATE_DOMAIN);
    assert_eq!(candidate_digest(&candidate), oic_adapter_evm::spot::candidate_digest(candidate.native_unsigned_bytes.as_slice()));
    assert_ne!(candidate_digest(&candidate), oic_canonical_encoding::sha256(candidate.native_unsigned_bytes.as_slice()));
    let source = Reservations::default();
    source.put(&reservation(root(), "op-a", &r, slot(&r), FEE_CEILING));
    let bindings = Bindings { reserved: Mutex::new(Some(reserved.clone())), epoch: AtomicU64::new(EPOCH) };
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("v1.ledger");
    let ledger = FileLedger::open(&path, None).unwrap();
    let start = ledger.sequence();
    let inner = CosignValidator::new(&e.v1, &EvmAdapter, &ledger, &source, Epoch(1));
    let spot = SpotCosignValidator::new(&inner, &bindings);

    // One commitment changed at a time: refused before the ledger.
    let mutations: Vec<(SpotField, SpotBinding)> = vec![
        (SpotField::Order, SpotBinding { order_digest: Hash32([0x0e; 32]), ..reserved.clone() }),
        (SpotField::Mandate, SpotBinding { mandate_digest: Hash32([0x3b; 32]), ..reserved.clone() }),
        (SpotField::WalletRevision, SpotBinding { wallet_revision: 13, ..reserved.clone() }),
        (SpotField::ExecutorEpoch, SpotBinding { executor_epoch: EPOCH + 1, ..reserved.clone() }),
        (SpotField::FundedAccount, SpotBinding { funded_account: Bytes(vec![0xf1; 20]), ..reserved.clone() }),
        (SpotField::UthManifest, SpotBinding { uth_manifest_digest: Hash32([0x4e; 32]), ..reserved.clone() }),
        (SpotField::Profile, SpotBinding { profile_digest: Hash32([0x9e; 32]), ..reserved.clone() }),
        (SpotField::Action, SpotBinding { permitted_action: "CctpV2DepositForBurn".into(), ..reserved.clone() }),
        (SpotField::Candidate, SpotBinding { candidate_digest: Hash32([0; 32]), ..reserved.clone() }),
    ];
    for (i, (field, presented)) in mutations.iter().enumerate() {
        let session = format!("refused-{i}");
        let abort = spot.open(&request(&session, &candidate), presented, &r.ctx()).unwrap_err();
        assert_eq!(abort, SpotAbort::Differs(*field));
        assert!(abort.before_ledger());
        assert_eq!(ledger.sequence(), start, "{field:?}: ledger sequence unchanged");
        // Zero new sessions: the id is unknown to the validator.
        let msg = dummy(&session);
        assert!(matches!(spot.advance(&SigningSessionId::unchecked(&session), &msg), Err(SpotAbort::Cosign(CosignAbort::Session(_)))));
    }
    // Other bytes presented under the reserved binding: the candidate digest differs.
    let other = EvmAdapter.build_fee_replacement(&r.build_ctx("cand-2", 2, "op-a", AMOUNT, FEE_CEILING), &candidate).unwrap();
    assert_eq!(spot.open(&request("other-bytes", &other), &reserved, &r.ctx()).unwrap_err(), SpotAbort::Differs(SpotField::Candidate));
    // A rotated executor epoch refuses the open too.
    bindings.epoch.store(EPOCH + 1, Ordering::SeqCst);
    assert_eq!(spot.open(&request("rotated", &candidate), &reserved, &r.ctx()).unwrap_err(), SpotAbort::Differs(SpotField::ExecutorEpoch));
    bindings.epoch.store(EPOCH, Ordering::SeqCst);
    // No binding at all.
    *bindings.reserved.lock().unwrap() = None;
    assert_eq!(spot.open(&request("unbound", &candidate), &reserved, &r.ctx()).unwrap_err(), SpotAbort::NoBinding);
    *bindings.reserved.lock().unwrap() = Some(reserved.clone());
    assert_eq!(ledger.sequence(), start, "no refusal wrote to the ledger");

    // The matching binding opens a session and claims the slot.
    let step = spot.open(&request("live", &candidate), &reserved, &r.ctx()).unwrap();
    assert!(matches!(step, ProtocolStep::Send(_) | ProtocolStep::Waiting), "{step:?}");
    let claimed = ledger.sequence();
    assert!(claimed > start);

    // The executor epoch changes during the round: the session ends.
    bindings.epoch.store(EPOCH + 1, Ordering::SeqCst);
    let abort = spot.advance(&SigningSessionId::unchecked("live"), &dummy("live")).unwrap_err();
    assert_eq!(abort, SpotAbort::Differs(SpotField::ExecutorEpoch));
    assert!(matches!(spot.advance(&SigningSessionId::unchecked("live"), &dummy("live")), Err(SpotAbort::Cosign(CosignAbort::Session(_)))), "session is gone");

    // The claim is retained, also after a restart: the slot stays op-a's.
    drop(spot);
    drop(inner);
    drop(ledger);
    let reopened = FileLedger::open(&path, Some(claimed)).unwrap();
    assert!(reopened.sequence() >= claimed);
    let err = reopened.claim_native_nonce(&slot(&r), &op("op-b")).unwrap_err();
    assert_eq!(err.code, ErrorCode::ResourceConflict, "the recovered ledger still holds the slot for op-a");
    reopened.claim_native_nonce(&slot(&r), &op("op-a")).expect("the same operation's claim is recognised");
}

fn dummy(session: &str) -> PeerMessage {
    PeerMessage {
        session_id: SigningSessionId::unchecked(session),
        key_id: KeyId::unchecked(NET),
        key_epoch: Epoch(1),
        from: pid("v2"),
        from_generation: Epoch(1),
        to: None,
        round: 1,
        sequence: 0,
        protocol_version: "test".into(),
        payload: Bytes(vec![]),
    }
}
