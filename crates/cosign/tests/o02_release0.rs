//! O02 (0xTheSingularity/uvm#2135): validator-executor signing for a
//! finalized, authenticated ETO reservation. Synthetic keys and values only;
//! not audited; never use with real funds.
//!
//! Heights reuse ETO's synthetic fixture: reservation 90, durable 100, head
//! 104, expiry 200; EVM chain 11155111, nonce 5, amount 1000000, fee
//! ceiling 10^16. Digests, roots, addresses and signatures are recomputed
//! here with `sha2`, `sha3` and `k256`, not with the code under test.
//!
//! Regenerate the archived fixture and transcripts with
//! `UPDATE_O02_FIXTURES=1 cargo test --locked -p oic-cosign --test o02_release0`.
//!
//! Verify: `cargo test --locked -p oic-cosign --test o02_release0`
mod common;

use common::*;
use k256::elliptic_curve::sec1::ToEncodedPoint;
use oic_adapter_api::{ChainAdapter, ChainProfile};
use oic_adapter_evm::evidence::*;
use oic_adapter_evm::{network_binding, transfer_call, EvmAdapter, EvmFeeModel, VERSION_TYPE2};
use oic_cosign::release0::*;
use oic_cosign::*;
use oic_crypto_provider::*;
use oic_crypto_provider_cggmp24_secp256k1::{run_dkg, Cggmp24Secp256k1Provider, Primes};
use oic_domain_types::*;
use oic_one_time_state_ledger::{FileLedger, InMemoryLedger};
use rand::rngs::StdRng;
use rand::SeedableRng;
use sha2::Sha256;
use sha3::{Digest, Keccak256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

const EVM: SchemeId = SchemeId::EcdsaSecp256k1Keccak256Prehashed;
const NETWORK: &str = "evm-11155111";
const CHAIN_ID: u64 = 11_155_111;
const NONCE: u64 = 5;
const FEE_CEILING: u128 = 10u128.pow(16);
const DEST: [u8; 20] = [0xde; 20];
const OWNER: &str = "0x8ba1f109551bd432803012645ac136ddd64dba72";
const CUT_HEIGHT: u64 = 100;
/// Fixed test-only secp256k1 secrets. They guard nothing.
const EXECUTOR_SECRET: [u8; 32] = [0x11; 32];
const ORDER_SECRET: [u8; 32] = [0x22; 32];
const OTHER_SECRET: [u8; 32] = [0x33; 32];

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/o02")
}

fn root() -> RootId {
    RootId::from_canonical_address(OWNER).unwrap()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn compressed(secret: [u8; 32]) -> Vec<u8> {
    k256::ecdsa::SigningKey::from_bytes(&secret.into()).unwrap().verifying_key().to_encoded_point(true).as_bytes().to_vec()
}

/// The EVM address of a compressed secp256k1 key, recomputed here.
fn evm_address(key: &[u8]) -> [u8; 20] {
    let pk = k256::PublicKey::from_sec1_bytes(key).unwrap();
    Keccak256::digest(&pk.to_encoded_point(false).as_bytes()[1..])[12..].try_into().unwrap()
}

/// `SHA256(u32be(len(domain)) || domain || bytes)`, with `sha2`.
fn independent_digest(domain: &str, bytes: &[u8]) -> Hash32 {
    let mut h = Sha256::new();
    h.update((domain.len() as u32).to_be_bytes());
    h.update(domain.as_bytes());
    h.update(bytes);
    Hash32(h.finalize().into())
}

/// An executor key descriptor over `public_key`, with validators v1..v3 at threshold 2.
fn executor_key(public_key: Vec<u8>, epoch: u64) -> KeyDescriptor {
    KeyDescriptor {
        key_id: KeyId::unchecked("key-evm-executor"),
        key_epoch: Epoch(epoch),
        scheme: EVM,
        public_key: PublicKey { scheme: EVM, bytes: Bytes(public_key) },
        backend_id: "cggmp24-secp256k1".into(),
        backend_commit: "test".into(),
        participants: vec![pid("v1"), pid("v2"), pid("v3")],
        threshold: 2,
        institution_id: InstitutionId::unchecked("inst"),
        environment_id: EnvironmentId::unchecked("dev"),
        networks: vec![NetworkId::unchecked(NETWORK)],
        recovery_profile: "dkg".into(),
    }
}

/// Chain evidence a builder and verifier see.
struct Chain {
    nonce: u64,
    base_fee: u128,
    dest: [u8; 20],
    /// Amount the gas estimate in the evidence is for.
    amount: u128,
}

const REFERENCE: Chain = Chain { nonce: NONCE, base_fee: 10_000_000_000, dest: DEST, amount: AMOUNT };

fn registry(key: &KeyDescriptor, chain: &Chain) -> Registry {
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
    items.insert(nonce_key(&sender), Bytes(chain.nonce.to_be_bytes().to_vec()));
    items.insert(KEY_BASE_FEE.to_string(), Bytes(chain.base_fee.to_be_bytes().to_vec()));
    items.insert(KEY_PRIORITY_FEE.to_string(), Bytes(1_000_000_000u128.to_be_bytes().to_vec()));
    items.insert(KEY_CHAIN_ID.to_string(), Bytes(CHAIN_ID.to_be_bytes().to_vec()));
    items.insert(KEY_GENESIS_HASH.to_string(), Bytes(vec![0x25; 32]));
    items.insert(code_key(&sender), Bytes(EMPTY_CODE_HASH.to_vec()));
    let inventory = AllowanceInventory { owner: Bytes(sender.to_vec()), as_of_height: 1000, as_of_hash: Bytes(vec![7; 32]), entries: vec![] };
    items.insert(allowances_key(&sender), Bytes(oic_canonical_encoding::canonical_bytes(&inventory).unwrap()));
    let call = transfer_call(&AssetKind::Native, &chain.dest, chain.amount).unwrap();
    let estimate = GasEstimate { from: Bytes(sender.to_vec()), to: Bytes(call.to.to_vec()), value: Amount(call.value), data: Bytes(call.data), gas: 54_166 };
    items.insert(KEY_GAS_ESTIMATE.to_string(), Bytes(oic_canonical_encoding::canonical_bytes(&estimate).unwrap()));
    Registry {
        wallet: wallet(&profile, key, sender.to_vec(), format!("0x{}", hex(&sender))),
        destination: destination(&profile, chain.dest.to_vec(), format!("0x{}", hex(&chain.dest))),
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

fn build(r: &Registry, op: &str, amount: u128) -> Candidate {
    EvmAdapter.build_candidate(&r.build_ctx("cand-1", 1, op, amount, FEE_CEILING)).unwrap()
}

/// Sign an EIP-712 digest with a test secret: `r || s || v`, v 27 or 28.
fn sign_order(secret: [u8; 32], digest: &Hash32) -> Bytes {
    let (sig, recid) = k256::ecdsa::SigningKey::from_bytes(&secret.into()).unwrap().sign_prehash_recoverable(&digest.0).unwrap();
    let mut bytes = sig.to_bytes().to_vec();
    bytes.push(27 + recid.to_byte());
    Bytes(bytes)
}

const GRANT: Hash32 = Hash32([0xab; 32]);
/// oic-o01's enrollment digest of the EVM executor (opaque here).
const EXECUTOR_ENROLLMENT: Hash32 = Hash32([0x0e; 32]);

/// The owner's EIP-712 order for `candidate`: one EVM action at the
/// reserved slot, naming the payload the builder claims (the validator
/// re-derives it from the bytes).
fn executor_order(r: &Registry, candidate: &Candidate) -> ExecutorOrder {
    ExecutorOrder {
        operation: op("op-a"),
        wallet: root(),
        wallet_revision: 3,
        mandate: Hash32([0x02; 32]),
        uih_root: Hash32([0x01; 32]),
        grant_id: GRANT.to_hex(),
        action_expiry_height: EXPIRY,
        actions: vec![OrderAction {
            role: ROLE_EVM,
            executor: EXECUTOR_ENROLLMENT,
            payload_digest: payload_digest(&candidate.signing_payloads[0]).unwrap(),
            nonce_slot: Some(slot_of(r, NONCE)),
        }],
    }
}

fn slot_of(r: &Registry, nonce: u64) -> NativeNonceSlot {
    NativeNonceSlot { network: NetworkId::unchecked(NETWORK), account: format!("0x{}", hex(r.wallet.address.as_slice())), nonce }
}

fn binding(r: &Registry, candidate: &Candidate) -> ReservationBinding {
    ReservationBinding {
        uih_root: Hash32([0x01; 32]),
        wallet: root(),
        wallet_revision: 3,
        mandate: Hash32([0x02; 32]),
        signed_order_digest: executor_order(r, candidate).digest(),
        operation: op("op-a"),
        predecessor_effect: Hash32::ZERO,
        grant: GRANT,
        executor: r.wallet.address.clone(),
        executor_epoch: r.key.key_epoch.0,
        uth_mapping: Hash32([0x04; 32]),
        nonce_slot: slot_of(r, NONCE),
        candidate_digest: candidate_digest(candidate),
    }
}

/// The complete records of the reference cut for `candidate`.
fn records(r: &Registry, candidate: &Candidate) -> Records {
    let b = binding(r, candidate);
    let commitment = b.commitment().unwrap();
    Records {
        order: SignedOrder { order: executor_order(r, candidate), signature: sign_order(ORDER_SECRET, &b.signed_order_digest) },
        authority: AuthorityRevision {
            wallet: root(),
            revision: 3,
            owner: Bytes(evm_address(&compressed(ORDER_SECRET)).to_vec()),
            mandate: b.mandate,
            revoked: false,
        },
        grant: Grant { wallet: root(), grant: b.grant, executor: b.executor.clone(), status: GrantStatus::Open },
        epoch: ExecutorEpoch { executor: b.executor.clone(), epoch: b.executor_epoch },
        invocation: InvocationProof { wallet: root(), mandate: b.mandate, binding: commitment, slot: RESERVED_AT, payer: Bytes(vec![0x0a; 20]) },
        nonce_claim: NonceSlotClaim { wallet: root(), slot: b.nonce_slot.clone(), operation: b.operation.clone() },
        candidate: CandidateCommitment { wallet: root(), operation: b.operation.clone(), digest: b.candidate_digest },
        reservation: ReservationRecord {
            binding: Bytes(b.encode().unwrap()),
            network: NetworkId::unchecked(NETWORK),
            asset: AssetKind::Native,
            recipient: Bytes(DEST.to_vec()),
            amount: Amount(AMOUNT),
            fee_ceiling: Amount(FEE_CEILING),
            height: RESERVED_AT,
            expiry_height: EXPIRY,
            open: true,
            spot: None,
        },
    }
}

/// The cut a validator trusts for `bundle`: its own read of the same state.
fn cut_for(bundle: &AuthorizationBundle) -> FinalizedCut {
    FinalizedCut { height: bundle.height, state_root: bundle.state_root, durable: HEIGHTS.durable, head: HEIGHTS.head }
}

/// Replace a 65-byte order signature by its high-s twin, which recovers
/// the same signer and which the account refuses.
fn high_s(sig: &mut Bytes) {
    let b = &mut sig.0;
    let parsed = k256::ecdsa::Signature::from_slice(&b[..64]).unwrap();
    let twin = k256::ecdsa::Signature::from_scalars(parsed.r().to_bytes(), (-*parsed.s()).to_bytes()).unwrap();
    b[..64].copy_from_slice(&twin.to_bytes());
    b[64] ^= 1;
}

/// Edit the signed order, then sign it again and carry its new digest into
/// the binding and the invocation, so only the edited field differs.
fn resign(x: &mut Records, f: impl FnOnce(&mut ExecutorOrder)) {
    f(&mut x.order.order);
    let digest = x.order.order.digest();
    x.order.signature = sign_order(ORDER_SECRET, &digest);
    rebind(x, |b| b.signed_order_digest = digest);
}

/// Write `contents` to the archived fixture `name`, or compare with it.
fn archive(name: &str, contents: &str) {
    let path = fixtures().join(name);
    if std::env::var_os("UPDATE_O02_FIXTURES").is_some() {
        std::fs::create_dir_all(fixtures()).unwrap();
        std::fs::write(&path, contents).unwrap();
    }
    let archived = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}; regenerate with UPDATE_O02_FIXTURES=1", path.display()));
    assert_eq!(archived, contents, "{name} differs from the archived copy");
}

// ---------------------------------------------------------------------------
// O02.01 (uvm#2337): the versioned binding
// ---------------------------------------------------------------------------

/// One edit to a binding, named in a test table.
type Edit = Box<dyn Fn(&mut ReservationBinding)>;

fn reference_binding() -> ReservationBinding {
    let key = executor_key(compressed(EXECUTOR_SECRET), 1);
    let r = registry(&key, &REFERENCE);
    binding(&r, &build(&r, "op-a", AMOUNT))
}

/// The v1 layout written out by hand from the table in the type docs.
fn hand_encoded(b: &ReservationBinding) -> Vec<u8> {
    let mut out = vec![1u8];
    let var = |out: &mut Vec<u8>, x: &[u8]| {
        out.extend_from_slice(&(x.len() as u16).to_be_bytes());
        out.extend_from_slice(x);
    };
    out.extend_from_slice(&b.uih_root.0);
    out.extend_from_slice(&b.wallet.0 .0);
    out.extend_from_slice(&b.wallet_revision.to_be_bytes());
    out.extend_from_slice(&b.mandate.0);
    out.extend_from_slice(&b.signed_order_digest.0);
    var(&mut out, b.operation.as_str().as_bytes());
    out.extend_from_slice(&b.predecessor_effect.0);
    out.extend_from_slice(&b.grant.0);
    var(&mut out, b.executor.as_slice());
    out.extend_from_slice(&b.executor_epoch.to_be_bytes());
    out.extend_from_slice(&b.uth_mapping.0);
    var(&mut out, b.nonce_slot.network.as_str().as_bytes());
    var(&mut out, b.nonce_slot.account.as_bytes());
    out.extend_from_slice(&b.nonce_slot.nonce.to_be_bytes());
    out.extend_from_slice(&b.candidate_digest.0);
    out
}

#[test]
fn o02_01_binding_round_trips_its_golden_vector() {
    let b = reference_binding();
    let golden = hand_encoded(&b);
    assert_eq!(b.encode().unwrap(), golden, "byte-identical to the hand-written layout");
    assert_eq!(ReservationBinding::decode(&golden).unwrap(), b);
    let commitment = independent_digest(BINDING_DOMAIN, &golden);
    assert_eq!(b.commitment().unwrap(), commitment);
    archive("binding-v1.txt", &format!("encoding {}\ncommitment {}\n", hex(&golden), commitment.to_hex()));
}

#[test]
fn o02_01_every_field_changes_the_commitment() {
    let base = reference_binding();
    let h = |x: u8| Hash32([x; 32]);
    let mutations: Vec<(&str, Edit)> = vec![
        ("uih_root", Box::new(move |b| b.uih_root = h(0x91))),
        ("wallet", Box::new(move |b| b.wallet = RootId(h(0x92)))),
        ("wallet_revision", Box::new(|b| b.wallet_revision += 1)),
        ("mandate", Box::new(move |b| b.mandate = h(0x93))),
        ("signed_order_digest", Box::new(move |b| b.signed_order_digest = h(0x94))),
        ("operation", Box::new(|b| b.operation = op("op-b"))),
        ("predecessor_effect", Box::new(move |b| b.predecessor_effect = h(0x95))),
        ("grant", Box::new(move |b| b.grant = h(0x96))),
        ("executor", Box::new(|b| b.executor.0[0] ^= 1)),
        ("executor_epoch", Box::new(|b| b.executor_epoch += 1)),
        ("uth_mapping", Box::new(move |b| b.uth_mapping = h(0x97))),
        ("nonce_slot.network", Box::new(|b| b.nonce_slot.network = NetworkId::unchecked("evm-1"))),
        ("nonce_slot.account", Box::new(|b| b.nonce_slot.account.push('0'))),
        ("nonce_slot.nonce", Box::new(|b| b.nonce_slot.nonce += 1)),
        ("candidate_digest", Box::new(move |b| b.candidate_digest = h(0x98))),
    ];
    let mut seen = std::collections::BTreeSet::from([base.commitment().unwrap()]);
    for (field, mutate) in &mutations {
        let mut b = base.clone();
        mutate(&mut b);
        let bytes = b.encode().unwrap();
        assert_eq!(bytes, hand_encoded(&b), "{field}");
        assert_eq!(ReservationBinding::decode(&bytes).unwrap(), b, "{field} round-trips");
        assert!(seen.insert(b.commitment().unwrap()), "{field} changes the commitment");
    }
    assert_eq!(seen.len(), mutations.len() + 1);
}

#[test]
fn o02_01_malformed_unsupported_and_incomplete_bindings_are_refused() {
    let b = reference_binding();
    let good = b.encode().unwrap();
    for len in 0..good.len() {
        assert_eq!(ReservationBinding::decode(&good[..len]).unwrap_err().code, ErrorCode::InvalidRequest, "truncated to {len}");
    }
    let mut long = good.clone();
    long.push(0);
    assert_eq!(ReservationBinding::decode(&long).unwrap_err().code, ErrorCode::InvalidRequest, "trailing byte");
    for version in [0u8, 2, 0xff] {
        let mut v = good.clone();
        v[0] = version;
        assert_eq!(ReservationBinding::decode(&v).unwrap_err().code, ErrorCode::UnsupportedCapability, "version {version}");
    }
    let zeroed: Vec<(&str, Edit)> = vec![
        ("uih_root", Box::new(|b| b.uih_root = Hash32::ZERO)),
        ("wallet", Box::new(|b| b.wallet = RootId(Hash32::ZERO))),
        ("mandate", Box::new(|b| b.mandate = Hash32::ZERO)),
        ("signed_order_digest", Box::new(|b| b.signed_order_digest = Hash32::ZERO)),
        ("grant", Box::new(|b| b.grant = Hash32::ZERO)),
        ("uth_mapping", Box::new(|b| b.uth_mapping = Hash32::ZERO)),
        ("candidate_digest", Box::new(|b| b.candidate_digest = Hash32::ZERO)),
        ("executor", Box::new(|b| b.executor = Bytes(vec![]))),
        ("operation", Box::new(|b| b.operation = op("has space"))),
    ];
    for (field, mutate) in zeroed {
        let mut x = b.clone();
        mutate(&mut x);
        assert_eq!(ReservationBinding::decode(&x.encode().unwrap()).unwrap_err().code, ErrorCode::InvalidRequest, "{field}");
    }
    // A zero predecessor means none and is accepted.
    assert_eq!(b.predecessor_effect, Hash32::ZERO);
}

// ---------------------------------------------------------------------------
// O02.04 (uvm#2340): a lost invocation acknowledgment
// ---------------------------------------------------------------------------

#[derive(serde::Serialize, serde::Deserialize)]
struct PendingInvocation {
    wallet: RootId,
    operation: OperationFamilyId,
    commitment: Hash32,
    target_slot: u64,
}

#[test]
fn o02_04_lost_acknowledgments_wait_recover_or_reinvoke_once() {
    let expected = reference_binding().commitment().unwrap();
    let pending = PendingInvocation { wallet: root(), operation: op("op-a"), commitment: expected, target_slot: 90 };
    let cases = [
        ("evidence unavailable", ReservationLookup::Unavailable),
        ("absence known only through 89", ReservationLookup::Absent { through: 89 }),
        ("absence confirmed through 90", ReservationLookup::Absent { through: 90 }),
        ("lost successful response", ReservationLookup::Present { through: 100, commitment: expected }),
        ("another binding committed", ReservationLookup::Present { through: 100, commitment: Hash32([0x77; 32]) }),
    ];
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("pending.json");
    std::fs::write(&state, serde_json::to_vec(&pending).unwrap()).unwrap();
    let mut traces = Vec::new();
    for run in ["before restart", "after restart"] {
        // A restart keeps only the persisted pending invocation.
        let p: PendingInvocation = serde_json::from_slice(&std::fs::read(&state).unwrap()).unwrap();
        let (mut fresh, mut recovered, mut debits) = (0, 0, 0);
        for (name, lookup) in &cases {
            let decision = recover_reservation(p.target_slot, &p.commitment, lookup);
            match decision {
                ReservationRecovery::FreshInvocation => {
                    fresh += 1;
                    debits += 1;
                }
                ReservationRecovery::Recover => recovered += 1,
                ReservationRecovery::Wait | ReservationRecovery::Conflict => {}
            }
            traces.push(format!("{run} | target {} | {name} | {lookup:?} -> {decision:?}", p.target_slot));
        }
        assert_eq!((fresh, recovered, debits), (1, 1, 1), "{run}: one fresh invocation, one recovery, one budget");
    }
    assert_eq!(recover_reservation(90, &expected, &ReservationLookup::Absent { through: 89 }), ReservationRecovery::Wait);
    assert_eq!(recover_reservation(90, &expected, &ReservationLookup::Absent { through: 90 }), ReservationRecovery::FreshInvocation);
    assert_eq!(recover_reservation(90, &expected, &ReservationLookup::Present { through: 90, commitment: expected }), ReservationRecovery::Recover);
    archive("recovery-trace.txt", &(traces.join("\n") + "\n"));
}

// ---------------------------------------------------------------------------
// O02.05 (uvm#2341): authenticated finalized fixtures
// ---------------------------------------------------------------------------

fn reference_registry() -> Registry {
    registry(&executor_key(compressed(EXECUTOR_SECRET), 1), &REFERENCE)
}

fn reference_bundle(r: &Registry) -> (Candidate, AuthorizationBundle) {
    let candidate = build(r, "op-a", AMOUNT);
    let bundle = AuthorizationBundle::seal(CUT_HEIGHT, records(r, &candidate)).unwrap();
    (candidate, bundle)
}

/// The state root recomputed with `sha2` from the archived layout.
fn independent_root(height: u64, records: &Records) -> (Vec<Hash32>, Hash32) {
    let cbor = |v: &dyn erased::Encode| v.cbor();
    let digests: Vec<Hash32> = [
        cbor(&records.order),
        cbor(&records.authority),
        cbor(&records.grant),
        cbor(&records.epoch),
        cbor(&records.invocation),
        cbor(&records.nonce_claim),
        cbor(&records.candidate),
        cbor(&records.reservation),
    ]
    .iter()
    .map(|b| independent_digest(RECORD_DOMAIN, b))
    .collect();
    let mut body = height.to_be_bytes().to_vec();
    for (i, d) in digests.iter().enumerate() {
        body.push(i as u8 + 1);
        body.extend_from_slice(&d.0);
    }
    (digests.clone(), independent_digest(CUT_DOMAIN, &body))
}

mod erased {
    pub trait Encode {
        fn cbor(&self) -> Vec<u8>;
    }
    impl<T: serde::Serialize> Encode for T {
        fn cbor(&self) -> Vec<u8> {
            oic_canonical_encoding::canonical_bytes(self).unwrap()
        }
    }
}

fn records_of(b: &AuthorizationBundle) -> Records {
    Records {
        order: b.order.clone().unwrap().record,
        authority: b.authority.clone().unwrap().record,
        grant: b.grant.clone().unwrap().record,
        epoch: b.epoch.clone().unwrap().record,
        invocation: b.invocation.clone().unwrap().record,
        nonce_claim: b.nonce_claim.clone().unwrap().record,
        candidate: b.candidate.clone().unwrap().record,
        reservation: b.reservation.clone().unwrap().record,
    }
}

#[test]
fn o02_05_the_archived_fixture_verifies_independently() {
    let r = reference_registry();
    let (_, bundle) = reference_bundle(&r);
    let json = serde_json::to_string_pretty(&bundle).unwrap() + "\n";
    archive("finalized-cut.json", &json);
    let loaded: AuthorizationBundle = serde_json::from_str(&std::fs::read_to_string(fixtures().join("finalized-cut.json")).unwrap()).unwrap();
    assert_eq!(loaded, bundle);
    let (digests, root) = independent_root(loaded.height, &records_of(&loaded));
    assert_eq!(root, loaded.state_root, "the root recomputes outside the code under test");
    let mut hashes = format!("fixture-sha256 {}\nheight {}\nstate_root {}\n", hex(&Sha256::digest(json.as_bytes())), loaded.height, root.to_hex());
    for (kind, d) in RecordKind::ALL.iter().zip(&digests) {
        hashes.push_str(&format!("record {kind:?} {}\n", d.to_hex()));
    }
    archive("finalized-cut.hashes", &hashes);
    let auth = verify(&loaded, &cut_for(&loaded)).unwrap();
    assert_eq!(auth.reservation.expectation.reservation_height, RESERVED_AT);
    assert_eq!(auth.reservation.heights, HEIGHTS);
}

#[test]
fn o02_05_incomplete_altered_mixed_and_unfinalized_bundles_are_never_accepted() {
    let r = reference_registry();
    let (_, bundle) = reference_bundle(&r);
    let cut = cut_for(&bundle);
    // Records of another state: the same wallet, another operation.
    let mut other_records = records(&r, &build(&r, "op-b", AMOUNT));
    resign(&mut other_records, |o| o.uih_root = Hash32([0x3c; 32]));
    other_records.authority.mandate = Hash32([0x3d; 32]);
    other_records.authority.revision = 4;
    other_records.grant.grant = Hash32([0x3b; 32]);
    other_records.epoch.epoch = 2;
    rebind(&mut other_records, |b| b.operation = op("op-b"));
    other_records.nonce_claim.operation = op("op-b");
    other_records.candidate.operation = op("op-b");
    other_records.invocation.binding = ReservationBinding::decode(other_records.reservation.binding.as_slice()).unwrap().commitment().unwrap();
    let base_records = records_of(&bundle);
    let (ours, theirs) = (base_records.digests().unwrap(), other_records.digests().unwrap());
    for (kind, (a, b)) in RecordKind::ALL.iter().zip(ours.iter().zip(&theirs)) {
        assert_ne!(a, b, "the other state's {kind:?} record differs");
    }
    let other = AuthorizationBundle::seal(CUT_HEIGHT + 1, other_records).unwrap();
    let mut results: Vec<(String, String)> = Vec::new();
    let mut check = |name: String, b: &AuthorizationBundle, c: &FinalizedCut| {
        let outcome = verify(b, c);
        assert!(outcome.is_err(), "{name} was accepted");
        results.push((name, outcome.unwrap_err().code()));
    };
    macro_rules! each_kind {
        ($($field:ident: $kind:ident),*) => {$(
            let mut b = bundle.clone();
            b.$field = None;
            check(format!("remove {:?}", RecordKind::$kind), &b, &cut);
            let mut b = bundle.clone();
            b.$field = other.$field.clone();
            check(format!("substitute {:?} from another state", RecordKind::$kind), &b, &cut);
            let mut b = bundle.clone();
            let mut s = other.$field.clone().unwrap();
            s.height = bundle.height;
            s.state_root = bundle.state_root;
            b.$field = Some(s);
            check(format!("substitute {:?} restamped to this cut", RecordKind::$kind), &b, &cut);
        )*};
    }
    each_kind!(order: Order, authority: Authority, grant: Grant, epoch: Epoch, invocation: Invocation, nonce_claim: NonceClaim, candidate: Candidate, reservation: Reservation);
    let mut b = bundle.clone();
    b.reservation.as_mut().unwrap().record.amount = Amount(AMOUNT + 1);
    check("alter the reservation amount".into(), &b, &cut);
    let mut b = bundle.clone();
    b.grant.as_mut().unwrap().height = CUT_HEIGHT - 1;
    check("one record stamped at another height".into(), &b, &cut);
    let older = AuthorizationBundle::seal(CUT_HEIGHT - 1, records_of(&bundle)).unwrap();
    check("whole bundle from another height".into(), &older, &cut);
    let untrusted = FinalizedCut { state_root: Hash32([0x66; 32]), ..cut };
    check("trusted root differs".into(), &bundle, &untrusted);
    let ahead = AuthorizationBundle::seal(HEIGHTS.durable + 1, records_of(&bundle)).unwrap();
    check("cut above the durable height".into(), &ahead, &cut_for(&ahead));
    let mut late = records_of(&bundle);
    late.reservation.height = CUT_HEIGHT + 1;
    late.invocation.slot = CUT_HEIGHT + 1;
    let late = AuthorizationBundle::seal(CUT_HEIGHT, late).unwrap();
    check("reservation above the cut".into(), &late, &cut_for(&late));
    assert_eq!(results.len(), 8 * 3 + 6);
    for (name, code) in &results {
        let expected = if name.starts_with("remove") {
            "missing"
        } else if name.contains("restamped") || name.starts_with("alter") || name.starts_with("whole") || name.starts_with("trusted") {
            "unauthenticated"
        } else if name.contains("another state") || name.starts_with("one record") {
            "mixed-snapshot"
        } else {
            "not-final"
        };
        assert!(code.starts_with(expected), "{name}: {code}");
    }
    archive("finalized-cut-results.txt", &results.iter().map(|(n, c)| format!("{n} -> {c}\n")).collect::<String>());
}

// ---------------------------------------------------------------------------
// O02.06 (uvm#2342): authorization before mutation
// ---------------------------------------------------------------------------

/// A ledger that counts every write call (refused or not) and can fail the
/// digest-bound claim, standing in for a persistence failure.
struct Ledger<L: OneTimeStateLedger = InMemoryLedger> {
    inner: L,
    writes: std::sync::atomic::AtomicUsize,
    fail_claim: bool,
}

impl Ledger<InMemoryLedger> {
    fn new() -> Self {
        Ledger::over(InMemoryLedger::new())
    }
}

impl<L: OneTimeStateLedger> Ledger<L> {
    fn over(inner: L) -> Self {
        Ledger { inner, writes: Default::default(), fail_claim: false }
    }
    fn failing(inner: L) -> Self {
        Ledger { fail_claim: true, ..Ledger::over(inner) }
    }
    fn writes(&self) -> usize {
        self.writes.load(std::sync::atomic::Ordering::SeqCst)
    }
    fn wrote(&self) {
        self.writes.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
}

impl<L: OneTimeStateLedger> OneTimeStateLedger for Ledger<L> {
    fn allocate(&self, key_id: &KeyId, key_epoch: Epoch, generation: Epoch, session_id: &SigningSessionId) -> OicResult<OneTimeStateRecord> {
        self.wrote();
        self.inner.allocate(key_id, key_epoch, generation, session_id)
    }
    fn consume(&self, record_id: &str, message_hash: Hash32) -> OicResult<()> {
        self.wrote();
        self.inner.consume(record_id, message_hash)
    }
    fn get(&self, record_id: &str) -> OicResult<Option<OneTimeStateRecord>> {
        self.inner.get(record_id)
    }
    fn tombstone_generations_before(&self, key_id: &KeyId, generation: Epoch) -> OicResult<u64> {
        self.wrote();
        self.inner.tombstone_generations_before(key_id, generation)
    }
    fn claim_native_nonce(&self, slot: &NativeNonceSlot, operation: &OperationFamilyId) -> OicResult<()> {
        self.wrote();
        self.inner.claim_native_nonce(slot, operation)
    }
    fn claim_bound_nonce(&self, claim: &BoundNonceClaim) -> OicResult<()> {
        self.wrote();
        if self.fail_claim {
            return Err(OicError::new(ErrorCode::AuthorityUnavailable, "injected claim persistence failure"));
        }
        self.inner.claim_bound_nonce(claim)
    }
    fn bound_nonce(&self, slot: &NativeNonceSlot) -> OicResult<Option<BoundNonceRecord>> {
        self.inner.bound_nonce(slot)
    }
    fn record_bound_signature(&self, claim: &BoundNonceClaim, signature: &SignatureBytes) -> OicResult<()> {
        self.wrote();
        self.inner.record_bound_signature(claim, signature)
    }
}

fn request<'a>(bundle: &'a AuthorizationBundle, candidate: &'a Candidate, participants: &[&str]) -> ExecutorRequest<'a> {
    ExecutorRequest {
        session_id: SigningSessionId::unchecked("o02-session"),
        bundle,
        candidate,
        participants: participants.iter().map(|p| pid(p)).collect(),
        k02: None,
    }
}

/// Edit the binding and carry its new commitment into the invocation.
fn rebind(records: &mut Records, f: impl FnOnce(&mut ReservationBinding)) {
    let mut b = ReservationBinding::decode(records.reservation.binding.as_slice()).unwrap();
    f(&mut b);
    records.reservation.binding = Bytes(b.encode().unwrap());
    records.invocation.binding = b.commitment().unwrap();
}

#[test]
fn o02_06_every_failed_authorization_check_leaves_the_ledger_unchanged() {
    let r = reference_registry();
    let candidate = build(&r, "op-a", AMOUNT);
    let base = records(&r, &candidate);
    // A validator with no loaded share: a session can never start, so a
    // share is impossible here; the positive control shows the claim comes
    // before the session.
    let provider = Cggmp24Secp256k1Provider::for_scheme(EVM, pid("v1"), [0x61; 32], Box::new(StdRng::seed_from_u64(50))).unwrap();
    let h = |x: u8| Hash32([x; 32]);
    let stranger = RootId(h(0x5e));
    type Mutation = Box<dyn Fn(&mut Records)>;
    let cases: Vec<(&str, Mutation)> = vec![
        ("expiry exactly at the head height", Box::new(|x| x.reservation.expiry_height = HEIGHTS.head)),
        ("expired before the head", Box::new(|x| x.reservation.expiry_height = HEIGHTS.head - 1)),
        ("revoked ancestry", Box::new(|x| x.authority.revoked = true)),
        ("stale wallet revision", Box::new(|x| x.authority.revision = 4)),
        ("wrong executor epoch", Box::new(|x| x.epoch.epoch = 2)),
        ("mismatched nonce slot", Box::new(|x| x.nonce_claim.slot.nonce = NONCE + 1)),
        ("grant revoked", Box::new(|x| x.grant.status = GrantStatus::Revoked)),
        ("grant settled", Box::new(|x| x.grant.status = GrantStatus::Settled)),
        ("reservation settled", Box::new(|x| x.reservation.open = false)),
        ("reservation not final", Box::new(|x| x.reservation.height = CUT_HEIGHT + 1)),
        ("mandate differs", Box::new(move |x| x.authority.mandate = h(0x42))),
        ("order edited after signing", Box::new(|x| x.order.order.wallet_revision = 4)),
        ("order operation differs", Box::new(|x| resign(x, |o| o.operation = op("op-b")))),
        ("order wallet revision differs", Box::new(|x| resign(x, |o| o.wallet_revision = 2))),
        ("order mandate differs", Box::new(move |x| resign(x, |o| o.mandate = h(0x45)))),
        ("order uih root differs", Box::new(move |x| resign(x, |o| o.uih_root = h(0x46)))),
        ("order grant differs", Box::new(|x| resign(x, |o| o.grant_id = Hash32([0x3b; 32]).to_hex()))),
        ("order grant in upper-case hex", Box::new(|x| resign(x, |o| o.grant_id = o.grant_id.to_uppercase()))),
        ("order actions expire exactly at the head height", Box::new(|x| resign(x, |o| o.action_expiry_height = HEIGHTS.head))),
        ("order has no EVM action", Box::new(|x| resign(x, |o| o.actions[0].role = 2))),
        ("order has two EVM actions", Box::new(|x| resign(x, |o| o.actions.push(o.actions[0].clone())))),
        ("order EVM action at another nonce", Box::new(|x| resign(x, |o| o.actions[0].nonce_slot.as_mut().unwrap().nonce = NONCE + 1))),
        ("order EVM action without a nonce slot", Box::new(|x| resign(x, |o| o.actions[0].nonce_slot = None))),
        ("order names another payload", Box::new(move |x| resign(x, |o| o.actions[0].payload_digest = h(0x47)))),
        ("order signed by another key", Box::new(|x| x.order.signature = sign_order(OTHER_SECRET, &x.order.order.digest()))),
        ("order signature missing", Box::new(|x| x.order.signature = Bytes(vec![]))),
        ("order signature v is 0, not 27", Box::new(|x| x.order.signature.0[64] -= 27)),
        ("order signature is the high-s twin", Box::new(|x| high_s(&mut x.order.signature))),
        ("grant of another wallet", Box::new(move |x| x.grant.wallet = stranger)),
        ("grant names another executor", Box::new(|x| x.grant.executor = Bytes(vec![0xee; 20]))),
        ("epoch of another executor", Box::new(|x| x.epoch.executor = Bytes(vec![0xee; 20]))),
        ("invocation for another binding", Box::new(move |x| x.invocation.binding = h(0x43))),
        ("invocation at another slot", Box::new(|x| x.invocation.slot = RESERVED_AT + 1)),
        ("candidate commitment differs", Box::new(move |x| x.candidate.digest = h(0x44))),
        ("binding version 2", Box::new(|x| x.reservation.binding.0[0] = 2)),
        ("binding truncated", Box::new(|x| _ = x.reservation.binding.0.pop())),
        ("binding missing uih_root", Box::new(|x| rebind(x, |b| b.uih_root = Hash32::ZERO))),
        ("binding missing mandate", Box::new(|x| rebind(x, |b| b.mandate = Hash32::ZERO))),
        ("binding missing order digest", Box::new(|x| rebind(x, |b| b.signed_order_digest = Hash32::ZERO))),
        ("binding missing grant", Box::new(|x| rebind(x, |b| b.grant = Hash32::ZERO))),
        ("binding missing executor", Box::new(|x| rebind(x, |b| b.executor = Bytes(vec![])))),
        ("binding missing uth mapping", Box::new(|x| rebind(x, |b| b.uth_mapping = Hash32::ZERO))),
        ("binding missing candidate digest", Box::new(|x| rebind(x, |b| b.candidate_digest = Hash32::ZERO))),
    ];
    let mut transcript = Vec::new();
    for (name, mutate) in &cases {
        let mut x = base.clone();
        mutate(&mut x);
        let bundle = AuthorizationBundle::seal(CUT_HEIGHT, x).unwrap();
        let ledger = Ledger::new();
        let v = ExecutorValidator::new(&provider, &EvmAdapter, &ledger, Epoch(1));
        let refusal = v.open(&request(&bundle, &candidate, &["v1", "v2"]), &cut_for(&bundle), &r.ctx()).unwrap_err();
        assert!(refusal.before_ledger(), "{name}: {refusal:?}");
        assert_eq!((ledger.writes(), ledger.inner.sequence()), (0, 0), "{name}: zero ledger writes");
        transcript.push(format!("{name} -> {}", refusal.code()));
    }
    for kind in RecordKind::ALL {
        let mut bundle = AuthorizationBundle::seal(CUT_HEIGHT, base.clone()).unwrap();
        match kind {
            RecordKind::Order => bundle.order = None,
            RecordKind::Authority => bundle.authority = None,
            RecordKind::Grant => bundle.grant = None,
            RecordKind::Epoch => bundle.epoch = None,
            RecordKind::Invocation => bundle.invocation = None,
            RecordKind::NonceClaim => bundle.nonce_claim = None,
            RecordKind::Candidate => bundle.candidate = None,
            RecordKind::Reservation => bundle.reservation = None,
        }
        let ledger = Ledger::new();
        let v = ExecutorValidator::new(&provider, &EvmAdapter, &ledger, Epoch(1));
        let refusal = v.open(&request(&bundle, &candidate, &["v1", "v2"]), &cut_for(&bundle), &r.ctx()).unwrap_err();
        assert_eq!(refusal, Refusal::Missing(kind));
        assert_eq!(ledger.writes(), 0);
        transcript.push(format!("missing {kind:?} -> {}", refusal.code()));
    }
    // Roster: a user party, an outsider, a repeat, or too few validators.
    let bundle = AuthorizationBundle::seal(CUT_HEIGHT, base.clone()).unwrap();
    for (name, parts) in [
        ("user party in the session", vec!["v1", "sw-user:00"]),
        ("validator outside the roster", vec!["v1", "v9"]),
        ("repeated validator", vec!["v1", "v1"]),
        ("below the threshold", vec!["v1"]),
    ] {
        let ledger = Ledger::new();
        let v = ExecutorValidator::new(&provider, &EvmAdapter, &ledger, Epoch(1));
        let refusal = v.open(&request(&bundle, &candidate, &parts), &cut_for(&bundle), &r.ctx()).unwrap_err();
        assert!(matches!(refusal, Refusal::Roster(_)), "{name}: {refusal:?}");
        assert_eq!(ledger.writes(), 0);
        transcript.push(format!("{name} -> {}", refusal.code()));
    }
    // Positive control: every check passes and the claim is the first write.
    let ledger = Ledger::new();
    let v = ExecutorValidator::new(&provider, &EvmAdapter, &ledger, Epoch(1));
    let refusal = v.open(&request(&bundle, &candidate, &["v1", "v2"]), &cut_for(&bundle), &r.ctx()).unwrap_err();
    assert!(matches!(refusal, Refusal::Session(_)), "only the share-less backend refuses: {refusal:?}");
    assert_eq!((ledger.writes(), ledger.inner.sequence()), (1, 1));
    assert!(ledger.inner.bound_nonce(&slot_of(&r, NONCE)).unwrap().is_some());
    transcript.push(format!("control (no share loaded) -> claimed, then {}", refusal.code()));
    archive("refusals.txt", &(transcript.join("\n") + "\n"));
}

// ---------------------------------------------------------------------------
// O02.07 (uvm#2343): the exact EVM signing payload
// ---------------------------------------------------------------------------

#[test]
fn o02_07_the_reference_transfer_yields_the_independently_computed_payload() {
    let r = reference_registry();
    let (candidate, bundle) = reference_bundle(&r);
    let auth = verify(&bundle, &cut_for(&bundle)).unwrap();
    let checked = check_executor_candidate(&EvmAdapter, &candidate, &r.ctx(), &auth).unwrap();
    let unsigned = candidate.native_unsigned_bytes.as_slice();
    let keccak = Keccak256::digest(unsigned);
    assert_eq!(checked.payload.message_or_digest.as_slice(), keccak.as_slice(), "payload is keccak256 of the unsigned type-2 bytes");
    assert_eq!(checked.payload.required_key_id, r.key.key_id);
    let digest = independent_digest(CANDIDATE_DOMAIN, unsigned);
    assert_eq!(checked.claim, BoundNonceClaim { slot: slot_of(&r, NONCE), operation: op("op-a"), candidate_digest: digest });
    assert_eq!(unsigned[0], 0x02, "EIP-1559 type byte");
    let decoded = EvmAdapter.decode_candidate(&candidate, &r.ctx()).unwrap();
    assert_eq!((decoded.amount(), decoded.recipient().as_slice()), (Amount(AMOUNT), &DEST[..]));
    assert!(decoded.max_native_fee() <= Amount(FEE_CEILING));
    archive(
        "evm-reference.txt",
        &format!(
            "chain_id {CHAIN_ID}\nnonce {NONCE}\namount {AMOUNT}\nfee_ceiling {FEE_CEILING}\nmax_fee {}\nexecutor 0x{}\nunsigned {}\nkeccak256 {}\ncandidate_digest {}\n",
            decoded.max_native_fee().0,
            hex(r.wallet.address.as_slice()),
            hex(unsigned),
            hex(&keccak),
            digest.to_hex()
        ),
    );
}

#[test]
fn o02_07_any_changed_field_or_digest_only_input_is_refused_before_claiming() {
    let r = reference_registry();
    let (reference, bundle) = reference_bundle(&r);
    let cut = cut_for(&bundle);
    let provider = Cggmp24Secp256k1Provider::for_scheme(EVM, pid("v1"), [0x61; 32], Box::new(StdRng::seed_from_u64(50))).unwrap();
    let other = |chain: Chain| {
        let amount = chain.amount;
        let built = registry(&r.key, &chain);
        // The builder's own fee limit is lifted so it builds what the reservation forbids.
        EvmAdapter.build_candidate(&built.build_ctx("cand-1", 1, "op-a", amount, u128::MAX / 2)).unwrap()
    };
    let mut digest_only = reference.clone();
    digest_only.native_unsigned_bytes = Bytes(vec![]);
    let mut flipped = reference.clone();
    let last = flipped.native_unsigned_bytes.0.len() - 1;
    flipped.native_unsigned_bytes.0[last] ^= 1;
    let fee_bump = EvmAdapter.build_fee_replacement(&r.build_ctx("cand-2", 2, "op-a", AMOUNT, FEE_CEILING), &reference).unwrap();
    let candidates: Vec<(&str, Candidate)> = vec![
        ("digest only, no native bytes", digest_only),
        ("one byte flipped", flipped),
        ("amount + 1", other(Chain { amount: AMOUNT + 1, ..REFERENCE })),
        ("recipient", other(Chain { dest: [0xdf; 20], ..REFERENCE })),
        ("account nonce 6", other(Chain { nonce: NONCE + 1, ..REFERENCE })),
        ("fee above the ceiling", other(Chain { base_fee: 10u128.pow(13), ..REFERENCE })),
        ("another operation id", build(&r, "op-b", AMOUNT)),
        ("fee bump within the ceiling", fee_bump),
    ];
    let mut transcript = Vec::new();
    let mut open = |name: &str, candidate: &Candidate, bundle: &AuthorizationBundle| {
        let ledger = Ledger::new();
        let v = ExecutorValidator::new(&provider, &EvmAdapter, &ledger, Epoch(1));
        let refusal = v.open(&request(bundle, candidate, &["v1", "v2"]), &cut_for(bundle), &r.ctx()).unwrap_err();
        assert!(refusal.before_ledger(), "{name}: {refusal:?}");
        assert_eq!(ledger.writes(), 0, "{name}: zero claims");
        transcript.push(format!("{name} -> {}", refusal.code()));
        refusal
    };
    for (name, candidate) in &candidates {
        let refusal = open(name, candidate, &bundle);
        if *name == "fee bump within the ceiling" {
            assert_eq!(refusal, Refusal::CandidateMismatch, "a fee-only change is other bytes");
        }
        if *name == "amount + 1" {
            assert_eq!(refusal, Refusal::Candidate(CosignAbort::Differs(Field::Amount)));
        }
    }
    // The authorization side changes while the bytes stay the reference.
    let reserved = |f: &dyn Fn(&mut Records)| {
        let mut x = records(&r, &reference);
        f(&mut x);
        AuthorizationBundle::seal(CUT_HEIGHT, x).unwrap()
    };
    let authorized: Vec<(&str, AuthorizationBundle)> = vec![
        ("reserved asset is an ERC-20", reserved(&|x| x.reservation.asset = AssetKind::Erc20 { contract: Bytes(vec![0xc0; 20]) })),
        ("reserved recipient differs", reserved(&|x| x.reservation.recipient = Bytes(vec![0xdf; 20]))),
        ("reserved amount differs", reserved(&|x| x.reservation.amount = Amount(AMOUNT - 1))),
        ("reserved fee ceiling below the fee", reserved(&|x| x.reservation.fee_ceiling = Amount(1))),
        ("reserved chain differs", reserved(&|x| {
            x.reservation.network = NetworkId::unchecked("evm-1");
            x.nonce_claim.slot.network = NetworkId::unchecked("evm-1");
            rebind(x, |b| b.nonce_slot.network = NetworkId::unchecked("evm-1"));
            resign(x, |o| o.actions[0].nonce_slot.as_mut().unwrap().network = NetworkId::unchecked("evm-1"));
        })),
        ("reserved nonce 6", reserved(&|x| {
            x.nonce_claim.slot.nonce = NONCE + 1;
            rebind(x, |b| b.nonce_slot.nonce = NONCE + 1);
            resign(x, |o| o.actions[0].nonce_slot.as_mut().unwrap().nonce = NONCE + 1);
        })),
    ];
    for (name, b) in &authorized {
        open(name, &reference, b);
    }
    // The reference itself passes every check.
    let auth = verify(&bundle, &cut).unwrap();
    check_executor_candidate(&EvmAdapter, &reference, &r.ctx(), &auth).unwrap();
    archive("evm-refusals.txt", &(transcript.join("\n") + "\n"));
}

// ---------------------------------------------------------------------------
// O02.09 (uvm#2345): validator-only signing over a 3-of-4 executor key
// ---------------------------------------------------------------------------

const VALIDATORS: [&str; 4] = ["va", "vb", "vc", "vd"];

fn sealing(i: usize) -> [u8; 32] {
    [0x71 + i as u8; 32]
}

/// A 3-of-4 cggmp24 executor key, generated once per test binary.
fn executor_dkg() -> &'static DistributedKeyResult {
    static DKG: OnceLock<DistributedKeyResult> = OnceLock::new();
    DKG.get_or_init(|| {
        let ps: Vec<_> = (0..4).map(|i| validator_instance(i, 900)).collect();
        let refs: Vec<&Cggmp24Secp256k1Provider> = ps.iter().collect();
        let mut primes: Vec<Primes> = serde_json::from_str(include_str!("../../crypto-provider-cggmp24-secp256k1/tests/fixtures/primes-user-128.json")).unwrap();
        primes.truncate(4);
        run_dkg(
            &refs,
            &KeygenCeremony {
                key_id: KeyId::unchecked("key-evm-executor"),
                key_epoch: Epoch(1),
                institution_id: InstitutionId::unchecked("inst"),
                environment_id: EnvironmentId::unchecked("dev"),
                participants: VALIDATORS.iter().map(|n| pid(n)).collect(),
                threshold: 3,
                networks: vec![NetworkId::unchecked(NETWORK)],
                recovery_profile: "dkg".into(),
            },
            primes,
        )
        .unwrap()
    })
}

fn validator_instance(i: usize, seed: u64) -> Cggmp24Secp256k1Provider {
    let p = Cggmp24Secp256k1Provider::for_scheme(EVM, pid(VALIDATORS[i]), sealing(i), Box::new(StdRng::seed_from_u64(seed + i as u64))).unwrap();
    p.set_identity_key([0x81 + i as u8; 32]);
    for (j, n) in VALIDATORS.iter().enumerate().filter(|(j, _)| *j != i) {
        let peer = ed25519_dalek::SigningKey::from_bytes(&[0x81 + j as u8; 32]).verifying_key().to_bytes();
        p.set_peer_identity(&pid(n), peer).unwrap();
    }
    p
}

/// Fresh validator processes: new instances that load their sealed share,
/// as after a restart. Session state from before is gone.
fn fresh_validators(seed: u64) -> Vec<Cggmp24Secp256k1Provider> {
    let dkg = executor_dkg();
    (0..4)
        .map(|i| {
            let p = validator_instance(i, seed);
            p.load_share(&dkg.descriptor, &pid(VALIDATORS[i]), &dkg.sealed_shares[i].1).unwrap();
            p
        })
        .collect()
}

/// Where a coordinator run stops, to model a crash.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stop {
    /// Runs to the end and delivers.
    Never,
    /// Crashes after its own claim, before any validator opens.
    AfterClaim,
    /// Crashes after every share left, before aggregating.
    AfterShares,
    /// Crashes after recording the signature, before delivering it.
    AfterSignature,
    /// Runs to the end, first offering the validator a tampered share.
    TamperedShareFirst,
}

#[derive(Debug, Default)]
struct Trace {
    opened: Vec<String>,
    refused: Vec<(String, String)>,
    shares: Vec<String>,
    /// The validator whose ledger returned an already recorded signature.
    recovered_by: Option<String>,
    signature: Option<SignatureBytes>,
    delivered: bool,
}

/// One validator-only session over `chosen` (indices into `vs`), driven
/// by a coordinator that holds no key and never calls a client. `ledgers`
/// are the validators' ledgers; `coordinator` records the claim before the
/// session and the signature before delivery.
#[allow(clippy::too_many_arguments)]
fn run_executor(
    vs: &[Cggmp24Secp256k1Provider],
    ledgers: &[&dyn OneTimeStateLedger],
    coordinator: &dyn OneTimeStateLedger,
    chosen: &[usize],
    session: &str,
    bundle: &AuthorizationBundle,
    candidate: &Candidate,
    ctx: &oic_adapter_api::VerifyContext<'_>,
    stop: Stop,
) -> Trace {
    let cut = cut_for(bundle);
    let mut trace = Trace::default();
    let (checked, resume) = recover_session(&EvmAdapter, coordinator, bundle, &cut, candidate, ctx).unwrap();
    if let Resume::Completed(sig) = resume {
        trace.signature = Some(sig);
        trace.delivered = true;
        return trace;
    }
    coordinator.claim_bound_nonce(&checked.claim).unwrap();
    if stop == Stop::AfterClaim {
        return trace;
    }
    let validators: Vec<ExecutorValidator<'_>> = chosen.iter().map(|&i| ExecutorValidator::new(&vs[i], &EvmAdapter, ledgers[i], Epoch(1))).collect();
    let participants: Vec<&str> = chosen.iter().map(|&i| VALIDATORS[i]).collect();
    let req = ExecutorRequest {
        session_id: SigningSessionId::unchecked(session),
        bundle,
        candidate,
        participants: participants.iter().map(|p| pid(p)).collect(),
        k02: None,
    };
    let mut queue = std::collections::VecDeque::new();
    let mut shares: Vec<(ParticipantId, Bytes)> = Vec::new();
    let mut opened = Vec::new();
    for (k, v) in validators.iter().enumerate() {
        match v.open(&req, &cut, ctx) {
            Ok(ProtocolStep::Send(m)) => queue.extend(m),
            // A validator already recorded the signature: stop every
            // session opened so far before any round, so no share leaves.
            Ok(ProtocolStep::Complete(sig)) => {
                for &o in &opened {
                    let v: &ExecutorValidator<'_> = &validators[o];
                    v.abort(&req.session_id);
                }
                trace.recovered_by = Some(participants[k].to_string());
                trace.signature = Some(sig);
                trace.delivered = true;
                return trace;
            }
            Ok(step) => panic!("unexpected first step {step:?}"),
            Err(refusal) => {
                trace.refused.push((participants[k].to_string(), refusal.code()));
                for &o in &opened {
                    let v: &ExecutorValidator<'_> = &validators[o];
                    v.abort(&req.session_id);
                }
                return trace;
            }
        }
        opened.push(k);
        trace.opened.push(participants[k].to_string());
    }
    while let Some(m) = queue.pop_front() {
        for (k, v) in validators.iter().enumerate().filter(|(k, _)| pid(participants[*k]) != m.from && m.to.as_ref().is_none_or(|to| *to == pid(participants[*k]))) {
            match v.advance(&req.session_id, &m, bundle, &cut).unwrap() {
                ProtocolStep::Send(out) => queue.extend(out),
                ProtocolStep::Share(b) => {
                    trace.shares.push(participants[k].to_string());
                    shares.push((pid(participants[k]), b));
                }
                ProtocolStep::Waiting => {}
                step => panic!("unexpected step {step:?}"),
            }
        }
    }
    assert_eq!(shares.len(), chosen.len(), "every chosen validator released one share");
    if stop == Stop::AfterShares {
        return trace;
    }
    if stop == Stop::TamperedShareFirst {
        let mut bad = shares.clone();
        bad[0].1 .0[0] ^= 1;
        let refusal = validators[0].complete(&req.session_id, &bad).unwrap_err();
        assert!(refusal.code().starts_with("completion:"), "{refusal:?}");
        assert_eq!(ledgers[chosen[0]].bound_nonce(&checked.claim.slot).unwrap().unwrap().signature, None, "a bad assembly records nothing");
        trace.refused.push((participants[0].to_string(), refusal.code()));
    }
    // The first chosen validator assembles, checks and records it.
    let signature = validators[0].complete(&req.session_id, &shares).unwrap();
    trace.signature = Some(signature);
    trace.delivered = matches!(stop, Stop::Never | Stop::TamperedShareFirst);
    trace
}

/// Recover the EVM sender of `signature` over keccak256(`unsigned`) with k256.
fn recovered_sender(unsigned: &[u8], signature: &SignatureBytes) -> [u8; 20] {
    let digest = Keccak256::digest(unsigned);
    let b = signature.bytes.as_slice();
    let sig = k256::ecdsa::Signature::from_slice(&b[..64]).unwrap();
    let key = k256::ecdsa::VerifyingKey::recover_from_prehash(&digest, &sig, k256::ecdsa::RecoveryId::from_byte(b[64]).unwrap()).unwrap();
    evm_address(key.to_encoded_point(true).as_bytes())
}

fn subsets(k: usize) -> Vec<Vec<usize>> {
    (0u32..16).filter(|m| m.count_ones() as usize == k).map(|m| (0..4).filter(|i| m & (1 << i) != 0).collect()).collect()
}

#[test]
fn o02_09_every_three_validators_sign_and_fewer_never_do() {
    let dkg = executor_dkg();
    let r = registry(&dkg.descriptor, &REFERENCE);
    let executor = r.wallet.address.clone();
    let (candidate, bundle) = reference_bundle(&r);
    let mut log = Vec::new();
    let mut signatures = 0;
    for (n, set) in subsets(3).iter().enumerate() {
        // Each quorum is a clean run: its own ledgers, as one co-sign.
        let vs = fresh_validators(1000 + 10 * n as u64);
        let ledgers: Vec<Ledger> = (0..4).map(|_| Ledger::new()).collect();
        let refs: Vec<&dyn OneTimeStateLedger> = ledgers.iter().map(|l| l as &dyn OneTimeStateLedger).collect();
        let t = run_executor(&vs, &refs, &InMemoryLedger::new(), set, &format!("q-{n}"), &bundle, &candidate, &r.ctx(), Stop::Never);
        let sig = t.signature.expect("a quorum signs");
        let sender = recovered_sender(candidate.native_unsigned_bytes.as_slice(), &sig);
        assert_eq!(&sender[..], executor.as_slice(), "{set:?}: the executor address signed");
        for &i in set.iter() {
            assert!(ledgers[i].inner.bound_nonce(&slot_of(&r, NONCE)).unwrap().is_some(), "{set:?}: claim before share");
        }
        signatures += 1;
        log.push(format!("{:?} -> signed, shares {:?}, recovered 0x{}", t.opened, t.shares, hex(&sender)));
    }
    assert_eq!(signatures, 4);
    for k in [1, 2] {
        for set in subsets(k) {
            let vs = fresh_validators(2000);
            let ledgers: Vec<Ledger> = (0..4).map(|_| Ledger::new()).collect();
            let refs: Vec<&dyn OneTimeStateLedger> = ledgers.iter().map(|l| l as &dyn OneTimeStateLedger).collect();
            let t = run_executor(&vs, &refs, &InMemoryLedger::new(), &set, "below", &bundle, &candidate, &r.ctx(), Stop::Never);
            assert_eq!((t.signature.as_ref(), t.shares.len()), (None, 0), "{set:?}");
            assert!(ledgers.iter().all(|l| l.writes() == 0), "{set:?}: refused before any claim");
            let names: Vec<&str> = set.iter().map(|&i| VALIDATORS[i]).collect();
            log.push(format!("{names:?} -> refused {:?}", t.refused));
        }
    }
    // A claim failure at one participant: it emits nothing, nobody signs.
    let vs = fresh_validators(3000);
    let ledgers: Vec<Ledger> = (0..4).map(|i| if i == 1 { Ledger::failing(InMemoryLedger::new()) } else { Ledger::new() }).collect();
    let refs: Vec<&dyn OneTimeStateLedger> = ledgers.iter().map(|l| l as &dyn OneTimeStateLedger).collect();
    let t = run_executor(&vs, &refs, &InMemoryLedger::new(), &[0, 1, 2], "claim-fails", &bundle, &candidate, &r.ctx(), Stop::Never);
    assert_eq!(t.refused, vec![("vb".to_string(), "claim:AuthorityUnavailable".to_string())]);
    assert_eq!((t.shares.len(), t.signature), (0, None), "no share and no signature");
    assert_eq!(ledgers[1].inner.sequence(), 0, "vb recorded nothing and started no session");
    log.push(format!("claim failure at vb -> opened {:?}, refused {:?}, shares {:?}", t.opened, t.refused, t.shares));
    log.push("client callbacks: 0 (the coordinator holds no client link)".into());
    archive("quorum-trace.txt", &(log.join("\n") + "\n"));
}

// ---------------------------------------------------------------------------
// O02.10 (uvm#2346): recovery at every boundary
// ---------------------------------------------------------------------------

struct Disk {
    dir: tempfile::TempDir,
}

impl Disk {
    fn new() -> Self {
        Disk { dir: tempfile::tempdir().unwrap() }
    }
    /// Open every ledger again, as a restarted process does.
    fn open(&self) -> (Vec<FileLedger>, FileLedger) {
        let v = (0..4).map(|i| FileLedger::open(self.dir.path().join(format!("v{i}")), None).unwrap()).collect();
        (v, FileLedger::open(self.dir.path().join("coordinator"), None).unwrap())
    }
}

#[test]
fn o02_10_a_crash_at_any_boundary_never_signs_a_conflict_or_reuses_a_nonce() {
    let dkg = executor_dkg();
    let r = registry(&dkg.descriptor, &REFERENCE);
    let (candidate, bundle) = reference_bundle(&r);
    let unsigned = candidate.native_unsigned_bytes.as_slice();
    let digest = independent_digest(CANDIDATE_DOMAIN, unsigned);
    let fee_bump = EvmAdapter.build_fee_replacement(&r.build_ctx("cand-2", 2, "op-a", AMOUNT, FEE_CEILING), &candidate).unwrap();
    let slot = slot_of(&r, NONCE);
    let quorum = [0usize, 1, 2];
    let mut log = Vec::new();
    for (case, stop) in [Stop::AfterClaim, Stop::AfterShares, Stop::AfterSignature, Stop::Never].into_iter().enumerate() {
        let disk = Disk::new();
        // Before the claim: nothing durable; recovery starts fresh.
        {
            let (_, coordinator) = disk.open();
            let (_, resume) = recover_session(&EvmAdapter, &coordinator, &bundle, &cut_for(&bundle), &candidate, &r.ctx()).unwrap();
            assert_eq!(resume, Resume::Fresh, "{stop:?}: nothing claimed before the first run");
        }
        let first = {
            let (v, coordinator) = disk.open();
            let refs: Vec<&dyn OneTimeStateLedger> = v.iter().map(|l| l as &dyn OneTimeStateLedger).collect();
            run_executor(&fresh_validators(4000 + case as u64 * 100), &refs, &coordinator, &quorum, &format!("c{case}-1"), &bundle, &candidate, &r.ctx(), stop)
        };
        let mut signed = first.signature.iter().cloned().collect::<Vec<_>>();
        for reopen in 1..=2 {
            let (v, coordinator) = disk.open();
            // The claim survived: same operation, same bytes; never freed.
            let held = coordinator.bound_nonce(&slot).unwrap().expect("claim survives");
            assert_eq!((held.claim.operation.clone(), held.claim.candidate_digest), (op("op-a"), digest), "{stop:?}");
            // Changed bytes at the claimed nonce (a fee bump) are refused everywhere.
            let bump = recover_session(&EvmAdapter, &coordinator, &bundle, &cut_for(&bundle), &fee_bump, &r.ctx()).unwrap_err();
            assert!(bump.before_ledger(), "{stop:?}: the bump fails the reservation's candidate digest first: {bump:?}");
            let mut rebound = records(&r, &fee_bump);
            rebound.reservation.expiry_height = EXPIRY;
            let rebound = AuthorizationBundle::seal(CUT_HEIGHT, rebound).unwrap();
            let conflict = recover_session(&EvmAdapter, &coordinator, &rebound, &cut_for(&rebound), &fee_bump, &r.ctx()).unwrap_err();
            assert_eq!(conflict.code(), "claim:ResourceConflict", "{stop:?}: even under a reservation for the bump");
            for (i, l) in v.iter().enumerate().filter(|(i, _)| quorum.contains(i) && stop != Stop::AfterClaim) {
                let err = l.claim_bound_nonce(&BoundNonceClaim { slot: slot.clone(), operation: op("op-a"), candidate_digest: candidate_digest(&fee_bump) }).unwrap_err();
                assert_eq!(err.code, ErrorCode::ResourceConflict, "validator {i}");
            }
            // A revoked authority stops recovery before anything else, even with a claim.
            let mut revoked = records_of(&bundle);
            revoked.authority.revoked = true;
            let revoked = AuthorizationBundle::seal(CUT_HEIGHT, revoked).unwrap();
            assert_eq!(
                recover_session(&EvmAdapter, &coordinator, &revoked, &cut_for(&revoked), &candidate, &r.ctx()).unwrap_err(),
                Refusal::Revoked
            );
            let refs: Vec<&dyn OneTimeStateLedger> = v.iter().map(|l| l as &dyn OneTimeStateLedger).collect();
            let before: Vec<u64> = v.iter().map(|l| l.sequence()).chain([coordinator.sequence()]).collect();
            let again = run_executor(&fresh_validators(5000 + case as u64 * 100 + reopen), &refs, &coordinator, &quorum, &format!("c{case}-r{reopen}"), &bundle, &candidate, &r.ctx(), Stop::Never);
            let sig = again.signature.clone().expect("recovery completes");
            assert_eq!(&recovered_sender(unsigned, &sig)[..], r.wallet.address.as_slice());
            if matches!(stop, Stop::AfterSignature | Stop::Never) || reopen == 2 {
                assert!(again.shares.is_empty(), "{stop:?} reopen {reopen}: a completed signature is returned, not signed again");
                assert_eq!(again.recovered_by.as_deref(), Some("va"), "{stop:?}: the completing validator answered from its ledger");
                assert_eq!(Some(&sig), signed.first(), "{stop:?}: the recorded signature");
            } else {
                signed.push(sig.clone());
            }
            let after: Vec<u64> = v.iter().map(|l| l.sequence()).chain([coordinator.sequence()]).collect();
            log.push(format!(
                "{stop:?} reopen {reopen}: shares {:?}, recovered by {:?}, ledger sequences {before:?} -> {after:?}, signature 0x{}",
                again.shares,
                again.recovered_by,
                hex(&sig.bytes.as_slice()[..8])
            ));
        }
        // Every signature ever produced is over the one authorized transaction.
        assert!(signed.iter().all(|s| recovered_sender(unsigned, s)[..] == *r.wallet.address.as_slice()));
        let (v, coordinator) = disk.open();
        // The coordinator records only its claim; the completing validator
        // (va) recorded the signature, so recovery never depended on the caller.
        assert_eq!(coordinator.bound_nonce(&slot).unwrap().unwrap().signature, None);
        let held = v[quorum[0]].bound_nonce(&slot).unwrap().unwrap();
        assert_eq!(held.signature.as_ref(), signed.first(), "{stop:?}: one recorded signature");
        for (i, l) in v.iter().enumerate() {
            let expect = quorum.contains(&i);
            assert_eq!(l.bound_nonce(&slot).unwrap().is_some(), expect, "{stop:?}: validator {i} claim");
        }
        log.push(format!("{stop:?}: signatures produced {}, recorded 1, candidate_digest {}", signed.len(), digest.to_hex()));
    }
    archive("recovery-boundaries.txt", &(log.join("\n") + "\n"));
}

// ---------------------------------------------------------------------------
// D81: the EIP-712 order
// ---------------------------------------------------------------------------

/// `keccak256` of the concatenation, with `alloy-primitives`, not the
/// code under test.
fn alloy_keccak(parts: &[&[u8]]) -> [u8; 32] {
    alloy_primitives::keccak256(parts.concat()).0
}

fn word(v: u64) -> [u8; 32] {
    let mut w = [0; 32];
    w[24..].copy_from_slice(&v.to_be_bytes());
    w
}

/// The EIP-712 digest of `o`, written out from the type strings.
fn independent_order_digest(o: &ExecutorOrder) -> (Hash32, Hash32, Hash32) {
    let action_type = alloy_keccak(&[b"ExecutorAction(uint8 role,bytes32 executor,bytes32 payloadDigest,bytes32 nonceSlot)"]);
    let slot_type = alloy_keccak(&[b"NonceSlot(string network,string account,uint64 nonce)"]);
    let actions: Vec<[u8; 32]> = o
        .actions
        .iter()
        .map(|a| {
            let slot = a.nonce_slot.as_ref().map_or([0; 32], |s| {
                alloy_keccak(&[&slot_type, &alloy_keccak(&[s.network.as_str().as_bytes()]), &alloy_keccak(&[s.account.as_bytes()]), &word(s.nonce)])
            });
            alloy_keccak(&[&action_type, &word(u64::from(a.role)), &a.executor.0, &a.payload_digest.0, &slot])
        })
        .collect();
    let order_type = alloy_keccak(&[
        b"ExecutorOrder(string operation,bytes32 wallet,uint64 walletRevision,bytes32 mandate,bytes32 uihRoot,string grantId,uint64 actionExpiryHeight,ExecutorAction[] actions)",
        b"ExecutorAction(uint8 role,bytes32 executor,bytes32 payloadDigest,bytes32 nonceSlot)",
    ]);
    let struct_hash = alloy_keccak(&[
        &order_type,
        &alloy_keccak(&[o.operation.as_str().as_bytes()]),
        &o.wallet.0 .0,
        &word(o.wallet_revision),
        &o.mandate.0,
        &o.uih_root.0,
        &alloy_keccak(&[o.grant_id.as_bytes()]),
        &word(o.action_expiry_height),
        &alloy_keccak(&[&actions.concat()]),
    ]);
    let domain = alloy_keccak(&[
        &alloy_keccak(&[b"EIP712Domain(string name,string version)"]),
        &alloy_keccak(&[b"UVM Executor Order"]),
        &alloy_keccak(&[b"0-provisional"]),
    ]);
    (Hash32(domain), Hash32(struct_hash), Hash32(alloy_keccak(&[b"\x19\x01", &domain, &struct_hash])))
}

/// One edit to an order, named in a test table.
type OrderEdit = Box<dyn Fn(&mut ExecutorOrder)>;

#[test]
fn d81_the_order_is_eip712_and_recovers_the_enrolled_owner() {
    let r = reference_registry();
    let (candidate, bundle) = reference_bundle(&r);
    let signed = bundle.order.clone().unwrap().record;
    let (domain, struct_hash, digest) = independent_order_digest(&signed.order);
    assert_eq!(order_domain_separator(), domain.0);
    assert_eq!(signed.order.struct_hash(), struct_hash.0);
    assert_eq!(signed.order.digest(), digest);
    let binding = ReservationBinding::decode(bundle.reservation.clone().unwrap().record.binding.as_slice()).unwrap();
    assert_eq!(binding.signed_order_digest, digest, "the binding commits to the EIP-712 digest");
    // Recover with alloy, independently of the module's k256 recovery.
    let sig = alloy_primitives::Signature::from_raw(signed.signature.as_slice()).unwrap();
    let owner = sig.recover_address_from_prehash(&alloy_primitives::B256::from(digest.0)).unwrap();
    assert_eq!(owner.as_slice(), evm_address(&compressed(ORDER_SECRET)));
    assert_eq!(recover_order_signer(&digest, signed.signature.as_slice()).unwrap(), owner.0 .0);
    // The action names the payload the validator derives from the bytes.
    let auth = verify(&bundle, &cut_for(&bundle)).unwrap();
    let checked = check_executor_candidate(&EvmAdapter, &candidate, &r.ctx(), &auth).unwrap();
    assert_eq!(payload_digest(&checked.payload).unwrap(), signed.order.actions[0].payload_digest);
    // Every field of the order changes the digest.
    let mut seen = std::collections::BTreeSet::from([digest]);
    let edits: Vec<OrderEdit> = vec![
        Box::new(|o| o.operation = op("op-b")),
        Box::new(|o| o.wallet = RootId(Hash32([0x9a; 32]))),
        Box::new(|o| o.wallet_revision += 1),
        Box::new(|o| o.mandate = Hash32([0x9b; 32])),
        Box::new(|o| o.uih_root = Hash32([0x9c; 32])),
        Box::new(|o| o.grant_id.push('0')),
        Box::new(|o| o.action_expiry_height += 1),
        Box::new(|o| o.actions[0].role = 2),
        Box::new(|o| o.actions[0].executor = Hash32([0x9d; 32])),
        Box::new(|o| o.actions[0].payload_digest = Hash32([0x9e; 32])),
        Box::new(|o| o.actions[0].nonce_slot.as_mut().unwrap().nonce += 1),
        Box::new(|o| o.actions[0].nonce_slot.as_mut().unwrap().account.push('0')),
        Box::new(|o| o.actions[0].nonce_slot.as_mut().unwrap().network = NetworkId::unchecked("evm-1")),
        Box::new(|o| o.actions[0].nonce_slot = None),
        Box::new(|o| o.actions.push(o.actions[0].clone())),
    ];
    for edit in &edits {
        let mut o = signed.order.clone();
        edit(&mut o);
        assert_eq!(o.digest(), independent_order_digest(&o).2);
        assert!(seen.insert(o.digest()));
    }
    archive(
        "order-eip712.txt",
        &format!(
            "domain EIP712Domain(string name,string version) name \"{ORDER_DOMAIN_NAME}\" version \"{ORDER_DOMAIN_VERSION}\"\ntype {ORDER_TYPE}\ndomain_separator {}\nstruct_hash {}\ndigest {}\nowner 0x{}\nsignature {}\n",
            domain.to_hex(),
            struct_hash.to_hex(),
            digest.to_hex(),
            hex(owner.as_slice()),
            hex(signed.signature.as_slice())
        ),
    );
}

/// oic-o01's EIP-712 vector (OIC `r0/pkg-oic-o01` at 6ddcc94, generated
/// with eth-account), copied unchanged: this module's encoder, signer and
/// recovery reproduce it byte for byte, so both executor paths verify one
/// order format. Field values follow o01's test
/// `the_order_signature_is_eip712_and_matches_an_independent_vector`.
#[test]
fn d81_the_order_encoding_matches_oic_o01s_independent_vector() {
    let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(fixtures().join("o01-order-eip712-vector.json")).unwrap()).unwrap();
    let field = |k: &str| v[k].as_str().unwrap().to_string();
    let slot = |network: &str, account: &str, nonce| Some(NativeNonceSlot { network: NetworkId::unchecked(network), account: account.into(), nonce });
    let slots = [None, slot("evm-11155111", &format!("0x{}", "ab".repeat(20)), 5), slot("solana-devnet", "8Wq7nonce/9Xvalue", 0)];
    let order = ExecutorOrder {
        operation: op("op-o01-eip712"),
        wallet: RootId(Hash32([0x11; 32])),
        wallet_revision: 7,
        mandate: Hash32([0x22; 32]),
        uih_root: Hash32([0x33; 32]),
        grant_id: field("grant_id"),
        action_expiry_height: 500,
        actions: slots
            .into_iter()
            .enumerate()
            .map(|(r, nonce_slot)| OrderAction { role: r as u8, executor: Hash32([0xa0 + r as u8; 32]), payload_digest: Hash32([0xb0 + r as u8; 32]), nonce_slot })
            .collect(),
    };
    for (r, a) in order.actions.iter().enumerate() {
        assert_eq!(hex(&nonce_slot_hash(a.nonce_slot.as_ref())), v["nonce_slots"][r].as_str().unwrap(), "nonce slot of role {r}");
    }
    assert_eq!(hex(&order_domain_separator()), field("domain_separator"));
    assert_eq!(hex(&order.struct_hash()), field("struct_hash"));
    assert_eq!(order.digest().to_hex(), field("digest"));
    let signature = sign_order([0x55; 32], &order.digest());
    assert_eq!(hex(signature.as_slice()), field("signature"), "RFC 6979 signatures agree byte for byte");
    assert_eq!(hex(&recover_order_signer(&order.digest(), signature.as_slice()).unwrap()), field("owner"));
}

// ---------------------------------------------------------------------------
// Review fixes: every round rechecks the sender and the authorization, and
// the validator records the completed signature itself
// ---------------------------------------------------------------------------

/// Open a session on va, vb and vc; return them with the first message va
/// must process (vb's round-1 broadcast or direct message to va).
fn open_three<'a>(
    vs: &'a [Cggmp24Secp256k1Provider],
    ledgers: &'a [Ledger],
    req: &ExecutorRequest<'_>,
    cut: &FinalizedCut,
    ctx: &oic_adapter_api::VerifyContext<'_>,
) -> (Vec<ExecutorValidator<'a>>, PeerMessage) {
    let validators: Vec<ExecutorValidator<'a>> = (0..3).map(|i| ExecutorValidator::new(&vs[i], &EvmAdapter, &ledgers[i], Epoch(1))).collect();
    let mut first = None;
    for v in &validators {
        let ProtocolStep::Send(out) = v.open(req, cut, ctx).unwrap() else { panic!("open sends round 1") };
        first = first.or(out.into_iter().find(|m| m.from == pid("vb") && m.to.as_ref().is_none_or(|to| *to == pid("va"))));
    }
    (validators, first.expect("vb sends va a round-1 message"))
}

#[test]
fn o02_09_every_round_rechecks_the_sender_and_the_authorization() {
    let dkg = executor_dkg();
    let r = registry(&dkg.descriptor, &REFERENCE);
    let (candidate, bundle) = reference_bundle(&r);
    let cut = cut_for(&bundle);
    let base = records_of(&bundle);
    let req = ExecutorRequest {
        session_id: SigningSessionId::unchecked("rounds"),
        bundle: &bundle,
        candidate: &candidate,
        participants: ["va", "vb", "vc"].iter().map(|p| pid(p)).collect(),
        k02: None,
    };
    let mut transcript = Vec::new();

    // Sender checks refuse the message and leave the session open.
    type MessageEdit = Box<dyn Fn(&mut PeerMessage)>;
    let senders: Vec<(&str, MessageEdit)> = vec![
        ("enrolled validator outside the session", Box::new(|m| m.from = pid("vd"))),
        ("unknown participant", Box::new(|m| m.from = pid("v9"))),
        ("user party", Box::new(|m| m.from = pid(&format!("sw-user:{}", "00".repeat(32))))),
        ("another session id", Box::new(|m| m.session_id = SigningSessionId::unchecked("other"))),
        ("another key", Box::new(|m| m.key_id = KeyId::unchecked("key-other"))),
        ("another key epoch", Box::new(|m| m.key_epoch = Epoch(2))),
    ];
    for (n, (name, edit)) in senders.iter().enumerate() {
        let vs = fresh_validators(6000 + 10 * n as u64);
        let ledgers: Vec<Ledger> = (0..3).map(|_| Ledger::new()).collect();
        let (validators, m) = open_three(&vs, &ledgers, &req, &cut, &r.ctx());
        let mut bad = m.clone();
        edit(&mut bad);
        let refusal = validators[0].advance(&req.session_id, &bad, &bundle, &cut).unwrap_err();
        assert_eq!(refusal.code(), "sender", "{name}: {refusal:?}");
        let writes = ledgers[0].writes();
        assert!(validators[0].advance(&req.session_id, &m, &bundle, &cut).is_ok(), "{name}: the session stays open for its real participants");
        assert!(ledgers[0].writes() <= writes + 1, "{name}");
        transcript.push(format!("{name} -> {} (session stays open)", refusal.code()));
    }

    // Authorization checks abort the session: no share, and later rounds find no session.
    let resealed = |f: &dyn Fn(&mut Records)| {
        let mut x = base.clone();
        f(&mut x);
        AuthorizationBundle::seal(CUT_HEIGHT, x).unwrap()
    };
    let rounds: Vec<(&str, AuthorizationBundle, FinalizedCut)> = vec![
        ("authority revoked", resealed(&|x| x.authority.revoked = true), cut),
        ("wallet revision advanced", resealed(&|x| x.authority.revision = 4), cut),
        ("grant revoked", resealed(&|x| x.grant.status = GrantStatus::Revoked), cut),
        ("grant settled", resealed(&|x| x.grant.status = GrantStatus::Settled), cut),
        ("executor epoch rotated", resealed(&|x| x.epoch.epoch = 2), cut),
        ("reservation settled", resealed(&|x| x.reservation.open = false), cut),
        ("head reached the expiry", bundle.clone(), FinalizedCut { head: EXPIRY, ..cut }),
        (
            "another binding, itself valid",
            resealed(&|x| {
                rebind(x, |b| b.uih_root = Hash32([0x3c; 32]));
                resign(x, |o| o.uih_root = Hash32([0x3c; 32]));
            }),
            cut,
        ),
        ("record missing from the fresh read", { let mut b = bundle.clone(); b.grant = None; b }, cut),
    ];
    for (n, (name, fresh, fresh_cut)) in rounds.iter().enumerate() {
        let fresh_cut = if fresh.state_root == bundle.state_root || fresh.grant.is_none() { *fresh_cut } else { cut_for(fresh) };
        let vs = fresh_validators(7000 + 10 * n as u64);
        let ledgers: Vec<Ledger> = (0..3).map(|_| Ledger::new()).collect();
        let (validators, m) = open_three(&vs, &ledgers, &req, &cut, &r.ctx());
        let writes = ledgers[0].writes();
        let refusal = validators[0].advance(&req.session_id, &m, fresh, &fresh_cut).unwrap_err();
        assert!(!matches!(refusal, Refusal::Sender(_) | Refusal::Session(_)), "{name}: {refusal:?}");
        assert_eq!(ledgers[0].writes(), writes, "{name}: the refusal writes nothing");
        let again = validators[0].advance(&req.session_id, &m, &bundle, &cut).unwrap_err();
        assert_eq!(again.code(), "session:NotFound", "{name}: the session was aborted");
        assert!(ledgers[0].inner.bound_nonce(&slot_of(&r, NONCE)).unwrap().unwrap().signature.is_none());
        transcript.push(format!("{name} -> {} (session aborted)", refusal.code()));
    }
    archive("round-rechecks.txt", &(transcript.join("\n") + "\n"));
}

#[test]
fn o02_10_the_validator_records_its_signature_and_answers_a_restart_with_it() {
    let dkg = executor_dkg();
    let r = registry(&dkg.descriptor, &REFERENCE);
    let (candidate, bundle) = reference_bundle(&r);
    let slot = slot_of(&r, NONCE);
    let disk = Disk::new();
    let first = {
        let (v, _) = disk.open();
        let refs: Vec<&dyn OneTimeStateLedger> = v.iter().map(|l| l as &dyn OneTimeStateLedger).collect();
        // No coordinator ledger keeps the result: an in-memory one is lost.
        run_executor(&fresh_validators(8000), &refs, &InMemoryLedger::new(), &[0, 1, 2], "record-1", &bundle, &candidate, &r.ctx(), Stop::TamperedShareFirst)
    };
    assert_eq!(first.refused.len(), 1, "the tampered assembly was refused first");
    let sig = first.signature.expect("signed");
    for reopen in 0..2 {
        let (v, _) = disk.open();
        assert_eq!(v[0].bound_nonce(&slot).unwrap().unwrap().signature.as_ref(), Some(&sig), "va recorded it durably");
        let before = v[0].sequence();
        let vs = fresh_validators(8100 + reopen);
        let va = ExecutorValidator::new(&vs[0], &EvmAdapter, &v[0], Epoch(1));
        let req = ExecutorRequest {
            session_id: SigningSessionId::unchecked(format!("record-r{reopen}")),
            bundle: &bundle,
            candidate: &candidate,
            participants: ["va", "vb", "vc"].iter().map(|p| pid(p)).collect(),
            k02: None,
        };
        assert_eq!(va.open(&req, &cut_for(&bundle), &r.ctx()).unwrap(), ProtocolStep::Complete(sig.clone()), "reopen {reopen}");
        assert_eq!(v[0].sequence(), before, "no new write and no session");
        // A validator that did not complete has no signature and would start a session.
        assert!(v[1].bound_nonce(&slot).unwrap().unwrap().signature.is_none());
    }
    // `complete` needs a session this validator shared in.
    let vs = fresh_validators(8200);
    let ledger = Ledger::new();
    let va = ExecutorValidator::new(&vs[0], &EvmAdapter, &ledger, Epoch(1));
    assert_eq!(va.complete(&SigningSessionId::unchecked("none"), &[]).unwrap_err().code(), "completion:NotFound");
}

// ---------------------------------------------------------------------------
// D96: the digest-bound claim holds every signer that shares the ledger
// ---------------------------------------------------------------------------

/// The o01 executor and o05 finalized executor claim a slot with
/// `claim_native_nonce(slot, operation)`, which carries no candidate digest.
/// On a slot a release0 validator bound to a digest, that claim is refused
/// for any operation, its own included, so a fee-bumped or otherwise changed
/// candidate cannot be signed at the nonce through another path. The
/// reverse order is refused too (D79).
#[test]
fn o02_08_a_bound_slot_refuses_the_generic_claim_of_every_other_signer_path() {
    let dkg = executor_dkg();
    let r = registry(&dkg.descriptor, &REFERENCE);
    let (candidate, bundle) = reference_bundle(&r);
    let cut = cut_for(&bundle);
    let slot = slot_of(&r, NONCE);
    let req = |id: &str| ExecutorRequest {
        session_id: SigningSessionId::unchecked(id),
        bundle: &bundle,
        candidate: &candidate,
        participants: ["va", "vb", "vc"].iter().map(|p| pid(p)).collect(),
        k02: None,
    };
    let disk = Disk::new();
    let claim = {
        let (v, _) = disk.open();
        let vs = fresh_validators(9000);
        let va = ExecutorValidator::new(&vs[0], &EvmAdapter, &v[0], Epoch(1));
        assert!(matches!(va.open(&req("cross-1"), &cut, &r.ctx()).unwrap(), ProtocolStep::Send(_)));
        v[0].bound_nonce(&slot).unwrap().unwrap().claim
    };
    for reopen in 0..2 {
        let (v, _) = disk.open();
        let shared: &dyn OneTimeStateLedger = &v[0];
        let before = v[0].sequence();
        for op in [claim.operation.clone(), OperationFamilyId::unchecked("op-other")] {
            let err = shared.claim_native_nonce(&slot, &op).unwrap_err();
            assert_eq!(err.code, ErrorCode::ResourceConflict, "reopen {reopen}, {op}: {err:?}");
        }
        // A signer holding the same digest is answered; another digest is not.
        shared.claim_bound_nonce(&claim).unwrap();
        let other = BoundNonceClaim { candidate_digest: Hash32([0x5a; 32]), ..claim.clone() };
        assert_eq!(shared.claim_bound_nonce(&other).unwrap_err().code, ErrorCode::ResourceConflict);
        assert_eq!(v[0].sequence(), before, "reopen {reopen}: nothing written");
        assert_eq!(v[0].bound_nonce(&slot).unwrap().unwrap().claim, claim, "reopen {reopen}: the binding is unchanged");
    }
    // Reverse order: a generic claim first, then release0 opens nothing.
    let ledger = InMemoryLedger::new();
    ledger.claim_native_nonce(&slot, &claim.operation).unwrap();
    let vs = fresh_validators(9100);
    let va = ExecutorValidator::new(&vs[0], &EvmAdapter, &ledger, Epoch(1));
    let refusal = va.open(&req("cross-2"), &cut, &r.ctx()).unwrap_err();
    assert!(matches!(refusal, Refusal::Claim(ref e) if e.code == ErrorCode::ResourceConflict), "{refusal:?}");
    assert!(ledger.bound_nonce(&slot).unwrap().is_none());
}
