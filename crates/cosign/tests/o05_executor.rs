//! O05.05 and O05.07 (uvm#2471, uvm#2473) under decision D83: the
//! executor-only signer, four validators at threshold three, no user party.
//! Not audited; never use with real funds.
//!
//! A 3-of-4 cggmp24 key is the committee's executor; its EVM address is the
//! funded account. Each three-member subset co-signs the synthetic Sepolia
//! transfer (1,000,000 wei, nonce 5, chain 11,155,111) through
//! [`ExecutorValidator`], and the signer is recovered with `k256` over
//! `keccak256(unsigned type-2 bytes)`. Singletons, pairs, a duplicate, a
//! foreign member and the user party are refused before any ledger write.
//! A revocation (a new authority revision) or the expiry between rounds
//! aborts the session with no share. The default [`SigningPolicy`] is this
//! executor-only path; the user-assisted `CosignValidator` stays available
//! behind the switch (its signing runs in `evm_cggmp24.rs` and
//! `solana_frost.rs`) and refuses the executor key.
//!
//! Verify: `cargo test --locked -p oic-cosign --test o05_executor`
mod common;
mod o05_support;

use common::*;
use k256::elliptic_curve::sec1::ToEncodedPoint;
use o05_support::{order_for, owner_address, sample, sign_order, KeyedCut, OrderedCut, CUT_KEY, OWNER_SECRET};
use oic_cosign::release0::{ExecutorOrder, ROLE_EVM};
use oic_adapter_api::{ChainAdapter, ChainProfile};
use oic_adapter_evm::evidence::*;
use oic_adapter_evm::{network_binding, transfer_call, EvmAdapter, EvmFeeModel, VERSION_TYPE2};
use oic_cosign::finalized_executor::*;
use oic_cosign::finalized::*;
use oic_cosign::*;
use oic_crypto_provider::*;
use oic_crypto_provider_cggmp24_secp256k1::{run_dkg, Cggmp24Secp256k1Provider, Primes};
use oic_domain_types::*;
use rand::rngs::StdRng;
use rand::SeedableRng;
use sha3::{Digest, Keccak256};
use std::collections::{BTreeMap, VecDeque};
use std::sync::OnceLock;

const EVM: SchemeId = SchemeId::EcdsaSecp256k1Keccak256Prehashed;
const NET: &str = "key-evm-exec";
const NETWORK: &str = "evm-11155111";
const CHAIN_ID: u64 = 11_155_111;
const NONCE: u64 = 5;
const FEE_CEILING: u128 = 10u128.pow(16);
const DEST: [u8; 20] = [0xde; 20];
const NAMES: [&str; 4] = ["v1", "v2", "v3", "v4"];
const SUBSETS: [[&str; 3]; 4] = [["v1", "v2", "v3"], ["v1", "v2", "v4"], ["v1", "v3", "v4"], ["v2", "v3", "v4"]];

fn root() -> RootId {
    RootId::from_canonical_address("0x8ba1f109551bd432803012645ac136ddd64dba72").unwrap()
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
    vs: Vec<Cggmp24Secp256k1Provider>,
    key: KeyDescriptor,
}

/// A 3-of-4 cggmp24 executor key, once per test binary. The fourth
/// validator's primes come from the user-share fixture.
fn enrolled() -> &'static Enrolled {
    static ENROLLED: OnceLock<Enrolled> = OnceLock::new();
    ENROLLED.get_or_init(|| {
        let vs: Vec<Cggmp24Secp256k1Provider> = NAMES
            .iter()
            .enumerate()
            .map(|(i, n)| {
                let p = Cggmp24Secp256k1Provider::for_scheme(EVM, pid(n), [0x71 + i as u8; 32], Box::new(StdRng::seed_from_u64(90 + i as u64))).unwrap();
                p.set_identity_key(identity_seed(n));
                p
            })
            .collect();
        for v in &vs {
            for n in NAMES.iter().filter(|n| **n != v.participant().as_str()) {
                v.set_peer_identity(&pid(n), identity_public(n)).unwrap();
            }
        }
        let mut primes: Vec<Primes> = serde_json::from_str(include_str!("../../crypto-provider-cggmp24-secp256k1/tests/fixtures/primes-128.json")).unwrap();
        let mut extra: Vec<Primes> = serde_json::from_str(include_str!("../../crypto-provider-cggmp24-secp256k1/tests/fixtures/primes-user-128.json")).unwrap();
        primes.push(extra.swap_remove(0));
        let refs: Vec<&Cggmp24Secp256k1Provider> = vs.iter().collect();
        let dkg = run_dkg(
            &refs,
            &KeygenCeremony {
                key_id: KeyId::unchecked(NET),
                key_epoch: Epoch(1),
                institution_id: InstitutionId::unchecked("inst"),
                environment_id: EnvironmentId::unchecked("dev"),
                participants: NAMES.iter().map(|n| pid(n)).collect(),
                threshold: 3,
                networks: vec![NetworkId::unchecked(NETWORK)],
                recovery_profile: "dkg".into(),
            },
            primes,
        )
        .unwrap();
        Enrolled { vs, key: dkg.descriptor }
    })
}

/// The EVM address of a compressed secp256k1 key, recomputed here.
fn evm_address(key: &[u8]) -> [u8; 20] {
    let pk = k256::PublicKey::from_sec1_bytes(key).unwrap();
    Keccak256::digest(&pk.to_encoded_point(false).as_bytes()[1..])[12..]
        .try_into()
        .unwrap()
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
    items.insert(
        KEY_BASE_FEE.to_string(),
        Bytes(10_000_000_000u128.to_be_bytes().to_vec()),
    );
    items.insert(
        KEY_PRIORITY_FEE.to_string(),
        Bytes(1_000_000_000u128.to_be_bytes().to_vec()),
    );
    items.insert(
        KEY_CHAIN_ID.to_string(),
        Bytes(CHAIN_ID.to_be_bytes().to_vec()),
    );
    items.insert(KEY_GENESIS_HASH.to_string(), Bytes(vec![0x25; 32]));
    items.insert(code_key(&sender), Bytes(EMPTY_CODE_HASH.to_vec()));
    let inventory = AllowanceInventory {
        owner: Bytes(sender.to_vec()),
        as_of_height: 1000,
        as_of_hash: Bytes(vec![7; 32]),
        entries: vec![],
    };
    items.insert(
        allowances_key(&sender),
        Bytes(oic_canonical_encoding::canonical_bytes(&inventory).unwrap()),
    );
    let call = transfer_call(&AssetKind::Native, &DEST, AMOUNT).unwrap();
    let estimate = GasEstimate {
        from: Bytes(sender.to_vec()),
        to: Bytes(call.to.to_vec()),
        value: Amount(call.value),
        data: Bytes(call.data),
        gas: 54_166,
    };
    items.insert(
        KEY_GAS_ESTIMATE.to_string(),
        Bytes(oic_canonical_encoding::canonical_bytes(&estimate).unwrap()),
    );
    Registry {
        wallet: wallet(
            &profile,
            key,
            sender.to_vec(),
            format!("0x{}", hex(&sender)),
        ),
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

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn slot(registry: &Registry) -> NativeNonceSlot {
    NativeNonceSlot {
        network: NetworkId::unchecked(NETWORK),
        account: format!("0x{}", hex(registry.wallet.address.as_slice())),
        nonce: NONCE,
    }
}

/// Recover the signer of `signature` (r || s || recid) over the type-2
/// signing digest of `unsigned` and check it is the wallet.
fn assert_signed_by_wallet(unsigned: &[u8], signature: &SignatureBytes, wallet: &[u8]) {
    let digest = Keccak256::digest(unsigned);
    let bytes = signature.bytes.as_slice();
    assert_eq!(bytes.len(), 65);
    let sig = k256::ecdsa::Signature::from_slice(&bytes[..64]).unwrap();
    let recid = k256::ecdsa::RecoveryId::from_byte(bytes[64]).unwrap();
    let key = k256::ecdsa::VerifyingKey::recover_from_prehash(&digest, &sig, recid).unwrap();
    assert_eq!(
        evm_address(key.to_encoded_point(true).as_bytes()),
        wallet,
        "the wallet address key signed it"
    );
}

/// The cut verifier for `f`: the keyed stand-in, authenticating the
/// owner's order for `f`'s candidate.
fn verifier(f: &Fixture) -> OrderedCut {
    ordered(f, order_for(&unsigned_binding(&f.registry, &f.candidate, 104, 7), Some(&f.candidate.signing_payloads[0])), OWNER_SECRET)
}

/// The cut authenticating `order` signed by `secret`, with the certified
/// binding naming `f`'s candidate digest and its executor address.
fn ordered(f: &Fixture, order: ExecutorOrder, secret: [u8; 32]) -> OrderedCut {
    OrderedCut {
        key: KeyedCut(CUT_KEY),
        order: AuthenticatedOrder {
            order: sign_order(secret, order),
            owner: owner_address(OWNER_SECRET),
            candidate_digest: oic_cosign::release0::candidate_digest(&f.candidate),
            executor: f.registry.wallet.address.clone(),
        },
    }
}

fn committee() -> Committee {
    SigningPolicy::default().committee(NAMES.iter().map(|n| pid(n)).collect(), 3, Epoch(1), KeyId::unchecked(NET)).unwrap()
}

fn unsigned_binding(r: &Registry, candidate: &Candidate, head: u64, revision: u64) -> Binding {
    let mut b = sample(committee().id(), NET, slot(r));
    b.wallet = root();
    b.operation = op("op-a");
    b.cut.head = head;
    b.authority_revision = revision;
    b.candidate_commitment = candidate_binding_commitment(candidate);
    b
}

/// The node's binding of op-a for `candidate`, at head `head`, naming the
/// owner's order for that candidate at revision 7.
fn binding_for(r: &Registry, candidate: &Candidate, head: u64, revision: u64) -> Binding {
    let mut b = unsigned_binding(r, candidate, head, revision);
    b.order_digest = order_for(&unsigned_binding(r, candidate, 104, 7), Some(&candidate.signing_payloads[0])).digest();
    KeyedCut(CUT_KEY).sign(b)
}

struct Fixture {
    registry: Registry,
    reserved: FinalizedReservation,
    candidate: Candidate,
}

fn fixture() -> Fixture {
    let registry = registry(&enrolled().key);
    let reserved = reservation(root(), "op-a", &registry, slot(&registry), FEE_CEILING);
    let candidate = EvmAdapter.build_candidate(&registry.build_ctx("cand-1", 1, "op-a", AMOUNT, FEE_CEILING)).unwrap();
    Fixture { registry, reserved, candidate }
}

/// What one session produced.
#[derive(Default)]
struct Outcome {
    shares: Vec<(ParticipantId, Bytes)>,
    /// Messages each validator processed.
    rounds: BTreeMap<ParticipantId, usize>,
    refusals: Vec<(ParticipantId, BindingRefusal)>,
}

/// Open `participants` on the members of `subset` and relay every message,
/// handing each validator `fresh(n)` as the binding of its `n`-th round.
fn session(
    f: &Fixture,
    ledgers: &[CountingLedger],
    source: &Reservations,
    id: &str,
    subset: &[&str],
    participants: &[&str],
    fresh: &dyn Fn(usize) -> Binding,
) -> Outcome {
    let e = enrolled();
    let v = verifier(f);
    let validators: Vec<ExecutorValidator<'_>> = subset
        .iter()
        .map(|n| {
            let i = NAMES.iter().position(|m| m == n).unwrap();
            ExecutorValidator::new(pid(n), SigningPolicy::Validator3of4, &e.vs[i], &EvmAdapter, &ledgers[i], source, Some(&v), committee(), Epoch(1)).unwrap()
        })
        .collect();
    let session_id = SigningSessionId::unchecked(id);
    let request = ExecutorRequest {
        session_id: session_id.clone(),
        candidate: &f.candidate,
        participants: participants.iter().map(|n| pid(n)).collect(),
        binding: binding_for(&f.registry, &f.candidate, 104, 7),
        k02: None,
    };
    let mut out = Outcome::default();
    let mut queue = VecDeque::new();
    for val in &validators {
        match val.open(&request, &f.registry.ctx()) {
            Ok(ProtocolStep::Send(m)) => queue.extend(m),
            Ok(other) => panic!("unexpected {other:?}"),
            Err(r) => out.refusals.push((val.participant.clone(), r)),
        }
    }
    if !out.refusals.is_empty() {
        for val in &validators {
            val.abort(&session_id);
        }
        return out;
    }
    while let Some(m) = queue.pop_front() {
        for val in validators.iter().filter(|v| v.participant != m.from && m.to.as_ref().is_none_or(|to| *to == v.participant)) {
            let n = out.rounds.entry(val.participant.clone()).or_default();
            *n += 1;
            match val.advance(&session_id, &m, &fresh(*n)) {
                Ok(ProtocolStep::Send(more)) => queue.extend(more),
                Ok(ProtocolStep::Share(s)) => out.shares.push((val.participant.clone(), s)),
                Ok(_) => {}
                Err(r) => out.refusals.push((val.participant.clone(), r)),
            }
        }
    }
    assert!(validators.iter().all(|v| v.open_sessions() == 0) || !out.refusals.is_empty());
    out
}

fn ledgers() -> Vec<CountingLedger> {
    (0..4).map(|_| CountingLedger::default()).collect()
}

#[test]
fn each_three_of_four_subset_signs_with_the_executor_key_alone() {
    let f = fixture();
    let e = enrolled();
    let executor_address = evm_address(e.key.public_key.bytes.as_slice());
    assert_eq!(f.registry.wallet.address.as_slice(), &executor_address);
    let fresh = |_| binding_for(&f.registry, &f.candidate, 104, 7);
    for subset in SUBSETS {
        // A fresh ledger for each subset: the fixture is reset.
        let ledgers = ledgers();
        let source = Reservations::of(&[&f.reserved]);
        let id = format!("exec-{}", subset.join(""));
        let out = session(&f, &ledgers, &source, &id, &subset, &subset, &fresh);
        assert!(out.refusals.is_empty(), "{subset:?}: {:?}", out.refusals);
        assert_eq!(out.shares.len(), 3, "{subset:?}");
        let first = NAMES.iter().position(|n| *n == subset[0]).unwrap();
        let signature = e.vs[first].aggregate(&SigningSessionId::unchecked(&id), &out.shares).unwrap();
        assert_signed_by_wallet(f.candidate.native_unsigned_bytes.as_slice(), &signature, &executor_address);
        // Only the subset took part; no user party exists to take a round.
        assert_eq!(out.rounds.keys().map(|p| p.as_str()).collect::<Vec<_>>(), subset.to_vec());
        for (i, n) in NAMES.iter().enumerate() {
            assert_eq!(ledgers[i].writes() > 0, subset.contains(n), "{subset:?}: {n}");
        }
    }
}

#[test]
fn pairs_singletons_duplicates_foreigners_and_the_user_get_no_ledger_write() {
    let f = fixture();
    let source = Reservations::of(&[&f.reserved]);
    let fresh = |_| binding_for(&f.registry, &f.candidate, 104, 7);
    let mut sets: Vec<Vec<&str>> = NAMES.iter().map(|n| vec![*n]).collect();
    for (i, a) in NAMES.iter().enumerate() {
        for b in &NAMES[i + 1..] {
            sets.push(vec![a, b]);
        }
    }
    sets.push(vec!["v1", "v1", "v2"]);
    sets.push(vec!["v1", "v2", "vx"]);
    sets.push(vec!["v1", "v2", "sw-user:11"]);
    assert_eq!(sets.len(), 4 + 6 + 3);
    for (k, set) in sets.iter().enumerate() {
        let ledgers = ledgers();
        let members: Vec<&str> = set.iter().copied().filter(|n| NAMES.contains(n)).collect::<std::collections::BTreeSet<_>>().into_iter().collect();
        let out = session(&f, &ledgers, &source, &format!("neg-{k}"), &members, set, &fresh);
        assert!(out.shares.is_empty(), "{set:?}");
        assert_eq!(out.refusals.len(), members.len(), "{set:?}: every member refused");
        assert!(out.refusals.iter().all(|(_, r)| matches!(r, BindingRefusal::Committee(_)) && r.before_ledger()), "{set:?}: {:?}", out.refusals);
        assert!(ledgers.iter().all(|l| l.writes() == 0), "{set:?}");
    }
}

#[test]
fn a_revocation_or_the_expiry_between_rounds_releases_no_share() {
    let f = fixture();
    let source = Reservations::of(&[&f.reserved]);
    for (case, fresh) in [
        ("revoked", Box::new(|n: usize| binding_for(&f.registry, &f.candidate, 104 + n as u64, if n >= 2 { 8 } else { 7 })) as Box<dyn Fn(usize) -> Binding>),
        ("expired", Box::new(|n: usize| binding_for(&f.registry, &f.candidate, if n >= 2 { 200 } else { 199 }, 7))),
    ] {
        let ledgers = ledgers();
        let out = session(&f, &ledgers, &source, &format!("rev-{case}"), &SUBSETS[0], &SUBSETS[0], &*fresh);
        assert!(out.shares.is_empty(), "{case}");
        assert!(!out.refusals.is_empty(), "{case}");
        for (_, r) in &out.refusals {
            match case {
                "revoked" => assert!(
                    matches!(r, BindingRefusal::Changed("authority_revision") | BindingRefusal::Cosign(CosignAbort::Session(_))),
                    "{case}: {r:?}"
                ),
                _ => assert!(matches!(r, BindingRefusal::Expired { expiry_height: 200, head_height: 200 } | BindingRefusal::Cosign(CosignAbort::Session(_))), "{case}: {r:?}"),
            }
        }
        // The claims stay: another operation cannot take the slot.
        for l in &ledgers[..3] {
            assert_eq!(l.claim_native_nonce(&slot(&f.registry), &op("op-b")).unwrap_err().code, ErrorCode::ResourceConflict, "{case}");
        }
    }
}

#[test]
fn a_message_from_outside_the_subset_is_refused_and_the_session_survives() {
    let f = fixture();
    let e = enrolled();
    let source = Reservations::of(&[&f.reserved]);
    let ledger = CountingLedger::default();
    let v = verifier(&f);
    let val = ExecutorValidator::new(pid("v1"), SigningPolicy::Validator3of4, &e.vs[0], &EvmAdapter, &ledger, &source, Some(&v), committee(), Epoch(1)).unwrap();
    let binding = binding_for(&f.registry, &f.candidate, 104, 7);
    let request = ExecutorRequest {
        session_id: SigningSessionId::unchecked("outsider"),
        candidate: &f.candidate,
        participants: SUBSETS[0].iter().map(|n| pid(n)).collect(),
        binding: binding.clone(),
        k02: None,
    };
    let first = match val.open(&request, &f.registry.ctx()).unwrap() {
        ProtocolStep::Send(m) => m[0].clone(),
        other => panic!("unexpected {other:?}"),
    };
    let mut forged = first.clone();
    forged.from = pid("v4");
    assert_eq!(val.advance(&request.session_id, &forged, &binding), Err(BindingRefusal::Committee(CommitteeRefusal::Unknown(pid("v4")))));
    forged.from = pid("v2");
    forged.key_epoch = Epoch(2);
    assert!(matches!(val.advance(&request.session_id, &forged, &binding), Err(BindingRefusal::Committee(CommitteeRefusal::MixedEpoch { .. }))));
    // A cggmp24 (ECDSA) session has no relay: a package from the FROST
    // relay's sender id is checked as a peer and refused.
    let mut relayed = first.clone();
    relayed.from = pid(EXECUTOR_RELAY);
    relayed.to = Some(pid("v1"));
    assert_eq!(val.advance(&request.session_id, &relayed, &binding), Err(BindingRefusal::Committee(CommitteeRefusal::Unknown(pid(EXECUTOR_RELAY)))));
    assert_eq!(val.open_sessions(), 1, "refused messages do not end the session");
    val.abort(&request.session_id);
    assert_eq!(val.open_sessions(), 0);
}

#[test]
fn executor_only_is_the_default_and_the_user_assisted_path_stays_behind_the_switch() {
    assert_eq!(SigningPolicy::default(), SigningPolicy::Validator3of4);
    assert!(SigningPolicy::default().executor_only());
    assert_eq!(SigningPolicy::default().shape(), (4, 3));
    assert_eq!(SigningPolicy::UserAssisted2of3.shape(), (3, 2));
    assert!(!SigningPolicy::UserAssisted2of3.executor_only());
    let three: Vec<ParticipantId> = NAMES[..3].iter().map(|n| pid(n)).collect();
    // Each policy refuses the other's committee shape.
    assert!(SigningPolicy::Validator3of4.committee(three.clone(), 2, Epoch(1), KeyId::unchecked(NET)).is_err());
    assert!(SigningPolicy::UserAssisted2of3.committee(three, 2, Epoch(1), KeyId::unchecked(NET)).is_ok());
    assert!(SigningPolicy::UserAssisted2of3.committee(NAMES.iter().map(|n| pid(n)).collect(), 3, Epoch(1), KeyId::unchecked(NET)).is_err());
    let f = fixture();
    // `check_candidate`, which `CosignValidator` runs, needs a user key.
    assert_eq!(check_candidate(&EvmAdapter, &f.candidate, &f.registry.ctx(), &f.reserved), Err(CosignAbort::NotUserKey));
    // The executor check accepts the same candidate and derives one payload.
    let checked = check_executor_candidate(&EvmAdapter, &f.candidate, &f.registry.ctx(), &f.reserved, &binding_for(&f.registry, &f.candidate, 104, 7), &verifier(&f), &committee()).unwrap();
    assert_eq!(checked.payload.required_key_id, KeyId::unchecked(NET));
    assert_eq!(checked.nonce_slot, slot(&f.registry));
    // Another candidate under the same binding is refused before the ledger.
    let mut other = f.candidate.clone();
    let mut raw = other.native_unsigned_bytes.0.clone();
    *raw.last_mut().unwrap() ^= 1;
    other.native_unsigned_bytes = Bytes(raw);
    assert_eq!(
        check_executor_candidate(&EvmAdapter, &other, &f.registry.ctx(), &f.reserved, &binding_for(&f.registry, &f.candidate, 104, 7), &verifier(&f), &committee()),
        Err(BindingRefusal::CandidateCommitment)
    );
}

/// Run the executor check with the cut authenticating `order` signed by
/// `secret`, under a binding naming `named` (the order's own digest when
/// `None`).
fn check_order(f: &Fixture, order: ExecutorOrder, secret: [u8; 32], named: Option<Hash32>) -> Result<ExecutorCandidate, BindingRefusal> {
    let mut b = unsigned_binding(&f.registry, &f.candidate, 104, 7);
    b.order_digest = named.unwrap_or_else(|| order.digest());
    let b = KeyedCut(CUT_KEY).sign(b);
    check_executor_candidate(&EvmAdapter, &f.candidate, &f.registry.ctx(), &f.reserved, &b, &ordered(f, order, secret), &committee())
}

/// A case name, the order, its signer, the digest the binding names
/// (`None`: the order's own) and the refused field.
type OrderCase = (&'static str, ExecutorOrder, [u8; 32], Option<Hash32>, &'static str);

#[test]
fn the_executor_check_refuses_an_order_that_does_not_authorize_this_payload() {
    let f = fixture();
    let base = unsigned_binding(&f.registry, &f.candidate, 104, 7);
    let good = order_for(&base, Some(&f.candidate.signing_payloads[0]));
    assert!(check_order(&f, good.clone(), OWNER_SECRET, None).is_ok());
    let edit = |change: &dyn Fn(&mut ExecutorOrder)| {
        let mut o = good.clone();
        change(&mut o);
        o
    };
    let other_slot = {
        let mut s = slot(&f.registry);
        s.nonce += 1;
        s
    };
    let cases: Vec<OrderCase> = vec![
        ("binding names another order", good.clone(), OWNER_SECRET, Some(Hash32([0x33; 32])), "digest"),
        ("signed by another key", good.clone(), [0x08; 32], None, "signature"),
        ("another wallet", edit(&|o| o.wallet = RootId(Hash32([0x99; 32]))), OWNER_SECRET, None, "wallet"),
        ("another operation", edit(&|o| o.operation = op("op-b")), OWNER_SECRET, None, "operation"),
        ("another revision", edit(&|o| o.wallet_revision = 6), OWNER_SECRET, None, "wallet_revision"),
        ("actions expired at the head", edit(&|o| o.action_expiry_height = 104), OWNER_SECRET, None, "expired"),
        ("no EVM action", edit(&|o| o.actions[0].role = ROLE_EVM + 1), OWNER_SECRET, None, "evm_action"),
        ("two EVM actions", edit(&|o| o.actions.push(o.actions[0].clone())), OWNER_SECRET, None, "evm_action"),
        ("another slot", edit(&|o| o.actions[0].nonce_slot = Some(other_slot.clone())), OWNER_SECRET, None, "evm_action"),
        ("another payload", order_for(&base, None), OWNER_SECRET, None, "payload_digest"),
    ];
    for (case, order, secret, named, field) in cases {
        let refused = check_order(&f, order, secret, named).unwrap_err();
        assert_eq!(refused, BindingRefusal::Order(field), "{case}");
        assert!(refused.before_ledger(), "{case}");
    }
    // A verifier that authenticates no owner order is refused.
    let b = binding_for(&f.registry, &f.candidate, 104, 7);
    assert!(matches!(
        check_executor_candidate(&EvmAdapter, &f.candidate, &f.registry.ctx(), &f.reserved, &b, &KeyedCut(CUT_KEY), &committee()),
        Err(BindingRefusal::Unverified(e)) if e.to_string().contains("authenticates no owner order")
    ));
}

#[test]
fn the_validator_refuses_to_build_without_a_verifier_or_with_another_policy_or_shape() {
    let f = fixture();
    let e = enrolled();
    let source = Reservations::of(&[&f.reserved]);
    let ledger = CountingLedger::default();
    let v = verifier(&f);
    let build = |policy, verifier: Option<&dyn CutVerifier>, committee| {
        ExecutorValidator::new(pid("v1"), policy, &e.vs[0], &EvmAdapter, &ledger, &source, verifier, committee, Epoch(1)).map(|_| ())
    };
    assert_eq!(build(SigningPolicy::Validator3of4, None, committee()), Err(ExecutorBuildRefusal::NoCutVerifier));
    assert_eq!(build(SigningPolicy::UserAssisted2of3, Some(&v), committee()), Err(ExecutorBuildRefusal::NotExecutorOnly(SigningPolicy::UserAssisted2of3)));
    let one = Committee::new(vec![pid("v1")], 1, Epoch(1), KeyId::unchecked(NET)).unwrap();
    let two_of_four = Committee::new(NAMES.iter().map(|n| pid(n)).collect(), 2, Epoch(1), KeyId::unchecked(NET)).unwrap();
    for c in [one, two_of_four] {
        assert!(matches!(build(SigningPolicy::Validator3of4, Some(&v), c), Err(ExecutorBuildRefusal::Committee(CommitteeRefusal::Invalid(_)))));
    }
    assert_eq!(build(SigningPolicy::Validator3of4, Some(&v), committee()), Ok(()));
    assert_eq!(ledger.writes(), 0);
}

/// The certified binding names the one candidate and the executor (D96):
/// a requester's commitment to other bytes, or a key of another executor,
/// is refused before the ledger even when every other check passes.
#[test]
fn the_certified_candidate_digest_and_executor_bind_the_co_sign() {
    let f = fixture();
    let b = binding_for(&f.registry, &f.candidate, 104, 7);
    let check = |v: &OrderedCut| check_executor_candidate(&EvmAdapter, &f.candidate, &f.registry.ctx(), &f.reserved, &b, v, &committee());
    let good = verifier(&f);
    assert!(check(&good).is_ok());
    // A certified digest of other bytes: the last byte flipped.
    let mut other = f.candidate.clone();
    *other.native_unsigned_bytes.0.last_mut().unwrap() ^= 1;
    let mut wrong_digest = verifier(&f);
    wrong_digest.order.candidate_digest = oic_cosign::release0::candidate_digest(&other);
    assert_ne!(wrong_digest.order.candidate_digest, good.order.candidate_digest);
    let refused = check(&wrong_digest).unwrap_err();
    assert_eq!(refused, BindingRefusal::Order("candidate_digest"));
    assert!(refused.before_ledger());
    // A certified executor that is not the address this key signs from.
    let mut wrong_executor = verifier(&f);
    wrong_executor.order.executor.0[0] ^= 1;
    let refused = check(&wrong_executor).unwrap_err();
    assert_eq!(refused, BindingRefusal::Order("executor"));
    assert!(refused.before_ledger());
}
