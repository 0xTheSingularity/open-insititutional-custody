//! D119 (0xTheSingularity/uvm#2135, #2138, #2148): an EVM action's
//! `payloadDigest` is the executed K02 mandate's digest (D100 (a)), and O01,
//! O02 and O05 check it with one shared check. Not audited; never use with
//! real funds.
//!
//! * K02's owner-signed fixture orders (uvm `r0/pkg-evm-order-account`
//!   `ba548b540`, `.orders`) hash, recover and derive their slots the same
//!   way in all three `ExecutorOrder` shapes.
//! * A disposable 3-of-4 cggmp24 executor key signs a K02 `executeSwap`,
//!   `executeBurn` and `executeDeposit` through O05's finalized executor
//!   with each three-member subset.
//! * Negative controls refuse before any ledger write: an action naming
//!   the outer transaction's payload digest, an order whose mandate is that
//!   digest, the executor's transaction-nonce slot instead of the account's
//!   order-nonce slot, a grant id that is not D107 hex, two EVM actions, a
//!   reserved spot binding that differs, missing K02 inputs, and a transfer
//!   reservation.
//! * A requester cannot say that the Base account admits the L1 account's
//!   deposit: O02 and O05 pin it with the reserved profile, and O01, which
//!   has no reservation, refuses deposits.
//!
//! Verify: `cargo test --locked -p oic-cosign --test d119_k02_mandate`

mod common;
mod o05_support;
#[path = "../../adapter-evm/tests/spot_fixtures/mod.rs"]
mod spot_fixtures;

use common::*;
use k256::elliptic_curve::sec1::ToEncodedPoint;
use o05_support::{KeyedCut, OrderedCut, CUT_KEY};
use oic_adapter_api::AuthorizationTarget;
use oic_adapter_evm::address::keccak256;
use oic_adapter_evm::evidence::{code_key, nonce_key, EMPTY_CODE_HASH};
use oic_adapter_evm::spot::envelope::native_balance_key;
use oic_adapter_evm::spot::order_account as oa;
use oic_adapter_evm::spot::profile::SpotProfile;
use oic_adapter_evm::tx::{Eip1559Tx, EvmTx};
use oic_adapter_evm::EvmAdapter;
use oic_cosign::executor::{self, Eip712OrderVerifier, ExecutorAbort, ExecutorAuthorities, ExecutorBinding, ExecutorRole, NativeCandidate, OrderTicket};
use oic_cosign::finalized::*;
use oic_cosign::finalized_executor::*;
use oic_cosign::mandate::*;
use oic_cosign::release0::{self, candidate_digest, payload_digest, recover_order_signer, ROLE_EVM};
use oic_cosign::spot::{SpotBinding, SpotField};
use oic_cosign::*;
use oic_crypto_provider::*;
use oic_crypto_provider_cggmp24_secp256k1::{run_dkg, Cggmp24Secp256k1Provider, Primes};
use oic_domain_types::*;
use rand::rngs::StdRng;
use rand::SeedableRng;
use serde_json::Value;
use spot_fixtures::{
    desk, desk_sk, envelope_expectation, k02_order, order_account_burn_scenario, order_account_deposit_scenario, order_account_scenario, profile_ref, put, repin, sign_order, DepositScenario, Net, Scenario,
    FEE_BUDGET, NONCE,
};
use std::collections::{BTreeMap, VecDeque};
use std::sync::OnceLock;

const EVM: SchemeId = SchemeId::EcdsaSecp256k1Keccak256Prehashed;
const NET: &str = "key-evm-k02";
const NAMES: [&str; 4] = ["v1", "v2", "v3", "v4"];
const SUBSETS: [[&str; 3]; 4] = [["v1", "v2", "v3"], ["v1", "v2", "v4"], ["v1", "v3", "v4"], ["v2", "v3", "v4"]];
const OPERATION: &str = "op-k02-swap";
/// The mandate's order nonce, apart from the executor's transaction nonce
/// ([`NONCE`], 7), so the two slots differ in account and nonce.
const ORDER_NONCE: u64 = 9;

fn hx(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap().trim_start_matches("0x")).unwrap()
}

fn h32(v: &Value) -> [u8; 32] {
    hx(v).try_into().unwrap()
}

fn root() -> RootId {
    RootId::from_canonical_address("0x8ba1f109551bd432803012645ac136ddd64dba72").unwrap()
}

fn grant() -> Hash32 {
    Hash32(keccak256(b"d119 enrollment"))
}

// ---------------------------------------------------------------------------
// K02's fixture orders (ba548b540 `.orders`)
// ---------------------------------------------------------------------------

fn vector() -> Value {
    serde_json::from_str(include_str!("../../adapter-evm/tests/vectors/k02_order_account_mandate_v0.json")).unwrap()
}

/// The vector's mandate header with `order_nonce`.
fn header(v: &Value, order_nonce: u64) -> (u64, [u8; 20], u64, [u8; 32], [u8; 32], u64) {
    let m = &v["mandate"];
    (m["network"].as_u64().unwrap(), hx(&v["account"]).try_into().unwrap(), m["grantId"].as_u64().unwrap(), h32(&m["entitlement"]), h32(&m["branch"]), order_nonce)
}

/// The calldata of each of K02's three vector mandates, carrying `order`.
fn vector_calls(v: &Value, order: &oa::ExecutorOrder) -> [(&'static str, [u8; 32], Vec<u8>); 3] {
    let a20 = |x: &Value| -> [u8; 20] { hx(x).try_into().unwrap() };
    let u = |x: &Value| u128::from(x.as_u64().unwrap());
    let (m, b, d) = (&v["mandate"], &v["burn"], &v["deposit"]);
    let deadline = m["deadline"].as_u64().unwrap();
    let (network, account, grant_id, entitlement, branch, _) = header(v, 0);
    let swap = oa::Mandate {
        network,
        account,
        grant_id,
        entitlement,
        branch,
        order_nonce: m["orderNonce"].as_u64().unwrap(),
        venue_kind: m["venueKind"].as_u64().unwrap() as u8,
        mapping_digest: h32(&m["mappingDigest"]),
        router: a20(&m["router"]),
        spender: a20(&m["spender"]),
        pool: a20(&m["pool"]),
        token_in: a20(&m["tokenIn"]),
        token_out: a20(&m["tokenOut"]),
        fee: m["fee"].as_u64().unwrap() as u32,
        recipient: a20(&m["recipient"]),
        max_in: u(&m["maxIn"]),
        max_fee: u(&m["maxFee"]),
        fee_recipient: a20(&m["feeRecipient"]),
        min_out: u(&m["minOut"]),
        net_min_out: u(&m["netMinOut"]),
        max_outside_cost: u(&m["maxOutsideCost"]),
        deadline,
    };
    let burn = oa::BurnMandate {
        network,
        account,
        grant_id,
        entitlement,
        branch,
        order_nonce: b["orderNonce"].as_u64().unwrap(),
        messenger: a20(&b["messenger"]),
        burn_token: a20(&b["burnToken"]),
        amount: u(&b["amount"]),
        destination_domain: b["destinationDomain"].as_u64().unwrap() as u32,
        mint_recipient: h32(&b["mintRecipient"]),
        destination_caller: h32(&b["destinationCaller"]),
        max_fee: u(&b["maxFee"]),
        min_finality_threshold: b["minFinalityThreshold"].as_u64().unwrap() as u32,
        deadline,
    };
    let deposit = oa::DepositMandate {
        network,
        account,
        grant_id,
        entitlement,
        branch,
        order_nonce: d["orderNonce"].as_u64().unwrap(),
        portal: a20(&d["portal"]),
        to: a20(&d["to"]),
        value: u(&d["value"]),
        gas_limit: d["gasLimit"].as_u64().unwrap(),
        data_hash: h32(&d["dataHash"]),
        deadline,
    };
    let sig = |x: &Value| hx(&x["signature"]);
    [
        ("swap", swap.digest(), oa::encode_execute_swap(&oa::ExecuteSwap { order: order.clone(), mandate: swap, signature: sig(&v["orders"]["swap"]), fee: 0, venue_call: vec![] })),
        ("burn", burn.digest(), oa::encode_execute_burn(&oa::ExecuteBurn { order: order.clone(), mandate: burn, signature: sig(&v["orders"]["burn"]) })),
        ("deposit", deposit.digest(), oa::encode_execute_deposit(&oa::ExecuteDeposit { order: order.clone(), mandate: deposit, signature: sig(&v["orders"]["deposit"]), data: hx(&d["data"]) })),
    ]
}

/// A type-2 transaction from any executor to `to` carrying `data`.
fn tx_bytes(chain_id: u64, to: [u8; 20], nonce: u64, data: Vec<u8>) -> Vec<u8> {
    EvmTx::Type2(Eip1559Tx { chain_id, nonce, max_priority_fee_per_gas: 1, max_fee_per_gas: 2, gas_limit: 300_000, to, value: 0, data, access_list: vec![] }).encode_unsigned()
}

#[test]
fn k02_vector_orders_hash_recover_and_name_the_slot_their_call_spends() {
    let v = vector();
    let o = &v["orders"];
    let owner: [u8; 20] = hx(&v["owner"]).try_into().unwrap();
    assert_eq!(release0::order_domain_separator(), h32(&o["domainSeparator"]));
    assert_eq!(executor::eip712::domain_separator(), h32(&o["domainSeparator"]));
    let grant_id = o["grantId"].as_str().unwrap();
    assert!(is_grant_id(grant_id), "D107: 64 lowercase hex digits");
    let account: [u8; 20] = hx(&v["account"]).try_into().unwrap();
    let mandate_digests = [("swap", &v["digest"]), ("burn", &v["burn"]["digest"]), ("deposit", &v["deposit"]["digest"])];
    for ((name, top), (call, recomputed, data)) in mandate_digests.into_iter().zip(vector_calls(&v, &oa_order(&release0_order_from(&v, "swap")))) {
        assert_eq!(name, call);
        let x = &o[name];
        let mandate = h32(&x["mandate"]);
        // The order names the mandate K02's own vector signed and the adapter recomputes.
        assert_eq!(mandate, h32(top), "{name}");
        assert_eq!(mandate, recomputed, "{name}");
        let slot = NativeNonceSlot {
            network: NetworkId::unchecked(x["nonceSlot"]["network"].as_str().unwrap()),
            account: x["nonceSlot"]["account"].as_str().unwrap().into(),
            nonce: x["nonceSlot"]["nonce"].as_u64().unwrap(),
        };
        assert_eq!(slot.nonce, x["orderNonce"].as_u64().unwrap(), "{name}");
        assert_eq!(release0::nonce_slot_hash(Some(&slot)), h32(&x["nonceSlot"]["hash"]), "{name}");
        assert_eq!(executor::eip712::hash_nonce_slot(Some(&slot)), h32(&x["nonceSlot"]["hash"]), "{name}");

        // O02/O05 shape, O01 shape and the adapter's calldata shape agree on
        // the struct hash and digest, and the owner signed that digest.
        let order = release0_order_from(&v, name);
        assert_eq!(order.struct_hash(), h32(&x["structHash"]), "{name}");
        assert_eq!(order.digest().0, h32(&x["digest"]), "{name}");
        assert_eq!(o01_order(&order).digest().unwrap(), order.digest(), "{name}");
        assert_eq!(oa_order(&order).digest(), order.digest().0, "{name}");
        assert_eq!(recover_order_signer(&order.digest(), &hx(&x["signature"])), Some(owner), "{name}");

        // The slot comes from the bytes: the account the transaction calls and
        // the mandate's order nonce, never the executor's transaction nonce.
        let bytes = tx_bytes(1, account, 42, data);
        let (derived, funded) = k02_nonce_slot(&NetworkId::unchecked("evm-1"), &bytes).unwrap();
        assert_eq!(derived, slot, "{name}");
        assert_eq!(funded.as_slice(), account, "{name}");
    }
}

/// K02's fixture order for `name` (`.orders.<name>`), in the O02/O05 shape.
fn release0_order_from(v: &Value, name: &str) -> release0::ExecutorOrder {
    let o = &v["orders"];
    let x = &o[name];
    release0::ExecutorOrder {
        operation: OperationFamilyId::unchecked(o["operation"].as_str().unwrap()),
        wallet: RootId(Hash32(h32(&o["wallet"]))),
        wallet_revision: 1,
        mandate: Hash32(h32(&x["mandate"])),
        uih_root: Hash32(h32(&v["mandate"]["entitlement"])),
        grant_id: o["grantId"].as_str().unwrap().into(),
        action_expiry_height: 1000,
        actions: vec![release0::OrderAction {
            role: ROLE_EVM,
            executor: Hash32(h32(&o["executor"])),
            payload_digest: Hash32(h32(&x["mandate"])),
            nonce_slot: Some(NativeNonceSlot {
                network: NetworkId::unchecked(x["nonceSlot"]["network"].as_str().unwrap()),
                account: x["nonceSlot"]["account"].as_str().unwrap().into(),
                nonce: x["nonceSlot"]["nonce"].as_u64().unwrap(),
            }),
        }],
    }
}

/// The same order in O01's shape.
fn o01_order(o: &release0::ExecutorOrder) -> executor::ExecutorOrder {
    let role = |r: u8| match r {
        0 => ExecutorRole::Invocation,
        1 => ExecutorRole::EvmExecution,
        _ => ExecutorRole::SolanaExecution,
    };
    executor::ExecutorOrder {
        operation: o.operation.clone(),
        wallet: o.wallet,
        wallet_revision: o.wallet_revision,
        mandate: o.mandate,
        uih_root: o.uih_root,
        grant_id: o.grant_id.clone(),
        action_expiry_height: o.action_expiry_height,
        actions: o.actions.iter().map(|a| executor::OrderAction { role: role(a.role), executor: a.executor, payload_digest: a.payload_digest, nonce_slot: a.nonce_slot.clone() }).collect(),
    }
}

/// The same order as the K02 calldata carries it.
fn oa_order(o: &release0::ExecutorOrder) -> oa::ExecutorOrder {
    oa::ExecutorOrder {
        operation: o.operation.as_str().into(),
        wallet: o.wallet.0 .0,
        wallet_revision: o.wallet_revision,
        mandate: o.mandate.0,
        uih_root: o.uih_root.0,
        grant_id: o.grant_id.clone(),
        action_expiry_height: o.action_expiry_height,
        actions: o.actions.iter().map(|a| oa::ExecutorAction { role: a.role, executor: a.executor.0, payload_digest: a.payload_digest.0, nonce_slot: release0::nonce_slot_hash(a.nonce_slot.as_ref()) }).collect(),
    }
}

// ---------------------------------------------------------------------------
// A K02 swap under a disposable 3-of-4 executor key
// ---------------------------------------------------------------------------

fn identity_seed(name: &str) -> [u8; 32] {
    let mut seed = [0x40; 32];
    seed[..name.len()].copy_from_slice(name.as_bytes());
    seed
}

struct Enrolled {
    vs: Vec<Cggmp24Secp256k1Provider>,
    key: KeyDescriptor,
}

/// A disposable 3-of-4 cggmp24 key on `evm-1` and `evm-8453`, generated once
/// per test binary from fixed seeds and the test prime fixtures.
fn enrolled() -> &'static Enrolled {
    static ENROLLED: OnceLock<Enrolled> = OnceLock::new();
    ENROLLED.get_or_init(|| {
        let vs: Vec<Cggmp24Secp256k1Provider> = NAMES
            .iter()
            .enumerate()
            .map(|(i, n)| {
                let p = Cggmp24Secp256k1Provider::for_scheme(EVM, pid(n), [0x91 + i as u8; 32], Box::new(StdRng::seed_from_u64(190 + i as u64))).unwrap();
                p.set_identity_key(identity_seed(n));
                p
            })
            .collect();
        for v in &vs {
            for n in NAMES.iter().filter(|n| **n != v.participant().as_str()) {
                v.set_peer_identity(&pid(n), ed25519_dalek::SigningKey::from_bytes(&identity_seed(n)).verifying_key().to_bytes()).unwrap();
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
                environment_id: EnvironmentId::unchecked("isolated"),
                participants: NAMES.iter().map(|n| pid(n)).collect(),
                threshold: 3,
                networks: vec![Net::Ethereum.network_id(), Net::Base.network_id()],
                recovery_profile: "dkg".into(),
            },
            primes,
        )
        .unwrap();
        Enrolled { vs, key: dkg.descriptor }
    })
}

fn evm_address(key: &[u8]) -> [u8; 20] {
    let pk = k256::PublicKey::from_sec1_bytes(key).unwrap();
    keccak256(&pk.to_encoded_point(false).as_bytes()[1..])[12..].try_into().unwrap()
}

/// The three calls an executor makes on a K02 account.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Call {
    /// `executeSwap` on Ethereum.
    Swap,
    /// `executeBurn` on Base.
    Burn,
    /// `executeDeposit` on Ethereum.
    Deposit,
}

const CALLS: [Call; 3] = [Call::Swap, Call::Burn, Call::Deposit];

impl Call {
    fn net(self) -> Net {
        match self {
            Call::Burn => Net::Base,
            Call::Swap | Call::Deposit => Net::Ethereum,
        }
    }
}

/// One K02 call ready for an executor co-sign.
struct K02 {
    call: Call,
    order: release0::ExecutorOrder,
    signed: release0::SignedOrder,
    candidate: Candidate,
    registry: Registry,
    inputs: K02Inputs,
    /// The slot the order's EVM action names and the reservation binds.
    slot: NativeNonceSlot,
    spot: SpotBinding,
    executor: [u8; 20],
}

/// The unsigned outer transaction of `call`, carrying `order`.
fn carry(call: Call, s: &mut Scenario, d: &DepositScenario, order: oa::ExecutorOrder, signature: Vec<u8>) -> Vec<u8> {
    match call {
        Call::Deposit => {
            let mut tx = s.tx.clone();
            tx.data = d.calldata(order, signature);
            return EvmTx::Type2(tx).encode_unsigned();
        }
        Call::Swap => {
            let c = s.swap.as_mut().unwrap();
            (c.order, c.signature) = (order, signature);
        }
        Call::Burn => {
            let c = s.burn.as_mut().unwrap();
            (c.order, c.signature) = (order, signature);
        }
    }
    s.bytes()
}

/// The adapter's fixture of `call` with the 3-of-4 key as the profile's
/// executor and order nonce [`ORDER_NONCE`], under an owner order built by
/// K02's rules (D107 grant id, the mandate as payload digest, the call's
/// account and order nonce as slot). `edit` changes the order before the
/// owner signs it and the call carries it.
fn k02(call: Call, edit: impl FnOnce(&mut release0::ExecutorOrder, &NativeSigningPayload)) -> K02 {
    k02_deposit(call, order_account_deposit_scenario(), edit)
}

/// [`k02`] with the deposit fixture `d`.
fn k02_deposit(call: Call, mut d: DepositScenario, edit: impl FnOnce(&mut release0::ExecutorOrder, &NativeSigningPayload)) -> K02 {
    let net = call.net();
    let key = &enrolled().key;
    let executor = evm_address(key.public_key.bytes.as_slice());
    let mut s = if call == Call::Burn { order_account_burn_scenario() } else { order_account_scenario(net) };
    if call == Call::Deposit {
        s.enrolled = vec![d.l1.clone()];
    }
    s.enrolled[0].executor = Bytes(executor.to_vec());
    s.enrolled[0].executor_epoch = key.key_epoch.0;
    repin(&mut s);
    s.key = key.clone();
    put(&mut s.evidence.items, nonce_key(&executor), NONCE.to_be_bytes());
    put(&mut s.evidence.items, code_key(&executor), EMPTY_CODE_HASH);
    put(&mut s.evidence.items, native_balance_key(&executor), (10u128.pow(17)).to_be_bytes());
    s.oa_terms().order_nonce = ORDER_NONCE;
    d.mandate.order_nonce = ORDER_NONCE;
    d.refs.order_nonce = ORDER_NONCE;
    let (mandate, entitlement) = match call {
        Call::Swap => {
            s.mandate().order_nonce = ORDER_NONCE;
            (s.mandate().digest(), s.mandate().entitlement)
        }
        Call::Burn => {
            s.burn_mandate().order_nonce = ORDER_NONCE;
            (s.burn_mandate().digest(), s.burn_mandate().entitlement)
        }
        Call::Deposit => (d.mandate.digest(), d.mandate.entitlement),
    };
    let outer = |bytes: &[u8]| NativeSigningPayload {
        payload_index: 0,
        scheme_id: EVM,
        message_or_digest: Bytes(EvmTx::decode_unsigned(bytes).unwrap().signing_digest().to_vec()),
        required_key_id: key.key_id.clone(),
        native_signing_context: oic_adapter_evm::SIGNING_CONTEXT_TYPE2.into(),
    };
    // An order the call carries cannot name the digest of that same call,
    // so `edit` sees the payload of the call while it carries another order.
    let other = k02_order(mandate);
    let signature = sign_order(&desk_sk(), &other);
    let unembedded = carry(call, &mut s, &d, other, signature);
    let (slot, _) = k02_nonce_slot(&net.network_id(), &unembedded).unwrap();
    let mandate = Hash32(mandate);
    let mut order = release0::ExecutorOrder {
        operation: op(OPERATION),
        wallet: root(),
        wallet_revision: 7,
        mandate,
        uih_root: Hash32(entitlement),
        grant_id: grant().to_hex(),
        action_expiry_height: 200,
        actions: vec![release0::OrderAction { role: ROLE_EVM, executor: Hash32(keccak256(b"k02 evm executor")), payload_digest: mandate, nonce_slot: Some(slot.clone()) }],
    };
    edit(&mut order, &outer(&unembedded));
    let signed = o05_support::sign_order(desk_sk().to_bytes().into(), order.clone());
    s.oa_terms().order_digest = order.digest().0;
    d.refs.order_digest = order.digest().0;
    let bytes = carry(call, &mut s, &d, oa_order(&order), signed.signature.as_slice().to_vec());
    let candidate = Candidate {
        candidate_id: CandidateId::unchecked("k02-call"),
        candidate_revision: 1,
        intent_id: IntentId::unchecked("intent-k02"),
        operation_family_id: op(OPERATION),
        chain_profile_id: s.chain.chain_profile_id.clone(),
        adapter_id: AdapterId::unchecked("evm"),
        adapter_version: "1".into(),
        native_unsigned_bytes: Bytes(bytes.clone()),
        signing_payloads: vec![outer(&bytes)],
        evidence_bundle_hash: Hash32::ZERO,
        built_at: UnixSeconds(1_700_000_010),
    };
    let profile = s.chain.clone();
    let registry = Registry {
        wallet: wallet(&profile, key, executor.to_vec(), format!("0x{}", hex::encode(executor))),
        destination: destination(&profile, vec![0xde; 20], "0xde".into()),
        evidence: s.evidence.clone(),
        asset: Asset {
            asset_id: AssetId::unchecked("eth"),
            network_id: profile.network_id.clone(),
            asset: AssetKind::Native,
            decimals: 18,
            symbol: "ETH".into(),
            behavior: AssetBehaviorProfile::Standard,
        },
        profile,
        key: key.clone(),
    };
    let (k02_call, permitted_action) = match call {
        Call::Swap => (K02Call::Spot(Box::new(s.order.clone())), "UniswapV3ExactInputSingle"),
        Call::Burn => (K02Call::Spot(Box::new(s.order.clone())), "CctpV2DepositForBurn"),
        Call::Deposit => (
            K02Call::Deposit(Box::new(K02Deposit { profile_ref: profile_ref(&s.enrolled[0]), envelope: envelope_expectation(), plan: d.plan, refs: d.refs })),
            "OpPortalDeposit",
        ),
    };
    let inputs = K02Inputs { enrolled: s.enrolled.clone(), manifest: s.manifest.clone(), policy: s.policy, call: k02_call };
    let slot = order.actions.first().and_then(|a| a.nonce_slot.clone()).unwrap_or(slot);
    let spot = SpotBinding {
        order_digest: order.digest(),
        mandate_digest: mandate,
        wallet_revision: 7,
        executor_epoch: key.key_epoch.0,
        funded_account: Bytes(net.funded().to_vec()),
        uth_manifest_digest: s.manifest.digest().unwrap(),
        profile_digest: s.enrolled[0].digest().unwrap(),
        permitted_action: permitted_action.into(),
        candidate_digest: candidate_digest(&candidate),
    };
    K02 { call, order, signed, candidate, registry, inputs, slot, spot, executor }
}

fn committee() -> Committee {
    SigningPolicy::default().committee(NAMES.iter().map(|n| pid(n)).collect(), 3, Epoch(1), KeyId::unchecked(NET)).unwrap()
}

/// The node's binding of the reservation, signed by the keyed cut.
fn binding(k: &K02) -> Binding {
    let mut b = o05_support::sample(committee().id(), NET, k.slot.clone());
    b.wallet = root();
    b.operation = op(OPERATION);
    b.order_digest = k.order.digest();
    b.candidate_commitment = candidate_binding_commitment(&k.candidate);
    KeyedCut(CUT_KEY).sign(b)
}

fn reservation(k: &K02, target: CosignTarget) -> FinalizedReservation {
    FinalizedReservation {
        expectation: CosignExpectation {
            wallet: root(),
            operation: op(OPERATION),
            network: k.call.net().network_id(),
            asset: AssetKind::Native,
            target,
            amount: Amount(0),
            fee_ceiling: Amount(FEE_BUDGET),
            nonce_slot: k.slot.clone(),
            expiry_height: EXPIRY,
            reservation_height: RESERVED_AT,
        },
        heights: HEIGHTS,
    }
}

fn spot_reservation(k: &K02) -> FinalizedReservation {
    reservation(k, CosignTarget::Spot(Box::new(k.spot.clone())))
}

fn cut(k: &K02) -> OrderedCut {
    OrderedCut {
        key: KeyedCut(CUT_KEY),
        order: AuthenticatedOrder { order: k.signed.clone(), owner: desk(), candidate_digest: candidate_digest(&k.candidate), executor: Bytes(k.executor.to_vec()) },
    }
}

/// Open the members of `subset` on `k` against `reserved`, with `inputs`,
/// and relay every message. Returns the shares and the refusals.
fn session(k: &K02, reserved: &FinalizedReservation, inputs: Option<&K02Inputs>, ledgers: &[CountingLedger], id: &str, subset: &[&str]) -> (Vec<(ParticipantId, Bytes)>, Vec<BindingRefusal>) {
    let e = enrolled();
    let source = Reservations::of(&[reserved]);
    let v = cut(k);
    let validators: Vec<ExecutorValidator<'_>> = subset
        .iter()
        .map(|n| {
            let i = NAMES.iter().position(|m| m == n).unwrap();
            ExecutorValidator::new(pid(n), SigningPolicy::Validator3of4, &e.vs[i], &EvmAdapter, &ledgers[i], &source, Some(&v), committee(), Epoch(1)).unwrap()
        })
        .collect();
    let session_id = SigningSessionId::unchecked(id);
    let b = binding(k);
    let request = ExecutorRequest { session_id: session_id.clone(), candidate: &k.candidate, participants: subset.iter().map(|n| pid(n)).collect(), binding: b.clone(), k02: inputs };
    let (mut shares, mut refusals, mut queue) = (Vec::new(), Vec::new(), VecDeque::new());
    for val in &validators {
        match val.open(&request, &k.registry.ctx()) {
            Ok(ProtocolStep::Send(m)) => queue.extend(m),
            Ok(other) => panic!("unexpected {other:?}"),
            Err(r) => refusals.push(r),
        }
    }
    if !refusals.is_empty() {
        validators.iter().for_each(|v| v.abort(&session_id));
        return (shares, refusals);
    }
    while let Some(m) = queue.pop_front() {
        for val in validators.iter().filter(|v| v.participant != m.from && m.to.as_ref().is_none_or(|to| *to == v.participant)) {
            match val.advance(&session_id, &m, &b) {
                Ok(ProtocolStep::Send(more)) => queue.extend(more),
                Ok(ProtocolStep::Share(s)) => shares.push((val.participant.clone(), s)),
                Ok(_) => {}
                Err(r) => refusals.push(r),
            }
        }
    }
    (shares, refusals)
}

fn ledgers() -> Vec<CountingLedger> {
    (0..4).map(|_| CountingLedger::default()).collect()
}

/// Every three-member subset signs `call` with the executor key alone.
fn each_subset_signs(call: Call) {
    let k = k02(call, |_, _| {});
    assert_eq!((k.slot.network.clone(), k.slot.account.as_str(), k.slot.nonce), (call.net().network_id(), format!("0x{}", hex::encode(call.net().funded())).as_str(), ORDER_NONCE));
    let reserved = spot_reservation(&k);
    let e = enrolled();
    for subset in SUBSETS {
        let ledgers = ledgers();
        let id = format!("k02-{call:?}-{}", subset.join(""));
        let (shares, refusals) = session(&k, &reserved, Some(&k.inputs), &ledgers, &id, &subset);
        assert!(refusals.is_empty(), "{subset:?}: {refusals:?}");
        assert_eq!(shares.len(), 3, "{subset:?}");
        let first = NAMES.iter().position(|n| *n == subset[0]).unwrap();
        let signature = e.vs[first].aggregate(&SigningSessionId::unchecked(&id), &shares).unwrap();
        // The threshold signature recovers the executor over keccak256 of the
        // unsigned type-2 bytes: the outer transaction the account receives.
        let digest = keccak256(k.candidate.native_unsigned_bytes.as_slice());
        let b = signature.bytes.as_slice();
        let sig = k256::ecdsa::Signature::from_slice(&b[..64]).unwrap();
        let recovered = k256::ecdsa::VerifyingKey::recover_from_prehash(&digest, &sig, k256::ecdsa::RecoveryId::from_byte(b[64]).unwrap()).unwrap();
        assert_eq!(evm_address(recovered.to_encoded_point(true).as_bytes()), k.executor, "{subset:?}");
        for (i, n) in NAMES.iter().enumerate() {
            assert_eq!(ledgers[i].writes() > 0, subset.contains(n), "{subset:?}: {n}");
        }
        // The claim is the account's order-nonce slot: another operation cannot take it.
        assert_eq!(ledgers[first].claim_native_nonce(&k.slot, &op("op-other")).unwrap_err().code, ErrorCode::ResourceConflict);
    }
}

#[test]
fn each_three_of_four_subset_signs_the_k02_swap() {
    each_subset_signs(Call::Swap);
}

#[test]
fn each_three_of_four_subset_signs_the_k02_burn() {
    each_subset_signs(Call::Burn);
}

#[test]
fn each_three_of_four_subset_signs_the_k02_deposit() {
    each_subset_signs(Call::Deposit);
}

/// Every validator of the first subset refuses `k` before its ledger.
fn refused_before_ledger(k: &K02, reserved: &FinalizedReservation, inputs: Option<&K02Inputs>, case: &str) -> BindingRefusal {
    let ledgers = ledgers();
    let (shares, refusals) = session(k, reserved, inputs, &ledgers, case, &SUBSETS[0]);
    assert!(shares.is_empty(), "{case}");
    assert_eq!(refusals.len(), 3, "{case}: every member refuses");
    assert!(refusals.iter().all(|r| r.before_ledger() && *r == refusals[0]), "{case}: {refusals:?}");
    assert!(ledgers.iter().all(|l| l.writes() == 0), "{case}: no ledger write");
    refusals[0].clone()
}

#[test]
fn outer_payload_orders_and_executor_nonce_slots_are_refused_before_the_ledger() {
    CALLS.into_iter().for_each(refuses_outer_payloads_and_executor_slots);
}

fn refuses_outer_payloads_and_executor_slots(call: Call) {
    // The pre-D100 rule: the action names a transaction payload digest
    // (here the call's before it carries the order; the exact outer-only
    // match is `the_shared_check_refuses_outer_only_matches_on_its_own`).
    // The account itself would revert it (PayloadMismatch).
    let k = k02(call, |o, outer| o.actions[0].payload_digest = payload_digest(outer).unwrap());
    let r = refused_before_ledger(&k, &spot_reservation(&k), Some(&k.inputs), "outer-action");
    assert!(matches!(&r, BindingRefusal::Mandate(MandateRefusal::Adapter(e)) if e.code == ErrorCode::UnverifiableTransaction && e.detail.contains("PayloadMismatch")), "{r:?}");

    // Both the order's mandate and its action name the outer digest.
    let k = k02(call, |o, outer| {
        o.mandate = payload_digest(outer).unwrap();
        o.actions[0].payload_digest = o.mandate;
    });
    let r = refused_before_ledger(&k, &spot_reservation(&k), Some(&k.inputs), "outer-mandate");
    assert!(matches!(&r, BindingRefusal::Mandate(MandateRefusal::Adapter(e)) if e.detail.contains("MandateMismatch")), "{r:?}");

    // The executor's transaction-nonce slot, everywhere consistent, is not the
    // account's order-nonce slot the call spends. The adapter does not read
    // the slot, so only the shared check refuses it.
    let k = k02(call, |o, _| {
        let executor = evm_address(enrolled().key.public_key.bytes.as_slice());
        o.actions[0].nonce_slot = Some(NativeNonceSlot { network: call.net().network_id(), account: format!("0x{}", hex::encode(executor)), nonce: NONCE });
    });
    assert_eq!(refused_before_ledger(&k, &spot_reservation(&k), Some(&k.inputs), "executor-slot"), BindingRefusal::Mandate(MandateRefusal::NonceSlot));

    // The right account at the executor's transaction nonce.
    let k = k02(call, |o, _| o.actions[0].nonce_slot.as_mut().unwrap().nonce = NONCE);
    assert_eq!(refused_before_ledger(&k, &spot_reservation(&k), Some(&k.inputs), "tx-nonce"), BindingRefusal::Mandate(MandateRefusal::NonceSlot));

    // D107: an uppercase or synthetic grant id.
    for (case, id) in [("upper", grant().to_hex().to_uppercase()), ("synthetic", "k02-grant-synthetic".to_string())] {
        let k = k02(call, |o, _| o.grant_id = id.clone());
        assert_eq!(refused_before_ledger(&k, &spot_reservation(&k), Some(&k.inputs), case), BindingRefusal::Mandate(MandateRefusal::GrantId), "{case}");
    }

    // A second EVM action, also naming the mandate: the account accepts it,
    // the shared check wants exactly one.
    let k = k02(call, |o, _| o.actions.push(o.actions[0].clone()));
    assert_eq!(refused_before_ledger(&k, &spot_reservation(&k), Some(&k.inputs), "two-actions"), BindingRefusal::Mandate(MandateRefusal::Action));
}

/// Name the requester's edited profile in its call.
fn repin_inputs(inputs: &mut K02Inputs) {
    let named = profile_ref(&inputs.enrolled[0]);
    match &mut inputs.call {
        K02Call::Spot(order) => order.profile_ref = Some(named),
        K02Call::Deposit(d) => d.profile_ref = named,
    }
}

#[test]
fn the_reserved_spot_binding_pins_every_input_and_transfer_checks_stay() {
    CALLS.into_iter().for_each(reserved_binding_pins_every_input);
}

fn reserved_binding_pins_every_input(call: Call) {
    let k = k02(call, |_, _| {});
    for (field, edit) in [
        (SpotField::Order, Box::new(|b: &mut SpotBinding| b.order_digest = Hash32([1; 32])) as Box<dyn Fn(&mut SpotBinding)>),
        (SpotField::Mandate, Box::new(|b| b.mandate_digest = Hash32([2; 32]))),
        (SpotField::WalletRevision, Box::new(|b| b.wallet_revision = 8)),
        (SpotField::ExecutorEpoch, Box::new(|b| b.executor_epoch = 2)),
        (SpotField::FundedAccount, Box::new(|b| b.funded_account = Bytes(vec![0xf2; 20]))),
        (SpotField::UthManifest, Box::new(|b| b.uth_manifest_digest = Hash32([3; 32]))),
        (SpotField::Profile, Box::new(|b| b.profile_digest = Hash32([4; 32]))),
        (SpotField::Action, Box::new(|b| b.permitted_action = "NonceBurnNoop".into())),
        (SpotField::Candidate, Box::new(|b| b.candidate_digest = Hash32([5; 32]))),
    ] {
        let mut spot = k.spot.clone();
        edit(&mut spot);
        let reserved = reservation(&k, CosignTarget::Spot(Box::new(spot)));
        assert_eq!(refused_before_ledger(&k, &reserved, Some(&k.inputs), &format!("{field:?}")), BindingRefusal::Spot(field));
    }

    // Requester inputs the reservation did not pin: another enrolled profile.
    let mut inputs = k.inputs.clone();
    inputs.enrolled[0].max_gas_limit += 1;
    repin_inputs(&mut inputs);
    assert_eq!(refused_before_ledger(&k, &spot_reservation(&k), Some(&inputs), "other-profile"), BindingRefusal::Spot(SpotField::Profile));

    // A spot reservation with no K02 inputs.
    let r = refused_before_ledger(&k, &spot_reservation(&k), None, "no-inputs");
    assert!(matches!(r, BindingRefusal::Mandate(MandateRefusal::Adapter(_))), "{r:?}");

    // A transfer reservation keeps the transfer checks: the adapter's
    // transfer decoder refuses the K02 call.
    let transfer = reservation(&k, CosignTarget::Recipient(Bytes(vec![0xde; 20])));
    let r = refused_before_ledger(&k, &transfer, Some(&k.inputs), "transfer");
    assert!(matches!(r, BindingRefusal::Cosign(CosignAbort::Adapter(_) | CosignAbort::Differs(_))), "{r:?}");
}

#[test]
fn the_shared_check_refuses_outer_only_matches_on_its_own() {
    CALLS.into_iter().for_each(refuses_outer_only_matches);
}

fn refuses_outer_only_matches(call: Call) {
    // The order view is what each executor passes in; here it differs from
    // the call's order only where the check, not the adapter, decides.
    let k = k02(call, |_, _| {});
    let ctx = k.registry.ctx();
    let mandate = k.order.mandate;
    let outer = payload_digest(&k.candidate.signing_payloads[0]).unwrap();
    let grant = k.order.grant_id.clone();
    let check = |m: &Hash32, payloads: &[&Hash32], slot: Option<&NativeNonceSlot>, digest: Hash32| {
        let view = OrderView { digest, mandate: m, grant_id: &grant, evm_actions: payloads.iter().map(|p| oic_cosign::mandate::OrderAction { payload_digest: p, nonce_slot: slot }).collect() };
        check_mandate(&k.candidate, &ctx, ExecutedMandate::EvmK02(&k.inputs), &view)
    };
    let ok = check(&mandate, &[&mandate], Some(&k.slot), k.order.digest()).unwrap();
    assert_eq!((ok.mandate_digest, &ok.nonce_slot, ok.payload.message_or_digest.as_slice()), (mandate, &k.slot, k.candidate.signing_payloads[0].message_or_digest.as_slice()));
    assert_eq!(ok.binding(k.order.digest(), 7, 1), k.spot);
    assert_eq!(check(&mandate, &[&outer], Some(&k.slot), k.order.digest()).unwrap_err(), MandateRefusal::Action);
    assert_eq!(check(&outer, &[&mandate], Some(&k.slot), k.order.digest()).unwrap_err(), MandateRefusal::Mandate);
    assert_eq!(check(&outer, &[&outer], Some(&k.slot), k.order.digest()).unwrap_err(), MandateRefusal::Mandate);
    assert_eq!(check(&mandate, &[], Some(&k.slot), k.order.digest()).unwrap_err(), MandateRefusal::Action);
    assert_eq!(check(&mandate, &[&mandate], None, k.order.digest()).unwrap_err(), MandateRefusal::NonceSlot);
    assert_eq!(check(&mandate, &[&mandate], Some(&k.slot), Hash32([9; 32])).unwrap_err(), MandateRefusal::OrderDigest);
}

#[test]
fn a_false_base_account_record_is_refused_before_the_ledger() {
    fn counterpart(profile: &mut SpotProfile) -> &mut Option<Bytes> {
        &mut profile.order_account.as_mut().unwrap().portals[0].l1_counterpart
    }
    // The reviewed Base account admits another L1 account, or none is
    // recorded: the deposit would revert on Base after spending the L1 fee.
    for reviewed in [Some(Bytes(vec![0x0b; 20])), None] {
        let mut d = order_account_deposit_scenario();
        *counterpart(&mut d.l1) = reviewed.clone();
        let k = k02_deposit(Call::Deposit, d, |_, _| {});
        let r = refused_before_ledger(&k, &spot_reservation(&k), Some(&k.inputs), "reviewed-record");
        assert!(matches!(&r, BindingRefusal::Mandate(MandateRefusal::Adapter(e)) if e.code == ErrorCode::ScopeMismatch && e.detail.contains("l1Counterpart")), "{r:?}");
        // The requester claims it admits the L1 account. The call itself
        // then verifies; the reserved profile digest refuses it.
        let mut claimed = k.inputs.clone();
        *counterpart(&mut claimed.enrolled[0]) = Some(Bytes(Net::Ethereum.funded().to_vec()));
        repin_inputs(&mut claimed);
        assert_eq!(refused_before_ledger(&k, &spot_reservation(&k), Some(&claimed), "claimed-record"), BindingRefusal::Spot(SpotField::Profile), "{reviewed:?}");
        let auth = authorization(&k, Some(k.spot.clone()));
        assert_eq!(release0::check_spot_candidate(&k.candidate, &k.registry.ctx(), &auth, Some(&claimed)).unwrap_err(), release0::Refusal::Spot(SpotField::Profile), "{reviewed:?}");
    }
}

// ---------------------------------------------------------------------------
// O01 (executor.rs) and O02 (release0.rs)
// ---------------------------------------------------------------------------

fn ed25519_key(id: &str, seed: u8, network: &str) -> KeyDescriptor {
    let public = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]).verifying_key().to_bytes().to_vec();
    KeyDescriptor {
        key_id: KeyId::unchecked(id),
        key_epoch: Epoch(1),
        scheme: SchemeId::Ed25519Pure,
        public_key: PublicKey { scheme: SchemeId::Ed25519Pure, bytes: Bytes(public) },
        backend_id: "dev".into(),
        backend_commit: "dev".into(),
        participants: NAMES.iter().map(|n| pid(n)).collect(),
        threshold: 3,
        institution_id: InstitutionId::unchecked("inst"),
        environment_id: EnvironmentId::unchecked("isolated"),
        networks: vec![NetworkId::unchecked(network)],
        recovery_profile: "none".into(),
    }
}

/// The enrollment whose executor key serves `net`.
fn authorities(net: Net) -> ExecutorAuthorities {
    let binding = |role, key| ExecutorBinding { role, key, wallet: root(), wallet_revision: 7 };
    ExecutorAuthorities::new(
        // The approved transfer mandate; a K02 order names its own.
        Hash32([0x02; 32]),
        vec![
            binding(ExecutorRole::Invocation, ed25519_key("key-invocation", 0x21, "uvm-local")),
            binding(ExecutorRole::EvmExecution, KeyDescriptor { networks: vec![net.network_id()], ..enrolled().key.clone() }),
            binding(ExecutorRole::SolanaExecution, ed25519_key("key-solana", 0x22, "solana-devnet")),
        ],
        &[],
        executor::AuthorityPolicy::REHEARSAL,
    )
    .unwrap()
}

/// `k02` re-signed as an O01 order: its UIH root is the ticket's order id
/// (D97) and its EVM action names the EVM binding.
fn o01(call: Call, edit: impl Fn(&mut release0::ExecutorOrder, &NativeSigningPayload)) -> (K02, executor::SignedOrder) {
    let ticket = OrderTicket { desk: "desk".into(), client_order_id: "k02-1".into() };
    let executor = authorities(call.net()).digest(ExecutorRole::EvmExecution);
    let k = k02(call, |o, outer| {
        o.uih_root = ticket.order_id();
        o.actions[0].executor = executor;
        edit(o, outer);
    });
    let order = o01_order(&k.order);
    let (sig, recid) = desk_sk().sign_prehash_recoverable(&order.digest().unwrap().0).unwrap();
    let mut bytes = sig.to_bytes().to_vec();
    bytes.push(27 + recid.to_byte());
    (k, executor::SignedOrder { order, signature: SignatureBytes { scheme: EVM, bytes: Bytes(bytes) }, ticket })
}

fn o01_check(k: &K02, signed: &executor::SignedOrder, role: ExecutorRole, k02: Option<&K02Inputs>) -> Result<executor::OrderAction, ExecutorAbort> {
    let intent = k.registry.build_ctx("k02-call", 1, OPERATION, 0, 0).intent;
    let native = NativeCandidate { candidate: &k.candidate, target: AuthorizationTarget::Intent(&intent), ctx: k.registry.ctx(), k02 };
    let adapters: executor::Adapters<'_> = BTreeMap::from([(k.call.net().network_id(), &EvmAdapter as &dyn oic_adapter_api::ChainAdapter)]);
    executor::check_order(&authorities(k.call.net()), &Eip712OrderVerifier { owner: desk() }, signed, role, &k.candidate.signing_payloads[0], &adapters, Some(&native))
}

#[test]
fn o01_checks_a_k02_order_by_its_executed_mandate() {
    [Call::Swap, Call::Burn].into_iter().for_each(o01_checks);
}

#[test]
fn o01_refuses_a_k02_deposit() {
    // Everything O02 and O05 accept, but no reservation pins the profile.
    let (k, signed) = o01(Call::Deposit, |_, _| {});
    let abort = o01_check(&k, &signed, ExecutorRole::EvmExecution, Some(&k.inputs)).unwrap_err();
    assert!(abort.before_claim());
    assert!(matches!(abort, ExecutorAbort::Candidate(e) if e.code == ErrorCode::UnsupportedCapability));
}

fn o01_checks(call: Call) {
    let (k, signed) = o01(call, |_, _| {});
    let action = o01_check(&k, &signed, ExecutorRole::EvmExecution, Some(&k.inputs)).unwrap();
    assert_eq!((action.payload_digest, action.nonce_slot.as_ref()), (k.order.mandate, Some(&k.slot)));
    // The same order as a transfer: its mandate is not the approved one.
    assert_eq!(o01_check(&k, &signed, ExecutorRole::EvmExecution, None).unwrap_err(), ExecutorAbort::OrderDiffers(executor::OrderField::Mandate));
    // K02 inputs never reach another role.
    assert_eq!(o01_check(&k, &signed, ExecutorRole::SolanaExecution, Some(&k.inputs)).unwrap_err(), ExecutorAbort::OrderDiffers(executor::OrderField::Action(ExecutorRole::SolanaExecution)));

    // An action naming the outer payload digest is refused (the adapter sees
    // the same order in the call and reports K02's PayloadMismatch).
    let (k, signed) = o01(call, |o, outer| o.actions[0].payload_digest = payload_digest(outer).unwrap());
    assert!(matches!(o01_check(&k, &signed, ExecutorRole::EvmExecution, Some(&k.inputs)), Err(ExecutorAbort::Mandate(MandateRefusal::Adapter(e))) if e.detail.contains("PayloadMismatch")));
    // The executor's transaction-nonce slot.
    let (k, signed) = o01(call, |o, _| o.actions[0].nonce_slot.as_mut().unwrap().nonce = NONCE);
    assert_eq!(o01_check(&k, &signed, ExecutorRole::EvmExecution, Some(&k.inputs)).unwrap_err(), ExecutorAbort::Mandate(MandateRefusal::NonceSlot));
}

fn authorization(k: &K02, spot: Option<SpotBinding>) -> release0::Authorization {
    let binding = release0::ReservationBinding {
        uih_root: k.order.uih_root,
        wallet: root(),
        wallet_revision: 7,
        mandate: k.order.mandate,
        signed_order_digest: k.order.digest(),
        operation: op(OPERATION),
        predecessor_effect: Hash32::ZERO,
        grant: grant(),
        executor: Bytes(k.executor.to_vec()),
        executor_epoch: 1,
        uth_mapping: Hash32([0x6d; 32]),
        nonce_slot: k.slot.clone(),
        candidate_digest: candidate_digest(&k.candidate),
    };
    let target = spot.map_or(CosignTarget::Recipient(Bytes(vec![0xde; 20])), |s| CosignTarget::Spot(Box::new(s)));
    release0::Authorization { commitment: binding.commitment().unwrap(), binding, reservation: reservation(k, target), action: k.order.actions[0].clone() }
}

#[test]
fn o02_checks_a_k02_order_by_its_executed_mandate() {
    CALLS.into_iter().for_each(o02_checks);
}

fn o02_checks(call: Call) {
    let k = k02(call, |_, _| {});
    let ctx = k.registry.ctx();
    let checked = release0::check_spot_candidate(&k.candidate, &ctx, &authorization(&k, Some(k.spot.clone())), Some(&k.inputs)).unwrap();
    assert_eq!(checked.payload, k.candidate.signing_payloads[0]);
    assert_eq!(checked.claim, BoundNonceClaim { slot: k.slot.clone(), operation: op(OPERATION), candidate_digest: candidate_digest(&k.candidate) });
    // A spot reservation never passes the transfer check, and a transfer
    // reservation never passes the spot check.
    let spot_auth = authorization(&k, Some(k.spot.clone()));
    assert!(matches!(release0::check_executor_candidate(&EvmAdapter, &k.candidate, &ctx, &spot_auth), Err(release0::Refusal::Candidate(_))));
    assert_eq!(release0::check_spot_candidate(&k.candidate, &ctx, &authorization(&k, None), Some(&k.inputs)).unwrap_err(), release0::Refusal::Candidate(CosignAbort::Differs(Field::Target)));
    // The reserved binding pins the profile.
    let mut other = k.spot.clone();
    other.profile_digest = Hash32([4; 32]);
    assert_eq!(release0::check_spot_candidate(&k.candidate, &ctx, &authorization(&k, Some(other)), Some(&k.inputs)).unwrap_err(), release0::Refusal::Spot(SpotField::Profile));
    // The authorized action names the outer payload digest.
    let mut auth = authorization(&k, Some(k.spot.clone()));
    auth.action.payload_digest = payload_digest(&k.candidate.signing_payloads[0]).unwrap();
    assert_eq!(release0::check_spot_candidate(&k.candidate, &ctx, &auth, Some(&k.inputs)).unwrap_err(), release0::Refusal::Mandate(MandateRefusal::Action));
}
