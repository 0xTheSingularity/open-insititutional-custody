//! Shared fixture of the O01 validator-only signing tests
//! (0xTheSingularity/uvm#2131). Not audited; never use with real funds.
//!
//! Four validators `val-a`..`val-d` hold three dedicated threshold keys,
//! three of four each: the invocation leaf and the Solana executor over
//! FROST(Ed25519), the EVM executor over cggmp24. Each key ceremony runs
//! once per test binary and epoch; every case loads the sealed shares into
//! fresh provider instances with fresh ledgers. The user signs one order
//! with a test Ed25519 key and is then disconnected.
//!
//! Evidence lines (`O01 {...}`) print sanitized public values only: key
//! fingerprints, digests, participant ids, verdicts and counters. Run with
//! `--nocapture` to keep them.
#![allow(dead_code)]

use crate::common::{destination, wallet, Registry, AMOUNT};
use k256::elliptic_curve::sec1::ToEncodedPoint;
use oic_adapter_api::{AuthorizationTarget, ChainAdapter, ChainProfile};
use oic_canonical_encoding::{canonical_bytes, sha256};
use oic_cosign::executor::*;
use oic_crypto_provider::*;
use oic_crypto_provider_cggmp24_secp256k1::{Cggmp24Secp256k1Provider, Primes};
use oic_crypto_provider_frost_ed25519::FrostEd25519Provider;
use oic_domain_types::*;
use oic_one_time_state_ledger::InMemoryLedger;
use rand::rngs::StdRng;
use rand::SeedableRng;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};

pub const MEMBERS: [&str; 4] = ["val-a", "val-b", "val-c", "val-d"];
pub const THRESHOLD: u16 = 3;
pub const UVM_NETWORK: &str = "uvm-r0-isolated";
pub const EVM_NETWORK: &str = "evm-11155111";
pub const SOLANA_NETWORK: &str = "solana-devnet";
pub const WALLET: &str = "0x8ba1f109551bd432803012645ac136ddd64dba72";
pub const WALLET_REVISION: u64 = 7;
/// Lowercase hex of the 32-byte grant hash, the form oic-o02 stores.
pub const GRANT: &str = "6f30312d6772616e742d73796e7468657469632d6f6e6c79000000000000a001";
/// Synthetic grant and action expiry heights (O01.10 uses 200).
pub const GRANT_EXPIRY: u64 = 200;
pub const ACTION_EXPIRY: u64 = 500;
pub const HEAD: u64 = 150;

pub fn pid(s: &str) -> ParticipantId {
    ParticipantId::unchecked(s)
}

pub fn members() -> Vec<ParticipantId> {
    MEMBERS.iter().map(|m| pid(m)).collect()
}

pub fn root() -> RootId {
    RootId::from_canonical_address(WALLET).unwrap()
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn key_id(role: ExecutorRole) -> KeyId {
    KeyId::unchecked(match role {
        ExecutorRole::Invocation => "o01-invocation-leaf",
        ExecutorRole::EvmExecution => "o01-evm-executor",
        ExecutorRole::SolanaExecution => "o01-solana-executor",
    })
}

pub fn network(role: ExecutorRole) -> NetworkId {
    NetworkId::unchecked(match role {
        ExecutorRole::Invocation => UVM_NETWORK,
        ExecutorRole::EvmExecution => EVM_NETWORK,
        ExecutorRole::SolanaExecution => SOLANA_NETWORK,
    })
}

pub fn mandate() -> Hash32 {
    sha256(b"o01 synthetic mandate: one order, three actions")
}

/// The desk that places every test order.
pub const DESK: &str = "o01-desk";

/// The ticket of the order for `operation`: the operation is the client
/// order key.
pub fn ticket(operation: &str) -> OrderTicket {
    OrderTicket { desk: DESK.into(), client_order_id: operation.into() }
}

/// The test print of one piece of evidence: sanitized public values only.
pub fn record(kind: &str, fields: serde_json::Value) {
    println!("O01 {}", serde_json::json!({ "kind": kind, "fields": fields }));
}

// --- key ceremonies ----------------------------------------------------------

fn ceremony(role: ExecutorRole, epoch: u64) -> KeygenCeremony {
    KeygenCeremony {
        key_id: key_id(role),
        key_epoch: Epoch(epoch),
        institution_id: InstitutionId::unchecked("inst"),
        environment_id: EnvironmentId::unchecked("dev"),
        participants: members(),
        threshold: THRESHOLD,
        networks: vec![network(role)],
        recovery_profile: "dkg".into(),
    }
}

/// Seed of a member's sealing key for one role and epoch.
fn sealing(role: ExecutorRole, epoch: u64, i: usize) -> [u8; 32] {
    [0x10 * (role as u8 + 1) + epoch as u8 * 4 + i as u8; 32]
}

fn identity_seed(i: usize) -> [u8; 32] {
    [0xa0 + i as u8; 32]
}

fn frost(role: ExecutorRole, epoch: u64, i: usize, seed: u64) -> FrostEd25519Provider {
    FrostEd25519Provider::new(pid(MEMBERS[i]), sealing(role, epoch, i), Box::new(StdRng::seed_from_u64(seed))).unwrap()
}

fn cggmp(epoch: u64, i: usize, seed: u64) -> Cggmp24Secp256k1Provider {
    let p = Cggmp24Secp256k1Provider::for_scheme(
        SchemeId::EcdsaSecp256k1Keccak256Prehashed,
        pid(MEMBERS[i]),
        sealing(ExecutorRole::EvmExecution, epoch, i),
        Box::new(StdRng::seed_from_u64(seed)),
    )
    .unwrap();
    p.set_identity_key(identity_seed(i));
    p
}

fn introduce(ps: &[Cggmp24Secp256k1Provider]) {
    for a in ps {
        for (i, b) in ps.iter().enumerate() {
            if a.participant() != b.participant() {
                a.set_peer_identity(b.participant(), ed25519_dalek::SigningKey::from_bytes(&identity_seed(i)).verifying_key().to_bytes()).unwrap();
            }
        }
    }
}

/// Four primes per cggmp24 ceremony from the provider crate's fixtures.
fn primes(epoch: u64) -> Vec<Primes> {
    let mut all: Vec<Primes> = serde_json::from_str(include_str!("../../../crypto-provider-cggmp24-secp256k1/tests/fixtures/primes-128.json")).unwrap();
    let user: Vec<Primes> = serde_json::from_str(include_str!("../../../crypto-provider-cggmp24-secp256k1/tests/fixtures/primes-user-128.json")).unwrap();
    all.extend(user);
    let start = (epoch as usize - 1) * 4;
    all[start..start + 4].to_vec()
}

fn run_ceremony(role: ExecutorRole, epoch: u64) -> DistributedKeyResult {
    match role {
        ExecutorRole::EvmExecution => {
            let ps: Vec<_> = (0..4).map(|i| cggmp(epoch, i, 9_000 + epoch * 10 + i as u64)).collect();
            let refs: Vec<&Cggmp24Secp256k1Provider> = ps.iter().collect();
            oic_crypto_provider_cggmp24_secp256k1::run_dkg(&refs, &ceremony(role, epoch), primes(epoch)).unwrap()
        }
        _ => {
            let ps: Vec<_> = (0..4).map(|i| frost(role, epoch, i, 8_000 + role as u64 * 100 + epoch * 10 + i as u64)).collect();
            let refs: Vec<&FrostEd25519Provider> = ps.iter().collect();
            oic_crypto_provider_frost_ed25519::run_dkg(&refs, &ceremony(role, epoch)).unwrap()
        }
    }
}

/// The key ceremony of `role` at `epoch` (1 or 2), once per test binary.
pub fn keys(role: ExecutorRole, epoch: u64) -> &'static DistributedKeyResult {
    static KEYS: OnceLock<Mutex<BTreeMap<(ExecutorRole, u64), &'static DistributedKeyResult>>> = OnceLock::new();
    let map = KEYS.get_or_init(Default::default);
    if let Some(k) = map.lock().unwrap().get(&(role, epoch)) {
        return k;
    }
    let made: &'static DistributedKeyResult = Box::leak(Box::new(run_ceremony(role, epoch)));
    map.lock().unwrap().entry((role, epoch)).or_insert(made)
}

pub fn binding(role: ExecutorRole, epoch: u64) -> ExecutorBinding {
    ExecutorBinding { role, key: keys(role, epoch).descriptor.clone(), wallet: root(), wallet_revision: WALLET_REVISION }
}

/// Keys no executor may reuse: a registered C6 key, a consensus key and a
/// recovery key, all test keys.
pub fn protected() -> Vec<ProtectedKey> {
    let ed = |seed: u8| PublicKey { scheme: SchemeId::Ed25519Pure, bytes: Bytes(ed25519_dalek::SigningKey::from_bytes(&[seed; 32]).verifying_key().to_bytes().to_vec()) };
    let secp = |seed: u8| PublicKey {
        scheme: SchemeId::EcdsaSecp256k1Keccak256Prehashed,
        bytes: Bytes(k256::ecdsa::SigningKey::from_bytes(&[seed; 32].into()).unwrap().verifying_key().to_encoded_point(true).as_bytes().to_vec()),
    };
    vec![
        ProtectedKey { key_use: KeyUse::C6, key_id: KeyId::unchecked("c6-user-key"), public_key: ed(0xc6) },
        ProtectedKey { key_use: KeyUse::C6, key_id: KeyId::unchecked("c6-user-evm-key"), public_key: secp(0xc6) },
        ProtectedKey { key_use: KeyUse::Consensus, key_id: KeyId::unchecked("consensus-val-a"), public_key: ed(0xcc) },
        ProtectedKey { key_use: KeyUse::Recovery, key_id: KeyId::unchecked("recovery-key"), public_key: ed(0xec) },
    ]
}

/// The approved authorities with every role at `epoch`.
pub fn authorities(epoch: u64) -> ExecutorAuthorities {
    ExecutorAuthorities::new(mandate(), ExecutorRole::ALL.iter().map(|r| binding(*r, epoch)).collect(), &protected(), AuthorityPolicy::REHEARSAL).unwrap()
}

/// Fresh providers of the four members for `role`, member `i` holding its
/// share of epoch `epochs[i]`. cggmp24 members pin each other's identity keys.
pub fn providers(role: ExecutorRole, epochs: [u64; 4], seed: u64) -> Vec<Box<dyn CryptoProvider>> {
    let load = |p: &dyn CryptoProvider, i: usize| {
        let k = keys(role, epochs[i]);
        p.load_share(&k.descriptor, &pid(MEMBERS[i]), &k.sealed_shares[i].1).unwrap();
    };
    match role {
        ExecutorRole::EvmExecution => {
            let ps: Vec<Cggmp24Secp256k1Provider> = (0..4).map(|i| cggmp(epochs[i], i, seed + i as u64)).collect();
            introduce(&ps);
            ps.into_iter()
                .enumerate()
                .map(|(i, p)| {
                    load(&p, i);
                    Box::new(p) as Box<dyn CryptoProvider>
                })
                .collect()
        }
        _ => (0..4)
            .map(|i| {
                let p = frost(role, epochs[i], i, seed + i as u64);
                load(&p, i);
                Box::new(p) as Box<dyn CryptoProvider>
            })
            .collect(),
    }
}

pub fn relay(role: ExecutorRole) -> &'static dyn ExecutorRelay {
    match role {
        ExecutorRole::EvmExecution => &NoRelay,
        _ => &FrostRelay,
    }
}

// --- the user and the order ------------------------------------------------

/// The user's test order key (secp256k1, the enrolled Ethereum owner) and
/// the client it lives in. After the one order signature the client is
/// disconnected; every later request for client participation is counted
/// and refused.
pub struct Client {
    key: k256::ecdsa::SigningKey,
    connected: std::sync::atomic::AtomicBool,
    pub signatures: AtomicUsize,
    pub calls_after_disconnect: AtomicUsize,
}

/// Seed of the test owner key; public so the independent vector can use it.
pub const OWNER_SEED: [u8; 32] = [0x55; 32];

impl Client {
    pub fn new() -> Self {
        Client {
            key: k256::ecdsa::SigningKey::from_bytes(&OWNER_SEED.into()).unwrap(),
            connected: true.into(),
            signatures: AtomicUsize::new(0),
            calls_after_disconnect: AtomicUsize::new(0),
        }
    }

    /// The owner's EIP-712 signature `r || s || v` (v 27 or 28, low s),
    /// with the ticket of the order's operation.
    pub fn sign(&self, order: &ExecutorOrder) -> OicResult<SignedOrder> {
        if !self.connected.load(Ordering::SeqCst) {
            self.calls_after_disconnect.fetch_add(1, Ordering::SeqCst);
            return Err(OicError::new(ErrorCode::AuthorityUnavailable, "client disconnected"));
        }
        self.signatures.fetch_add(1, Ordering::SeqCst);
        let (sig, recid) = self.key.sign_prehash_recoverable(&order.digest()?.0).map_err(|_| OicError::internal("signing failed"))?;
        let mut bytes = sig.to_bytes().to_vec();
        bytes.push(27 + recid.to_byte());
        Ok(SignedOrder {
            order: order.clone(),
            signature: SignatureBytes { scheme: SchemeId::EcdsaSecp256k1Keccak256Prehashed, bytes: Bytes(bytes) },
            ticket: ticket(order.operation.as_str()),
        })
    }

    pub fn disconnect(&self) {
        self.connected.store(false, Ordering::SeqCst);
    }

    pub fn verifier(&self) -> Eip712OrderVerifier {
        Eip712OrderVerifier { owner: self.address() }
    }

    /// The owner's Ethereum address, computed here with `sha3` and `k256`.
    pub fn address(&self) -> [u8; 20] {
        use sha3::Digest;
        let point = self.key.verifying_key().to_encoded_point(false);
        sha3::Keccak256::digest(&point.as_bytes()[1..])[12..].try_into().unwrap()
    }
}

/// The payload of each role for one order, and the candidate of each
/// execution role.
pub struct Payloads(pub BTreeMap<ExecutorRole, NativeSigningPayload>, pub BTreeMap<ExecutorRole, Native>);

impl Payloads {
    pub fn get(&self, role: ExecutorRole) -> &NativeSigningPayload {
        &self.0[&role]
    }

    /// What the validators derive the role's payload and slot from.
    pub fn native(&self, role: ExecutorRole) -> Option<NativeCandidate<'_>> {
        self.1.get(&role).map(Native::view)
    }

    /// Replace the role's action with `native`'s candidate.
    pub fn set(&mut self, role: ExecutorRole, native: Native) {
        self.0.insert(role, native.payload.clone());
        self.1.insert(role, native);
    }
}

/// Raw-message payload of a role: the full message for Ed25519 roles, a
/// 32-byte digest for the EVM role.
pub fn payload(role: ExecutorRole, epoch: u64, message: &[u8]) -> NativeSigningPayload {
    NativeSigningPayload {
        payload_index: 0,
        scheme_id: role.scheme(),
        message_or_digest: Bytes(message.to_vec()),
        required_key_id: keys(role, epoch).descriptor.key_id.clone(),
        native_signing_context: match role {
            ExecutorRole::Invocation => "sidcap-pop-v1",
            ExecutorRole::EvmExecution => "evm-eip1559",
            ExecutorRole::SolanaExecution => "solana-message-v0",
        }
        .into(),
    }
}

/// The payloads of one order: a synthetic 120-byte PoP preimage for the
/// invocation role, and real EVM and Solana adapter candidates whose
/// amount depends on `tag`, built for the executor keys of `epoch`.
pub fn test_payloads(epoch: u64, tag: &str) -> Payloads {
    let pop = {
        let mut m = [0u8; 120];
        m[..32].copy_from_slice(&sha256(format!("cap:{tag}").as_bytes()).0);
        m[32..64].copy_from_slice(&sha256(format!("action:{tag}").as_bytes()).0);
        m
    };
    let amount = AMOUNT + u128::from(u16::from_be_bytes(sha256(tag.as_bytes()).0[..2].try_into().unwrap()));
    let mut out = Payloads(BTreeMap::from([(ExecutorRole::Invocation, payload(ExecutorRole::Invocation, epoch, &pop))]), BTreeMap::new());
    for role in [ExecutorRole::EvmExecution, ExecutorRole::SolanaExecution] {
        out.set(role, Native::build(role, &keys(role, epoch).descriptor, tag, amount));
    }
    out
}

pub fn role_name(role: ExecutorRole) -> &'static str {
    match role {
        ExecutorRole::Invocation => "invocation",
        ExecutorRole::EvmExecution => "evm",
        ExecutorRole::SolanaExecution => "solana",
    }
}

/// An order for `payloads` under the bindings of `authorities`; each
/// execution action declares the slot its candidate spends.
pub fn order(authorities: &ExecutorAuthorities, payloads: &Payloads, operation: &str) -> ExecutorOrder {
    ExecutorOrder {
        operation: OperationFamilyId::unchecked(operation),
        wallet: root(),
        wallet_revision: WALLET_REVISION,
        mandate: mandate(),
        uih_root: ticket(operation).order_id(),
        grant_id: GRANT.into(),
        action_expiry_height: ACTION_EXPIRY,
        actions: ExecutorRole::ALL
            .iter()
            .map(|r| OrderAction {
                role: *r,
                executor: authorities.digest(*r),
                payload_digest: payload_digest(payloads.get(*r)).unwrap(),
                nonce_slot: payloads.1.get(r).map(|n| n.slot.clone()),
            })
            .collect(),
    }
}

// --- execution candidates ----------------------------------------------------

pub const CHAIN_ID: u64 = 11_155_111;
pub const EVM_NONCE: u64 = 5;
pub const FEE_CEILING: u128 = 10u128.pow(16);
pub const DEST: [u8; 20] = [0xde; 20];
/// The funded account the executor acts for (K02 owns its enforcement).
pub const FUNDED: [u8; 20] = [0xf0; 20];

pub fn evm_address(key: &[u8]) -> [u8; 20] {
    let pk = k256::PublicKey::from_sec1_bytes(key).unwrap();
    <sha3::Keccak256 as sha3::Digest>::digest(&pk.to_encoded_point(false).as_bytes()[1..])[12..].try_into().unwrap()
}

pub fn evm_registry(key: &KeyDescriptor, amount: u128) -> Registry {
    use oic_adapter_evm::evidence::*;
    use oic_adapter_evm::{network_binding, transfer_call, EvmFeeModel, VERSION_TYPE2};
    let profile = ChainProfile {
        evidence_sources: Vec::new(),
        chain_profile_id: ChainProfileId::unchecked("evm-sepolia-v1"),
        adapter_id: AdapterId::unchecked("evm"),
        network_id: NetworkId::unchecked(EVM_NETWORK),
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
    items.insert(nonce_key(&sender), Bytes(EVM_NONCE.to_be_bytes().to_vec()));
    items.insert(KEY_BASE_FEE.to_string(), Bytes(10_000_000_000u128.to_be_bytes().to_vec()));
    items.insert(KEY_PRIORITY_FEE.to_string(), Bytes(1_000_000_000u128.to_be_bytes().to_vec()));
    items.insert(KEY_CHAIN_ID.to_string(), Bytes(CHAIN_ID.to_be_bytes().to_vec()));
    items.insert(KEY_GENESIS_HASH.to_string(), Bytes(vec![0x25; 32]));
    items.insert(code_key(&sender), Bytes(EMPTY_CODE_HASH.to_vec()));
    let inventory = AllowanceInventory { owner: Bytes(sender.to_vec()), as_of_height: 1000, as_of_hash: Bytes(vec![7; 32]), entries: vec![] };
    items.insert(allowances_key(&sender), Bytes(canonical_bytes(&inventory).unwrap()));
    let call = transfer_call(&AssetKind::Native, &DEST, amount).unwrap();
    let estimate = GasEstimate { from: Bytes(sender.to_vec()), to: Bytes(call.to.to_vec()), value: Amount(call.value), data: Bytes(call.data), gas: 54_166 };
    items.insert(KEY_GAS_ESTIMATE.to_string(), Bytes(canonical_bytes(&estimate).unwrap()));
    Registry {
        wallet: wallet(&profile, key, sender.to_vec(), format!("0x{}", hex(&sender))),
        destination: destination(&profile, DEST.to_vec(), format!("0x{}", hex(&DEST))),
        evidence: crate::common::evidence(&profile, items),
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

pub const NONCE_ACCOUNT: [u8; 32] = [0x70; 32];
pub const NONCE_VALUE: [u8; 32] = [0xd0; 32];
pub const BLOCKHASH: [u8; 32] = [0xbb; 32];

pub fn solana_registry(key: &KeyDescriptor) -> Registry {
    use oic_adapter_solana::address::to_base58;
    use oic_adapter_solana::evidence::*;
    let profile = ChainProfile {
        evidence_sources: Vec::new(),
        chain_profile_id: ChainProfileId::unchecked("solana-devnet-v1"),
        adapter_id: AdapterId::unchecked("solana"),
        network_id: NetworkId::unchecked(SOLANA_NETWORK),
        network_binding: Bytes(vec![0x6e; 32]),
        display_name: "Solana devnet".into(),
        accepted_versions: vec![oic_adapter_solana::VERSION_LEGACY.into(), oic_adapter_solana::VERSION_V0.into(), oic_adapter_solana::FEATURE_DURABLE_NONCE.into()],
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
    items.insert(KEY_LAMPORTS_PER_SIGNATURE.to_string(), Bytes(5_000u64.to_le_bytes().to_vec()));
    items.insert(KEY_RENT_TOKEN_ACCOUNT.to_string(), Bytes(2_039_280u64.to_le_bytes().to_vec()));
    items.insert(KEY_DURABLE_NONCE_ACCOUNT.to_string(), Bytes(NONCE_ACCOUNT.to_vec()));
    items.insert(
        nonce_account_key(&NONCE_ACCOUNT),
        Bytes(canonical_bytes(&NonceAccountEvidence { authority: Bytes(address.clone()), durable_nonce: Bytes(NONCE_VALUE.to_vec()) }).unwrap()),
    );
    Registry {
        wallet: wallet(&profile, key, address.clone(), to_base58(&address)),
        destination: destination(&profile, recipient.to_vec(), to_base58(&recipient)),
        evidence: crate::common::evidence(&profile, items),
        asset: Asset {
            asset_id: AssetId::unchecked("devnet-sol"),
            network_id: profile.network_id.clone(),
            asset: AssetKind::Native,
            decimals: 9,
            symbol: "SOL".into(),
            behavior: AssetBehaviorProfile::Standard,
        },
        profile,
        key: key.clone(),
    }
}

pub const SOLANA_FEE_CEILING: u128 = 10_000_000;

/// Each party's own honest adapters: EVM and Solana on their test networks.
pub fn adapters() -> Adapters<'static> {
    BTreeMap::from([
        (NetworkId::unchecked(EVM_NETWORK), &oic_adapter_evm::EvmAdapter as &dyn ChainAdapter),
        (NetworkId::unchecked(SOLANA_NETWORK), &oic_adapter_solana::SolanaAdapter as &dyn ChainAdapter),
    ])
}

/// A real adapter candidate for an execution key, with the payload and
/// native slot the adapter derives from its bytes.
pub struct Native {
    pub adapter: Box<dyn ChainAdapter>,
    pub registry: Registry,
    pub intent: Intent,
    pub candidate: Candidate,
    pub payload: NativeSigningPayload,
    pub slot: NativeNonceSlot,
}

impl Native {
    /// Candidate `cand-1` of `family` sending `amount` from the executor `key`.
    pub fn build(role: ExecutorRole, key: &KeyDescriptor, family: &str, amount: u128) -> Native {
        let (adapter, registry, fee): (Box<dyn ChainAdapter>, Registry, u128) = match role {
            ExecutorRole::EvmExecution => (Box::new(oic_adapter_evm::EvmAdapter), evm_registry(key, amount), FEE_CEILING),
            ExecutorRole::SolanaExecution => (Box::new(oic_adapter_solana::SolanaAdapter), solana_registry(key), SOLANA_FEE_CEILING),
            ExecutorRole::Invocation => panic!("the invocation role signs no candidate"),
        };
        let ctx = registry.build_ctx("cand-1", 1, family, amount, fee);
        let candidate = adapter.build_candidate(&ctx).unwrap();
        Native::of(adapter, registry, ctx.intent, candidate)
    }

    /// Wrap `candidate`; the adapter derives its one payload and its slot.
    pub fn of(adapter: Box<dyn ChainAdapter>, registry: Registry, intent: Intent, candidate: Candidate) -> Native {
        let v = adapter.verify_candidate(&candidate, &AuthorizationTarget::Intent(&intent), &registry.ctx()).unwrap();
        let [payload] = v.signing_payloads.as_slice() else { panic!("one payload") };
        let slot = NativeNonceSlot::from_resources(&v.claims.resources).unwrap();
        Native { payload: payload.clone(), slot, adapter, registry, intent, candidate }
    }

    pub fn view(&self) -> NativeCandidate<'_> {
        NativeCandidate { candidate: &self.candidate, target: AuthorizationTarget::Intent(&self.intent), ctx: self.registry.ctx(), k02: None }
    }
}

// --- grants ----------------------------------------------------------------

/// A grant source the test moves: head, revocation and expiry.
pub struct Grants(pub Mutex<GrantObservation>, pub AtomicUsize);

impl Grants {
    pub fn at(head: u64) -> Self {
        Grants(Mutex::new(GrantObservation { revoked: false, expiry_height: GRANT_EXPIRY, head }), AtomicUsize::new(0))
    }
    pub fn set_head(&self, head: u64) {
        self.0.lock().unwrap().head = head;
    }
    pub fn revoke(&self) {
        self.0.lock().unwrap().revoked = true;
    }
    pub fn observations(&self) -> usize {
        self.1.load(Ordering::SeqCst)
    }
}

impl GrantSource for Grants {
    fn observe(&self, grant_id: &str) -> OicResult<GrantObservation> {
        self.1.fetch_add(1, Ordering::SeqCst);
        if grant_id != GRANT {
            return Err(OicError::new(ErrorCode::NotFound, "unknown grant"));
        }
        Ok(*self.0.lock().unwrap())
    }
}

// --- ledgers -----------------------------------------------------------------

/// An [`InMemoryLedger`] that also records native nonce claims.
#[derive(Default)]
pub struct Ledger {
    pub inner: InMemoryLedger,
    pub claims: Mutex<Vec<(NativeNonceSlot, OperationFamilyId)>>,
}

impl Ledger {
    pub fn consumed(&self) -> usize {
        self.inner.snapshot().iter().filter(|r| r.consumed).count()
    }
    pub fn allocated(&self) -> usize {
        self.inner.snapshot().len()
    }
    pub fn claims(&self) -> usize {
        self.claims.lock().unwrap().len()
    }
    /// Allocated records, consumed records and nonce claims.
    pub fn observe(&self) -> (usize, usize, usize) {
        (self.allocated(), self.consumed(), self.claims())
    }
}

impl OneTimeStateLedger for Ledger {
    fn allocate(&self, key_id: &KeyId, key_epoch: Epoch, generation: Epoch, session_id: &SigningSessionId) -> OicResult<OneTimeStateRecord> {
        self.inner.allocate(key_id, key_epoch, generation, session_id)
    }
    fn consume(&self, record_id: &str, message_hash: Hash32) -> OicResult<()> {
        self.inner.consume(record_id, message_hash)
    }
    fn get(&self, record_id: &str) -> OicResult<Option<OneTimeStateRecord>> {
        self.inner.get(record_id)
    }
    fn tombstone_generations_before(&self, key_id: &KeyId, generation: Epoch) -> OicResult<u64> {
        self.inner.tombstone_generations_before(key_id, generation)
    }
    fn claim_native_nonce(&self, slot: &NativeNonceSlot, operation: &OperationFamilyId) -> OicResult<()> {
        self.inner.claim_native_nonce(slot, operation)?;
        self.claims.lock().unwrap().push((slot.clone(), operation.clone()));
        Ok(())
    }
}

// --- one role's validators -------------------------------------------------

/// Fresh, disposable signing state of one role: four providers, their
/// ledgers, the approved authorities, the grant source and the order key.
pub struct Rig {
    pub role: ExecutorRole,
    pub authorities: ExecutorAuthorities,
    pub providers: Vec<Box<dyn CryptoProvider>>,
    /// The binding each member's share was enrolled under.
    pub enrolled: Vec<ExecutorBinding>,
    pub ledgers: Vec<Ledger>,
    pub grants: Grants,
    pub orders: Eip712OrderVerifier,
}

impl Rig {
    /// Every member current at `epoch`.
    pub fn new(role: ExecutorRole, epoch: u64, client: &Client, seed: u64) -> Rig {
        Rig::mixed(role, epoch, [epoch; 4], client, seed)
    }

    /// Authorities at `current`; member `i` holds its share of `epochs[i]`.
    pub fn mixed(role: ExecutorRole, current: u64, epochs: [u64; 4], client: &Client, seed: u64) -> Rig {
        Rig {
            role,
            authorities: authorities(current),
            providers: providers(role, epochs, seed),
            enrolled: epochs.iter().map(|e| binding(role, *e)).collect(),
            ledgers: (0..4).map(|_| Ledger::default()).collect(),
            grants: Grants::at(HEAD),
            orders: client.verifier(),
        }
    }

    pub fn validators(&self) -> Vec<ExecutorValidator<'_>> {
        (0..4)
            .map(|i| {
                ExecutorValidator::new(
                    pid(MEMBERS[i]),
                    self.providers[i].as_ref(),
                    &self.ledgers[i],
                    &self.authorities,
                    &self.orders,
                    &self.grants,
                    adapters(),
                    BTreeMap::from([(self.role, self.enrolled[i].clone())]),
                    Epoch(1),
                )
            })
            .collect()
    }

    pub fn coordinator(&self) -> ExecutorCoordinator<'_> {
        ExecutorCoordinator::new(&self.authorities, &self.orders, &self.grants, adapters())
    }

    /// Allocated records, consumed records and nonce claims of every member.
    pub fn ledger_state(&self) -> Vec<(usize, usize, usize)> {
        self.ledgers.iter().map(Ledger::observe).collect()
    }

    pub fn consumed(&self) -> usize {
        self.ledgers.iter().map(Ledger::consumed).sum()
    }

    pub fn claims(&self) -> usize {
        self.ledgers.iter().map(Ledger::claims).sum()
    }
}

/// The links of the members at `chosen`, in that order.
pub fn links<'a>(validators: &'a [ExecutorValidator<'a>], chosen: &[usize]) -> Vec<&'a dyn ExecutorLink> {
    chosen.iter().map(|i| &validators[*i] as &dyn ExecutorLink).collect()
}

pub fn names(chosen: &[usize]) -> String {
    chosen.iter().map(|i| MEMBERS[*i].trim_start_matches("val-").to_uppercase()).collect()
}

/// Every eligible three-member subset and every below-threshold subset.
pub const QUORUMS: [[usize; 3]; 4] = [[0, 1, 2], [0, 1, 3], [0, 2, 3], [1, 2, 3]];
pub const SINGLETONS: [[usize; 1]; 4] = [[0], [1], [2], [3]];
pub const PAIRS: [[usize; 2]; 6] = [[0, 1], [0, 2], [0, 3], [1, 2], [1, 3], [2, 3]];

/// Independent check of a signature under the role's group key: `ed25519-dalek`
/// `verify_strict` for Ed25519 roles, `k256` prehash verification and
/// public-key recovery for the EVM role. Not the code under test.
pub fn verify_independently(role: ExecutorRole, public_key: &PublicKey, payload: &NativeSigningPayload, signature: &SignatureBytes) -> bool {
    let msg = payload.message_or_digest.as_slice();
    match role {
        ExecutorRole::EvmExecution => {
            use k256::ecdsa::signature::hazmat::PrehashVerifier;
            let Ok(vk) = k256::ecdsa::VerifyingKey::from_sec1_bytes(public_key.bytes.as_slice()) else {
                return false;
            };
            let b = signature.bytes.as_slice();
            if b.len() != 65 {
                return false;
            }
            let Ok(sig) = k256::ecdsa::Signature::from_slice(&b[..64]) else {
                return false;
            };
            let Some(recid) = k256::ecdsa::RecoveryId::from_byte(b[64]) else {
                return false;
            };
            vk.verify_prehash(msg, &sig).is_ok() && k256::ecdsa::VerifyingKey::recover_from_prehash(msg, &sig, recid).ok() == Some(vk)
        }
        _ => {
            let Ok(pk) = <[u8; 32]>::try_from(public_key.bytes.as_slice()) else {
                return false;
            };
            let Ok(vk) = ed25519_dalek::VerifyingKey::from_bytes(&pk) else {
                return false;
            };
            let Ok(sig) = ed25519_dalek::Signature::from_slice(signature.bytes.as_slice()) else {
                return false;
            };
            vk.verify_strict(msg, &sig).is_ok()
        }
    }
}

/// Distinct participants of a set, to count duplicates out.
pub fn distinct(ps: &[ParticipantId]) -> usize {
    ps.iter().collect::<BTreeSet<_>>().len()
}

// --- links that misbehave ----------------------------------------------------

/// Wraps a link: `on_send` edits every message it emits, `before_advance`
/// runs before every message it receives, and after `offline_after`
/// received messages it stops answering.
pub struct Faulty<'a> {
    pub inner: &'a dyn ExecutorLink,
    pub on_send: Box<dyn Fn(&mut PeerMessage) + 'a>,
    pub before_advance: Box<dyn Fn(&PeerMessage) + 'a>,
    pub offline_after: Option<usize>,
    pub received: AtomicUsize,
}

impl<'a> Faulty<'a> {
    pub fn new(inner: &'a dyn ExecutorLink) -> Self {
        Faulty { inner, on_send: Box::new(|_| {}), before_advance: Box::new(|_| {}), offline_after: None, received: AtomicUsize::new(0) }
    }

    fn edit(&self, step: ProtocolStep) -> ProtocolStep {
        match step {
            ProtocolStep::Send(mut ms) => {
                ms.iter_mut().for_each(|m| (self.on_send)(m));
                ProtocolStep::Send(ms)
            }
            s => s,
        }
    }
}

impl ExecutorLink for Faulty<'_> {
    fn participant(&self) -> &ParticipantId {
        self.inner.participant()
    }
    fn enrolled(&self, role: ExecutorRole) -> Option<Hash32> {
        self.inner.enrolled(role)
    }
    fn open(&self, request: &ExecutorRequest<'_>) -> Result<ProtocolStep, ExecutorAbort> {
        self.inner.open(request).map(|s| self.edit(s))
    }
    fn advance(&self, session_id: &SigningSessionId, message: &PeerMessage) -> Result<ProtocolStep, ExecutorAbort> {
        let n = self.received.fetch_add(1, Ordering::SeqCst);
        if self.offline_after.is_some_and(|k| n >= k) {
            return Err(ExecutorAbort::Provider { participant: self.participant().clone(), error: OicError::new(ErrorCode::AuthorityUnavailable, "validator unreachable") });
        }
        (self.before_advance)(message);
        self.inner.advance(session_id, message).map(|s| self.edit(s))
    }
    fn aggregate(&self, session_id: &SigningSessionId, shares: &[(ParticipantId, Bytes)]) -> OicResult<SignatureBytes> {
        self.inner.aggregate(session_id, shares)
    }
    fn verify(&self, public_key: &PublicKey, payload: &NativeSigningPayload, signature: &SignatureBytes) -> OicResult<()> {
        self.inner.verify(public_key, payload, signature)
    }
    fn abort(&self, session_id: &SigningSessionId) {
        self.inner.abort(session_id)
    }
}

/// A member that runs its backend with none of the executor checks and
/// claims to be enrolled under `claims`: a compromised or stale validator.
pub struct Unchecked<'a> {
    pub participant: ParticipantId,
    pub provider: &'a dyn CryptoProvider,
    pub ledger: &'a dyn OneTimeStateLedger,
    pub claims: Hash32,
}

impl ExecutorLink for Unchecked<'_> {
    fn participant(&self) -> &ParticipantId {
        &self.participant
    }
    fn enrolled(&self, _role: ExecutorRole) -> Option<Hash32> {
        Some(self.claims)
    }
    fn open(&self, request: &ExecutorRequest<'_>) -> Result<ProtocolStep, ExecutorAbort> {
        self.provider
            .start_signing_session(&request.session_id, &request.payload.required_key_id, request.payload, &request.participants, self.ledger, Epoch(1))
            .map_err(|error| ExecutorAbort::Provider { participant: self.participant.clone(), error })
    }
    fn advance(&self, session_id: &SigningSessionId, message: &PeerMessage) -> Result<ProtocolStep, ExecutorAbort> {
        self.provider.advance_protocol(session_id, message, self.ledger).map_err(|error| ExecutorAbort::Provider { participant: self.participant.clone(), error })
    }
    fn aggregate(&self, session_id: &SigningSessionId, shares: &[(ParticipantId, Bytes)]) -> OicResult<SignatureBytes> {
        self.provider.aggregate(session_id, shares)
    }
    fn verify(&self, public_key: &PublicKey, payload: &NativeSigningPayload, signature: &SignatureBytes) -> OicResult<()> {
        self.provider.verify_result(public_key, payload, signature)
    }
    fn abort(&self, session_id: &SigningSessionId) {
        let _ = self.provider.abort_session(session_id, "test abort");
    }
}
