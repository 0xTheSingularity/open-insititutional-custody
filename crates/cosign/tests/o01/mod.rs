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

use oic_canonical_encoding::sha256;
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

    /// The owner's EIP-712 signature `r || s || v` (v 27 or 28, low s).
    pub fn sign(&self, order: &ExecutorOrder) -> OicResult<SignedOrder> {
        if !self.connected.load(Ordering::SeqCst) {
            self.calls_after_disconnect.fetch_add(1, Ordering::SeqCst);
            return Err(OicError::new(ErrorCode::AuthorityUnavailable, "client disconnected"));
        }
        self.signatures.fetch_add(1, Ordering::SeqCst);
        let (sig, recid) = self.key.sign_prehash_recoverable(&order.digest()?.0).map_err(|_| OicError::internal("signing failed"))?;
        let mut bytes = sig.to_bytes().to_vec();
        bytes.push(27 + recid.to_byte());
        Ok(SignedOrder { order: order.clone(), signature: SignatureBytes { scheme: SchemeId::EcdsaSecp256k1Keccak256Prehashed, bytes: Bytes(bytes) } })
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

/// The payload of each role for one order.
pub struct Payloads(pub BTreeMap<ExecutorRole, NativeSigningPayload>);

impl Payloads {
    pub fn get(&self, role: ExecutorRole) -> &NativeSigningPayload {
        &self.0[&role]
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

/// Synthetic payloads for the three roles: a 120-byte PoP preimage, a
/// 32-byte EVM digest and a Solana message stand-in.
pub fn synthetic_payloads(epoch: u64, tag: &str) -> Payloads {
    let pop = {
        let mut m = [0u8; 120];
        m[..32].copy_from_slice(&sha256(format!("cap:{tag}").as_bytes()).0);
        m[32..64].copy_from_slice(&sha256(format!("action:{tag}").as_bytes()).0);
        m
    };
    Payloads(BTreeMap::from([
        (ExecutorRole::Invocation, payload(ExecutorRole::Invocation, epoch, &pop)),
        (ExecutorRole::EvmExecution, payload(ExecutorRole::EvmExecution, epoch, &sha256(format!("evm:{tag}").as_bytes()).0)),
        (ExecutorRole::SolanaExecution, payload(ExecutorRole::SolanaExecution, epoch, format!("solana message {tag}").as_bytes())),
    ]))
}

pub fn slot(role: ExecutorRole, nonce: u64) -> Option<NativeNonceSlot> {
    role.spends_native_nonce().then(|| NativeNonceSlot { network: network(role), account: format!("{}-executor", role_name(role)), nonce })
}

pub fn role_name(role: ExecutorRole) -> &'static str {
    match role {
        ExecutorRole::Invocation => "invocation",
        ExecutorRole::EvmExecution => "evm",
        ExecutorRole::SolanaExecution => "solana",
    }
}

/// An order for `payloads` under the bindings of `authorities`.
pub fn order(authorities: &ExecutorAuthorities, payloads: &Payloads, operation: &str) -> ExecutorOrder {
    ExecutorOrder {
        operation: OperationFamilyId::unchecked(operation),
        wallet: root(),
        wallet_revision: WALLET_REVISION,
        mandate: mandate(),
        uih_root: sha256(b"o01 synthetic UIH root"),
        grant_id: GRANT.into(),
        action_expiry_height: ACTION_EXPIRY,
        actions: ExecutorRole::ALL
            .iter()
            .map(|r| OrderAction { role: *r, executor: authorities.digest(*r), payload_digest: payload_digest(payloads.get(*r)).unwrap(), nonce_slot: slot(*r, 5) })
            .collect(),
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
                    BTreeMap::from([(self.role, self.enrolled[i].clone())]),
                    Epoch(1),
                )
            })
            .collect()
    }

    pub fn coordinator(&self) -> ExecutorCoordinator<'_> {
        ExecutorCoordinator::new(&self.authorities, &self.orders, &self.grants)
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
