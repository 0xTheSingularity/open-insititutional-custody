//! Shared harness for the super wallet user-share tests: network keys,
//! enrollment, per-user aux, message routing, and independent checks
//! (`k256`, `sha2`, `alloy`, libbitcoinconsensus) that never call the code
//! under test. Not audited; never use with real funds.
#![allow(dead_code)]

use k256::ecdsa::signature::hazmat::PrehashVerifier;
use k256::ecdsa::{RecoveryId, Signature as EcdsaSignature, VerifyingKey};
use k256::elliptic_curve::ops::Reduce;
use k256::elliptic_curve::sec1::ToEncodedPoint;
use k256::elliptic_curve::bigint::U512;
use k256::{ProjectivePoint, Scalar};
use oic_adapter_api::*;
use oic_adapter_bitcoin::descriptor::WalletDescriptor;
use oic_adapter_bitcoin::evidence::*;
use oic_adapter_bitcoin::tx::{OutPoint, Transaction};
use oic_adapter_bitcoin::*;
use oic_crypto_provider::*;
use oic_crypto_provider_cggmp24_secp256k1::user_share::*;
use oic_crypto_provider_cggmp24_secp256k1::*;
use oic_domain_types::*;
use oic_one_time_state_ledger::InMemoryLedger;
use rand::rngs::StdRng;
use rand::SeedableRng;
use sha2::{Digest, Sha256, Sha512};
use std::collections::{BTreeMap, VecDeque};

pub const EVM: SchemeId = SchemeId::EcdsaSecp256k1Keccak256Prehashed;
pub const BTC: SchemeId = SchemeId::EcdsaSecp256k1Sha256dPrehashed;
pub const COSMOS: SchemeId = SchemeId::EcdsaSecp256k1Sha256Prehashed;
/// The wallet `W` whose canonical address gives the root id.
pub const WALLET: &str = "0x8ba1f109551bd432803012645ac136ddd64dba72";

pub fn pid(s: &str) -> ParticipantId {
    ParticipantId::unchecked(s)
}

pub fn rng(seed: u64) -> StdRng {
    StdRng::seed_from_u64(seed)
}

pub fn root() -> RootId {
    RootId::from_canonical_address(WALLET).unwrap()
}

/// The three primes of `fixtures/primes-128.json` (shared with the provider tests).
pub fn validator_primes() -> Vec<Primes> {
    serde_json::from_str(include_str!("../fixtures/primes-128.json")).expect("prime fixture")
}

/// Pregenerated primes for the user-share tests (`fixtures/primes-user-128.json`).
pub fn more_primes() -> Vec<Primes> {
    serde_json::from_str(include_str!("../fixtures/primes-user-128.json")).expect("prime fixture")
}

pub fn ceremony(key_id: &str, names: &[String], t: u16, epoch: u64) -> KeygenCeremony {
    KeygenCeremony {
        key_id: KeyId::unchecked(key_id),
        key_epoch: Epoch(epoch),
        institution_id: InstitutionId::unchecked("inst"),
        environment_id: EnvironmentId::unchecked("dev"),
        participants: names.iter().map(|n| pid(n)).collect(),
        threshold: t,
        networks: vec![NetworkId::unchecked("evm-devsim"), NetworkId::unchecked("bitcoin-regtest")],
        recovery_profile: "dkg".into(),
    }
}

/// Seed of `name`'s Ed25519 identity key, which signs its round messages
/// and partial signatures (validators and the user party alike).
pub fn identity_seed(name: &str) -> [u8; 32] {
    Sha256::digest(format!("test identity/{name}").as_bytes()).into()
}

pub fn identity(name: &str) -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&identity_seed(name))
}

pub fn provider(scheme: SchemeId, name: &str, seed: u64) -> Cggmp24Secp256k1Provider {
    let p = Cggmp24Secp256k1Provider::for_scheme(scheme, pid(name), [seed as u8; 32], Box::new(rng(seed))).unwrap();
    p.set_identity_key(identity_seed(name));
    p
}

/// Pin every validator's identity public key at every other validator, and
/// the user's (if any) at every validator and theirs at the user.
pub fn introduce(vs: &[&Cggmp24Secp256k1Provider], user: Option<&Cggmp24UserSigner>) {
    for a in vs {
        for b in vs.iter().filter(|b| b.participant() != a.participant()) {
            a.set_peer_identity(b.participant(), b.identity_public_key().unwrap()).unwrap();
        }
        if let Some(u) = user {
            a.set_peer_identity(u.participant(), u.identity_public_key().unwrap()).unwrap();
            u.set_peer_identity(a.participant(), a.identity_public_key().unwrap()).unwrap();
        }
    }
}

/// A network key: one provider per committee member, after the cggmp24 key ceremony.
pub struct Net {
    pub vs: Vec<Cggmp24Secp256k1Provider>,
    pub dkg: DistributedKeyResult,
    pub key_id: KeyId,
}

impl Net {
    /// `t`-of-`names.len()` network key for `scheme`; `primes[i]` for `names[i]`.
    pub fn new(scheme: SchemeId, key_id: &str, names: &[String], t: u16, primes: Vec<Primes>, seed: u64) -> Net {
        let vs: Vec<_> = names.iter().enumerate().map(|(i, n)| provider(scheme, n, seed + i as u64)).collect();
        let refs: Vec<&Cggmp24Secp256k1Provider> = vs.iter().collect();
        let dkg = run_dkg(&refs, &ceremony(key_id, names, t, 1), primes).expect("key ceremony");
        introduce(&refs, None);
        Net { vs, dkg, key_id: KeyId::unchecked(key_id) }
    }

    pub fn refs(&self) -> Vec<&Cggmp24Secp256k1Provider> {
        self.vs.iter().collect()
    }

    pub fn by_name(&self, names: &[&str]) -> Vec<&Cggmp24Secp256k1Provider> {
        names.iter().map(|n| self.vs.iter().find(|v| v.participant().as_str() == *n).unwrap()).collect()
    }
}

pub fn names(prefix: &str, n: usize) -> Vec<String> {
    (1..=n).map(|i| format!("{prefix}{i}")).collect()
}

pub fn prf_secret(byte: u8) -> ShareSecret {
    ShareSecret::from_prf_output([byte; 32])
}

pub fn share_key(scheme: SchemeId, byte: u8) -> UserShareKey {
    UserShareKey::derive(scheme, &root(), &prf_secret(byte)).unwrap()
}

/// Register `key` with every validator; all must return the same view.
pub fn enroll(vs: &[&Cggmp24Secp256k1Provider], key_id: &KeyId, key: &UserShareKey) -> UserKeyView {
    let reg = key.register(&root(), &mut rng(11)).unwrap();
    let views: Vec<UserKeyView> = vs.iter().map(|v| v.register_user(key_id, &reg).unwrap()).collect();
    assert!(views.windows(2).all(|w| w[0] == w[1]), "every validator returns the same view");
    views[0].clone()
}

/// A user signer with completed per-user aux info over `vs` (the whole committee).
pub fn user_with_aux(vs: &[&Cggmp24Secp256k1Provider], key: UserShareKey, view: &UserKeyView, aux_epoch: u64, validator_primes: Vec<Primes>, user_primes: Primes) -> Cggmp24UserSigner {
    let user = Cggmp24UserSigner::new(key, view.clone(), Box::new(rng(900 + aux_epoch))).unwrap();
    user.set_identity_key(identity_seed(user.participant().as_str()));
    introduce(vs, Some(&user));
    run_user_aux(vs, &user, aux_epoch, validator_primes, user_primes).expect("per-user aux");
    user
}

pub fn slot(network: &str, nonce: u64) -> NativeNonceSlot {
    NativeNonceSlot { network: NetworkId::unchecked(network), account: WALLET.into(), nonce }
}

pub fn op(name: &str) -> OperationFamilyId {
    OperationFamilyId::unchecked(name)
}

pub fn party(scheme: SchemeId, slot: &NativeNonceSlot, operation: &OperationFamilyId) -> UserParty {
    UserParty::new(UserKeyId::new(root(), scheme), slot.clone(), operation.clone())
}

pub fn payload(scheme: SchemeId, digest: [u8; 32]) -> NativeSigningPayload {
    NativeSigningPayload {
        payload_index: 0,
        scheme_id: scheme,
        message_or_digest: Bytes(digest.to_vec()),
        required_key_id: UserKeyId::new(root(), scheme).key_id(),
        native_signing_context: "test".into(),
    }
}

pub fn digest(tag: &str) -> [u8; 32] {
    Sha256::digest(tag.as_bytes()).into()
}

/// Per-party one-time ledgers that persist across sessions.
#[derive(Default)]
pub struct Ledgers {
    pub validators: BTreeMap<ParticipantId, InMemoryLedger>,
    pub user: InMemoryLedger,
}

impl Ledgers {
    pub fn of(&mut self, p: &ParticipantId) -> &InMemoryLedger {
        self.validators.entry(p.clone()).or_default()
    }
}

fn aborted(reason: String) -> OicError {
    OicError::invalid_signature(format!("session aborted: {reason}"))
}

/// Run one user session under network key `net` up to the partial
/// signatures: start every validator in `vs` and the user (if any) with
/// `participants = vs + user`, route every message (broadcasts to every
/// other party, point to point to `to`), and return every party's signed
/// round-4 share. The first refusal or abort is returned as `Err`.
pub fn sign_shares(net: &KeyId, vs: &[&Cggmp24Secp256k1Provider], user: Option<&Cggmp24UserSigner>, session: &str, payload: &NativeSigningPayload, party: &UserParty, ledgers: &mut Ledgers) -> OicResult<Vec<(ParticipantId, Bytes)>> {
    let session = SigningSessionId::unchecked(session);
    let mut participants: Vec<ParticipantId> = vs.iter().map(|v| v.participant().clone()).collect();
    if user.is_some() {
        participants.insert(participants.len() / 2, party.participant.clone());
    }
    let mut queue: VecDeque<PeerMessage> = VecDeque::new();
    let mut shares: BTreeMap<ParticipantId, Bytes> = BTreeMap::new();
    let mut absorb = |who: &ParticipantId, step: ProtocolStep, queue: &mut VecDeque<PeerMessage>| -> OicResult<()> {
        match step {
            ProtocolStep::Send(m) => queue.extend(m),
            ProtocolStep::Waiting => {}
            ProtocolStep::Share(b) => {
                shares.insert(who.clone(), b);
            }
            ProtocolStep::Aborted(r) => return Err(aborted(r)),
            ProtocolStep::Complete(_) => panic!("cggmp24 never completes alone"),
        }
        Ok(())
    };
    for v in vs {
        let step = v.start_user_signing_session(&session, net, payload, &participants, party, ledgers.of(v.participant()), Epoch(1))?;
        absorb(v.participant(), step, &mut queue)?;
    }
    if let Some(u) = user {
        let step = u.start_session(&session, payload, &participants, &party.nonce_slot, &party.operation)?;
        absorb(u.participant(), step, &mut queue)?;
    }
    while let Some(m) = queue.pop_front() {
        for v in vs.iter().filter(|v| *v.participant() != m.from && m.to.as_ref().is_none_or(|to| to == v.participant())) {
            let step = v.advance_protocol(&session, &m, ledgers.of(v.participant()))?;
            absorb(v.participant(), step, &mut queue)?;
        }
        if let Some(u) = user.filter(|u| *u.participant() != m.from && m.to.as_ref().is_none_or(|to| to == u.participant())) {
            let step = u.advance(&session, &m, &ledgers.user)?;
            absorb(u.participant(), step, &mut queue)?;
        }
    }
    if shares.len() != participants.len() {
        return Err(OicError::invalid_request(format!("only {} of {} parties released a share", shares.len(), participants.len())));
    }
    Ok(shares.into_iter().collect())
}

/// [`sign_shares`], then aggregate at the first validator and at the user,
/// and return the signature.
pub fn sign(net: &KeyId, vs: &[&Cggmp24Secp256k1Provider], user: Option<&Cggmp24UserSigner>, session: &str, payload: &NativeSigningPayload, party: &UserParty, ledgers: &mut Ledgers) -> OicResult<SignatureBytes> {
    let list = sign_shares(net, vs, user, session, payload, party, ledgers)?;
    let session = SigningSessionId::unchecked(session);
    let sig = vs[0].aggregate(&session, &list)?;
    if let Some(u) = user {
        assert_eq!(u.aggregate(&session, &list)?, sig, "user-side aggregation gives the same signature");
    }
    Ok(sig)
}

// ---------------------------------------------------------------------------
// Independent checks
// ---------------------------------------------------------------------------

fn lp(fields: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for f in fields {
        out.extend_from_slice(&(f.len() as u32).to_be_bytes());
        out.extend_from_slice(f);
    }
    out
}

/// Independent `H_c` (SHA-512, reduced mod n with `k256`).
pub fn h_c(tag: &str, c: &str, fields: &[&[u8]]) -> Scalar {
    let mut all: Vec<&[u8]> = vec![tag.as_bytes(), c.as_bytes()];
    all.extend_from_slice(fields);
    let wide: [u8; 64] = Sha512::digest(lp(&all)).into();
    <Scalar as Reduce<U512>>::reduce(U512::from_be_slice(&wide))
}

/// The curve id of the share, the tweak and the registration statement:
/// `secp256k1` for every ECDSA scheme (`oic_user_share::secp256k1::CURVE_ID`).
pub fn curve_tag(_scheme: SchemeId) -> &'static str {
    "secp256k1"
}

/// Independent `tau_u = H_c("SW/tweak/v2" || "secp256k1" || root_id || A_u)`
/// for the user whose first registered share is `a`.
pub fn tweak_v2(a: &Scalar) -> Scalar {
    let point = (ProjectivePoint::GENERATOR * *a).to_affine().to_encoded_point(true);
    h_c("SW/tweak/v2", "secp256k1", &[root().as_bytes(), point.as_bytes()])
}

/// `X_u = a_u*G + X_net + tau_u*G`, recomputed with `k256` from the share secret byte.
pub fn expected_address(scheme: SchemeId, secret_byte: u8, x_net: &[u8]) -> Vec<u8> {
    let a = h_c("SW/share/v1", curve_tag(scheme), &[root().as_bytes(), &[secret_byte; 32]]);
    let tau = tweak_v2(&a);
    let x_net = k256::PublicKey::from_sec1_bytes(x_net).unwrap().to_projective();
    let x = ProjectivePoint::GENERATOR * a + x_net + ProjectivePoint::GENERATOR * tau;
    x.to_affine().to_encoded_point(true).as_bytes().to_vec()
}

/// `k256` check of a 65-byte `r || s || recid` signature: low s, verifies,
/// and the recovery id recovers `key`. A Cosmos signature must instead be
/// exactly 64 bytes `r || s`, low s.
pub fn k256_verify(key: &[u8], digest: &[u8; 32], sig: &SignatureBytes) -> bool {
    let b = sig.bytes.as_slice();
    let want = if sig.scheme == COSMOS { 64 } else { 65 };
    if b.len() != want {
        return false;
    }
    let Ok(vk) = VerifyingKey::from_sec1_bytes(key) else { return false };
    let Ok(s) = EcdsaSignature::from_slice(&b[..64]) else { return false };
    if s.normalize_s().is_some() || vk.verify_prehash(digest, &s).is_err() {
        return false;
    }
    if want == 64 {
        return true;
    }
    let Some(recid) = RecoveryId::from_byte(b[64]) else { return false };
    VerifyingKey::recover_from_prehash(digest, &s, recid).is_ok_and(|k| k == vk)
}

/// The EVM address of a compressed key: last 20 bytes of Keccak-256 of the uncompressed point.
pub fn evm_address(key: &[u8]) -> [u8; 20] {
    use sha3::Keccak256;
    let pk = k256::PublicKey::from_sec1_bytes(key).unwrap();
    let h = Keccak256::digest(&pk.to_encoded_point(false).as_bytes()[1..]);
    h[12..].try_into().unwrap()
}

/// The P2WPKH scriptPubKey of a compressed key, built with the `bitcoin` crate.
pub fn p2wpkh_script(key: &[u8]) -> Vec<u8> {
    let pk = bitcoin::CompressedPublicKey::from_slice(key).unwrap();
    bitcoin::ScriptBuf::new_p2wpkh(&pk.wpubkey_hash()).to_bytes()
}

/// The P2WPKH address of a compressed key on regtest, from the `bitcoin` crate.
pub fn p2wpkh_address(key: &[u8]) -> String {
    let pk = bitcoin::CompressedPublicKey::from_slice(key).unwrap();
    bitcoin::Address::p2wpkh(&pk, bitcoin::Network::Regtest).to_string()
}

/// Script verification of input `index` with libbitcoinconsensus
/// (Bitcoin Core 26.0's interpreter), all pre-taproot flags.
pub fn consensus_verify(tx: &[u8], index: usize, spent_script: &[u8], amount: u64) -> Result<(), String> {
    bitcoinconsensus::verify_with_flags(spent_script, amount, tx, None, index, bitcoinconsensus::VERIFY_ALL_PRE_TAPROOT).map_err(|e| format!("{e:?}"))
}

// ---------------------------------------------------------------------------
// Bitcoin adapter fixture under the user's composed key
// ---------------------------------------------------------------------------

pub const OBSERVED_AT: u64 = 1_700_000_000;
pub const GENESIS: [u8; 32] = [0x0f; 32];
pub const UTXO_A: u64 = 150_000;
pub const UTXO_B: u64 = 60_000;
pub const HEAD: u64 = 500;

pub fn outpoint_a() -> OutPoint {
    OutPoint { txid: [0xa1; 32], vout: 0 }
}

pub fn outpoint_b() -> OutPoint {
    OutPoint { txid: [0xb2; 32], vout: 3 }
}

/// Everything the Bitcoin adapter needs to build and verify a P2WPKH spend
/// of the user's address key.
pub struct BtcFx {
    pub profile: ChainProfile,
    pub wallet: ChainWallet,
    pub key: KeyDescriptor,
    pub asset: Asset,
    pub destination: CounterpartyDestination,
    pub evidence: EvidenceBundle,
    pub intent: Intent,
}

pub fn btc_fixture(view: &UserKeyView, amount: u128) -> BtcFx {
    let profile = ChainProfile { evidence_sources: Vec::new(),
        chain_profile_id: ChainProfileId::unchecked("bitcoin-regtest-v1"),
        adapter_id: AdapterId::unchecked(ADAPTER_ID),
        network_id: NetworkId::unchecked("bitcoin-regtest"),
        network_binding: network_binding_for_genesis(&GENESIS),
        display_name: "Bitcoin regtest".into(),
        accepted_versions: vec![VERSION_PSBT_P2WPKH.into()],
        finality_commitment: "6-confirmations".into(),
        finality_depth: 6,
        max_evidence_age_seconds: 120,
        accepted_trust_levels: vec![EvidenceTrustLevel::DevelopmentSimulator],
    };
    let key = KeyDescriptor {
        key_id: view.user_key_id().key_id(),
        key_epoch: view.key_epoch,
        scheme: BTC,
        public_key: view.address_public_key(),
        backend_id: BACKEND_ID.into(),
        backend_commit: PINNED_VERSIONS.into(),
        participants: view.committee.clone(),
        threshold: view.threshold,
        institution_id: InstitutionId::unchecked("inst"),
        environment_id: EnvironmentId::unchecked("dev"),
        networks: vec![profile.network_id.clone()],
        recovery_profile: "super-wallet-user-share".into(),
    };
    let (address, display) = BitcoinAdapter.derive_address(&key.public_key).unwrap();
    let wallet = ChainWallet {
        chain_wallet_id: ChainWalletId::unchecked("btc-wallet-sw"),
        vault_id: VaultId::unchecked("vault-1"),
        chain_profile_id: profile.chain_profile_id.clone(),
        network_id: profile.network_id.clone(),
        key_id: key.key_id.clone(),
        key_epoch: key.key_epoch,
        address,
        address_display: display,
        active: true,
    };
    let asset = Asset {
        asset_id: AssetId::unchecked("regtest-btc"),
        network_id: profile.network_id.clone(),
        asset: AssetKind::Native,
        decimals: 8,
        symbol: "BTC".into(),
        behavior: AssetBehaviorProfile::Standard,
    };
    let destination = CounterpartyDestination {
        destination_id: DestinationId::unchecked("btc-dest-1"),
        version: 1,
        network_id: profile.network_id.clone(),
        address: Bytes(exit_script()),
        address_display: "bcrt1q...".into(),
        display_name: "Counterparty".into(),
        allowed_assets: vec![],
        verification_evidence: "test".into(),
        activation_epoch: Epoch(1),
        administrative_signatures: vec![],
    };
    let ws = WalletDescriptor::from_public_key(view.address_key.as_slice()).unwrap().script_pubkey();
    let utxo = |value: u64, confirmations: u64| {
        Bytes(oic_canonical_encoding::canonical_bytes(&UtxoEvidence { value, script_pubkey: Bytes(ws.clone()), height: HEAD + 1 - confirmations, confirmations }).unwrap())
    };
    let mut items = BTreeMap::new();
    items.insert(KEY_GENESIS_HASH.to_string(), Bytes(GENESIS.to_vec()));
    items.insert(KEY_FEE_RATE.to_string(), Bytes(10u64.to_be_bytes().to_vec()));
    items.insert(utxo_key(&outpoint_a()), utxo(UTXO_A, 10));
    items.insert(utxo_key(&outpoint_b()), utxo(UTXO_B, 3));
    let evidence = EvidenceBundle { attestations: Vec::new(),
        chain_profile_id: profile.chain_profile_id.clone(),
        network_id: profile.network_id.clone(),
        state: StateReference { height: HEAD, hash: Bytes(vec![7; 32]), commitment: "latest".into() },
        sources: vec![EvidenceSourceId::unchecked("dev-node")],
        trust_level: EvidenceTrustLevel::DevelopmentSimulator,
        observed_at: UnixSeconds(OBSERVED_AT),
        max_staleness_seconds: 60,
        verifier_version: "test".into(),
        items,
    };
    let intent = Intent {
        schema_version: 1,
        intent_id: IntentId::unchecked("intent-btc-sw"),
        institution_id: InstitutionId::unchecked("inst"),
        environment_id: EnvironmentId::unchecked("dev"),
        vault_id: wallet.vault_id.clone(),
        chain_wallet_id: wallet.chain_wallet_id.clone(),
        chain_profile_id: profile.chain_profile_id.clone(),
        operation: IntentOperation::AssetTransfer {
            asset_id: asset.asset_id.clone(),
            amount_base_units: Amount(amount),
            destination_id: destination.destination_id.clone(),
            destination_version: destination.version,
        },
        constraints: IntentConstraints { max_network_fee_base_units: Amount(10_000), approval_mode: ApprovalMode::ExactCandidate, maximum_successful_payments: 1 },
        purpose: OperationPurpose::Settlement,
        external_reference: "ref".into(),
        proposer_credential_id: CredentialId::unchecked("cred"),
        created_at: UnixSeconds(OBSERVED_AT - 100),
    };
    BtcFx { profile, wallet, key, asset, destination, evidence, intent }
}

impl BtcFx {
    pub fn build(&self) -> Candidate {
        let ctx = BuildContext {
            intent: self.intent.clone(),
            wallet: self.wallet.clone(),
            key: self.key.clone(),
            asset: self.asset.clone(),
            destination: self.destination.clone(),
            profile: self.profile.clone(),
            evidence: self.evidence.clone(),
            candidate_id: CandidateId::unchecked("btc-cand-sw"),
            candidate_revision: 1,
            operation_family_id: OperationFamilyId::unchecked("btc-family-sw"),
            built_at: UnixSeconds(OBSERVED_AT + 10),
        };
        BitcoinAdapter.build_candidate(&ctx).unwrap()
    }

    /// The value of the wallet UTXO spent by `input` of `tx`.
    pub fn input_value(&self, tx: &Transaction, input: usize) -> u64 {
        if tx.inputs[input].prevout == outpoint_a() {
            UTXO_A
        } else {
            UTXO_B
        }
    }
}

/// The user's exit / counterparty P2WPKH script (`OP_0 <20 bytes>`).
pub fn exit_script() -> Vec<u8> {
    let mut s = vec![0x00, 0x14];
    s.extend_from_slice(&[0x5e; 20]);
    s
}

/// The 64-byte compact `r || s` the Bitcoin adapter takes, from a 65-byte provider signature.
pub fn compact(sig: &SignatureBytes) -> SignatureBytes {
    SignatureBytes { scheme: BTC, bytes: Bytes(sig.bytes.as_slice()[..64].to_vec()) }
}
