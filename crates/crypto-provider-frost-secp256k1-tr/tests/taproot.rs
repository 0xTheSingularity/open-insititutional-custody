//! Bitcoin Taproot over threshold BIP340: the BIP340 network key alone, and
//! the super wallet user share `X_u = A_u + X_net + tau_u*G` with user + any
//! `t` validators signing P2TR key-path spends. Test names start with the
//! ETO acceptance criterion they trace (`docs/eto-acceptance-trace.md`).
//!
//! Not audited; never use with real funds.
//!
//! Independent checks, not the code under test: `a_u`, `tau_u` and `X_u`
//! are recomputed here with `sha2` and plain `k256` arithmetic; the BIP341
//! output key and the `tb1p` address come from rust-bitcoin's `tap_tweak`;
//! every spend is checked with libbitcoinconsensus 26.0 (all flags,
//! taproot included), the same script interpreter the P2WPKH tests use.
//!
//! Verify: `cargo test --locked -p oic-crypto-provider-frost-secp256k1-tr --test taproot`

use bitcoin::key::{TapTweak, XOnlyPublicKey};
use bitcoin::secp256k1::Secp256k1;
use k256::elliptic_curve::ops::Reduce;
use k256::elliptic_curve::sec1::ToEncodedPoint;
use k256::elliptic_curve::PrimeField;
use k256::{ProjectivePoint, Scalar, U256};
use oic_adapter_api::{ChainAdapter, SignedTransaction};
use oic_adapter_bitcoin::address::{script_to_address, AddressNetwork};
use oic_adapter_bitcoin::psbt::Psbt;
use oic_adapter_bitcoin::tx::{OutPoint, Transaction, TxIn, TxOut, SEQUENCE_RBF, SIGHASH_DEFAULT};
use oic_adapter_bitcoin::BitcoinAdapter;
use oic_crypto_provider::*;
use oic_crypto_provider_frost_secp256k1_tr::user_share::*;
use oic_crypto_provider_frost_secp256k1_tr::*;
use oic_domain_types::*;
use oic_one_time_state_ledger::InMemoryLedger;
use rand::rngs::StdRng;
use rand::SeedableRng;
use sha2::{Digest, Sha512};
use std::collections::BTreeMap;

const NET: &str = "net-bip340";
const WALLET: &str = "tb1q-super-wallet-root";
const SIGNET: &str = "bitcoin-signet";
const DAY: u64 = 86_400;
const WEEK: u64 = 7 * DAY;
const T0: u64 = 1_800_000_000;
const FUNDING: u64 = 50_000;

fn pid(s: &str) -> ParticipantId {
    ParticipantId::unchecked(s)
}

fn net() -> KeyId {
    KeyId::unchecked(NET)
}

fn rng(seed: u64) -> StdRng {
    StdRng::seed_from_u64(seed)
}

fn ceremony(names: &[&str], t: u16, epoch: u64) -> KeygenCeremony {
    KeygenCeremony {
        key_id: net(),
        key_epoch: Epoch(epoch),
        institution_id: InstitutionId::unchecked("inst"),
        environment_id: EnvironmentId::unchecked("testnet"),
        participants: names.iter().map(|n| pid(n)).collect(),
        threshold: t,
        networks: vec![NetworkId::unchecked(SIGNET)],
        recovery_profile: "dkg".into(),
    }
}

fn provider(name: &str, seed: u64) -> FrostTaprootProvider {
    let p = FrostTaprootProvider::new(pid(name), [9; 32], Box::new(rng(seed))).unwrap();
    p.set_identity_key([seed as u8; 32]);
    IDENTITIES.with(|m| m.borrow_mut().insert(p.participant().clone(), p.identity_public_key().unwrap()));
    p
}

fn introduce(all: &[&FrostTaprootProvider]) {
    for a in all {
        for b in all {
            if a.participant() != b.participant() {
                a.set_peer_identity(b.participant(), b.identity_public_key().unwrap()).unwrap();
            }
        }
    }
}

/// `n` validators `v1..vn` holding a `t`-of-`n` BIP340 network key from the real DKG.
fn network(n: usize, t: u16) -> (Vec<FrostTaprootProvider>, DistributedKeyResult) {
    let names: Vec<String> = (1..=n).map(|i| format!("v{i}")).collect();
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    let vs: Vec<FrostTaprootProvider> = refs.iter().enumerate().map(|(i, n)| provider(n, 100 + i as u64)).collect();
    let dkg = run_dkg(&vs.iter().collect::<Vec<_>>(), &ceremony(&refs, t, 1)).unwrap();
    introduce(&vs.iter().collect::<Vec<_>>());
    (vs, dkg)
}

fn root() -> RootId {
    RootId::from_canonical_address(WALLET).unwrap()
}

fn prf_key(byte: u8) -> UserShareKey {
    UserShareKey::derive(&root(), &ShareSecret::from_prf_output([byte; 32])).unwrap()
}

fn agreed(views: Vec<UserKeyView>) -> UserKeyView {
    assert!(views.windows(2).all(|w| w[0] == w[1]), "every validator returns the same view");
    views[0].clone()
}

fn enroll(vs: &[&FrostTaprootProvider], key: &UserShareKey) -> UserKeyView {
    let reg = key.register(&root(), &mut rng(7)).unwrap();
    agreed(vs.iter().map(|v| v.register_user(&net(), &reg).unwrap()).collect())
}

thread_local! {
    /// Identity public keys of every validator this test (thread) built, for the user signer.
    static IDENTITIES: std::cell::RefCell<BTreeMap<ParticipantId, [u8; 32]>> = const { std::cell::RefCell::new(BTreeMap::new()) };
}

fn validator_identities() -> BTreeMap<ParticipantId, [u8; 32]> {
    IDENTITIES.with(|m| m.borrow().clone())
}

fn signer(key: UserShareKey, view: &UserKeyView, seed: u64) -> FrostTaprootUserSigner {
    FrostTaprootUserSigner::new(key, view.clone(), Box::new(rng(seed))).unwrap().with_validator_identities(&validator_identities()).unwrap()
}

fn user_key_id() -> UserKeyId {
    UserKeyId::new(root(), SchemeId::SchnorrBip340)
}

// ---------------------------------------------------------------------------
// Independent derivation (sha2 + k256 arithmetic only)
// ---------------------------------------------------------------------------

fn lp(fields: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for f in fields {
        out.extend_from_slice(&(f.len() as u32).to_be_bytes());
        out.extend_from_slice(f);
    }
    out
}

/// `H_c` for BIP340: SHA-512 of the length-prefixed fields with curve id
/// `secp256k1/bip340`, read big-endian and reduced mod n as
/// `hi * 2^256 + lo`, with `2^256 mod n` written out.
fn h_c(tag: &str, fields: &[&[u8]]) -> Scalar {
    h_c_curve("secp256k1/bip340", tag, fields)
}

fn h_c_curve(curve: &str, tag: &str, fields: &[&[u8]]) -> Scalar {
    let mut all: Vec<&[u8]> = vec![tag.as_bytes(), curve.as_bytes()];
    all.extend_from_slice(fields);
    let wide: [u8; 64] = Sha512::digest(lp(&all)).into();
    let half = |b: &[u8]| <Scalar as Reduce<U256>>::reduce(U256::from_be_slice(b));
    let two_256 = Scalar::from_repr(hex32("000000000000000000000000000000014551231950b75fc4402da1732fc9bebf").into()).unwrap();
    half(&wide[..32]) * two_256 + half(&wide[32..])
}

fn hex32(s: &str) -> [u8; 32] {
    hex::decode(s).unwrap().try_into().unwrap()
}

fn sec1(p: &ProjectivePoint) -> Vec<u8> {
    p.to_affine().to_encoded_point(true).as_bytes().to_vec()
}

fn point(bytes: &[u8]) -> ProjectivePoint {
    use k256::elliptic_curve::sec1::FromEncodedPoint;
    ProjectivePoint::from(k256::AffinePoint::from_encoded_point(&k256::EncodedPoint::from_bytes(bytes).unwrap()).unwrap())
}

/// The full 33-byte `X_net` (the descriptor holds only its x coordinate).
fn x_net(v: &FrostTaprootProvider) -> ProjectivePoint {
    let pkp = frost_secp256k1_tr::keys::PublicKeyPackage::deserialize(v.network_public_package(&net()).unwrap().as_slice()).unwrap();
    point(&pkp.verifying_key().serialize().unwrap())
}

/// rust-bitcoin's BIP341 output key (key path, no script tree) of an internal key given as SEC1.
fn bitcoin_output_key(internal_sec1: &[u8]) -> Vec<u8> {
    let secp = Secp256k1::verification_only();
    let internal = XOnlyPublicKey::from_slice(&internal_sec1[1..]).unwrap();
    let (tweaked, _) = internal.tap_tweak(&secp, None);
    tweaked.to_x_only_public_key().serialize().to_vec()
}

fn p2tr(output_key: &[u8]) -> Vec<u8> {
    let mut s = vec![0x51, 0x20];
    s.extend_from_slice(output_key);
    s
}

// ---------------------------------------------------------------------------
// A P2TR key-path spend built and assembled by oic-adapter-bitcoin
// ---------------------------------------------------------------------------

/// One-input spend of `funding` (a UTXO paying `wallet_script`) to a P2TR
/// destination plus change, signed for `key` (a `SchnorrBip340` descriptor).
struct Spend {
    candidate: Candidate,
    spent: TxOut,
    key: KeyDescriptor,
}

fn outpoint(n: u8) -> OutPoint {
    OutPoint { txid: [n.wrapping_add(1); 32], vout: n as u32 }
}

fn spend(key: &KeyDescriptor, n: u8, fee: u64) -> Spend {
    let wallet_script = p2tr(key.public_key.bytes.as_slice());
    let spent = TxOut { value: FUNDING, script_pubkey: wallet_script.clone() };
    let tx = Transaction {
        version: 2,
        inputs: vec![TxIn { prevout: outpoint(n), script_sig: vec![], sequence: SEQUENCE_RBF, witness: vec![] }],
        outputs: vec![TxOut { value: 20_000, script_pubkey: p2tr(&[0xde; 32]) }, TxOut { value: FUNDING - 20_000 - fee, script_pubkey: wallet_script }],
        lock_time: 0,
    };
    let mut psbt = Psbt::new(tx).unwrap();
    psbt.inputs[0].witness_utxo = Some(spent.clone());
    psbt.inputs[0].sighash_type = Some(SIGHASH_DEFAULT);
    let bytes = Bytes(psbt.encode());
    let signing_payloads = BitcoinAdapter.signing_payloads(&bytes, key).unwrap();
    let candidate = Candidate {
        candidate_id: CandidateId::unchecked(format!("cand-{n}-{fee}")),
        candidate_revision: 1,
        intent_id: IntentId::unchecked("intent"),
        operation_family_id: OperationFamilyId::unchecked(format!("op-{n}")),
        chain_profile_id: ChainProfileId::unchecked("bitcoin-signet-v1"),
        adapter_id: AdapterId::unchecked(oic_adapter_bitcoin::ADAPTER_ID),
        adapter_version: oic_adapter_bitcoin::ADAPTER_VERSION.into(),
        native_unsigned_bytes: bytes,
        signing_payloads,
        evidence_bundle_hash: Hash32([0; 32]),
        built_at: UnixSeconds(T0),
    };
    Spend { candidate, spent, key: key.clone() }
}

impl Spend {
    fn digest(&self) -> Vec<u8> {
        self.candidate.signing_payloads[0].message_or_digest.0.clone()
    }

    fn payload(&self) -> NativeSigningPayload {
        self.candidate.signing_payloads[0].clone()
    }

    /// The replay slot the adapter's resource claim names: `(network, txid hex, vout)`.
    fn slot(&self) -> NativeNonceSlot {
        let o = self.spend_outpoint();
        NativeNonceSlot { network: NetworkId::unchecked(SIGNET), account: Bytes(o.txid.to_vec()).to_hex(), nonce: o.vout as u64 }
    }

    fn spend_outpoint(&self) -> OutPoint {
        Psbt::decode(self.candidate.native_unsigned_bytes.as_slice()).unwrap().tx.inputs[0].prevout
    }

    /// Assemble with the adapter (which checks the BIP340 signature), then
    /// run libbitcoinconsensus with every flag, taproot included.
    fn assemble_and_verify(&self, sig: &SignatureBytes) -> Result<SignedTransaction, String> {
        let signed = BitcoinAdapter.assemble_signed_transaction(&self.candidate, &self.key, std::slice::from_ref(sig)).map_err(|e| e.detail)?;
        consensus(signed.signed_bytes.as_slice(), &self.spent)?;
        Ok(signed)
    }
}

fn consensus(signed: &[u8], spent: &TxOut) -> Result<(), String> {
    let utxo = [bitcoinconsensus::Utxo { script_pubkey: spent.script_pubkey.as_ptr(), script_pubkey_len: spent.script_pubkey.len() as u32, value: spent.value as i64 }];
    bitcoinconsensus::verify_with_flags(
        &spent.script_pubkey,
        spent.value,
        signed,
        Some(&utxo),
        0,
        bitcoinconsensus::VERIFY_ALL_PRE_TAPROOT | bitcoinconsensus::VERIFY_TAPROOT,
    )
    .map_err(|e| format!("{e:?}"))
}

/// Put a 64-byte signature into the key-path witness by hand (no adapter
/// check) and ask libbitcoinconsensus.
fn consensus_with_raw_witness(s: &Spend, sig: &[u8]) -> Result<(), String> {
    let mut tx = Psbt::decode(s.candidate.native_unsigned_bytes.as_slice()).unwrap().tx;
    tx.inputs[0].witness = vec![sig.to_vec()];
    consensus(&tx.encode(), &s.spent)
}

// ---------------------------------------------------------------------------
// Signing sessions
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Ledgers {
    validators: BTreeMap<ParticipantId, InMemoryLedger>,
    user: InMemoryLedger,
}

impl Ledgers {
    fn of(&mut self, p: &ParticipantId) -> &InMemoryLedger {
        self.validators.entry(p.clone()).or_default()
    }
}

fn round2(session: &SigningSessionId, to: &ParticipantId, epoch: Epoch, pkg: &Bytes, version: &str) -> PeerMessage {
    PeerMessage {
        session_id: session.clone(),
        key_id: net(),
        key_epoch: epoch,
        from: pid("coordinator"),
        from_generation: Epoch(1),
        to: Some(to.clone()),
        round: 2,
        sequence: 1,
        protocol_version: version.into(),
        payload: pkg.clone(),
    }
}

/// User + `vs` sign `payload` (user omitted when `user` is `None`); the
/// first validator aggregates and the user aggregates too when present.
fn sign_user(vs: &[&FrostTaprootProvider], user: Option<&FrostTaprootUserSigner>, session: &str, payload: &NativeSigningPayload, slot: &NativeNonceSlot, ledgers: &mut Ledgers) -> OicResult<SignatureBytes> {
    let session = SigningSessionId::unchecked(session);
    let party = UserParty::new(user_key_id(), slot.clone(), OperationFamilyId::unchecked(format!("op-{}", slot.slot_id())));
    let validators: Vec<ParticipantId> = vs.iter().map(|v| v.participant().clone()).collect();
    let mut participants = validators.clone();
    if user.is_some() {
        participants.push(party.participant.clone());
    }
    let mut round1 = Vec::new();
    for v in vs {
        match v.start_user_signing_session(&session, &net(), payload, &participants, &party, ledgers.of(v.participant()), Epoch(1))? {
            ProtocolStep::Send(m) => round1.extend(m),
            other => panic!("unexpected {other:?}"),
        }
    }
    if let Some(u) = user {
        round1.push(u.start_session(&session, payload, &validators, slot, &party.operation, None)?);
    }
    let epoch = round1[0].key_epoch;
    for m in &round1 {
        for v in vs.iter().filter(|v| *v.participant() != m.from) {
            v.advance_protocol(&session, m, ledgers.of(v.participant()))?;
        }
        if let Some(u) = user.filter(|u| *u.participant() != m.from) {
            u.advance(&session, m, &ledgers.user)?;
        }
    }
    let commitments: Vec<(ParticipantId, Bytes)> = round1.iter().map(|m| (m.from.clone(), user_round1_commitments(m).unwrap())).collect();
    let package = build_signing_package(&commitments, payload.message_or_digest.as_slice())?;
    let mut shares = Vec::new();
    for v in vs {
        match v.advance_protocol(&session, &round2(&session, v.participant(), epoch, &package, USER_PROTOCOL_VERSION), ledgers.of(v.participant()))? {
            ProtocolStep::Share(s) => shares.push((v.participant().clone(), s)),
            other => panic!("unexpected {other:?}"),
        }
    }
    if let Some(u) = user {
        match u.advance(&session, &round2(&session, u.participant(), epoch, &package, USER_PROTOCOL_VERSION), &ledgers.user)? {
            ProtocolStep::Share(s) => shares.push((u.participant().clone(), s)),
            other => panic!("unexpected {other:?}"),
        }
    }
    let sig = vs[0].aggregate(&session, &shares)?;
    if let Some(u) = user {
        assert_eq!(u.aggregate(&session, &shares)?, sig, "user-side aggregation gives the same signature");
    }
    Ok(sig)
}

/// The user's P2TR key descriptor, as the administrative quorum enrolls it.
fn user_descriptor(dkg: &DistributedKeyResult, view: &UserKeyView) -> KeyDescriptor {
    user_key_descriptor(&dkg.descriptor, &user_key_id(), view.address_public_key()).unwrap()
}

/// User + `vs` sign a fresh one-input P2TR spend of the user's wallet;
/// returns the spend and the result of assembling and consensus-checking it.
fn spend_with(vs: &[&FrostTaprootProvider], user: Option<&FrostTaprootUserSigner>, key: &KeyDescriptor, n: u8, ledgers: &mut Ledgers) -> OicResult<(Spend, SignatureBytes)> {
    let s = spend(key, n, 500);
    let sig = sign_user(vs, user, &format!("s{n}"), &s.payload(), &s.slot(), ledgers)?;
    Ok((s, sig))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn network_key_alone_signs_a_p2tr_spend_for_the_dkg_output_key() {
    let (vs, dkg) = network(5, 3);
    assert_eq!((dkg.descriptor.scheme, dkg.descriptor.backend_id.as_str()), (SchemeId::SchnorrBip340, BACKEND_ID));
    assert_eq!(dkg.descriptor.public_key.bytes.len(), 32, "x-only output key");
    let caps = vs[0].capabilities();
    assert_eq!((caps.scheme, caps.message_convention), (SchemeId::SchnorrBip340, MessageConvention::PureMessage));

    let s = spend(&dkg.descriptor, 1, 400);
    let session = SigningSessionId::unchecked("net");
    let signers: Vec<ParticipantId> = vs[1..4].iter().map(|v| v.participant().clone()).collect();
    let ledger = InMemoryLedger::new();
    let mut round1 = Vec::new();
    for v in &vs[1..4] {
        match v.start_signing_session(&session, &net(), &{ let mut p = s.payload(); p.required_key_id = net(); p }, &signers, &ledger, Epoch(1)).unwrap() {
            ProtocolStep::Send(m) => round1.extend(m),
            other => panic!("unexpected {other:?}"),
        }
    }
    for m in &round1 {
        for v in vs[1..4].iter().filter(|v| *v.participant() != m.from) {
            v.advance_protocol(&session, m, &ledger).unwrap();
        }
    }
    let commitments: Vec<(ParticipantId, Bytes)> = round1.iter().map(|m| (m.from.clone(), m.payload.clone())).collect();
    let package = build_signing_package(&commitments, &s.digest()).unwrap();
    let shares: Vec<(ParticipantId, Bytes)> = vs[1..4]
        .iter()
        .map(|v| match v.advance_protocol(&session, &round2(&session, v.participant(), Epoch(1), &package, PROTOCOL_VERSION), &ledger).unwrap() {
            ProtocolStep::Share(b) => (v.participant().clone(), b),
            other => panic!("unexpected {other:?}"),
        })
        .collect();
    let sig = vs[1].aggregate(&session, &shares).unwrap();
    s.assemble_and_verify(&sig).expect("the 3-of-5 network key spends its own P2TR output");
}

#[test]
fn ac01_same_share_secret_gives_the_same_p2tr_address() {
    let (vs, dkg) = network(3, 2);
    let all: Vec<&FrostTaprootProvider> = vs.iter().collect();
    let (k1, k2) = (prf_key(11), prf_key(11));
    assert_eq!(k1.user_point(), k2.user_point());
    let view = enroll(&all, &k1);

    // Independent: X_u = a_u*G + X_net + tau_u*G; Q = rust-bitcoin's tap_tweak(x(X_u)).
    let a = h_c("SW/share/v1", &[root().as_bytes(), &[11; 32]]);
    let tau = h_c("SW/tweak/v1", &[root().as_bytes()]);
    let x_u = ProjectivePoint::GENERATOR * a + x_net(&vs[0]) + ProjectivePoint::GENERATOR * tau;
    assert_eq!(view.user_point.as_slice(), sec1(&(ProjectivePoint::GENERATOR * a)).as_slice());
    assert_eq!(view.address_key.as_slice(), sec1(&x_u).as_slice());
    let q = bitcoin_output_key(&sec1(&x_u));
    assert_eq!(view.address_public_key().bytes.as_slice(), q.as_slice());
    assert_eq!(p2tr_script(&view).0, p2tr(&q));
    let address = script_to_address(&p2tr(&q), AddressNetwork::Testnet).unwrap();
    assert!(address.starts_with("tb1p"), "{address}");
    let secp = Secp256k1::verification_only();
    let reference = bitcoin::Address::p2tr(&secp, XOnlyPublicKey::from_slice(&sec1(&x_u)[1..]).unwrap(), None, bitcoin::Network::Signet);
    assert_eq!(address, reference.to_string());
    // The adapter derives the same script and a rawtr() descriptor from the user key descriptor.
    let key = user_descriptor(&dkg, &view);
    let (script, display) = BitcoinAdapter.derive_address(&key.public_key).unwrap();
    assert_eq!(script.0, p2tr(&q));
    assert!(display.starts_with("rawtr("));
    for v in &all {
        assert_eq!(p2tr_script(&v.user_view(&net(), &root()).unwrap()).0, p2tr(&q));
    }

    // The re-derived share signs a spend from that address.
    let mut ledgers = Ledgers::default();
    let (s, sig) = spend_with(&all[..2], Some(&signer(k2, &view, 1)), &key, 1, &mut ledgers).unwrap();
    s.assemble_and_verify(&sig).unwrap();
    // A different secret gives a different address.
    let other = ProjectivePoint::GENERATOR * h_c("SW/share/v1", &[root().as_bytes(), &[12; 32]]) + x_net(&vs[0]) + ProjectivePoint::GENERATOR * tau;
    assert_ne!(bitcoin_output_key(&sec1(&other)), q);
    // The BIP340 share is not the ECDSA one from the same secret: the curve id differs.
    assert_ne!(a, h_c_curve("secp256k1/sha256d", "SW/share/v1", &[root().as_bytes(), &[11; 32]]));
}

#[test]
fn even_y_handling_signs_for_x_u_with_odd_and_even_y() {
    let (vs, dkg) = network(3, 2);
    let all: Vec<&FrostTaprootProvider> = vs.iter().collect();
    let mut seen = [false, false];
    let mut ledgers = Ledgers::default();
    for byte in 1u8..=40 {
        if seen == [true, true] {
            break;
        }
        let root_n = RootId::from_canonical_address(&format!("parity-{byte}")).unwrap();
        let key = UserShareKey::derive(&root_n, &ShareSecret::from_prf_output([byte; 32])).unwrap();
        let reg = key.register(&root_n, &mut rng(byte as u64)).unwrap();
        let view = agreed(all.iter().map(|v| v.register_user(&net(), &reg).unwrap()).collect());
        let odd = view.address_key.as_slice()[0] == 0x03;
        if seen[odd as usize] {
            continue;
        }
        seen[odd as usize] = true;
        assert_eq!(view.address_public_key().bytes.0, bitcoin_output_key(view.address_key.as_slice()));
        let user = FrostTaprootUserSigner::new(key, view.clone(), Box::new(rng(1))).unwrap().with_validator_identities(&validator_identities()).unwrap();
        let ukey = user_key_descriptor(&dkg.descriptor, &UserKeyId::new(root_n, SchemeId::SchnorrBip340), view.address_public_key()).unwrap();
        let s = spend(&ukey, byte, 500);
        let mut payload = s.payload();
        payload.required_key_id = ukey.key_id.clone();
        // sign_user uses root(); drive this root's session by hand through the same helper shape.
        let session = SigningSessionId::unchecked(format!("parity-{byte}"));
        let party = UserParty::new(UserKeyId::new(root_n, SchemeId::SchnorrBip340), s.slot(), OperationFamilyId::unchecked(format!("op-{byte}")));
        let validators: Vec<ParticipantId> = all[..2].iter().map(|v| v.participant().clone()).collect();
        let mut participants = validators.clone();
        participants.push(party.participant.clone());
        let mut round1 = Vec::new();
        for v in &all[..2] {
            if let ProtocolStep::Send(m) = v.start_user_signing_session(&session, &net(), &payload, &participants, &party, ledgers.of(v.participant()), Epoch(1)).unwrap() {
                round1.extend(m);
            }
        }
        round1.push(user.start_session(&session, &payload, &validators, &party.nonce_slot, &party.operation, None).unwrap());
        for m in &round1 {
            for v in all[..2].iter().filter(|v| *v.participant() != m.from) {
                v.advance_protocol(&session, m, ledgers.of(v.participant())).unwrap();
            }
            if *user.participant() != m.from {
                user.advance(&session, m, &ledgers.user).unwrap();
            }
        }
        let commitments: Vec<(ParticipantId, Bytes)> = round1.iter().map(|m| (m.from.clone(), user_round1_commitments(m).unwrap())).collect();
        let package = build_signing_package(&commitments, &s.digest()).unwrap();
        let mut shares = Vec::new();
        for v in &all[..2] {
            if let ProtocolStep::Share(b) = v.advance_protocol(&session, &round2(&session, v.participant(), Epoch(1), &package, USER_PROTOCOL_VERSION), ledgers.of(v.participant())).unwrap() {
                shares.push((v.participant().clone(), b));
            }
        }
        if let ProtocolStep::Share(b) = user.advance(&session, &round2(&session, user.participant(), Epoch(1), &package, USER_PROTOCOL_VERSION), &ledgers.user).unwrap() {
            shares.push((user.participant().clone(), b));
        }
        let sig = all[0].aggregate(&session, &shares).unwrap();
        s.assemble_and_verify(&sig).unwrap_or_else(|e| panic!("X_u with {} Y: {e}", if odd { "odd" } else { "even" }));
    }
    assert_eq!(seen, [true, true], "both parities of X_u were exercised");
}

#[test]
fn ac03_registration_without_a_proof_of_knowledge_is_rejected() {
    let (vs, _) = network(3, 2);
    let mut reg = prf_key(1).register(&root(), &mut rng(7)).unwrap();
    // The rogue point Y - X_net - tau*G with the proof of another key.
    let tau = h_c("SW/tweak/v1", &[root().as_bytes()]);
    let rogue = ProjectivePoint::GENERATOR * Scalar::from(42u64) - x_net(&vs[0]) - ProjectivePoint::GENERATOR * tau;
    reg.user_point = Bytes(sec1(&rogue));
    assert_eq!(vs[0].register_user(&net(), &reg).unwrap_err().code, ErrorCode::InvalidSignature);
    let mut missing = prf_key(1).register(&root(), &mut rng(7)).unwrap();
    missing.proof = Bytes(vec![]);
    assert!(vs[0].register_user(&net(), &missing).is_err());
    vs[0].register_user(&net(), &prf_key(1).register(&root(), &mut rng(7)).unwrap()).unwrap();
}

#[test]
fn ac04_ac28_user_plus_5_of_7_sign_a_p2tr_key_path_spend_that_passes_consensus_script_verification() {
    let (vs, dkg) = network(7, 5);
    let all: Vec<&FrostTaprootProvider> = vs.iter().collect();
    let view = enroll(&all, &prf_key(1));
    let key = user_descriptor(&dkg, &view);
    let user = signer(prf_key(1), &view, 1);
    let mut ledgers = Ledgers::default();
    for (n, chosen) in [vec![0usize, 1, 2, 3, 4], vec![2, 3, 4, 5, 6], vec![0, 2, 4, 5, 6]].into_iter().enumerate() {
        let vset: Vec<&FrostTaprootProvider> = chosen.iter().map(|i| &vs[*i]).collect();
        let (s, sig) = spend_with(&vset, Some(&user), &key, n as u8, &mut ledgers).unwrap();
        assert_eq!(sig.scheme, SchemeId::SchnorrBip340);
        assert_eq!(sig.bytes.len(), 64);
        let signed = s.assemble_and_verify(&sig).unwrap_or_else(|e| panic!("subset {chosen:?}: {e}"));
        // rust-bitcoin agrees on the txid and that the witness is a 64-byte key-path signature.
        let tx: bitcoin::Transaction = bitcoin::consensus::deserialize(signed.signed_bytes.as_slice()).unwrap();
        assert_eq!(tx.compute_txid().to_string(), signed.chain_tx_id.as_str());
        assert_eq!((tx.input[0].witness.len(), tx.input[0].witness.to_vec()[0].len()), (1, 64));
        // Control: the same signature over another spend fails consensus.
        let other = spend(&key, 100 + n as u8, 500);
        assert!(consensus_with_raw_witness(&other, sig.bytes.as_slice()).is_err());
    }
}

#[test]
fn ac05_validators_alone_cannot_sign_a_p2tr_spend() {
    let (vs, dkg) = network(7, 5);
    let all: Vec<&FrostTaprootProvider> = vs.iter().collect();
    let view = enroll(&all, &prf_key(1));
    let key = user_descriptor(&dkg, &view);
    let mut ledgers = Ledgers::default();
    // All seven validators without the user: refused before any share.
    assert_eq!(spend_with(&all, None, &key, 1, &mut ledgers).err().unwrap().code, ErrorCode::ScopeMismatch);
    // The user with fewer than t validators: refused.
    let user = signer(prf_key(1), &view, 1);
    assert!(spend_with(&all[..4], Some(&user), &key, 2, &mut ledgers).is_err());
    // A signature under the network key is not a valid witness for the user's output.
    let s = spend(&key, 3, 500);
    let k = k256::schnorr::SigningKey::from_bytes(&[7; 32]).unwrap();
    assert!(consensus_with_raw_witness(&s, &k.sign_raw(&s.digest(), &[0; 32]).unwrap().to_bytes()).is_err());
    assert_ne!(dkg.descriptor.public_key, key.public_key);
}

#[test]
fn rotation_keeps_x_u_and_the_p2tr_address_byte_identical() {
    let (vs, dkg) = network(5, 3);
    let all: Vec<&FrostTaprootProvider> = vs.iter().collect();
    let view = enroll(&all, &prf_key(1));
    let before = p2tr_script(&view);
    let deal = prf_key(1).rotation_deal(&prf_key(2), &view, &mut rng(5)).unwrap();
    let rotated = agreed(all.iter().map(|v| v.accept_user_deal(&net(), &deal.public, &deal.shares[v.participant()]).unwrap()).collect());
    assert_eq!(rotated.address_key, view.address_key);
    assert_eq!(p2tr_script(&rotated), before, "the P2TR script is byte-identical");
    assert_eq!(script_to_address(before.as_slice(), AddressNetwork::Testnet).unwrap(), script_to_address(p2tr_script(&rotated).as_slice(), AddressNetwork::Testnet).unwrap());
    assert_ne!(rotated.user_point, view.user_point);
    let key = user_descriptor(&dkg, &rotated);
    let mut ledgers = Ledgers::default();
    let (s, sig) = spend_with(&all[1..4], Some(&signer(prf_key(2), &rotated, 2)), &key, 1, &mut ledgers).unwrap();
    s.assemble_and_verify(&sig).unwrap();
}

#[test]
fn ac07_old_user_share_plus_quorum_cannot_sign_after_rotation() {
    let (vs, dkg) = network(7, 5);
    let all: Vec<&FrostTaprootProvider> = vs.iter().collect();
    let view = enroll(&all, &prf_key(1));
    let key = user_descriptor(&dkg, &view);
    let mut ledgers = Ledgers::default();
    let (s, sig) = spend_with(&all[..5], Some(&signer(prf_key(1), &view, 1)), &key, 0, &mut ledgers).unwrap();
    s.assemble_and_verify(&sig).unwrap();

    let deal = prf_key(1).rotation_deal(&prf_key(2), &view, &mut rng(5)).unwrap();
    let rotated = agreed(all.iter().map(|v| v.accept_user_deal(&net(), &deal.public, &deal.shares[v.participant()]).unwrap()).collect());
    // The old share with any 5 validators: refused at aggregation, naming the user.
    for (n, range) in [0..5usize, 2..7].into_iter().enumerate() {
        let old = signer(prf_key(1), &view, 10 + n as u64);
        let err = spend_with(&all[range], Some(&old), &key, 1 + n as u8, &mut ledgers).err().unwrap();
        assert_eq!(err.code, ErrorCode::MisbehavingParticipant);
        assert!(err.culprits.contains(old.participant()), "{}", err.detail);
    }
    assert_eq!(FrostTaprootUserSigner::new(prf_key(1), rotated.clone(), Box::new(rng(4))).err().unwrap().code, ErrorCode::ScopeMismatch);
    let (s, sig) = spend_with(&all[2..], Some(&signer(prf_key(2), &rotated, 3)), &key, 9, &mut ledgers).unwrap();
    s.assemble_and_verify(&sig).unwrap();
}

#[test]
fn ac06_ac26_reshare_to_5_of_9_keeps_the_p2tr_address_and_old_shares_no_longer_sign() {
    let (vs, dkg) = network(7, 5);
    let all: Vec<&FrostTaprootProvider> = vs.iter().collect();
    let view = enroll(&all, &prf_key(1));
    // Rotate first, so a per-user offset must be reshared too.
    let deal = prf_key(1).rotation_deal(&prf_key(2), &view, &mut rng(5)).unwrap();
    for v in &all {
        v.accept_user_deal(&net(), &deal.public, &deal.shares[v.participant()]).unwrap();
    }
    let old_pkp = vs[0].network_public_package(&net()).unwrap();

    // v1..v5 deal to the 5-of-9 committee {v1, v2, n1..n7}; v3..v7 leave.
    let news: Vec<FrostTaprootProvider> = (1..=7).map(|i| provider(&format!("n{i}"), 600 + i)).collect();
    let mut names = vec!["v1".to_string(), "v2".to_string()];
    names.extend((1..=7).map(|i| format!("n{i}")));
    let name_refs: Vec<&str> = names.iter().map(String::as_str).collect();
    let new_committee: Vec<ParticipantId> = names.iter().map(|n| pid(n)).collect();
    let dealers: Vec<ParticipantId> = (1..=5).map(|i| pid(&format!("v{i}"))).collect();
    let deals: Vec<ReshareDeal> = vs[..5].iter().map(|v| v.reshare_deal(&net(), &dealers, &new_committee, 5).unwrap()).collect();
    let receivers: Vec<&FrostTaprootProvider> = vs[..2].iter().chain(news.iter()).collect();
    let descriptors: Vec<KeyDescriptor> =
        receivers.iter().map(|r| r.reshare_receive(&ceremony(&name_refs, 5, 2), &dkg.descriptor, &old_pkp, &deals).unwrap().0).collect();
    assert!(descriptors.windows(2).all(|w| w[0] == w[1]));
    assert_eq!(descriptors[0].public_key, dkg.descriptor.public_key, "X_net does not change");
    assert_eq!((descriptors[0].threshold, descriptors[0].participants.len()), (5, 9));
    for v in &vs[2..] {
        v.erase_key(&net()).unwrap();
    }
    introduce(&receivers);

    let reshared = agreed(receivers.iter().map(|r| r.user_view(&net(), &root()).unwrap()).collect());
    assert_eq!(p2tr_script(&reshared), p2tr_script(&view), "the P2TR address survives the committee change");
    let key = user_descriptor(&descriptors_result(&descriptors[0]), &reshared);
    let user = signer(prf_key(2), &reshared, 2);
    let mut ledgers = Ledgers::default();
    for (n, range) in [0..5usize, 4..9].into_iter().enumerate() {
        let (s, sig) = spend_with(&receivers[range], Some(&user), &key, n as u8, &mut ledgers).unwrap();
        s.assemble_and_verify(&sig).unwrap();
    }
    // The departed validators erased their shares; the user refuses a set of old members.
    let s = spend(&key, 20, 500);
    let party = UserParty::new(user_key_id(), s.slot(), OperationFamilyId::unchecked("op-old"));
    assert_eq!(
        vs[2].start_user_signing_session(&SigningSessionId::unchecked("x"), &net(), &s.payload(), &dealers[2..], &party, &InMemoryLedger::new(), Epoch(1)).unwrap_err().code,
        ErrorCode::NotFound
    );
    let old_set: Vec<ParticipantId> = (3..=7).map(|i| pid(&format!("v{i}"))).collect();
    assert_eq!(user.start_session(&SigningSessionId::unchecked("old"), &s.payload(), &old_set, &s.slot(), &party.operation, None).unwrap_err().code, ErrorCode::ScopeMismatch);
}

/// A `DistributedKeyResult` around a reshared descriptor, for [`user_descriptor`].
fn descriptors_result(d: &KeyDescriptor) -> DistributedKeyResult {
    DistributedKeyResult { descriptor: d.clone(), sealed_shares: vec![] }
}

#[test]
fn ac31_backup_recovery_keeps_the_p2tr_address_and_retires_the_lost_share() {
    let (vs, dkg) = network(5, 3);
    let all: Vec<&FrostTaprootProvider> = vs.iter().collect();
    let backup = || UserShareKey::derive(&root(), &ShareSecret::from_prf_output([0xbb; 32])).unwrap();
    let committee: Vec<ParticipantId> = vs.iter().map(|v| v.participant().clone()).collect();
    let deal = prf_key(1).backup_deal(&backup(), RecoveryFactor::PasskeyPrf, &ExitAuthority::default(), &root(), &committee, 3, &mut rng(30)).unwrap();
    let reg = prf_key(1).register(&root(), &mut rng(7)).unwrap();
    let view = agreed(all.iter().map(|v| v.register_user_with_recovery(&net(), &reg, None, Some((&deal.public, &deal.shares[v.participant()]))).unwrap()).collect());
    let key = user_descriptor(&dkg, &view);

    let request = backup().sign_backup_request(&view, &mut rng(11)).unwrap();
    for v in &all {
        v.request_backup_recovery(&net(), &root(), &request, T0).unwrap();
    }
    let mask = backup().backup_unseal_mask(&view).unwrap();
    assert_eq!(vs[0].complete_backup_recovery(&net(), &root(), &mask, T0 + WEEK - 1).unwrap_err().code, ErrorCode::PolicyDenied);
    let recovered = agreed(all.iter().map(|v| v.complete_backup_recovery(&net(), &root(), &mask, T0 + WEEK).unwrap()).collect());
    assert_eq!(p2tr_script(&recovered), p2tr_script(&view));
    let mut ledgers = Ledgers::default();
    let (s, sig) = spend_with(&all[..3], Some(&signer(backup(), &recovered, 20)), &key, 1, &mut ledgers).unwrap();
    s.assemble_and_verify(&sig).unwrap();
    let lost = signer(prf_key(1), &view, 21);
    assert_eq!(spend_with(&all[2..], Some(&lost), &key, 2, &mut ledgers).err().unwrap().code, ErrorCode::MisbehavingParticipant);
}

#[test]
fn ac35_escrow_recovery_keeps_the_p2tr_address_after_the_delay() {
    let (vs, dkg) = network(5, 3);
    let all: Vec<&FrostTaprootProvider> = vs.iter().collect();
    let escrow = || UserShareKey::generate(&mut rng(40));
    let consent = EscrowConsent { holder: "Escrow Ltd".into(), delay_seconds: 3 * DAY };
    let committee: Vec<ParticipantId> = vs.iter().map(|v| v.participant().clone()).collect();
    let deal = prf_key(1).escrow_deal(&escrow(), &root(), &consent, &committee, 3, &mut rng(8)).unwrap();
    let reg = prf_key(1).register(&root(), &mut rng(7)).unwrap();
    let view = agreed(all.iter().map(|v| v.register_user_with_escrow(&net(), &reg, &deal.public, &deal.shares[v.participant()]).unwrap()).collect());
    let key = user_descriptor(&dkg, &view);

    let request = escrow().sign_escrow_request(&view, &mut rng(11)).unwrap();
    for v in &all {
        v.request_escrow_recovery(&net(), &root(), &request, T0).unwrap();
    }
    assert_eq!(vs[0].complete_escrow_recovery(&net(), &root(), T0 + 3 * DAY - 1).unwrap_err().code, ErrorCode::PolicyDenied);
    let recovered = agreed(all.iter().map(|v| v.complete_escrow_recovery(&net(), &root(), T0 + 3 * DAY).unwrap()).collect());
    assert_eq!(p2tr_script(&recovered), p2tr_script(&view));
    // The holder hands the user a new share with an ordinary rotation; the address stays.
    let handed = escrow().rotation_deal(&prf_key(3), &recovered, &mut rng(9)).unwrap();
    let rotated = agreed(all.iter().map(|v| v.accept_user_deal(&net(), &handed.public, &handed.shares[v.participant()]).unwrap()).collect());
    assert_eq!(p2tr_script(&rotated), p2tr_script(&view));
    let mut ledgers = Ledgers::default();
    let (s, sig) = spend_with(&all[2..], Some(&signer(prf_key(3), &rotated, 5)), &key, 1, &mut ledgers).unwrap();
    s.assemble_and_verify(&sig).unwrap();
}

#[test]
fn a_bip340_share_never_loads_into_another_backend_or_scheme() {
    let (vs, dkg) = network(3, 2);
    let mut ed = dkg.descriptor.clone();
    ed.backend_id = "frost-ed25519".into();
    assert_eq!(vs[0].load_share(&ed, vs[0].participant(), &dkg.sealed_shares[0].1).unwrap_err().code, ErrorCode::ScopeMismatch);
    let mut ecdsa = dkg.descriptor.clone();
    ecdsa.scheme = SchemeId::EcdsaSecp256k1Sha256dPrehashed;
    assert_eq!(vs[0].load_share(&ecdsa, vs[0].participant(), &dkg.sealed_shares[0].1).unwrap_err().code, ErrorCode::UnsupportedCapability);
}

/// Live signet or testnet4 run, by hand: user + 5-of-7 spend a real P2TR
/// output. The `tb1p` address and the BIP341 sighash are the same on both
/// networks; only the broadcast endpoint differs.
///
/// The keys come from fixed test seeds, so anyone can rebuild them; fund
/// the address with signet or testnet4 coins only. Not audited; never use
/// with real funds.
///
/// 1. `cargo test --locked -p oic-crypto-provider-frost-secp256k1-tr --test taproot live_signet -- --ignored --nocapture`
///    prints the `tb1p` funding address. Send signet or testnet4 coins to it.
/// 2. Run it again with `OIC_SIGNET_UTXO=<display txid>:<vout>:<sats>`. It
///    signs a spend of that output back to the same address (fee 300 sats),
///    checks it with libbitcoinconsensus, and prints the raw transaction.
/// 3. Broadcast the hex, for example
///    `curl -sd @tx.hex https://mempool.space/signet/api/tx` (or
///    `.../testnet4/api/tx`). First run, 2026-12-07, testnet4: txid
///    `813aca3def8ca2431a653c1ad037814846c917e253a5ad097358427ac23a9c86`.
///
/// Verify: the explorer shows the printed txid confirmed with a 64-byte
/// key-path witness.
#[test]
#[ignore = "live signet run; needs a funded UTXO, see the doc comment"]
fn live_signet_p2tr_spend_by_user_plus_5_of_7() {
    let (vs, dkg) = network(7, 5);
    let all: Vec<&FrostTaprootProvider> = vs.iter().collect();
    let view = enroll(&all, &prf_key(0x51));
    let key = user_descriptor(&dkg, &view);
    let script = p2tr_script(&view).0;
    let address = script_to_address(&script, AddressNetwork::Testnet).unwrap();
    println!("funding address (signet): {address}");
    let Ok(utxo) = std::env::var("OIC_SIGNET_UTXO") else { return };
    let parts: Vec<&str> = utxo.split(':').collect();
    let prevout = OutPoint { txid: oic_adapter_bitcoin::tx::txid_from_display(parts[0]).unwrap(), vout: parts[1].parse().unwrap() };
    let value: u64 = parts[2].parse().unwrap();
    let spent = TxOut { value, script_pubkey: script.clone() };
    let tx = Transaction {
        version: 2,
        inputs: vec![TxIn { prevout, script_sig: vec![], sequence: SEQUENCE_RBF, witness: vec![] }],
        outputs: vec![TxOut { value: value - 300, script_pubkey: script }],
        lock_time: 0,
    };
    let mut psbt = Psbt::new(tx).unwrap();
    psbt.inputs[0].witness_utxo = Some(spent.clone());
    psbt.inputs[0].sighash_type = Some(SIGHASH_DEFAULT);
    let bytes = Bytes(psbt.encode());
    let mut s = spend(&key, 0, 500);
    s.candidate.native_unsigned_bytes = bytes.clone();
    s.candidate.signing_payloads = BitcoinAdapter.signing_payloads(&bytes, &key).unwrap();
    s.spent = spent;
    let mut ledgers = Ledgers::default();
    let user = signer(prf_key(0x51), &view, 1);
    let sig = sign_user(&all[1..6], Some(&user), "live", &s.payload(), &s.slot(), &mut ledgers).unwrap();
    let signed = s.assemble_and_verify(&sig).unwrap();
    println!("txid: {}", signed.chain_tx_id.as_str());
    println!("raw: {}", signed.signed_bytes.to_hex());
}
