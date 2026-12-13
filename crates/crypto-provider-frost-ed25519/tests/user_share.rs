//! Super wallet user share over FROST(Ed25519): user plus any t validators
//! sign for `X_u = A_u + X_net + tau_u*G`; neither side signs alone.
//! Not audited; never use with real funds.
//!
//! Run: `cargo test -p oic-crypto-provider-frost-ed25519 --test user_share`.
//! Expected keys and addresses are recomputed here with `sha2` and
//! `curve25519-dalek` directly, and every signature is checked with
//! `ed25519-dalek` `verify_strict`, not with the code under test.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar;
use frost_ed25519 as frost;
use oic_adapter_api::ChainAdapter;
use oic_crypto_provider::*;
use oic_crypto_provider_frost_ed25519::user_share::*;
use oic_crypto_provider_frost_ed25519::*;
use oic_crypto_provider_frost_ed25519::suite::point_from_bytes;
use oic_domain_types::*;
use oic_one_time_state_ledger::InMemoryLedger;
use p256::ecdsa::signature::Signer as _;
use rand::rngs::StdRng;
use rand::SeedableRng;
use sha2::{Digest, Sha256, Sha512};
use std::collections::BTreeMap;

const NET: &str = "net-ed25519";
const WALLET: &str = "7EcDhSYGxXyscszYEp35KHN8vvw3svAuLKTzXwCFLtV";
const DEVNET: &str = "solana-devnet";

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
        environment_id: EnvironmentId::unchecked("dev"),
        participants: names.iter().map(|n| pid(n)).collect(),
        threshold: t,
        networks: vec![NetworkId::unchecked(DEVNET)],
        recovery_profile: "dkg".into(),
    }
}

fn provider(name: &str, seed: u64) -> FrostEd25519Provider {
    let p = FrostEd25519Provider::new(pid(name), [9; 32], Box::new(rng(seed))).unwrap();
    p.set_identity_key([seed as u8; 32]);
    IDENTITIES.with(|m| m.borrow_mut().insert(p.participant().clone(), p.identity_public_key().unwrap()));
    p
}

fn introduce(all: &[&FrostEd25519Provider]) {
    for a in all {
        for b in all {
            if a.participant() != b.participant() {
                a.set_peer_identity(b.participant(), b.identity_public_key().unwrap()).unwrap();
            }
        }
    }
}

/// `n` validators `v1..vn` holding a `t`-of-`n` network key from the real DKG.
fn network(n: usize, t: u16) -> (Vec<FrostEd25519Provider>, DistributedKeyResult) {
    let names: Vec<String> = (1..=n).map(|i| format!("v{i}")).collect();
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    let vs: Vec<FrostEd25519Provider> = refs.iter().enumerate().map(|(i, n)| provider(n, 100 + i as u64)).collect();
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

/// Register `key` with every validator; all must return the same view.
fn enroll(vs: &[&FrostEd25519Provider], key: &UserShareKey) -> UserKeyView {
    let reg = key.register(&root(), &mut rng(7)).unwrap();
    let views: Vec<UserKeyView> = vs.iter().map(|v| v.register_user(&net(), &reg).unwrap()).collect();
    assert!(views.windows(2).all(|w| w[0] == w[1]));
    views[0].clone()
}

thread_local! {
    /// Identity public keys of every validator this test (thread) built, for the user signer.
    static IDENTITIES: std::cell::RefCell<BTreeMap<ParticipantId, [u8; 32]>> = const { std::cell::RefCell::new(BTreeMap::new()) };
}

fn validator_identities() -> BTreeMap<ParticipantId, [u8; 32]> {
    IDENTITIES.with(|m| m.borrow().clone())
}

fn signer(key: UserShareKey, view: &UserKeyView, seed: u64) -> FrostEd25519UserSigner {
    FrostEd25519UserSigner::new(key, view.clone(), Box::new(rng(seed))).unwrap().with_validator_identities(&validator_identities()).unwrap()
}

fn slot(nonce: u64) -> NativeNonceSlot {
    NativeNonceSlot { network: NetworkId::unchecked(DEVNET), account: WALLET.into(), nonce }
}

/// The default operation id for a slot: one operation per nonce.
fn op_for(slot: &NativeNonceSlot) -> OperationFamilyId {
    OperationFamilyId::unchecked(format!("op-{}-{}", slot.network, slot.nonce))
}

fn party(slot: &NativeNonceSlot) -> UserParty {
    party_op(slot, &op_for(slot))
}

fn party_op(slot: &NativeNonceSlot, op: &OperationFamilyId) -> UserParty {
    UserParty::new(UserKeyId::new(root(), SchemeId::Ed25519Pure), slot.clone(), op.clone())
}

fn payload(msg: &[u8]) -> NativeSigningPayload {
    NativeSigningPayload {
        payload_index: 0,
        scheme_id: SchemeId::Ed25519Pure,
        message_or_digest: Bytes(msg.to_vec()),
        required_key_id: UserKeyId::new(root(), SchemeId::Ed25519Pure).key_id(),
        native_signing_context: "solana-message-v0".into(),
    }
}

fn dalek_verify(key: &[u8], msg: &[u8], sig: &SignatureBytes) -> bool {
    let vk = ed25519_dalek::VerifyingKey::from_bytes(key.try_into().unwrap()).unwrap();
    let sig = ed25519_dalek::Signature::from_slice(sig.bytes.as_slice()).unwrap();
    vk.verify_strict(msg, &sig).is_ok()
}

fn point(bytes: &[u8]) -> EdwardsPoint {
    CompressedEdwardsY::from_slice(bytes).unwrap().decompress().unwrap()
}

fn lp(fields: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for f in fields {
        out.extend_from_slice(&(f.len() as u32).to_be_bytes());
        out.extend_from_slice(f);
    }
    out
}

/// Independent `H_c` for Ed25519.
fn h_c(tag: &str, fields: &[&[u8]]) -> Scalar {
    let mut all: Vec<&[u8]> = vec![tag.as_bytes(), b"ed25519"];
    all.extend_from_slice(fields);
    Scalar::from_bytes_mod_order_wide(&Sha512::digest(lp(&all)).into())
}

/// Per-party one-time ledgers that persist across sessions.
struct Ledgers {
    validators: BTreeMap<ParticipantId, InMemoryLedger>,
    user: InMemoryLedger,
}

impl Ledgers {
    fn new() -> Self {
        Ledgers { validators: BTreeMap::new(), user: InMemoryLedger::new() }
    }
    fn of(&mut self, p: &ParticipantId) -> &InMemoryLedger {
        self.validators.entry(p.clone()).or_default()
    }
}

struct Outcome {
    signature: SignatureBytes,
    record: CoSignRecord,
    package: Bytes,
}

fn round2(session: &SigningSessionId, to: &ParticipantId, epoch: Epoch, pkg: &Bytes) -> PeerMessage {
    PeerMessage {
        session_id: session.clone(),
        key_id: net(),
        key_epoch: epoch,
        from: pid("coordinator"),
        from_generation: Epoch(1),
        to: Some(to.clone()),
        round: 2,
        sequence: 1,
        protocol_version: USER_PROTOCOL_VERSION.into(),
        payload: pkg.clone(),
    }
}

/// Start every party of a user session and return the round-1 messages.
#[allow(clippy::too_many_arguments)]
fn start(
    vs: &[&FrostEd25519Provider],
    user: Option<&FrostEd25519UserSigner>,
    session: &SigningSessionId,
    msg: &[u8],
    party: &UserParty,
    ledgers: &mut Ledgers,
    approval: Option<oic_webauthn::Assertion<'_>>,
) -> OicResult<Vec<PeerMessage>> {
    let validators: Vec<ParticipantId> = vs.iter().map(|v| v.participant().clone()).collect();
    let mut participants = validators.clone();
    if user.is_some() {
        participants.push(party.participant.clone());
    }
    let mut round1 = Vec::new();
    for v in vs {
        match v.start_user_signing_session(session, &net(), &payload(msg), &participants, party, ledgers.of(v.participant()), Epoch(1))? {
            ProtocolStep::Send(m) => round1.extend(m),
            other => panic!("unexpected {other:?}"),
        }
    }
    if let Some(u) = user {
        round1.push(u.start_session(session, &payload(msg), &validators, &party.nonce_slot, &party.operation, approval)?);
    }
    Ok(round1)
}

/// Deliver round 1, build the package, collect shares, aggregate at the first validator.
fn finish(
    vs: &[&FrostEd25519Provider],
    user: Option<&FrostEd25519UserSigner>,
    session: &SigningSessionId,
    msg: &[u8],
    party: &UserParty,
    ledgers: &mut Ledgers,
    round1: &[PeerMessage],
) -> OicResult<Outcome> {
    let (shares, package) = collect_shares(vs, user, session, msg, ledgers, round1)?;
    let signature = vs[0].aggregate(session, &shares)?;
    if let Some(u) = user {
        assert_eq!(u.aggregate(session, &shares)?, signature, "user-side aggregation gives the same signature");
    }
    let record = CoSignRecord::collect(session, &net(), party, msg, round1)?;
    Ok(Outcome { signature, record, package })
}

/// Deliver round 1, build the package, and return every party's share
/// (validators in order, then the user) with the package.
fn collect_shares(
    vs: &[&FrostEd25519Provider],
    user: Option<&FrostEd25519UserSigner>,
    session: &SigningSessionId,
    msg: &[u8],
    ledgers: &mut Ledgers,
    round1: &[PeerMessage],
) -> OicResult<(Vec<(ParticipantId, Bytes)>, Bytes)> {
    let epoch = round1[0].key_epoch;
    for m in round1 {
        for v in vs.iter().filter(|v| *v.participant() != m.from) {
            assert_eq!(v.advance_protocol(session, m, ledgers.of(v.participant()))?, ProtocolStep::Waiting);
        }
        if let Some(u) = user.filter(|u| *u.participant() != m.from) {
            assert_eq!(u.advance(session, m, &ledgers.user)?, ProtocolStep::Waiting);
        }
    }
    let commitments: Vec<(ParticipantId, Bytes)> = round1.iter().map(|m| (m.from.clone(), user_round1_commitments(m).unwrap())).collect();
    let package = build_signing_package(&commitments, msg)?;
    let mut shares = Vec::new();
    for v in vs {
        match v.advance_protocol(session, &round2(session, v.participant(), epoch, &package), ledgers.of(v.participant()))? {
            ProtocolStep::Share(s) => shares.push((v.participant().clone(), s)),
            other => panic!("unexpected {other:?}"),
        }
    }
    if let Some(u) = user {
        match u.advance(session, &round2(session, u.participant(), epoch, &package), &ledgers.user)? {
            ProtocolStep::Share(s) => shares.push((u.participant().clone(), s)),
            other => panic!("unexpected {other:?}"),
        }
    }
    Ok((shares, package))
}

fn sign(
    vs: &[&FrostEd25519Provider],
    user: Option<&FrostEd25519UserSigner>,
    session: &str,
    msg: &[u8],
    slot: &NativeNonceSlot,
    ledgers: &mut Ledgers,
) -> OicResult<Outcome> {
    sign_as(vs, user, session, msg, &party(slot), ledgers)
}

/// [`sign`] with an explicit user party (slot and operation).
fn sign_as(
    vs: &[&FrostEd25519Provider],
    user: Option<&FrostEd25519UserSigner>,
    session: &str,
    msg: &[u8],
    party: &UserParty,
    ledgers: &mut Ledgers,
) -> OicResult<Outcome> {
    let session = SigningSessionId::unchecked(session);
    let round1 = start(vs, user, &session, msg, party, ledgers, None)?;
    finish(vs, user, &session, msg, party, ledgers, &round1)
}

fn identities(vs: &[&FrostEd25519Provider]) -> BTreeMap<ParticipantId, [u8; 32]> {
    vs.iter().map(|v| (v.participant().clone(), v.identity_public_key().unwrap())).collect()
}

fn subsets(n: usize, k: usize) -> Vec<Vec<usize>> {
    (0u32..1 << n).filter(|m| m.count_ones() as usize == k).map(|m| (0..n).filter(|i| m & (1 << i) != 0).collect()).collect()
}

#[test]
fn user_plus_any_three_of_five_validators_sign_for_the_user_address() {
    let (vs, dkg) = network(5, 3);
    let all: Vec<&FrostEd25519Provider> = vs.iter().collect();
    let view = enroll(&all, &prf_key(1));

    // Independent derivation: X_u = a_u*G + X_net + tau_u*G.
    let a = h_c("SW/share/v1", &[root().as_bytes(), &[1; 32]]);
    let tau = h_c("SW/tweak/v1", &[root().as_bytes()]);
    let x_net = point(dkg.descriptor.public_key.bytes.as_slice());
    let expected = EdwardsPoint::mul_base(&a) + x_net + EdwardsPoint::mul_base(&tau);
    assert_eq!(view.user_point.as_slice(), EdwardsPoint::mul_base(&a).compress().as_bytes());
    assert_eq!(view.address_key.as_slice(), expected.compress().as_bytes());
    assert_ne!(view.address_key, dkg.descriptor.public_key.bytes);

    let user = signer(prf_key(1), &view, 1);
    let mut ledgers = Ledgers::new();
    for (n, subset) in subsets(5, 3).into_iter().enumerate() {
        let chosen: Vec<&FrostEd25519Provider> = subset.iter().map(|i| &vs[*i]).collect();
        let msg = format!("solana message {n}");
        let out = sign(&chosen, Some(&user), &format!("s{n}"), msg.as_bytes(), &slot(n as u64), &mut ledgers).unwrap();
        assert!(dalek_verify(view.address_key.as_slice(), msg.as_bytes(), &out.signature), "subset {subset:?}");
        assert!(!dalek_verify(dkg.descriptor.public_key.bytes.as_slice(), msg.as_bytes(), &out.signature));
        let named = out.record.verify(&identities(&all), &out.package).unwrap();
        assert_eq!(named, chosen.iter().map(|v| v.participant().clone()).collect::<Vec<_>>());
    }
    // Four validators plus the user also works (more than t).
    let four: Vec<&FrostEd25519Provider> = vs[..4].iter().collect();
    let out = sign(&four, Some(&user), "s-four", b"four", &slot(99), &mut ledgers).unwrap();
    assert!(dalek_verify(view.address_key.as_slice(), b"four", &out.signature));
}

/// Identifiable abort on the ad-hoc package: a share that is off by one
/// from the honest value is pinned on exactly its sender, whether that is a
/// validator or the user, and on either side's aggregation.
#[test]
fn a_bad_share_in_a_user_session_names_exactly_its_sender() {
    let (vs, _dkg) = network(5, 3);
    let all: Vec<&FrostEd25519Provider> = vs.iter().collect();
    let view = enroll(&all, &prf_key(1));
    let user = signer(prf_key(1), &view, 1);
    let chosen: Vec<&FrostEd25519Provider> = vs[..3].iter().collect();
    let mut ledgers = Ledgers::new();
    let session = SigningSessionId::unchecked("s-cheat");
    let p = party(&slot(1));
    let round1 = start(&chosen, Some(&user), &session, b"cheat", &p, &mut ledgers, None).unwrap();
    let (honest, _) = collect_shares(&chosen, Some(&user), &session, b"cheat", &mut ledgers, &round1).unwrap();
    let names: Vec<ParticipantId> = honest.iter().map(|(q, _)| q.clone()).collect();
    assert_eq!(names, vec![pid("v1"), pid("v2"), pid("v3"), p.participant.clone()]);
    let tweak = |b: &Bytes| {
        let x = Scalar::from_canonical_bytes(b.as_slice().try_into().unwrap()).unwrap();
        Bytes((x + Scalar::ONE).to_bytes().to_vec())
    };

    // A validator cheats with its own identity key: it signs the corrupted
    // share, so the blame is proven. The user's share is plain by design.
    let resign = |who: &ParticipantId, tweaked: Bytes| {
        let index = who.as_str()[1..].parse::<u8>().unwrap() - 1;
        let key = ed25519_dalek::SigningKey::from_bytes(&[100 + index; 32]);
        let header = signed_share::ShareHeader { session_id: &session, key_id: &net(), key_epoch: Epoch(1), from: who };
        signed_share::sign_share(&key, &header, tweaked.as_slice()).unwrap()
    };
    let open = |who: &ParticipantId, signed: &Bytes| {
        let index = who.as_str()[1..].parse::<u8>().unwrap() - 1;
        let key = ed25519_dalek::SigningKey::from_bytes(&[100 + index; 32]).verifying_key();
        signed_share::open_signed_share(&key, &signed_share::ShareHeader { session_id: &session, key_id: &net(), key_epoch: Epoch(1), from: who }, signed.as_slice()).unwrap()
    };
    for cheater in [1usize, 3] {
        let mut shares = honest.clone();
        shares[cheater].1 = if cheater == 3 { tweak(&shares[cheater].1) } else { resign(&names[cheater], tweak(&open(&names[cheater], &shares[cheater].1))) };
        let at_validator = vs[0].aggregate(&session, &shares).unwrap_err();
        let at_user = user.aggregate(&session, &shares).unwrap_err();
        for e in [at_validator, at_user] {
            assert_eq!(e.code, ErrorCode::MisbehavingParticipant, "{}", e.detail);
            assert_eq!(e.culprits, vec![names[cheater].clone()]);
        }
    }
    let sig = vs[0].aggregate(&session, &honest).unwrap();
    assert!(dalek_verify(view.address_key.as_slice(), b"cheat", &sig));
}

#[test]
fn user_plus_any_five_of_seven_validators_sign_for_the_user_address() {
    let (vs, dkg) = network(7, 5);
    let all: Vec<&FrostEd25519Provider> = vs.iter().collect();
    let view = enroll(&all, &prf_key(1));
    assert_eq!((view.committee.len(), view.threshold), (7, 5));

    let user = signer(prf_key(1), &view, 1);
    let mut ledgers = Ledgers::new();
    for (n, subset) in subsets(7, 5).into_iter().enumerate() {
        let chosen: Vec<&FrostEd25519Provider> = subset.iter().map(|i| &vs[*i]).collect();
        let msg = format!("solana message {n}");
        let out = sign(&chosen, Some(&user), &format!("s{n}"), msg.as_bytes(), &slot(n as u64), &mut ledgers).unwrap();
        assert!(dalek_verify(view.address_key.as_slice(), msg.as_bytes(), &out.signature), "subset {subset:?}");
        assert!(!dalek_verify(dkg.descriptor.public_key.bytes.as_slice(), msg.as_bytes(), &out.signature));
    }
    // Four validators are below the threshold of five, even with the user.
    let four: Vec<&FrostEd25519Provider> = vs[..4].iter().collect();
    assert!(sign(&four, Some(&user), "s-four", b"four", &slot(99), &mut ledgers).is_err());
}

#[test]
fn validators_alone_cannot_sign_for_the_user() {
    let (vs, dkg) = network(5, 3);
    let all: Vec<&FrostEd25519Provider> = vs.iter().collect();
    let view = enroll(&all, &prf_key(1));
    let mut ledgers = Ledgers::new();

    // A user session without the user party is refused by every validator.
    let err = sign(&all, None, "no-user", b"m", &slot(0), &mut ledgers).err().unwrap();
    assert_eq!(err.code, ErrorCode::ScopeMismatch);
    assert!(err.detail.contains("network delegation is opt-in"), "{}", err.detail);

    // Even all five validators running plain FROST on their network key get a
    // signature under X_net, which is not the user's address key.
    let set: Vec<ParticipantId> = all.iter().map(|v| v.participant().clone()).collect();
    let plain = NativeSigningPayload { required_key_id: net(), ..payload(b"steal") };
    let session = SigningSessionId::unchecked("plain");
    let mut r1 = Vec::new();
    for v in &all {
        if let ProtocolStep::Send(m) = v.start_signing_session(&session, &net(), &plain, &set, ledgers.of(v.participant()), Epoch(1)).unwrap() {
            r1.extend(m);
        }
    }
    for m in &r1 {
        for v in all.iter().filter(|v| *v.participant() != m.from) {
            v.advance_protocol(&session, m, ledgers.of(v.participant())).unwrap();
        }
    }
    let pkg = build_signing_package(&r1.iter().map(|m| (m.from.clone(), m.payload.clone())).collect::<Vec<_>>(), b"steal").unwrap();
    let mut shares = Vec::new();
    for v in &all {
        let mut m = round2(&session, v.participant(), Epoch(1), &pkg);
        m.protocol_version = PROTOCOL_VERSION.into();
        if let ProtocolStep::Share(s) = v.advance_protocol(&session, &m, ledgers.of(v.participant())).unwrap() {
            shares.push((v.participant().clone(), s));
        }
    }
    let sig = all[0].aggregate(&session, &shares).unwrap();
    assert!(dalek_verify(dkg.descriptor.public_key.bytes.as_slice(), b"steal", &sig));
    assert!(!dalek_verify(view.address_key.as_slice(), b"steal", &sig), "network-only signature must not verify under X_u");

    // A coordinator that drops the user's commitment from the package is refused.
    let user = signer(prf_key(1), &view, 1);
    let three: Vec<&FrostEd25519Provider> = vs[..3].iter().collect();
    let session = SigningSessionId::unchecked("drop-user");
    let round1 = start(&three, Some(&user), &session, b"m", &party(&slot(1)), &mut ledgers, None).unwrap();
    for m in &round1 {
        for v in three.iter().filter(|v| *v.participant() != m.from) {
            v.advance_protocol(&session, m, ledgers.of(v.participant())).unwrap();
        }
    }
    let without_user: Vec<(ParticipantId, Bytes)> =
        round1.iter().filter(|m| m.from != *user.participant()).map(|m| (m.from.clone(), user_round1_commitments(m).unwrap())).collect();
    let pkg = build_signing_package(&without_user, b"m").unwrap();
    let err = three[0].advance_protocol(&session, &round2(&session, three[0].participant(), Epoch(1), &pkg), ledgers.of(three[0].participant())).unwrap_err();
    assert_eq!(err.code, ErrorCode::ScopeMismatch);
}

#[test]
fn user_alone_cannot_sign() {
    let (vs, _) = network(5, 3);
    let all: Vec<&FrostEd25519Provider> = vs.iter().collect();
    let view = enroll(&all, &prf_key(1));
    let user = signer(prf_key(1), &view, 1);

    // Fewer than t validators: refused by the user side.
    let two = [pid("v1"), pid("v2")];
    let err = user.start_session(&SigningSessionId::unchecked("s"), &payload(b"m"), &two, &slot(0), &op_for(&slot(0)), None).unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidRequest);
    // No validators at all.
    assert!(user.start_session(&SigningSessionId::unchecked("s0"), &payload(b"m"), &[], &slot(0), &op_for(&slot(0)), None).is_err());

    // The user's whole weight a_u + tau_u signs for A_u + tau_u*G, not for X_u.
    let a = h_c("SW/share/v1", &[root().as_bytes(), &[1; 32]]);
    let tau = h_c("SW/tweak/v1", &[root().as_bytes()]);
    let alone = frost::SigningKey::deserialize(&(a + tau).to_bytes()).unwrap();
    let sig = alone.sign(rng(3), b"alone");
    let sig = SignatureBytes { scheme: SchemeId::Ed25519Pure, bytes: Bytes(sig.serialize().unwrap()) };
    assert!(dalek_verify(EdwardsPoint::mul_base(&(a + tau)).compress().as_bytes(), b"alone", &sig));
    assert!(!dalek_verify(view.address_key.as_slice(), b"alone", &sig));

    // Aggregation with only the user's share is refused.
    let three: Vec<&FrostEd25519Provider> = vs[..3].iter().collect();
    let session = SigningSessionId::unchecked("only-user");
    let mut ledgers = Ledgers::new();
    let round1 = start(&three, Some(&user), &session, b"m", &party(&slot(1)), &mut ledgers, None).unwrap();
    for m in round1.iter().filter(|m| m.from != *user.participant()) {
        user.advance(&session, m, &ledgers.user).unwrap();
    }
    let commitments: Vec<(ParticipantId, Bytes)> = round1.iter().map(|m| (m.from.clone(), user_round1_commitments(m).unwrap())).collect();
    let pkg = build_signing_package(&commitments, b"m").unwrap();
    let ProtocolStep::Share(share) = user.advance(&session, &round2(&session, user.participant(), Epoch(1), &pkg), &ledgers.user).unwrap() else {
        panic!("no share")
    };
    let err = user.aggregate(&session, &[(user.participant().clone(), share)]).unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidRequest);
}

/// Gap 0001-15 item 4b: a relayer cannot frame an honest validator. A share
/// moved to another label, altered in transit, re-signed by someone else,
/// or stripped of its signature is refused without naming anyone.
#[test]
fn a_relayer_cannot_frame_a_validator_with_a_share_it_did_not_send() {
    let (vs, _dkg) = network(5, 3);
    let all: Vec<&FrostEd25519Provider> = vs.iter().collect();
    let view = enroll(&all, &prf_key(1));
    let user = signer(prf_key(1), &view, 1);
    let chosen: Vec<&FrostEd25519Provider> = vs[..3].iter().collect();
    let mut ledgers = Ledgers::new();
    let session = SigningSessionId::unchecked("s-frame");
    let p = party(&slot(1));
    let round1 = start(&chosen, Some(&user), &session, b"frame", &p, &mut ledgers, None).unwrap();
    let (honest, _) = collect_shares(&chosen, Some(&user), &session, b"frame", &mut ledgers, &round1).unwrap();
    assert!(honest[..3].iter().all(|(_, b)| signed_share::is_signed_share(b.as_slice())), "validators sign their shares");
    assert!(!signed_share::is_signed_share(honest[3].1.as_slice()), "the user party has no identity key");

    let refuse = |shares: &[(ParticipantId, Bytes)], what: &str| {
        for e in [vs[0].aggregate(&session, shares).unwrap_err(), user.aggregate(&session, shares).unwrap_err()] {
            assert_eq!(e.code, ErrorCode::InvalidSignature, "{what}: {}", e.detail);
            assert!(e.culprits.is_empty(), "{what}: nobody is named for bytes that prove no sender");
        }
    };
    // 1. v2's share relabelled as v3's (and the reverse).
    let mut swapped = honest.clone();
    swapped[1].1 = honest[2].1.clone();
    refuse(&swapped, "swapped labels");
    // 2. One bit flipped in v2's signed share.
    let mut flipped = honest.clone();
    let mut bytes = flipped[1].1.as_slice().to_vec();
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    flipped[1].1 = Bytes(bytes);
    refuse(&flipped, "flipped bit");
    // 3. v2's slot filled with a plain (unsigned) share.
    let mut plain = honest.clone();
    plain[1].1 = Bytes(vec![0; 32]);
    let e = vs[0].aggregate(&session, &plain).unwrap_err();
    assert_eq!(e.code, ErrorCode::InvalidRequest, "{}", e.detail);
    assert!(e.culprits.is_empty());
    // 4. A bad share signed with someone else's key under v2's label.
    let impostor = ed25519_dalek::SigningKey::from_bytes(&[1; 32]);
    let mut forged = honest.clone();
    let header = signed_share::ShareHeader { session_id: &session, key_id: &net(), key_epoch: Epoch(1), from: &honest[1].0 };
    forged[1].1 = signed_share::sign_share(&impostor, &header, &[0; 32]).unwrap();
    refuse(&forged, "forged signature");
    // 5. A signed share replayed from another session does not verify here.
    let other = SigningSessionId::unchecked("s-other");
    let key = ed25519_dalek::SigningKey::from_bytes(&[101; 32]);
    let header = signed_share::ShareHeader { session_id: &other, key_id: &net(), key_epoch: Epoch(1), from: &honest[1].0 };
    let mut replayed = honest.clone();
    replayed[1].1 = signed_share::sign_share(&key, &header, &[0; 32]).unwrap();
    refuse(&replayed, "replayed from another session");
    // The untouched shares still aggregate on both sides.
    let sig = vs[0].aggregate(&session, &honest).unwrap();
    assert_eq!(user.aggregate(&session, &honest).unwrap(), sig);
    assert!(dalek_verify(view.address_key.as_slice(), b"frame", &sig));
}

#[test]
fn ac3_registration_without_a_proof_of_knowledge_is_rejected() {
    let (vs, dkg) = network(3, 2);
    let v = &vs[0];
    let honest = prf_key(1).register(&root(), &mut rng(1)).unwrap();
    honest.verify().unwrap();

    // Rogue key: A = Y - X_net - tau*G with y known to the attacker. The
    // attacker can only sign with y, so the proof for A fails.
    let y = Scalar::from_bytes_mod_order([42; 32]);
    let tau = h_c("SW/tweak/v1", &[root().as_bytes()]);
    let rogue = EdwardsPoint::mul_base(&y) - point(dkg.descriptor.public_key.bytes.as_slice()) - EdwardsPoint::mul_base(&tau);
    let rogue_bytes = rogue.compress().to_bytes();
    let statement = lp(&[b"SW/register/v1", b"ed25519", root().as_bytes(), &rogue_bytes]);
    let proof = frost::SigningKey::deserialize(&y.to_bytes()).unwrap().sign(rng(2), &statement);
    let forged = UserRegistration { root_id: root(), user_point: Bytes(rogue_bytes.to_vec()), proof: Bytes(proof.serialize().unwrap()) };
    assert_eq!(v.register_user(&net(), &forged).unwrap_err().code, ErrorCode::InvalidSignature);

    // An honest proof replayed for another root id is refused.
    let other = UserRegistration { root_id: RootId::from_canonical_address("other-wallet").unwrap(), ..honest.clone() };
    assert_eq!(v.register_user(&net(), &other).unwrap_err().code, ErrorCode::InvalidSignature);
    // No proof at all, a garbage proof, a proof by another key over the
    // right statement, and the identity point.
    let missing = UserRegistration { proof: Bytes(Vec::new()), ..honest.clone() };
    assert_eq!(v.register_user(&net(), &missing).unwrap_err().code, ErrorCode::InvalidSignature);
    let garbage = UserRegistration { proof: Bytes(vec![0; 64]), ..honest.clone() };
    assert!(v.register_user(&net(), &garbage).is_err());
    let statement = lp(&[b"SW/register/v1", b"ed25519", root().as_bytes(), honest.user_point.as_slice()]);
    let other_key = frost::SigningKey::deserialize(&Scalar::from_bytes_mod_order([7; 32]).to_bytes()).unwrap().sign(rng(4), &statement);
    let wrong_signer = UserRegistration { proof: Bytes(other_key.serialize().unwrap()), ..honest.clone() };
    assert_eq!(v.register_user(&net(), &wrong_signer).unwrap_err().code, ErrorCode::InvalidSignature);
    assert_eq!(v.user_view(&net(), &root()).unwrap_err().code, ErrorCode::NotFound, "nothing was registered");
    let mut identity = [0u8; 32];
    identity[0] = 1;
    let id_point = UserRegistration { user_point: Bytes(identity.to_vec()), ..honest.clone() };
    assert_eq!(v.register_user(&net(), &id_point).unwrap_err().code, ErrorCode::InvalidRequest);

    // The honest registration works once; a second registration of the root is refused.
    v.register_user(&net(), &honest).unwrap();
    let again = prf_key(2).register(&root(), &mut rng(3)).unwrap();
    assert_eq!(v.register_user(&net(), &again).unwrap_err().code, ErrorCode::ResourceConflict);
}

/// A signer pair whose user and validators keep their own ledgers, with
/// helpers to lose either side's records (a forgetful client or a colluding
/// quorum), so each refusal is shown on each side separately.
struct NonceFixture {
    vs: Vec<FrostEd25519Provider>,
    user: FrostEd25519UserSigner,
    view: UserKeyView,
    ledgers: Ledgers,
    sessions: u32,
}

impl NonceFixture {
    fn new() -> Self {
        let (vs, _) = network(5, 3);
        let view = enroll(&vs.iter().collect::<Vec<_>>(), &prf_key(1));
        let user = signer(prf_key(1), &view, 1);
        NonceFixture { vs, user, view, ledgers: Ledgers::new(), sessions: 0 }
    }

    fn sign(&mut self, msg: &[u8], party: &UserParty) -> OicResult<Outcome> {
        self.sessions += 1;
        let three: Vec<&FrostEd25519Provider> = self.vs[..3].iter().collect();
        sign_as(&three, Some(&self.user), &format!("n{}", self.sessions), msg, party, &mut self.ledgers)
    }

    /// Sign with a user client that lost its records: only the validators' ledgers guard.
    fn sign_with_forgetful_user(&mut self, msg: &[u8], party: &UserParty) -> OicResult<Outcome> {
        let kept = std::mem::replace(&mut self.ledgers.user, InMemoryLedger::new());
        let out = self.sign(msg, party);
        self.ledgers.user = kept;
        out
    }

    /// Sign with validators that lost their records (or collude): only the user's ledger guards.
    fn sign_with_forgetful_validators(&mut self, msg: &[u8], party: &UserParty) -> OicResult<Outcome> {
        let kept = std::mem::take(&mut self.ledgers.validators);
        let out = self.sign(msg, party);
        self.ledgers.validators = kept;
        out
    }
}

fn operation(n: &str) -> OperationFamilyId {
    OperationFamilyId::unchecked(n)
}

#[test]
fn fee_bump_of_the_same_operation_at_the_same_nonce_is_accepted_on_both_sides() {
    let mut f = NonceFixture::new();
    let pay = party_op(&slot(5), &operation("op-pay"));
    let first = f.sign(b"pay 10, fee 1", &pay).unwrap();
    // The fee bump: new transaction bytes, same operation, same nonce.
    let bump = f.sign(b"pay 10, fee 3", &pay).unwrap();
    assert!(dalek_verify(f.view.address_key.as_slice(), b"pay 10, fee 1", &first.signature));
    assert!(dalek_verify(f.view.address_key.as_slice(), b"pay 10, fee 3", &bump.signature));
    // A second bump is accepted as well, and each side's records alone accept it.
    f.sign_with_forgetful_user(b"pay 10, fee 5", &pay).unwrap();
    f.sign_with_forgetful_validators(b"pay 10, fee 7", &pay).unwrap();
}

#[test]
fn the_same_operation_at_a_second_nonce_is_refused_on_both_sides() {
    let mut f = NonceFixture::new();
    f.sign(b"pay at 5", &party_op(&slot(5), &operation("op-pay"))).unwrap();
    let mainnet6 = NativeNonceSlot { network: NetworkId::unchecked("solana-mainnet"), ..slot(6) };
    for second in [slot(6), mainnet6] {
        let moved = party_op(&second, &operation("op-pay"));
        // The validators refuse it even when the user forgot.
        let err = f.sign_with_forgetful_user(b"pay again", &moved).err().unwrap();
        assert_eq!(err.code, ErrorCode::ResourceConflict);
        assert!(err.detail.contains("one nonce only"), "{}", err.detail);
        // The user refuses it even when the validators forgot (or collude).
        let err = f.sign_with_forgetful_validators(b"pay again", &moved).err().unwrap();
        assert_eq!(err.code, ErrorCode::ResourceConflict);
        assert!(err.detail.contains("one nonce only"), "{}", err.detail);
    }
}

#[test]
fn a_different_operation_at_a_claimed_nonce_is_refused_on_both_sides() {
    let mut f = NonceFixture::new();
    f.sign(b"pay A", &party_op(&slot(5), &operation("op-a"))).unwrap();
    let other = party_op(&slot(5), &operation("op-b"));
    let err = f.sign_with_forgetful_user(b"pay B", &other).err().unwrap();
    assert_eq!(err.code, ErrorCode::ResourceConflict);
    assert!(err.detail.contains("different operation"), "{}", err.detail);
    let err = f.sign_with_forgetful_validators(b"pay B", &other).err().unwrap();
    assert_eq!(err.code, ErrorCode::ResourceConflict);
    assert!(err.detail.contains("different operation"), "{}", err.detail);
    // Neither refusal burned anything: op-b still signs at a fresh nonce,
    // and op-a still fee-bumps at its own nonce.
    f.sign(b"pay B", &party_op(&slot(6), &operation("op-b"))).unwrap();
    f.sign(b"pay A, more fee", &party_op(&slot(5), &operation("op-a"))).unwrap();
}

/// The deterministic wallet source: `W` signs `M(W)` twice.
fn wallet_secret(seed: u8) -> (ShareSecret, String) {
    let wallet = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
    let pk = wallet.verifying_key().to_bytes();
    let address = bs58_encode(&pk);
    let m = enrollment_message("wallet.singularity.example", "https://wallet.singularity.example", "Solana", &address, "devnet").unwrap();
    let s1 = ed25519_dalek::Signer::sign(&wallet, m.as_bytes()).to_bytes();
    let s2 = ed25519_dalek::Signer::sign(&wallet, m.as_bytes()).to_bytes();
    (share_secret_from_ed25519_wallet(&pk, m.as_bytes(), &s1, &s2).unwrap(), address)
}

fn bs58_encode(pk: &[u8; 32]) -> String {
    // Independent base58 (Bitcoin alphabet) for the test.
    base58(b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz", pk)
}

fn base58(alphabet: &[u8], bytes: &[u8]) -> String {
    let mut digits: Vec<u8> = Vec::new();
    for &byte in bytes {
        let mut carry = byte as u32;
        for d in digits.iter_mut() {
            carry += (*d as u32) << 8;
            *d = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }
    let zeros = bytes.iter().take_while(|b| **b == 0).count();
    std::iter::repeat_n(alphabet[0], zeros).chain(digits.iter().rev().map(|d| alphabet[*d as usize])).map(char::from).collect()
}

#[test]
fn rotation_keeps_the_address_and_refuses_the_old_share() {
    let (vs, _) = network(5, 3);
    let all: Vec<&FrostEd25519Provider> = vs.iter().collect();
    let old_view = enroll(&all, &prf_key(1));
    let mut ledgers = Ledgers::new();
    let three: Vec<&FrostEd25519Provider> = vs[..3].iter().collect();
    sign(&three, Some(&signer(prf_key(1), &old_view, 1)), "before", b"before", &slot(0), &mut ledgers).unwrap();

    // Rotate from the passkey source to wallet W2 (same root id).
    let (secret2, _) = wallet_secret(21);
    let new_key = UserShareKey::derive(&root(), &secret2).unwrap();
    let deal = prf_key(1).rotation_deal(&new_key, &old_view, &mut rng(5)).unwrap();
    let views: Vec<UserKeyView> = all.iter().map(|v| v.accept_user_deal(&net(), &deal.public, &deal.shares[v.participant()]).unwrap()).collect();
    assert!(views.windows(2).all(|w| w[0] == w[1]));
    let new_view = views[0].clone();
    assert_eq!(new_view.address_key, old_view.address_key, "the address does not change");
    assert_eq!(new_view.user_point.as_slice(), new_key.user_point().as_slice());

    // The new share co-signs with different validator subsets.
    let new_user = signer(UserShareKey::derive(&root(), &wallet_secret(21).0).unwrap(), &new_view, 2);
    for (n, subset) in [[0usize, 1, 2], [2, 3, 4], [0, 3, 4]].iter().enumerate() {
        let chosen: Vec<&FrostEd25519Provider> = subset.iter().map(|i| &vs[*i]).collect();
        let out = sign(&chosen, Some(&new_user), &format!("after{n}"), b"after", &slot(10 + n as u64), &mut ledgers).unwrap();
        assert!(dalek_verify(old_view.address_key.as_slice(), b"after", &out.signature));
    }

    // The old share, with its stale view, gets as far as aggregation, where
    // the validators name the user as the cheater and produce no signature.
    let old_user = signer(prf_key(1), &old_view, 3);
    let err = sign(&three, Some(&old_user), "old", b"old", &slot(20), &mut ledgers).err().unwrap();
    assert_eq!(err.code, ErrorCode::MisbehavingParticipant);
    assert_eq!(err.culprits, vec![old_user.participant().clone()], "{}", err.detail);
    // The old share cannot be paired with the new view.
    assert_eq!(FrostEd25519UserSigner::new(prf_key(1), new_view.clone(), Box::new(rng(4))).err().unwrap().code, ErrorCode::ScopeMismatch);
    // The old point cannot be registered again, and the deal cannot be replayed.
    assert_eq!(vs[0].register_user(&net(), &prf_key(1).register(&root(), &mut rng(6)).unwrap()).unwrap_err().code, ErrorCode::ResourceConflict);
    assert_eq!(vs[0].accept_user_deal(&net(), &deal.public, &deal.shares[vs[0].participant()]).unwrap_err().code, ErrorCode::InvalidSignature);
    // Rotating back to the retired point is refused.
    let back = UserShareKey::derive(&root(), &wallet_secret(21).0).unwrap().rotation_deal(&prf_key(1), &new_view, &mut rng(8)).unwrap();
    assert_eq!(vs[0].accept_user_deal(&net(), &back.public, &back.shares[vs[0].participant()]).unwrap_err().code, ErrorCode::ResourceConflict);
}

#[test]
fn a_tampered_deal_share_or_commitment_is_refused() {
    let (vs, _) = network(3, 2);
    let all: Vec<&FrostEd25519Provider> = vs.iter().collect();
    let view = enroll(&all, &prf_key(1));
    let deal = prf_key(1).rotation_deal(&prf_key(2), &view, &mut rng(5)).unwrap();
    // Another validator's share does not match this validator's identifier.
    assert_eq!(vs[0].accept_user_deal(&net(), &deal.public, &deal.shares[vs[1].participant()]).unwrap_err().code, ErrorCode::ScopeMismatch);
    // The authorization covers the deal kind: a delegation deal relabelled as a rotation is refused.
    let mut wrong = prf_key(1).network_delegation_deal(&view, &mut rng(6)).unwrap();
    wrong.public.kind = deal.public.kind.clone();
    assert!(vs[0].accept_user_deal(&net(), &wrong.public, &wrong.shares[vs[0].participant()]).is_err());
    // Nothing changed: the honest deal still applies.
    vs[0].accept_user_deal(&net(), &deal.public, &deal.shares[vs[0].participant()]).unwrap();
}

#[test]
fn recovery_never_lets_the_quorum_rebuild_the_user_share() {
    for f in [RecoveryFactor::QuorumDecryptable, RecoveryFactor::FrostRepair, RecoveryFactor::CompanyEscrow] {
        assert_eq!(check_recovery_factor(f, None).unwrap_err().code, ErrorCode::PolicyDenied);
    }
    check_recovery_factor(RecoveryFactor::SecondWallet, None).unwrap();
    // A user party can never be enrolled in, or repaired into, a network key:
    // DKG and the dealer path refuse its participant id.
    let user = user_participant_id(&root());
    let names = ["v1", "v2", user.as_str()];
    let ps: Vec<FrostEd25519Provider> = names[..2].iter().enumerate().map(|(i, n)| provider(n, i as u64)).collect();
    let err = ps[0].dkg_part1(&ceremony(&names, 2, 1)).unwrap_err();
    assert_eq!(err.code, ErrorCode::ScopeMismatch);
    let err = ps[0].generate_distributed_key(&ceremony(&names, 2, 1).clone_with_profile(DEALER_PROFILE)).unwrap_err();
    assert_eq!(err.code, ErrorCode::ScopeMismatch);
    // And a committee change cannot add it.
    let (vs, _) = network(3, 2);
    let err = vs[0].reshare_deal(&net(), &[pid("v1"), pid("v2")], &[pid("v1"), pid("v2"), user.clone()], 2).unwrap_err();
    assert_eq!(err.code, ErrorCode::ScopeMismatch);
}

trait WithProfile {
    fn clone_with_profile(&self, p: &str) -> KeygenCeremony;
}

impl WithProfile for KeygenCeremony {
    fn clone_with_profile(&self, p: &str) -> KeygenCeremony {
        KeygenCeremony { recovery_profile: p.into(), ..self.clone() }
    }
}

#[test]
fn co_sign_record_names_each_validator_and_refuses_forgery() {
    let (vs, _) = network(5, 3);
    let all: Vec<&FrostEd25519Provider> = vs.iter().collect();
    let view = enroll(&all, &prf_key(1));
    let user = signer(prf_key(1), &view, 1);
    let chosen: Vec<&FrostEd25519Provider> = [&vs[1], &vs[3], &vs[4]].into();
    let mut ledgers = Ledgers::new();
    let out = sign(&chosen, Some(&user), "s", b"m", &slot(0), &mut ledgers).unwrap();
    let roster = identities(&all);
    assert_eq!(out.record.verify(&roster, &out.package).unwrap(), vec![pid("v2"), pid("v4"), pid("v5")]);

    let mut tampered = out.record.clone();
    tampered.entries[0].attestation.0[0] ^= 1;
    assert_eq!(tampered.verify(&roster, &out.package).unwrap_err().code, ErrorCode::InvalidSignature);
    let mut dropped = out.record.clone();
    dropped.entries.pop();
    assert_eq!(dropped.verify(&roster, &out.package).unwrap_err().code, ErrorCode::ScopeMismatch);
    let mut wrong_roster = roster.clone();
    wrong_roster.insert(pid("v2"), roster[&pid("v1")]);
    assert_eq!(out.record.verify(&wrong_roster, &out.package).unwrap_err().code, ErrorCode::InvalidSignature);
    let mut other_message = out.record.clone();
    other_message.message_hash = Hash32([1; 32]);
    assert_eq!(other_message.verify(&roster, &out.package).unwrap_err().code, ErrorCode::ScopeMismatch);

    // A validator refuses a peer's round-1 message whose attestation is forged.
    let session = SigningSessionId::unchecked("forged");
    let round1 = start(&chosen, Some(&user), &session, b"m2", &party(&slot(1)), &mut ledgers, None).unwrap();
    let mut forged = round1[1].clone();
    let mut body: BTreeMap<String, Bytes> = oic_canonical_encoding::from_canonical_bytes(forged.payload.as_slice()).unwrap();
    body.get_mut("attestation").unwrap().0[5] ^= 1;
    forged.payload = Bytes(oic_canonical_encoding::canonical_bytes(&body).unwrap());
    let err = chosen[0].advance_protocol(&session, &forged, ledgers.of(chosen[0].participant())).unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidSignature);

    // Without its own identity key a validator refuses to start user sessions.
    let bare: Vec<FrostEd25519Provider> =
        ["w1", "w2"].iter().enumerate().map(|(i, n)| FrostEd25519Provider::new(pid(n), [9; 32], Box::new(rng(700 + i as u64))).unwrap()).collect();
    let bare_refs: Vec<&FrostEd25519Provider> = bare.iter().collect();
    run_dkg(&bare_refs, &ceremony(&["w1", "w2"], 2, 1)).unwrap();
    enroll(&bare_refs, &prf_key(1));
    let p = party(&slot(2));
    let err = bare[0]
        .start_user_signing_session(&session, &net(), &payload(b"m"), &[pid("w1"), pid("w2"), p.participant.clone()], &p, &InMemoryLedger::new(), Epoch(1))
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::UnsupportedCapability);
}

#[test]
fn agent_capability_caps_sessions_and_networks() {
    let (vs, _) = network(3, 2);
    let all: Vec<&FrostEd25519Provider> = vs.iter().collect();
    let view = enroll(&all, &prf_key(1));
    let cap = AgentCapability { networks: vec![NetworkId::unchecked(DEVNET)], max_sessions: 1 };
    let sig = prf_key(1).sign_agent_capability(&root(), &cap, &mut rng(2)).unwrap();
    let forged = prf_key(2).sign_agent_capability(&root(), &cap, &mut rng(3)).unwrap();
    assert_eq!(vs[0].grant_agent_capability(&net(), &root(), &cap, &forged).unwrap_err().code, ErrorCode::InvalidSignature);
    for v in &all {
        v.grant_agent_capability(&net(), &root(), &cap, &sig).unwrap();
    }
    // The agent cannot raise its own cap.
    let bigger = AgentCapability { max_sessions: 100, ..cap.clone() };
    let bigger_sig = prf_key(1).sign_agent_capability(&root(), &bigger, &mut rng(4)).unwrap();
    assert_eq!(vs[0].grant_agent_capability(&net(), &root(), &bigger, &bigger_sig).unwrap_err().code, ErrorCode::ResourceConflict);

    let agent = signer(prf_key(1), &view, 1);
    let two: Vec<&FrostEd25519Provider> = vs[..2].iter().collect();
    let mut ledgers = Ledgers::new();
    let mainnet = NativeNonceSlot { network: NetworkId::unchecked("solana-mainnet"), ..slot(0) };
    assert_eq!(sign(&two, Some(&agent), "other-net", b"m", &mainnet, &mut ledgers).err().unwrap().code, ErrorCode::PolicyDenied);
    let out = sign(&two, Some(&agent), "within-cap", b"m", &slot(0), &mut ledgers).unwrap();
    assert!(dalek_verify(view.address_key.as_slice(), b"m", &out.signature));
    assert_eq!(sign(&two, Some(&agent), "over-cap", b"m2", &slot(1), &mut ledgers).err().unwrap().code, ErrorCode::BudgetExceeded);
}

#[test]
fn network_delegation_is_opt_in() {
    let (vs, _) = network(5, 3);
    let all: Vec<&FrostEd25519Provider> = vs.iter().collect();
    let view = enroll(&all, &prf_key(1));
    let three: Vec<&FrostEd25519Provider> = vs[1..4].iter().collect();
    let mut ledgers = Ledgers::new();
    assert_eq!(sign(&three, None, "before", b"m", &slot(0), &mut ledgers).err().unwrap().code, ErrorCode::ScopeMismatch);

    let deal = prf_key(1).network_delegation_deal(&view, &mut rng(5)).unwrap();
    let views: Vec<UserKeyView> = all.iter().map(|v| v.accept_user_deal(&net(), &deal.public, &deal.shares[v.participant()]).unwrap()).collect();
    assert!(views.windows(2).all(|w| w[0] == w[1]));
    let delegated = views[0].clone();
    assert!(delegated.network_delegated);
    assert_eq!(delegated.address_key, view.address_key);
    // Now any t validators sign for the user's address without the user.
    for (n, chosen) in [vec![&vs[0], &vs[1], &vs[2]], vec![&vs[2], &vs[3], &vs[4]]].into_iter().enumerate() {
        let out = sign(&chosen, None, &format!("delegated{n}"), b"m", &slot(1 + n as u64), &mut ledgers).unwrap();
        assert!(dalek_verify(view.address_key.as_slice(), b"m", &out.signature));
    }
    // The user party is refused in a delegated user's session (it would count twice).
    let user = signer(prf_key(1), &delegated, 1);
    assert_eq!(sign(&three, Some(&user), "with-user", b"m", &slot(9), &mut ledgers).err().unwrap().code, ErrorCode::ScopeMismatch);
    // Delegation is one-way: a second deal is refused.
    assert!(prf_key(1).network_delegation_deal(&delegated, &mut rng(6)).is_err());
}

const RP: &str = "wallet.singularity.example";
const ORIGIN: &str = "https://wallet.singularity.example";

struct PasskeyAssertion {
    auth: Vec<u8>,
    client: Vec<u8>,
    signature: Vec<u8>,
}

impl PasskeyAssertion {
    fn new(key: &p256::ecdsa::SigningKey, challenge: &Hash32) -> Self {
        let mut auth = Sha256::digest(RP.as_bytes()).to_vec();
        auth.push(0x05); // UP + UV
        auth.extend_from_slice(&1u32.to_be_bytes());
        let client = serde_json::to_vec(&serde_json::json!({
            "type": "webauthn.get", "challenge": URL_SAFE_NO_PAD.encode(challenge.0),
            "origin": ORIGIN, "crossOrigin": false,
        }))
        .unwrap();
        let mut signed = auth.clone();
        signed.extend_from_slice(&Sha256::digest(&client));
        let sig: p256::ecdsa::Signature = key.sign(&signed);
        PasskeyAssertion { auth, client, signature: sig.to_der().as_bytes().to_vec() }
    }

    fn get(&self) -> oic_webauthn::Assertion<'_> {
        oic_webauthn::Assertion { authenticator_data: &self.auth, client_data_json: &self.client, signature: &self.signature }
    }
}

#[test]
fn passkey_assertion_approves_the_user_side_session() {
    let (vs, _) = network(3, 2);
    let all: Vec<&FrostEd25519Provider> = vs.iter().collect();
    let view = enroll(&all, &prf_key(1));
    let passkey = p256::ecdsa::SigningKey::from_slice(&[7; 32]).unwrap();
    let sec1 = passkey.verifying_key().to_sec1_point(true).as_bytes().to_vec();
    assert!(PasskeyApprover::new(vec![1, 2, 3], RP, vec![ORIGIN.into()]).is_err());
    let approver = PasskeyApprover::new(sec1, RP, vec![ORIGIN.into()]).unwrap();
    let user = signer(prf_key(1), &view, 1).with_passkey(approver);

    let two: Vec<&FrostEd25519Provider> = vs[..2].iter().collect();
    let validators: Vec<ParticipantId> = two.iter().map(|v| v.participant().clone()).collect();
    let session = SigningSessionId::unchecked("approved");
    let statement = user_session_approval_hash(&session, &net(), &party(&slot(0)), b"pay", &validators);

    // No approval, or an approval of another statement (other nonce), is refused.
    let op0 = op_for(&slot(0));
    assert_eq!(user.start_session(&session, &payload(b"pay"), &validators, &slot(0), &op0, None).unwrap_err().code, ErrorCode::InvalidSignature);
    let other = user_session_approval_hash(&session, &net(), &party(&slot(1)), b"pay", &validators);
    let wrong = PasskeyAssertion::new(&passkey, &other);
    assert_eq!(user.start_session(&session, &payload(b"pay"), &validators, &slot(0), &op0, Some(wrong.get())).unwrap_err().code, ErrorCode::InvalidSignature);
    // Another key's assertion over the right statement is refused.
    let stranger = PasskeyAssertion::new(&p256::ecdsa::SigningKey::from_slice(&[8; 32]).unwrap(), &statement);
    assert!(user.start_session(&session, &payload(b"pay"), &validators, &slot(0), &op0, Some(stranger.get())).is_err());

    // The genuine assertion approves exactly this session, which then signs.
    let genuine = PasskeyAssertion::new(&passkey, &statement);
    let mut ledgers = Ledgers::new();
    let round1 = start(&two, Some(&user), &session, b"pay", &party(&slot(0)), &mut ledgers, Some(genuine.get())).unwrap();
    let out = finish(&two, Some(&user), &session, b"pay", &party(&slot(0)), &mut ledgers, &round1).unwrap();
    assert!(dalek_verify(view.address_key.as_slice(), b"pay", &out.signature));
}

/// A 2-of-3 FROST Ed25519 wallet: each signature uses fresh nonces.
fn threshold_wallet_signature(shares: &BTreeMap<frost::Identifier, frost::keys::KeyPackage>, pkp: &frost::keys::PublicKeyPackage, msg: &[u8], seed: u64) -> Vec<u8> {
    let mut r = rng(seed);
    let signers: Vec<_> = shares.iter().take(2).collect();
    let mut nonces = BTreeMap::new();
    let mut commitments = BTreeMap::new();
    for (id, kp) in &signers {
        let (n, c) = frost::round1::commit(kp.signing_share(), &mut r);
        nonces.insert(**id, n);
        commitments.insert(**id, c);
    }
    let pkg = frost::SigningPackage::new(commitments, msg);
    let sig_shares: BTreeMap<_, _> = signers.iter().map(|(id, kp)| (**id, frost::round2::sign(&pkg, &nonces[id], kp).unwrap())).collect();
    frost::aggregate(&pkg, &sig_shares, pkp).unwrap().serialize().unwrap()
}

#[test]
fn share_secret_sources_and_derivation() {
    // Deterministic Ed25519 wallet: both signatures match, the secret is the signature.
    let wallet = ed25519_dalek::SigningKey::from_bytes(&[21; 32]);
    let pk = wallet.verifying_key().to_bytes();
    let address = bs58_encode(&pk);
    assert_eq!(solana_root_id(&pk).unwrap(), RootId::from_canonical_address(&address).unwrap());
    let m = enrollment_message(RP, ORIGIN, "Solana", &address, "devnet").unwrap();
    let sig = ed25519_dalek::Signer::sign(&wallet, m.as_bytes()).to_bytes();
    let secret = share_secret_from_ed25519_wallet(&pk, m.as_bytes(), &sig, &sig).unwrap();
    assert_eq!(secret.as_bytes(), &sig);

    // Independent derivation of a_u from that secret.
    let r = solana_root_id(&pk).unwrap();
    let key = UserShareKey::derive(&r, &secret).unwrap();
    let a = h_c("SW/share/v1", &[r.as_bytes(), &sig]);
    assert_eq!(key.user_point(), EdwardsPoint::mul_base(&a).compress().to_bytes());
    let tau = h_c("SW/tweak/v1", &[r.as_bytes()]);
    assert_eq!(public_tweak_point(&r).unwrap(), EdwardsPoint::mul_base(&tau).compress().to_bytes());

    // A threshold (RFC 9591) Ed25519 wallet gives two different valid signatures: refused.
    let (shares, pkp) = frost::keys::generate_with_dealer(3, 2, frost::keys::IdentifierList::Default, rng(1)).unwrap();
    let kps: BTreeMap<_, _> = shares.into_iter().map(|(id, s)| (id, frost::keys::KeyPackage::try_from(s).unwrap())).collect();
    let tw_pk: [u8; 32] = pkp.verifying_key().serialize().unwrap().try_into().unwrap();
    let s1 = threshold_wallet_signature(&kps, &pkp, m.as_bytes(), 1);
    let s2 = threshold_wallet_signature(&kps, &pkp, m.as_bytes(), 2);
    assert_ne!(s1, s2);
    let err = share_secret_from_ed25519_wallet(&tw_pk, m.as_bytes(), &s1, &s2).unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidRequest, "both signatures verify, but they differ");
    // A signature that does not verify under W is refused before the comparison.
    assert_eq!(share_secret_from_ed25519_wallet(&pk, b"other message", &sig, &sig).unwrap_err().code, ErrorCode::InvalidSignature);

    // Passkey source: the PRF output for salt H("SW/prf/v1" || root_id) is the secret.
    let mut salt = Sha256::new();
    salt.update(b"SW/prf/v1");
    salt.update(r.as_bytes());
    assert_eq!(prf_salt(&r), <[u8; 32]>::from(salt.finalize()));
}

#[test]
fn a_different_share_secret_gives_a_different_address() {
    // Networks built from the same seeds hold the same network key, so only
    // the share secret can change the address of a fresh enrollment.
    let (a, dkg_a) = network(5, 3);
    let (b, dkg_b) = network(5, 3);
    let (c, dkg_c) = network(5, 3);
    assert_eq!(dkg_b.descriptor.public_key, dkg_a.descriptor.public_key);
    assert_eq!(dkg_c.descriptor.public_key, dkg_a.descriptor.public_key);
    let first = enroll(&a.iter().collect::<Vec<_>>(), &prf_key(1));
    let again = enroll(&b.iter().collect::<Vec<_>>(), &prf_key(1));
    let other = enroll(&c.iter().collect::<Vec<_>>(), &prf_key(2));
    assert_eq!(again.address_key, first.address_key, "the same share secret gives the same address");
    assert_ne!(other.user_point, first.user_point);
    assert_ne!(other.address_key, first.address_key, "a different share secret gives a different address");
}

#[test]
fn committee_change_reshares_network_and_per_user_state() {
    let (vs, dkg) = network(5, 3);
    let all: Vec<&FrostEd25519Provider> = vs.iter().collect();
    let view = enroll(&all, &prf_key(1));
    // Rotate once so the validators hold per-user secret state (an addend).
    let deal = prf_key(1).rotation_deal(&prf_key(2), &view, &mut rng(5)).unwrap();
    for v in &all {
        v.accept_user_deal(&net(), &deal.public, &deal.shares[v.participant()]).unwrap();
    }
    let old_pkp = vs[0].network_public_package(&net()).unwrap();

    // v1, v2, v3 deal to the new committee {v2, v3, v4, n1} (3-of-4); v1 and v5 leave.
    let n1 = provider("n1", 500);
    let dealers = [pid("v1"), pid("v2"), pid("v3")];
    let new_committee = [pid("v2"), pid("v3"), pid("v4"), pid("n1")];
    let deals: Vec<ReshareDeal> = vs[..3].iter().map(|v| v.reshare_deal(&net(), &dealers, &new_committee, 3).unwrap()).collect();
    let new_ceremony = ceremony(&["v2", "v3", "v4", "n1"], 3, 2);
    let receivers: Vec<&FrostEd25519Provider> = vec![&vs[1], &vs[2], &vs[3], &n1];
    let descriptors: Vec<KeyDescriptor> =
        receivers.iter().map(|r| r.reshare_receive(&new_ceremony, &dkg.descriptor, &old_pkp, &deals).unwrap().0).collect();
    assert!(descriptors.windows(2).all(|w| w[0] == w[1]));
    assert_eq!(descriptors[0].public_key, dkg.descriptor.public_key, "X_net does not change");
    assert_eq!(descriptors[0].key_epoch, Epoch(2));
    vs[0].erase_key(&net()).unwrap();
    vs[4].erase_key(&net()).unwrap();
    introduce(&receivers);

    let views: Vec<UserKeyView> = receivers.iter().map(|r| r.user_view(&net(), &root()).unwrap()).collect();
    assert!(views.windows(2).all(|w| w[0] == w[1]));
    assert_eq!(views[0].address_key, view.address_key, "the user's address does not change");
    assert_eq!(views[0].committee, new_committee.to_vec());

    let user = signer(prf_key(2), &views[0], 2);
    let mut ledgers = Ledgers::new();
    for (n, chosen) in [vec![&vs[2], &vs[3], &n1], vec![&n1, &vs[1], &vs[3]]].into_iter().enumerate() {
        let out = sign(&chosen, Some(&user), &format!("new{n}"), b"after reshare", &slot(n as u64), &mut ledgers).unwrap();
        assert!(dalek_verify(view.address_key.as_slice(), b"after reshare", &out.signature));
    }
    // Two members of the new committee are below its threshold of 3.
    assert!(sign(&[&vs[1], &n1], Some(&user), "too-few", b"m", &slot(9), &mut ledgers).is_err());
    // Departed validators hold nothing any more.
    let err = vs[0]
        .start_user_signing_session(&SigningSessionId::unchecked("x"), &net(), &payload(b"m"), &[pid("v1")], &party(&slot(10)), &InMemoryLedger::new(), Epoch(1))
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::NotFound);
    assert_eq!(vs[4].user_view(&net(), &root()).unwrap_err().code, ErrorCode::NotFound);

    // A deal set missing one dealer's share for this member, or below the old threshold, is refused.
    assert!(n1.reshare_receive(&ceremony(&["v2", "v3", "v4", "n1"], 3, 3), &dkg.descriptor, &old_pkp, &deals[..2]).is_err());
}

/// Reshare the network key from `dealers` to `committee` at threshold `t` and
/// key epoch `epoch`. Every member must report the same key, and `X_net` must
/// not change.
fn reshare_network(dealers: &[&FrostEd25519Provider], dkg: &DistributedKeyResult, committee: &[&FrostEd25519Provider], t: u16, epoch: u64) {
    let old_pkp = dealers[0].network_public_package(&net()).unwrap();
    let dealer_ids: Vec<ParticipantId> = dealers.iter().map(|v| v.participant().clone()).collect();
    let member_ids: Vec<ParticipantId> = committee.iter().map(|v| v.participant().clone()).collect();
    let deals: Vec<ReshareDeal> = dealers.iter().map(|v| v.reshare_deal(&net(), &dealer_ids, &member_ids, t).unwrap()).collect();
    let names: Vec<&str> = member_ids.iter().map(|p| p.as_str()).collect();
    let new_ceremony = ceremony(&names, t, epoch);
    let descriptors: Vec<KeyDescriptor> =
        committee.iter().map(|r| r.reshare_receive(&new_ceremony, &dkg.descriptor, &old_pkp, &deals).unwrap().0).collect();
    assert!(descriptors.windows(2).all(|w| w[0] == w[1]));
    assert_eq!(descriptors[0].public_key, dkg.descriptor.public_key, "X_net does not change");
    introduce(committee);
}

#[test]
fn reshare_to_five_of_nine_raises_the_threshold_and_keeps_the_address() {
    let (vs, dkg) = network(5, 3);
    let all: Vec<&FrostEd25519Provider> = vs.iter().collect();
    let view = enroll(&all, &prf_key(1));
    // Rotate once so the validators hold per-user secret state (an addend).
    let deal = prf_key(1).rotation_deal(&prf_key(2), &view, &mut rng(5)).unwrap();
    for v in &all {
        v.accept_user_deal(&net(), &deal.public, &deal.shares[v.participant()]).unwrap();
    }

    // v1, v2, v3 deal to {v2..v5, n1..n5} at threshold 5; v1 leaves and erases.
    let joiners: Vec<FrostEd25519Provider> = (1..=5u64).map(|i| provider(&format!("n{i}"), 500 + i)).collect();
    let committee: Vec<&FrostEd25519Provider> = vs[1..].iter().chain(joiners.iter()).collect();
    reshare_network(&all[..3], &dkg, &committee, 5, 2);
    vs[0].erase_key(&net()).unwrap();

    let views: Vec<UserKeyView> = committee.iter().map(|r| r.user_view(&net(), &root()).unwrap()).collect();
    assert!(views.windows(2).all(|w| w[0] == w[1]));
    assert_eq!(views[0].address_key, view.address_key, "the user's address does not change");
    assert_eq!((views[0].committee.len(), views[0].threshold, views[0].key_epoch), (9, 5, Epoch(2)));

    // The user plus any five of the nine sign for the unchanged address.
    let user = signer(prf_key(2), &views[0], 2);
    let mut ledgers = Ledgers::new();
    for (n, subset) in subsets(9, 5).into_iter().enumerate() {
        let chosen: Vec<&FrostEd25519Provider> = subset.iter().map(|i| committee[*i]).collect();
        let msg = format!("after reshare {n}");
        let out = sign(&chosen, Some(&user), &format!("r{n}"), msg.as_bytes(), &slot(n as u64), &mut ledgers).unwrap();
        assert!(dalek_verify(view.address_key.as_slice(), msg.as_bytes(), &out.signature), "subset {subset:?}");
    }
    // Four of the nine are below the new threshold of five (the old one was three).
    assert!(sign(&committee[..4], Some(&user), "r-four", b"four", &slot(999), &mut ledgers).is_err());
}

#[test]
fn kept_old_epoch_shares_are_refused_on_the_current_view_and_need_erasure() {
    let (vs, dkg) = network(5, 3);
    let all: Vec<&FrostEd25519Provider> = vs.iter().collect();
    let view = enroll(&all, &prf_key(1));
    let deal = prf_key(1).rotation_deal(&prf_key(2), &view, &mut rng(5)).unwrap();
    for v in &all {
        v.accept_user_deal(&net(), &deal.public, &deal.shares[v.participant()]).unwrap();
    }
    let stale_view = vs[0].user_view(&net(), &root()).unwrap();

    // Reshare to five new validators. No old member erases its epoch-1 share.
    let newcomers: Vec<FrostEd25519Provider> = (1..=5u64).map(|i| provider(&format!("n{i}"), 600 + i)).collect();
    let committee: Vec<&FrostEd25519Provider> = newcomers.iter().collect();
    reshare_network(&all[..3], &dkg, &committee, 3, 2);
    let current = newcomers[0].user_view(&net(), &root()).unwrap();
    assert_eq!(current.address_key, view.address_key);

    // On the current view, old members are refused, alone or mixed with new ones.
    let mut ledgers = Ledgers::new();
    let user = signer(prf_key(2), &current, 2);
    for (n, chosen) in [vec![&vs[0], &vs[1], &vs[2]], vec![&vs[3], &newcomers[0], &newcomers[1]]].into_iter().enumerate() {
        let err = sign(&chosen, Some(&user), &format!("old{n}"), b"old set", &slot(n as u64), &mut ledgers).err().unwrap();
        assert_eq!(err.code, ErrorCode::ScopeMismatch, "{}", err.detail);
    }
    let out = sign(&committee[..3], Some(&user), "new", b"new set", &slot(10), &mut ledgers).unwrap();
    assert!(dalek_verify(view.address_key.as_slice(), b"new set", &out.signature));

    // The same user share on the stale epoch-1 view still signs with three
    // kept old shares: resharing alone revokes nothing.
    let stale_user = signer(prf_key(2), &stale_view, 3);
    let out = sign(&all[..3], Some(&stale_user), "stale", b"stale", &slot(20), &mut ledgers).unwrap();
    assert!(dalek_verify(view.address_key.as_slice(), b"stale", &out.signature));

    // Erasure stops it.
    for v in &vs[..3] {
        v.erase_key(&net()).unwrap();
    }
    let err = sign(&all[..3], Some(&stale_user), "erased", b"erased", &slot(30), &mut ledgers).err().unwrap();
    assert_eq!(err.code, ErrorCode::NotFound);
}

/// A33: a share refresh of the network key keeps every registered user's
/// address, and the user signs with the refreshed validators. A validator
/// that holds per-user secret shares (here a rotation addend) refuses the
/// refresh, because refresh would leave those shares with a removed
/// validator; such keys move with the committee change instead.
#[test]
fn refresh_keeps_user_addresses_and_refuses_keys_with_per_user_shares() {
    let (vs, dkg) = network(3, 2);
    let all: Vec<&FrostEd25519Provider> = vs.iter().collect();
    let view = enroll(&all, &prf_key(1));
    let refreshed = run_refresh(&all, &ceremony(&["v1", "v2", "v3"], 2, 2)).unwrap();
    assert_eq!(refreshed.descriptor.public_key, dkg.descriptor.public_key);
    let views: Vec<UserKeyView> = all.iter().map(|v| v.user_view(&net(), &root()).unwrap()).collect();
    assert!(views.windows(2).all(|w| w[0] == w[1]));
    assert_eq!(views[0].address_key, view.address_key, "the user's address does not change");
    assert_eq!(views[0].key_epoch, Epoch(2));
    assert_ne!(views[0].network_public_package, view.network_public_package);
    let user = signer(prf_key(1), &views[0], 3);
    let mut ledgers = Ledgers::new();
    let out = sign(&[&vs[0], &vs[2]], Some(&user), "after-refresh", b"after refresh", &slot(0), &mut ledgers).unwrap();
    assert!(dalek_verify(view.address_key.as_slice(), b"after refresh", &out.signature));
    // A user signer still holding the pre-refresh view cannot open a session.
    let stale = signer(prf_key(1), &view, 4);
    assert!(sign(&[&vs[0], &vs[1]], Some(&stale), "stale-view", b"m", &slot(1), &mut ledgers).is_err());

    let deal = prf_key(1).rotation_deal(&prf_key(2), &views[0], &mut rng(5)).unwrap();
    for v in &all {
        v.accept_user_deal(&net(), &deal.public, &deal.shares[v.participant()]).unwrap();
    }
    let err = vs[0].refresh_part1(&ceremony(&["v1", "v2", "v3"], 2, 3)).unwrap_err();
    assert_eq!(err.code, ErrorCode::UnsupportedCapability);
}

const HOLDER: &str = "Singularity Custody Ltd";
const DAY: u64 = 86_400;
const T0: u64 = 1_800_000_000;

fn escrow_key() -> UserShareKey {
    UserShareKey::generate(&mut rng(40))
}

fn consent() -> EscrowConsent {
    EscrowConsent { holder: HOLDER.into(), delay_seconds: 3 * DAY }
}

fn committee(vs: &[FrostEd25519Provider]) -> Vec<ParticipantId> {
    vs.iter().map(|v| v.participant().clone()).collect()
}

fn holds(view: &UserKeyView, holder: &str, power: KeyPower) -> bool {
    view.key_holders.iter().any(|h| h.holder == holder && h.powers.contains(&power))
}

/// Move the network key from v1..v5 (3-of-5) to {v2, v3, v4, n1} (3-of-4)
/// with dealers v1, v2, v3; v1 and v5 erase. Returns n1.
fn reshare_to_new_committee(vs: &[FrostEd25519Provider], dkg: &DistributedKeyResult) -> FrostEd25519Provider {
    let n1 = provider("n1", 500);
    let old_pkp = vs[0].network_public_package(&net()).unwrap();
    let dealers = [pid("v1"), pid("v2"), pid("v3")];
    let new_committee = [pid("v2"), pid("v3"), pid("v4"), pid("n1")];
    let deals: Vec<ReshareDeal> = vs[..3].iter().map(|v| v.reshare_deal(&net(), &dealers, &new_committee, 3).unwrap()).collect();
    let new_ceremony = ceremony(&["v2", "v3", "v4", "n1"], 3, 2);
    for r in [&vs[1], &vs[2], &vs[3], &n1] {
        r.reshare_receive(&new_ceremony, &dkg.descriptor, &old_pkp, &deals).unwrap();
    }
    vs[0].erase_key(&net()).unwrap();
    vs[4].erase_key(&net()).unwrap();
    introduce(&[&vs[1], &vs[2], &vs[3], &n1]);
    n1
}

#[test]
fn ac35_escrow_recovery_is_refused_for_users_who_did_not_opt_in() {
    let (vs, _) = network(5, 3);
    let all: Vec<&FrostEd25519Provider> = vs.iter().collect();
    let view = enroll(&all, &prf_key(1));
    // The wallet record names no escrow holder and no one who can recover.
    assert_eq!(view.escrow, None);
    assert!(view.key_holders.iter().all(|h| !h.powers.contains(&KeyPower::Recover)));
    assert!(holds(&view, user_participant_id(&root()).as_str(), KeyPower::CoSign));
    assert!(holds(&view, &format!("validators 3-of-5 on {NET}"), KeyPower::CoSign));
    assert_eq!(check_recovery_factor(RecoveryFactor::CompanyEscrow, None).unwrap_err().code, ErrorCode::PolicyDenied);

    // There is nothing to request, complete or sign a request for.
    assert_eq!(escrow_key().sign_escrow_request(&view, &mut rng(1)).unwrap_err().code, ErrorCode::PolicyDenied);
    let some_signature = escrow_key().sign_agent_capability(&root(), &AgentCapability { networks: vec![NetworkId::unchecked(DEVNET)], max_sessions: 1 }, &mut rng(2)).unwrap();
    for v in &all {
        assert_eq!(v.request_escrow_recovery(&net(), &root(), &some_signature, T0).unwrap_err().code, ErrorCode::PolicyDenied);
        assert_eq!(v.complete_escrow_recovery(&net(), &root(), T0 + 100 * DAY).unwrap_err().code, ErrorCode::PolicyDenied);
    }
    // Opting in after enrollment is refused: the root is already registered.
    let deal = prf_key(1).escrow_deal(&escrow_key(), &root(), &consent(), &committee(&vs), 3, &mut rng(3)).unwrap();
    let reg = prf_key(1).register(&root(), &mut rng(4)).unwrap();
    for v in &all {
        let err = v.register_user_with_escrow(&net(), &reg, &deal.public, &deal.shares[v.participant()]).unwrap_err();
        assert_eq!(err.code, ErrorCode::ResourceConflict);
        assert_eq!(v.user_view(&net(), &root()).unwrap(), view, "the refused opt-in changed nothing");
    }
    // The company's key is not a user share for this address.
    assert_eq!(FrostEd25519UserSigner::new(escrow_key(), view.clone(), Box::new(rng(5))).err().unwrap().code, ErrorCode::ScopeMismatch);
    // A consent with less than a day of delay is refused at enrollment.
    let short = EscrowConsent { delay_seconds: DAY - 1, ..consent() };
    assert_eq!(prf_key(1).escrow_deal(&escrow_key(), &root(), &short, &committee(&vs), 3, &mut rng(6)).unwrap_err().code, ErrorCode::InvalidRequest);
}

#[test]
fn ac35_escrow_recovery_waits_for_the_delay_and_the_user_can_cancel() {
    let (vs, dkg) = network(5, 3);
    let all: Vec<&FrostEd25519Provider> = vs.iter().collect();
    let reg = prf_key(1).register(&root(), &mut rng(7)).unwrap();
    let deal = prf_key(1).escrow_deal(&escrow_key(), &root(), &consent(), &committee(&vs), 3, &mut rng(8)).unwrap();

    // Tampered enrollments are refused and store nothing.
    let mut longer = deal.public.clone();
    longer.consent.delay_seconds = 4 * DAY;
    assert_eq!(vs[0].register_user_with_escrow(&net(), &reg, &longer, &deal.shares[vs[0].participant()]).unwrap_err().code, ErrorCode::InvalidSignature);
    assert_eq!(vs[0].register_user_with_escrow(&net(), &reg, &deal.public, &deal.shares[vs[1].participant()]).unwrap_err().code, ErrorCode::ScopeMismatch);

    // Opt-in at enrollment: the wallet record names the holder as a key holder that can recover.
    let views: Vec<UserKeyView> = all.iter().map(|v| v.register_user_with_escrow(&net(), &reg, &deal.public, &deal.shares[v.participant()]).unwrap()).collect();
    assert!(views.windows(2).all(|w| w[0] == w[1]));
    let view = views[0].clone();
    let escrow = view.escrow.clone().unwrap();
    assert_eq!((escrow.holder.as_str(), escrow.delay_seconds, escrow.pending), (HOLDER, 3 * DAY, None));
    assert!(holds(&view, HOLDER, KeyPower::Recover));
    assert!(holds(&view, user_participant_id(&root()).as_str(), KeyPower::CancelRecovery));

    // Before any recovery the user signs as usual, and the holder cannot sign.
    let user = signer(prf_key(1), &view, 1);
    let three: Vec<&FrostEd25519Provider> = vs[..3].iter().collect();
    let mut ledgers = Ledgers::new();
    let out = sign(&three, Some(&user), "user-before", b"before", &slot(0), &mut ledgers).unwrap();
    assert!(dalek_verify(view.address_key.as_slice(), b"before", &out.signature));
    assert!(FrostEd25519UserSigner::new(escrow_key(), view.clone(), Box::new(rng(9))).is_err());

    // Request (attempt 0) at T0. Only the holder's key can request.
    let forged = prf_key(1).sign_escrow_request(&view, &mut rng(10)).unwrap();
    assert_eq!(vs[0].request_escrow_recovery(&net(), &root(), &forged, T0).unwrap_err().code, ErrorCode::InvalidSignature);
    let request0 = escrow_key().sign_escrow_request(&view, &mut rng(11)).unwrap();
    let pending: Vec<UserKeyView> = all.iter().map(|v| v.request_escrow_recovery(&net(), &root(), &request0, T0).unwrap()).collect();
    assert_eq!(pending[0].escrow.as_ref().unwrap().pending, Some(PendingRecovery { attempt: 0, ready_at: T0 + 3 * DAY }));
    assert_eq!(vs[0].request_escrow_recovery(&net(), &root(), &request0, T0).unwrap_err().code, ErrorCode::ResourceConflict);

    // The delay holds: one second early is refused.
    assert_eq!(vs[0].complete_escrow_recovery(&net(), &root(), T0 + 3 * DAY - 1).unwrap_err().code, ErrorCode::PolicyDenied);
    // The holder cannot cancel; the user can.
    let holder_cancel = escrow_key().sign_escrow_cancel(&pending[0], &mut rng(12)).unwrap();
    assert_eq!(vs[0].cancel_escrow_recovery(&net(), &root(), &holder_cancel).unwrap_err().code, ErrorCode::InvalidSignature);
    let cancel = prf_key(1).sign_escrow_cancel(&pending[0], &mut rng(13)).unwrap();
    for v in &all {
        assert_eq!(v.cancel_escrow_recovery(&net(), &root(), &cancel).unwrap().escrow.unwrap().pending, None);
    }
    // After a cancel nothing completes, even long after the delay, and the old request cannot be replayed.
    assert_eq!(vs[0].complete_escrow_recovery(&net(), &root(), T0 + 30 * DAY).unwrap_err().code, ErrorCode::NotFound);
    assert_eq!(vs[0].request_escrow_recovery(&net(), &root(), &request0, T0 + DAY).unwrap_err().code, ErrorCode::InvalidSignature);
    let out = sign(&three, Some(&user), "user-after-cancel", b"still mine", &slot(1), &mut ledgers).unwrap();
    assert!(dalek_verify(view.address_key.as_slice(), b"still mine", &out.signature));

    // A new request (attempt 1) at T1, then a committee change while it is pending.
    let t1 = T0 + DAY;
    let current = vs[0].user_view(&net(), &root()).unwrap();
    let request1 = escrow_key().sign_escrow_request(&current, &mut rng(14)).unwrap();
    for v in &all {
        v.request_escrow_recovery(&net(), &root(), &request1, t1).unwrap();
    }
    let n1 = reshare_to_new_committee(&vs, &dkg);
    let receivers: Vec<&FrostEd25519Provider> = vec![&vs[1], &vs[2], &vs[3], &n1];
    let resharded: Vec<UserKeyView> = receivers.iter().map(|r| r.user_view(&net(), &root()).unwrap()).collect();
    assert!(resharded.windows(2).all(|w| w[0] == w[1]));
    assert_eq!(resharded[0].escrow.as_ref().unwrap().pending, Some(PendingRecovery { attempt: 1, ready_at: t1 + 3 * DAY }));
    assert!(holds(&resharded[0], HOLDER, KeyPower::Recover));
    assert_eq!(vs[0].complete_escrow_recovery(&net(), &root(), t1 + 3 * DAY).unwrap_err().code, ErrorCode::NotFound, "departed validators hold nothing");

    // Completion after the delay: the holder's point becomes the user point; the address stays.
    let recovered: Vec<UserKeyView> = receivers.iter().map(|r| r.complete_escrow_recovery(&net(), &root(), t1 + 3 * DAY).unwrap()).collect();
    assert!(recovered.windows(2).all(|w| w[0] == w[1]));
    let recovered = recovered[0].clone();
    assert_eq!(recovered.address_key, view.address_key);
    assert_eq!(recovered.user_point.as_slice(), escrow_key().user_point().as_slice());
    assert_eq!(recovered.escrow, None, "the escrow is used up");
    assert!(!holds(&recovered, HOLDER, KeyPower::Recover));

    // The holder now co-signs with any 3 of the new committee for the same address...
    let holder = signer(escrow_key(), &recovered, 20);
    for (n, chosen) in [vec![&vs[1], &vs[2], &n1], vec![&vs[3], &n1, &vs[2]]].into_iter().enumerate() {
        let out = sign(&chosen, Some(&holder), &format!("holder{n}"), b"recovered", &slot(10 + n as u64), &mut ledgers).unwrap();
        assert!(dalek_verify(view.address_key.as_slice(), b"recovered", &out.signature));
    }
    // ...and the lost user share is refused: the validators name it at aggregation.
    let lost = signer(prf_key(1), &resharded[0], 21);
    let err = sign(&[&vs[1], &vs[2], &n1], Some(&lost), "lost", b"lost", &slot(20), &mut ledgers).err().unwrap();
    assert_eq!(err.code, ErrorCode::MisbehavingParticipant);
    assert_eq!(err.culprits, vec![lost.participant().clone()], "{}", err.detail);

    // The holder hands the user a new share with an ordinary rotation.
    let (new_secret, _) = wallet_secret(33);
    let handover = escrow_key().rotation_deal(&UserShareKey::derive(&root(), &new_secret).unwrap(), &recovered, &mut rng(22)).unwrap();
    let rotated: Vec<UserKeyView> = receivers.iter().map(|r| r.accept_user_deal(&net(), &handover.public, &handover.shares[r.participant()]).unwrap()).collect();
    let new_user = signer(UserShareKey::derive(&root(), &wallet_secret(33).0).unwrap(), &rotated[0], 23);
    let out = sign(&[&vs[2], &vs[3], &n1], Some(&new_user), "new-user", b"mine again", &slot(30), &mut ledgers).unwrap();
    assert!(dalek_verify(view.address_key.as_slice(), b"mine again", &out.signature));
}

/// protects=the exported point check that verifiers outside this crate call
/// instead of keeping a copy: it accepts a canonical point of the
/// prime-order subgroup and returns it, and refuses every other 32-byte
/// string and every other length with `InvalidRequest`;
/// fails_when=the check stops being public, or accepts the identity, a
/// low-order or mixed-order point, a non-canonical encoding, a y with no
/// point or a wrong length.
#[test]
fn point_from_bytes_accepts_only_canonical_prime_order_points() {
    let b = EdwardsPoint::mul_base(&Scalar::from(7u64));
    assert_eq!(point_from_bytes(b.compress().as_bytes()).unwrap(), b);
    let user = prf_key(1).user_point();
    assert_eq!(point_from_bytes(&user).unwrap().compress().to_bytes(), user);

    // Little-endian y encodings, sign bit clear. p = 2^255 - 19 is ed ff .. ff 7f.
    let small_y = |y: u8| -> [u8; 32] {
        let mut out = [0u8; 32];
        out[0] = y;
        out
    };
    let p_plus = |k: u8| -> [u8; 32] {
        let mut out = [0xff; 32];
        out[0] = 0xed + k;
        out[31] = 0x7f;
        out
    };
    let mut order_2 = p_plus(0); // y = p - 1: the point (0, -1)
    order_2[0] = 0xec;
    let t2 = CompressedEdwardsY(order_2).decompress().unwrap();
    assert!(!t2.is_torsion_free() && t2 + t2 == EdwardsPoint::default());
    let mut identity_sign_bit = small_y(1);
    identity_sign_bit[31] |= 0x80;
    // y = p + 3 decodes to the point with y = 3, which has a torsion part.
    // (No y below 19 gives a prime-order point, so every y >= p encoding is refused twice over.)
    assert!(CompressedEdwardsY(p_plus(3)).decompress().is_some());
    assert!(CompressedEdwardsY(small_y(2)).decompress().is_none(), "no point has y = 2");
    for (name, bytes) in [
        ("identity", small_y(1).to_vec()),
        ("identity with the sign bit set", identity_sign_bit.to_vec()),
        ("order 2", order_2.to_vec()),
        ("mixed order", (b + t2).compress().to_bytes().to_vec()),
        ("non-canonical y = p + 3", p_plus(3).to_vec()),
        ("no point with y = 2", small_y(2).to_vec()),
        ("31 bytes", b.compress().as_bytes()[..31].to_vec()),
        ("33 bytes", [b.compress().as_bytes().as_slice(), &[0]].concat()),
        ("empty", vec![]),
    ] {
        assert_eq!(point_from_bytes(&bytes).unwrap_err().code, ErrorCode::InvalidRequest, "{name}");
    }
}

// ---------------------------------------------------------------------------
// Backup factor recovery, exit authority order, and ETO acceptance criteria.
// Test names carry the ETO acceptance criterion they show (acNN_...).
// ---------------------------------------------------------------------------

const WEEK: u64 = 7 * DAY;

/// The backup factor: a second wallet W2, under the same root id.
fn backup_secret() -> ShareSecret {
    wallet_secret(51).0
}

fn backup_key() -> UserShareKey {
    UserShareKey::derive(&root(), &backup_secret()).unwrap()
}

/// Independent `a = H_c("SW/share/v1" || root || secret)` for `root()`.
fn share_scalar(secret: &[u8]) -> Scalar {
    h_c("SW/share/v1", &[root().as_bytes(), secret])
}

/// Sign `statement` with a raw scalar, as an attacker who knows `x` would.
fn sign_raw(x: &Scalar, statement: &[u8], seed: u64) -> Bytes {
    Bytes(frost::SigningKey::deserialize(&x.to_bytes()).unwrap().sign(rng(seed), statement).serialize().unwrap())
}

/// What `t` colluding validators get by pooling their shares of one dealing
/// (independent Lagrange interpolation at 0).
fn pool(shares: &BTreeMap<ParticipantId, zeroize::Zeroizing<[u8; 32]>>, t: usize) -> Scalar {
    let picked: Vec<(Scalar, Scalar)> = shares
        .iter()
        .take(t)
        .map(|(p, s)| {
            let id: [u8; 32] = participant_identifier(p).unwrap().serialize().try_into().unwrap();
            (Scalar::from_canonical_bytes(id).unwrap(), Scalar::from_canonical_bytes(**s).unwrap())
        })
        .collect();
    let mut sum = Scalar::ZERO;
    for (j, (xj, yj)) in picked.iter().enumerate() {
        let (mut num, mut den) = (Scalar::ONE, Scalar::ONE);
        for (k, (xk, _)) in picked.iter().enumerate() {
            if k != j {
                num *= xk;
                den *= xk - xj;
            }
        }
        sum += yj * num * den.invert();
    }
    sum
}

/// Enroll `key` with a second-wallet backup under `exit`; all validators
/// must return the same view.
fn enroll_with_backup(vs: &[&FrostEd25519Provider], key: &UserShareKey, exit: ExitAuthority, t: u16) -> (UserKeyView, BackupDeal) {
    let committee: Vec<ParticipantId> = vs.iter().map(|v| v.participant().clone()).collect();
    let deal = key.backup_deal(&backup_key(), RecoveryFactor::SecondWallet, &exit, &root(), &committee, t, &mut rng(30)).unwrap();
    let reg = key.register(&root(), &mut rng(7)).unwrap();
    let views: Vec<UserKeyView> =
        vs.iter().map(|v| v.register_user_with_recovery(&net(), &reg, None, Some((&deal.public, &deal.shares[v.participant()]))).unwrap()).collect();
    assert!(views.windows(2).all(|w| w[0] == w[1]));
    (views[0].clone(), deal)
}

/// The view every validator returned; they must all agree.
fn agreed(views: Vec<UserKeyView>) -> UserKeyView {
    assert!(views.windows(2).all(|w| w[0] == w[1]));
    views[0].clone()
}

fn backup_holder() -> String {
    format!("backup factor (second_wallet) of {}", user_participant_id(&root()))
}

#[test]
fn ac1_same_share_secret_yields_an_identical_solana_address() {
    let (vs, dkg) = network(3, 2);
    let all: Vec<&FrostEd25519Provider> = vs.iter().collect();
    // W signs M(W) again on a new device: the same secret gives the same share.
    let (first, _) = wallet_secret(11);
    let (again, _) = wallet_secret(11);
    let k1 = UserShareKey::derive(&root(), &first).unwrap();
    let k2 = UserShareKey::derive(&root(), &again).unwrap();
    assert_eq!(k1.user_point(), k2.user_point());
    let view = enroll(&all, &k1);

    // Independent: X_u = a_u*G + X_net + tau_u*G, and the Solana address is its base58.
    let a = share_scalar(first.as_bytes());
    let tau = h_c("SW/tweak/v1", &[root().as_bytes()]);
    let x_net = point(dkg.descriptor.public_key.bytes.as_slice());
    let x_u = EdwardsPoint::mul_base(&a) + x_net + EdwardsPoint::mul_base(&tau);
    let address = bs58_encode(view.address_key.as_slice().try_into().unwrap());
    assert_eq!(address, bs58_encode(&x_u.compress().to_bytes()));
    for v in &all {
        assert_eq!(bs58_encode(v.user_view(&net(), &root()).unwrap().address_key.as_slice().try_into().unwrap()), address);
    }
    // The re-derived share signs for that address.
    let mut ledgers = Ledgers::new();
    let out = sign(&all[..2], Some(&signer(k2, &view, 1)), "again", b"m", &slot(0), &mut ledgers).unwrap();
    assert!(dalek_verify(view.address_key.as_slice(), b"m", &out.signature));
    // A different secret gives a different address.
    let other = share_scalar(wallet_secret(12).0.as_bytes());
    assert_ne!(EdwardsPoint::mul_base(&other) + x_net + EdwardsPoint::mul_base(&tau), x_u);
}

/// How to check AC1 on another Ed25519 chain: the same share secret,
/// derived again, signs for the address that the chain's adapter derives
/// from `X_u`, and that address matches one this test derives from `X_u`
/// on its own (`expected` returns the raw address and its display form).
/// Not audited; never use with real funds.
/// Verify: cargo test --locked -p oic-crypto-provider-frost-ed25519 --test user_share ac1_
fn ac1_same_share_secret_yields_one_address_on<A: ChainAdapter>(adapter: A, expected: fn(&[u8; 32]) -> (Vec<u8>, String)) {
    let (vs, dkg) = network(3, 2);
    let all: Vec<&FrostEd25519Provider> = vs.iter().collect();
    let (first, _) = wallet_secret(11);
    let (again, _) = wallet_secret(11);
    let k2 = UserShareKey::derive(&root(), &again).unwrap();
    let view = enroll(&all, &UserShareKey::derive(&root(), &first).unwrap());

    // Independent: X_u = a_u*G + X_net + tau_u*G.
    let a = share_scalar(first.as_bytes());
    let tau = h_c("SW/tweak/v1", &[root().as_bytes()]);
    let x_net = point(dkg.descriptor.public_key.bytes.as_slice());
    let x_u = (EdwardsPoint::mul_base(&a) + x_net + EdwardsPoint::mul_base(&tau)).compress().to_bytes();
    assert_eq!(view.address_key.as_slice(), x_u);
    let (raw, display) = expected(&x_u);
    for v in &all {
        let key = PublicKey { scheme: SchemeId::Ed25519Pure, bytes: v.user_view(&net(), &root()).unwrap().address_key };
        let (got_raw, got_display) = adapter.derive_address(&key).unwrap();
        assert_eq!((got_raw.0, got_display), (raw.clone(), display.clone()));
    }
    // The re-derived share signs for that address.
    let mut ledgers = Ledgers::new();
    let out = sign(&all[..2], Some(&signer(k2, &view, 1)), "again", b"m", &slot(0), &mut ledgers).unwrap();
    assert!(dalek_verify(&x_u, b"m", &out.signature));
    // The network key alone has another address.
    let x_net_key = PublicKey { scheme: SchemeId::Ed25519Pure, bytes: dkg.descriptor.public_key.bytes.clone() };
    assert_ne!(adapter.derive_address(&x_net_key).unwrap().1, display);
}

fn hex_0x(bytes: &[u8]) -> String {
    format!("0x{}", bytes.iter().map(|b| format!("{b:02x}")).collect::<String>())
}

#[test]
fn ac1_same_share_secret_yields_an_identical_aptos_address() {
    // Aptos: SHA3-256(public key || 0x00), the Ed25519 authentication key.
    ac1_same_share_secret_yields_one_address_on(oic_adapter_aptos::AptosAdapter, |x_u| {
        let a = sha3::Sha3_256::digest([x_u.as_slice(), &[0x00]].concat()).to_vec();
        let display = hex_0x(&a);
        (a, display)
    });
}

#[test]
fn ac1_same_share_secret_yields_an_identical_sui_address() {
    // Sui: BLAKE2b-256(0x00 || public key), 0x00 being the Ed25519 flag.
    ac1_same_share_secret_yields_one_address_on(oic_adapter_sui::SuiAdapter, |x_u| {
        let a = blake2::Blake2b::<blake2::digest::consts::U32>::digest([&[0x00], x_u.as_slice()].concat()).to_vec();
        let display = hex_0x(&a);
        (a, display)
    });
}

#[test]
fn ac1_same_share_secret_yields_an_identical_xrpl_address() {
    // XRPL: account id RIPEMD-160(SHA-256(0xED || public key)); the classic
    // address is base58check (Ripple alphabet) of 0x00 || id.
    ac1_same_share_secret_yields_one_address_on(oic_adapter_xrpl::XrplAdapter, |x_u| {
        let id = ripemd::Ripemd160::digest(Sha256::digest([&[0xED], x_u.as_slice()].concat())).to_vec();
        let mut payload = [&[0x00], id.as_slice()].concat();
        payload.extend_from_slice(&Sha256::digest(Sha256::digest(&payload))[..4]);
        (id, base58(b"rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz", &payload))
    });
}

#[test]
fn ac2_hedged_wallet_signer_is_refused_and_prf_or_delegation_is_offered() {
    // A hedged Ed25519 signer: one key, a fresh random nonce per signature.
    let w = Scalar::from_bytes_mod_order([33; 32]);
    let hedged = frost::SigningKey::deserialize(&w.to_bytes()).unwrap();
    let pk = EdwardsPoint::mul_base(&w).compress().to_bytes();
    let m = enrollment_message(RP, ORIGIN, "Solana", &bs58_encode(&pk), "devnet").unwrap();
    let s1 = hedged.sign(rng(1), m.as_bytes()).serialize().unwrap();
    let s2 = hedged.sign(rng(2), m.as_bytes()).serialize().unwrap();
    assert_ne!(s1, s2);
    for s in [&s1, &s2] {
        assert!(dalek_verify(&pk, m.as_bytes(), &SignatureBytes { scheme: SchemeId::Ed25519Pure, bytes: Bytes(s.clone()) }), "both are valid signatures");
    }
    let err = share_secret_from_ed25519_wallet(&pk, m.as_bytes(), &s1, &s2).unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidRequest);
    assert!(err.detail.contains("passkey PRF") && err.detail.contains("delegation"), "{}", err.detail);

    // The offered sources work: a passkey PRF share co-signs...
    let (vs, _) = network(3, 2);
    let all: Vec<&FrostEd25519Provider> = vs.iter().collect();
    let view = enroll(&all, &prf_key(9));
    let mut ledgers = Ledgers::new();
    let out = sign(&all[..2], Some(&signer(prf_key(9), &view, 1)), "prf", b"prf", &slot(0), &mut ledgers).unwrap();
    assert!(dalek_verify(view.address_key.as_slice(), b"prf", &out.signature));
    // ...and so does an agent holding the share under a capability (delegation).
    let cap = AgentCapability { networks: vec![NetworkId::unchecked(DEVNET)], max_sessions: 1 };
    let sig = prf_key(9).sign_agent_capability(&root(), &cap, &mut rng(2)).unwrap();
    for v in &all {
        v.grant_agent_capability(&net(), &root(), &cap, &sig).unwrap();
    }
    let out = sign(&all[1..], Some(&signer(prf_key(9), &view, 2)), "agent", b"agent", &slot(1), &mut ledgers).unwrap();
    assert!(dalek_verify(view.address_key.as_slice(), b"agent", &out.signature));
}

#[test]
fn ac4_user_plus_5_of_7_committee_sign_and_verify_strict_accepts() {
    let (vs, dkg) = network(7, 5);
    let all: Vec<&FrostEd25519Provider> = vs.iter().collect();
    let view = enroll(&all, &prf_key(1));
    assert_eq!((view.threshold, view.committee.len()), (5, 7));
    let user = signer(prf_key(1), &view, 1);
    let mut ledgers = Ledgers::new();
    for (n, subset) in [[0usize, 1, 2, 3, 4], [2, 3, 4, 5, 6], [0, 2, 4, 5, 6]].iter().enumerate() {
        let chosen: Vec<&FrostEd25519Provider> = subset.iter().map(|i| &vs[*i]).collect();
        let msg = format!("5-of-7 message {n}");
        let out = sign(&chosen, Some(&user), &format!("s{n}"), msg.as_bytes(), &slot(n as u64), &mut ledgers).unwrap();
        assert!(dalek_verify(view.address_key.as_slice(), msg.as_bytes(), &out.signature), "verify_strict under X_u, subset {subset:?}");
        assert!(!dalek_verify(dkg.descriptor.public_key.bytes.as_slice(), msg.as_bytes(), &out.signature));
        assert_eq!(out.record.verify(&identities(&all), &out.package).unwrap(), chosen.iter().map(|v| v.participant().clone()).collect::<Vec<_>>());
    }
    // Four validators are below the threshold.
    assert!(sign(&all[..4], Some(&user), "four", b"m", &slot(9), &mut ledgers).is_err());
}

#[test]
fn ac7_after_rotation_the_old_user_share_and_the_quorum_cannot_sign() {
    let (vs, _) = network(7, 5);
    let all: Vec<&FrostEd25519Provider> = vs.iter().collect();
    let view = enroll(&all, &prf_key(1));
    let mut ledgers = Ledgers::new();
    sign(&all[..5], Some(&signer(prf_key(1), &view, 1)), "before", b"before", &slot(0), &mut ledgers).unwrap();

    let deal = prf_key(1).rotation_deal(&prf_key(2), &view, &mut rng(5)).unwrap();
    let views: Vec<UserKeyView> = all.iter().map(|v| v.accept_user_deal(&net(), &deal.public, &deal.shares[v.participant()]).unwrap()).collect();
    assert!(views.windows(2).all(|w| w[0] == w[1]));
    assert_eq!(views[0].address_key, view.address_key);

    // The old share with any 5 validators: refused at aggregation, naming the user.
    for (n, range) in [0..5usize, 2..7].into_iter().enumerate() {
        let old = signer(prf_key(1), &view, 10 + n as u64);
        let err = sign(&all[range], Some(&old), &format!("old{n}"), b"old", &slot(1 + n as u64), &mut ledgers).err().unwrap();
        assert_eq!(err.code, ErrorCode::MisbehavingParticipant);
        assert!(err.detail.contains(old.participant().as_str()), "{}", err.detail);
    }
    // The old share cannot be paired with the new view.
    assert_eq!(FrostEd25519UserSigner::new(prf_key(1), views[0].clone(), Box::new(rng(4))).err().unwrap().code, ErrorCode::ScopeMismatch);
    // The whole committee without the user: refused.
    assert_eq!(sign(&all, None, "quorum", b"q", &slot(5), &mut ledgers).err().unwrap().code, ErrorCode::ScopeMismatch);
    // The new share signs.
    let out = sign(&all[2..], Some(&signer(prf_key(2), &views[0], 3)), "new", b"new", &slot(6), &mut ledgers).unwrap();
    assert!(dalek_verify(view.address_key.as_slice(), b"new", &out.signature));
}

#[test]
fn ac6_ac26_reshare_to_5_of_9_keeps_addresses_and_old_shares_no_longer_sign() {
    let (vs, dkg) = network(7, 5);
    let all: Vec<&FrostEd25519Provider> = vs.iter().collect();
    let view = enroll(&all, &prf_key(1));
    // A second user who never rotates.
    let root2 = RootId::from_canonical_address("second-wallet").unwrap();
    let k2 = UserShareKey::derive(&root2, &ShareSecret::from_prf_output([5; 32])).unwrap();
    let reg2 = k2.register(&root2, &mut rng(8)).unwrap();
    let view2 = agreed(all.iter().map(|v| v.register_user(&net(), &reg2).unwrap()).collect());
    // Rotate the first user, so the validators hold a rotation offset for it.
    let deal = prf_key(1).rotation_deal(&prf_key(2), &view, &mut rng(5)).unwrap();
    for v in &all {
        v.accept_user_deal(&net(), &deal.public, &deal.shares[v.participant()]).unwrap();
    }
    let rotated = vs[0].user_view(&net(), &root()).unwrap();
    assert!(!rotated.addend_commitment.as_slice().is_empty());
    let old_pkp = vs[0].network_public_package(&net()).unwrap();

    // v1..v5 deal to the new 5-of-9 committee {v1, v2, n1..n7}; v3..v7 leave.
    let news: Vec<FrostEd25519Provider> = (1..=7).map(|i| provider(&format!("n{i}"), 600 + i)).collect();
    let mut names = vec!["v1".to_string(), "v2".to_string()];
    names.extend((1..=7).map(|i| format!("n{i}")));
    let name_refs: Vec<&str> = names.iter().map(String::as_str).collect();
    let new_committee: Vec<ParticipantId> = names.iter().map(|n| pid(n)).collect();
    let dealers: Vec<ParticipantId> = (1..=5).map(|i| pid(&format!("v{i}"))).collect();
    let deals: Vec<ReshareDeal> = vs[..5].iter().map(|v| v.reshare_deal(&net(), &dealers, &new_committee, 5).unwrap()).collect();
    let new_ceremony = ceremony(&name_refs, 5, 2);
    let receivers: Vec<&FrostEd25519Provider> = vs[..2].iter().chain(news.iter()).collect();
    let descriptors: Vec<KeyDescriptor> =
        receivers.iter().map(|r| r.reshare_receive(&new_ceremony, &dkg.descriptor, &old_pkp, &deals).unwrap().0).collect();
    assert!(descriptors.windows(2).all(|w| w[0] == w[1]));
    assert_eq!(descriptors[0].public_key, dkg.descriptor.public_key, "X_net does not change");
    assert_eq!((descriptors[0].threshold, descriptors[0].participants.len()), (5, 9));
    for v in &vs[2..] {
        v.erase_key(&net()).unwrap();
    }
    introduce(&receivers);

    // Both addresses stay; the rotation offset is reshared under the new committee.
    let views: Vec<UserKeyView> = receivers.iter().map(|r| r.user_view(&net(), &root()).unwrap()).collect();
    assert!(views.windows(2).all(|w| w[0] == w[1]));
    assert_eq!(views[0].address_key, view.address_key);
    assert_eq!(views[0].committee, new_committee);
    assert_eq!(&views[0].addend_commitment.as_slice()[..32], &rotated.addend_commitment.as_slice()[..32], "same offset E = A_old - A_new");
    assert_ne!(views[0].addend_commitment, rotated.addend_commitment, "dealt again for the new committee");
    for r in &receivers {
        assert_eq!(r.user_view(&net(), &root2).unwrap().address_key, view2.address_key);
    }

    // The rotated share signs with 5 of the new committee, also with new members only.
    let user = signer(prf_key(2), &views[0], 2);
    let mut ledgers = Ledgers::new();
    for (n, range) in [0..5usize, 4..9].into_iter().enumerate() {
        let out = sign(&receivers[range], Some(&user), &format!("new{n}"), b"after reshare", &slot(n as u64), &mut ledgers).unwrap();
        assert!(dalek_verify(view.address_key.as_slice(), b"after reshare", &out.signature));
    }
    // The old shares no longer sign: the departed validators erased theirs...
    let err = vs[2]
        .start_user_signing_session(&SigningSessionId::unchecked("x"), &net(), &payload(b"m"), &dealers[2..], &party(&slot(10)), &InMemoryLedger::new(), Epoch(1))
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::NotFound);
    // ...the user refuses a signing set of old members, and new members refuse them as peers...
    let old_set: Vec<ParticipantId> = (3..=7).map(|i| pid(&format!("v{i}"))).collect();
    let err = user.start_session(&SigningSessionId::unchecked("old"), &payload(b"m"), &old_set, &slot(11), &op_for(&slot(11)), None).unwrap_err();
    assert_eq!(err.code, ErrorCode::ScopeMismatch);
    let mut mixed: Vec<ParticipantId> = vec![pid("v3"), pid("n1"), pid("n2"), pid("n3"), pid("n4")];
    mixed.push(user.participant().clone());
    let err = news[0]
        .start_user_signing_session(&SigningSessionId::unchecked("mixed"), &net(), &payload(b"m"), &mixed, &party(&slot(12)), &InMemoryLedger::new(), Epoch(1))
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::ScopeMismatch);
    // ...and the pre-rotation user share fits neither view.
    assert_eq!(FrostEd25519UserSigner::new(prf_key(1), views[0].clone(), Box::new(rng(9))).err().unwrap().code, ErrorCode::ScopeMismatch);
    let stale = signer(prf_key(1), &view, 10);
    let err = stale.start_session(&SigningSessionId::unchecked("stale"), &payload(b"m"), &new_committee[..5], &slot(13), &op_for(&slot(13)), None).unwrap_err();
    assert_eq!(err.code, ErrorCode::ScopeMismatch);
}

#[test]
fn ac31_first_committed_rotation_wins_and_a_concurrent_second_is_refused() {
    // No backup, so no exit authority record: rotations apply at once.
    let (vs, _) = network(3, 2);
    let all: Vec<&FrostEd25519Provider> = vs.iter().collect();
    let view = enroll(&all, &prf_key(1));
    let first = prf_key(1).rotation_deal(&prf_key(2), &view, &mut rng(1)).unwrap();
    let second = prf_key(1).rotation_deal(&prf_key(3), &view, &mut rng(2)).unwrap();
    for v in &all {
        assert_eq!(v.accept_user_deal(&net(), &first.public, &first.shares[v.participant()]).unwrap().user_point.as_slice(), prf_key(2).user_point().as_slice());
        let err = v.accept_user_deal(&net(), &second.public, &second.shares[v.participant()]).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidSignature, "the second deal was authorized by the now retired point");
    }
    let after = vs[0].user_view(&net(), &root()).unwrap();
    assert_eq!(FrostEd25519UserSigner::new(prf_key(3), after.clone(), Box::new(rng(3))).err().unwrap().code, ErrorCode::ScopeMismatch);
    let mut ledgers = Ledgers::new();
    let out = sign(&all[..2], Some(&signer(prf_key(2), &after, 4)), "winner", b"w", &slot(0), &mut ledgers).unwrap();
    assert!(dalek_verify(view.address_key.as_slice(), b"w", &out.signature));

    // With a backup and the default exit authority, W's rotation waits the 24 h primary delay;
    // a concurrent second rotation is refused while the first is pending, and after it commits.
    let (vs, _) = network(3, 2);
    let all: Vec<&FrostEd25519Provider> = vs.iter().collect();
    let (view, _) = enroll_with_backup(&all, &prf_key(1), ExitAuthority::default(), 2);
    let first = prf_key(1).rotation_deal(&prf_key(2), &view, &mut rng(1)).unwrap();
    let second = prf_key(1).rotation_deal(&prf_key(3), &view, &mut rng(2)).unwrap();
    for v in &all {
        assert_eq!(v.accept_user_deal(&net(), &first.public, &first.shares[v.participant()]).unwrap_err().code, ErrorCode::PolicyDenied, "needs the clock");
        let pending = v.accept_user_deal_at(&net(), &first.public, &first.shares[v.participant()], T0).unwrap();
        assert_eq!(pending.pending_rotation, Some(PendingRotationView { new_user_point: Bytes(prf_key(2).user_point().to_vec()), ready_at: T0 + DAY }));
        assert_eq!(pending.user_point, view.user_point, "nothing moved yet");
        assert_eq!(v.accept_user_deal_at(&net(), &second.public, &second.shares[v.participant()], T0 + 1).unwrap_err().code, ErrorCode::ResourceConflict);
        assert_eq!(v.complete_user_rotation(&net(), &root(), T0 + DAY - 1).unwrap_err().code, ErrorCode::PolicyDenied);
    }
    // W's current share still signs during the primary delay.
    let mut ledgers = Ledgers::new();
    sign(&all[..2], Some(&signer(prf_key(1), &view, 5)), "during", b"d", &slot(0), &mut ledgers).unwrap();
    let committed: Vec<UserKeyView> = all.iter().map(|v| v.complete_user_rotation(&net(), &root(), T0 + DAY).unwrap()).collect();
    assert!(committed.windows(2).all(|w| w[0] == w[1]));
    assert_eq!(committed[0].user_point.as_slice(), prf_key(2).user_point().as_slice());
    assert_eq!(committed[0].pending_rotation, None);
    assert_eq!(committed[0].address_key, view.address_key);
    for v in &all {
        assert_eq!(v.accept_user_deal_at(&net(), &second.public, &second.shares[v.participant()], T0 + DAY).unwrap_err().code, ErrorCode::InvalidSignature);
    }
    let out = sign(&all[1..], Some(&signer(prf_key(2), &committed[0], 6)), "winner", b"w", &slot(1), &mut ledgers).unwrap();
    assert!(dalek_verify(view.address_key.as_slice(), b"w", &out.signature));
}

#[test]
fn ac31_backup_recovery_waits_for_the_longer_delay_and_keeps_the_address() {
    let (vs, dkg) = network(5, 3);
    let all: Vec<&FrostEd25519Provider> = vs.iter().collect();
    let (view, deal) = enroll_with_backup(&all, &prf_key(1), ExitAuthority::default(), 3);

    // The record names both key holders: W primary (can cancel), the backup secondary.
    let b = view.backup.clone().unwrap();
    assert_eq!((b.factor, b.exit, b.next_attempt, b.pending), (RecoveryFactor::SecondWallet, ExitAuthority::default(), 0, None));
    assert_eq!(b.backup_point.as_slice(), backup_key().user_point().as_slice());
    let user_id = user_participant_id(&root());
    assert!(holds(&view, user_id.as_str(), KeyPower::Rotate) && holds(&view, user_id.as_str(), KeyPower::CancelRecovery));
    assert!(holds(&view, &backup_holder(), KeyPower::Recover) && holds(&view, &backup_holder(), KeyPower::RestrictAgent));
    // Independent: the dealt secret is a_u - a_backup + m_b, m_b = H_c("SW/backup-mask/v1" || root || a_backup).
    let a_u = share_scalar(&[1; 32]);
    let a_b = share_scalar(backup_secret().as_bytes());
    let m_b = h_c("SW/backup-mask/v1", &[root().as_bytes(), &a_b.to_bytes()]);
    assert_eq!(deal.public.mask_point.as_slice(), EdwardsPoint::mul_base(&m_b).compress().as_bytes());
    assert_eq!(&deal.public.commitment.as_slice()[..32], EdwardsPoint::mul_base(&(a_u - a_b + m_b)).compress().as_bytes());

    // Before any recovery W signs, and the backup's share is not the user share.
    let user = signer(prf_key(1), &view, 1);
    let mut ledgers = Ledgers::new();
    sign(&all[..3], Some(&user), "before", b"before", &slot(0), &mut ledgers).unwrap();
    assert_eq!(FrostEd25519UserSigner::new(backup_key(), view.clone(), Box::new(rng(2))).err().unwrap().code, ErrorCode::ScopeMismatch);

    // The backup requests at T0 with a fresh proof; the 7-day delay starts.
    let request = backup_key().sign_backup_request(&view, &mut rng(11)).unwrap();
    let pending: Vec<UserKeyView> = all.iter().map(|v| v.request_backup_recovery(&net(), &root(), &request, T0).unwrap()).collect();
    assert_eq!(pending[0].backup.as_ref().unwrap().pending, Some(PendingRecovery { attempt: 0, ready_at: T0 + WEEK }));
    let mask = backup_key().backup_unseal_mask(&view).unwrap();
    assert_eq!(*mask, m_b.to_bytes());
    // Nothing completes before the longer delay, not even after the primary's 24 h.
    for now in [T0 + DAY, T0 + WEEK - 1] {
        assert_eq!(vs[0].complete_backup_recovery(&net(), &root(), &mask, now).unwrap_err().code, ErrorCode::PolicyDenied);
    }
    // W still signs during the delay.
    sign(&all[..3], Some(&user), "during", b"during", &slot(1), &mut ledgers).unwrap();

    // A committee change while the recovery is pending carries the sealed deal and the request.
    let n1 = reshare_to_new_committee(&vs, &dkg);
    let receivers: Vec<&FrostEd25519Provider> = vec![&vs[1], &vs[2], &vs[3], &n1];
    let resharded: Vec<UserKeyView> = receivers.iter().map(|r| r.user_view(&net(), &root()).unwrap()).collect();
    assert!(resharded.windows(2).all(|w| w[0] == w[1]));
    assert_eq!(resharded[0].backup.as_ref().unwrap().pending, Some(PendingRecovery { attempt: 0, ready_at: T0 + WEEK }));
    assert_eq!(&resharded[0].backup.as_ref().unwrap().commitment.as_slice()[..32], &deal.public.commitment.as_slice()[..32], "the seal stays");

    // After the delay the mask opens the seal: A_backup becomes the user point; the address stays.
    let recovered: Vec<UserKeyView> = receivers.iter().map(|r| r.complete_backup_recovery(&net(), &root(), &mask, T0 + WEEK).unwrap()).collect();
    assert!(recovered.windows(2).all(|w| w[0] == w[1]));
    let recovered = recovered[0].clone();
    assert_eq!(recovered.address_key, view.address_key);
    assert_eq!(recovered.user_point.as_slice(), backup_key().user_point().as_slice());
    assert_eq!(&recovered.addend_commitment.as_slice()[..32], EdwardsPoint::mul_base(&(a_u - a_b)).compress().as_bytes());
    assert_eq!(recovered.backup, None, "the backup is used up");
    assert!(!holds(&recovered, &backup_holder(), KeyPower::Recover));

    // The backup co-signs with any 3 of the new committee for the same address.
    let restored = signer(backup_key(), &recovered, 20);
    for (n, chosen) in [vec![&vs[1], &vs[2], &n1], vec![&vs[3], &n1, &vs[2]]].into_iter().enumerate() {
        let out = sign(&chosen, Some(&restored), &format!("restored{n}"), b"recovered", &slot(10 + n as u64), &mut ledgers).unwrap();
        assert!(dalek_verify(view.address_key.as_slice(), b"recovered", &out.signature));
    }
    // The lost share is refused at aggregation and cannot pair with the new view.
    let lost = signer(prf_key(1), &resharded[0], 21);
    let err = sign(&[&vs[1], &vs[2], &n1], Some(&lost), "lost", b"lost", &slot(20), &mut ledgers).err().unwrap();
    assert_eq!(err.code, ErrorCode::MisbehavingParticipant);
    assert!(err.detail.contains(lost.participant().as_str()), "{}", err.detail);
    assert_eq!(FrostEd25519UserSigner::new(prf_key(1), recovered.clone(), Box::new(rng(22))).err().unwrap().code, ErrorCode::ScopeMismatch);
    // The lost point is retired: rotating back to it is refused.
    let back = backup_key().rotation_deal(&prf_key(1), &recovered, &mut rng(23)).unwrap();
    assert_eq!(n1.accept_user_deal(&net(), &back.public, &back.shares[n1.participant()]).unwrap_err().code, ErrorCode::ResourceConflict);
    // The backup cannot be used twice.
    assert_eq!(n1.request_backup_recovery(&net(), &root(), &request, T0 + WEEK).unwrap_err().code, ErrorCode::PolicyDenied);
}

#[test]
fn ac31_w_cancels_a_pending_backup_recovery_during_the_veto_delay() {
    let (vs, _) = network(3, 2);
    let all: Vec<&FrostEd25519Provider> = vs.iter().collect();
    let (view, _) = enroll_with_backup(&all, &prf_key(1), ExitAuthority::default(), 2);
    let request0 = backup_key().sign_backup_request(&view, &mut rng(1)).unwrap();
    let pending: Vec<UserKeyView> = all.iter().map(|v| v.request_backup_recovery(&net(), &root(), &request0, T0).unwrap()).collect();
    assert_eq!(pending[0].backup.as_ref().unwrap().pending, Some(PendingRecovery { attempt: 0, ready_at: T0 + WEEK }));

    // Only W can veto: the backup's own key cannot cancel.
    let by_backup = backup_key().sign_backup_cancel(&pending[0], &mut rng(2)).unwrap();
    assert_eq!(vs[0].cancel_backup_recovery(&net(), &root(), &by_backup).unwrap_err().code, ErrorCode::InvalidSignature);
    let veto = prf_key(1).sign_backup_cancel(&pending[0], &mut rng(3)).unwrap();
    for v in &all {
        assert_eq!(v.cancel_backup_recovery(&net(), &root(), &veto).unwrap().backup.unwrap().pending, None);
    }
    // Nothing completes, even long after the delay; the cancelled request cannot be replayed.
    let mask = backup_key().backup_unseal_mask(&view).unwrap();
    assert_eq!(vs[0].complete_backup_recovery(&net(), &root(), &mask, T0 + 30 * DAY).unwrap_err().code, ErrorCode::NotFound);
    assert_eq!(vs[0].request_backup_recovery(&net(), &root(), &request0, T0 + DAY).unwrap_err().code, ErrorCode::InvalidSignature);
    assert_eq!(vs[0].cancel_backup_recovery(&net(), &root(), &veto).unwrap_err().code, ErrorCode::NotFound);

    // W keeps signing; the backup stays enrolled and may ask again (attempt 1).
    let current = vs[0].user_view(&net(), &root()).unwrap();
    assert_eq!(current.user_point, view.user_point);
    assert_eq!(current.backup.as_ref().unwrap().next_attempt, 1);
    let mut ledgers = Ledgers::new();
    let out = sign(&all[..2], Some(&signer(prf_key(1), &current, 4)), "w", b"still mine", &slot(0), &mut ledgers).unwrap();
    assert!(dalek_verify(view.address_key.as_slice(), b"still mine", &out.signature));
    let request1 = backup_key().sign_backup_request(&current, &mut rng(5)).unwrap();
    let again = vs[0].request_backup_recovery(&net(), &root(), &request1, T0 + DAY).unwrap();
    assert_eq!(again.backup.unwrap().pending, Some(PendingRecovery { attempt: 1, ready_at: T0 + DAY + WEEK }));
}

#[test]
fn ac31_backup_delay_must_be_strictly_longer_than_the_primary_delay() {
    assert_eq!(ExitAuthority::default(), ExitAuthority { primary_delay_seconds: DAY, backup_delay_seconds: WEEK });
    let (vs, _) = network(3, 2);
    let c = committee(&vs);
    for (p, b) in [(DAY, DAY), (2 * DAY, DAY), (0, 0)] {
        let exit = ExitAuthority { primary_delay_seconds: p, backup_delay_seconds: b };
        let err = prf_key(1).backup_deal(&backup_key(), RecoveryFactor::SecondWallet, &exit, &root(), &c, 2, &mut rng(1)).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidRequest, "{p} / {b}");
    }
    // Only user-held factors can be the backup, and not W's own share.
    for f in [RecoveryFactor::QuorumDecryptable, RecoveryFactor::FrostRepair, RecoveryFactor::CompanyEscrow] {
        let err = prf_key(1).backup_deal(&backup_key(), f, &ExitAuthority::default(), &root(), &c, 2, &mut rng(1)).unwrap_err();
        assert_eq!(err.code, ErrorCode::PolicyDenied, "{f:?}");
    }
    assert_eq!(prf_key(1).backup_deal(&prf_key(1), RecoveryFactor::PasskeyPrf, &ExitAuthority::default(), &root(), &c, 2, &mut rng(1)).unwrap_err().code, ErrorCode::InvalidRequest);

    // A tampered exit authority in an honest enrollment is refused and stores nothing:
    // equal delays fail the order check; a still-ordered change fails W's signature.
    let deal = prf_key(1).backup_deal(&backup_key(), RecoveryFactor::SecondWallet, &ExitAuthority::default(), &root(), &c, 2, &mut rng(2)).unwrap();
    let reg = prf_key(1).register(&root(), &mut rng(3)).unwrap();
    let enroll_at = |v: &FrostEd25519Provider, public: &BackupEnrollment, share: &[u8; 32]| v.register_user_with_recovery(&net(), &reg, None, Some((public, share)));
    let mut equal = deal.public.clone();
    equal.exit.backup_delay_seconds = DAY;
    assert_eq!(enroll_at(&vs[0], &equal, &deal.shares[vs[0].participant()]).unwrap_err().code, ErrorCode::InvalidRequest);
    let mut shorter = deal.public.clone();
    shorter.exit.backup_delay_seconds = DAY + 1;
    assert_eq!(enroll_at(&vs[0], &shorter, &deal.shares[vs[0].participant()]).unwrap_err().code, ErrorCode::InvalidSignature);
    let mut other_kind = deal.public.clone();
    other_kind.factor = RecoveryFactor::PasskeyPrf;
    assert_eq!(enroll_at(&vs[0], &other_kind, &deal.shares[vs[0].participant()]).unwrap_err().code, ErrorCode::InvalidSignature);
    assert_eq!(enroll_at(&vs[0], &deal.public, &deal.shares[vs[1].participant()]).unwrap_err().code, ErrorCode::ScopeMismatch);
    assert_eq!(vs[0].user_view(&net(), &root()).unwrap_err().code, ErrorCode::NotFound);
    // The honest enrollment is stored with the defaults.
    assert_eq!(enroll_at(&vs[0], &deal.public, &deal.shares[vs[0].participant()]).unwrap().backup.unwrap().exit, ExitAuthority::default());
}

#[test]
fn ac31_backup_recovery_is_refused_without_the_backup_factors_proof() {
    let (vs, _) = network(3, 2);
    let all: Vec<&FrostEd25519Provider> = vs.iter().collect();
    let exit = ExitAuthority { primary_delay_seconds: 0, backup_delay_seconds: WEEK };
    let (view, deal) = enroll_with_backup(&all, &prf_key(1), exit, 2);
    let b = view.backup.clone().unwrap();
    let a_u = share_scalar(&[1; 32]);
    let a_b = share_scalar(backup_secret().as_bytes());
    let m_b = h_c("SW/backup-mask/v1", &[root().as_bytes(), &a_b.to_bytes()]);
    let statement = |user_point: &Bytes, attempt: u64| recover_statement(&root(), &net(), &b.backup_point, user_point, &b.commitment, attempt);
    // Independent encoding of the proof statement.
    let independent =
        lp(&[b"SW/recover/v1", b"ed25519", root().as_bytes(), NET.as_bytes(), b.backup_point.as_slice(), view.user_point.as_slice(), b.commitment.as_slice(), &0u64.to_be_bytes()]);
    assert_eq!(statement(&view.user_point, 0), independent);
    let refused = |proof: &Bytes| vs[0].request_backup_recovery(&net(), &root(), proof, T0).unwrap_err().code;

    // No proof, garbage, W's own share, a key the quorum makes up.
    assert_eq!(refused(&Bytes(Vec::new())), ErrorCode::InvalidSignature);
    assert_eq!(refused(&Bytes(vec![0; 64])), ErrorCode::InvalidSignature);
    assert_eq!(refused(&sign_raw(&a_u, &statement(&view.user_point, 0), 1)), ErrorCode::InvalidSignature);
    assert_eq!(refused(&sign_raw(&Scalar::from_bytes_mod_order([77; 32]), &statement(&view.user_point, 0), 2)), ErrorCode::InvalidSignature);
    // Forged with the backup's key: another context, another root id, a future attempt, the enrollment proof.
    let register_context = lp(&[b"SW/register/v1", b"ed25519", root().as_bytes(), b.backup_point.as_slice()]);
    assert_eq!(refused(&sign_raw(&a_b, &register_context, 3)), ErrorCode::InvalidSignature);
    let other_root = recover_statement(&RootId::from_canonical_address("other-wallet").unwrap(), &net(), &b.backup_point, &view.user_point, &b.commitment, 0);
    assert_eq!(refused(&sign_raw(&a_b, &other_root, 4)), ErrorCode::InvalidSignature);
    assert_eq!(refused(&sign_raw(&a_b, &statement(&view.user_point, 1), 5)), ErrorCode::InvalidSignature);
    assert_eq!(refused(&deal.public.backup_proof), ErrorCode::InvalidSignature);

    // A backup that was not enrolled: another second wallet with a well-formed proof.
    let stranger_secret = wallet_secret(52).0;
    let stranger = UserShareKey::derive(&root(), &stranger_secret).unwrap();
    assert_eq!(stranger.sign_backup_request(&view, &mut rng(6)).unwrap_err().code, ErrorCode::ScopeMismatch);
    assert_eq!(refused(&sign_raw(&share_scalar(stranger_secret.as_bytes()), &statement(&view.user_point, 0), 7)), ErrorCode::InvalidSignature);
    // A user who enrolled no backup has nothing to request or complete.
    let root2 = RootId::from_canonical_address("no-backup-wallet").unwrap();
    let k2 = UserShareKey::derive(&root2, &ShareSecret::from_prf_output([2; 32])).unwrap();
    let reg2 = k2.register(&root2, &mut rng(8)).unwrap();
    let view2 = agreed(all.iter().map(|v| v.register_user(&net(), &reg2).unwrap()).collect());
    assert_eq!(view2.backup, None);
    assert!(view2.key_holders.iter().all(|h| !h.powers.contains(&KeyPower::Recover)));
    assert_eq!(backup_key().sign_backup_request(&view2, &mut rng(9)).unwrap_err().code, ErrorCode::PolicyDenied);
    for v in &all {
        assert_eq!(v.request_backup_recovery(&net(), &root2, &deal.public.backup_proof, T0).unwrap_err().code, ErrorCode::PolicyDenied);
        assert_eq!(v.complete_backup_recovery(&net(), &root2, &m_b.to_bytes(), T0 + 100 * DAY).unwrap_err().code, ErrorCode::PolicyDenied);
    }

    // The quorum alone: t validators pooling their sealed shares learn a_u - a_backup + m_b only.
    let sealed = pool(&deal.shares, 2);
    assert_eq!(sealed, a_u - a_b + m_b);
    assert_ne!(sealed, a_u - a_b);
    // The company plus the quorum, for a user who also opted in to escrow: they rebuild a_u from the
    // escrow dealing, but a_u minus the sealed value is a_backup - m_b, not the backup key.
    let root3 = RootId::from_canonical_address("escrow-and-backup-wallet").unwrap();
    let k3 = UserShareKey::derive(&root3, &ShareSecret::from_prf_output([3; 32])).unwrap();
    let b3_secret = wallet_secret(53).0;
    let b3 = UserShareKey::derive(&root3, &b3_secret).unwrap();
    let edeal = k3.escrow_deal(&escrow_key(), &root3, &consent(), &committee(&vs), 2, &mut rng(10)).unwrap();
    let bdeal = k3.backup_deal(&b3, RecoveryFactor::SecondWallet, &exit, &root3, &committee(&vs), 2, &mut rng(11)).unwrap();
    let reg3 = k3.register(&root3, &mut rng(12)).unwrap();
    for v in &all {
        let e = (&edeal.public, &*edeal.shares[v.participant()]);
        let bk = (&bdeal.public, &*bdeal.shares[v.participant()]);
        v.register_user_with_recovery(&net(), &reg3, Some(e), Some(bk)).unwrap();
    }
    let view3 = vs[0].user_view(&net(), &root3).unwrap();
    let a_u3 = h_c("SW/share/v1", &[root3.as_bytes(), &[3; 32]]);
    let escrowed = pool(&edeal.shares, 2);
    assert_eq!(EdwardsPoint::mul_base(&escrowed), point(reg3.user_point.as_slice()) - point(edeal.public.escrow_point.as_slice()), "a_u - a_esc");
    let guess = a_u3 - pool(&bdeal.shares, 2);
    let b3_point = view3.backup.as_ref().unwrap().backup_point.clone();
    assert_ne!(EdwardsPoint::mul_base(&guess).compress().as_bytes(), b3_point.as_slice());
    assert_eq!(EdwardsPoint::mul_base(&(h_c("SW/share/v1", &[root3.as_bytes(), b3_secret.as_bytes()]))).compress().as_bytes(), b3_point.as_slice());
    let st3 = recover_statement(&root3, &net(), &b3_point, &view3.user_point, &view3.backup.as_ref().unwrap().commitment, 0);
    assert_eq!(vs[0].request_backup_recovery(&net(), &root3, &sign_raw(&guess, &st3, 13), T0).unwrap_err().code, ErrorCode::InvalidSignature);
    // Nothing above changed the record.
    assert_eq!(vs[0].user_view(&net(), &root()).unwrap(), view);

    // Freshness: a proof made before W rotates no longer verifies after.
    let early = backup_key().sign_backup_request(&view, &mut rng(14)).unwrap();
    let rot = prf_key(1).rotation_deal(&prf_key(2), &view, &mut rng(15)).unwrap();
    for v in &all {
        v.accept_user_deal(&net(), &rot.public, &rot.shares[v.participant()]).unwrap();
    }
    assert_eq!(refused(&early), ErrorCode::InvalidSignature);
    // A W rotation to the backup point itself is refused, so the backup stays a separate factor.
    let rotated = vs[0].user_view(&net(), &root()).unwrap();
    let to_backup = prf_key(2).rotation_deal(&backup_key(), &rotated, &mut rng(16)).unwrap();
    assert_eq!(vs[0].accept_user_deal(&net(), &to_backup.public, &to_backup.shares[vs[0].participant()]).unwrap_err().code, ErrorCode::ResourceConflict);

    // A fresh request; at completion a wrong mask, or the quorum's pooled value, does not open the seal.
    let request = backup_key().sign_backup_request(&rotated, &mut rng(17)).unwrap();
    for v in &all {
        v.request_backup_recovery(&net(), &root(), &request, T0).unwrap();
    }
    for wrong in [Scalar::from_bytes_mod_order([5; 32]).to_bytes(), sealed.to_bytes()] {
        assert_eq!(vs[0].complete_backup_recovery(&net(), &root(), &wrong, T0 + WEEK).unwrap_err().code, ErrorCode::ScopeMismatch);
    }
    let mask = backup_key().backup_unseal_mask(&rotated).unwrap();
    let recovered: Vec<UserKeyView> = all.iter().map(|v| v.complete_backup_recovery(&net(), &root(), &mask, T0 + WEEK).unwrap()).collect();
    assert!(recovered.windows(2).all(|w| w[0] == w[1]));
    assert_eq!(recovered[0].address_key, view.address_key);
    let mut ledgers = Ledgers::new();
    let out = sign(&all[..2], Some(&signer(backup_key(), &recovered[0], 18)), "restored", b"r", &slot(0), &mut ledgers).unwrap();
    assert!(dalek_verify(view.address_key.as_slice(), b"r", &out.signature));
    // Both earlier shares are now retired.
    for (n, old) in [prf_key(1), prf_key(2)].into_iter().enumerate() {
        let old = signer(old, if n == 0 { &view } else { &rotated }, 19 + n as u64);
        assert_eq!(sign(&all[1..], Some(&old), &format!("old{n}"), b"o", &slot(1 + n as u64), &mut ledgers).err().unwrap().code, ErrorCode::MisbehavingParticipant);
    }
}

#[test]
fn ac35_escrow_consent_is_withdrawn_only_with_the_user_share() {
    let (vs, _) = network(3, 2);
    let all: Vec<&FrostEd25519Provider> = vs.iter().collect();
    let reg = prf_key(1).register(&root(), &mut rng(7)).unwrap();
    let deal = prf_key(1).escrow_deal(&escrow_key(), &root(), &consent(), &committee(&vs), 2, &mut rng(8)).unwrap();
    let view = agreed(all.iter().map(|v| v.register_user_with_escrow(&net(), &reg, &deal.public, &deal.shares[v.participant()]).unwrap()).collect());
    let user_id = user_participant_id(&root());
    assert!(holds(&view, user_id.as_str(), KeyPower::WithdrawEscrow));
    assert!(holds(&view, HOLDER, KeyPower::Recover));
    let request = escrow_key().sign_escrow_request(&view, &mut rng(9)).unwrap();
    for v in &all {
        v.request_escrow_recovery(&net(), &root(), &request, T0).unwrap();
    }
    let pending = vs[0].user_view(&net(), &root()).unwrap();

    // The holder cannot withdraw the user's consent, nor can a share the user rotated away from.
    let by_holder = escrow_key().sign_escrow_withdrawal(&pending, &mut rng(10)).unwrap();
    assert_eq!(vs[0].withdraw_escrow_consent(&net(), &root(), &by_holder).unwrap_err().code, ErrorCode::InvalidSignature);
    let rot = prf_key(1).rotation_deal(&prf_key(2), &pending, &mut rng(11)).unwrap();
    for v in &all {
        v.accept_user_deal(&net(), &rot.public, &rot.shares[v.participant()]).unwrap();
    }
    let rotated = vs[0].user_view(&net(), &root()).unwrap();
    let stale = prf_key(1).sign_escrow_withdrawal(&rotated, &mut rng(12)).unwrap();
    assert_eq!(vs[0].withdraw_escrow_consent(&net(), &root(), &stale).unwrap_err().code, ErrorCode::InvalidSignature);

    // W withdraws: the dealing is erased, the pending recovery ends, the holder leaves the record.
    let withdrawal = prf_key(2).sign_escrow_withdrawal(&rotated, &mut rng(13)).unwrap();
    let after: Vec<UserKeyView> = all.iter().map(|v| v.withdraw_escrow_consent(&net(), &root(), &withdrawal).unwrap()).collect();
    assert!(after.windows(2).all(|w| w[0] == w[1]));
    assert_eq!(after[0].escrow, None);
    assert!(!holds(&after[0], HOLDER, KeyPower::Recover));
    assert!(!holds(&after[0], user_id.as_str(), KeyPower::WithdrawEscrow) && !holds(&after[0], user_id.as_str(), KeyPower::CancelRecovery));
    assert_eq!(after[0].address_key, view.address_key);
    for v in &all {
        assert_eq!(v.request_escrow_recovery(&net(), &root(), &request, T0 + DAY).unwrap_err().code, ErrorCode::PolicyDenied);
        assert_eq!(v.complete_escrow_recovery(&net(), &root(), T0 + 100 * DAY).unwrap_err().code, ErrorCode::PolicyDenied);
        assert_eq!(v.withdraw_escrow_consent(&net(), &root(), &withdrawal).unwrap_err().code, ErrorCode::PolicyDenied);
    }
    assert_eq!(escrow_key().sign_escrow_request(&after[0], &mut rng(14)).unwrap_err().code, ErrorCode::PolicyDenied);
    // Opting back in is impossible: escrow exists at enrollment only.
    assert_eq!(vs[0].register_user_with_escrow(&net(), &reg, &deal.public, &deal.shares[vs[0].participant()]).unwrap_err().code, ErrorCode::ResourceConflict);

    // Under an agent capability the share is the agent's: it cannot remove the user's escrow path.
    let root2 = RootId::from_canonical_address("agent-wallet").unwrap();
    let k2 = UserShareKey::derive(&root2, &ShareSecret::from_prf_output([4; 32])).unwrap();
    let deal2 = k2.escrow_deal(&escrow_key(), &root2, &consent(), &committee(&vs), 2, &mut rng(15)).unwrap();
    let reg2 = k2.register(&root2, &mut rng(16)).unwrap();
    for v in &all {
        v.register_user_with_escrow(&net(), &reg2, &deal2.public, &deal2.shares[v.participant()]).unwrap();
    }
    let cap = AgentCapability { networks: vec![NetworkId::unchecked(DEVNET)], max_sessions: 5 };
    let sig = k2.sign_agent_capability(&root2, &cap, &mut rng(17)).unwrap();
    for v in &all {
        v.grant_agent_capability(&net(), &root2, &cap, &sig).unwrap();
    }
    let view2 = vs[0].user_view(&net(), &root2).unwrap();
    assert!(!holds(&view2, user_participant_id(&root2).as_str(), KeyPower::WithdrawEscrow));
    let by_agent = k2.sign_escrow_withdrawal(&view2, &mut rng(18)).unwrap();
    assert_eq!(vs[0].withdraw_escrow_consent(&net(), &root2, &by_agent).unwrap_err().code, ErrorCode::PolicyDenied);
    assert!(vs[0].user_view(&net(), &root2).unwrap().escrow.is_some());
}

/// No ETO acceptance criterion was assigned to agent capability lowering
/// and revocation; this test is named by behavior.
#[test]
fn agent_capability_is_lowered_or_revoked_only_with_the_backup_factor() {
    let (vs, _) = network(3, 2);
    let all: Vec<&FrostEd25519Provider> = vs.iter().collect();
    let exit = ExitAuthority { primary_delay_seconds: 0, backup_delay_seconds: WEEK };
    let (_, _) = enroll_with_backup(&all, &prf_key(1), exit, 2);
    let dev = NetworkId::unchecked(DEVNET);
    let main = NetworkId::unchecked("solana-mainnet");
    let cap = AgentCapability { networks: vec![dev.clone(), main.clone()], max_sessions: 3 };
    let sig = prf_key(1).sign_agent_capability(&root(), &cap, &mut rng(1)).unwrap();
    for v in &all {
        v.grant_agent_capability(&net(), &root(), &cap, &sig).unwrap();
    }
    let view = vs[0].user_view(&net(), &root()).unwrap();
    assert_eq!(view.agent, Some(AgentView { capability: cap.clone(), revoked: false }));
    let change = |v: &FrostEd25519Provider, c: &AgentCapabilityChange, s: &Bytes| v.change_agent_capability(&net(), &root(), c, s);

    // The agent holds W's share; that share cannot lower (or touch) the cap.
    let lower = AgentCapabilityChange::Lower(AgentCapability { networks: vec![dev.clone()], max_sessions: 1 });
    let by_agent = prf_key(1).sign_agent_change(&view, &lower, &mut rng(2)).unwrap();
    assert_eq!(change(&vs[0], &lower, &by_agent).unwrap_err().code, ErrorCode::InvalidSignature);
    // The backup cannot widen it, and a no-op change is refused.
    for (wider, code) in [
        (AgentCapability { networks: vec![dev.clone(), main.clone()], max_sessions: 4 }, ErrorCode::PolicyDenied),
        (AgentCapability { networks: vec![dev.clone(), NetworkId::unchecked("solana-testnet")], max_sessions: 3 }, ErrorCode::PolicyDenied),
        (AgentCapability { networks: vec![main.clone(), dev.clone()], max_sessions: 3 }, ErrorCode::InvalidRequest),
    ] {
        let c = AgentCapabilityChange::Lower(wider);
        assert_eq!(change(&vs[0], &c, &backup_key().sign_agent_change(&view, &c, &mut rng(3)).unwrap()).unwrap_err().code, code);
    }
    // The backup lowers it to devnet and one session; the signature cannot be replayed.
    let by_backup = backup_key().sign_agent_change(&view, &lower, &mut rng(4)).unwrap();
    for v in &all {
        assert_eq!(change(v, &lower, &by_backup).unwrap().agent.unwrap().capability, AgentCapability { networks: vec![dev.clone()], max_sessions: 1 });
    }
    assert_eq!(change(&vs[0], &lower, &by_backup).unwrap_err().code, ErrorCode::InvalidSignature);
    let agent = signer(prf_key(1), &view, 5);
    let mut ledgers = Ledgers::new();
    let mainnet = NativeNonceSlot { network: main.clone(), ..slot(0) };
    assert_eq!(sign(&all[..2], Some(&agent), "main", b"m", &mainnet, &mut ledgers).err().unwrap().code, ErrorCode::PolicyDenied);
    sign(&all[..2], Some(&agent), "one", b"m", &slot(0), &mut ledgers).unwrap();
    assert_eq!(sign(&all[..2], Some(&agent), "two", b"m", &slot(1), &mut ledgers).err().unwrap().code, ErrorCode::BudgetExceeded);

    // Revoke: every session of the agent's share is refused, and the record drops the agent.
    let lowered = vs[0].user_view(&net(), &root()).unwrap();
    let revoke = backup_key().sign_agent_change(&lowered, &AgentCapabilityChange::Revoke, &mut rng(6)).unwrap();
    for v in &all {
        let after = change(v, &AgentCapabilityChange::Revoke, &revoke).unwrap();
        assert!(after.agent.unwrap().revoked);
        assert!(after.key_holders.iter().all(|h| !h.holder.starts_with("agent")));
    }
    assert_eq!(sign(&all[1..], Some(&agent), "revoked", b"m", &slot(2), &mut ledgers).err().unwrap().code, ErrorCode::PolicyDenied);
    assert_eq!(change(&vs[0], &AgentCapabilityChange::Revoke, &revoke).unwrap_err().code, ErrorCode::ResourceConflict);
    // The revocation follows the share when the agent rotates away to a key of its own.
    let revoked = vs[0].user_view(&net(), &root()).unwrap();
    let escape = prf_key(1).rotation_deal(&prf_key(5), &revoked, &mut rng(7)).unwrap();
    for v in &all {
        v.accept_user_deal(&net(), &escape.public, &escape.shares[v.participant()]).unwrap();
    }
    let escaped = vs[0].user_view(&net(), &root()).unwrap();
    assert_eq!(sign(&all[..2], Some(&signer(prf_key(5), &escaped, 8)), "escaped", b"m", &slot(3), &mut ledgers).err().unwrap().code, ErrorCode::PolicyDenied);

    // The revoked agent's share cannot network-delegate, which would block backup recovery.
    let lock = prf_key(5).network_delegation_deal(&escaped, &mut rng(14)).unwrap();
    assert_eq!(vs[0].accept_user_deal(&net(), &lock.public, &lock.shares[vs[0].participant()]).unwrap_err().code, ErrorCode::PolicyDenied);
    assert!(!vs[0].user_view(&net(), &root()).unwrap().network_delegated);

    // Only a backup recovery ends it. The revoked share keeps its veto, because
    // it is also W's share: a stolen backup must not revoke and then recover unopposed.
    let request = backup_key().sign_backup_request(&escaped, &mut rng(9)).unwrap();
    for v in &all {
        v.request_backup_recovery(&net(), &root(), &request, T0).unwrap();
    }
    let pending = vs[0].user_view(&net(), &root()).unwrap();
    assert!(holds(&pending, user_participant_id(&root()).as_str(), KeyPower::CancelRecovery));
    let veto = prf_key(5).sign_backup_cancel(&pending, &mut rng(10)).unwrap();
    for v in &all {
        v.cancel_backup_recovery(&net(), &root(), &veto).unwrap();
    }
    // When the share holder does not cancel, the backup recovery completes.
    let cancelled = vs[0].user_view(&net(), &root()).unwrap();
    let request = backup_key().sign_backup_request(&cancelled, &mut rng(12)).unwrap();
    for v in &all {
        v.request_backup_recovery(&net(), &root(), &request, T0).unwrap();
    }
    let mask = backup_key().backup_unseal_mask(&escaped).unwrap();
    let recovered: Vec<UserKeyView> = all.iter().map(|v| v.complete_backup_recovery(&net(), &root(), &mask, T0 + WEEK).unwrap()).collect();
    assert_eq!(recovered[0].agent, None);
    let restored = signer(backup_key(), &recovered[0], 11);
    for (n, s) in [slot(4), NativeNonceSlot { network: main, ..slot(5) }].iter().enumerate() {
        let out = sign(&all[..2], Some(&restored), &format!("free{n}"), b"free", s, &mut ledgers).unwrap();
        assert!(dalek_verify(view.address_key.as_slice(), b"free", &out.signature));
    }

    // Without an enrolled backup, nothing can lower a capability.
    let root2 = RootId::from_canonical_address("agent-no-backup").unwrap();
    let k2 = UserShareKey::derive(&root2, &ShareSecret::from_prf_output([6; 32])).unwrap();
    let reg2 = k2.register(&root2, &mut rng(12)).unwrap();
    let sig2 = k2.sign_agent_capability(&root2, &cap, &mut rng(13)).unwrap();
    for v in &all {
        v.register_user(&net(), &reg2).unwrap();
        v.grant_agent_capability(&net(), &root2, &cap, &sig2).unwrap();
    }
    let err = vs[0].change_agent_capability(&net(), &root2, &AgentCapabilityChange::Revoke, &sig2).unwrap_err();
    assert_eq!(err.code, ErrorCode::PolicyDenied);
}

#[test]
fn ac35_escrow_recovery_drops_a_rotation_the_retired_share_queued() {
    // Escrow plus a backup (so W's rotations wait the primary delay): a
    // rotation W queues just before escrow completes must not block the
    // holder's handoff rotation.
    let (vs, _) = network(3, 2);
    let all: Vec<&FrostEd25519Provider> = vs.iter().collect();
    let committee: Vec<ParticipantId> = vs.iter().map(|v| v.participant().clone()).collect();
    let reg = prf_key(1).register(&root(), &mut rng(7)).unwrap();
    let escrow = prf_key(1).escrow_deal(&escrow_key(), &root(), &consent(), &committee, 2, &mut rng(8)).unwrap();
    let backup = prf_key(1).backup_deal(&backup_key(), RecoveryFactor::SecondWallet, &ExitAuthority::default(), &root(), &committee, 2, &mut rng(30)).unwrap();
    let view = agreed(
        all.iter()
            .map(|v| v.register_user_with_recovery(&net(), &reg, Some((&escrow.public, &escrow.shares[v.participant()])), Some((&backup.public, &backup.shares[v.participant()]))).unwrap())
            .collect(),
    );
    let request = escrow_key().sign_escrow_request(&view, &mut rng(11)).unwrap();
    for v in &all {
        v.request_escrow_recovery(&net(), &root(), &request, T0).unwrap();
    }
    let ready = T0 + 3 * DAY;
    let stale = prf_key(1).rotation_deal(&prf_key(2), &view, &mut rng(12)).unwrap();
    for v in &all {
        assert!(v.accept_user_deal_at(&net(), &stale.public, &stale.shares[v.participant()], ready - 1).unwrap().pending_rotation.is_some());
    }
    let recovered = agreed(all.iter().map(|v| v.complete_escrow_recovery(&net(), &root(), ready).unwrap()).collect());
    assert_eq!(recovered.pending_rotation, None, "the retired share's rotation is dropped");
    let handoff = escrow_key().rotation_deal(&prf_key(3), &recovered, &mut rng(13)).unwrap();
    for v in &all {
        assert!(v.accept_user_deal_at(&net(), &handoff.public, &handoff.shares[v.participant()], ready).unwrap().pending_rotation.is_some());
    }
}

/// The external high-water mark fencing `path` (kept next to it here; a
/// deployment keeps it on separate storage).
fn mark(path: &std::path::Path) -> std::sync::Arc<dyn oic_one_time_state_ledger::ExternalHighWater> {
    let mut hwm = path.as_os_str().to_owned();
    hwm.push(".hwm");
    std::sync::Arc::new(oic_one_time_state_ledger::FileHighWater::new(hwm))
}

/// A validator whose per-user state is sealed at `dir/<name>.user-state`.
fn stored_provider(name: &str, seed: u64, dir: &std::path::Path, key: [u8; 32]) -> FrostEd25519Provider {
    let path = dir.join(format!("{name}.user-state"));
    provider(name, seed).with_user_state(&path, oic_at_rest::AtRestKey::from_bytes(key), mark(&path)).unwrap()
}

#[test]
fn ac20_per_user_state_survives_a_restart_sealed_at_rest() {
    let dir = tempfile::tempdir().unwrap();
    let at_rest = [0x33; 32];
    let names = ["v1", "v2", "v3"];
    let open_all = || -> Vec<FrostEd25519Provider> { names.iter().enumerate().map(|(i, n)| stored_provider(n, 100 + i as u64, dir.path(), at_rest)).collect() };
    let vs = open_all();
    let dkg = run_dkg(&vs.iter().collect::<Vec<_>>(), &ceremony(&names, 2, 1)).unwrap();
    introduce(&vs.iter().collect::<Vec<_>>());
    let all: Vec<&FrostEd25519Provider> = vs.iter().collect();

    // Every kind of per-user state: an escrow share, then a rotation (addend
    // share and a retired point), an agent cap with one session used, and a
    // pending escrow recovery.
    let reg = prf_key(1).register(&root(), &mut rng(7)).unwrap();
    let escrow = prf_key(1).escrow_deal(&escrow_key(), &root(), &consent(), &committee(&vs), 2, &mut rng(8)).unwrap();
    let enrolled: Vec<UserKeyView> = all.iter().map(|v| v.register_user_with_escrow(&net(), &reg, &escrow.public, &escrow.shares[v.participant()]).unwrap()).collect();
    let rotation = prf_key(1).rotation_deal(&prf_key(2), &enrolled[0], &mut rng(5)).unwrap();
    for v in &all {
        v.accept_user_deal(&net(), &rotation.public, &rotation.shares[v.participant()]).unwrap();
    }
    let cap = AgentCapability { networks: vec![NetworkId::unchecked(DEVNET)], max_sessions: 2 };
    let cap_sig = prf_key(2).sign_agent_capability(&root(), &cap, &mut rng(2)).unwrap();
    for v in &all {
        v.grant_agent_capability(&net(), &root(), &cap, &cap_sig).unwrap();
    }
    let view = vs[0].user_view(&net(), &root()).unwrap();
    let mut ledgers = Ledgers::new();
    sign(&all[..2], Some(&signer(prf_key(2), &view, 1)), "before-restart", b"one", &slot(0), &mut ledgers).unwrap();
    let request = escrow_key().sign_escrow_request(&view, &mut rng(11)).unwrap();
    for v in &all {
        v.request_escrow_recovery(&net(), &root(), &request, T0).unwrap();
    }
    let before: Vec<UserKeyView> = all.iter().map(|v| v.user_view(&net(), &root()).unwrap()).collect();
    drop(all);
    drop(vs);

    // The files are sealed: no root id, user point or escrow point in the clear.
    for n in names {
        let bytes = std::fs::read(dir.path().join(format!("{n}.user-state"))).unwrap();
        assert!(oic_at_rest::is_sealed(&bytes));
        for needle in [root().as_bytes().to_vec(), view.user_point.0.clone(), escrow_key().user_point().to_vec(), root().to_hex().into_bytes()] {
            assert!(!bytes.windows(needle.len()).any(|w| w == needle.as_slice()), "{n} leaks state");
        }
    }

    // Restart: new instances reload the network share (its own sealing) and the per-user state.
    let vs = open_all();
    for v in &vs {
        let sealed = &dkg.sealed_shares.iter().find(|(p, _)| p == v.participant()).unwrap().1;
        v.load_share(&dkg.descriptor, v.participant(), sealed).unwrap();
    }
    let all: Vec<&FrostEd25519Provider> = vs.iter().collect();
    introduce(&all);
    let after: Vec<UserKeyView> = all.iter().map(|v| v.user_view(&net(), &root()).unwrap()).collect();
    assert_eq!(after, before, "the reloaded wallet record is the one sealed before the restart");
    assert_eq!(after[0].escrow.as_ref().unwrap().pending, Some(PendingRecovery { attempt: 0, ready_at: T0 + 3 * DAY }));

    // The addend share survived: the rotated share signs for X_u...
    let user = signer(prf_key(2), &after[0], 2);
    let out = sign(&all[1..], Some(&user), "after-restart", b"two", &slot(1), &mut ledgers).unwrap();
    assert!(dalek_verify(view.address_key.as_slice(), b"two", &out.signature));
    // ...the agent budget kept its used session: this third session is over the cap of two...
    assert_eq!(sign(&all[..2], Some(&user), "over-cap", b"three", &slot(2), &mut ledgers).err().unwrap().code, ErrorCode::BudgetExceeded);
    // ...the retired point stayed retired: rotating back to the first share is refused...
    let back = prf_key(2).rotation_deal(&prf_key(1), &after[0], &mut rng(9)).unwrap();
    assert_eq!(vs[0].accept_user_deal(&net(), &back.public, &back.shares[vs[0].participant()]).unwrap_err().code, ErrorCode::ResourceConflict);
    // ...and the escrow share and its pending recovery survived: completion works after the delay.
    assert_eq!(vs[0].complete_escrow_recovery(&net(), &root(), T0 + 3 * DAY - 1).unwrap_err().code, ErrorCode::PolicyDenied);
    let recovered: Vec<UserKeyView> = all.iter().map(|v| v.complete_escrow_recovery(&net(), &root(), T0 + 3 * DAY).unwrap()).collect();
    assert_eq!(recovered[0].user_point.as_slice(), escrow_key().user_point().as_slice());
    assert_eq!(recovered[0].address_key, view.address_key);

    // A file only opens with its own key and for its own participant, and any changed byte is refused.
    let path = dir.path().join("v1.user-state");
    let wrong_key = provider("v1", 100).with_user_state(&path, oic_at_rest::AtRestKey::from_bytes([0x34; 32]), mark(&path));
    assert_eq!(wrong_key.err().unwrap().code, ErrorCode::RecoveryRequired);
    let other = provider("v2", 101).with_user_state(&path, oic_at_rest::AtRestKey::from_bytes(at_rest), mark(&path));
    assert_eq!(other.err().unwrap().code, ErrorCode::ScopeMismatch);
    let mut bytes = std::fs::read(&path).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    let tampered = dir.path().join("tampered");
    std::fs::write(&tampered, &bytes).unwrap();
    assert_eq!(provider("v1", 100).with_user_state(&tampered, oic_at_rest::AtRestKey::from_bytes(at_rest), mark(&tampered)).err().unwrap().code, ErrorCode::RecoveryRequired);
    // The refused opens changed nothing for the running instance.
    assert_eq!(vs[0].user_view(&net(), &root()).unwrap(), recovered[0]);
}

#[test]
fn ac26_committee_change_reshares_into_sealed_state_that_survives_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let at_rest = [0x44; 32];
    let names = ["v1", "v2", "v3"];
    let vs: Vec<FrostEd25519Provider> = names.iter().enumerate().map(|(i, n)| stored_provider(n, 100 + i as u64, dir.path(), at_rest)).collect();
    let dkg = run_dkg(&vs.iter().collect::<Vec<_>>(), &ceremony(&names, 2, 1)).unwrap();
    let all: Vec<&FrostEd25519Provider> = vs.iter().collect();
    introduce(&all);
    let view = enroll(&all, &prf_key(1));
    let rotation = prf_key(1).rotation_deal(&prf_key(2), &view, &mut rng(5)).unwrap();
    for v in &all {
        v.accept_user_deal(&net(), &rotation.public, &rotation.shares[v.participant()]).unwrap();
    }
    // v1 and v2 deal to {v2, v3, n1} (2-of-3); v1 leaves and erases.
    let n1 = stored_provider("n1", 500, dir.path(), at_rest);
    let old_pkp = vs[0].network_public_package(&net()).unwrap();
    let dealers = [pid("v1"), pid("v2")];
    let new_committee = [pid("v2"), pid("v3"), pid("n1")];
    let deals: Vec<ReshareDeal> = vs[..2].iter().map(|v| v.reshare_deal(&net(), &dealers, &new_committee, 2).unwrap()).collect();
    let new_ceremony = ceremony(&["v2", "v3", "n1"], 2, 2);
    let (descriptor, n1_sealed) = n1.reshare_receive(&new_ceremony, &dkg.descriptor, &old_pkp, &deals).unwrap();
    for v in &vs[1..] {
        v.reshare_receive(&new_ceremony, &dkg.descriptor, &old_pkp, &deals).unwrap();
    }
    vs[0].erase_key(&net()).unwrap();
    let reshared = n1.user_view(&net(), &root()).unwrap();
    drop(n1);

    // The departed validator's sealed file no longer holds the user.
    let v1_again = stored_provider("v1", 100, dir.path(), at_rest);
    assert_eq!(v1_again.user_view(&net(), &root()).unwrap_err().code, ErrorCode::NotFound);

    // The new member restarts and still holds its reshared addend share.
    let n1 = stored_provider("n1", 500, dir.path(), at_rest);
    n1.load_share(&descriptor, n1.participant(), &n1_sealed).unwrap();
    assert_eq!(n1.user_view(&net(), &root()).unwrap(), reshared);
    let signers: Vec<&FrostEd25519Provider> = vec![&vs[2], &n1];
    introduce(&signers);
    let user = signer(prf_key(2), &reshared, 3);
    let out = sign(&signers, Some(&user), "after-reshare-restart", b"m", &slot(0), &mut Ledgers::new()).unwrap();
    assert!(dalek_verify(view.address_key.as_slice(), b"m", &out.signature));
}

/// AC20 (validator side, per-user state): restoring an older sealed copy of
/// the per-user state, or deleting it, is refused at the next open, so a
/// retired user share and a spent agent session cannot come back.
#[test]
fn ac20_restored_older_user_state_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let at_rest = [0x55; 32];
    let names = ["v1", "v2", "v3"];
    let vs: Vec<FrostEd25519Provider> = names.iter().enumerate().map(|(i, n)| stored_provider(n, 100 + i as u64, dir.path(), at_rest)).collect();
    run_dkg(&vs.iter().collect::<Vec<_>>(), &ceremony(&names, 2, 1)).unwrap();
    let all: Vec<&FrostEd25519Provider> = vs.iter().collect();
    introduce(&all);
    let view = enroll(&all, &prf_key(1));
    let path = dir.path().join("v1.user-state");
    let snapshot = std::fs::read(&path).unwrap();
    // The user rotates away from share 1: share 1's point is now retired.
    let rotation = prf_key(1).rotation_deal(&prf_key(2), &view, &mut rng(5)).unwrap();
    for v in &all {
        v.accept_user_deal(&net(), &rotation.public, &rotation.shares[v.participant()]).unwrap();
    }
    drop(all);
    drop(vs);

    // Restoring the pre-rotation copy is refused: it would revive share 1.
    std::fs::write(&path, &snapshot).unwrap();
    let restored = provider("v1", 100).with_user_state(&path, oic_at_rest::AtRestKey::from_bytes(at_rest), mark(&path));
    let err = restored.err().unwrap();
    assert_eq!(err.code, ErrorCode::RecoveryRequired);
    assert!(err.detail.contains("restored from an older copy"), "{}", err.detail);
    // Deleting the file is refused too.
    std::fs::remove_file(&path).unwrap();
    assert_eq!(provider("v1", 100).with_user_state(&path, oic_at_rest::AtRestKey::from_bytes(at_rest), mark(&path)).err().unwrap().code, ErrorCode::RecoveryRequired);
    // The current copy still opens.
    let v2 = stored_provider("v2", 101, dir.path(), at_rest);
    assert_ne!(v2.user_view(&net(), &root()).unwrap().user_point, view.user_point);
}

/// AC20 for the recovery state: an enrolled backup with a pending backup
/// recovery, a primary rotation held for its delay (with its dealt share)
/// and a revoked agent all come back from the sealed per-user state after a
/// restart, and each still acts as before.
#[test]
fn ac20_backup_pending_rotation_and_revoked_agent_survive_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let at_rest = [0x66; 32];
    let names = ["v1", "v2", "v3"];
    let open_all = || -> Vec<FrostEd25519Provider> { names.iter().enumerate().map(|(i, n)| stored_provider(n, 100 + i as u64, dir.path(), at_rest)).collect() };
    let vs = open_all();
    let dkg = run_dkg(&vs.iter().collect::<Vec<_>>(), &ceremony(&names, 2, 1)).unwrap();
    let all: Vec<&FrostEd25519Provider> = vs.iter().collect();
    introduce(&all);

    // A backup under the default exit authority (24 h primary, 7 d backup),
    // an agent capability the backup revokes, a pending backup recovery and
    // a primary rotation held for the primary delay.
    let (view, _) = enroll_with_backup(&all, &prf_key(1), ExitAuthority::default(), 2);
    let cap = AgentCapability { networks: vec![NetworkId::unchecked(DEVNET)], max_sessions: 2 };
    let cap_sig = prf_key(1).sign_agent_capability(&root(), &cap, &mut rng(1)).unwrap();
    for v in &all {
        v.grant_agent_capability(&net(), &root(), &cap, &cap_sig).unwrap();
    }
    let granted = vs[0].user_view(&net(), &root()).unwrap();
    let revoke = backup_key().sign_agent_change(&granted, &AgentCapabilityChange::Revoke, &mut rng(2)).unwrap();
    for v in &all {
        v.change_agent_capability(&net(), &root(), &AgentCapabilityChange::Revoke, &revoke).unwrap();
    }
    let request = backup_key().sign_backup_request(&view, &mut rng(3)).unwrap();
    for v in &all {
        v.request_backup_recovery(&net(), &root(), &request, T0).unwrap();
    }
    let rotation = prf_key(1).rotation_deal(&prf_key(2), &view, &mut rng(4)).unwrap();
    for v in &all {
        v.accept_user_deal_at(&net(), &rotation.public, &rotation.shares[v.participant()], T0).unwrap();
    }
    let before = agreed(all.iter().map(|v| v.user_view(&net(), &root()).unwrap()).collect());
    assert_eq!(before.backup.as_ref().unwrap().pending, Some(PendingRecovery { attempt: 0, ready_at: T0 + WEEK }));
    assert_eq!(before.pending_rotation, Some(PendingRotationView { new_user_point: Bytes(prf_key(2).user_point().to_vec()), ready_at: T0 + DAY }));
    assert_eq!(before.agent, Some(AgentView { capability: cap.clone(), revoked: true }));
    drop(all);
    drop(vs);

    // The files are sealed: neither the backup point nor the pending rotation's new point is in the clear.
    for n in names {
        let bytes = std::fs::read(dir.path().join(format!("{n}.user-state"))).unwrap();
        assert!(oic_at_rest::is_sealed(&bytes));
        for needle in [backup_key().user_point().to_vec(), prf_key(2).user_point().to_vec(), root().as_bytes().to_vec()] {
            assert!(!bytes.windows(needle.len()).any(|w| w == needle.as_slice()), "{n} leaks state");
        }
    }

    // Restart.
    let vs = open_all();
    for v in &vs {
        let sealed = &dkg.sealed_shares.iter().find(|(p, _)| p == v.participant()).unwrap().1;
        v.load_share(&dkg.descriptor, v.participant(), sealed).unwrap();
    }
    let all: Vec<&FrostEd25519Provider> = vs.iter().collect();
    introduce(&all);
    let after: Vec<UserKeyView> = all.iter().map(|v| v.user_view(&net(), &root()).unwrap()).collect();
    assert!(after.iter().all(|a| *a == before), "the reloaded wallet record is the one sealed before the restart");

    // The held rotation and its dealt share survived: it waits for the
    // primary delay, then completes and moves the user point.
    assert_eq!(vs[0].complete_user_rotation(&net(), &root(), T0 + DAY - 1).unwrap_err().code, ErrorCode::PolicyDenied);
    let rotated = agreed(all.iter().map(|v| v.complete_user_rotation(&net(), &root(), T0 + DAY).unwrap()).collect());
    assert_eq!(rotated.user_point.as_slice(), prf_key(2).user_point().as_slice());
    assert_eq!(rotated.pending_rotation, None);
    // The revocation survived: the share the agent rotated to still cannot sign...
    let mut ledgers = Ledgers::new();
    let agent = signer(prf_key(2), &rotated, 5);
    assert_eq!(sign(&all[..2], Some(&agent), "revoked", b"m", &slot(0), &mut ledgers).err().unwrap().code, ErrorCode::PolicyDenied);
    // ...but keeps its veto over the pending backup recovery, as W's share.
    assert!(holds(&rotated, user_participant_id(&root()).as_str(), KeyPower::CancelRecovery));
    // The sealed backup share and its pending request survived: after the
    // backup delay the mask opens it and the backup signs for the same address.
    let mask = backup_key().backup_unseal_mask(&view).unwrap();
    assert_eq!(vs[0].complete_backup_recovery(&net(), &root(), &mask, T0 + WEEK - 1).unwrap_err().code, ErrorCode::PolicyDenied);
    let recovered = agreed(all.iter().map(|v| v.complete_backup_recovery(&net(), &root(), &mask, T0 + WEEK).unwrap()).collect());
    assert_eq!(recovered.user_point.as_slice(), backup_key().user_point().as_slice());
    assert_eq!((recovered.backup.clone(), recovered.agent.clone()), (None, None));
    let restored = signer(backup_key(), &recovered, 7);
    let out = sign(&all[1..], Some(&restored), "restored", b"recovered", &slot(1), &mut ledgers).unwrap();
    assert!(dalek_verify(view.address_key.as_slice(), b"recovered", &out.signature));
}

/// How to: check that recovery mutations that create or replace a
/// validator-held per-user secret wait while a refresh of the key can still
/// install. A refresh round 1 refuses a backup enrollment; under the freeze
/// a staged refresh share holds (`hold_refresh_freeze`), completing a backup
/// recovery or a held rotation is refused with `ResourceConflict` and the
/// user state is unchanged. A refresh would not re-deal those shares.
#[test]
fn a33_backup_and_held_rotation_wait_for_a_refresh() {
    let (vs, _) = network(3, 2);
    let all: Vec<&FrostEd25519Provider> = vs.iter().collect();
    // Backup enrollment during refresh round 1.
    let c = ceremony(&["v1", "v2", "v3"], 2, 2);
    vs[0].refresh_part1(&c).unwrap();
    let committee: Vec<ParticipantId> = all.iter().map(|v| v.participant().clone()).collect();
    let deal = prf_key(1).backup_deal(&backup_key(), RecoveryFactor::SecondWallet, &ExitAuthority::default(), &root(), &committee, 2, &mut rng(30)).unwrap();
    let reg = prf_key(1).register(&root(), &mut rng(7)).unwrap();
    let err = vs[0].register_user_with_recovery(&net(), &reg, None, Some((&deal.public, &deal.shares[vs[0].participant()]))).unwrap_err();
    assert_eq!(err.code, ErrorCode::ResourceConflict);
    vs[0].dkg_abort(&net());

    // A backup recovery and a held rotation, both ready to complete.
    let (view, _) = enroll_with_backup(&all, &prf_key(1), ExitAuthority::default(), 2);
    let request = backup_key().sign_backup_request(&view, &mut rng(11)).unwrap();
    vs[0].request_backup_recovery(&net(), &root(), &request, T0).unwrap();
    let mask = backup_key().backup_unseal_mask(&view).unwrap();
    let rotation = prf_key(1).rotation_deal(&prf_key(2), &view, &mut rng(1)).unwrap();
    vs[1].accept_user_deal_at(&net(), &rotation.public, &rotation.shares[vs[1].participant()], T0).unwrap();

    for v in &all[..2] {
        v.hold_refresh_freeze(&net(), Epoch(2));
    }
    let before = vs[0].user_view(&net(), &root()).unwrap();
    assert_eq!(vs[0].complete_backup_recovery(&net(), &root(), &mask, T0 + WEEK).unwrap_err().code, ErrorCode::ResourceConflict);
    assert_eq!(vs[0].user_view(&net(), &root()).unwrap(), before);
    assert_eq!(vs[1].complete_user_rotation(&net(), &root(), T0 + DAY).unwrap_err().code, ErrorCode::ResourceConflict);
    // Once the freeze lifts, both complete.
    vs[0].dkg_abort(&net());
    vs[1].dkg_abort(&net());
    vs[0].complete_backup_recovery(&net(), &root(), &mask, T0 + WEEK).unwrap();
    vs[1].complete_user_rotation(&net(), &root(), T0 + DAY).unwrap();
}

// ---------------------------------------------------------------------------
// Sealed deal delivery (SW/seal/v1). Not audited; never use with real funds.
// ---------------------------------------------------------------------------

/// Independent opening of a sealed share with validator `v{i}`'s identity
/// seed (`[100 + i - 1; 32]` from [`network`]): `v` is the clamped
/// SHA-512 expansion of the seed, `S = v*E`,
/// `key = SHA-256(lp("SW/seal/v1", "ed25519", E, V, S, context))`,
/// ChaCha20-Poly1305 with a zero nonce and the context as AAD.
fn open_independently(seed: u8, recipient: &str, root: &RootId, kind: &str, commitment: &Bytes, sealed: &[u8]) -> Option<[u8; 32]> {
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    let h = Sha512::digest([seed; 32]);
    let mut v: [u8; 32] = h[..32].try_into().unwrap();
    v[0] &= 248;
    v[31] &= 127;
    v[31] |= 64;
    let v = Scalar::from_bytes_mod_order(v);
    let identity = EdwardsPoint::mul_base(&v).compress().to_bytes();
    let shared = (point(&sealed[..32]) * v).compress().to_bytes();
    let context = lp(&[recipient.as_bytes(), root.as_bytes(), kind.as_bytes(), commitment.as_slice()]);
    let key = Sha256::digest(lp(&[b"SW/seal/v1", b"ed25519", &sealed[..32], &identity, &shared, &context]));
    let cipher = chacha20poly1305::ChaCha20Poly1305::new_from_slice(&key).unwrap();
    let plain = cipher.decrypt(&[0u8; 12].into(), Payload { msg: &sealed[32..], aad: &context }).ok()?;
    plain.try_into().ok()
}

/// A rotation and a backup + escrow enrollment delivered only as sealed
/// deals complete, and the rotated and recovered shares sign for the same
/// `X_u` (not audited; never use with real funds).
///
/// Verify: `cargo test -p oic-crypto-provider-frost-ed25519 --test user_share sealed`
#[test]
fn sealed_deals_enroll_rotate_and_recover_for_the_same_address() {
    let (vs, _) = network(3, 2);
    let all: Vec<&FrostEd25519Provider> = vs.iter().collect();
    let ids = identities(&all);
    let exit = ExitAuthority { primary_delay_seconds: 0, backup_delay_seconds: WEEK };
    let backup = prf_key(1).backup_deal(&backup_key(), RecoveryFactor::SecondWallet, &exit, &root(), &committee(&vs), 2, &mut rng(30)).unwrap();
    let escrow = prf_key(1).escrow_deal(&escrow_key(), &root(), &consent(), &committee(&vs), 2, &mut rng(31)).unwrap();
    let sealed_backup = backup.seal(&ids, &mut rng(32)).unwrap();
    let sealed_escrow = escrow.seal(&ids, &mut rng(33)).unwrap();
    // Each sealed share is 80 bytes and opens, independently of the code
    // under test, to exactly the dealt share, under its own kind only.
    for (i, v) in vs.iter().enumerate() {
        let p = v.participant().as_str();
        let b = &sealed_backup.sealed_shares[v.participant()];
        assert_eq!(b.as_slice().len(), 80);
        assert_eq!(open_independently(100 + i as u8, p, &root(), "backup", &backup.public.commitment, b.as_slice()), Some(*backup.shares[v.participant()]));
        assert_eq!(open_independently(100 + i as u8, p, &root(), "escrow", &backup.public.commitment, b.as_slice()), None);
        let e = &sealed_escrow.sealed_shares[v.participant()];
        assert_eq!(open_independently(100 + i as u8, p, &root(), "escrow", &escrow.public.commitment, e.as_slice()), Some(*escrow.shares[v.participant()]));
    }
    let reg = prf_key(1).register(&root(), &mut rng(7)).unwrap();
    let view = agreed(all.iter().map(|v| v.register_user_with_sealed_recovery(&net(), &reg, Some(&sealed_escrow), Some(&sealed_backup)).unwrap()).collect());
    assert!(view.backup.is_some() && view.escrow.is_some());
    let mut ledgers = Ledgers::new();
    let out = sign(&all[..2], Some(&signer(prf_key(1), &view, 1)), "enrolled", b"enrolled", &slot(0), &mut ledgers).unwrap();
    assert!(dalek_verify(view.address_key.as_slice(), b"enrolled", &out.signature));

    // Rotation delivered sealed: the new share signs for the same X_u.
    let rotation = prf_key(1).rotation_deal(&prf_key(2), &view, &mut rng(34)).unwrap().seal(&ids, &mut rng(35)).unwrap();
    let rotated = agreed(all.iter().map(|v| v.accept_sealed_user_deal_at(&net(), &rotation, T0).unwrap()).collect());
    assert_eq!((rotated.address_key.clone(), rotated.user_point.as_slice()), (view.address_key.clone(), prf_key(2).user_point().as_slice()));
    let out = sign(&all[1..], Some(&signer(prf_key(2), &rotated, 2)), "rotated", b"rotated", &slot(1), &mut ledgers).unwrap();
    assert!(dalek_verify(view.address_key.as_slice(), b"rotated", &out.signature));

    // The backup dealt sealed at enrollment recovers, and signs for the same X_u.
    let request = backup_key().sign_backup_request(&rotated, &mut rng(36)).unwrap();
    for v in &all {
        v.request_backup_recovery(&net(), &root(), &request, T0).unwrap();
    }
    let mask = backup_key().backup_unseal_mask(&rotated).unwrap();
    let recovered = agreed(all.iter().map(|v| v.complete_backup_recovery(&net(), &root(), &mask, T0 + WEEK).unwrap()).collect());
    let out = sign(&all[..2], Some(&signer(backup_key(), &recovered, 3)), "recovered", b"recovered", &slot(2), &mut ledgers).unwrap();
    assert!(dalek_verify(view.address_key.as_slice(), b"recovered", &out.signature));
}

/// How a host lets a user replace the approval passkey (not audited; never
/// use with real funds): the current share signs the new passkey's SEC1 key
/// with `sign_approval_passkey`, and the host checks it with
/// `verify_approval_passkey` against the validators' current view. The
/// signature binds the passkey, the root id and the current user point, so
/// it does not carry over to another passkey, and a share that was rotated
/// away cannot sign for the new view.
///
/// Verify: `cargo test -p oic-crypto-provider-frost-ed25519 --test user_share approval_passkey`
#[test]
fn approval_passkey_binding_is_signed_by_the_current_share_only() {
    let (vs, _) = network(3, 2);
    let all: Vec<&FrostEd25519Provider> = vs.iter().collect();
    let view = enroll(&all, &prf_key(1));
    let (new_passkey, other_passkey) = ([2u8; 33], [3u8; 33]);
    let signed = prf_key(1).sign_approval_passkey(&view, &new_passkey, &mut rng(40)).unwrap();
    verify_approval_passkey(&view, &new_passkey, signed.as_slice()).unwrap();
    let refused = |v: &UserKeyView, passkey: &[u8], sig: &Bytes| assert_eq!(verify_approval_passkey(v, passkey, sig.as_slice()).unwrap_err().code, ErrorCode::InvalidSignature);
    refused(&view, &other_passkey, &signed);
    refused(&view, &new_passkey, &prf_key(2).sign_approval_passkey(&view, &new_passkey, &mut rng(41)).unwrap());

    // After a rotation the old share's binding no longer checks; the new one does.
    let deal = prf_key(1).rotation_deal(&prf_key(2), &view, &mut rng(42)).unwrap().seal(&identities(&all), &mut rng(43)).unwrap();
    let rotated = agreed(all.iter().map(|v| v.accept_sealed_user_deal_at(&net(), &deal, T0).unwrap()).collect());
    refused(&rotated, &new_passkey, &signed);
    refused(&rotated, &new_passkey, &prf_key(1).sign_approval_passkey(&rotated, &new_passkey, &mut rng(44)).unwrap());
    let by_new = prf_key(2).sign_approval_passkey(&rotated, &new_passkey, &mut rng(45)).unwrap();
    verify_approval_passkey(&rotated, &new_passkey, by_new.as_slice()).unwrap();
}

/// How a host applying one sealed deal to several validators avoids a split
/// (not audited; never use with real funds): `check_sealed_user_deal` on
/// every validator first. A deal whose share is good for v1 but tampered for
/// v2 passes v1's check, fails v2's, and changes no validator; the corrected
/// deal then applies everywhere.
///
/// Verify: `cargo test -p oic-crypto-provider-frost-ed25519 --test user_share sealed`
#[test]
fn a_sealed_deal_bad_for_one_validator_is_refused_by_the_check_before_any_commits() {
    let (vs, _) = network(3, 2);
    let all: Vec<&FrostEd25519Provider> = vs.iter().collect();
    let ids = identities(&all);
    let view = enroll(&all, &prf_key(1));
    let deal = prf_key(1).rotation_deal(&prf_key(2), &view, &mut rng(5)).unwrap().seal(&ids, &mut rng(6)).unwrap();
    let mut bad = deal.clone();
    bad.sealed_shares.get_mut(vs[1].participant()).unwrap().0[40] ^= 1;
    vs[0].check_sealed_user_deal(&net(), &bad).unwrap();
    assert_eq!(vs[1].check_sealed_user_deal(&net(), &bad).unwrap_err().code, ErrorCode::InvalidSignature);
    for v in &all {
        assert_eq!(v.user_view(&net(), &root()).unwrap(), view, "a check changes no validator");
    }
    for v in &all {
        v.check_sealed_user_deal(&net(), &deal).unwrap();
    }
    let rotated = agreed(all.iter().map(|v| v.accept_sealed_user_deal_at(&net(), &deal, T0).unwrap()).collect());
    assert_eq!(rotated.user_point.as_slice(), prf_key(2).user_point().as_slice());
    // After the rotation the old deal no longer checks anywhere.
    assert!(vs[0].check_sealed_user_deal(&net(), &deal).is_err());
}

/// How a host registers one user with sealed recovery deals on several
/// validators without a split (not audited; never use with real funds):
/// `check_user_registration_with_sealed_recovery` on every validator first.
/// A backup share tampered for v2 fails v2's check before any validator
/// registers. A validator that already registered the root passes again only
/// for the same enrollment; a regenerated backup deal (same factor, new
/// commitment) or escrow deal is refused there.
///
/// Verify: `cargo test -p oic-crypto-provider-frost-ed25519 --test user_share sealed`
#[test]
fn a_sealed_enrollment_is_checked_on_every_validator_and_resumed_only_unchanged() {
    let (vs, _) = network(3, 2);
    let all: Vec<&FrostEd25519Provider> = vs.iter().collect();
    let ids = identities(&all);
    let exit = ExitAuthority { primary_delay_seconds: 0, backup_delay_seconds: WEEK };
    let deal = |seed| prf_key(1).backup_deal(&backup_key(), RecoveryFactor::SecondWallet, &exit, &root(), &committee(&vs), 2, &mut rng(seed)).unwrap().seal(&ids, &mut rng(seed + 1)).unwrap();
    let backup = deal(50);
    let escrow = prf_key(1).escrow_deal(&escrow_key(), &root(), &consent(), &committee(&vs), 2, &mut rng(52)).unwrap().seal(&ids, &mut rng(53)).unwrap();
    let reg = prf_key(1).register(&root(), &mut rng(54)).unwrap();
    let check = |v: &FrostEd25519Provider, e, b| v.check_user_registration_with_sealed_recovery(&net(), &reg, e, b);

    let mut bad = backup.clone();
    bad.sealed_shares.get_mut(vs[1].participant()).unwrap().0[40] ^= 1;
    check(&vs[0], None, Some(&bad)).unwrap();
    assert_eq!(check(&vs[1], None, Some(&bad)).unwrap_err().code, ErrorCode::InvalidSignature);
    assert!(all.iter().all(|v| v.user_view(&net(), &root()).is_err()), "a check registers nobody");

    // v0 registered before an interruption; the same body resumes there.
    let first = vs[0].register_user_with_sealed_recovery(&net(), &reg, Some(&escrow), Some(&backup)).unwrap();
    assert_eq!(check(&vs[0], Some(&escrow), Some(&backup)).unwrap(), first);
    // Regenerated deals (same backup factor and escrow holder) are refused on v0.
    let conflict = |e, b| assert_eq!(check(&vs[0], e, b).unwrap_err().code, ErrorCode::ResourceConflict);
    let other_escrow = prf_key(1).escrow_deal(&escrow_key(), &root(), &consent(), &committee(&vs), 2, &mut rng(55)).unwrap().seal(&ids, &mut rng(56)).unwrap();
    let other_backup = deal(57);
    conflict(Some(&escrow), Some(&other_backup));
    conflict(Some(&other_escrow), Some(&backup));
    conflict(None, None);
    let rest: Vec<_> = all[1..].iter().map(|v| v.register_user_with_sealed_recovery(&net(), &reg, Some(&escrow), Some(&backup)).unwrap()).collect();
    assert!(rest.iter().all(|v| *v == first));
}

/// A sealed share opens only for its validator, root id and deal kind, and
/// not after any byte of its ciphertext changes; a small-order identity key
/// is refused at seal time (not audited; never use with real funds).
///
/// Verify: `cargo test -p oic-crypto-provider-frost-ed25519 --test user_share sealed`
#[test]
fn a_sealed_share_is_refused_for_another_validator_root_kind_or_byte() {
    let (vs, _) = network(3, 2);
    let all: Vec<&FrostEd25519Provider> = vs.iter().collect();
    let ids = identities(&all);
    let view = enroll(&all, &prf_key(1));
    let deal = prf_key(1).rotation_deal(&prf_key(2), &view, &mut rng(5)).unwrap().seal(&ids, &mut rng(6)).unwrap();
    let (v1, v2) = (vs[0].participant(), vs[1].participant());
    let refused = |d: &SealedUserDeal| vs[0].accept_sealed_user_deal_at(&net(), d, T0).unwrap_err();
    let sealed_refusal = |e: OicError| assert!(e.code == ErrorCode::InvalidSignature && e.detail.contains("sealed share"), "{e:?}");

    // v2's sealed share handed to v1.
    let mut other = deal.clone();
    other.sealed_shares.insert(v1.clone(), deal.sealed_shares[v2].clone());
    sealed_refusal(refused(&other));
    // One flipped ciphertext byte, then one flipped tag byte.
    for at in [40, 79] {
        let mut flipped = deal.clone();
        flipped.sealed_shares.get_mut(v1).unwrap().0[at] ^= 1;
        sealed_refusal(refused(&flipped));
    }
    // The same commitment relabelled as another kind.
    let mut relabelled = deal.clone();
    relabelled.public.kind = UserDealKind::NetworkDelegation;
    sealed_refusal(refused(&relabelled));
    // A small-order ephemeral point, and no share for v1 at all.
    let mut small = deal.clone();
    small.sealed_shares.get_mut(v1).unwrap().0[..32].copy_from_slice(curve25519_dalek::constants::EIGHT_TORSION[1].compress().as_bytes());
    assert_eq!(refused(&small).code, ErrorCode::InvalidRequest);
    let mut missing = deal.clone();
    missing.sealed_shares.remove(v1);
    assert_eq!(refused(&missing).code, ErrorCode::InvalidRequest);
    assert_eq!(vs[0].user_view(&net(), &root()).unwrap(), view, "no refusal changed the user");

    // Replayed under another root: a valid deal for a second user carrying
    // the first user's sealed shares.
    let root2 = RootId::from_canonical_address("0x2222222222222222222222222222222222222222").unwrap();
    let key2 = UserShareKey::derive(&root2, &ShareSecret::from_prf_output([1; 32])).unwrap();
    let reg2 = key2.register(&root2, &mut rng(8)).unwrap();
    let view2 = agreed(all.iter().map(|v| v.register_user(&net(), &reg2).unwrap()).collect());
    let mut replayed = key2.rotation_deal(&UserShareKey::derive(&root2, &ShareSecret::from_prf_output([2; 32])).unwrap(), &view2, &mut rng(9)).unwrap().seal(&ids, &mut rng(10)).unwrap();
    replayed.public.commitment = deal.public.commitment.clone();
    replayed.sealed_shares = deal.sealed_shares.clone();
    sealed_refusal(refused(&replayed));

    // Seal time: a missing identity and a small-order identity key are refused.
    let plain = prf_key(1).rotation_deal(&prf_key(2), &view, &mut rng(11)).unwrap();
    let mut partial = ids.clone();
    partial.remove(v2);
    assert_eq!(plain.seal(&partial, &mut rng(12)).unwrap_err().code, ErrorCode::InvalidRequest);
    for bad in [curve25519_dalek::constants::EIGHT_TORSION[1].compress().to_bytes(), [0u8; 32], {
        let mut identity = [0u8; 32];
        identity[0] = 1;
        identity
    }] {
        let mut wrong = ids.clone();
        wrong.insert(v2.clone(), bad);
        assert_eq!(plain.seal(&wrong, &mut rng(13)).unwrap_err().code, ErrorCode::InvalidRequest);
    }

    // The untouched sealed deal is accepted by every validator.
    let rotated = agreed(all.iter().map(|v| v.accept_sealed_user_deal_at(&net(), &deal, T0).unwrap()).collect());
    assert_eq!(rotated.user_point.as_slice(), prf_key(2).user_point().as_slice());
}

/// A held primary rotation is cancelled only by the current user share and
/// only for the rotation its signature names; after a cancel, completion
/// refuses (not audited; never use with real funds).
///
/// Verify: `cargo test -p oic-crypto-provider-frost-ed25519 --test user_share rotation_cancel`
#[test]
fn rotation_cancel_drops_the_held_rotation_for_the_current_share_only() {
    let (vs, _) = network(3, 2);
    let all: Vec<&FrostEd25519Provider> = vs.iter().collect();
    let exit = ExitAuthority { primary_delay_seconds: DAY, backup_delay_seconds: WEEK };
    let (view, _) = enroll_with_backup(&all, &prf_key(1), exit, 2);
    let hold = |view: &UserKeyView, seed: u64, now: u64| {
        let deal = prf_key(1).rotation_deal(&prf_key(2), view, &mut rng(seed)).unwrap();
        agreed(all.iter().map(|v| v.accept_user_deal_at(&net(), &deal.public, &deal.shares[v.participant()], now).unwrap()).collect())
    };
    let held = hold(&view, 50, T0);
    let new_point = Bytes(prf_key(2).user_point().to_vec());
    assert_eq!(held.pending_rotation, Some(PendingRotationView { new_user_point: new_point.clone(), ready_at: T0 + DAY }));

    // Independent statement: lp(context, curve, root, network key, A_u, new A_u, u64be(ready_at)).
    let earlier = prf_key(1).sign_rotation_cancel(&held, &mut rng(51)).unwrap();
    let statement = lp(&[b"SW/rotation-cancel/v1", b"ed25519", root().as_bytes(), NET.as_bytes(), held.user_point.as_slice(), new_point.as_slice(), &(T0 + DAY).to_be_bytes()]);
    assert!(dalek_verify(held.user_point.as_slice(), &statement, &SignatureBytes { scheme: SchemeId::Ed25519Pure, bytes: earlier.clone() }));

    // The share the rotation moves to cannot cancel it.
    let by_new = prf_key(2).sign_rotation_cancel(&held, &mut rng(52)).unwrap();
    assert_eq!(vs[0].cancel_user_rotation(&net(), &root(), &by_new).unwrap_err().code, ErrorCode::InvalidSignature);
    // The current share cancels on every validator; completion then refuses.
    let cancel = prf_key(1).sign_rotation_cancel(&held, &mut rng(53)).unwrap();
    let cancelled = agreed(all.iter().map(|v| v.cancel_user_rotation(&net(), &root(), &cancel).unwrap()).collect());
    assert_eq!((cancelled.pending_rotation.clone(), cancelled.user_point.clone()), (None, view.user_point.clone()));
    assert_eq!(vs[0].complete_user_rotation(&net(), &root(), T0 + DAY).unwrap_err().code, ErrorCode::NotFound);
    assert_eq!(vs[0].cancel_user_rotation(&net(), &root(), &cancel).unwrap_err().code, ErrorCode::NotFound);

    // A later rotation to the same point, held from another time, is not
    // cancelled by the signature over the earlier one, and still completes.
    let later = hold(&cancelled, 54, T0 + 10);
    assert_eq!(later.pending_rotation.as_ref().map(|p| p.ready_at), Some(T0 + 10 + DAY));
    assert_eq!(vs[0].cancel_user_rotation(&net(), &root(), &earlier).unwrap_err().code, ErrorCode::InvalidSignature);
    let done = agreed(all.iter().map(|v| v.complete_user_rotation(&net(), &root(), T0 + 10 + DAY).unwrap()).collect());
    assert_eq!(done.user_point, new_point);
}
