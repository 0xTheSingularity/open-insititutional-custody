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
use oic_crypto_provider::*;
use oic_crypto_provider_frost_ed25519::user_share::*;
use oic_crypto_provider_frost_ed25519::*;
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

fn signer(key: UserShareKey, view: &UserKeyView, seed: u64) -> FrostEd25519UserSigner {
    FrostEd25519UserSigner::new(key, view.clone(), Box::new(rng(seed))).unwrap()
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

    for cheater in [1usize, 3] {
        let mut shares = honest.clone();
        shares[cheater].1 = tweak(&shares[cheater].1);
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

#[test]
fn registration_refuses_rogue_points_and_foreign_proofs() {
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
    // Garbage proof, identity point.
    let garbage = UserRegistration { proof: Bytes(vec![0; 64]), ..honest.clone() };
    assert!(v.register_user(&net(), &garbage).is_err());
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
    const ALPHABET: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let mut digits: Vec<u8> = Vec::new();
    for &byte in pk {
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
    let zeros = pk.iter().take_while(|b| **b == 0).count();
    std::iter::repeat_n(b'1', zeros).chain(digits.iter().rev().map(|d| ALPHABET[*d as usize])).map(char::from).collect()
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
    let sec1 = passkey.verifying_key().to_encoded_point(true).as_bytes().to_vec();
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
fn escrow_recovery_is_refused_for_users_who_did_not_opt_in() {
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
fn escrow_recovery_waits_for_the_delay_and_the_user_can_cancel() {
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
