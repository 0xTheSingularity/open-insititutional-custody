//! Super wallet user share over cggmp24 threshold ECDSA, on a 2-of-3
//! network key: user plus exactly t validators sign for
//! `X_u = A_u + X_net + tau_u*G`; neither side signs alone; registration
//! needs a proof of knowledge; nonce and operation rules hold on each side.
//! Not audited; never use with real funds.
//!
//! Run: `cargo test -p oic-crypto-provider-cggmp24-secp256k1 --test user_share`.
//! Expected keys are recomputed with `sha2` and `k256`, and every signature
//! is checked with `k256`, not with the code under test. The acceptance
//! tests on 5-of-7 and 5-of-9 committees are in `tests/user_share_ac.rs`.

mod common;

use common::*;
use k256::ecdsa::signature::hazmat::PrehashSigner;
use k256::elliptic_curve::sec1::ToEncodedPoint;
use k256::{ProjectivePoint, Scalar};
use oic_crypto_provider::*;
use oic_crypto_provider_cggmp24_secp256k1::user_share::*;
use oic_domain_types::*;
use oic_one_time_state_ledger::InMemoryLedger;
use sha2::{Digest, Sha256};
use std::sync::OnceLock;

const NET: &str = "net-evm";
const DEVNET: &str = "evm-devsim";

struct Fx {
    net: Net,
    view: UserKeyView,
    user: Cggmp24UserSigner,
}

/// One 2-of-3 EVM network key and one enrolled user with per-user aux info, per test binary.
fn fx() -> &'static Fx {
    static FX: OnceLock<Fx> = OnceLock::new();
    FX.get_or_init(|| {
        let net = Net::new(EVM, NET, &names("v", 3), 2, validator_primes(), 100);
        let view = enroll(&net.refs(), &net.key_id, &share_key(EVM, 1));
        let user = user_with_aux(&net.refs(), share_key(EVM, 1), &view, 1, validator_primes(), more_primes().swap_remove(14));
        Fx { net, view, user }
    })
}

fn net() -> KeyId {
    KeyId::unchecked(NET)
}

fn evm_party(nonce: u64, operation: &str) -> UserParty {
    party(EVM, &slot(DEVNET, nonce), &op(operation))
}

#[test]
fn user_plus_any_two_of_three_validators_sign_for_the_user_address() {
    let f = fx();
    let expected = expected_address(EVM, 1, f.net.dkg.descriptor.public_key.bytes.as_slice());
    assert_eq!(f.view.address_key.as_slice(), expected.as_slice(), "X_u recomputed independently");
    assert_ne!(f.view.address_key, f.net.dkg.descriptor.public_key.bytes);
    let mut ledgers = Ledgers::default();
    for (n, pair) in [["v1", "v2"], ["v1", "v3"], ["v2", "v3"]].iter().enumerate() {
        let d = digest(&format!("evm tx {n}"));
        let sig = sign(&net(), &f.net.by_name(pair), Some(&f.user), &format!("pair-{n}"), &payload(EVM, d), &evm_party(n as u64, &format!("op-{n}")), &mut ledgers).unwrap();
        assert!(k256_verify(f.view.address_key.as_slice(), &d, &sig), "pair {pair:?}");
        assert!(!k256_verify(f.net.dkg.descriptor.public_key.bytes.as_slice(), &d, &sig));
    }
}

#[test]
fn validators_alone_cannot_sign_for_the_user() {
    let f = fx();
    let mut ledgers = Ledgers::default();
    // A user session without the user party is refused by every validator.
    let set = [pid("v1"), pid("v2")];
    let p = evm_party(0, "op-steal");
    for v in f.net.by_name(&["v1", "v2"]) {
        let err = v.start_user_signing_session(&SigningSessionId::unchecked("no-user"), &net(), &payload(EVM, digest("steal")), &set, &p, ledgers.of(v.participant()), Epoch(1)).unwrap_err();
        assert_eq!(err.code, ErrorCode::ScopeMismatch);
        assert!(err.detail.contains("without the user party"), "{}", err.detail);
    }
    // Validators running plain cggmp24 on their network key get a signature
    // under X_net, which does not verify under the user's address key.
    let d = digest("steal");
    let plain = NativeSigningPayload { required_key_id: net(), ..payload(EVM, d) };
    let session = SigningSessionId::unchecked("plain");
    let vs = f.net.by_name(&["v1", "v2"]);
    let mut queue = std::collections::VecDeque::new();
    let mut shares = Vec::new();
    for v in &vs {
        if let ProtocolStep::Send(m) = v.start_signing_session(&session, &net(), &plain, &set, ledgers.of(v.participant()), Epoch(1)).unwrap() {
            queue.extend(m);
        }
    }
    while let Some(m) = queue.pop_front() {
        for v in vs.iter().filter(|v| *v.participant() != m.from && m.to.as_ref().is_none_or(|t| t == v.participant())) {
            match v.advance_protocol(&session, &m, ledgers.of(v.participant())).unwrap() {
                ProtocolStep::Send(out) => queue.extend(out),
                ProtocolStep::Share(s) => shares.push((v.participant().clone(), s)),
                _ => {}
            }
        }
    }
    let sig = vs[0].aggregate(&session, &shares).unwrap();
    assert!(k256_verify(f.net.dkg.descriptor.public_key.bytes.as_slice(), &d, &sig));
    assert!(!k256_verify(f.view.address_key.as_slice(), &d, &sig), "a network-only signature must not verify under X_u");
}

/// OPEN (docs/super-wallet-ecdsa-findings.md, section 5.2). This test states
/// the rule and fails today: `validators_alone_cannot_sign_for_the_user`
/// above shows that validators alone do sign a caller's digest under
/// `X_net`. The user knows `X_u - X_net`, so that signature is also one
/// under `X_u` on a digest that the user computes
/// (`oic_user_share` test
/// `a_signature_under_the_account_key_is_one_under_the_network_key_on_a_shifted_digest`).
#[test]
#[ignore = "open (findings section 5.2): validators still sign a caller's digest under X_net alone"]
fn a_network_key_with_registered_users_refuses_a_validator_only_session() {
    let f = fx();
    let mut ledgers = Ledgers::default();
    let set = [pid("v1"), pid("v2")];
    let plain = NativeSigningPayload { required_key_id: net(), ..payload(EVM, digest("raw")) };
    for v in f.net.by_name(&["v1", "v2"]) {
        let step = v.start_signing_session(&SigningSessionId::unchecked("x-net-only"), &net(), &plain, &set, ledgers.of(v.participant()), Epoch(1));
        assert_eq!(step.err().map(|e| e.code), Some(ErrorCode::ScopeMismatch), "a validator-only session on a user-share network key must be refused");
    }
}

#[test]
fn user_alone_cannot_sign() {
    let f = fx();
    let user = &f.user;
    let p = evm_party(0, "op-alone");
    let d = digest("alone");
    // One validator (below t) or none: refused by the user side.
    for set in [vec![pid("v1"), user.participant().clone()], vec![user.participant().clone()]] {
        let err = user.start_session(&SigningSessionId::unchecked("alone"), &payload(EVM, d), &set, &p.nonce_slot, &p.operation).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidRequest, "{}", err.detail);
    }
    // ... and by a validator asked to sign with the user and only itself.
    let v1 = f.net.by_name(&["v1"])[0];
    let err = v1
        .start_user_signing_session(&SigningSessionId::unchecked("alone-v"), &net(), &payload(EVM, d), &[pid("v1"), user.participant().clone()], &p, &InMemoryLedger::new(), Epoch(1))
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidRequest);
    // The user's whole weight a_u + tau_u signs for A_u + tau_u*G, not for X_u.
    let a = h_c("SW/share/v1", curve_tag(EVM), &[root().as_bytes(), &[1; 32]]);
    let tau = tweak_v2(&a);
    let sk = k256::ecdsa::SigningKey::from_bytes(&(a + tau).to_bytes()).unwrap();
    let (s, recid): (k256::ecdsa::Signature, k256::ecdsa::RecoveryId) = sk.sign_prehash(&d).unwrap();
    let s = s.normalize_s().unwrap_or(s);
    let mut bytes = s.to_bytes().to_vec();
    bytes.push(recid.to_byte());
    let alone = SignatureBytes { scheme: EVM, bytes: Bytes(bytes) };
    assert!(!k256_verify(f.view.address_key.as_slice(), &d, &alone));
}

/// Independent Schnorr proof by `y` for the claimed point `a` (an attacker's attempt).
fn schnorr_by(y: Scalar, a: &[u8], statement: &[u8]) -> Vec<u8> {
    let k = Scalar::from(777u64);
    let r = (ProjectivePoint::GENERATOR * k).to_affine().to_encoded_point(true).as_bytes().to_vec();
    let mut buf = Vec::new();
    for f in [b"SW/pok/secp256k1/v1".as_slice(), &r, a, statement] {
        buf.extend_from_slice(&(f.len() as u32).to_be_bytes());
        buf.extend_from_slice(f);
    }
    let c = <Scalar as k256::elliptic_curve::ops::Reduce<k256::U256>>::reduce_bytes(&Sha256::digest(&buf));
    let s = k + c * y;
    [c.to_bytes().to_vec(), s.to_bytes().to_vec()].concat()
}

#[test]
fn registration_refuses_rogue_points_and_foreign_proofs() {
    let f = fx();
    let v = f.net.by_name(&["v1"])[0];
    let honest = share_key(EVM, 2).register(&root(), &mut rng(1)).unwrap();
    honest.verify().unwrap();
    // Rogue key: A = Y - X_net - tau*G with y known to the attacker. The
    // attacker can only prove knowledge of y, so the proof for A fails.
    // (tau hashes A itself, so the attacker cannot even make this A hit Y:
    // it uses the tau of a guess.)
    let y = Scalar::from(4242u64);
    let tau = tweak_v2(&Scalar::from(7u64));
    let x_net = k256::PublicKey::from_sec1_bytes(f.net.dkg.descriptor.public_key.bytes.as_slice()).unwrap().to_projective();
    let rogue = (ProjectivePoint::GENERATOR * y - x_net - ProjectivePoint::GENERATOR * tau).to_affine().to_encoded_point(true).as_bytes().to_vec();
    let mut statement = Vec::new();
    for fld in [b"SW/register/v1".as_slice(), curve_tag(EVM).as_bytes(), root().as_bytes(), &rogue] {
        statement.extend_from_slice(&(fld.len() as u32).to_be_bytes());
        statement.extend_from_slice(fld);
    }
    let forged = UserRegistration { scheme: EVM, root_id: root(), user_point: Bytes(rogue.clone()), proof: Bytes(schnorr_by(y, &rogue, &statement)) };
    assert_eq!(v.register_user(&net(), &forged).unwrap_err().code, ErrorCode::InvalidSignature);
    // An honest proof replayed for another root id or scheme is refused.
    let other = UserRegistration { root_id: RootId::from_canonical_address("0x0000000000000000000000000000000000000001").unwrap(), ..honest.clone() };
    assert_eq!(v.register_user(&net(), &other).unwrap_err().code, ErrorCode::InvalidSignature);
    // The proof does not name the scheme: the user has one share and one
    // proof for both ECDSA schemes, the registration ETO records. Each
    // instance still takes only its own scheme's registration.
    let btc = UserRegistration { scheme: BTC, ..honest.clone() };
    btc.verify().unwrap();
    assert_eq!(v.register_user(&net(), &btc).unwrap_err().code, ErrorCode::UnsupportedCapability, "an EVM instance refuses a Bitcoin registration");
    // Garbage proof, identity or malformed point.
    for len in [0, 63, 64, 65] {
        let err = v.register_user(&net(), &UserRegistration { proof: Bytes(vec![0; len]), ..honest.clone() }).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidSignature, "{len}-byte zero proof");
    }
    // The 65-byte `R || s` form of an honest proof is not a second encoding.
    let (c, s) = honest.proof.as_slice().split_at(32);
    let c = <Scalar as k256::elliptic_curve::ops::Reduce<k256::U256>>::reduce_bytes(k256::FieldBytes::from_slice(c));
    let s = <Scalar as k256::elliptic_curve::ops::Reduce<k256::U256>>::reduce_bytes(k256::FieldBytes::from_slice(s));
    let a_point = k256::PublicKey::from_sec1_bytes(honest.user_point.as_slice()).unwrap().to_projective();
    let r = (ProjectivePoint::GENERATOR * s - a_point * c).to_affine().to_encoded_point(true).as_bytes().to_vec();
    let r_s = UserRegistration { proof: Bytes([r, s.to_bytes().to_vec()].concat()), ..honest.clone() };
    assert_eq!(v.register_user(&net(), &r_s).unwrap_err().code, ErrorCode::InvalidSignature);
    let mut identity = vec![0u8; 33];
    identity[0] = 2;
    assert_eq!(v.register_user(&net(), &UserRegistration { user_point: Bytes(identity), ..honest.clone() }).unwrap_err().code, ErrorCode::InvalidRequest);
    // The fixture's user is registered; a second registration of the root is refused.
    assert_eq!(v.register_user(&net(), &honest).unwrap_err().code, ErrorCode::ResourceConflict);
}

/// Sessions on the fixture with this test's own ledgers, and helpers that
/// lose either side's records (a forgetful client, or validators that lost
/// theirs or collude), so each refusal is shown on each side separately.
struct NonceFixture {
    ledgers: Ledgers,
    tag: &'static str,
    sessions: u32,
}

impl NonceFixture {
    fn new(tag: &'static str) -> Self {
        NonceFixture { ledgers: Ledgers::default(), tag, sessions: 0 }
    }

    fn sign(&mut self, msg: &str, party: &UserParty) -> OicResult<SignatureBytes> {
        self.sessions += 1;
        let f = fx();
        let d = digest(msg);
        let sig = sign(&net(), &f.net.by_name(&["v1", "v3"]), Some(&f.user), &format!("{}-{}", self.tag, self.sessions), &payload(EVM, d), party, &mut self.ledgers)?;
        assert!(k256_verify(f.view.address_key.as_slice(), &d, &sig));
        Ok(sig)
    }

    fn sign_with_forgetful_user(&mut self, msg: &str, party: &UserParty) -> OicResult<SignatureBytes> {
        let kept = std::mem::take(&mut self.ledgers.user);
        let out = self.sign(msg, party);
        self.ledgers.user = kept;
        out
    }

    fn sign_with_forgetful_validators(&mut self, msg: &str, party: &UserParty) -> OicResult<SignatureBytes> {
        let kept = std::mem::take(&mut self.ledgers.validators);
        let out = self.sign(msg, party);
        self.ledgers.validators = kept;
        out
    }
}

#[test]
fn fee_bump_of_the_same_operation_at_the_same_nonce_is_accepted_on_both_sides() {
    let mut f = NonceFixture::new("bump");
    let pay = evm_party(5, "op-pay");
    f.sign("pay 10, fee 1", &pay).unwrap();
    // The fee bump: new transaction bytes, same operation, same nonce.
    f.sign("pay 10, fee 3", &pay).unwrap();
    // Each side's records alone accept it as well.
    f.sign_with_forgetful_user("pay 10, fee 5", &pay).unwrap();
    f.sign_with_forgetful_validators("pay 10, fee 7", &pay).unwrap();
}

#[test]
fn the_same_operation_at_a_second_nonce_is_refused_on_both_sides() {
    let mut f = NonceFixture::new("second");
    f.sign("pay at 5", &evm_party(5, "op-pay")).unwrap();
    let mainnet6 = party(EVM, &slot("evm-mainnet", 6), &op("op-pay"));
    for moved in [evm_party(6, "op-pay"), mainnet6] {
        // The validators refuse it even when the user forgot.
        let err = f.sign_with_forgetful_user("pay again", &moved).unwrap_err();
        assert_eq!(err.code, ErrorCode::ResourceConflict);
        assert!(err.detail.contains("one nonce only"), "{}", err.detail);
        // The user refuses it even when the validators forgot (or collude).
        let err = f.sign_with_forgetful_validators("pay again", &moved).unwrap_err();
        assert_eq!(err.code, ErrorCode::ResourceConflict);
        assert!(err.detail.contains("one nonce only"), "{}", err.detail);
    }
}

#[test]
fn a_different_operation_at_a_claimed_nonce_is_refused_on_both_sides() {
    let mut f = NonceFixture::new("other");
    f.sign("pay A", &evm_party(5, "op-a")).unwrap();
    let other = evm_party(5, "op-b");
    let err = f.sign_with_forgetful_user("pay B", &other).unwrap_err();
    assert_eq!(err.code, ErrorCode::ResourceConflict);
    assert!(err.detail.contains("different operation"), "{}", err.detail);
    let err = f.sign_with_forgetful_validators("pay B", &other).unwrap_err();
    assert_eq!(err.code, ErrorCode::ResourceConflict);
    assert!(err.detail.contains("different operation"), "{}", err.detail);
    // Neither refusal burned anything: op-b still signs at a fresh nonce,
    // and op-a still fee-bumps at its own nonce.
    f.sign("pay B", &evm_party(6, "op-b")).unwrap();
    f.sign("pay A, more fee", &evm_party(5, "op-a")).unwrap();
}

#[test]
fn each_scheme_has_its_own_network_key_and_user_share() {
    let f = fx();
    let btc = Net::new(BTC, "net-btc", &names("v", 3), 2, validator_primes(), 200);
    let btc_view = enroll(&btc.refs(), &btc.key_id, &share_key(BTC, 1));
    // One share secret, two schemes: one user share and point, but
    // different network keys and so different addresses.
    assert_eq!(share_key(BTC, 1).user_point(), share_key(EVM, 1).user_point());
    assert_ne!(btc.dkg.descriptor.public_key, f.net.dkg.descriptor.public_key);
    assert_ne!(btc_view.address_key, f.view.address_key);
    assert_eq!(btc_view.address_key.as_slice(), expected_address(BTC, 1, btc.dkg.descriptor.public_key.bytes.as_slice()).as_slice());
    assert_ne!(btc_view.user_key_id().key_id(), f.view.user_key_id().key_id());
    // An instance of one scheme refuses the other's registration, payloads and user keys.
    let evm_v1 = f.net.by_name(&["v1"])[0];
    let btc_reg = share_key(BTC, 1).register(&root(), &mut rng(5)).unwrap();
    assert_eq!(evm_v1.register_user(&net(), &btc_reg).unwrap_err().code, ErrorCode::UnsupportedCapability);
    let btc_party = party(BTC, &slot("bitcoin-regtest", 0), &op("op-x"));
    let set = [pid("v1"), pid("v2"), btc_party.participant.clone()];
    let err = evm_v1.start_user_signing_session(&SigningSessionId::unchecked("x"), &net(), &payload(BTC, digest("x")), &set, &btc_party, &InMemoryLedger::new(), Epoch(1)).unwrap_err();
    assert_eq!(err.code, ErrorCode::UnsupportedCapability);
    let err = btc.vs[0]
        .start_user_signing_session(&SigningSessionId::unchecked("y"), &btc.key_id, &payload(EVM, digest("y")), &set, &evm_party(0, "op-y"), &InMemoryLedger::new(), Epoch(1))
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::UnsupportedCapability);
    // A user signer refuses a share of the other scheme.
    assert_eq!(Cggmp24UserSigner::new(share_key(BTC, 1), f.view.clone(), Box::new(rng(1))).err().unwrap().code, ErrorCode::ScopeMismatch);
}

/// Cosmos (SHA-256, 64-byte `r || s`): the user plus any two of three
/// validators sign for the Cosmos user address key, recomputed with `k256`
/// and `sha2` rather than the code under test; it differs from the EVM
/// user's key.
#[test]
fn cosmos_user_plus_two_of_three_validators_sign_a_64_byte_signature_for_the_user_address() {
    let f = fx();
    let cosmos = Net::new(COSMOS, "net-cosmos", &names("v", 3), 2, validator_primes(), 300);
    let view = enroll(&cosmos.refs(), &cosmos.key_id, &share_key(COSMOS, 1));
    let expected = expected_address(COSMOS, 1, cosmos.dkg.descriptor.public_key.bytes.as_slice());
    assert_eq!(view.address_key.as_slice(), expected.as_slice(), "X_u recomputed independently");
    assert_ne!(view.address_key, f.view.address_key, "Cosmos and EVM user keys differ");
    let user = user_with_aux(&cosmos.refs(), share_key(COSMOS, 1), &view, 1, validator_primes(), more_primes().swap_remove(13));
    let mut ledgers = Ledgers::default();
    for (n, pair) in [["v1", "v2"], ["v2", "v3"]].iter().enumerate() {
        let d: [u8; 32] = Sha256::digest(format!("cosmos sign doc {n}").as_bytes()).into();
        let party = party(COSMOS, &slot("cosmos-devsim", n as u64), &op(&format!("cosmos-op-{n}")));
        let sig = sign(&cosmos.key_id, &cosmos.by_name(pair), Some(&user), &format!("cosmos-{n}"), &payload(COSMOS, d), &party, &mut ledgers).unwrap();
        assert_eq!(sig.bytes.len(), 64, "Cosmos TxRaw carries r || s only");
        assert!(k256_verify(view.address_key.as_slice(), &d, &sig), "pair {pair:?}");
        assert!(!k256_verify(cosmos.dkg.descriptor.public_key.bytes.as_slice(), &d, &sig));
    }
}

/// `cheater`'s signed round-4 share with `sigma + 1`, re-signed with the
/// cheater's own identity key, as a real cheater would do.
fn cheat_on_partial(session: &str, cheater: &ParticipantId, share: &Bytes) -> Bytes {
    use cggmp24::generic_ec::{curves::Secp256k1, Scalar};
    use oic_crypto_provider_cggmp24_secp256k1::wire;
    let sid = SigningSessionId::unchecked(session);
    let header = wire::RoundHeader { session_id: &sid, key_id: &net(), key_epoch: Epoch(1), from: cheater, to: None, round: wire::ROUND_4 };
    let key = identity(cheater.as_str());
    let sigma = wire::open_round(&key.verifying_key(), &header, share.as_slice()).unwrap();
    let bad = Scalar::<Secp256k1>::from_be_bytes(sigma.as_slice()).unwrap() + Scalar::one();
    wire::seal_round(&key, &header, bad.to_be_bytes().as_ref()).unwrap()
}

/// Identifiable abort holds in user sessions: a bad partial signature,
/// from the user party or from a validator, fails aggregation with
/// `MisbehavingParticipant` naming exactly its sender, at a validator and
/// at the user, and an auditor with the signed transcript names the same
/// party. The cheater sits at signing index 1 or 2 and never aggregates,
/// so blaming the wrong index or the aggregator gives a wrong name.
#[test]
fn a_bad_partial_signature_in_a_user_session_names_exactly_its_sender() {
    use oic_crypto_provider_cggmp24_secp256k1::attribution;
    use std::collections::BTreeMap;
    let f = fx();
    let mut ledgers = Ledgers::default();
    let vs = f.net.by_name(&["v2", "v3"]);
    let user = f.user.participant().clone();
    let mut identities: BTreeMap<ParticipantId, [u8; 32]> = vs.iter().map(|v| (v.participant().clone(), v.identity_public_key().unwrap())).collect();
    identities.insert(user.clone(), f.user.identity_public_key().unwrap());
    for (n, cheater, at_user) in [(0u64, user.clone(), false), (1, pid("v3"), true)] {
        let session = format!("cheat-{n}");
        let sid = SigningSessionId::unchecked(&session);
        let d = digest(&session);
        let honest = sign_shares(&net(), &vs, Some(&f.user), &session, &payload(EVM, d), &evm_party(100 + n, &format!("op-cheat-{n}")), &mut ledgers).unwrap();
        let participants = [pid("v2"), user.clone(), pid("v3")];
        assert_eq!(honest.iter().map(|(p, _)| p.clone()).collect::<std::collections::BTreeSet<_>>(), participants.iter().cloned().collect());
        let mut shares = honest.clone();
        let slot = shares.iter_mut().find(|(p, _)| *p == cheater).unwrap();
        slot.1 = cheat_on_partial(&session, &cheater, &slot.1);

        let transcript = if at_user { f.user.session_transcript(&sid).unwrap() } else { vs[0].session_transcript(&sid).unwrap() };
        let facts = attribution::SigningSession { session_id: &sid, key_id: &net(), key_epoch: Epoch(1), participants: &participants, digest: &d };
        assert_eq!(attribution::partial_signature_culprits(&facts, &identities, &transcript, &shares).unwrap(), vec![cheater.clone()]);
        assert!(attribution::partial_signature_culprits(&facts, &identities, &transcript, &honest).unwrap().is_empty());

        let e = if at_user { f.user.aggregate(&sid, &shares) } else { vs[0].aggregate(&sid, &shares) }.unwrap_err();
        assert_eq!(e.code, ErrorCode::MisbehavingParticipant, "{}", e.detail);
        assert_eq!(e.culprits, vec![cheater.clone()]);
        // Another party still combines the honest shares under X_u.
        let other = if at_user { vs[0] } else { vs[1] };
        let sig = other.aggregate(&sid, &honest).unwrap();
        assert!(k256_verify(f.view.address_key.as_slice(), &d, &sig));
    }
}

/// A rotation aborts the user's running sessions, including those past
/// their round-3 gate. Each validator is paused right after its first
/// round-3 message (one-time record consumed, user point checked), then
/// every validator accepts the rotation and the held messages arrive. No
/// validator releases a partial signature, so the old share gets no
/// signature. Its own network key, so the shared fixture is not rotated.
#[test]
fn a_rotation_aborts_sessions_already_past_their_round_3_gate() {
    use oic_crypto_provider_cggmp24_secp256k1::wire;
    use std::collections::VecDeque;
    let n = Net::new(EVM, "net-evm-rotate", &names("v", 3), 2, validator_primes(), 300);
    let view = enroll(&n.refs(), &n.key_id, &share_key(EVM, 1));
    let old_user = user_with_aux(&n.refs(), share_key(EVM, 1), &view, 1, validator_primes(), more_primes().swap_remove(13));
    let vs = n.by_name(&["v1", "v2"]);
    let sid = SigningSessionId::unchecked("rotate-mid-session");
    let d = digest("old share during rotation");
    let pty = evm_party(0, "op-rotate");
    let participants = [pid("v1"), old_user.participant().clone(), pid("v2")];
    let mut ledgers = Ledgers::default();
    let mut queue: VecDeque<PeerMessage> = VecDeque::new();
    let mut shares: Vec<(ParticipantId, Bytes)> = Vec::new();
    let mut aborted = Vec::new();
    let mut absorb = |who: &ParticipantId, step: ProtocolStep, queue: &mut VecDeque<PeerMessage>| match step {
        ProtocolStep::Send(m) => queue.extend(m),
        ProtocolStep::Waiting => {}
        ProtocolStep::Share(s) => shares.push((who.clone(), s)),
        ProtocolStep::Aborted(r) => aborted.push((who.clone(), r)),
        ProtocolStep::Complete(_) => panic!("cggmp24 never completes alone"),
    };
    for v in &vs {
        let step = v.start_user_signing_session(&sid, &n.key_id, &payload(EVM, d), &participants, &pty, ledgers.of(v.participant()), Epoch(1)).unwrap();
        absorb(v.participant(), step, &mut queue);
    }
    let step = old_user.start_session(&sid, &payload(EVM, d), &participants, &pty.nonce_slot, &pty.operation).unwrap();
    absorb(old_user.participant(), step, &mut queue);

    let mut paused = [false; 2];
    let mut held: Vec<(usize, PeerMessage)> = Vec::new();
    let mut rotated = false;
    loop {
        while let Some(m) = queue.pop_front() {
            for (k, v) in vs.iter().enumerate().filter(|(_, v)| *v.participant() != m.from && m.to.as_ref().is_none_or(|to| to == v.participant())) {
                if paused[k] && !rotated {
                    held.push((k, m.clone()));
                    continue;
                }
                let step = v.advance_protocol(&sid, &m, ledgers.of(v.participant())).unwrap();
                absorb(v.participant(), step, &mut queue);
                if m.round == wire::ROUND_3 {
                    paused[k] = true;
                }
            }
            if *old_user.participant() != m.from && m.to.as_ref().is_none_or(|to| to == old_user.participant()) {
                let step = old_user.advance(&sid, &m, &ledgers.user).unwrap();
                absorb(old_user.participant(), step, &mut queue);
            }
        }
        if rotated {
            break;
        }
        assert_eq!(paused, [true, true], "both validators passed their round-3 gate");
        assert!(held.iter().any(|(k, _)| *k == 0) && held.iter().any(|(k, _)| *k == 1), "each validator still has round-3 messages to receive");
        // The user rotates W -> W2; every validator accepts.
        let deal = share_key(EVM, 1).rotation_deal(&share_key(EVM, 2), &view, &mut rng(301)).unwrap();
        for v in n.refs() {
            v.accept_user_deal(&n.key_id, &deal.public, &deal.shares[v.participant()]).unwrap();
        }
        rotated = true;
        for (k, m) in held.drain(..) {
            let step = vs[k].advance_protocol(&sid, &m, ledgers.of(vs[k].participant())).unwrap();
            absorb(vs[k].participant(), step, &mut queue);
        }
    }
    let validator_shares: Vec<&ParticipantId> = shares.iter().map(|(p, _)| p).filter(|p| *p != old_user.participant()).collect();
    assert!(validator_shares.is_empty(), "validators released a partial with the old share after the rotation: {validator_shares:?}");
    for v in &vs {
        let reason = aborted.iter().find(|(p, _)| p == v.participant()).map(|(_, r)| r.clone()).expect("every validator reports the abort");
        assert!(reason.contains("rotated"), "{reason}");
    }
    for v in &vs {
        assert!(v.aggregate(&sid, &shares).is_err());
    }
    assert!(old_user.aggregate(&sid, &shares).is_err(), "the old user signer gets no signature");
}

/// A stalled per-user aux run (a party restarted and lost its state) is
/// replaced by a run at a higher aux epoch on every party, without a new
/// validator instance; the same epoch is still refused, a stale run's
/// messages get `ScopeMismatch`, and the replacement run signs.
#[test]
fn a_higher_aux_epoch_replaces_a_stalled_per_user_aux_run() {
    let n = Net::new(EVM, "net-evm-aux-restart", &names("v", 3), 2, validator_primes(), 400);
    let view = enroll(&n.refs(), &n.key_id, &share_key(EVM, 1));
    let user = Cggmp24UserSigner::new(share_key(EVM, 1), view.clone(), Box::new(rng(401))).unwrap();
    user.set_identity_key(identity_seed(user.participant().as_str()));
    introduce(&n.refs(), Some(&user));
    let user_primes = || more_primes().swap_remove(12);

    // Aux epoch 1 starts on every party and stalls: nothing is delivered.
    let mut stale = user.aux_start(1, user_primes()).unwrap();
    for (v, p) in n.refs().into_iter().zip(validator_primes()) {
        stale.extend(v.user_aux_start(&n.key_id, &root(), 1, p).unwrap());
    }
    assert_eq!(user.aux_start(1, user_primes()).unwrap_err().code, ErrorCode::ResourceConflict);
    assert_eq!(n.vs[0].user_aux_start(&n.key_id, &root(), 1, validator_primes().swap_remove(0)).unwrap_err().code, ErrorCode::ResourceConflict);

    // Aux epoch 2 replaces it at the user; epoch-1 messages no longer reach the run.
    user.aux_start(2, user_primes()).unwrap();
    let to_user = stale.iter().find(|m| m.from != *user.participant() && m.to.as_ref().is_none_or(|t| t == user.participant())).unwrap();
    assert_eq!(user.aux_receive(to_user).unwrap_err().code, ErrorCode::ScopeMismatch);
    assert_eq!(user.aux_start(1, user_primes()).unwrap_err().code, ErrorCode::ResourceConflict, "a lower epoch does not replace a run");

    // Aux epoch 3 replaces the runs on every party and completes.
    run_user_aux(&n.refs(), &user, 3, validator_primes(), user_primes()).unwrap();
    assert_eq!(user.aux_epoch(), Some(3));
    let d = digest("after aux restart");
    let sig = sign(&n.key_id, &n.by_name(&["v1", "v3"]), Some(&user), "aux-restart", &payload(EVM, d), &evm_party(0, "op-aux"), &mut Ledgers::default()).unwrap();
    assert!(k256_verify(view.address_key.as_slice(), &d, &sig));
}

/// A reshare freezes user changes under its key on every member until it
/// finishes: a rotation attempted while the new committee's aux generation
/// runs is refused, so the reshare cannot install pre-rotation records over
/// it. Retried after the reshare, the rotation is accepted, the retired
/// share cannot sign, and the new share signs under the same `X_u`.
#[test]
fn a_rotation_during_a_reshare_is_refused_and_the_retired_share_stays_retired() {
    use std::collections::VecDeque;
    let n = Net::new(EVM, "net-evm-reshare", &names("v", 3), 2, validator_primes(), 500);
    let view = enroll(&n.refs(), &n.key_id, &share_key(EVM, 1));
    // The same members reshare 2-of-3 to epoch 2.
    let dealers = n.by_name(&["v1", "v2"]);
    let ids: Vec<ParticipantId> = dealers.iter().map(|d| d.participant().clone()).collect();
    let c = ceremony("net-evm-reshare", &names("v", 3), 2, 2);
    let old = n.vs[0].network_public(&n.key_id).unwrap();
    let deals: Vec<ReshareDeal> = dealers.iter().map(|d| d.reshare_deal(&n.key_id, &ids, &c.participants, 2).unwrap()).collect();
    let mut queue: VecDeque<_> = VecDeque::new();
    for (v, p) in n.refs().into_iter().zip(validator_primes()) {
        queue.extend(v.reshare_start(&c, &old, &deals, p).unwrap());
    }

    // Mid-reshare: every member refuses the rotation and a registration.
    let deal = share_key(EVM, 1).rotation_deal(&share_key(EVM, 2), &view, &mut rng(501)).unwrap();
    for v in n.refs() {
        let err = v.accept_user_deal(&n.key_id, &deal.public, &deal.shares[v.participant()]).unwrap_err();
        assert_eq!(err.code, ErrorCode::ResourceConflict, "{}", err.detail);
        assert!(err.detail.contains("reshare"), "{}", err.detail);
        let other = RootId::from_canonical_address("0x0000000000000000000000000000000000000002").unwrap();
        let reg = UserShareKey::derive(EVM, &other, &prf_secret(9)).unwrap().register(&other, &mut rng(502)).unwrap();
        assert_eq!(v.register_user(&n.key_id, &reg).unwrap_err().code, ErrorCode::ResourceConflict);
    }

    let mut finished = 0;
    while let Some(m) = queue.pop_front() {
        for v in n.refs().into_iter().filter(|v| *v.participant() != m.from && m.to.as_ref().is_none_or(|to| to == v.participant())) {
            let step = v.dkg_receive(&n.key_id, &m).unwrap();
            queue.extend(step.outgoing);
            finished += usize::from(step.finished.is_some());
        }
    }
    assert_eq!(finished, 3, "every member finished the reshare");
    let reshared: Vec<UserKeyView> = n.refs().iter().map(|v| v.user_view(&n.key_id, &root()).unwrap()).collect();
    assert!(reshared.iter().all(|w| w.key_epoch == Epoch(2) && w.user_point == view.user_point && w.address_key == view.address_key));

    // After the reshare: W1 signs with the new committee, then rotates to W2.
    let old_user = user_with_aux(&n.refs(), share_key(EVM, 1), &reshared[0], 1, validator_primes(), more_primes().swap_remove(11));
    let deal = share_key(EVM, 1).rotation_deal(&share_key(EVM, 2), &reshared[0], &mut rng(503)).unwrap();
    let rotated: Vec<UserKeyView> = n.refs().iter().map(|v| v.accept_user_deal(&n.key_id, &deal.public, &deal.shares[v.participant()]).unwrap()).collect();
    let new_user = old_user.rotated(share_key(EVM, 2), rotated[0].clone(), Box::new(rng(504))).unwrap();
    let vs = n.by_name(&["v1", "v3"]);
    let d = digest("retired share after reshare");
    let out = sign(&n.key_id, &vs, Some(&old_user), "reshare-old", &payload(EVM, d), &evm_party(0, "op-old"), &mut Ledgers::default());
    assert!(out.is_err(), "the retired share signed after the reshare");
    let sig = sign(&n.key_id, &vs, Some(&new_user), "reshare-new", &payload(EVM, d), &evm_party(1, "op-new"), &mut Ledgers::default()).unwrap();
    assert!(k256_verify(view.address_key.as_slice(), &d, &sig), "the new share signs under the unchanged X_u");
}

/// Deals from v1 and v2 for a same-members 2-of-3 reshare of `n` to
/// `epoch`, and every member's `reshare_start`; returns the first messages.
fn start_reshare(n: &Net, epoch: u64) -> std::collections::VecDeque<oic_crypto_provider_cggmp24_secp256k1::CeremonyMessage> {
    let dealers = n.by_name(&["v1", "v2"]);
    let ids: Vec<ParticipantId> = dealers.iter().map(|d| d.participant().clone()).collect();
    let c = ceremony(n.key_id.as_str(), &names("v", 3), 2, epoch);
    let old = n.vs[0].network_public(&n.key_id).unwrap();
    let deals: Vec<ReshareDeal> = dealers.iter().map(|d| d.reshare_deal(&n.key_id, &ids, &c.participants, 2).unwrap()).collect();
    let mut queue = std::collections::VecDeque::new();
    for (v, p) in n.refs().into_iter().zip(validator_primes()) {
        queue.extend(v.reshare_start(&c, &old, &deals, p).unwrap());
    }
    queue
}

/// A stalled reshare is aborted on every member with `ceremony_abort`:
/// its messages are no longer accepted, the freeze on rotations ends, a
/// rotation is accepted, and a new reshare at a higher key epoch runs to
/// completion on the same instances, carrying the rotated user point.
#[test]
fn ceremony_abort_ends_a_stalled_reshare_and_lifts_the_user_freeze() {
    let n = Net::new(EVM, "net-evm-reshare-abort", &names("v", 3), 2, validator_primes(), 600);
    let view = enroll(&n.refs(), &n.key_id, &share_key(EVM, 1));
    // Epoch 2 starts on every member and stalls: nothing is delivered.
    let stale = start_reshare(&n, 2);
    let deal = share_key(EVM, 1).rotation_deal(&share_key(EVM, 2), &view, &mut rng(601)).unwrap();
    assert_eq!(n.vs[0].accept_user_deal(&n.key_id, &deal.public, &deal.shares[&pid("v1")]).unwrap_err().code, ErrorCode::ResourceConflict);
    for v in n.refs() {
        v.ceremony_abort(&n.key_id).unwrap();
        assert_eq!(v.ceremony_abort(&n.key_id).unwrap_err().code, ErrorCode::NotFound);
    }
    let m = stale.iter().find(|m| m.from != pid("v1") && m.to.as_ref().is_none_or(|t| *t == pid("v1"))).unwrap();
    assert_eq!(n.vs[0].dkg_receive(&n.key_id, m).err().unwrap().code, ErrorCode::NotFound, "the aborted ceremony is gone");
    // The freeze is lifted; the old key is untouched.
    let rotated: Vec<UserKeyView> = n.refs().iter().map(|v| v.accept_user_deal(&n.key_id, &deal.public, &deal.shares[v.participant()]).unwrap()).collect();
    assert_eq!(n.vs[0].network_public(&n.key_id).unwrap().descriptor.key_epoch, Epoch(1));
    // A new reshare at epoch 3 completes on the same instances.
    let mut queue = start_reshare(&n, 3);
    let mut finished = 0;
    while let Some(m) = queue.pop_front() {
        for v in n.refs().into_iter().filter(|v| *v.participant() != m.from && m.to.as_ref().is_none_or(|to| to == v.participant())) {
            let step = v.dkg_receive(&n.key_id, &m).unwrap();
            queue.extend(step.outgoing);
            finished += usize::from(step.finished.is_some());
        }
    }
    assert_eq!(finished, 3, "every member finished the new reshare");
    for v in n.refs() {
        let w = v.user_view(&n.key_id, &root()).unwrap();
        assert_eq!((w.key_epoch, &w.user_point, &w.address_key), (Epoch(3), &rotated[0].user_point, &view.address_key));
    }
}

/// `erase_key` during a reshare drops the pending ceremony: the rest of the
/// aux messages are refused at the erased member, and its key and user
/// records do not come back.
#[test]
fn erase_key_during_a_reshare_does_not_let_the_ceremony_restore_the_key() {
    let n = Net::new(EVM, "net-evm-reshare-erase", &names("v", 3), 2, validator_primes(), 700);
    enroll(&n.refs(), &n.key_id, &share_key(EVM, 1));
    let mut queue = start_reshare(&n, 2);
    let v1 = &n.vs[0];
    let mut erased = false;
    let mut refused = 0;
    while let Some(m) = queue.pop_front() {
        for v in n.refs().into_iter().filter(|v| *v.participant() != m.from && m.to.as_ref().is_none_or(|to| to == v.participant())) {
            if erased && v.participant() == v1.participant() {
                assert_eq!(v.dkg_receive(&n.key_id, &m).err().unwrap().code, ErrorCode::NotFound);
                refused += 1;
                continue;
            }
            let step = v.dkg_receive(&n.key_id, &m).unwrap();
            assert!(step.finished.is_none() || v.participant() != v1.participant(), "v1 finished before the erase");
            queue.extend(step.outgoing);
            if !erased && v.participant() == v1.participant() {
                // v1 has taken part in the aux generation; erase it now.
                v1.erase_key(&n.key_id).unwrap();
                erased = true;
            }
        }
    }
    assert!(erased && refused > 0, "messages for v1 arrived after the erase");
    assert_eq!(v1.network_public(&n.key_id).unwrap_err().code, ErrorCode::NotFound, "the erased key came back");
    assert_eq!(v1.user_view(&n.key_id, &root()).unwrap_err().code, ErrorCode::NotFound);
    assert_eq!(v1.erase_key(&n.key_id).unwrap_err().code, ErrorCode::NotFound);
}

// ---------------------------------------------------------------------------
// AC20 / AC26: per-user validator state sealed at rest
// (`Cggmp24Secp256k1Provider::with_user_state`).
// ---------------------------------------------------------------------------

/// The external high-water mark fencing `path` (kept next to it here; a
/// deployment keeps it on separate storage).
fn mark(path: &std::path::Path) -> std::sync::Arc<dyn oic_one_time_state_ledger::ExternalHighWater> {
    let mut hwm = path.as_os_str().to_owned();
    hwm.push(".hwm");
    std::sync::Arc::new(oic_one_time_state_ledger::FileHighWater::new(hwm))
}

/// A validator whose per-user state is sealed at `dir/<name>.user-state`.
fn stored(name: &str, seed: u64, dir: &std::path::Path, key: [u8; 32]) -> oic_crypto_provider_cggmp24_secp256k1::Cggmp24Secp256k1Provider {
    let path = dir.join(format!("{name}.user-state"));
    provider(EVM, name, seed).with_user_state(&path, oic_at_rest::AtRestKey::from_bytes(key), mark(&path)).unwrap()
}

fn reopen(name: &str, seed: u64, path: &std::path::Path, key: [u8; 32]) -> OicResult<oic_crypto_provider_cggmp24_secp256k1::Cggmp24Secp256k1Provider> {
    provider(EVM, name, seed).with_user_state(path, oic_at_rest::AtRestKey::from_bytes(key), mark(path))
}

/// AC20 (validator side, ECDSA): registration, rotation (addend share and
/// retired point) and the completed per-user aux info come back from the
/// sealed file after a restart. The reloaded validators sign with the user
/// without a new aux run, the retired share stays retired, and a signing
/// session writes nothing to the file.
#[test]
fn ac20_ecdsa_per_user_state_survives_a_restart_sealed_at_rest() {
    let dir = tempfile::tempdir().unwrap();
    let at_rest = [0x33; 32];
    let names = names("v", 3);
    let key_id = KeyId::unchecked("net-evm-sealed");
    let open_all = || -> Vec<_> { names.iter().enumerate().map(|(i, n)| stored(n, 300 + i as u64, dir.path(), at_rest)).collect() };
    let vs = open_all();
    let refs: Vec<_> = vs.iter().collect();
    let dkg = oic_crypto_provider_cggmp24_secp256k1::run_dkg(&refs, &ceremony(key_id.as_str(), &names, 2, 1), validator_primes()).unwrap();
    introduce(&refs, None);
    let view = enroll(&refs, &key_id, &share_key(EVM, 1));
    let first = user_with_aux(&refs, share_key(EVM, 1), &view, 1, validator_primes(), more_primes().swap_remove(15));
    let deal = share_key(EVM, 1).rotation_deal(&share_key(EVM, 2), &view, &mut rng(301)).unwrap();
    let rotated: Vec<UserKeyView> = refs.iter().map(|v| v.accept_user_deal(&key_id, &deal.public, &deal.shares[v.participant()]).unwrap()).collect();
    let user = first.rotated(share_key(EVM, 2), rotated[0].clone(), Box::new(rng(302))).unwrap();

    let path = dir.path().join("v1.user-state");
    let sealed_before = std::fs::read(&path).unwrap();
    let mut ledgers = Ledgers::default();
    let d = digest("before restart");
    let sig = sign(&key_id, &refs[..2], Some(&user), "before-restart", &payload(EVM, d), &evm_party(0, "op-0"), &mut ledgers).unwrap();
    assert!(k256_verify(view.address_key.as_slice(), &d, &sig));
    assert_eq!(std::fs::read(&path).unwrap(), sealed_before, "a signing session writes nothing to the per-user state");
    let before: Vec<UserKeyView> = refs.iter().map(|v| v.user_view(&key_id, &root()).unwrap()).collect();
    drop(refs);
    drop(vs);

    // The files are sealed: no root id, user point or address key in the clear.
    for n in &names {
        let bytes = std::fs::read(dir.path().join(format!("{n}.user-state"))).unwrap();
        assert!(oic_at_rest::is_sealed(&bytes));
        for needle in [root().as_bytes().to_vec(), view.user_point.0.clone(), rotated[0].user_point.0.clone(), view.address_key.0.clone(), root().to_hex().into_bytes()] {
            assert!(!bytes.windows(needle.len()).any(|w| w == needle.as_slice()), "{n} leaks state");
        }
    }

    // Restart: new instances reload the network share (its own sealing) and the per-user state.
    let vs = open_all();
    for v in &vs {
        let sealed = &dkg.sealed_shares.iter().find(|(p, _)| p == v.participant()).unwrap().1;
        v.load_share(&dkg.descriptor, v.participant(), sealed).unwrap();
    }
    let refs: Vec<_> = vs.iter().collect();
    introduce(&refs, Some(&user));
    let after: Vec<UserKeyView> = refs.iter().map(|v| v.user_view(&key_id, &root()).unwrap()).collect();
    assert_eq!(after, before, "the reloaded views are the ones sealed before the restart");

    // The addend share and the aux info survived: the rotated share signs
    // for X_u with the other pair, with no new aux run.
    let d = digest("after restart");
    let sig = sign(&key_id, &refs[1..], Some(&user), "after-restart", &payload(EVM, d), &evm_party(1, "op-1"), &mut ledgers).unwrap();
    assert!(k256_verify(view.address_key.as_slice(), &d, &sig));
    // The retired point stayed retired: rotating back to the first share is refused.
    let back = share_key(EVM, 2).rotation_deal(&share_key(EVM, 1), &after[0], &mut rng(303)).unwrap();
    assert_eq!(vs[0].accept_user_deal(&key_id, &back.public, &back.shares[vs[0].participant()]).unwrap_err().code, ErrorCode::ResourceConflict);

    // A file opens only with its own key, for its own participant and
    // scheme, and any changed byte is refused.
    assert_eq!(reopen("v1", 300, &path, [0x34; 32]).err().unwrap().code, ErrorCode::RecoveryRequired);
    assert_eq!(reopen("v2", 301, &path, at_rest).err().unwrap().code, ErrorCode::ScopeMismatch);
    let btc = provider(BTC, "v1", 300).with_user_state(&path, oic_at_rest::AtRestKey::from_bytes(at_rest), mark(&path));
    assert_eq!(btc.err().unwrap().code, ErrorCode::ScopeMismatch);
    let mut bytes = std::fs::read(&path).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    let tampered = dir.path().join("tampered");
    std::fs::write(&tampered, &bytes).unwrap();
    assert_eq!(reopen("v1", 300, &tampered, at_rest).err().unwrap().code, ErrorCode::RecoveryRequired);
    // The refused opens changed nothing for the running instance.
    assert_eq!(vs[0].user_view(&key_id, &root()).unwrap(), after[0]);
}

/// AC20 (validator side, ECDSA): restoring an older sealed copy of the
/// per-user state, or deleting it, is refused at the next open, so a
/// retired user share cannot sign again.
#[test]
fn ac20_ecdsa_restored_older_user_state_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let at_rest = [0x55; 32];
    let names = names("v", 3);
    let key_id = KeyId::unchecked("net-evm-rollback");
    let vs: Vec<_> = names.iter().enumerate().map(|(i, n)| stored(n, 400 + i as u64, dir.path(), at_rest)).collect();
    let refs: Vec<_> = vs.iter().collect();
    oic_crypto_provider_cggmp24_secp256k1::run_dkg(&refs, &ceremony(key_id.as_str(), &names, 2, 1), validator_primes()).unwrap();
    let view = enroll(&refs, &key_id, &share_key(EVM, 1));
    let path = dir.path().join("v1.user-state");
    let snapshot = std::fs::read(&path).unwrap();
    // The user rotates away from share 1: share 1's point is now retired.
    let deal = share_key(EVM, 1).rotation_deal(&share_key(EVM, 2), &view, &mut rng(401)).unwrap();
    for v in &refs {
        v.accept_user_deal(&key_id, &deal.public, &deal.shares[v.participant()]).unwrap();
    }
    drop(refs);
    drop(vs);

    // Restoring the pre-rotation copy is refused: it would revive share 1.
    std::fs::write(&path, &snapshot).unwrap();
    let err = reopen("v1", 400, &path, at_rest).err().unwrap();
    assert_eq!(err.code, ErrorCode::RecoveryRequired);
    assert!(err.detail.contains("restored from an older copy"), "{}", err.detail);
    // Deleting the file is refused too.
    std::fs::remove_file(&path).unwrap();
    assert_eq!(reopen("v1", 400, &path, at_rest).err().unwrap().code, ErrorCode::RecoveryRequired);
    // The current copy still opens, with the rotated point.
    let v2 = stored("v2", 401, dir.path(), at_rest);
    assert_ne!(v2.user_view(&key_id, &root()).unwrap().user_point, view.user_point);
}

/// AC26 (ECDSA) with sealed state: after a rotation (so the user has an
/// addend), v1 and v2 reshare to {v2, v3, n1} and v1 erases the key. v1's
/// file no longer holds the user; the user runs a per-user aux generation
/// with the new committee; n1 restarts and still holds its reshared addend
/// share and aux info, and signs with v3 and the user under the same `X_u`.
#[test]
fn ac26_ecdsa_committee_change_reshares_into_sealed_state_that_survives_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let at_rest = [0x44; 32];
    let names = names("v", 3);
    let key_id = KeyId::unchecked("net-evm-reshare-sealed");
    let vs: Vec<_> = names.iter().enumerate().map(|(i, n)| stored(n, 500 + i as u64, dir.path(), at_rest)).collect();
    let refs: Vec<_> = vs.iter().collect();
    oic_crypto_provider_cggmp24_secp256k1::run_dkg(&refs, &ceremony(key_id.as_str(), &names, 2, 1), validator_primes()).unwrap();
    let view = enroll(&refs, &key_id, &share_key(EVM, 1));
    let deal = share_key(EVM, 1).rotation_deal(&share_key(EVM, 2), &view, &mut rng(501)).unwrap();
    for v in &refs {
        v.accept_user_deal(&key_id, &deal.public, &deal.shares[v.participant()]).unwrap();
    }

    let n1 = stored("n1", 510, dir.path(), at_rest);
    let old = vs[0].network_public(&key_id).unwrap();
    let new_names = vec!["v2".to_string(), "v3".to_string(), "n1".to_string()];
    let c = ceremony(key_id.as_str(), &new_names, 2, 2);
    // Each member's own primes, in `new_names` order (read from the fixtures twice).
    let member_primes = || vec![validator_primes().swap_remove(1), validator_primes().swap_remove(2), more_primes().swap_remove(16)];
    let result = run_reshare(&[&vs[0], &vs[1]], &[&vs[1], &vs[2], &n1], &c, &old, member_primes()).unwrap();
    vs[0].erase_key(&key_id).unwrap();
    let reshared = n1.user_view(&key_id, &root()).unwrap();
    assert_eq!((reshared.key_epoch, &reshared.address_key), (Epoch(2), &view.address_key));

    // The departed validator's sealed file no longer holds the user.
    assert_eq!(reopen("v1", 500, &dir.path().join("v1.user-state"), at_rest).unwrap().user_view(&key_id, &root()).unwrap_err().code, ErrorCode::NotFound);

    // The user runs the new committee's per-user aux generation.
    let committee: Vec<_> = vec![&vs[1], &vs[2], &n1];
    introduce(&committee, None);
    let user = user_with_aux(&committee, share_key(EVM, 2), &reshared, 1, member_primes(), more_primes().swap_remove(17));

    // n1 restarts and reloads its reshared addend share and aux info.
    drop(committee);
    drop(n1);
    let n1 = stored("n1", 510, dir.path(), at_rest);
    let sealed = &result.sealed_shares.iter().find(|(p, _)| p == n1.participant()).unwrap().1;
    n1.load_share(&result.descriptor, n1.participant(), sealed).unwrap();
    assert_eq!(n1.user_view(&key_id, &root()).unwrap(), reshared);
    let signers: Vec<_> = vec![&vs[2], &n1];
    introduce(&signers, Some(&user));
    let d = digest("after reshare and restart");
    let sig = sign(&key_id, &signers, Some(&user), "after-reshare-restart", &payload(EVM, d), &evm_party(0, "op-reshare"), &mut Ledgers::default()).unwrap();
    assert!(k256_verify(view.address_key.as_slice(), &d, &sig));
}
