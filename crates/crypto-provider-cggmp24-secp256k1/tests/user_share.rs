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
    let tau = h_c("SW/tweak/v1", curve_tag(EVM), &[root().as_bytes()]);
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
    for f in [b"SW/schnorr/secp256k1/v1".as_slice(), &r, a, statement] {
        buf.extend_from_slice(&(f.len() as u32).to_be_bytes());
        buf.extend_from_slice(f);
    }
    let c = <Scalar as k256::elliptic_curve::ops::Reduce<k256::U256>>::reduce_bytes(&Sha256::digest(&buf));
    let s = k + c * y;
    [r, s.to_bytes().to_vec()].concat()
}

#[test]
fn registration_refuses_rogue_points_and_foreign_proofs() {
    let f = fx();
    let v = f.net.by_name(&["v1"])[0];
    let honest = share_key(EVM, 2).register(&root(), &mut rng(1)).unwrap();
    honest.verify().unwrap();
    // Rogue key: A = Y - X_net - tau*G with y known to the attacker. The
    // attacker can only prove knowledge of y, so the proof for A fails.
    let y = Scalar::from(4242u64);
    let tau = h_c("SW/tweak/v1", curve_tag(EVM), &[root().as_bytes()]);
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
    let btc = UserRegistration { scheme: BTC, ..honest.clone() };
    assert_eq!(btc.verify().unwrap_err().code, ErrorCode::InvalidSignature);
    assert_eq!(v.register_user(&net(), &btc).unwrap_err().code, ErrorCode::UnsupportedCapability, "an EVM instance refuses a Bitcoin registration");
    // Garbage proof, identity or malformed point.
    assert!(v.register_user(&net(), &UserRegistration { proof: Bytes(vec![0; 65]), ..honest.clone() }).is_err());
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
    // One share secret, two schemes: different user shares, tweaks, network keys and addresses.
    assert_ne!(share_key(BTC, 1).user_point(), share_key(EVM, 1).user_point());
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
