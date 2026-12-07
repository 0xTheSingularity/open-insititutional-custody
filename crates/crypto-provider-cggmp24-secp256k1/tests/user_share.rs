//! Super wallet user share on cggmp24: the user plus any `t` of the `n`
//! validators sign secp256k1 ECDSA under `X_u = A_u + X_net + tau_u*G`, and
//! the validators alone cannot.
//!
//! Each 5-of-7 network key and its registered user are set up once per test
//! binary: [`evm`] for `EcdsaSecp256k1Keccak256Prehashed` and [`btc`] for
//! `EcdsaSecp256k1Sha256dPrehashed`. Every test runs its own signing
//! sessions with its own ledgers. Messages move in waves: each wave hands
//! every party its messages in order, with the parties working in parallel.
//!
//! The Bitcoin test is ignored by default because it needs `bitcoind` and
//! `bitcoin-cli` (written against Bitcoin Core v28.1) on `PATH`:
//!
//! ```text
//! cargo test -p oic-crypto-provider-cggmp24-secp256k1 --test user_share -- --ignored
//! ```

use alloy_consensus::transaction::SignerRecoverable;
use alloy_consensus::TxEnvelope;
use alloy_eips::eip2718::Decodable2718;
use k256::ecdsa::signature::hazmat::PrehashVerifier;
use k256::ecdsa::{RecoveryId, Signature as EcdsaSignature, VerifyingKey};
use k256::elliptic_curve::sec1::ToEncodedPoint;
use k256::elliptic_curve::PrimeField;
use k256::{ProjectivePoint, Scalar};
use oic_adapter_bitcoin::address::{address_to_script, script_to_address, AddressNetwork};
use oic_adapter_bitcoin::tx::{txid_display, OutPoint, Transaction, TxIn, TxOut};
use oic_adapter_evm::tx::{LegacyTx, RawSignature};
use oic_canonical_encoding::sha256;
use oic_crypto_provider::*;
use oic_crypto_provider_cggmp24_secp256k1::user_share::*;
use oic_crypto_provider_cggmp24_secp256k1::*;
use oic_domain_types::*;
use oic_one_time_state_ledger::InMemoryLedger;
use oic_user_share::address::{evm_address, p2wpkh_program};
use oic_user_share::secp256k1::{account_key, UserShareKey};
use parking_lot::Mutex;
use rand::rngs::StdRng;
use rand::SeedableRng;
use std::collections::BTreeMap;
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

const NAMES: [&str; 7] = ["v1", "v2", "v3", "v4", "v5", "v6", "v7"];
const T: u16 = 5;
/// Anvil's (and Hardhat's) public test account 0, as the super wallet `W`.
const WALLET: &str = "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266";

fn pid(s: &str) -> ParticipantId {
    ParticipantId::unchecked(s)
}

fn sid(s: &str) -> SigningSessionId {
    SigningSessionId::unchecked(s)
}

fn root() -> RootId {
    RootId::from_canonical_address(WALLET).expect("root id")
}

fn net_key_id(scheme: SchemeId) -> KeyId {
    KeyId::unchecked(match scheme {
        SchemeId::EcdsaSecp256k1Keccak256Prehashed => "evm-net-1",
        _ => "btc-net-1",
    })
}

/// The user's share from a fixed passkey PRF output (a test secret).
fn user_key(byte: u8) -> UserShareKey {
    UserShareKey::derive(&root(), &ShareSecret::from_prf_output([byte; 32])).expect("user share")
}

/// The fixture's safe primes (see `tests/prime_fixture.rs`): sets 0 to 6
/// for v1 to v7 in the key ceremony, set 7 for the user and sets 8 to 14
/// for v1 to v7 in the user's auxiliary-info run.
fn primes() -> Vec<Primes> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/primes-128-user.json"
    );
    serde_json::from_str(&std::fs::read_to_string(path).expect("prime fixture"))
        .expect("prime fixture parses")
}

/// Hand every queued message to its recipients, wave by wave, until none is
/// left. `to(m, k)` says whether party `k` receives `m`; `feed(k, m)`
/// returns what party `k` sends next. Parties of one wave work in parallel;
/// each party gets its messages in queue order.
fn drive<M: Send + Sync>(
    parties: usize,
    mut queue: Vec<M>,
    to: impl Fn(&M, usize) -> bool + Sync,
    feed: impl Fn(usize, &M) -> Vec<M> + Sync,
) {
    while !queue.is_empty() {
        let wave = std::mem::take(&mut queue);
        let produced: Vec<Vec<M>> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..parties)
                .map(|k| {
                    let (wave, to, feed) = (&wave, &to, &feed);
                    scope.spawn(move || {
                        wave.iter()
                            .filter(|m| to(m, k))
                            .flat_map(|m| feed(k, m))
                            .collect::<Vec<M>>()
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().expect("party thread"))
                .collect()
        });
        queue.extend(produced.into_iter().flatten());
    }
}

/// One network key with its registered user.
struct Net {
    scheme: SchemeId,
    validators: Vec<Cggmp24Secp256k1Provider>,
    descriptor: KeyDescriptor,
    user: Cggmp24UserSigner,
    view: UserKeyView,
}

impl Net {
    fn key_id(&self) -> KeyId {
        self.descriptor.key_id.clone()
    }

    fn x_u(&self) -> Vec<u8> {
        self.view.address_key.0.clone()
    }

    fn payload(&self, digest: [u8; 32]) -> NativeSigningPayload {
        NativeSigningPayload {
            payload_index: 0,
            scheme_id: self.scheme,
            message_or_digest: Bytes(digest.to_vec()),
            required_key_id: self.view.user_key_id().key_id(),
            native_signing_context: "user-share-test".into(),
        }
    }
}

/// Key ceremony among v1..v7 (5 of 7) for `scheme`, the user's
/// registration at every validator, and the user's auxiliary-info run.
fn build_net(scheme: SchemeId) -> Net {
    let started = Instant::now();
    let validators: Vec<Cggmp24Secp256k1Provider> = (0..7)
        .map(|i| {
            Cggmp24Secp256k1Provider::for_scheme(
                scheme,
                pid(NAMES[i]),
                [0x40 + i as u8; 32],
                Box::new(StdRng::seed_from_u64(9000 + i as u64)),
            )
            .expect("provider")
        })
        .collect();
    let ceremony = KeygenCeremony {
        key_id: net_key_id(scheme),
        key_epoch: Epoch(1),
        institution_id: InstitutionId::unchecked("inst"),
        environment_id: EnvironmentId::unchecked("dev"),
        participants: NAMES.iter().map(|n| pid(n)).collect(),
        threshold: T,
        networks: vec![NetworkId::unchecked("devsim")],
        recovery_profile: "dkg".into(),
    };
    let mut all = primes();
    let user_primes = all.remove(7);
    let aux_primes: Vec<Primes> = all.drain(7..14).collect();
    let mut queue = Vec::new();
    for (p, pr) in validators.iter().zip(all) {
        queue.extend(p.dkg_start(&ceremony, pr).expect("dkg start"));
    }
    let finished: Mutex<BTreeMap<usize, KeyDescriptor>> = Mutex::new(BTreeMap::new());
    drive(
        7,
        queue,
        |m: &CeremonyMessage, k| {
            m.from != *validators[k].participant()
                && m.to
                    .as_ref()
                    .is_none_or(|to| to == validators[k].participant())
        },
        |k, m| {
            let step = validators[k]
                .dkg_receive(&ceremony.key_id, m)
                .expect("dkg receive");
            if let Some((d, _sealed)) = step.finished {
                finished.lock().insert(k, d);
            }
            step.outgoing
        },
    );
    let finished = finished.into_inner();
    assert_eq!(finished.len(), 7, "every validator finished the ceremony");
    let descriptor = finished[&0].clone();
    assert!(finished.values().all(|d| *d == descriptor));
    eprintln!(
        "[user_share] {scheme:?} 5-of-7 key ceremony: {:?}",
        started.elapsed()
    );

    let key = user_key(1);
    let registration = key
        .register(&root(), &mut StdRng::seed_from_u64(77))
        .expect("register");
    let views: Vec<UserKeyView> = validators
        .iter()
        .map(|v| {
            v.register_user(&descriptor.key_id, &registration)
                .expect("register_user")
        })
        .collect();
    assert!(
        views.iter().all(|v| *v == views[0]),
        "every validator returns the same view"
    );
    let view = views[0].clone();
    let user = Cggmp24UserSigner::new(key, view.clone(), Box::new(StdRng::seed_from_u64(31)))
        .expect("user signer");

    let started = Instant::now();
    let refs: Vec<&Cggmp24Secp256k1Provider> = validators.iter().collect();
    run_user_aux(&refs, &user, 1, aux_primes, user_primes).expect("user auxiliary info");
    eprintln!(
        "[user_share] {scheme:?} user auxiliary info (8 parties): {:?}",
        started.elapsed()
    );
    Net {
        scheme,
        validators,
        descriptor,
        user,
        view,
    }
}

fn evm() -> &'static Net {
    static NET: OnceLock<Net> = OnceLock::new();
    NET.get_or_init(|| build_net(SchemeId::EcdsaSecp256k1Keccak256Prehashed))
}

/// The Bitcoin key's ceremonies reuse the EVM key's prime sets. They are
/// public test primes; a real party uses fresh primes for every run.
fn btc() -> &'static Net {
    static NET: OnceLock<Net> = OnceLock::new();
    NET.get_or_init(|| build_net(SchemeId::EcdsaSecp256k1Sha256dPrehashed))
}

/// One ledger per party: the user and v1..v7.
struct Ledgers {
    user: InMemoryLedger,
    validators: Vec<InMemoryLedger>,
}

impl Ledgers {
    fn new() -> Self {
        Ledgers {
            user: InMemoryLedger::new(),
            validators: (0..7).map(|_| InMemoryLedger::new()).collect(),
        }
    }
}

/// What a session produced.
#[derive(Default)]
struct Run {
    shares: BTreeMap<ParticipantId, Bytes>,
    refused: Vec<String>,
}

/// A user session's ordered participant list: `validators` (indexes into
/// v1..v7) with the user inserted at position `user_at`.
fn set_of(net: &Net, validators: &[usize], user_at: usize) -> Vec<ParticipantId> {
    let mut set: Vec<ParticipantId> = validators
        .iter()
        .map(|k| net.validators[*k].participant().clone())
        .collect();
    set.insert(user_at, net.user.participant().clone());
    set
}

/// Start a user session at the user and at each of `validators`, then move
/// its messages until none is left.
#[allow(clippy::too_many_arguments)]
fn run_user_session(
    net: &Net,
    validators: &[usize],
    user_at: usize,
    session: &str,
    digest: [u8; 32],
    slot: &NativeNonceSlot,
    op: &OperationFamilyId,
    ledgers: &Ledgers,
) -> Run {
    run_split_session(
        net,
        validators,
        user_at,
        session,
        (digest, digest),
        slot,
        op,
        op,
        ledgers,
    )
}

/// [`run_user_session`], where the validators get `digests.0` and `op`, and
/// the user gets `digests.1` and `user_op`.
#[allow(clippy::too_many_arguments)]
fn run_split_session(
    net: &Net,
    validators: &[usize],
    user_at: usize,
    session: &str,
    digests: ([u8; 32], [u8; 32]),
    slot: &NativeNonceSlot,
    op: &OperationFamilyId,
    user_op: &OperationFamilyId,
    ledgers: &Ledgers,
) -> Run {
    let set = set_of(net, validators, user_at);
    let payload = net.payload(digests.0);
    let party = UserParty::new(net.view.user_key_id(), slot.clone(), op.clone());
    let run = Mutex::new(Run::default());
    let absorb = |who: &ParticipantId, step: OicResult<ProtocolStep>| -> Vec<PeerMessage> {
        match step {
            Ok(ProtocolStep::Send(m)) => m,
            Ok(ProtocolStep::Waiting) => Vec::new(),
            Ok(ProtocolStep::Share(b)) => {
                run.lock().shares.insert(who.clone(), b);
                Vec::new()
            }
            Ok(ProtocolStep::Aborted(r)) => {
                run.lock().refused.push(format!("{who}: aborted: {r}"));
                Vec::new()
            }
            Ok(ProtocolStep::Complete(_)) => panic!("cggmp24 never completes alone"),
            Err(e) => {
                run.lock()
                    .refused
                    .push(format!("{who}: {:?} {}", e.code, e.detail));
                Vec::new()
            }
        }
    };
    // Party k < validators.len() is that validator; the last is the user.
    let n = validators.len() + 1;
    let id = |k: usize| {
        if k < validators.len() {
            net.validators[validators[k]].participant()
        } else {
            net.user.participant()
        }
    };
    let mut queue = Vec::new();
    for (k, v) in validators.iter().enumerate() {
        let step = net.validators[*v].start_user_signing_session(
            &sid(session),
            &net.key_id(),
            &payload,
            &set,
            &party,
            &ledgers.validators[*v],
            Epoch(1),
        );
        queue.extend(absorb(id(k), step));
    }
    let step = net.user.start_session(
        &sid(session),
        &net.payload(digests.1),
        &set,
        slot,
        user_op,
        &ledgers.user,
    );
    queue.extend(absorb(net.user.participant(), step));
    drive(
        n,
        queue,
        |m: &PeerMessage, k| m.from != *id(k) && m.to.as_ref().is_none_or(|to| to == id(k)),
        |k, m| {
            let step = if k < validators.len() {
                let v = validators[k];
                net.validators[v].advance_protocol(&sid(session), m, &ledgers.validators[v])
            } else {
                net.user.advance(&sid(session), m, &ledgers.user)
            };
            absorb(id(k), step)
        },
    );
    run.into_inner()
}

fn slot(account: &str, nonce: u64) -> NativeNonceSlot {
    NativeNonceSlot {
        network: NetworkId::unchecked("evm-31337"),
        account: account.into(),
        nonce,
    }
}

fn op(s: &str) -> OperationFamilyId {
    OperationFamilyId::unchecked(s)
}

/// Run a user session with `validators` and the user at `user_at`, and
/// aggregate at the user (`aggregator == None`) or at that validator.
fn sign(
    net: &Net,
    validators: &[usize],
    user_at: usize,
    session: &str,
    digest: [u8; 32],
    aggregator: Option<usize>,
) -> SignatureBytes {
    let ledgers = Ledgers::new();
    let run = run_user_session(
        net,
        validators,
        user_at,
        session,
        digest,
        &slot(&hex::encode(evm_address(&net.x_u()).unwrap()), 7),
        &op(session),
        &ledgers,
    );
    assert!(run.refused.is_empty(), "{session}: {:?}", run.refused);
    assert_eq!(
        run.shares.len(),
        validators.len() + 1,
        "{session}: every party released a partial signature"
    );
    let shares: Vec<(ParticipantId, Bytes)> = run.shares.into_iter().collect();
    match aggregator {
        None => net
            .user
            .aggregate(&sid(session), &shares)
            .expect("user aggregates"),
        Some(v) => net.validators[v]
            .aggregate(&sid(session), &shares)
            .expect("validator aggregates"),
    }
}

/// k256 check of a 65-byte `r || s || recid` signature under the 33-byte
/// key: low `s`, valid, and the recovery id recovers the key. Returns the
/// recovered key's EVM address.
fn verify_k256(key: &[u8], digest: &[u8; 32], sig: &SignatureBytes) -> [u8; 20] {
    let vk = VerifyingKey::from_sec1_bytes(key).expect("key");
    let b = sig.bytes.as_slice();
    assert_eq!(b.len(), 65);
    let s = EcdsaSignature::from_slice(&b[..64]).expect("r and s in range");
    assert!(s.normalize_s().is_none(), "s must be low");
    vk.verify_prehash(digest, &s)
        .expect("k256 accepts the signature under X_u");
    let recovered = VerifyingKey::recover_from_prehash(
        digest,
        &s,
        RecoveryId::from_byte(b[64]).expect("recid"),
    )
    .expect("recovery");
    assert_eq!(recovered, vk, "the recovery id recovers X_u");
    evm_address(recovered.to_encoded_point(true).as_bytes()).expect("address")
}

fn digest(tag: &str) -> [u8; 32] {
    sha256(tag.as_bytes()).0
}

#[test]
fn user_plus_five_of_seven_validators_sign_for_the_user_address() {
    let net = evm();
    let x_u = net.x_u();
    // X_u is the public sum, so the address is known before any signature.
    assert_eq!(
        x_u,
        account_key(
            &root(),
            &net.view.user_point.0,
            &net.descriptor.public_key.bytes.0
        )
        .unwrap()
        .to_vec()
    );
    let address = evm_address(&x_u).unwrap();
    // Three 5-validator sets (one in another order, with the user in the
    // middle) and one 6-validator set.
    let sets: [(&[usize], usize, Option<usize>); 4] = [
        (&[0, 1, 2, 3, 4], 5, None),
        (&[2, 3, 4, 5, 6], 0, Some(4)),
        (&[6, 1, 4, 3, 0], 2, Some(6)),
        (&[0, 1, 2, 3, 4, 5], 3, None),
    ];
    for (n, (validators, user_at, aggregator)) in sets.iter().enumerate() {
        let d = digest(&format!("user-tx-{n}"));
        let sig = sign(
            net,
            validators,
            *user_at,
            &format!("user-sess-{n}"),
            d,
            *aggregator,
        );
        assert_eq!(
            verify_k256(&x_u, &d, &sig),
            address,
            "{validators:?}: recovers to X_u's EVM address"
        );
        net.validators[validators[0]]
            .verify_result(&net.view.address_public_key(), &net.payload(d), &sig)
            .expect("provider verifies under X_u");
        // The same signature is not a signature under the network key.
        assert_eq!(
            net.validators[0]
                .verify_result(&net.descriptor.public_key, &net.payload(d), &sig)
                .unwrap_err()
                .code,
            ErrorCode::InvalidSignature
        );
    }
}

#[test]
fn the_validators_alone_cannot_sign_for_the_user_key() {
    let net = evm();
    let d = digest("no-user");
    let payload = net.payload(d);
    let party = UserParty::new(net.view.user_key_id(), slot("acct", 1), op("op-no-user"));
    let validators_only: Vec<ParticipantId> = (0..5)
        .map(|k| net.validators[k].participant().clone())
        .collect();
    for k in 0..5 {
        let ledger = InMemoryLedger::new();
        let e = net.validators[k]
            .start_user_signing_session(
                &sid("no-user"),
                &net.key_id(),
                &payload,
                &validators_only,
                &party,
                &ledger,
                Epoch(1),
            )
            .unwrap_err();
        assert_eq!(e.code, ErrorCode::ScopeMismatch, "v{}: {}", k + 1, e.detail);
        assert!(
            e.detail.contains("without the user party"),
            "v{}: refused for its own reason: {}",
            k + 1,
            e.detail
        );
        assert!(
            ledger.snapshot().is_empty(),
            "refused before any one-time record"
        );
    }
    // Four validators and the user are below the threshold, on both sides.
    let four = set_of(net, &[0, 1, 2, 3], 4);
    let ledger = InMemoryLedger::new();
    let e = net.validators[0]
        .start_user_signing_session(
            &sid("four"),
            &net.key_id(),
            &payload,
            &four,
            &party,
            &ledger,
            Epoch(1),
        )
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::InvalidRequest, "{}", e.detail);
    let e = net
        .user
        .start_session(
            &sid("four"),
            &payload,
            &four,
            &party.nonce_slot,
            &party.operation,
            &ledger,
        )
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::InvalidRequest, "{}", e.detail);
    // A network-key session cannot take the user's payload.
    let e = net.validators[0]
        .start_signing_session(
            &sid("plain-user"),
            &net.key_id(),
            &payload,
            &validators_only,
            &ledger,
            Epoch(1),
        )
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::ScopeMismatch, "{}", e.detail);
    // What five validators can sign alone is a signature under X_net,
    // which is not a signature under X_u.
    let mut network_payload = payload.clone();
    network_payload.required_key_id = net.key_id();
    let ledgers: Vec<InMemoryLedger> = (0..5).map(|_| InMemoryLedger::new()).collect();
    let shares: Mutex<BTreeMap<ParticipantId, Bytes>> = Mutex::new(BTreeMap::new());
    let mut queue = Vec::new();
    for (k, ledger) in ledgers.iter().enumerate() {
        match net.validators[k]
            .start_signing_session(
                &sid("plain"),
                &net.key_id(),
                &network_payload,
                &validators_only,
                ledger,
                Epoch(1),
            )
            .expect("network session")
        {
            ProtocolStep::Send(m) => queue.extend(m),
            other => panic!("unexpected first step {other:?}"),
        }
    }
    drive(
        5,
        queue,
        |m: &PeerMessage, k| {
            m.from != validators_only[k] && m.to.as_ref().is_none_or(|to| *to == validators_only[k])
        },
        |k, m| match net.validators[k]
            .advance_protocol(&sid("plain"), m, &ledgers[k])
            .expect("advance")
        {
            ProtocolStep::Send(out) => out,
            ProtocolStep::Share(b) => {
                shares.lock().insert(validators_only[k].clone(), b);
                Vec::new()
            }
            _ => Vec::new(),
        },
    );
    let shares: Vec<(ParticipantId, Bytes)> = shares.into_inner().into_iter().collect();
    let sig = net.validators[0]
        .aggregate(&sid("plain"), &shares)
        .expect("network signature");
    net.validators[0]
        .verify_result(&net.descriptor.public_key, &network_payload, &sig)
        .expect("valid under X_net");
    assert_eq!(
        net.validators[0]
            .verify_result(&net.view.address_public_key(), &payload, &sig)
            .unwrap_err()
            .code,
        ErrorCode::InvalidSignature
    );
}

#[test]
fn user_signatures_are_low_s_and_the_high_s_twin_is_refused() {
    let net = evm();
    let d = digest("low-s");
    let sig = sign(net, &[1, 2, 3, 4, 5], 0, "low-s", d, None);
    verify_k256(&net.x_u(), &d, &sig);
    // (r, n - s) with the other recovery id is the same ECDSA signature in
    // its high-s form; the provider refuses it, as Ethereum (EIP-2) does.
    let ecdsa = EcdsaSignature::from_slice(&sig.bytes.0[..64]).unwrap();
    let high =
        EcdsaSignature::from_scalars(ecdsa.r().to_bytes(), (-*ecdsa.s().as_ref()).to_bytes())
            .unwrap();
    assert!(high.normalize_s().is_some(), "the twin is high-s");
    let mut twin = high.to_bytes().to_vec();
    twin.push(sig.bytes.0[64] ^ 1);
    let twin = SignatureBytes {
        scheme: sig.scheme,
        bytes: Bytes(twin),
    };
    let e = net.validators[0]
        .verify_result(&net.view.address_public_key(), &net.payload(d), &twin)
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::InvalidSignature, "{}", e.detail);
}

#[test]
fn an_eip155_transaction_signed_by_the_user_and_validators_recovers_to_the_user_address() {
    let net = evm();
    let address = evm_address(&net.x_u()).unwrap();
    let tx = LegacyTx {
        chain_id: 31337,
        nonce: 7,
        gas_price: 1_000_000_000,
        gas_limit: 21_000,
        to: [0x11; 20],
        value: 10u128.pow(15),
        data: Vec::new(),
    };
    let sig = sign(
        net,
        &[0, 2, 4, 5, 6],
        1,
        "eip155",
        tx.signing_digest(),
        Some(2),
    );
    let b = &sig.bytes.0;
    let raw = RawSignature {
        y_parity: b[64],
        r: b[..32].try_into().unwrap(),
        s: b[32..64].try_into().unwrap(),
    };
    let signed = tx.encode_signed(&raw);
    // alloy decodes the signed bytes as an EIP-155 legacy transaction and
    // recovers its sender.
    let env = TxEnvelope::decode_2718(&mut signed.as_slice()).expect("alloy decodes it");
    let legacy = env.as_legacy().expect("a legacy transaction");
    assert_eq!(
        legacy.tx().chain_id,
        Some(31337),
        "EIP-155 replay protection"
    );
    assert_eq!(
        env.recover_signer().expect("sender").0 .0,
        address,
        "the sender is X_u's address"
    );
    assert_eq!(
        oic_adapter_evm::address::address_from_sec1(&net.x_u()).unwrap(),
        address
    );
}

#[test]
fn a_second_operation_at_a_claimed_nonce_is_refused_before_any_share() {
    let net = evm();
    let ledgers = Ledgers::new();
    let s = slot("0xabc", 3);
    let first = run_user_session(
        net,
        &[0, 1, 2, 3, 4],
        5,
        "nonce-1",
        digest("nonce-1"),
        &s,
        &op("op-A"),
        &ledgers,
    );
    assert!(first.refused.is_empty(), "{:?}", first.refused);
    assert_eq!(first.shares.len(), 6);
    // Another operation at the same (chain, account, nonce): every party's
    // ledger refuses the claim before round 3, so no partial signature leaves.
    let second = run_user_session(
        net,
        &[0, 1, 2, 3, 4],
        5,
        "nonce-2",
        digest("nonce-2"),
        &s,
        &op("op-B"),
        &ledgers,
    );
    assert!(
        second.shares.is_empty(),
        "no party released a partial signature"
    );
    assert!(
        second
            .refused
            .iter()
            .any(|r| r.starts_with(net.user.participant().as_str())
                && r.contains("ResourceConflict")),
        "{:?}",
        second.refused
    );
    assert!(
        second
            .refused
            .iter()
            .any(|r| r.starts_with("v1") && r.contains("ResourceConflict")),
        "{:?}",
        second.refused
    );
}

#[test]
fn a_party_given_another_operation_or_digest_fails_before_any_claim() {
    let net = evm();
    let d = digest("split");
    // The user gets another operation, then another digest, than the
    // validators. The execution ids differ, so the round-1 proofs fail and
    // no party reaches round 3.
    let cases = [
        ("split-op", (d, d), "op-Y"),
        ("split-digest", (d, digest("split-other")), "op-X"),
    ];
    for (session, digests, user_op) in cases {
        let ledgers = Ledgers::new();
        let s = slot("0xdef", 9);
        let run = run_split_session(
            net,
            &[0, 1, 2, 3, 4],
            5,
            session,
            digests,
            &s,
            &op("op-X"),
            &op(user_op),
            &ledgers,
        );
        assert!(
            run.shares.is_empty(),
            "{session}: no party released a partial signature"
        );
        assert!(
            !run.refused.is_empty(),
            "{session}: the session failed somewhere"
        );
        // Nothing claimed the slot: every ledger still lets any operation claim it.
        assert!(
            ledgers.user.claim_native_nonce(&s, &op("op-probe")).is_ok(),
            "{session}: the user claimed nothing"
        );
        for v in 0..5 {
            assert!(
                ledgers.validators[v]
                    .claim_native_nonce(&s, &op("op-probe"))
                    .is_ok(),
                "{session}: v{} claimed nothing",
                v + 1
            );
        }
    }
}

#[test]
fn a_user_session_refuses_a_payload_for_another_key() {
    let net = evm();
    let set = set_of(net, &[0, 1, 2, 3, 4], 5);
    let mut payload = net.payload(digest("other-key"));
    payload.required_key_id = net.key_id();
    let party = UserParty::new(net.view.user_key_id(), slot("acct", 2), op("op-other-key"));
    let ledger = InMemoryLedger::new();
    let e = net.validators[0]
        .start_user_signing_session(
            &sid("other-key"),
            &net.key_id(),
            &payload,
            &set,
            &party,
            &ledger,
            Epoch(1),
        )
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::ScopeMismatch, "{}", e.detail);
    let e = net
        .user
        .start_session(
            &sid("other-key"),
            &payload,
            &set,
            &party.nonce_slot,
            &party.operation,
            &ledger,
        )
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::ScopeMismatch, "{}", e.detail);
    // The Bitcoin user key's payload at the EVM validators is another scheme.
    let btc_payload = NativeSigningPayload {
        scheme_id: SchemeId::EcdsaSecp256k1Sha256dPrehashed,
        ..net.payload(digest("other-scheme"))
    };
    let e = net.validators[0]
        .start_user_signing_session(
            &sid("other-scheme"),
            &net.key_id(),
            &btc_payload,
            &set,
            &party,
            &ledger,
            Epoch(1),
        )
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::UnsupportedCapability, "{}", e.detail);
    assert!(
        ledger.snapshot().is_empty(),
        "refused before any one-time record"
    );
}

#[test]
fn registration_and_auxiliary_info_refusals() {
    let net = evm();
    let v1 = &net.validators[0];
    let other = user_key(2);
    let mut reg = other
        .register(&root(), &mut StdRng::seed_from_u64(5))
        .unwrap();
    // Another point for a registered root is refused; the same one is idempotent.
    assert_eq!(
        v1.register_user(&net.key_id(), &reg).unwrap_err().code,
        ErrorCode::ResourceConflict
    );
    let again = user_key(1)
        .register(&root(), &mut StdRng::seed_from_u64(6))
        .unwrap();
    assert_eq!(v1.register_user(&net.key_id(), &again).unwrap(), net.view);
    assert_eq!(v1.user_view(&net.key_id(), &root()).unwrap(), net.view);
    // A bad proof, an unknown key and an unknown root.
    reg.proof.0[40] ^= 1;
    assert_eq!(
        v1.register_user(&net.key_id(), &reg).unwrap_err().code,
        ErrorCode::InvalidSignature
    );
    assert_eq!(
        v1.register_user(&KeyId::unchecked("nope"), &again)
            .unwrap_err()
            .code,
        ErrorCode::NotFound
    );
    let stranger =
        RootId::from_canonical_address("0x70997970c51812dc3a010c7d01b50e0d17dc79c8").unwrap();
    assert_eq!(
        v1.user_view(&net.key_id(), &stranger).unwrap_err().code,
        ErrorCode::NotFound
    );
    let p = primes().remove(0);
    assert_eq!(
        v1.user_aux_start(&net.key_id(), &stranger, 1, p.clone())
            .unwrap_err()
            .code,
        ErrorCode::NotFound
    );
    // The user's run is done: a second one, or a reused attempt, is refused.
    assert_eq!(
        v1.user_aux_start(&net.key_id(), &root(), 1, p.clone())
            .unwrap_err()
            .code,
        ErrorCode::ResourceConflict
    );
    assert_eq!(
        net.user.aux_start(1, p).unwrap_err().code,
        ErrorCode::ResourceConflict
    );
    // A message for a run that is not running here is refused.
    let msg = UserAuxMessage {
        network_key_id: net.key_id(),
        key_epoch: net.view.key_epoch,
        root_id: root(),
        attempt: 2,
        from: pid("v2"),
        to: None,
        payload: Bytes(b"{}".to_vec()),
    };
    assert_eq!(
        v1.user_aux_receive(&msg).unwrap_err().code,
        ErrorCode::NotFound
    );
}

// ---------------------------------------------------------------------------
// The user signer's checks of a view, on a synthetic 3-of-5 sharing (fast)
// ---------------------------------------------------------------------------

fn point_bytes(p: &ProjectivePoint) -> Bytes {
    Bytes(p.to_affine().to_encoded_point(true).as_bytes().to_vec())
}

/// A 3-of-5 sharing of `x_net` with evaluation points 1..5, and the user of
/// `user_key(byte)`, as the view the validators would return.
fn synthetic_view(byte: u8) -> UserKeyView {
    let coeffs = [
        Scalar::from(11u64),
        Scalar::from(22u64),
        Scalar::from(33u64),
    ];
    let f = |x: Scalar| coeffs.iter().rev().fold(Scalar::ZERO, |acc, c| acc * x + c);
    let committee: Vec<ParticipantId> = NAMES[..5].iter().map(|n| pid(n)).collect();
    let eval: Vec<Scalar> = (1..=5u64).map(Scalar::from).collect();
    let network_key = point_bytes(&(ProjectivePoint::GENERATOR * f(Scalar::ZERO)));
    let user_point = Bytes(user_key(byte).user_point().to_vec());
    let address_key = Bytes(
        account_key(&root(), &user_point.0, &network_key.0)
            .unwrap()
            .to_vec(),
    );
    UserKeyView {
        scheme: SchemeId::EcdsaSecp256k1Keccak256Prehashed,
        root_id: root(),
        network_key_id: KeyId::unchecked("synthetic"),
        key_epoch: Epoch(1),
        committee,
        threshold: 3,
        network_key,
        public_shares: eval
            .iter()
            .map(|x| point_bytes(&(ProjectivePoint::GENERATOR * f(*x))))
            .collect(),
        eval_points: eval.iter().map(|x| Bytes(x.to_repr().to_vec())).collect(),
        user_point,
        address_key,
    }
}

fn signer_refusal(view: UserKeyView, key_byte: u8) -> ErrorCode {
    Cggmp24UserSigner::new(user_key(key_byte), view, Box::new(StdRng::seed_from_u64(1)))
        .map(|_| ())
        .unwrap_err()
        .code
}

#[test]
fn the_user_signer_checks_the_view_it_is_given() {
    let good = synthetic_view(1);
    let signer = Cggmp24UserSigner::new(
        user_key(1),
        good.clone(),
        Box::new(StdRng::seed_from_u64(1)),
    )
    .expect("a consistent view");
    assert_eq!(signer.participant(), &user_participant_id(&root()));
    assert_eq!(good.aux_parties()[0], user_participant_id(&root()));
    assert_eq!(&good.aux_parties()[1..], &good.committee[..]);
    // Another user's key.
    assert_eq!(signer_refusal(good.clone(), 2), ErrorCode::ScopeMismatch);
    // An address key that is not A_u + X_net + tau_u*G.
    let mut v = good.clone();
    v.address_key = synthetic_view(2).address_key;
    assert_eq!(signer_refusal(v, 1), ErrorCode::ScopeMismatch);
    // Public shares that do not interpolate to X_net.
    let mut v = good.clone();
    v.public_shares.swap(0, 1);
    assert_eq!(signer_refusal(v, 1), ErrorCode::ScopeMismatch);
    // Lists of different lengths, a threshold outside 2..=n, a user party in the committee.
    let mut v = good.clone();
    v.eval_points.pop();
    assert_eq!(signer_refusal(v, 1), ErrorCode::InvalidRequest);
    for t in [1u16, 6] {
        let mut v = good.clone();
        v.threshold = t;
        assert_eq!(
            signer_refusal(v, 1),
            ErrorCode::InvalidRequest,
            "threshold {t}"
        );
    }
    let mut v = good.clone();
    v.committee[4] = user_participant_id(&root());
    assert_eq!(signer_refusal(v, 1), ErrorCode::InvalidRequest);
    // A scheme this backend does not sign.
    let mut v = good;
    v.scheme = SchemeId::Ed25519Pure;
    assert_eq!(signer_refusal(v, 1), ErrorCode::UnsupportedCapability);
}

#[test]
fn ceremonies_refuse_user_party_ids() {
    let p = Cggmp24Secp256k1Provider::new(pid("v1"), [1; 32], Box::new(StdRng::seed_from_u64(2)));
    let ceremony = KeygenCeremony {
        key_id: KeyId::unchecked("k"),
        key_epoch: Epoch(1),
        institution_id: InstitutionId::unchecked("inst"),
        environment_id: EnvironmentId::unchecked("dev"),
        participants: vec![pid("v1"), pid("v2"), user_participant_id(&root())],
        threshold: 2,
        networks: vec![NetworkId::unchecked("devsim")],
        recovery_profile: "dkg".into(),
    };
    let mut network_primes: Vec<Primes> =
        serde_json::from_str(include_str!("fixtures/primes-128.json")).unwrap();
    let e = p
        .dkg_start(&ceremony, network_primes.remove(0))
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::InvalidRequest, "{}", e.detail);
}

// ---------------------------------------------------------------------------
// Bitcoin: a P2WPKH spend under X_u, accepted by Bitcoin Core in regtest
// ---------------------------------------------------------------------------

const NEEDS_CORE: &str = "needs bitcoind and bitcoin-cli (Bitcoin Core) on PATH";

/// A throwaway `bitcoind -regtest` with its own data directory and RPC port.
struct Node {
    child: Child,
    datadir: PathBuf,
    rpcport: u16,
}

impl Node {
    fn start(name: &str) -> Self {
        let datadir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("user-share-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&datadir);
        std::fs::create_dir_all(&datadir).expect("create datadir");
        let rpcport = TcpListener::bind("127.0.0.1:0")
            .and_then(|l| l.local_addr())
            .map(|a| a.port())
            .expect("a free local port");
        let child = Command::new("bitcoind")
            .arg("-regtest")
            .arg(format!("-datadir={}", datadir.display()))
            .arg(format!("-rpcport={rpcport}"))
            .args([
                "-server=1",
                "-listen=0",
                "-rpcbind=127.0.0.1",
                "-rpcallowip=127.0.0.1",
                "-fallbackfee=0.0002",
                "-printtoconsole=0",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect(NEEDS_CORE);
        let node = Node {
            child,
            datadir,
            rpcport,
        };
        let deadline = Instant::now() + Duration::from_secs(60);
        while node.try_cli(&["getblockcount"]).is_err() {
            assert!(
                Instant::now() < deadline,
                "bitcoind did not answer within 60 s"
            );
            std::thread::sleep(Duration::from_millis(200));
        }
        node
    }

    fn try_cli(&self, args: &[&str]) -> Result<String, String> {
        let output = Command::new("bitcoin-cli")
            .arg("-regtest")
            .arg(format!("-datadir={}", self.datadir.display()))
            .arg(format!("-rpcport={}", self.rpcport))
            .args(args)
            .output()
            .expect(NEEDS_CORE);
        let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).trim().to_owned();
        if output.status.success() {
            Ok(text(&output.stdout))
        } else {
            Err(text(&output.stderr))
        }
    }

    fn cli(&self, args: &[&str]) -> String {
        self.try_cli(args)
            .unwrap_or_else(|e| panic!("bitcoin-cli {args:?}: {e}"))
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.try_cli(&["stop"]);
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            match self.child.try_wait() {
                Ok(Some(_)) => break,
                _ if Instant::now() > deadline => {
                    let _ = self.child.kill();
                    let _ = self.child.wait();
                    break;
                }
                _ => std::thread::sleep(Duration::from_millis(100)),
            }
        }
        let _ = std::fs::remove_dir_all(&self.datadir);
    }
}

#[test]
#[ignore = "needs bitcoind and bitcoin-cli (Bitcoin Core 28.1) on PATH"]
fn a_p2wpkh_spend_signed_by_the_user_and_five_validators_is_accepted_by_bitcoin_core() {
    let net = btc();
    let x_u = net.x_u();
    let program = p2wpkh_program(&x_u).unwrap();
    let mut script = vec![0x00, 0x14];
    script.extend_from_slice(&program);
    let address = script_to_address(&script, AddressNetwork::Regtest).unwrap();
    assert!(address.starts_with("bcrt1q"), "{address}");

    let node = Node::start("p2wpkh");
    node.cli(&["createwallet", "miner"]);
    let miner = node.cli(&["-rpcwallet=miner", "getnewaddress"]);
    node.cli(&["generatetoaddress", "101", &miner]);
    // Fund X_u's address and read the coin back while it is in the mempool.
    let funding_id = node.cli(&["-rpcwallet=miner", "sendtoaddress", &address, "1.0"]);
    let funding =
        Transaction::decode(&hex::decode(node.cli(&["getrawtransaction", &funding_id])).unwrap())
            .unwrap();
    let (vout, coin) = funding
        .outputs
        .iter()
        .enumerate()
        .find(|(_, o)| o.script_pubkey == script)
        .expect("an output pays X_u");
    let prevout = OutPoint {
        txid: funding.txid(),
        vout: vout as u32,
    };
    node.cli(&["generatetoaddress", "1", &miner]);

    // Spend it back to the miner, signed by the user and v1, v3, v5, v6, v7.
    let mut spend = Transaction {
        version: 2,
        inputs: vec![TxIn {
            prevout,
            script_sig: Vec::new(),
            sequence: 0xffff_fffd,
            witness: Vec::new(),
        }],
        outputs: vec![TxOut {
            value: coin.value - 10_000,
            script_pubkey: address_to_script(&miner, AddressNetwork::Regtest).unwrap(),
        }],
        lock_time: 0,
    };
    let sighash = spend.p2wpkh_sighash_all(0, &program, coin.value).unwrap();
    let ledgers = Ledgers::new();
    let s = NativeNonceSlot {
        network: NetworkId::unchecked("bitcoin-regtest"),
        account: prevout.display(),
        nonce: 0,
    };
    let run = run_user_session(
        net,
        &[0, 2, 4, 5, 6],
        2,
        "p2wpkh",
        sighash,
        &s,
        &op("btc-spend"),
        &ledgers,
    );
    assert!(run.refused.is_empty(), "{:?}", run.refused);
    let shares: Vec<(ParticipantId, Bytes)> = run.shares.into_iter().collect();
    let sig = net
        .user
        .aggregate(&sid("p2wpkh"), &shares)
        .expect("signature under X_u");
    let ecdsa = EcdsaSignature::from_slice(&sig.bytes.0[..64]).unwrap();
    let mut witness_sig = ecdsa.to_der().as_bytes().to_vec();
    witness_sig.push(0x01); // SIGHASH_ALL
    spend.inputs[0].witness = vec![witness_sig, x_u.clone()];

    let raw = hex::encode(spend.encode());
    let verdict = node.cli(&["testmempoolaccept", &format!("[\"{raw}\"]")]);
    assert!(
        verdict.contains("\"allowed\": true"),
        "Bitcoin Core refused the spend: {verdict}"
    );
    assert_eq!(
        node.cli(&["sendrawtransaction", &raw]),
        txid_display(&spend.txid())
    );
    node.cli(&["generatetoaddress", "1", &miner]);
    let spent = node.cli(&["gettxout", &txid_display(&prevout.txid), &vout.to_string()]);
    assert!(
        spent.is_empty() || spent == "null",
        "X_u's coin is spent: {spent}"
    );
    let out = node.cli(&["gettxout", &txid_display(&spend.txid()), "0"]);
    assert!(
        out.contains("\"confirmations\": 1"),
        "the spend is in a block: {out}"
    );
}
