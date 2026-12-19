//! O05.05 (uvm#2471): committee membership and key epoch, checked before a
//! validator-only threshold session and on every round message. Not
//! audited; never use with real funds.
//!
//! The roster is the proposed four validators with threshold three. Each
//! three-member subset signs through the FROST(Ed25519) provider's own
//! signing session and the signature is verified with `ed25519-dalek`; no
//! user party takes part. Every refused set (four singletons, six pairs,
//! duplicates, a foreign member, the user party, mixed epochs, a rotated
//! committee) is refused by [`Committee::admit`] before any provider call,
//! so no ledger is written and no signature exists. The EVM executor's
//! cggmp24 roster is O01's; a four-party cggmp24 key needs a fourth primes
//! fixture.
//!
//! Verify: `cargo test --locked -p oic-cosign --test o05_committee`
mod o05_support;

use o05_support::*;
use oic_cosign::finalized::*;
use oic_crypto_provider::*;
use oic_crypto_provider_frost_ed25519::{
    build_signing_package, run_dkg, FrostEd25519Provider, PROTOCOL_VERSION,
};
use oic_domain_types::*;
use oic_one_time_state_ledger::InMemoryLedger;
use rand::rngs::StdRng;
use rand::SeedableRng;

const EXECUTOR: &str = "key-exec-ed25519";
const NAMES: [&str; 4] = ["va", "vb", "vc", "vd"];

fn pid(s: &str) -> ParticipantId {
    ParticipantId::unchecked(s)
}

struct Fixture {
    providers: Vec<FrostEd25519Provider>,
    public_key: PublicKey,
    committee: Committee,
}

/// A fresh 3-of-4 FROST key and its roster.
fn fixture() -> Fixture {
    let providers: Vec<FrostEd25519Provider> = NAMES
        .iter()
        .enumerate()
        .map(|(i, n)| {
            FrostEd25519Provider::new(
                pid(n),
                [i as u8 + 1; 32],
                Box::new(StdRng::seed_from_u64(500 + i as u64)),
            )
            .unwrap()
        })
        .collect();
    let refs: Vec<&FrostEd25519Provider> = providers.iter().collect();
    let result = run_dkg(
        &refs,
        &KeygenCeremony {
            key_id: KeyId::unchecked(EXECUTOR),
            key_epoch: Epoch(1),
            institution_id: InstitutionId::unchecked("inst"),
            environment_id: EnvironmentId::unchecked("dev"),
            participants: NAMES.iter().map(|n| pid(n)).collect(),
            threshold: 3,
            networks: vec![NetworkId::unchecked("solana-devnet")],
            recovery_profile: "dkg".into(),
        },
    )
    .unwrap();
    let committee = Committee::new(
        NAMES.iter().map(|n| pid(n)).collect(),
        3,
        Epoch(1),
        KeyId::unchecked(EXECUTOR),
    )
    .unwrap();
    Fixture {
        providers,
        public_key: result.descriptor.public_key,
        committee,
    }
}

fn binding(committee: &Committee) -> Binding {
    let slot = NativeNonceSlot {
        network: NetworkId::unchecked("solana-devnet"),
        account: "fee-payer".into(),
        nonce: 5,
    };
    KeyedCut(CUT_KEY).sign(sample(committee.id(), EXECUTOR, slot))
}

fn seats(names: &[&str]) -> Vec<Seat> {
    names
        .iter()
        .map(|n| Seat {
            participant: pid(n),
            key_epoch: Epoch(1),
        })
        .collect()
}

fn payload(msg: &[u8]) -> NativeSigningPayload {
    NativeSigningPayload {
        payload_index: 0,
        scheme_id: SchemeId::Ed25519Pure,
        message_or_digest: Bytes(msg.to_vec()),
        required_key_id: KeyId::unchecked(EXECUTOR),
        native_signing_context: "solana-message-v0".into(),
    }
}

/// What one admitted session produced.
struct Outcome {
    signature: SignatureBytes,
    /// Rounds each validator took part in; the user takes part in none.
    validator_rounds: usize,
    messages_checked: usize,
}

/// Admit `names` for `binding`, then run the providers' own threshold
/// session over exactly the admitted members, checking every message with
/// [`Admitted::check_peer`] and relayed packages with
/// [`Admitted::check_relayed`].
fn admitted_session(
    f: &Fixture,
    ledgers: &[InMemoryLedger],
    b: &Binding,
    names: &[&str],
    session: &str,
    msg: &[u8],
) -> Result<Outcome, CommitteeRefusal> {
    let admitted = f.committee.admit(b, &seats(names))?;
    let session = SigningSessionId::unchecked(session);
    let signers: Vec<(&FrostEd25519Provider, &InMemoryLedger)> = admitted
        .participants
        .iter()
        .map(|p| {
            let i = NAMES.iter().position(|n| pid(n) == *p).unwrap();
            (&f.providers[i], &ledgers[i])
        })
        .collect();
    let mut round1 = Vec::new();
    for (s, ledger) in &signers {
        match s
            .start_signing_session(
                &session,
                &KeyId::unchecked(EXECUTOR),
                &payload(msg),
                &admitted.participants,
                *ledger,
                Epoch(1),
            )
            .unwrap()
        {
            ProtocolStep::Send(m) => round1.extend(m),
            other => panic!("unexpected {other:?}"),
        }
    }
    let mut checked = 0;
    for m in &round1 {
        admitted.check_peer(m)?;
        checked += 1;
        for (s, ledger) in signers.iter().filter(|(s, _)| *s.participant() != m.from) {
            assert_eq!(
                s.advance_protocol(&session, m, *ledger).unwrap(),
                ProtocolStep::Waiting
            );
        }
    }
    let commitments: Vec<(ParticipantId, Bytes)> = round1
        .iter()
        .map(|m| (m.from.clone(), m.payload.clone()))
        .collect();
    let package = build_signing_package(&commitments, msg).unwrap();
    let mut shares = Vec::new();
    for (s, ledger) in &signers {
        let m = PeerMessage {
            session_id: session.clone(),
            key_id: KeyId::unchecked(EXECUTOR),
            key_epoch: Epoch(1),
            from: pid("relay"),
            from_generation: Epoch(1),
            to: Some(s.participant().clone()),
            round: 2,
            sequence: 1,
            protocol_version: PROTOCOL_VERSION.into(),
            payload: package.clone(),
        };
        admitted.check_relayed(&m)?;
        checked += 1;
        match s.advance_protocol(&session, &m, *ledger).unwrap() {
            ProtocolStep::Share(b) => shares.push((s.participant().clone(), b)),
            other => panic!("unexpected {other:?}"),
        }
    }
    let signature = signers[0].0.aggregate(&session, &shares).unwrap();
    Ok(Outcome {
        signature,
        validator_rounds: 2,
        messages_checked: checked,
    })
}

fn dalek_verify(pk: &PublicKey, msg: &[u8], sig: &SignatureBytes) {
    let vk =
        ed25519_dalek::VerifyingKey::from_bytes(pk.bytes.as_slice().try_into().unwrap()).unwrap();
    vk.verify_strict(
        msg,
        &ed25519_dalek::Signature::from_slice(sig.bytes.as_slice()).unwrap(),
    )
    .unwrap();
}

fn fresh_ledgers() -> Vec<InMemoryLedger> {
    (0..4).map(|_| InMemoryLedger::new()).collect()
}

#[test]
fn each_three_of_four_subset_signs_independently() {
    let mut results = Vec::new();
    for subset in [
        ["va", "vb", "vc"],
        ["va", "vb", "vd"],
        ["va", "vc", "vd"],
        ["vb", "vc", "vd"],
    ] {
        // A fresh key, roster and ledgers for every subset.
        let f = fixture();
        let ledgers = fresh_ledgers();
        let msg = format!("o05.05 {}", subset.join(""));
        let out = admitted_session(
            &f,
            &ledgers,
            &binding(&f.committee),
            &subset,
            &format!("s-{}", subset.join("")),
            msg.as_bytes(),
        )
        .unwrap();
        dalek_verify(&f.public_key, msg.as_bytes(), &out.signature);
        // Three round-1 broadcasts and three round-2 packages, all checked.
        assert_eq!(out.messages_checked, 6);
        assert_eq!(out.validator_rounds, 2);
        results.push((subset.join(""), f.committee.executor().as_str().to_string()));
    }
    assert_eq!(results.len(), 4);
}

#[test]
fn singletons_pairs_duplicates_foreigners_and_mixed_epochs_get_no_signature() {
    let f = fixture();
    let ledgers = fresh_ledgers();
    let b = binding(&f.committee);
    let mut refused = 0;
    let mut expect = |names: Vec<Seat>, want: CommitteeRefusal| {
        let names_str: Vec<String> = names
            .iter()
            .map(|s| s.participant.as_str().to_string())
            .collect();
        assert_eq!(
            f.committee.admit(&b, &names).unwrap_err(),
            want,
            "{names_str:?}"
        );
        refused += 1;
    };
    for one in NAMES {
        expect(
            seats(&[one]),
            CommitteeRefusal::Insufficient { have: 1, need: 3 },
        );
    }
    for (i, a) in NAMES.iter().enumerate() {
        for c in &NAMES[i + 1..] {
            expect(
                seats(&[a, c]),
                CommitteeRefusal::Insufficient { have: 2, need: 3 },
            );
        }
    }
    expect(
        seats(&["va", "va", "vb"]),
        CommitteeRefusal::Duplicate(pid("va")),
    );
    expect(
        seats(&["va", "vb", "vc", "vc"]),
        CommitteeRefusal::Duplicate(pid("vc")),
    );
    expect(
        seats(&["va", "vb", "vx"]),
        CommitteeRefusal::Unknown(pid("vx")),
    );
    // The user party is not a member: it contributes no signing rounds.
    expect(
        seats(&["va", "vb", "sw-user:11"]),
        CommitteeRefusal::Unknown(pid("sw-user:11")),
    );
    let mut mixed = seats(&["va", "vb", "vc"]);
    mixed[2].key_epoch = Epoch(2);
    expect(
        mixed,
        CommitteeRefusal::MixedEpoch {
            participant: pid("vc"),
            epoch: Epoch(2),
        },
    );
    assert_eq!(refused, 4 + 6 + 5);

    // A session at another key epoch, a rotated committee or another
    // executor is refused whatever the participants.
    let mut other_epoch = b.clone();
    other_epoch.key_epoch = Epoch(2);
    assert_eq!(
        f.committee.admit(&other_epoch, &seats(&["va", "vb", "vc"])),
        Err(CommitteeRefusal::WrongEpoch {
            binding: Epoch(2),
            committee: Epoch(1)
        })
    );
    let rotated = Committee::new(
        ["va", "vb", "vc", "ve"].iter().map(|n| pid(n)).collect(),
        3,
        Epoch(1),
        KeyId::unchecked(EXECUTOR),
    )
    .unwrap();
    assert_ne!(rotated.id(), f.committee.id());
    assert_eq!(
        rotated.admit(&b, &seats(&["va", "vb", "vc"])),
        Err(CommitteeRefusal::WrongCommittee)
    );
    let mut other_key = b.clone();
    other_key.executor = KeyId::unchecked("key-other");
    assert_eq!(
        f.committee.admit(&other_key, &seats(&["va", "vb", "vc"])),
        Err(CommitteeRefusal::WrongExecutor)
    );

    // The negative sets ran through the session helper too: none reached a provider.
    for names in [
        &["va"][..],
        &["va", "vb"],
        &["va", "va", "vb"],
        &["va", "vb", "vx"],
    ] {
        assert!(admitted_session(&f, &ledgers, &b, names, "neg", b"no").is_err());
    }
    assert!(
        ledgers.iter().all(|l| l.sequence() == 0),
        "no one-time state was allocated"
    );
}

#[test]
fn round_messages_from_outside_the_subset_or_epoch_are_refused() {
    let f = fixture();
    let admitted = f
        .committee
        .admit(&binding(&f.committee), &seats(&["va", "vb", "vc"]))
        .unwrap();
    let message = |from: &str, to: Option<&str>, epoch: u64, key: &str| PeerMessage {
        session_id: SigningSessionId::unchecked("s"),
        key_id: KeyId::unchecked(key),
        key_epoch: Epoch(epoch),
        from: pid(from),
        from_generation: Epoch(1),
        to: to.map(pid),
        round: 1,
        sequence: 1,
        protocol_version: PROTOCOL_VERSION.into(),
        payload: Bytes(vec![1]),
    };
    assert_eq!(
        admitted.check_peer(&message("vb", None, 1, EXECUTOR)),
        Ok(())
    );
    assert_eq!(
        admitted.check_peer(&message("vb", Some("vc"), 1, EXECUTOR)),
        Ok(())
    );
    // vd is a committee member but not in this session.
    assert_eq!(
        admitted.check_peer(&message("vd", None, 1, EXECUTOR)),
        Err(CommitteeRefusal::Unknown(pid("vd")))
    );
    assert_eq!(
        admitted.check_peer(&message("vb", Some("vd"), 1, EXECUTOR)),
        Err(CommitteeRefusal::Unknown(pid("vd")))
    );
    assert_eq!(
        admitted.check_peer(&message("sw-user:11", None, 1, EXECUTOR)),
        Err(CommitteeRefusal::Unknown(pid("sw-user:11")))
    );
    assert_eq!(
        admitted.check_peer(&message("vb", None, 2, EXECUTOR)),
        Err(CommitteeRefusal::MixedEpoch {
            participant: pid("vb"),
            epoch: Epoch(2)
        })
    );
    assert_eq!(
        admitted.check_peer(&message("vb", None, 1, "key-other")),
        Err(CommitteeRefusal::WrongExecutor)
    );
    // A relayed package must be addressed to the subset, at its epoch and key.
    assert_eq!(
        admitted.check_relayed(&message("relay", Some("vc"), 1, EXECUTOR)),
        Ok(())
    );
    assert_eq!(
        admitted.check_relayed(&message("relay", Some("vd"), 1, EXECUTOR)),
        Err(CommitteeRefusal::Unknown(pid("vd")))
    );
    assert_eq!(
        admitted.check_relayed(&message("relay", None, 1, EXECUTOR)),
        Err(CommitteeRefusal::Unknown(pid("relay")))
    );
    assert_eq!(
        admitted.check_relayed(&message("relay", Some("vc"), 2, EXECUTOR)),
        Err(CommitteeRefusal::MixedEpoch {
            participant: pid("relay"),
            epoch: Epoch(2)
        })
    );
}

#[test]
fn an_invalid_roster_is_refused() {
    let k = || KeyId::unchecked(EXECUTOR);
    let ids = |n: &[&str]| n.iter().map(|s| pid(s)).collect::<Vec<_>>();
    assert_eq!(
        Committee::new(ids(&["va", "va", "vb"]), 2, Epoch(1), k()),
        Err(CommitteeRefusal::Invalid("duplicate member"))
    );
    assert_eq!(
        Committee::new(ids(&[]), 1, Epoch(1), k()),
        Err(CommitteeRefusal::Invalid("member count out of range"))
    );
    assert_eq!(
        Committee::new(ids(&["va", "vb"]), 3, Epoch(1), k()),
        Err(CommitteeRefusal::Invalid("threshold out of range"))
    );
    assert_eq!(
        Committee::new(ids(&["va", "vb"]), 0, Epoch(1), k()),
        Err(CommitteeRefusal::Invalid("threshold out of range"))
    );
    // The id does not depend on the order members are listed in.
    assert_eq!(
        Committee::new(ids(&["vb", "va"]), 2, Epoch(1), k())
            .unwrap()
            .id(),
        Committee::new(ids(&["va", "vb"]), 2, Epoch(1), k())
            .unwrap()
            .id()
    );
}
