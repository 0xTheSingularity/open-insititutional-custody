//! O05 (uvm#2148): the finalized binding's wire form, per-round
//! revalidation and signing-profile provisioning. Not audited; never use
//! with real funds.
//!
//! * uvm#2469 (O05.03): a golden binding round-trips with its commitment;
//!   other versions, digest lengths, truncations, trailing bytes, oversized
//!   proofs or ids and frames over 1 MiB are refused.
//! * uvm#2468 (O05.02, signer half): a binding is one cut; an unfinalized,
//!   expired or disordered cut is refused before any signer work.
//! * uvm#2474 (O05.08, signer half): each round's binding must be at or after
//!   the accepted cut with unchanged identities; expiry at head 200 refuses.
//! * uvm#2470 (O05.04, signer half): exactly one EVM profile is enabled, and
//!   only when its share, committee and generation agree.
//!
//! Verify: `cargo test --locked -p oic-cosign --test o05_finalized_binding`
mod o05_support;

use o05_support::*;
use oic_cosign::finalized::*;
use oic_domain_types::*;

const GOLDEN: &str = include_str!("fixtures/o05/binding-v3.hex");
const GOLDEN_COMMITMENT: &str = include_str!("fixtures/o05/binding-v3.commitment");

fn verifier() -> KeyedCut {
    KeyedCut(CUT_KEY)
}

/// The binding the golden fixture holds.
fn golden() -> Binding {
    verifier().sign(sample(h(0x55), "key-evm-exec", evm_slot()))
}

fn unhex(s: &str) -> Vec<u8> {
    let s = s.trim();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn golden_commitment() -> Hash32 {
    Hash32(unhex(GOLDEN_COMMITMENT).try_into().unwrap())
}

#[test]
fn the_golden_binding_round_trips_with_its_commitment() {
    let bytes = unhex(GOLDEN);
    assert_eq!(
        golden().encode().unwrap(),
        bytes,
        "the encoder reproduces the shared fixture"
    );
    let decoded = Binding::decode_committed(&bytes, &golden_commitment()).unwrap();
    assert_eq!(decoded, golden());
    assert_eq!(decoded.encode().unwrap(), bytes);
    assert_eq!(decoded.commitment().unwrap(), golden_commitment());
    verifier().verify(&decoded).unwrap();
    // Each field the node selected arrives unchanged.
    assert_eq!(
        decoded.cut,
        FinalizedCut {
            durable: 100,
            head: 104,
            state_commitment: h(0x22)
        }
    );
    assert_eq!(
        (
            decoded.reservation_height,
            decoded.expiry_height,
            decoded.authority_revision,
            decoded.key_epoch
        ),
        (90, 200, 7, Epoch(1))
    );
    assert_eq!(decoded.nonce_slot, evm_slot());
}

#[test]
fn every_other_version_is_refused() {
    let bytes = unhex(GOLDEN);
    for v in [0u16, 1, 2, 4, u16::MAX] {
        let mut b = bytes.clone();
        b[..2].copy_from_slice(&v.to_be_bytes());
        assert_eq!(
            Binding::decode(&b),
            Err(BindingRefusal::Version(v)),
            "version {v}"
        );
    }
}

#[test]
fn every_digest_of_the_wrong_length_is_refused() {
    let bytes = unhex(GOLDEN);
    let g = golden();
    let digests = [
        g.wallet.0,
        g.cut.state_commitment,
        g.committee,
        g.order_digest,
        g.candidate_commitment,
    ];
    let mut found = 0;
    for i in 0..bytes.len() - 33 {
        if bytes[i] == 32 && digests.iter().any(|d| bytes[i + 1..i + 33] == d.0) {
            found += 1;
            for len in [0u8, 31, 33] {
                let mut b = bytes.clone();
                b[i] = len;
                assert!(
                    matches!(Binding::decode(&b), Err(BindingRefusal::DigestLength(_))),
                    "digest at {i} with length {len}"
                );
            }
        }
    }
    // wallet, state commitment, committee, order and candidate digests.
    assert_eq!(found, 5);
}

#[test]
fn every_truncation_and_a_trailing_byte_are_refused() {
    let bytes = unhex(GOLDEN);
    for n in 0..bytes.len() {
        assert!(Binding::decode(&bytes[..n]).is_err(), "prefix of {n} bytes");
    }
    let mut longer = bytes.clone();
    longer.push(0);
    assert_eq!(Binding::decode(&longer), Err(BindingRefusal::Trailing));
}

#[test]
fn the_proof_and_ids_are_bounded() {
    let mut b = golden();
    b.proof = Bytes(vec![1; MAX_PROOF_LEN]);
    let at_max = b.encode().unwrap();
    assert_eq!(Binding::decode(&at_max).unwrap(), b);
    b.proof = Bytes(vec![1; MAX_PROOF_LEN + 1]);
    assert_eq!(b.encode(), Err(BindingRefusal::TooLong("proof")));
    // The same bytes, written by hand, are refused by the decoder.
    let mut over = at_max.clone();
    let at = over.len() - MAX_PROOF_LEN - 4;
    over[at..at + 4].copy_from_slice(&(MAX_PROOF_LEN as u32 + 1).to_be_bytes());
    over.push(1);
    assert_eq!(
        Binding::decode(&over),
        Err(BindingRefusal::TooLong("proof"))
    );

    let mut b = golden();
    b.executor = KeyId::unchecked("k".repeat(MAX_ID_LEN));
    let at_max = b.encode().unwrap();
    assert_eq!(Binding::decode(&at_max).unwrap(), b);
    b.executor = KeyId::unchecked("k".repeat(MAX_ID_LEN + 1));
    assert_eq!(b.encode(), Err(BindingRefusal::TooLong("executor")));
    let mut field = (MAX_ID_LEN as u16).to_be_bytes().to_vec();
    field.extend("k".repeat(MAX_ID_LEN).bytes());
    let at = at_max
        .windows(field.len())
        .position(|w| w == field.as_slice())
        .unwrap();
    let mut over = at_max[..at].to_vec();
    over.extend((MAX_ID_LEN as u16 + 1).to_be_bytes());
    over.extend("k".repeat(MAX_ID_LEN + 1).bytes());
    over.extend(&at_max[at + field.len()..]);
    assert_eq!(
        Binding::decode(&over),
        Err(BindingRefusal::TooLong("executor"))
    );
    b.executor = KeyId::unchecked("");
    assert_eq!(
        Binding::decode(&b.encode().unwrap()),
        Err(BindingRefusal::Malformed("executor"))
    );
}

#[test]
fn the_encoder_refuses_a_slot_account_it_could_not_read_back() {
    let mut b = golden();
    b.nonce_slot.account = "a".repeat(MAX_ID_LEN);
    assert_eq!(Binding::decode(&b.encode().unwrap()).unwrap(), b);
    // Over the id bound, and past u16::MAX where a length cast would wrap.
    for len in [MAX_ID_LEN + 1, u16::MAX as usize + 1] {
        b.nonce_slot.account = "a".repeat(len);
        assert_eq!(
            b.encode(),
            Err(BindingRefusal::TooLong("nonce_slot.account")),
            "{len}"
        );
        assert_eq!(
            b.commitment(),
            Err(BindingRefusal::TooLong("nonce_slot.account")),
            "{len}"
        );
    }
    b.nonce_slot.account = String::new();
    assert_eq!(
        b.encode(),
        Err(BindingRefusal::Malformed("nonce_slot.account"))
    );
}

#[test]
fn a_frame_of_one_mebibyte_passes_and_one_byte_more_is_refused() {
    assert_eq!(MAX_FRAME_LEN, 1_048_576);
    assert_eq!(check_frame_len(1_048_576), Ok(()));
    assert_eq!(
        check_frame_len(1_048_577),
        Err(BindingRefusal::Frame { len: 1_048_577 })
    );
    assert_eq!(
        Binding::decode(&vec![0; 1_048_577]),
        Err(BindingRefusal::Frame { len: 1_048_577 })
    );
}

#[test]
fn an_altered_binding_fails_its_commitment_and_its_proof() {
    let mut altered = golden();
    altered.authority_revision += 1;
    assert_eq!(
        Binding::decode_committed(&altered.encode().unwrap(), &golden_commitment()),
        Err(BindingRefusal::Commitment)
    );
    // Even recommitted, the altered binding no longer carries a valid proof.
    let recommitted =
        Binding::decode_committed(&altered.encode().unwrap(), &altered.commitment().unwrap())
            .unwrap();
    assert!(verifier().verify(&recommitted).is_err());
}

#[test]
fn an_unfinalized_expired_or_disordered_cut_is_refused_at_open() {
    let v = verifier();
    let with = |f: &dyn Fn(&mut Binding)| {
        let mut b = golden();
        f(&mut b);
        v.sign(b)
    };
    assert!(matches!(
        OpenBinding::open(with(&|b| b.reservation_height = 101), &v),
        Err(BindingRefusal::NotFinal {
            reservation_height: 101,
            durable_height: 100
        })
    ));
    assert!(matches!(
        OpenBinding::open(with(&|b| b.cut.head = 200), &v),
        Err(BindingRefusal::Expired {
            expiry_height: 200,
            head_height: 200
        })
    ));
    assert!(matches!(
        OpenBinding::open(with(&|b| b.cut.head = 99), &v),
        Err(BindingRefusal::Cut)
    ));
    assert!(matches!(
        OpenBinding::open(
            with(&|b| b.nonce_slot.network = NetworkId::unchecked("evm-1")),
            &v
        ),
        Err(BindingRefusal::Reservation("nonce_slot.network"))
    ));
    assert!(matches!(
        OpenBinding::open(golden_unsigned(), &v),
        Err(BindingRefusal::Unverified(_))
    ));
    assert!(OpenBinding::open(with(&|b| b.cut.head = 199), &v).is_ok());
}

fn golden_unsigned() -> Binding {
    sample(h(0x55), "key-evm-exec", evm_slot())
}

#[test]
fn each_round_rechecks_the_cut_and_every_identity() {
    let v = verifier();
    let mut open = OpenBinding::open(golden(), &v).unwrap();
    let at = |durable: u64, head: u64, f: &dyn Fn(&mut Binding)| {
        let mut b = golden();
        b.cut.durable = durable;
        b.cut.head = head;
        f(&mut b);
        v.sign(b)
    };
    let mut accepted = vec![open.accepted().head];

    open.recheck(&at(140, 150, &|_| {}), &v).unwrap();
    accepted.push(open.accepted().head);

    // An older cut, or a different commitment at the accepted heights.
    assert!(matches!(
        open.recheck(&at(140, 149, &|_| {}), &v),
        Err(BindingRefusal::Stale { .. })
    ));
    assert!(matches!(
        open.recheck(&at(139, 150, &|_| {}), &v),
        Err(BindingRefusal::Stale { .. })
    ));
    assert!(matches!(
        open.recheck(&at(140, 150, &|b| b.cut.state_commitment = h(0x23)), &v),
        Err(BindingRefusal::Stale { .. })
    ));

    // Revocation of the grant shows as a new authority revision; so does a
    // wallet rotation at the unchanged key epoch. A committee rotation
    // changes the committee id; a key rotation the epoch.
    let changes: [(&str, Change); 6] = [
        ("authority_revision", &|b| b.authority_revision += 1),
        ("committee", &|b| b.committee = h(0x56)),
        ("key_epoch", &|b| b.key_epoch = Epoch(2)),
        ("executor", &|b| {
            b.executor = KeyId::unchecked("key-evm-exec-2")
        }),
        ("candidate_commitment", &|b| {
            b.candidate_commitment = h(0x45)
        }),
        ("order_digest", &|b| b.order_digest = h(0x34)),
    ];
    for (field, change) in changes {
        assert_eq!(
            open.recheck(&at(150, 160, change), &v),
            Err(BindingRefusal::Changed(field))
        );
    }
    // An unauthenticated cut.
    let mut forged = at(150, 160, &|_| {});
    forged.proof = Bytes(vec![0; 32]);
    assert!(matches!(
        open.recheck(&forged, &v),
        Err(BindingRefusal::Unverified(_))
    ));
    // Refusals leave the accepted cut where it was.
    assert_eq!(open.accepted().head, 150);

    open.recheck(&at(190, 199, &|_| {}), &v).unwrap();
    accepted.push(open.accepted().head);
    assert_eq!(
        open.recheck(&at(190, 200, &|_| {}), &v),
        Err(BindingRefusal::Expired {
            expiry_height: 200,
            head_height: 200
        })
    );
    assert_eq!(accepted, vec![104, 150, 199]);
    assert_eq!(open.accepted().head, 199);
}

type Change<'a> = &'a dyn Fn(&mut Binding);

fn committee() -> Committee {
    let members = ["va", "vb", "vc", "vd"]
        .iter()
        .map(|n| ParticipantId::unchecked(*n))
        .collect();
    Committee::new(members, 3, Epoch(1), KeyId::unchecked("key-evm-exec")).unwrap()
}

fn share() -> ShareIdentity {
    ShareIdentity {
        key_id: KeyId::unchecked("key-evm-exec"),
        key_epoch: Epoch(1),
        participant: ParticipantId::unchecked("vb"),
        sealed_digest: h(0x66),
    }
}

fn profile() -> SigningProfile {
    SigningProfile {
        adapter: AdapterId::unchecked(EVM_ADAPTER),
        network: NetworkId::unchecked("evm-11155111"),
        committee: committee().id(),
        generation: Epoch(3),
        share: share(),
    }
}

#[test]
fn exactly_one_consistent_evm_profile_is_enabled() {
    let c = committee();
    let ok = [profile()];
    assert_eq!(
        enable_profile(&ok, &c, Some(&share()), Epoch(3)),
        Ok(&ok[0])
    );

    assert_eq!(
        enable_profile(&[], &c, Some(&share()), Epoch(3)),
        Err(ProfileRefusal::NoProfile)
    );
    assert_eq!(
        enable_profile(&[profile(), profile()], &c, Some(&share()), Epoch(3)),
        Err(ProfileRefusal::SeveralProfiles(2))
    );
    assert_eq!(
        enable_profile(&ok, &c, None, Epoch(3)),
        Err(ProfileRefusal::MissingShare)
    );
    assert_eq!(
        enable_profile(&ok, &c, Some(&share()), Epoch(4)),
        Err(ProfileRefusal::Superseded {
            profile: Epoch(3),
            ledger: Epoch(4)
        })
    );

    let refused = |f: &dyn Fn(&mut SigningProfile)| {
        let mut p = profile();
        f(&mut p);
        enable_profile(std::slice::from_ref(&p), &c, Some(&share()), Epoch(3)).unwrap_err()
    };
    assert_eq!(
        refused(&|p| p.adapter = AdapterId::unchecked("solana")),
        ProfileRefusal::NotEvm
    );
    assert_eq!(
        refused(&|p| p.committee = h(0)),
        ProfileRefusal::CommitteeMismatch
    );
    assert_eq!(
        refused(&|p| p.share.key_id = KeyId::unchecked("other")),
        ProfileRefusal::ExecutorMismatch
    );
    assert_eq!(
        refused(&|p| p.share.key_epoch = Epoch(2)),
        ProfileRefusal::KeyEpochMismatch
    );
    assert_eq!(
        refused(&|p| p.share.participant = ParticipantId::unchecked("vz")),
        ProfileRefusal::NotMember
    );
    assert_eq!(
        refused(&|p| p.share.sealed_digest = h(0x67)),
        ProfileRefusal::ShareMismatch("sealed_digest")
    );
    assert_eq!(
        refused(&|p| p.share.participant = ParticipantId::unchecked("vc")),
        ProfileRefusal::ShareMismatch("participant")
    );
}

/// Decision D96: a binding commits to the candidate's tag, chain profile,
/// adapter, adapter version and operation over O02's candidate digest of
/// its bytes. The node, the sidecar and OIC pin it with
/// `candidate-commitment-v2.json`, computed independently with Python's
/// `hashlib`.
type CandidateEdit = Box<dyn Fn(&mut Candidate)>;

#[test]
fn the_candidate_commitment_binds_o02s_candidate_digest() {
    let v: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/o05/candidate-commitment-v2.json")).unwrap();
    let field = |k: &str| v[k].as_str().unwrap().to_string();
    let candidate = Candidate {
        candidate_id: CandidateId::unchecked("cand-1"),
        candidate_revision: 1,
        intent_id: IntentId::unchecked("intent-1"),
        operation_family_id: OperationFamilyId::unchecked(field("operationFamilyId")),
        chain_profile_id: ChainProfileId::unchecked(field("chainProfileId")),
        adapter_id: AdapterId::unchecked(field("adapterId")),
        adapter_version: field("adapterVersion"),
        native_unsigned_bytes: Bytes(unhex(&field("nativeUnsignedBytes"))),
        signing_payloads: Vec::new(),
        evidence_bundle_hash: Hash32::ZERO,
        built_at: UnixSeconds(0),
    };
    assert_eq!(
        oic_cosign::release0::candidate_digest(&candidate).to_hex(),
        field("candidateDigest")
    );
    let commitment = candidate_binding_commitment(&candidate);
    assert_eq!(commitment.to_hex(), field("candidateCommitment"));
    // Each bound field and each byte moves the commitment.
    let edits: Vec<CandidateEdit> = vec![
        Box::new(|c| c.operation_family_id = OperationFamilyId::unchecked("op-b")),
        Box::new(|c| c.chain_profile_id = ChainProfileId::unchecked("evm-mainnet-v1")),
        Box::new(|c| c.adapter_id = AdapterId::unchecked("evm2")),
        Box::new(|c| c.adapter_version = "2".into()),
        Box::new(|c| c.native_unsigned_bytes.0[1] ^= 1),
    ];
    for (i, edit) in edits.iter().enumerate() {
        let mut c = candidate.clone();
        edit(&mut c);
        assert_ne!(candidate_binding_commitment(&c), commitment, "edit {i}");
    }
}
