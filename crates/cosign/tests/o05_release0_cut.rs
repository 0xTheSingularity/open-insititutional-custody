//! O05 (uvm#2148) production trust root: [`Release0Cut`] authenticates a
//! binding's cut with a >2/3-stake ECDSA certificate from the anchored
//! validator set, then O02's `release0::verify` over the cut's records, and
//! returns the owner's signed order. Test keys only; not audited; never use
//! with real funds.
//!
//! Each refusal is shown: a bad anchor; a missing, short, unsorted,
//! duplicated, foreign, high-s or other-cut signature; another network or
//! epoch; a binding cut that is not the certified one; an undecodable
//! proof; records that do not recompute the root; a revoked authority; an
//! order signed by another key; and every binding field that differs from
//! the authorization.
//!
//! Verify: `cargo test --locked -p oic-cosign --test o05_release0_cut`
mod o05_support;

use o05_support::*;
use oic_cosign::finalized::*;
use oic_cosign::finalized_cut::*;
use oic_cosign::release0::{self, *};
use oic_crypto_provider::RootId;
use oic_domain_types::*;

const HEIGHT: u64 = 100;
const EXECUTOR: [u8; 20] = [0xe0; 20];
/// Four test validators; 30 + 30 = 60 of 90 is exactly two thirds.
const SECRETS: [[u8; 32]; 4] = [[0x31; 32], [0x32; 32], [0x33; 32], [0x34; 32]];
const STAKES: [u64; 4] = [30, 30, 21, 9];

/// An edit to one field of a fixture.
type Edit<T> = Box<dyn Fn(&mut T)>;

fn anchor() -> CutAnchor {
    let mut a = CutAnchor {
        network_id: h(0x55),
        epoch: 1,
        set_commitment: Hash32::ZERO,
        validators: SECRETS
            .iter()
            .zip(STAKES)
            .map(|(s, stake)| AnchorValidator {
                eth_address: Bytes(owner_address(*s).to_vec()),
                stake,
            })
            .collect(),
    };
    a.set_commitment = a.commitment();
    a
}

fn verifier() -> Release0Cut {
    Release0Cut::new(anchor()).unwrap()
}

/// `r || s || v` over `digest`, v 27 or 28, low s.
fn sign(secret: [u8; 32], digest: &Hash32) -> Bytes {
    let (sig, recid) = k256::ecdsa::SigningKey::from_bytes(&secret.into())
        .unwrap()
        .sign_prehash_recoverable(&digest.0)
        .unwrap();
    let mut bytes = sig.to_bytes().to_vec();
    bytes.push(27 + recid.to_byte());
    Bytes(bytes)
}

/// Signatures of `secrets` over `cut` under `anchor`, ascending by address.
fn certify(anchor: &CutAnchor, cut: &release0::FinalizedCut, secrets: &[[u8; 32]]) -> Vec<Bytes> {
    let digest = cut_certificate_digest(
        &anchor.network_id,
        anchor.epoch,
        &anchor.set_commitment,
        cut,
    );
    let mut signed: Vec<([u8; 20], Bytes)> = secrets
        .iter()
        .map(|s| (owner_address(*s), sign(*s, &digest)))
        .collect();
    signed.sort();
    signed.into_iter().map(|(_, s)| s).collect()
}

/// A binding at durable 100, head 104, before its root, order and proof.
fn base() -> Binding {
    sample(h(0x55), "key-evm-exec", evm_slot())
}

/// The records of the cut that authorizes [`base`], with the order signed
/// by `secret`.
fn records(secret: [u8; 32]) -> Records {
    let b = base();
    let order = order_for(&b, None);
    let rb = ReservationBinding {
        uih_root: h(0x01),
        wallet: b.wallet,
        wallet_revision: b.authority_revision,
        mandate: h(0x02),
        signed_order_digest: order.digest(),
        operation: b.operation.clone(),
        predecessor_effect: Hash32::ZERO,
        grant: h(0xab),
        executor: Bytes(EXECUTOR.to_vec()),
        executor_epoch: b.key_epoch.0,
        uth_mapping: h(0x04),
        nonce_slot: b.nonce_slot.clone(),
        candidate_digest: h(0x44),
    };
    Records {
        order: sign_order(secret, order),
        authority: AuthorityRevision {
            wallet: b.wallet,
            revision: b.authority_revision,
            owner: Bytes(owner_address(OWNER_SECRET).to_vec()),
            mandate: rb.mandate,
            revoked: false,
        },
        grant: Grant {
            wallet: b.wallet,
            grant: rb.grant,
            executor: rb.executor.clone(),
            status: GrantStatus::Open,
        },
        epoch: ExecutorEpoch {
            executor: rb.executor.clone(),
            epoch: rb.executor_epoch,
        },
        invocation: InvocationProof {
            wallet: b.wallet,
            mandate: rb.mandate,
            binding: rb.commitment().unwrap(),
            slot: b.reservation_height,
            payer: Bytes(vec![0x0a; 20]),
        },
        nonce_claim: NonceSlotClaim {
            wallet: b.wallet,
            slot: rb.nonce_slot.clone(),
            operation: rb.operation.clone(),
        },
        candidate: CandidateCommitment {
            wallet: b.wallet,
            operation: rb.operation.clone(),
            digest: rb.candidate_digest,
        },
        reservation: ReservationRecord {
            binding: Bytes(rb.encode().unwrap()),
            network: b.network.clone(),
            asset: AssetKind::Native,
            recipient: Bytes(vec![0xde; 20]),
            amount: Amount(1_000_000),
            fee_ceiling: Amount(10u128.pow(16)),
            height: b.reservation_height,
            expiry_height: b.expiry_height,
            open: true,
        },
    }
}

/// The certified proof of `records` by `signers`, and the node's binding.
fn bound(records: Records, signers: &[[u8; 32]]) -> (Binding, CutProof) {
    let bundle = AuthorizationBundle::seal(HEIGHT, records).unwrap();
    let mut b = base();
    let cut = release0::FinalizedCut {
        height: HEIGHT,
        state_root: bundle.state_root,
        durable: b.cut.durable,
        head: b.cut.head,
    };
    let proof = CutProof {
        cut,
        signatures: certify(&anchor(), &cut, signers),
        bundle,
    };
    b.cut.state_commitment = proof.bundle.state_root;
    b.order_digest = proof.bundle.order.as_ref().unwrap().record.order.digest();
    b.proof = proof.encode().unwrap();
    (b, proof)
}

fn good() -> (Binding, CutProof) {
    bound(records(OWNER_SECRET), &SECRETS[..3])
}

fn with_proof(binding: &Binding, proof: &CutProof) -> Binding {
    let mut b = binding.clone();
    b.proof = proof.encode().unwrap();
    b
}

fn refusal(binding: &Binding) -> String {
    verifier().verify(binding).unwrap_err().to_string()
}

#[test]
fn the_roster_commitment_is_uvms_ecdsa_set_v2() {
    // uvm `destination_certificate_matches_solidity_golden`, pinned to the
    // Solidity gateway: [0x11; 20] at stake 7, [0x22; 20] at stake 11.
    let roster = CutAnchor {
        network_id: Hash32::ZERO,
        epoch: 0,
        set_commitment: Hash32::ZERO,
        validators: vec![
            AnchorValidator {
                eth_address: Bytes(vec![0x11; 20]),
                stake: 7,
            },
            AnchorValidator {
                eth_address: Bytes(vec![0x22; 20]),
                stake: 11,
            },
        ],
    };
    assert_eq!(
        roster.commitment().to_hex(),
        "7bcf7a587e0df0f4b6af4786cfc8cf4d64bd17f331a05a4f6c91b59a9b780495"
    );
}

#[test]
fn the_anchor_loads_from_configuration_and_refuses_a_bad_roster() {
    let a = anchor();
    let json = serde_json::to_string(&a).unwrap();
    for key in [
        "\"networkId\"",
        "\"epoch\"",
        "\"setCommitment\"",
        "\"validators\"",
        "\"eth_address\":\"0x",
        "\"stake\":30",
    ] {
        assert!(json.contains(key), "{key} in {json}");
    }
    let loaded: CutAnchor = serde_json::from_str(&json).unwrap();
    assert_eq!(loaded, a);
    Release0Cut::new(loaded).unwrap();
    assert!(
        serde_json::from_str::<CutAnchor>(&json.replace("\"epoch\"", "\"extra\":1,\"epoch\""))
            .is_err(),
        "unknown fields are refused"
    );

    let bad: Vec<(&str, Edit<CutAnchor>)> = vec![
        ("set commitment", Box::new(|a| a.set_commitment = h(0x99))),
        ("reordered", Box::new(|a| a.validators.swap(0, 1))),
        ("restaked", Box::new(|a| a.validators[3].stake += 1)),
        ("empty", Box::new(|a| a.validators.clear())),
        (
            "short address",
            Box::new(|a| a.validators[0].eth_address = Bytes(vec![0x11; 19])),
        ),
        (
            "duplicate",
            Box::new(|a| a.validators[1] = a.validators[0].clone()),
        ),
        ("zero stake", Box::new(|a| a.validators[3].stake = 0)),
    ];
    for (case, edit) in bad {
        let mut a = anchor();
        edit(&mut a);
        // Recommit where the case is about the roster, not the commitment.
        if !matches!(case, "set commitment" | "reordered" | "restaked") {
            a.set_commitment = a.commitment();
        }
        assert!(Release0Cut::new(a).is_err(), "{case}");
    }
}

#[test]
fn a_certified_cut_authenticates_the_binding_and_returns_the_owners_order() {
    let (binding, proof) = good();
    let v = verifier();
    v.verify(&binding).unwrap();
    let order = v.authenticated_order(&binding).unwrap();
    assert_eq!(order.owner, owner_address(OWNER_SECRET));
    assert_eq!(order.order, proof.bundle.order.clone().unwrap().record);
    // The verifier is boxed into the sidecar and plugs into a session.
    let boxed: Box<dyn CutVerifier> = Box::new(v);
    OpenBinding::open(binding, boxed.as_ref()).unwrap();
}

#[test]
fn the_certificate_needs_more_than_two_thirds_of_the_anchored_stake() {
    let (binding, proof) = good();
    let a = anchor();
    let cases: Vec<(&str, Vec<Bytes>, &str)> = vec![
        ("no signature", vec![], "more than two thirds"),
        (
            "exactly two thirds",
            certify(&a, &proof.cut, &SECRETS[..2]),
            "more than two thirds",
        ),
        (
            "two thirds by three",
            certify(&a, &proof.cut, &SECRETS[1..]),
            "more than two thirds",
        ),
        (
            "unsorted",
            certify(&a, &proof.cut, &SECRETS[..3])
                .into_iter()
                .rev()
                .collect(),
            "strictly ascending",
        ),
        (
            "duplicate",
            {
                let s = certify(&a, &proof.cut, &SECRETS[..2]);
                vec![s[0].clone(), s[0].clone(), s[1].clone()]
            },
            "strictly ascending",
        ),
        (
            "foreign signer",
            certify(&a, &proof.cut, &[SECRETS[0], SECRETS[1], [0x35; 32]]),
            "not from the anchored roster",
        ),
        (
            "short signature",
            vec![Bytes(vec![1; 64])],
            "does not recover",
        ),
    ];
    for (case, signatures, why) in cases {
        let b = with_proof(
            &binding,
            &CutProof {
                signatures,
                ..proof.clone()
            },
        );
        let got = refusal(&b);
        assert!(got.contains(why), "{case}: {got}");
    }
    // 30 + 30 + 9 = 69 of 90 passes.
    verifier()
        .verify(&with_proof(
            &binding,
            &CutProof {
                signatures: certify(&a, &proof.cut, &[SECRETS[0], SECRETS[1], SECRETS[3]]),
                ..proof.clone()
            },
        ))
        .unwrap();

    // A high-s twin of a valid signature is refused.
    let mut sigs = proof.signatures.clone();
    let parsed = k256::ecdsa::Signature::from_slice(&sigs[0].0[..64]).unwrap();
    let twin =
        k256::ecdsa::Signature::from_scalars(parsed.r().to_bytes(), (-*parsed.s()).to_bytes())
            .unwrap();
    sigs[0].0[..64].copy_from_slice(&twin.to_bytes());
    sigs[0].0[64] ^= 1;
    assert!(refusal(&with_proof(
        &binding,
        &CutProof {
            signatures: sigs,
            ..proof.clone()
        }
    ))
    .contains("does not recover"));
}

#[test]
fn signatures_over_another_cut_network_or_epoch_do_not_count() {
    let (binding, proof) = good();
    // The proof claims a later head than the validators signed.
    let mut moved = proof.clone();
    moved.cut.head += 1;
    let mut b = with_proof(&binding, &moved);
    b.cut.head += 1;
    assert!(
        refusal(&b).contains("not from the anchored roster")
            || refusal(&b).contains("strictly ascending")
    );
    // The same roster anchored for another network or epoch.
    for edit in [
        Box::new(|a: &mut CutAnchor| a.network_id = h(0x56)) as Edit<CutAnchor>,
        Box::new(|a| a.epoch = 2),
    ] {
        let mut a = anchor();
        edit(&mut a);
        let v = Release0Cut::new(a).unwrap();
        assert!(v.verify(&binding).is_err());
    }
}

#[test]
fn the_binding_cut_must_be_the_certified_cut() {
    let (binding, _) = good();
    let edits: Vec<Edit<Binding>> = vec![
        Box::new(|b| b.cut.head += 1),
        Box::new(|b| b.cut.durable -= 1),
        Box::new(|b| b.cut.state_commitment = h(0x77)),
    ];
    for edit in edits {
        let mut b = binding.clone();
        edit(&mut b);
        assert!(refusal(&b).contains("not the certified cut"));
    }
}

#[test]
fn the_proof_must_be_the_sealed_records_of_that_cut() {
    let (binding, proof) = good();
    let mut garbage = binding.clone();
    garbage.proof = Bytes(vec![0xff; 40]);
    assert!(refusal(&garbage).contains("canonical decode"));

    // A record edited after sealing and certifying no longer recomputes the root.
    let mut tampered = proof.clone();
    tampered.bundle.authority.as_mut().unwrap().record.revoked = true;
    assert!(refusal(&with_proof(&binding, &tampered)).contains("unauthenticated"));

    // Sealed and certified, but revoked or signed by another key.
    let mut revoked = records(OWNER_SECRET);
    revoked.authority.revoked = true;
    let (b, _) = bound(revoked, &SECRETS[..3]);
    assert!(refusal(&b).contains("revoked"));
    let (b, _) = bound(records([0x08; 32]), &SECRETS[..3]);
    assert!(refusal(&b).contains("bad-order-signature"));
}

#[test]
fn every_binding_field_must_be_the_authorizations() {
    let (binding, _) = good();
    let edits: Vec<(&str, Edit<Binding>)> = vec![
        ("wallet", Box::new(|b| b.wallet = RootId(h(0x99)))),
        (
            "operation",
            Box::new(|b| b.operation = OperationFamilyId::unchecked("op-b")),
        ),
        (
            "network",
            Box::new(|b| b.network = NetworkId::unchecked("evm-1")),
        ),
        ("nonce_slot", Box::new(|b| b.nonce_slot.nonce += 1)),
        (
            "reservation_height",
            Box::new(|b| b.reservation_height -= 1),
        ),
        ("expiry_height", Box::new(|b| b.expiry_height += 1)),
        (
            "authority_revision",
            Box::new(|b| b.authority_revision += 1),
        ),
        ("key_epoch", Box::new(|b| b.key_epoch = Epoch(2))),
        ("order_digest", Box::new(|b| b.order_digest = h(0x33))),
    ];
    for (field, edit) in edits {
        let mut b = binding.clone();
        edit(&mut b);
        let why = refusal(&b);
        assert!(
            why.contains(&format!("binding {field} differs")),
            "{field}: {why}"
        );
    }
}
