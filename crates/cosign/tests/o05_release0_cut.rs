//! O05 (uvm#2148) production trust root under D98 and D99: [`Release0Cut`]
//! authenticates a binding's cut with a >2/3-stake destination ECDSA V2
//! gateway certificate (`HILSA_GATEWAY_CERT_V2`) from the anchored roster
//! over an interop root, a schema-v1 logical-state branch from that root's
//! `eto_state` to the reservation's cut account, then O02's
//! `release0::verify` over the records the account names. Test keys only;
//! not audited; never use with real funds.
//!
//! The ports of uvm's hashing are pinned to uvm's own golden values, and
//! each refusal is shown.
//!
//! Verify: `cargo test --locked -p oic-cosign --test o05_release0_cut`
mod o05_support;

use o05_support::*;
use oic_cosign::finalized::*;
use oic_cosign::finalized_cut::*;
use oic_cosign::release0::*;
use oic_crypto_provider::RootId;
use oic_domain_types::*;

/// Height of the records; the certified ETO block is one later.
const RECORDS_AT: u64 = 100;
const CERTIFIED_AT: u64 = 101;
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

fn destination() -> GatewayDestination {
    GatewayDestination {
        dst: 4,
        domain_chain_id: 11_155_111,
        gateway: Bytes(vec![0x33; 20]),
    }
}

/// `r || s || v` over `digest`, v 27 or 28.
fn sign(secret: [u8; 32], digest: &Hash32) -> Bytes {
    let (sig, recid) = k256::ecdsa::SigningKey::from_bytes(&secret.into())
        .unwrap()
        .sign_prehash_recoverable(&digest.0)
        .unwrap();
    let mut bytes = sig.to_bytes().to_vec();
    bytes.push(27 + recid.to_byte());
    Bytes(bytes)
}

/// Signatures of roster members `indices` over `opening`'s root.
fn certify(opening: &InteropOpening, indices: &[u32]) -> Vec<IndexedSignature> {
    let digest = verifier().digest(&destination(), &opening.root_hash());
    indices
        .iter()
        .map(|&i| IndexedSignature {
            index: i,
            signature: sign(SECRETS[i as usize], &digest),
        })
        .collect()
}

/// The hash at `depth` of a subtree holding only `account` at `key`.
fn lone_subtree(key: &Hash32, account: &LogicalAccount, depth: usize) -> Hash32 {
    let mut current = logical_leaf_hash(key, account);
    for d in (depth..LOGICAL_STATE_DEPTH).rev() {
        let bit = (key.0[d / 8] >> (7 - d % 8)) & 1;
        let empty = logical_empty_hash(d + 1);
        current = if bit == 0 {
            logical_parent_hash(d, &current, &empty)
        } else {
            logical_parent_hash(d, &empty, &current)
        };
    }
    current
}

/// A tree of `account` at `key` and one neighbor whose key differs in the
/// first bit: its root and `key`'s branch.
fn state_with(key: &Hash32, account: &LogicalAccount) -> (Hash32, Vec<Hash32>) {
    let mut other = *key;
    other.0[0] ^= 0x80;
    let neighbor = LogicalAccount {
        lamports: 1,
        data: Bytes(b"neighbor".to_vec()),
        owner: Hash32([0x77; 32]),
        executable: false,
        rent_epoch: 0,
    };
    let mut siblings = vec![lone_subtree(&other, &neighbor, 1)];
    siblings.extend((1..LOGICAL_STATE_DEPTH).map(|d| logical_empty_hash(d + 1)));
    (logical_root(key, account, &siblings).unwrap(), siblings)
}

fn cut_account(record: CutRecord) -> LogicalAccount {
    LogicalAccount {
        lamports: 1_000,
        data: Bytes(record.encode()),
        owner: Hash32(CAP_PROGRAM_ID),
        executable: false,
        rent_epoch: 0,
    }
}

/// The candidate the certified binding names: an EVM transfer's bytes.
fn candidate() -> Candidate {
    Candidate {
        candidate_id: CandidateId::unchecked("cand-1"),
        candidate_revision: 1,
        intent_id: IntentId::unchecked("intent-1"),
        operation_family_id: OperationFamilyId::unchecked("op-a"),
        chain_profile_id: ChainProfileId::unchecked("evm-sepolia-v1"),
        adapter_id: AdapterId::unchecked("evm"),
        adapter_version: "1".into(),
        native_unsigned_bytes: Bytes(vec![0x02, 0xe7, 0x83, 0xaa, 0x36, 0xa7, 0x05]),
        signing_payloads: Vec::new(),
        evidence_bundle_hash: Hash32::ZERO,
        built_at: UnixSeconds(0),
    }
}

/// A binding before its cut and proof.
fn base() -> Binding {
    sample(h(0x55), "key-evm-exec", evm_slot())
}

/// The records that authorize [`base`], with the order signed by `secret`.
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
        candidate_digest: candidate_digest(&candidate()),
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
            spot: None,
        },
    }
}

/// The certified proof for `bundle` with `account` in state, signed by
/// `indices`, and the node's binding of it.
fn prove(
    bundle: AuthorizationBundle,
    account: LogicalAccount,
    indices: &[u32],
) -> (Binding, CutProof) {
    let mut b = base();
    let key = cut_account_key(&b.wallet.0, &b.operation);
    let (eto_state, siblings) = state_with(&key, &account);
    let opening = InteropOpening {
        eto_block: CERTIFIED_AT,
        eto_state,
        chains_root: h(0x61),
        outbox_root: h(0x62),
        registries_root: h(0x63),
    };
    let proof = CutProof {
        opening,
        destination: destination(),
        signatures: certify(&opening, indices),
        account,
        siblings,
        bundle,
    };
    b.cut.durable = CERTIFIED_AT;
    b.cut.state_commitment = opening.root_hash();
    b.order_digest = proof.bundle.order.as_ref().unwrap().record.order.digest();
    b.proof = proof.encode().unwrap();
    (b, proof)
}

fn bound(records: Records) -> (Binding, CutProof) {
    let bundle = AuthorizationBundle::seal(RECORDS_AT, records).unwrap();
    let account = cut_account(CutRecord {
        height: RECORDS_AT,
        state_root: bundle.state_root,
    });
    prove(bundle, account, &[0, 1, 2])
}

fn good() -> (Binding, CutProof) {
    bound(records(OWNER_SECRET))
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
fn the_ports_reproduce_uvms_golden_values() {
    // uvm `destination_certificate_matches_solidity_golden`, pinned to the
    // Solidity gateway.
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
    let set = roster.commitment();
    assert_eq!(
        set.to_hex(),
        "7bcf7a587e0df0f4b6af4786cfc8cf4d64bd17f331a05a4f6c91b59a9b780495"
    );
    let dest = GatewayDestination {
        dst: 4,
        domain_chain_id: 31337,
        gateway: Bytes(vec![0x33; 20]),
    };
    assert_eq!(
        gateway_certificate_digest_v2(&h(0x55), &dest, 9, &set, &h(0x44)).to_hex(),
        "b4c7c420e622be5b4d7e6c1096bf23bbfa4ef812b8f14dd80683944aa40e62bb"
    );
    assert_eq!(
        gateway_certificate_digest_v2(&h(0x56), &dest, 9, &set, &h(0x44)).to_hex(),
        "057dda51c9d8ff068bfc5d51edec2a706b6b965d126662b319299db67ef31015"
    );

    // uvm `schema_v1_root_has_a_stable_golden_digest`.
    assert_eq!(
        logical_empty_hash(0).to_hex(),
        "9f0c20c29c4f549af08e113a891146f7511180bb4175bdf4dd014ac119864efa"
    );
    assert_eq!(
        logical_schema_digest().to_hex(),
        "b1f092f2d14aa0bf4b594d23837ef8302656c0280c654193ceb7e06583acc5a0"
    );
    let (left_key, right_key) = (Hash32([0x00; 32]), Hash32([0xff; 32]));
    let left = LogicalAccount {
        lamports: 42,
        data: Bytes(b"logical-state-golden".to_vec()),
        owner: Hash32([0xa5; 32]),
        executable: false,
        rent_epoch: 7,
    };
    let right = LogicalAccount {
        lamports: u64::MAX,
        data: Bytes(vec![0, 1, 2, 3, 0xfe, 0xff]),
        owner: Hash32([0x5a; 32]),
        executable: true,
        rent_epoch: u64::MAX - 1,
    };
    let golden = "4b23f623ede7a56f751ff888572b8469b1096becab38463a5ea59a898f41149d";
    assert_eq!(
        logical_parent_hash(
            0,
            &lone_subtree(&left_key, &left, 1),
            &lone_subtree(&right_key, &right, 1)
        )
        .to_hex(),
        golden
    );
    // The verifier's fold reaches the same root through left's branch.
    let mut siblings = vec![lone_subtree(&right_key, &right, 1)];
    siblings.extend((1..LOGICAL_STATE_DEPTH).map(|d| logical_empty_hash(d + 1)));
    assert_eq!(
        logical_root(&left_key, &left, &siblings).unwrap().to_hex(),
        golden
    );
    assert_eq!(
        logical_root(&left_key, &left, &siblings[1..]),
        None,
        "255 siblings"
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
            "zero address",
            Box::new(|a| a.validators[0].eth_address = Bytes(vec![0; 20])),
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
fn a_certified_root_authenticates_the_binding_and_returns_the_owners_order() {
    let (binding, proof) = good();
    let v = verifier();
    v.verify(&binding).unwrap();
    let order = v.authenticated_order(&binding).unwrap();
    assert_eq!(order.owner, owner_address(OWNER_SECRET));
    assert_eq!(order.order, proof.bundle.order.clone().unwrap().record);
    // The certified binding's candidate digest and executor travel with it.
    assert_eq!(order.candidate_digest, candidate_digest(&candidate()));
    assert_eq!(order.executor, Bytes(EXECUTOR.to_vec()));
    // A later head than the certified block is accepted.
    let mut later = binding.clone();
    later.cut.head = 150;
    v.verify(&later).unwrap();
    // The verifier is boxed into the sidecar and plugs into a session.
    let boxed: Box<dyn CutVerifier> = Box::new(v);
    OpenBinding::open(binding, boxed.as_ref()).unwrap();
}

#[test]
fn the_certificate_needs_more_than_two_thirds_of_the_anchored_stake() {
    let (binding, proof) = good();
    let o = proof.opening;
    let digest = verifier().digest(&destination(), &o.root_hash());
    let mut by_outsider = certify(&o, &[0, 1, 2]);
    by_outsider[2].signature = sign([0x35; 32], &digest);
    let mut swapped = certify(&o, &[0, 1, 2]);
    swapped[2].index = 3;
    let cases: Vec<(&str, Vec<IndexedSignature>, &str)> = vec![
        ("no signature", vec![], "more than two thirds"),
        (
            "exactly two thirds",
            certify(&o, &[0, 1]),
            "more than two thirds",
        ),
        (
            "two thirds by three",
            certify(&o, &[1, 2, 3]),
            "more than two thirds",
        ),
        (
            "unsorted",
            certify(&o, &[0, 1, 2]).into_iter().rev().collect(),
            "strictly ascending",
        ),
        (
            "duplicate",
            certify(&o, &[0, 1, 1, 2]),
            "strictly ascending",
        ),
        (
            "index past the roster",
            {
                let mut s = certify(&o, &[0, 1, 2]);
                s.push(IndexedSignature {
                    index: 4,
                    signature: s[0].signature.clone(),
                });
                s
            },
            "not in the anchored roster",
        ),
        (
            "outsider's signature",
            by_outsider,
            "does not recover to its roster member",
        ),
        (
            "another member's index",
            swapped,
            "does not recover to its roster member",
        ),
        (
            "short signature",
            vec![IndexedSignature {
                index: 0,
                signature: Bytes(vec![1; 64]),
            }],
            "does not recover",
        ),
    ];
    for (case, signatures, why) in cases {
        let got = refusal(&with_proof(
            &binding,
            &CutProof {
                signatures,
                ..proof.clone()
            },
        ));
        assert!(got.contains(why), "{case}: {got}");
    }
    // 30 + 30 + 9 = 69 of 90 passes, and v as 0 or 1 is accepted as uvm does.
    let mut low_v = certify(&o, &[0, 1, 3]);
    low_v.iter_mut().for_each(|s| s.signature.0[64] -= 27);
    verifier()
        .verify(&with_proof(
            &binding,
            &CutProof {
                signatures: low_v,
                ..proof.clone()
            },
        ))
        .unwrap();
}

#[test]
fn signatures_over_another_root_destination_network_or_epoch_do_not_count() {
    let (binding, proof) = good();
    // Another root: an opening field moved after signing.
    let mut moved = proof.clone();
    moved.opening.chains_root = h(0x64);
    let mut b = with_proof(&binding, &moved);
    b.cut.state_commitment = moved.opening.root_hash();
    assert!(refusal(&b).contains("does not recover"));
    // Another destination than the one signed.
    let mut elsewhere = proof.clone();
    elsewhere.destination.dst = 5;
    assert!(refusal(&with_proof(&binding, &elsewhere)).contains("does not recover"));
    elsewhere.destination.gateway = Bytes(vec![0x33; 19]);
    assert!(refusal(&with_proof(&binding, &elsewhere)).contains("20-byte"));
    // The same roster anchored for another network or epoch.
    for edit in [
        Box::new(|a: &mut CutAnchor| a.network_id = h(0x56)) as Edit<CutAnchor>,
        Box::new(|a| a.epoch = 2),
    ] {
        let mut a = anchor();
        edit(&mut a);
        assert!(Release0Cut::new(a)
            .unwrap()
            .verify(&binding)
            .unwrap_err()
            .to_string()
            .contains("does not recover"));
    }
}

#[test]
fn the_binding_cut_must_be_the_certified_root() {
    let (binding, _) = good();
    let edits: Vec<Edit<Binding>> = vec![
        Box::new(|b| b.cut.durable -= 1),
        Box::new(|b| b.cut.head = b.cut.durable - 1),
        Box::new(|b| b.cut.state_commitment = h(0x77)),
    ];
    for edit in edits {
        let mut b = binding.clone();
        edit(&mut b);
        assert!(refusal(&b).contains("not the certified root"));
    }
}

#[test]
fn the_cut_account_must_be_in_the_certified_logical_state() {
    let (binding, proof) = good();
    let mut wrong_sibling = proof.clone();
    wrong_sibling.siblings[0] = h(0x01);
    assert!(refusal(&with_proof(&binding, &wrong_sibling))
        .contains("not in the certified logical state"));
    let mut short = proof.clone();
    short.siblings.pop();
    assert!(refusal(&with_proof(&binding, &short)).contains("not in the certified logical state"));
    let mut other_data = proof.clone();
    other_data.account.lamports += 1;
    assert!(
        refusal(&with_proof(&binding, &other_data)).contains("not in the certified logical state")
    );

    // Certified, but owned by another program or malformed.
    let bundle = proof.bundle.clone();
    let mut foreign = cut_account(CutRecord {
        height: RECORDS_AT,
        state_root: bundle.state_root,
    });
    foreign.owner = h(0x09);
    assert!(refusal(&prove(bundle.clone(), foreign, &[0, 1, 2]).0)
        .contains("not owned by the CAP program"));
    let mut malformed = cut_account(CutRecord {
        height: RECORDS_AT,
        state_root: bundle.state_root,
    });
    malformed.data.0.push(0);
    assert!(refusal(&prove(bundle.clone(), malformed, &[0, 1, 2]).0).contains("malformed"));
    // Certified, but naming another records root or height.
    let elsewhere = cut_account(CutRecord {
        height: RECORDS_AT,
        state_root: h(0x45),
    });
    assert!(refusal(&prove(bundle.clone(), elsewhere, &[0, 1, 2]).0).contains("unauthenticated"));
    let later = cut_account(CutRecord {
        height: RECORDS_AT + 1,
        state_root: bundle.state_root,
    });
    assert!(refusal(&prove(bundle, later, &[0, 1, 2]).0).contains("unauthenticated"));
    assert!(CutRecord::decode(
        &CutRecord {
            height: 1,
            state_root: h(1)
        }
        .encode()[1..]
    )
    .is_none());
}

#[test]
fn the_records_must_be_the_ones_the_account_names() {
    let (binding, proof) = good();
    let mut garbage = binding.clone();
    garbage.proof = Bytes(vec![0xff; 40]);
    assert!(refusal(&garbage).contains("canonical decode"));

    // A record edited after sealing no longer recomputes the named root.
    let mut tampered = proof.clone();
    tampered.bundle.authority.as_mut().unwrap().record.revoked = true;
    assert!(refusal(&with_proof(&binding, &tampered)).contains("unauthenticated"));

    // Named and certified, but revoked or signed by another key.
    let mut revoked = records(OWNER_SECRET);
    revoked.authority.revoked = true;
    assert!(refusal(&bound(revoked).0).contains("revoked"));
    assert!(refusal(&bound(records([0x08; 32])).0).contains("bad-order-signature"));
}

#[test]
fn every_binding_field_must_be_the_authorizations() {
    let (binding, _) = good();
    // Wallet and operation select the cut account, so another one is not in state.
    for edit in [
        Box::new(|b: &mut Binding| b.wallet = RootId(h(0x99))) as Edit<Binding>,
        Box::new(|b| b.operation = OperationFamilyId::unchecked("op-b")),
    ] {
        let mut b = binding.clone();
        edit(&mut b);
        assert!(refusal(&b).contains("not in the certified logical state"));
    }
    let edits: Vec<(&str, Edit<Binding>)> = vec![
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
