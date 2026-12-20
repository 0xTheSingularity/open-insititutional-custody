//! O05.06 (uvm#2472): signing is bound to the exact authorized EVM bytes.
//! Not audited; never use with real funds.
//!
//! The synthetic transfer is the ticket's: 1,000,000 wei, nonce 5, chain
//! 11,155,111. The binding commits to the candidate's exact native bytes.
//! Changing the recipient, amount, fee (within the ceiling), chain id or any
//! byte is refused by [`check_bound_candidate`] before any ledger write. A
//! binding the node recommitted to changed bytes is still refused by the
//! pinned adapter's field checks, except the fee bump, which is a new
//! authorization. The approved candidate is co-signed and the signer is
//! recovered with `k256` over `keccak256(unsigned type-2 bytes)`.
//!
//! The executor here is the user-key model's address key: the validator-only
//! executor descriptor is O01's.
//!
//! Verify: `cargo test --locked -p oic-cosign --test o05_exact_evm_bytes`
mod common;
mod o05_support;

use common::*;
use k256::elliptic_curve::sec1::ToEncodedPoint;
use o05_support::{h, sample, KeyedCut, CUT_KEY};
use oic_adapter_api::{ChainAdapter, ChainProfile};
use oic_adapter_evm::evidence::*;
use oic_adapter_evm::{network_binding, transfer_call, EvmAdapter, EvmFeeModel, VERSION_TYPE2};
use oic_cosign::cggmp24::Cggmp24User;
use oic_cosign::finalized::*;
use oic_cosign::*;
use oic_crypto_provider::*;
use oic_crypto_provider_cggmp24_secp256k1::user_share::{
    run_user_aux, Cggmp24UserSigner, UserShareKey,
};
use oic_crypto_provider_cggmp24_secp256k1::{run_dkg, Cggmp24Secp256k1Provider, Primes};
use oic_domain_types::*;
use oic_one_time_state_ledger::InMemoryLedger;
use rand::rngs::StdRng;
use rand::SeedableRng;
use sha3::{Digest, Keccak256};
use std::collections::BTreeMap;
use std::sync::OnceLock;

const EVM: SchemeId = SchemeId::EcdsaSecp256k1Keccak256Prehashed;
const NET: &str = "key-evm-net";
const NETWORK: &str = "evm-11155111";
const W: &str = "0x8ba1f109551bd432803012645ac136ddd64dba72";
const CHAIN_ID: u64 = 11_155_111;
const NONCE: u64 = 5;
const FEE_CEILING: u128 = 10u128.pow(16);
const DEST: [u8; 20] = [0xde; 20];

fn root() -> RootId {
    RootId::from_canonical_address(W).unwrap()
}

fn identity_seed(name: &str) -> [u8; 32] {
    let mut seed = [0x40; 32];
    seed[..name.len()].copy_from_slice(name.as_bytes());
    seed
}

fn identity_public(name: &str) -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(&identity_seed(name))
        .verifying_key()
        .to_bytes()
}

struct Enrolled {
    vs: Vec<Cggmp24Secp256k1Provider>,
    user: Cggmp24UserSigner,
    key: KeyDescriptor,
}

/// A 2-of-3 cggmp24 network key, the user registered under it, and the
/// per-user aux info, once per test binary.
fn enrolled() -> &'static Enrolled {
    static ENROLLED: OnceLock<Enrolled> = OnceLock::new();
    ENROLLED.get_or_init(|| {
        let names = ["v1", "v2", "v3"];
        let vs: Vec<Cggmp24Secp256k1Provider> = names
            .iter()
            .enumerate()
            .map(|(i, n)| {
                let p = Cggmp24Secp256k1Provider::for_scheme(
                    EVM,
                    pid(n),
                    [0x61 + i as u8; 32],
                    Box::new(StdRng::seed_from_u64(50 + i as u64)),
                )
                .unwrap();
                p.set_identity_key(identity_seed(n));
                p
            })
            .collect();
        let refs: Vec<&Cggmp24Secp256k1Provider> = vs.iter().collect();
        let primes: Vec<Primes> = serde_json::from_str(include_str!(
            "../../crypto-provider-cggmp24-secp256k1/tests/fixtures/primes-128.json"
        ))
        .unwrap();
        let dkg = run_dkg(
            &refs,
            &KeygenCeremony {
                key_id: KeyId::unchecked(NET),
                key_epoch: Epoch(1),
                institution_id: InstitutionId::unchecked("inst"),
                environment_id: EnvironmentId::unchecked("dev"),
                participants: names.iter().map(|n| pid(n)).collect(),
                threshold: 2,
                networks: vec![NetworkId::unchecked(NETWORK)],
                recovery_profile: "dkg".into(),
            },
            primes.clone(),
        )
        .unwrap();
        let share =
            UserShareKey::derive(EVM, &root(), &ShareSecret::from_prf_output([9; 32])).unwrap();
        let registration = share
            .register(&root(), &mut StdRng::seed_from_u64(7))
            .unwrap();
        let views: Vec<_> = vs
            .iter()
            .map(|v| {
                v.register_user(&KeyId::unchecked(NET), &registration)
                    .unwrap()
            })
            .collect();
        let user =
            Cggmp24UserSigner::new(share, views[0].clone(), Box::new(StdRng::seed_from_u64(8)))
                .unwrap();
        user.set_identity_key(identity_seed("user"));
        for v in &vs {
            for n in names.iter().filter(|n| **n != v.participant().as_str()) {
                v.set_peer_identity(&pid(n), identity_public(n)).unwrap();
            }
            v.set_peer_identity(user.participant(), identity_public("user"))
                .unwrap();
            user.set_peer_identity(v.participant(), identity_public(v.participant().as_str()))
                .unwrap();
        }
        let mut user_primes: Vec<Primes> = serde_json::from_str(include_str!(
            "../../crypto-provider-cggmp24-secp256k1/tests/fixtures/primes-user-128.json"
        ))
        .unwrap();
        run_user_aux(&refs, &user, 1, primes, user_primes.swap_remove(0)).unwrap();
        let key = user_key_descriptor(
            &dkg.descriptor,
            &UserKeyId::new(root(), EVM),
            views[0].address_public_key(),
        )
        .unwrap();
        Enrolled { vs, user, key }
    })
}

/// The EVM address of a compressed secp256k1 key, recomputed here.
fn evm_address(key: &[u8]) -> [u8; 20] {
    let pk = k256::PublicKey::from_sec1_bytes(key).unwrap();
    Keccak256::digest(&pk.to_encoded_point(false).as_bytes()[1..])[12..]
        .try_into()
        .unwrap()
}

fn registry(key: &KeyDescriptor) -> Registry {
    let profile = ChainProfile {
        evidence_sources: Vec::new(),
        chain_profile_id: ChainProfileId::unchecked("evm-sepolia-v1"),
        adapter_id: AdapterId::unchecked("evm"),
        network_id: NetworkId::unchecked(NETWORK),
        network_binding: network_binding(CHAIN_ID, [0x25; 32], EvmFeeModel::L1).unwrap(),
        display_name: "Sepolia".into(),
        accepted_versions: vec![VERSION_TYPE2.into()],
        finality_commitment: "finalized".into(),
        finality_depth: 2,
        max_evidence_age_seconds: 120,
        accepted_trust_levels: vec![EvidenceTrustLevel::DevelopmentSimulator],
    };
    let sender = evm_address(key.public_key.bytes.as_slice());
    let mut items = BTreeMap::new();
    items.insert(nonce_key(&sender), Bytes(NONCE.to_be_bytes().to_vec()));
    items.insert(
        KEY_BASE_FEE.to_string(),
        Bytes(10_000_000_000u128.to_be_bytes().to_vec()),
    );
    items.insert(
        KEY_PRIORITY_FEE.to_string(),
        Bytes(1_000_000_000u128.to_be_bytes().to_vec()),
    );
    items.insert(
        KEY_CHAIN_ID.to_string(),
        Bytes(CHAIN_ID.to_be_bytes().to_vec()),
    );
    items.insert(KEY_GENESIS_HASH.to_string(), Bytes(vec![0x25; 32]));
    items.insert(code_key(&sender), Bytes(EMPTY_CODE_HASH.to_vec()));
    let inventory = AllowanceInventory {
        owner: Bytes(sender.to_vec()),
        as_of_height: 1000,
        as_of_hash: Bytes(vec![7; 32]),
        entries: vec![],
    };
    items.insert(
        allowances_key(&sender),
        Bytes(oic_canonical_encoding::canonical_bytes(&inventory).unwrap()),
    );
    let call = transfer_call(&AssetKind::Native, &DEST, AMOUNT).unwrap();
    let estimate = GasEstimate {
        from: Bytes(sender.to_vec()),
        to: Bytes(call.to.to_vec()),
        value: Amount(call.value),
        data: Bytes(call.data),
        gas: 54_166,
    };
    items.insert(
        KEY_GAS_ESTIMATE.to_string(),
        Bytes(oic_canonical_encoding::canonical_bytes(&estimate).unwrap()),
    );
    Registry {
        wallet: wallet(
            &profile,
            key,
            sender.to_vec(),
            format!("0x{}", hex(&sender)),
        ),
        destination: destination(&profile, DEST.to_vec(), format!("0x{}", hex(&DEST))),
        evidence: evidence(&profile, items),
        asset: Asset {
            asset_id: AssetId::unchecked("sepolia-eth"),
            network_id: profile.network_id.clone(),
            asset: AssetKind::Native,
            decimals: 18,
            symbol: "ETH".into(),
            behavior: AssetBehaviorProfile::Standard,
        },
        profile,
        key: key.clone(),
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn slot(registry: &Registry) -> NativeNonceSlot {
    NativeNonceSlot {
        network: NetworkId::unchecked(NETWORK),
        account: format!("0x{}", hex(registry.wallet.address.as_slice())),
        nonce: NONCE,
    }
}

/// Recover the signer of `signature` (r || s || recid) over the type-2
/// signing digest of `unsigned` and check it is the wallet.
fn assert_signed_by_wallet(unsigned: &[u8], signature: &SignatureBytes, wallet: &[u8]) {
    let digest = Keccak256::digest(unsigned);
    let bytes = signature.bytes.as_slice();
    assert_eq!(bytes.len(), 65);
    let sig = k256::ecdsa::Signature::from_slice(&bytes[..64]).unwrap();
    let recid = k256::ecdsa::RecoveryId::from_byte(bytes[64]).unwrap();
    let key = k256::ecdsa::VerifyingKey::recover_from_prehash(&digest, &sig, recid).unwrap();
    assert_eq!(
        evm_address(key.to_encoded_point(true).as_bytes()),
        wallet,
        "the wallet address key signed it"
    );
}

fn verifier() -> KeyedCut {
    KeyedCut(CUT_KEY)
}

/// The node's binding of `operation` for the candidate `committed`.
fn binding_for(r: &Registry, operation: &str, committed: &Candidate) -> Binding {
    let mut b = sample(h(0x55), NET, slot(r));
    b.wallet = root();
    b.operation = op(operation);
    b.candidate_commitment = candidate_binding_commitment(committed);
    verifier().sign(b)
}

/// Replace the single occurrence of `from` in the native bytes with `to`.
fn mutate(candidate: &Candidate, from: &[u8], to: &[u8]) -> Candidate {
    let bytes = candidate.native_unsigned_bytes.as_slice();
    let at: Vec<usize> = (0..=bytes.len() - from.len())
        .filter(|i| &bytes[*i..*i + from.len()] == from)
        .collect();
    assert_eq!(at.len(), 1, "{} occurs once", hex(from));
    let mut out = bytes.to_vec();
    out[at[0]..at[0] + to.len()].copy_from_slice(to);
    let mut c = candidate.clone();
    c.native_unsigned_bytes = Bytes(out);
    c
}

/// A validator that runs the bound checks before its co-sign engine, as
/// the sidecar does: no ledger write happens unless the binding admits the
/// exact candidate.
struct BoundValidator<'a> {
    inner: LocalValidator<'a>,
    binding: Binding,
    reservation: FinalizedReservation,
}

impl ValidatorLink for BoundValidator<'_> {
    fn participant(&self) -> &ParticipantId {
        &self.inner.participant
    }
    fn open(&self, request: &SessionRequest<'_>) -> Result<ProtocolStep, CosignAbort> {
        check_bound_candidate(
            &EvmAdapter,
            request.candidate,
            &self.inner.ctx,
            &self.reservation,
            &self.binding,
            &verifier(),
        )
        .map_err(|r| CosignAbort::Session(OicError::invalid_request(r.to_string())))?;
        self.inner.open(request)
    }
    fn advance(
        &self,
        session_id: &SigningSessionId,
        message: &PeerMessage,
    ) -> Result<ProtocolStep, CosignAbort> {
        self.inner.advance(session_id, message)
    }
    fn abort(&self, session_id: &SigningSessionId) {
        self.inner.abort(session_id)
    }
}

/// Co-sign `candidate` through three bound validators with counting ledgers.
fn bound_sign(
    r: &Registry,
    binding: &Binding,
    reserved: &FinalizedReservation,
    candidate: &Candidate,
    ledgers: &[CountingLedger],
) -> Result<Cosigned, NotCosigned> {
    let e = enrolled();
    let source = Reservations::of(&[reserved]);
    let links: Vec<BoundValidator<'_>> = e
        .vs
        .iter()
        .zip(ledgers)
        .map(|(provider, ledger)| BoundValidator {
            inner: LocalValidator {
                participant: provider.participant().clone(),
                validator: CosignValidator::new(provider, &EvmAdapter, ledger, &source, Epoch(1)),
                ctx: r.ctx(),
            },
            binding: binding.clone(),
            reservation: reserved.clone(),
        })
        .collect();
    let links: Vec<&dyn ValidatorLink> = links.iter().map(|l| l as &dyn ValidatorLink).collect();
    let user_ledger = InMemoryLedger::new();
    let driver = CosignDriver {
        user: &Cggmp24User(&e.user),
        ledger: &user_ledger,
        adapter: &EvmAdapter,
        threshold: 2,
    };
    driver.sign("o05-evm", candidate, &r.ctx(), reserved, &links)
}

fn ledgers() -> Vec<CountingLedger> {
    (0..3).map(|_| CountingLedger::default()).collect()
}

#[test]
fn each_changed_field_is_refused_before_any_ledger_write() {
    let e = enrolled();
    let r = registry(&e.key);
    let reserved = reservation(root(), "op-a", &r, slot(&r), FEE_CEILING);
    let approved = EvmAdapter
        .build_candidate(&r.build_ctx("cand-1", 1, "op-a", AMOUNT, FEE_CEILING))
        .unwrap();
    let binding = binding_for(&r, "op-a", &approved);
    let ctx = r.ctx();
    let check = |c: &Candidate, b: &Binding| {
        check_bound_candidate(&EvmAdapter, c, &ctx, &reserved, b, &verifier())
    };
    check(&approved, &binding).unwrap();

    // The synthetic fields, as they appear in the RLP of the type-2 bytes.
    let chain = [0x83, 0xaa, 0x36, 0xa7]; // 11,155,111
    let amount = [0x83, 0x0f, 0x42, 0x40]; // 1,000,000
    let mut recipient = vec![0x94];
    recipient.extend_from_slice(&DEST);
    let mut other_recipient = vec![0x94];
    other_recipient.extend_from_slice(&[0xdf; 20]);
    let fee_bump = EvmAdapter
        .build_fee_replacement(
            &r.build_ctx("cand-2", 2, "op-a", AMOUNT, FEE_CEILING),
            &approved,
        )
        .unwrap();
    // The bump's fee is within the ceiling, so the field checks alone accept it.
    check_candidate(&EvmAdapter, &fee_bump, &ctx, &reserved).unwrap();
    let mut last_byte = approved.clone();
    let mut raw = last_byte.native_unsigned_bytes.0.clone();
    *raw.last_mut().unwrap() ^= 1;
    last_byte.native_unsigned_bytes = Bytes(raw);

    let matrix: Vec<(&str, Candidate)> = vec![
        ("recipient", mutate(&approved, &recipient, &other_recipient)),
        (
            "amount",
            mutate(&approved, &amount, &[0x83, 0x0f, 0x42, 0x41]),
        ),
        ("fee within the ceiling", fee_bump.clone()),
        (
            "chain id",
            mutate(&approved, &chain, &[0x83, 0xaa, 0x36, 0xa8]),
        ),
        ("last byte", last_byte),
    ];
    let mut digests = Vec::new();
    for (field, changed) in &matrix {
        assert_ne!(
            candidate_binding_commitment(changed),
            binding.candidate_commitment,
            "{field}"
        );
        assert_eq!(
            check(changed, &binding).unwrap_err(),
            BindingRefusal::CandidateCommitment,
            "{field}"
        );
        let ledgers = ledgers();
        assert!(
            bound_sign(&r, &binding, &reserved, changed, &ledgers).is_err(),
            "{field} is not co-signed"
        );
        assert!(
            ledgers.iter().all(|l| l.writes() == 0),
            "{field}: no ledger write"
        );
        digests.push((
            field.to_string(),
            hex(&Keccak256::digest(changed.native_unsigned_bytes.as_slice())),
            hex(&candidate_binding_commitment(changed).0),
        ));
    }
    // Even a binding the node recommitted to changed bytes cannot move value
    // elsewhere: the pinned adapter's field checks refuse it before the ledger.
    for (field, changed) in &matrix[..2] {
        let rebound = binding_for(&r, "op-a", changed);
        assert!(
            matches!(check(changed, &rebound), Err(BindingRefusal::Cosign(a)) if a.before_ledger()),
            "{field}"
        );
    }
    assert!(
        matches!(check(&matrix[3].1, &binding_for(&r, "op-a", &matrix[3].1)), Err(BindingRefusal::Cosign(a)) if a.before_ledger())
    );
    // A binding for another chain or another operation is refused too.
    let mut elsewhere = binding.clone();
    elsewhere.network = NetworkId::unchecked("evm-1");
    elsewhere.nonce_slot.network = NetworkId::unchecked("evm-1");
    assert_eq!(
        check(&approved, &verifier().sign(elsewhere)),
        Err(BindingRefusal::Reservation("network"))
    );
    assert_eq!(
        check(&approved, &binding_for(&r, "op-b", &approved)),
        Err(BindingRefusal::Reservation("operation"))
    );

    // The mutation matrix: every changed candidate has its own signing digest
    // and commitment.
    let mut seen: Vec<&String> = digests.iter().map(|d| &d.1).collect();
    seen.sort();
    seen.dedup();
    assert_eq!(seen.len(), matrix.len());
}

#[test]
fn the_approved_candidate_is_signed_by_the_approved_executor_address() {
    let e = enrolled();
    let r = registry(&e.key);
    let reserved = reservation(root(), "op-a", &r, slot(&r), FEE_CEILING);
    let approved = EvmAdapter
        .build_candidate(&r.build_ctx("cand-1", 1, "op-a", AMOUNT, FEE_CEILING))
        .unwrap();
    let binding = binding_for(&r, "op-a", &approved);
    let ledgers = ledgers();

    let signed = bound_sign(&r, &binding, &reserved, &approved, &ledgers).unwrap();

    // Recovered independently from keccak256 of the exact authorized bytes.
    assert_signed_by_wallet(
        approved.native_unsigned_bytes.as_slice(),
        &signed.signature,
        r.wallet.address.as_slice(),
    );
    assert_eq!(
        r.wallet.address.as_slice(),
        &evm_address(e.key.public_key.bytes.as_slice())
    );
    // The two signing validators each claimed the slot once.
    let claimed: Vec<usize> = ledgers.iter().map(|l| l.writes()).collect();
    assert_eq!(claimed.iter().filter(|w| **w > 0).count(), 2, "{claimed:?}");
}
