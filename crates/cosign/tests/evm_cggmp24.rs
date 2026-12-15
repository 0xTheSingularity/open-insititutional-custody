//! Co-signing an EVM transfer for a super wallet user key over 2-of-3
//! threshold ECDSA (cggmp24). Not audited; never use with real funds.
//!
//! The key ceremony and the per-user aux run once per test binary
//! ([`enrolled`]). The wallet address is recomputed from `X_u` with `k256`
//! and `sha3`, and every signature is recovered with `k256` over
//! `keccak256(unsigned type-2 bytes)`, not with the code under test.
//!
//! Verify: `cargo test --locked -p oic-cosign --test evm_cggmp24`
mod common;

use common::*;
use k256::elliptic_curve::sec1::ToEncodedPoint;
use oic_adapter_api::{ChainAdapter, ChainProfile};
use oic_adapter_evm::evidence::*;
use oic_adapter_evm::{network_binding, transfer_call, EvmAdapter, EvmFeeModel, VERSION_TYPE2};
use oic_cosign::cggmp24::Cggmp24User;
use oic_cosign::*;
use oic_crypto_provider::*;
use oic_crypto_provider_cggmp24_secp256k1::user_share::{run_user_aux, Cggmp24UserSigner, UserShareKey};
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
    ed25519_dalek::SigningKey::from_bytes(&identity_seed(name)).verifying_key().to_bytes()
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
                let p = Cggmp24Secp256k1Provider::for_scheme(EVM, pid(n), [0x61 + i as u8; 32], Box::new(StdRng::seed_from_u64(50 + i as u64))).unwrap();
                p.set_identity_key(identity_seed(n));
                p
            })
            .collect();
        let refs: Vec<&Cggmp24Secp256k1Provider> = vs.iter().collect();
        let primes: Vec<Primes> = serde_json::from_str(include_str!("../../crypto-provider-cggmp24-secp256k1/tests/fixtures/primes-128.json")).unwrap();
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
        let share = UserShareKey::derive(EVM, &root(), &ShareSecret::from_prf_output([9; 32])).unwrap();
        let registration = share.register(&root(), &mut StdRng::seed_from_u64(7)).unwrap();
        let views: Vec<_> = vs.iter().map(|v| v.register_user(&KeyId::unchecked(NET), &registration).unwrap()).collect();
        let user = Cggmp24UserSigner::new(share, views[0].clone(), Box::new(StdRng::seed_from_u64(8))).unwrap();
        user.set_identity_key(identity_seed("user"));
        for v in &vs {
            for n in names.iter().filter(|n| **n != v.participant().as_str()) {
                v.set_peer_identity(&pid(n), identity_public(n)).unwrap();
            }
            v.set_peer_identity(user.participant(), identity_public("user")).unwrap();
            user.set_peer_identity(v.participant(), identity_public(v.participant().as_str())).unwrap();
        }
        let mut user_primes: Vec<Primes> = serde_json::from_str(include_str!("../../crypto-provider-cggmp24-secp256k1/tests/fixtures/primes-user-128.json")).unwrap();
        run_user_aux(&refs, &user, 1, primes, user_primes.swap_remove(0)).unwrap();
        let key = user_key_descriptor(&dkg.descriptor, &UserKeyId::new(root(), EVM), views[0].address_public_key()).unwrap();
        Enrolled { vs, user, key }
    })
}

/// The EVM address of a compressed secp256k1 key, recomputed here.
fn evm_address(key: &[u8]) -> [u8; 20] {
    let pk = k256::PublicKey::from_sec1_bytes(key).unwrap();
    Keccak256::digest(&pk.to_encoded_point(false).as_bytes()[1..])[12..].try_into().unwrap()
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
    items.insert(KEY_BASE_FEE.to_string(), Bytes(10_000_000_000u128.to_be_bytes().to_vec()));
    items.insert(KEY_PRIORITY_FEE.to_string(), Bytes(1_000_000_000u128.to_be_bytes().to_vec()));
    items.insert(KEY_CHAIN_ID.to_string(), Bytes(CHAIN_ID.to_be_bytes().to_vec()));
    items.insert(KEY_GENESIS_HASH.to_string(), Bytes(vec![0x25; 32]));
    items.insert(code_key(&sender), Bytes(EMPTY_CODE_HASH.to_vec()));
    let inventory = AllowanceInventory { owner: Bytes(sender.to_vec()), as_of_height: 1000, as_of_hash: Bytes(vec![7; 32]), entries: vec![] };
    items.insert(allowances_key(&sender), Bytes(oic_canonical_encoding::canonical_bytes(&inventory).unwrap()));
    let call = transfer_call(&AssetKind::Native, &DEST, AMOUNT).unwrap();
    let estimate = GasEstimate { from: Bytes(sender.to_vec()), to: Bytes(call.to.to_vec()), value: Amount(call.value), data: Bytes(call.data), gas: 54_166 };
    items.insert(KEY_GAS_ESTIMATE.to_string(), Bytes(oic_canonical_encoding::canonical_bytes(&estimate).unwrap()));
    Registry {
        wallet: wallet(&profile, key, sender.to_vec(), format!("0x{}", hex(&sender))),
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
    NativeNonceSlot { network: NetworkId::unchecked(NETWORK), account: format!("0x{}", hex(registry.wallet.address.as_slice())), nonce: NONCE }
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
    assert_eq!(evm_address(key.to_encoded_point(true).as_bytes()), wallet, "the wallet address key signed it");
}

struct Party<'a> {
    ledgers: Vec<InMemoryLedger>,
    user_ledger: InMemoryLedger,
    source: Reservations,
    registry: &'a Registry,
}

impl<'a> Party<'a> {
    fn new(registry: &'a Registry) -> Self {
        Party { ledgers: (0..3).map(|_| InMemoryLedger::new()).collect(), user_ledger: InMemoryLedger::new(), source: Reservations::default(), registry }
    }

    fn sign(&self, session: &str, candidate: &Candidate, reserved: &FinalizedReservation) -> Result<Cosigned, NotCosigned> {
        let e = enrolled();
        let links: Vec<LocalValidator<'_>> = e
            .vs
            .iter()
            .zip(&self.ledgers)
            .map(|(provider, ledger)| LocalValidator {
                participant: provider.participant().clone(),
                validator: CosignValidator::new(provider, &EvmAdapter, ledger, &self.source, Epoch(1)),
                ctx: self.registry.ctx(),
            })
            .collect();
        let links: Vec<&dyn ValidatorLink> = links.iter().map(|l| l as &dyn ValidatorLink).collect();
        let driver = CosignDriver { user: &Cggmp24User(&e.user), ledger: &self.user_ledger, adapter: &EvmAdapter, threshold: 2 };
        driver.sign(session, candidate, &self.registry.ctx(), reserved, &links)
    }
}

#[test]
fn two_of_three_validators_and_the_user_sign_an_evm_transfer() {
    let e = enrolled();
    let r = registry(&e.key);
    let party = Party::new(&r);
    let candidate = EvmAdapter.build_candidate(&r.build_ctx("cand-1", 1, "op-a", AMOUNT, FEE_CEILING)).unwrap();
    let reserved = reservation(root(), "op-a", &r, slot(&r), FEE_CEILING);
    party.source.put(&reserved);

    let signed = party.sign("evm-sign", &candidate, &reserved).unwrap();

    assert_eq!(signed.validators, vec![pid("v1"), pid("v2")]);
    assert!(signed.aborts.is_empty());
    assert_signed_by_wallet(candidate.native_unsigned_bytes.as_slice(), &signed.signature, r.wallet.address.as_slice());
}

#[test]
fn a_second_operation_at_a_claimed_slot_is_refused_and_a_fee_bump_is_signed() {
    let e = enrolled();
    let r = registry(&e.key);
    let party = Party::new(&r);
    let original = EvmAdapter.build_candidate(&r.build_ctx("cand-1", 1, "op-a", AMOUNT, FEE_CEILING)).unwrap();
    let op_a = reservation(root(), "op-a", &r, slot(&r), FEE_CEILING);
    let op_b = reservation(root(), "op-b", &r, slot(&r), FEE_CEILING);
    party.source.put(&op_a);
    party.source.put(&op_b);
    party.sign("evm-a", &original, &op_a).unwrap();

    // A fee bump of op-a: new bytes at the same nonce, a higher fee within the ceiling.
    let bump = EvmAdapter.build_fee_replacement(&r.build_ctx("cand-2", 2, "op-a", AMOUNT, FEE_CEILING), &original).unwrap();
    assert_ne!(bump.native_unsigned_bytes, original.native_unsigned_bytes);
    let fee = |c: &Candidate| EvmAdapter.decode_candidate(c, &r.ctx()).unwrap().max_native_fee();
    assert!(fee(&bump) > fee(&original) && fee(&bump).0 <= FEE_CEILING);
    let bumped = party.sign("evm-a-bump", &bump, &op_a).unwrap();
    assert_signed_by_wallet(bump.native_unsigned_bytes.as_slice(), &bumped.signature, r.wallet.address.as_slice());

    // op-b at op-a's nonce: v1 and v2 hold op-a there and refuse; v3 alone
    // is below the threshold, so nothing is signed.
    let other = EvmAdapter.build_candidate(&r.build_ctx("cand-3", 1, "op-b", AMOUNT, FEE_CEILING)).unwrap();
    let refused = party.sign("evm-b", &other, &op_b).unwrap_err();
    let refusers: Vec<&ParticipantId> = refused.aborts.iter().map(|a| &a.party).collect();
    assert_eq!(refusers, vec![&pid("v1"), &pid("v2")]);
    for a in &refused.aborts {
        assert!(matches!(&a.abort, CosignAbort::SlotClaimed(err) if err.code == ErrorCode::ResourceConflict), "{a:?}");
    }
    // The fee bump stayed below a ceiling exactly at its own fee too.
    let mut tight = op_a.clone();
    tight.expectation.fee_ceiling = fee(&bump);
    assert!(party.sign("evm-a-tight", &bump, &tight).is_ok());
    tight.expectation.fee_ceiling = Amount(fee(&bump).0 - 1);
    let over = party.sign("evm-a-over", &bump, &tight).unwrap_err();
    assert_eq!(over.aborts[0].abort, CosignAbort::Differs(Field::FeeCeiling));
}
