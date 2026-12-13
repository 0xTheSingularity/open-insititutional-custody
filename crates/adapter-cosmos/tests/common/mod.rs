//! Shared fixtures for the Cosmos adapter integration tests.
//!
//! Call [`fixture`] for a consistent profile, wallet, key, asset,
//! destination, evidence and intent; [`sign`] produces the low-s 64-byte
//! signature a Cosmos signer returns for a candidate's payload.
#![allow(dead_code)]

use k256::ecdsa::{Signature, SigningKey};
use oic_adapter_api::*;
use oic_adapter_cosmos::evidence::*;
use oic_adapter_cosmos::*;
use oic_domain_types::*;
use std::collections::BTreeMap;

pub const CHAIN_ID: &str = "theta-testnet-001";
pub const PREFIX: &str = "cosmos";
pub const DENOM: &str = "uatom";
pub const HEIGHT: u64 = 1_000;
pub const TIMEOUT_WINDOW: u64 = 100;
pub const ACCOUNT_NUMBER: u64 = 42;
pub const SEQUENCE: u64 = 7;
pub const GAS_LIMIT: u64 = 200_000;
pub const FEE: u128 = 5_000;
pub const AMOUNT: u128 = 1_000_000;
pub const OBSERVED_AT: u64 = 1_700_000_000;

pub struct Fx {
    pub sk: SigningKey,
    pub pk: [u8; 33],
    pub profile: ChainProfile,
    pub wallet: ChainWallet,
    pub key: KeyDescriptor,
    pub asset: Asset,
    pub destination: CounterpartyDestination,
    pub evidence: EvidenceBundle,
    pub intent: Intent,
}

impl Fx {
    pub fn vctx(&self) -> VerifyContext<'_> {
        VerifyContext { profile: &self.profile, wallet: &self.wallet, key: &self.key, asset: &self.asset, destination: &self.destination, evidence: &self.evidence }
    }

    pub fn build_ctx(&self) -> BuildContext {
        BuildContext {
            intent: self.intent.clone(),
            wallet: self.wallet.clone(),
            key: self.key.clone(),
            asset: self.asset.clone(),
            destination: self.destination.clone(),
            profile: self.profile.clone(),
            evidence: self.evidence.clone(),
            candidate_id: CandidateId::unchecked("cand-1"),
            candidate_revision: 1,
            operation_family_id: OperationFamilyId::unchecked("fam-1"),
            built_at: UnixSeconds(OBSERVED_AT),
        }
    }

    pub fn build(&self) -> Candidate {
        CosmosAdapter.build_candidate(&self.build_ctx()).expect("build")
    }

    pub fn wallet_bech32(&self) -> String {
        address::encode(PREFIX, self.wallet.address.as_slice())
    }
}

pub fn binding() -> CosmosNetworkBinding {
    CosmosNetworkBinding { chain_id: CHAIN_ID.into(), bech32_prefix: PREFIX.into(), native_denom: DENOM.into(), max_timeout_blocks: TIMEOUT_WINDOW }
}

pub fn signing_key(seed: u8) -> SigningKey {
    let mut b = [0x11u8; 32];
    b[0] = seed;
    SigningKey::from_bytes((&b).into()).unwrap()
}

pub fn compressed(sk: &SigningKey) -> [u8; 33] {
    sk.verifying_key().to_encoded_point(true).as_bytes().try_into().unwrap()
}

pub fn canon<T: serde::Serialize>(v: &T) -> Bytes {
    Bytes(oic_canonical_encoding::canonical_bytes(v).unwrap())
}

/// Low-s secp256k1 signature over the 32-byte payload digest.
pub fn sign(sk: &SigningKey, digest: &[u8]) -> SignatureBytes {
    use k256::ecdsa::signature::hazmat::PrehashSigner;
    let sig: Signature = sk.sign_prehash(digest).unwrap();
    let sig = sig.normalize_s().unwrap_or(sig);
    SignatureBytes { scheme: SchemeId::EcdsaSecp256k1Sha256Prehashed, bytes: Bytes(sig.to_bytes().to_vec()) }
}

pub fn fixture() -> Fx {
    let sk = signing_key(1);
    let pk = compressed(&sk);
    let profile = ChainProfile { evidence_sources: Vec::new(),
        chain_profile_id: ChainProfileId::unchecked("cosmos-theta-v1"),
        adapter_id: AdapterId::unchecked(ADAPTER_ID),
        network_id: NetworkId::unchecked("cosmos-theta"),
        network_binding: binding().to_profile_bytes().unwrap(),
        display_name: "Cosmos Hub testnet".into(),
        accepted_versions: vec![VERSION_SIGN_MODE_DIRECT.into()],
        finality_commitment: COMMITMENT_FINALIZED.into(),
        finality_depth: 1,
        max_evidence_age_seconds: 120,
        accepted_trust_levels: vec![EvidenceTrustLevel::DevelopmentSimulator],
    };
    let key = KeyDescriptor {
        key_id: KeyId::unchecked("key-1"),
        key_epoch: Epoch(1),
        scheme: SchemeId::EcdsaSecp256k1Sha256Prehashed,
        public_key: PublicKey { scheme: SchemeId::EcdsaSecp256k1Sha256Prehashed, bytes: Bytes(pk.to_vec()) },
        backend_id: "dev".into(),
        backend_commit: "dev".into(),
        participants: vec![],
        threshold: 1,
        institution_id: InstitutionId::unchecked("inst"),
        environment_id: EnvironmentId::unchecked("dev"),
        networks: vec![profile.network_id.clone()],
        recovery_profile: "none".into(),
    };
    let addr = address::account_address(&pk);
    let wallet = ChainWallet {
        chain_wallet_id: ChainWalletId::unchecked("wallet-1"),
        vault_id: VaultId::unchecked("vault-1"),
        chain_profile_id: profile.chain_profile_id.clone(),
        network_id: profile.network_id.clone(),
        key_id: key.key_id.clone(),
        key_epoch: key.key_epoch,
        address: Bytes(addr.to_vec()),
        address_display: address::encode(PREFIX, &addr),
        active: true,
    };
    let asset = Asset {
        asset_id: AssetId::unchecked("theta-atom"),
        network_id: profile.network_id.clone(),
        asset: AssetKind::Native,
        decimals: 6,
        symbol: "ATOM".into(),
        behavior: AssetBehaviorProfile::Standard,
    };
    let dest_addr = [0x5a; 20];
    let destination = CounterpartyDestination {
        destination_id: DestinationId::unchecked("dest-1"),
        version: 2,
        network_id: profile.network_id.clone(),
        address: Bytes(dest_addr.to_vec()),
        address_display: address::encode(PREFIX, &dest_addr),
        display_name: "Counterparty".into(),
        allowed_assets: vec![],
        verification_evidence: "test".into(),
        activation_epoch: Epoch(1),
        administrative_signatures: vec![],
    };
    let mut items = BTreeMap::new();
    items.insert(KEY_CHAIN_ID.to_string(), Bytes(CHAIN_ID.as_bytes().to_vec()));
    items.insert(account_key(&address::encode(PREFIX, &addr)), canon(&AccountEvidence { account_number: ACCOUNT_NUMBER, sequence: SEQUENCE, balance: Amount(10_000_000) }));
    items.insert(KEY_GAS_LIMIT.to_string(), Bytes(GAS_LIMIT.to_be_bytes().to_vec()));
    items.insert(KEY_FEE_AMOUNT.to_string(), Bytes(FEE.to_be_bytes().to_vec()));
    let evidence = EvidenceBundle { attestations: Vec::new(),
        chain_profile_id: profile.chain_profile_id.clone(),
        network_id: profile.network_id.clone(),
        state: StateReference { height: HEIGHT, hash: Bytes(vec![9; 32]), commitment: COMMITMENT_FINALIZED.into() },
        sources: vec![EvidenceSourceId::unchecked("dev-node")],
        trust_level: EvidenceTrustLevel::DevelopmentSimulator,
        observed_at: UnixSeconds(OBSERVED_AT),
        max_staleness_seconds: 60,
        verifier_version: "test".into(),
        items,
    };
    let intent = Intent {
        schema_version: 1,
        intent_id: IntentId::unchecked("intent-1"),
        institution_id: InstitutionId::unchecked("inst"),
        environment_id: EnvironmentId::unchecked("dev"),
        vault_id: wallet.vault_id.clone(),
        chain_wallet_id: wallet.chain_wallet_id.clone(),
        chain_profile_id: profile.chain_profile_id.clone(),
        operation: IntentOperation::AssetTransfer {
            asset_id: asset.asset_id.clone(),
            amount_base_units: Amount(AMOUNT),
            destination_id: destination.destination_id.clone(),
            destination_version: destination.version,
        },
        constraints: IntentConstraints { max_network_fee_base_units: Amount(50_000), approval_mode: ApprovalMode::ExactCandidate, maximum_successful_payments: 1 },
        purpose: OperationPurpose::Settlement,
        external_reference: "ref".into(),
        proposer_credential_id: CredentialId::unchecked("cred"),
        created_at: UnixSeconds(OBSERVED_AT - 100),
    };
    Fx { sk, pk, profile, wallet, key, asset, destination, evidence, intent }
}
