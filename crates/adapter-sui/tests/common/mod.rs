//! Shared fixtures for the Sui adapter integration tests.
//!
//! Call [`fixture`] for a consistent profile, wallet, key, asset,
//! destination, evidence (two SUI gas coins owned by the wallet) and intent;
//! [`sign`] produces the Ed25519 signature a signer returns for a payload.
#![allow(dead_code)]

use ed25519_dalek::{Signer, SigningKey};
use oic_adapter_api::*;
use oic_adapter_sui::evidence::*;
use oic_adapter_sui::tx::*;
use oic_adapter_sui::*;
use oic_domain_types::*;
use std::collections::BTreeMap;

pub const CHAIN_IDENTIFIER: [u8; 32] = [0x4c; 32];
pub const CHECKPOINT: u64 = 50_000;
pub const EPOCH: u64 = 300;
pub const EXPIRATION_WINDOW: u64 = 2;
pub const RGP: u64 = 750;
pub const BUDGET: u64 = 5_000_000;
pub const AMOUNT: u128 = 1_000_000_000;
pub const OBSERVED_AT: u64 = 1_700_000_000;
pub const GAS_A: [u8; 32] = [0xa1; 32];
pub const GAS_B: [u8; 32] = [0xb2; 32];
pub const GAS_VERSION: u64 = 17;

pub struct Fx {
    pub sk: SigningKey,
    pub pk: [u8; 32],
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
        SuiAdapter.build_candidate(&self.build_ctx()).expect("build")
    }

    pub fn sender(&self) -> [u8; 32] {
        self.wallet.address.as_slice().try_into().unwrap()
    }

    /// Replace the `object:<id>` evidence item.
    pub fn set_object(&mut self, id: &[u8; 32], o: &ObjectEvidence) {
        self.evidence.items.insert(object_key(id), canon(o));
    }

    pub fn set_u64(&mut self, key: &str, v: u64) {
        self.evidence.items.insert(key.to_string(), Bytes(v.to_be_bytes().to_vec()));
    }
}

pub fn binding() -> SuiNetworkBinding {
    SuiNetworkBinding { chain_identifier: Bytes(CHAIN_IDENTIFIER.to_vec()), max_expiration_epochs: EXPIRATION_WINDOW }
}

pub fn signing_key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

pub fn canon<T: serde::Serialize>(v: &T) -> Bytes {
    Bytes(oic_canonical_encoding::canonical_bytes(v).unwrap())
}

/// Ed25519 signature over the payload (the 32-byte intent digest).
pub fn sign(sk: &SigningKey, payload: &[u8]) -> SignatureBytes {
    SignatureBytes { scheme: SchemeId::Ed25519Pure, bytes: Bytes(sk.sign(payload).to_bytes().to_vec()) }
}

pub fn gas_coin(owner: &[u8; 32], version: u64, seed: u8, balance: u64) -> ObjectEvidence {
    ObjectEvidence { version, digest: Bytes(vec![seed; 32]), owner: ObjectOwner::Address(Bytes(owner.to_vec())), object_type: SUI_COIN_TYPE.into(), balance }
}

pub fn fixture() -> Fx {
    let sk = signing_key(7);
    let pk = sk.verifying_key().to_bytes();
    let profile = ChainProfile { evidence_sources: Vec::new(),
        chain_profile_id: ChainProfileId::unchecked("sui-testnet-v1"),
        adapter_id: AdapterId::unchecked(ADAPTER_ID),
        network_id: NetworkId::unchecked("sui-testnet"),
        network_binding: binding().to_profile_bytes().unwrap(),
        display_name: "Sui testnet".into(),
        accepted_versions: vec![VERSION_TRANSACTION_DATA_V1.into()],
        finality_commitment: COMMITMENT_FINALIZED.into(),
        finality_depth: 0,
        max_evidence_age_seconds: 120,
        accepted_trust_levels: vec![EvidenceTrustLevel::DevelopmentSimulator],
    };
    let key = KeyDescriptor {
        key_id: KeyId::unchecked("key-1"),
        key_epoch: Epoch(1),
        scheme: SchemeId::Ed25519Pure,
        public_key: PublicKey { scheme: SchemeId::Ed25519Pure, bytes: Bytes(pk.to_vec()) },
        backend_id: "dev".into(),
        backend_commit: "dev".into(),
        participants: vec![],
        threshold: 1,
        institution_id: InstitutionId::unchecked("inst"),
        environment_id: EnvironmentId::unchecked("dev"),
        networks: vec![profile.network_id.clone()],
        recovery_profile: "none".into(),
    };
    let addr = ed25519_address(&pk);
    let wallet = ChainWallet {
        chain_wallet_id: ChainWalletId::unchecked("wallet-1"),
        vault_id: VaultId::unchecked("vault-1"),
        chain_profile_id: profile.chain_profile_id.clone(),
        network_id: profile.network_id.clone(),
        key_id: key.key_id.clone(),
        key_epoch: key.key_epoch,
        address: Bytes(addr.to_vec()),
        address_display: format!("0x{}", hex::encode(addr)),
        active: true,
    };
    let asset = Asset {
        asset_id: AssetId::unchecked("sui-testnet-sui"),
        network_id: profile.network_id.clone(),
        asset: AssetKind::Native,
        decimals: 9,
        symbol: "SUI".into(),
        behavior: AssetBehaviorProfile::Standard,
    };
    let dest_addr = [0x5a; 32];
    let destination = CounterpartyDestination {
        destination_id: DestinationId::unchecked("dest-1"),
        version: 2,
        network_id: profile.network_id.clone(),
        address: Bytes(dest_addr.to_vec()),
        address_display: format!("0x{}", hex::encode(dest_addr)),
        display_name: "Counterparty".into(),
        allowed_assets: vec![],
        verification_evidence: "test".into(),
        activation_epoch: Epoch(1),
        administrative_signatures: vec![],
    };
    let mut items = BTreeMap::new();
    items.insert(KEY_CHAIN_IDENTIFIER.to_string(), Bytes(CHAIN_IDENTIFIER.to_vec()));
    items.insert(KEY_EPOCH.to_string(), Bytes(EPOCH.to_be_bytes().to_vec()));
    items.insert(KEY_REFERENCE_GAS_PRICE.to_string(), Bytes(RGP.to_be_bytes().to_vec()));
    items.insert(KEY_GAS_BUDGET.to_string(), Bytes(BUDGET.to_be_bytes().to_vec()));
    items.insert(object_key(&GAS_A), canon(&gas_coin(&addr, GAS_VERSION, 1, 800_000_000)));
    items.insert(object_key(&GAS_B), canon(&gas_coin(&addr, GAS_VERSION + 3, 2, 400_000_000)));
    // A coin of someone else and a non-coin object: the builder must skip both.
    items.insert(object_key(&[0xc3; 32]), canon(&gas_coin(&[9; 32], 4, 3, 10_000_000_000)));
    items.insert(
        object_key(&[0xd4; 32]),
        canon(&ObjectEvidence { version: 2, digest: Bytes(vec![4; 32]), owner: ObjectOwner::Address(Bytes(addr.to_vec())), object_type: "0x2::kiosk::Kiosk".into(), balance: 0 }),
    );
    let evidence = EvidenceBundle { attestations: Vec::new(),
        chain_profile_id: profile.chain_profile_id.clone(),
        network_id: profile.network_id.clone(),
        state: StateReference { height: CHECKPOINT, hash: Bytes(vec![9; 32]), commitment: COMMITMENT_FINALIZED.into() },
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
        constraints: IntentConstraints { max_network_fee_base_units: Amount(10_000_000), approval_mode: ApprovalMode::ExactCandidate, maximum_successful_payments: 1 },
        purpose: OperationPurpose::Settlement,
        external_reference: "ref".into(),
        proposer_credential_id: CredentialId::unchecked("cred"),
        created_at: UnixSeconds(OBSERVED_AT - 100),
    };
    Fx { sk, pk, profile, wallet, key, asset, destination, evidence, intent }
}

/// Decode a candidate's transaction.
pub fn tx_of(c: &Candidate) -> TransactionData {
    TransactionData::decode(c.native_unsigned_bytes.as_slice()).unwrap()
}
