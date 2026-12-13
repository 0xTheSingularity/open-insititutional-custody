//! Shared fixtures for XRPL adapter integration tests: a devnet-style
//! profile (NetworkID 2, so no `NetworkID` field), an Ed25519 master-key
//! wallet from a fixed seed, a funded sender and an existing destination in
//! validated-ledger evidence, and a signer that returns the Ed25519
//! signature over the payload message.
#![allow(dead_code)]

use ed25519_dalek::{Signer, SigningKey};
use oic_adapter_api::*;
use oic_adapter_xrpl::address::*;
use oic_adapter_xrpl::evidence::*;
use oic_adapter_xrpl::*;
use oic_domain_types::*;
use std::collections::BTreeMap;

pub const OBSERVED_AT: u64 = 1_700_000_000;
pub const NETWORK: u32 = 2;
pub const VALIDATED: u32 = 5_000;
pub const SEQUENCE: u32 = 41;
pub const BALANCE: u64 = 50_000_000;
pub const RESERVE_BASE: u64 = 1_000_000;
pub const RESERVE_INC: u64 = 200_000;
pub const OWNER_COUNT: u32 = 2;
pub const BASE_FEE: u64 = 12;
pub const AMOUNT: u128 = 7_000_000;
pub const DEST_TAG: u32 = 9_001;

pub fn signing_key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

pub fn account_of(sk: &SigningKey) -> [u8; 20] {
    account_id(&ed25519_signing_pub_key(&sk.verifying_key().to_bytes()))
}

pub fn dest_id() -> [u8; 20] {
    account_of(&signing_key(2))
}

pub fn profile_for(network: u32) -> ChainProfile {
    ChainProfile { evidence_sources: Vec::new(),
        chain_profile_id: ChainProfileId::unchecked("xrpl-dev-v1"),
        adapter_id: AdapterId::unchecked(ADAPTER_ID),
        network_id: NetworkId::unchecked("xrpl-dev"),
        network_binding: network_binding_for(network),
        display_name: "XRPL devnet".into(),
        accepted_versions: vec![VERSION_PAYMENT.into()],
        finality_commitment: "validated".into(),
        finality_depth: 1,
        max_evidence_age_seconds: 120,
        accepted_trust_levels: vec![EvidenceTrustLevel::DevelopmentSimulator],
    }
}

pub fn item<T: serde::Serialize>(v: &T) -> Bytes {
    Bytes(oic_canonical_encoding::canonical_bytes(v).unwrap())
}

pub fn account(exists: bool, balance: u64, sequence: u32, flags: u32) -> AccountEvidence {
    AccountEvidence { exists, balance_drops: balance, sequence, owner_count: if exists { OWNER_COUNT } else { 0 }, flags, regular_key: None, signer_list: false }
}

pub fn ledger(validated: u32) -> LedgerEvidence {
    LedgerEvidence { validated_ledger_index: validated, base_fee_drops: BASE_FEE, reserve_base_drops: RESERVE_BASE, reserve_increment_drops: RESERVE_INC }
}

pub struct Fx {
    pub sk: SigningKey,
    pub sender: [u8; 20],
    pub profile: ChainProfile,
    pub wallet: ChainWallet,
    pub key: KeyDescriptor,
    pub asset: Asset,
    pub destination: CounterpartyDestination,
    pub evidence: EvidenceBundle,
    pub intent: Intent,
}

/// Devnet fixture paying `AMOUNT` drops to the tagged destination.
pub fn fixture() -> Fx {
    fixture_on(NETWORK)
}

pub fn fixture_on(network: u32) -> Fx {
    let sk = signing_key(1);
    let profile = profile_for(network);
    let pk = sk.verifying_key().to_bytes().to_vec();
    let key = KeyDescriptor {
        key_id: KeyId::unchecked("xrpl-key-1"),
        key_epoch: Epoch(1),
        scheme: SCHEME,
        public_key: PublicKey { scheme: SCHEME, bytes: Bytes(pk) },
        backend_id: "dev".into(),
        backend_commit: "dev".into(),
        participants: vec![],
        threshold: 1,
        institution_id: InstitutionId::unchecked("inst"),
        environment_id: EnvironmentId::unchecked("dev"),
        networks: vec![profile.network_id.clone()],
        recovery_profile: "none".into(),
    };
    let (address, display) = XrplAdapter.derive_address(&key.public_key).unwrap();
    let sender: [u8; 20] = address.as_slice().try_into().unwrap();
    let wallet = ChainWallet {
        chain_wallet_id: ChainWalletId::unchecked("xrpl-wallet-1"),
        vault_id: VaultId::unchecked("vault-1"),
        chain_profile_id: profile.chain_profile_id.clone(),
        network_id: profile.network_id.clone(),
        key_id: key.key_id.clone(),
        key_epoch: key.key_epoch,
        address,
        address_display: display,
        active: true,
    };
    let asset = Asset {
        asset_id: AssetId::unchecked("xrpl-dev-xrp"),
        network_id: profile.network_id.clone(),
        asset: AssetKind::Native,
        decimals: 6,
        symbol: "XRP".into(),
        behavior: AssetBehaviorProfile::Standard,
    };
    let dest_bytes = destination_bytes(&dest_id(), Some(DEST_TAG));
    let destination = CounterpartyDestination {
        destination_id: DestinationId::unchecked("xrpl-dest-1"),
        version: 3,
        network_id: profile.network_id.clone(),
        address_display: destination_display(&dest_bytes).unwrap(),
        address: Bytes(dest_bytes),
        display_name: "Exchange deposit".into(),
        allowed_assets: vec![],
        verification_evidence: "test".into(),
        activation_epoch: Epoch(1),
        administrative_signatures: vec![],
    };
    let mut items = BTreeMap::new();
    items.insert(KEY_NETWORK_ID.to_string(), Bytes(network.to_be_bytes().to_vec()));
    items.insert(KEY_LEDGER.to_string(), item(&ledger(VALIDATED)));
    items.insert(account_key(&sender), item(&account(true, BALANCE, SEQUENCE, 0)));
    items.insert(account_key(&dest_id()), item(&account(true, 1_000_000_000, 9, LSF_REQUIRE_DEST_TAG)));
    let evidence = EvidenceBundle { attestations: Vec::new(),
        chain_profile_id: profile.chain_profile_id.clone(),
        network_id: profile.network_id.clone(),
        state: StateReference { height: VALIDATED as u64, hash: Bytes(vec![7; 32]), commitment: "validated".into() },
        sources: vec![EvidenceSourceId::unchecked("dev-rippled")],
        trust_level: EvidenceTrustLevel::DevelopmentSimulator,
        observed_at: UnixSeconds(OBSERVED_AT),
        max_staleness_seconds: 60,
        verifier_version: "test".into(),
        items,
    };
    let intent = Intent {
        schema_version: 1,
        intent_id: IntentId::unchecked("intent-xrpl-1"),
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
        constraints: IntentConstraints { max_network_fee_base_units: Amount(100), approval_mode: ApprovalMode::ExactCandidate, maximum_successful_payments: 1 },
        purpose: OperationPurpose::Settlement,
        external_reference: "ref".into(),
        proposer_credential_id: CredentialId::unchecked("cred"),
        created_at: UnixSeconds(OBSERVED_AT - 100),
    };
    Fx { sk, sender, profile, wallet, key, asset, destination, evidence, intent }
}

impl Fx {
    pub fn build_ctx(&self) -> BuildContext {
        BuildContext {
            intent: self.intent.clone(),
            wallet: self.wallet.clone(),
            key: self.key.clone(),
            asset: self.asset.clone(),
            destination: self.destination.clone(),
            profile: self.profile.clone(),
            evidence: self.evidence.clone(),
            candidate_id: CandidateId::unchecked("xrpl-cand-1"),
            candidate_revision: 1,
            operation_family_id: OperationFamilyId::unchecked("xrpl-family-1"),
            built_at: UnixSeconds(OBSERVED_AT + 10),
        }
    }

    pub fn vctx(&self) -> VerifyContext<'_> {
        VerifyContext { profile: &self.profile, wallet: &self.wallet, key: &self.key, asset: &self.asset, destination: &self.destination, evidence: &self.evidence }
    }

    pub fn build(&self) -> OicResult<Candidate> {
        XrplAdapter.build_candidate(&self.build_ctx())
    }

    pub fn verify(&self, c: &Candidate) -> OicResult<VerifiedOperation> {
        XrplAdapter.verify_candidate(c, &AuthorizationTarget::Intent(&self.intent), &self.vctx())
    }

    /// Replace one evidence item (canonically encoded).
    pub fn set_item<T: serde::Serialize>(&mut self, key: &str, v: &T) {
        self.evidence.items.insert(key.to_string(), item(v));
    }

    /// Ed25519 signature over every payload message, in payload order.
    pub fn sign(&self, c: &Candidate) -> Vec<SignatureBytes> {
        c.signing_payloads
            .iter()
            .map(|p| SignatureBytes { scheme: SCHEME, bytes: Bytes(self.sk.sign(p.message_or_digest.as_slice()).to_bytes().to_vec()) })
            .collect()
    }
}
