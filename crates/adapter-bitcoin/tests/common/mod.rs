//! Shared fixtures for Bitcoin adapter integration tests: a regtest-style
//! profile, a wpkh() wallet from a fixed key, two confirmed wallet UTXOs in
//! evidence, a P2TR destination, and a signer that returns compact low-s
//! signatures in payload order. [`fixture_taproot`] is the same with a
//! `rawtr()` wallet and a single BIP-340 key, which signs in payload order too.
#![allow(dead_code)]

use k256::ecdsa::{signature::hazmat::PrehashSigner, Signature, SigningKey};
use oic_adapter_api::*;
use oic_adapter_bitcoin::descriptor::{TaprootDescriptor, WalletDescriptor};
use oic_adapter_bitcoin::evidence::*;
use oic_adapter_bitcoin::tx::OutPoint;
use oic_adapter_bitcoin::*;
use oic_domain_types::*;
use std::collections::BTreeMap;

pub const OBSERVED_AT: u64 = 1_700_000_000;
pub const GENESIS: [u8; 32] = [0x0f; 32];
pub const FEE_RATE: u64 = 10;
pub const UTXO_A: u64 = 150_000;
pub const UTXO_B: u64 = 60_000;
pub const AMOUNT: u128 = 100_000;
pub const HEAD: u64 = 500;

pub fn outpoint_a() -> OutPoint {
    OutPoint { txid: [0xa1; 32], vout: 0 }
}
pub fn outpoint_b() -> OutPoint {
    OutPoint { txid: [0xb2; 32], vout: 3 }
}

/// P2TR destination script (`OP_1 <32 bytes>`).
pub fn dest_script() -> Vec<u8> {
    let mut s = vec![0x51, 0x20];
    s.extend_from_slice(&[0xde; 32]);
    s
}

pub struct Fx {
    pub sk: SigningKey,
    pub desc: WalletDescriptor,
    /// The BIP-340 key of [`fixture_taproot`]'s wallet (same secret as `sk`).
    pub schnorr: k256::schnorr::SigningKey,
    /// `Some` for [`fixture_taproot`].
    pub tr: Option<TaprootDescriptor>,
    pub profile: ChainProfile,
    pub wallet: ChainWallet,
    pub key: KeyDescriptor,
    pub asset: Asset,
    pub destination: CounterpartyDestination,
    pub evidence: EvidenceBundle,
    pub intent: Intent,
}

pub fn signing_key(seed: u8) -> SigningKey {
    let mut b = [0x22u8; 32];
    b[0] = seed.max(1);
    SigningKey::from_bytes(&b.into()).unwrap()
}

pub fn profile() -> ChainProfile {
    ChainProfile { evidence_sources: Vec::new(),
        chain_profile_id: ChainProfileId::unchecked("bitcoin-regtest-v1"),
        adapter_id: AdapterId::unchecked(ADAPTER_ID),
        network_id: NetworkId::unchecked("bitcoin-regtest"),
        network_binding: network_binding_for_genesis(&GENESIS),
        display_name: "Bitcoin regtest".into(),
        accepted_versions: vec![VERSION_PSBT_P2WPKH.into()],
        finality_commitment: "6-confirmations".into(),
        finality_depth: 6,
        max_evidence_age_seconds: 120,
        accepted_trust_levels: vec![EvidenceTrustLevel::DevelopmentSimulator],
    }
}

pub fn utxo_item(value: u64, script: &[u8], confirmations: u64) -> Bytes {
    Bytes(
        oic_canonical_encoding::canonical_bytes(&UtxoEvidence {
            value,
            script_pubkey: Bytes(script.to_vec()),
            height: HEAD + 1 - confirmations.max(1),
            confirmations,
        })
        .unwrap(),
    )
}

pub fn fixture() -> Fx {
    let sk = signing_key(1);
    let pk = sk.verifying_key().to_encoded_point(true).as_bytes().to_vec();
    let desc = WalletDescriptor::from_public_key(&pk).unwrap();
    let profile = profile();
    let key = KeyDescriptor {
        key_id: KeyId::unchecked("btc-key-1"),
        key_epoch: Epoch(1),
        scheme: SCHEME,
        public_key: PublicKey { scheme: SCHEME, bytes: Bytes(pk.clone()) },
        backend_id: "dev".into(),
        backend_commit: "dev".into(),
        participants: vec![],
        threshold: 1,
        institution_id: InstitutionId::unchecked("inst"),
        environment_id: EnvironmentId::unchecked("dev"),
        networks: vec![profile.network_id.clone()],
        recovery_profile: "none".into(),
    };
    let (address, display) = BitcoinAdapter.derive_address(&key.public_key).unwrap();
    let wallet = ChainWallet {
        chain_wallet_id: ChainWalletId::unchecked("btc-wallet-1"),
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
        asset_id: AssetId::unchecked("regtest-btc"),
        network_id: profile.network_id.clone(),
        asset: AssetKind::Native,
        decimals: 8,
        symbol: "BTC".into(),
        behavior: AssetBehaviorProfile::Standard,
    };
    let destination = CounterpartyDestination {
        destination_id: DestinationId::unchecked("btc-dest-1"),
        version: 2,
        network_id: profile.network_id.clone(),
        address: Bytes(dest_script()),
        address_display: "bcrt1p...".into(),
        display_name: "Counterparty".into(),
        allowed_assets: vec![],
        verification_evidence: "test".into(),
        activation_epoch: Epoch(1),
        administrative_signatures: vec![],
    };
    let ws = desc.script_pubkey();
    let mut items = BTreeMap::new();
    items.insert(KEY_GENESIS_HASH.to_string(), Bytes(GENESIS.to_vec()));
    items.insert(KEY_FEE_RATE.to_string(), Bytes(FEE_RATE.to_be_bytes().to_vec()));
    items.insert(utxo_key(&outpoint_a()), utxo_item(UTXO_A, &ws, 10));
    items.insert(utxo_key(&outpoint_b()), utxo_item(UTXO_B, &ws, 3));
    let evidence = EvidenceBundle { attestations: Vec::new(),
        chain_profile_id: profile.chain_profile_id.clone(),
        network_id: profile.network_id.clone(),
        state: StateReference { height: HEAD, hash: Bytes(vec![7; 32]), commitment: "latest".into() },
        sources: vec![EvidenceSourceId::unchecked("dev-node")],
        trust_level: EvidenceTrustLevel::DevelopmentSimulator,
        observed_at: UnixSeconds(OBSERVED_AT),
        max_staleness_seconds: 60,
        verifier_version: "test".into(),
        items,
    };
    let intent = Intent {
        schema_version: 1,
        intent_id: IntentId::unchecked("intent-btc-1"),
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
        constraints: IntentConstraints {
            max_network_fee_base_units: Amount(10_000),
            approval_mode: ApprovalMode::ExactCandidate,
            maximum_successful_payments: 1,
        },
        purpose: OperationPurpose::Settlement,
        external_reference: "ref".into(),
        proposer_credential_id: CredentialId::unchecked("cred"),
        created_at: UnixSeconds(OBSERVED_AT - 100),
    };
    let schnorr = k256::schnorr::SigningKey::from_bytes(&sk.to_bytes()).unwrap();
    Fx { sk, desc, profile, wallet, key, asset, destination, evidence, intent, schnorr, tr: None }
}

/// [`fixture`] with a P2TR key-path wallet: key scheme `SchnorrBip340`, the
/// x-only key of `schnorr` as the `rawtr()` output key, a profile accepting
/// both wallet kinds, and the two UTXOs paid to the P2TR script.
pub fn fixture_taproot() -> Fx {
    let mut fx = fixture();
    let out = fx.schnorr.verifying_key().to_bytes().to_vec();
    let tr = TaprootDescriptor::from_output_key(&out).unwrap();
    fx.profile.accepted_versions = vec![VERSION_PSBT_P2WPKH.into(), VERSION_PSBT_P2TR.into()];
    fx.key.scheme = SCHEME_TAPROOT;
    fx.key.public_key = PublicKey { scheme: SCHEME_TAPROOT, bytes: Bytes(out) };
    let (address, display) = BitcoinAdapter.derive_address(&fx.key.public_key).unwrap();
    fx.wallet.address = address;
    fx.wallet.address_display = display;
    let ws = tr.script_pubkey();
    fx.evidence.items.insert(utxo_key(&outpoint_a()), utxo_item(UTXO_A, &ws, 10));
    fx.evidence.items.insert(utxo_key(&outpoint_b()), utxo_item(UTXO_B, &ws, 3));
    fx.tr = Some(tr);
    fx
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
            candidate_id: CandidateId::unchecked("btc-cand-1"),
            candidate_revision: 1,
            operation_family_id: OperationFamilyId::unchecked("btc-family-1"),
            built_at: UnixSeconds(OBSERVED_AT + 10),
        }
    }

    pub fn vctx(&self) -> VerifyContext<'_> {
        VerifyContext {
            profile: &self.profile,
            wallet: &self.wallet,
            key: &self.key,
            asset: &self.asset,
            destination: &self.destination,
            evidence: &self.evidence,
        }
    }

    pub fn build(&self) -> Candidate {
        BitcoinAdapter.build_candidate(&self.build_ctx()).unwrap()
    }

    pub fn verify(&self, c: &Candidate) -> OicResult<VerifiedOperation> {
        BitcoinAdapter.verify_candidate(c, &AuthorizationTarget::Intent(&self.intent), &self.vctx())
    }

    /// Compact low-s signature over every payload digest, in payload order
    /// (a BIP-340 signature for [`fixture_taproot`]).
    pub fn sign(&self, c: &Candidate) -> Vec<SignatureBytes> {
        c.signing_payloads
            .iter()
            .map(|p| {
                if self.tr.is_some() {
                    let s = self.schnorr.sign_raw(p.message_or_digest.as_slice(), &[0x5a; 32]).unwrap();
                    return SignatureBytes { scheme: SCHEME_TAPROOT, bytes: Bytes(s.to_bytes().to_vec()) };
                }
                let s: Signature = self.sk.sign_prehash(p.message_or_digest.as_slice()).unwrap();
                let s = s.normalize_s().unwrap_or(s);
                SignatureBytes { scheme: SCHEME, bytes: Bytes(s.to_bytes().to_vec()) }
            })
            .collect()
    }
}
