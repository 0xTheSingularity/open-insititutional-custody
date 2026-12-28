use crate::{storage::*, *};
use ed25519_dalek::{Signer as _, SigningKey, VerifyingKey};
use oic_crypto_provider::KeygenCeremony;
use oic_crypto_provider_frost_ed25519::{run_dkg, FrostEd25519Provider};
use oic_policy_kernel::{destination_hash, material_enrollment, material_enrollment_hash, policy_hash};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{collections::BTreeMap, path::Path, sync::Arc};

pub(crate) fn inst() -> InstitutionId {
    InstitutionId::unchecked("local-institution")
}
pub(crate) fn environment() -> EnvironmentId {
    // The kernel accepts DevelopmentSimulator evidence only in this scope.
    EnvironmentId::unchecked("dev")
}
pub(crate) fn vault_id() -> VaultId {
    VaultId::unchecked("operating")
}
pub(crate) fn proposer() -> CredentialId {
    CredentialId::unchecked("local-proposer")
}
pub(crate) fn approver() -> CredentialId {
    CredentialId::unchecked("independent-approver")
}
pub(crate) fn administrator() -> CredentialId {
    CredentialId::unchecked("local-administrator")
}
pub(crate) fn auditor() -> CredentialId {
    CredentialId::unchecked("local-auditor")
}
pub(crate) fn authority_key_id() -> KeyId {
    KeyId::unchecked("local-d1-authority")
}
pub(crate) fn seed() -> [u8; 32] {
    let mut bytes = [0; 32];
    OsRng.fill_bytes(&mut bytes);
    bytes
}
fn bearer() -> String {
    hex::encode(seed())
}

#[derive(Serialize, Deserialize)]
pub(crate) struct Secrets {
    pub authority: [u8; 32],
    pub events: [u8; 32],
    pub sealing: Vec<[u8; 32]>,
    pub console: String,
    pub reader: String,
    pub approval: String,
    pub operator: String,
    /// Bearer for the administer and recover API scopes (`administrator.json`).
    /// Absent in installs bootstrapped before it existed; they get no
    /// administrator credential, never an empty token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub administrator: Option<String>,
    /// Bearer for the read and audit API scopes (`auditor.json`): event
    /// replay, audit export and webhook subscriptions. Absent in installs
    /// bootstrapped before it existed; they get no auditor credential.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auditor: Option<String>,
    /// Simulator installs: the Ed25519 seed each cggmp24 EVM participant
    /// signs its round messages with, in participant order. Empty in live
    /// installs (their key-ceremony record holds them).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub identities: Vec<[u8; 32]>,
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Provisioned {
    pub schema_version: u16,
    pub genesis: UnixSeconds,
    pub simulator_seeds: ([u8; 32], [u8; 32]),
    /// Seeds of the Bitcoin and XRPL simulators. Absent in simulator installs
    /// bootstrapped before those chains were provisioned (they keep only
    /// EVM and Solana) and in live installs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ledger_seeds: Option<([u8; 32], [u8; 32])>,
    pub admins: Vec<(CredentialId, Bytes)>,
    pub approver_public_key: Bytes,
    pub keys: Vec<KeyDescriptor>,
    pub sealed: Vec<Vec<(ParticipantId, Bytes)>>,
    pub wallets: Vec<ChainWallet>,
    pub assets: Vec<Asset>,
    pub destinations: Vec<CounterpartyDestination>,
    pub profiles: Vec<oic_adapter_api::ChainProfile>,
    pub policy: PolicyBundle,
    /// Admin-quorum-signed enrollment of the assets, wallets, vault, and keys
    /// above; every signer pins exactly this set.
    pub material_enrollment: MaterialEnrollment,
    /// Admin-quorum-signed verifier builds and chain profiles every signer
    /// accepts (`oic_signer::SignerTrustConfig`). Absent in installs
    /// provisioned before it existed: `Stack::open` signs one with the
    /// install's development admin keys. One in an earlier shape (without
    /// signer governance, or with administrators in it) is refused at open
    /// (its signers bound its hash).
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "trust_config_or_earlier_shape")]
    pub trust_config: Option<oic_signer::SignerTrustConfig>,
    /// The admin-quorum-signed first admin roster ([`genesis_roster`]) the
    /// D1 authority and every signer start from. Absent in installs
    /// provisioned before it existed: the stack signs one with the
    /// install's development admin keys.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin_roster: Option<oic_signer::AdminRoster>,
    /// `dev` for the simulator profile, `testnet` for live testnets.
    /// Absent (and `dev`) in installs provisioned before live profiles.
    #[serde(default = "environment")]
    pub environment_id: EnvironmentId,
    /// Which chains the install runs against.
    #[serde(default)]
    pub network: NetworkKind,
    /// Live profiles only: the block each profile's reconciliation starts
    /// after, recorded when the keys were generated (`Reconciler::anchor`).
    #[serde(default)]
    pub anchors: Vec<(ChainProfileId, u64, Bytes)>,
}

/// The chains an install runs against.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkKind {
    /// Durable local EVM, Solana, Bitcoin and XRPL simulators (CI and
    /// offline tests).
    #[default]
    Simulator,
    /// Ethereum Sepolia, Solana devnet and Bitcoin signet over public RPC.
    Testnet,
    /// Ethereum, Solana and Bitcoin mainnets. Refused unless the compiled
    /// gate (`crate::network`) is enabled with a recorded sign-off.
    Mainnet,
}

/// What a chain profile contributes to provisioning: everything that
/// differs between the simulator and the live testnets.
pub(crate) struct ChainSetup {
    pub environment_id: EnvironmentId,
    pub network: NetworkKind,
    pub genesis: UnixSeconds,
    pub simulator_seeds: ([u8; 32], [u8; 32]),
    pub ledger_seeds: Option<([u8; 32], [u8; 32])>,
    pub keys: Vec<KeyDescriptor>,
    pub sealed: Vec<Vec<(ParticipantId, Bytes)>>,
    pub wallets: Vec<ChainWallet>,
    pub assets: Vec<Asset>,
    pub destinations: Vec<CounterpartyDestination>,
    pub profiles: Vec<oic_adapter_api::ChainProfile>,
    pub anchors: Vec<(ChainProfileId, u64, Bytes)>,
    /// Different people who must approve each transfer.
    pub required_approvals: u8,
}

/// Whether `v` is a signer trust configuration in a shape before the admin
/// roster: without signer governance (signed under `OIC/SIGNER_TRUST/v1`)
/// or with administrators in it (`OIC/SIGNER_TRUST/v2`). Signers bound its
/// hash to its epoch, so such an install cannot open with the current shape
/// at that epoch: `Stack::open` refuses it.
pub(crate) fn earlier_trust_config(v: &serde_json::Value) -> bool {
    match v.get("governance") {
        Some(g) => g.get("admin_keys").is_some(),
        None => ["config_epoch", "accepted_verifier_builds", "chain_profiles", "administrative_signatures"].iter().all(|k| v.get(k).is_some()),
    }
}

/// `None` for an absent configuration, or one in an earlier shape (which
/// `Stack::open` refuses); a configuration in the current shape must parse,
/// and anything else is refused.
fn trust_config_or_earlier_shape<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<oic_signer::SignerTrustConfig>, D::Error> {
    match Option::<serde_json::Value>::deserialize(d)? {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(v) if earlier_trust_config(&v) => Ok(None),
        Some(v) if v.get("governance").is_some() => serde_json::from_value(v).map(Some).map_err(serde::de::Error::custom),
        Some(_) => Err(serde::de::Error::custom("trust_config is not a signer trust configuration")),
    }
}

pub(crate) fn admins(p: &Provisioned) -> OicResult<Vec<(CredentialId, oic_policy_kernel::AdminKey)>> {
    p.admins
        .iter()
        .map(|(id, k)| {
            Ok((
                id.clone(),
                VerifyingKey::from_bytes(k.as_slice().try_into().map_err(io)?).map_err(io)?.into(),
            ))
        })
        .collect()
}
pub(crate) fn approver_credentials(
    p: &Provisioned,
) -> OicResult<Vec<oic_approval_verifier::ApproverCredential>> {
    Ok(vec![oic_approval_verifier::ApproverCredential {
        credential_id: approver(),
        person_id: approver(),
        verifying_key: VerifyingKey::from_bytes(
            p.approver_public_key.as_slice().try_into().map_err(io)?,
        )
        .map_err(io)?
        .into(),
        role: ApprovalRole::TreasuryApprover,
    }])
}
pub(crate) fn signatures(
    keys: &[(CredentialId, SigningKey)],
    hash: Hash32,
) -> Vec<CredentialSignature> {
    keys[..2]
        .iter()
        .map(|(id, key)| CredentialSignature {
            credential_id: id.clone(),
            signature: SignatureBytes {
                scheme: SchemeId::Ed25519Pure,
                bytes: Bytes(key.sign(&hash.0).to_bytes().to_vec()),
            },
        })
        .collect()
}
/// The unsigned first admin roster of install `p`: its admins at quorum
/// two, the roster the D1 authority starts from.
pub(crate) fn genesis_roster(p: &Provisioned) -> OicResult<oic_signer::AdminRoster> {
    Ok(oic_signer::admin_roster(inst(), p.environment_id.clone(), admins(p)?, 2))
}

/// The signers' governance of install `p`: the D1 authority key
/// `authority` and the independent approver.
pub(crate) fn signer_governance(p: &Provisioned, authority: VerifyingKey) -> OicResult<oic_signer::SignerGovernance> {
    Ok(oic_signer::SignerGovernance {
        authority_key_id: authority_key_id(),
        authority_pubkey: authority,
        approvers: approver_credentials(p)?,
    })
}

/// The unsigned first signer trust configuration of install `p`: its signer
/// governance, the linked adapters' builds, its profiles, and no expansion
/// delay (the stack enrolls tokens and users by advancing its signers at once).
pub(crate) fn genesis_trust(p: &Provisioned, authority: VerifyingKey) -> OicResult<oic_signer::SignerTrustConfig> {
    Ok(oic_signer::SignerTrustConfig::genesis(
        inst(),
        p.environment_id.clone(),
        signer_governance(p, authority)?,
        builds().into_iter().map(|(id, v)| (id, v.into_iter().collect())).collect(),
        p.profiles.clone(),
        0,
    ))
}

pub(crate) fn builds() -> BTreeMap<AdapterId, Vec<Hash32>> {
    BTreeMap::from([
        (
            AdapterId::unchecked("evm"),
            vec![oic_adapter_evm::verifier_build_hash()],
        ),
        (
            AdapterId::unchecked("solana"),
            vec![oic_adapter_solana::verifier_build_hash()],
        ),
        (
            AdapterId::unchecked(oic_adapter_bitcoin::ADAPTER_ID),
            vec![oic_adapter_bitcoin::verifier_build_hash()],
        ),
        (
            AdapterId::unchecked(oic_adapter_xrpl::ADAPTER_ID),
            vec![oic_adapter_xrpl::verifier_build_hash()],
        ),
    ])
}
pub(crate) fn vault_in(environment_id: &EnvironmentId) -> Vault {
    Vault {
        vault_id: vault_id(),
        institution_id: inst(),
        environment_id: environment_id.clone(),
        tier: VaultTier::Operating,
        policy_id: PolicyId::unchecked("local-policy"),
        display_name: "DEVELOPMENT operating vault".into(),
    }
}

/// Provision once. The independent approver supplies only its public key;
/// this process never creates, loads, or stores the approval private key.
/// `handoff` must be outside `state`, and contains separate scoped capabilities.
pub fn bootstrap(state: &Path, handoff: &Path, approval_public_key: [u8; 32]) -> OicResult<()> {
    VerifyingKey::from_bytes(&approval_public_key).map_err(io)?;
    private_directory(state)?;
    private_directory(handoff)?;
    let state_real = state.canonicalize().map_err(io)?;
    let handoff_real = handoff.canonicalize().map_err(io)?;
    if handoff_real.starts_with(&state_real) || state_real.starts_with(&handoff_real) {
        return Err(OicError::invalid_request(
            "handoff and server-state directories must be disjoint",
        ));
    }
    if state.read_dir().map_err(io)?.next().is_some()
        || handoff.read_dir().map_err(io)?.next().is_some()
    {
        return Err(OicError::invalid_request(
            "bootstrap requires empty private directories; never rerun on an existing installation",
        ));
    }
    // Sealing keys, in signer order: the cggmp24 EVM shares (0-2), the
    // Solana FROST validators (3-5), the Bitcoin key (6) and the XRPL FROST
    // validators (7-9). The EVM participants also get identity keys.
    let secrets = Secrets {
        sealing: (0..SIMULATOR_SEALING_KEYS).map(|_| seed()).collect(),
        identities: (0..3).map(|_| seed()).collect(),
        ..new_secrets()
    };
    let admin_keys = new_admin_keys();
    let genesis = oic_authorization_state::SystemClock.now();
    let simulator_seeds = (seed(), seed());
    let ledger_seeds = (seed(), seed());
    let clock = || oic_chain_simulator::SimClock::new(genesis);
    let profiles = vec![
        oic_chain_simulator::evm::EvmSimulator::new(oic_chain_simulator::evm::EvmSimConfig::with_seed(simulator_seeds.0), clock())?.profile(),
        oic_chain_simulator::solana::SolanaSimulator::new(oic_chain_simulator::solana::SolanaSimConfig::with_seed(simulator_seeds.1), clock())?.profile(),
        oic_chain_simulator::bitcoin::BitcoinSimulator::new(oic_chain_simulator::bitcoin::BitcoinSimConfig::with_seed(ledger_seeds.0), clock())?.profile(),
        oic_chain_simulator::xrpl::XrplSimulator::new(oic_chain_simulator::xrpl::XrplSimConfig::with_seed(ledger_seeds.1), clock())?.profile(),
    ];
    let ceremony = |key: &str, participants: Vec<ParticipantId>, threshold, network: NetworkId| {
        KeygenCeremony {
            key_id: KeyId::unchecked(key),
            key_epoch: Epoch(1),
            institution_id: inst(),
            environment_id: environment(),
            participants,
            threshold,
            networks: vec![network],
            recovery_profile: "DEVELOPMENT local sealed shares; no independent recovery domains"
                .into(),
        }
    };
    // EVM: cggmp24 2-of-3 threshold ECDSA among three co-resident
    // participants (not audited; never use with real funds). Each one's
    // Paillier primes are generated on its own thread (about a minute).
    let evm_ids: Vec<_> = (1..=3)
        .map(|i| ParticipantId::unchecked(format!("local-evm-{i}")))
        .collect();
    let evm_providers = evm_ids
        .iter()
        .enumerate()
        .map(|(i, p)| evm_provider(p, secrets.sealing[i], secrets.identities[i]))
        .collect::<OicResult<Vec<_>>>()?;
    for a in &evm_providers {
        for b in &evm_providers {
            if a.participant() != b.participant() {
                a.set_peer_identity(b.participant(), b.identity_public_key()?)?;
            }
        }
    }
    let primes = std::thread::scope(|s| {
        let handles: Vec<_> = evm_ids
            .iter()
            .map(|_| s.spawn(|| oic_crypto_provider_cggmp24_secp256k1::Primes::generate(&mut rand::rngs::OsRng)))
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().map_err(|_| io("prime generation thread panicked")))
            .collect::<OicResult<Vec<_>>>()
    })?;
    let evm_key = oic_crypto_provider_cggmp24_secp256k1::run_dkg(
        &evm_providers.iter().collect::<Vec<_>>(),
        &ceremony("local-evm", evm_ids, 2, profiles[0].network_id.clone()),
        primes,
    )?;
    // DEVELOPMENT 1-of-1 key for Bitcoin: no threshold security.
    let dev_key = |scheme, sealing, name: &str, network: &NetworkId| {
        DevSingleKeyProvider::with_os_rng(scheme, sealing)?.generate_distributed_key(&ceremony(
            &format!("local-{name}"),
            vec![ParticipantId::unchecked(format!("local-{name}-1"))],
            1,
            network.clone(),
        ))
    };
    // FROST Ed25519 2-of-3 for the Ed25519 chains, co-resident in this process.
    let frost_key = |sealing: &[[u8; 32]], name: &str, network: &NetworkId| {
        let ids: Vec<_> = (1..=3).map(|i| ParticipantId::unchecked(format!("local-{name}-{i}"))).collect();
        let providers: Vec<_> = ids
            .iter()
            .zip(sealing)
            .map(|(p, s)| FrostEd25519Provider::with_os_rng(p.clone(), *s))
            .collect::<OicResult<_>>()?;
        run_dkg(&providers.iter().collect::<Vec<_>>(), &ceremony(&format!("local-{name}"), ids, 2, network.clone()))
    };
    let generated = [
        evm_key,
        frost_key(&secrets.sealing[3..6], "sol", &profiles[1].network_id)?,
        dev_key(SchemeId::EcdsaSecp256k1Sha256dPrehashed, secrets.sealing[6], "btc", &profiles[2].network_id)?,
        frost_key(&secrets.sealing[7..10], "xrpl", &profiles[3].network_id)?,
    ];
    let keys: Vec<KeyDescriptor> = generated.iter().map(|k| k.descriptor.clone()).collect();
    let mut wallets = Vec::new();
    let mut assets = Vec::new();
    let mut destinations = Vec::new();
    for (i, adapter) in adapters_for_profiles(&profiles)?.iter().enumerate() {
        let (address, display) = adapter.derive_address(&keys[i].public_key)?;
        let name = Chain::ALL[i].name();
        // A Bitcoin wallet's address is its P2WPKH script; show it as the
        // regtest-style `bcrt1q…` payment address.
        let display = if i == 2 { oic_adapter_bitcoin::address::script_to_address(address.as_slice(), oic_adapter_bitcoin::address::AddressNetwork::Regtest)? } else { display };
        wallets.push(ChainWallet {
            chain_wallet_id: ChainWalletId::unchecked(format!("wallet-{name}")),
            vault_id: vault_id(),
            chain_profile_id: profiles[i].chain_profile_id.clone(),
            network_id: profiles[i].network_id.clone(),
            key_id: keys[i].key_id.clone(),
            key_epoch: Epoch(1),
            address,
            address_display: display,
            active: true,
        });
        let (decimals, symbol) = [(18, "DEV-ETH"), (9, "DEV-SOL"), (8, "DEV-BTC"), (6, "DEV-XRP")][i];
        assets.push(Asset {
            asset_id: AssetId::unchecked(format!("native-{name}")),
            network_id: profiles[i].network_id.clone(),
            asset: AssetKind::Native,
            decimals,
            symbol: symbol.into(),
            behavior: AssetBehaviorProfile::Standard,
        });
        let (address, display) = match Chain::ALL[i] {
            Chain::Evm => {
                let address = [0xde; 20];
                (address.to_vec(), oic_adapter_evm::address::eip55(&address))
            }
            Chain::Solana => {
                let address = SigningKey::from_bytes(&seed()).verifying_key().to_bytes();
                (address.to_vec(), oic_adapter_solana::address::to_base58(&address))
            }
            Chain::Bitcoin => {
                let sk = k256::ecdsa::SigningKey::from_bytes(&seed().into()).map_err(io)?;
                let script = oic_adapter_bitcoin::descriptor::WalletDescriptor::from_public_key(sk.verifying_key().to_encoded_point(true).as_bytes())?.script_pubkey();
                let display = oic_adapter_bitcoin::address::script_to_address(&script, oic_adapter_bitcoin::address::AddressNetwork::Regtest)?;
                (script, display)
            }
            Chain::Xrpl => {
                let account = oic_chain_simulator::xrpl::account_of(&SigningKey::from_bytes(&seed()));
                let address = oic_adapter_xrpl::address::destination_bytes(&account, None);
                let display = oic_adapter_xrpl::address::destination_display(&address)?;
                (address, display)
            }
        };
        let mut destination = CounterpartyDestination {
            destination_id: DestinationId::unchecked(format!("beneficiary-{name}")),
            version: 1,
            network_id: profiles[i].network_id.clone(),
            address: Bytes(address),
            address_display: display,
            display_name: format!("DEVELOPMENT {name} beneficiary"),
            allowed_assets: vec![assets[i].asset_id.clone()],
            verification_evidence:
                "Local simulator recipient only; never a real beneficiary enrollment".into(),
            activation_epoch: Epoch(1),
            administrative_signatures: vec![],
        };
        destination.administrative_signatures =
            signatures(&admin_keys, destination_hash(&destination)?);
        destinations.push(destination);
    }
    finish(
        state,
        handoff,
        &secrets,
        &admin_keys,
        approval_public_key,
        ChainSetup {
            environment_id: environment(),
            network: NetworkKind::Simulator,
            genesis,
            simulator_seeds,
            ledger_seeds: Some(ledger_seeds),
            keys,
            sealed: generated.into_iter().map(|k| k.sealed_shares).collect(),
            wallets,
            assets,
            destinations,
            profiles,
            anchors: Vec::new(),
            required_approvals: 1,
        },
    )
}

/// Sealing keys of a simulator install: three cggmp24 EVM shares, then
/// three FROST Solana shares.
pub(crate) const SIMULATOR_SEALING_KEYS: usize = 10;

/// A simulator install's cggmp24 EVM provider for `participant`: shares
/// sealed under `sealing`, round messages signed with the identity `seed`.
/// The caller pins the other participants' identities.
pub(crate) fn evm_provider(
    participant: &ParticipantId,
    sealing: [u8; 32],
    seed: [u8; 32],
) -> OicResult<oic_crypto_provider_cggmp24_secp256k1::Cggmp24Secp256k1Provider> {
    let provider = oic_crypto_provider_cggmp24_secp256k1::Cggmp24Secp256k1Provider::for_scheme(
        SchemeId::EcdsaSecp256k1Keccak256Prehashed,
        participant.clone(),
        sealing,
        Box::new(rand::rngs::OsRng),
    )?;
    provider.set_identity_key(seed);
    Ok(provider)
}

/// Fresh bearers and service keys; `sealing` is empty (live profiles keep
/// their share sealing keys in the key-ceremony record).
pub(crate) fn new_secrets() -> Secrets {
    Secrets {
        authority: seed(),
        events: seed(),
        sealing: Vec::new(),
        console: bearer(),
        reader: bearer(),
        approval: bearer(),
        operator: bearer(),
        administrator: Some(bearer()),
        auditor: Some(bearer()),
        identities: Vec::new(),
    }
}

/// The three local administrators (quorum 2).
pub(crate) fn new_admin_keys() -> Vec<(CredentialId, SigningKey)> {
    (1..=3)
        .map(|i| {
            (
                CredentialId::unchecked(format!("local-admin-{i}")),
                SigningKey::from_bytes(&seed()),
            )
        })
        .collect()
}

/// The highest native network fee one operation may reserve, per adapter.
fn max_native_fee(adapter: &AdapterId, network: NetworkKind) -> Amount {
    match (network, adapter.as_str()) {
        (NetworkKind::Simulator, _) => Amount(10u128.pow(17)),
        (_, "evm") => Amount(10u128.pow(16)),
        (_, "solana") => Amount(10u128.pow(7)),
        _ => Amount(50_000),
    }
}

/// Policy, governance, signed enrollment, persisted stores and scoped
/// handoff credentials: the provisioning steps every network shares.
pub(crate) fn finish(
    state: &Path,
    handoff: &Path,
    secrets: &Secrets,
    admin_keys: &[(CredentialId, SigningKey)],
    approval_public_key: [u8; 32],
    chain: ChainSetup,
) -> OicResult<()> {
    let ChainSetup { environment_id, network, genesis, simulator_seeds, ledger_seeds, keys, sealed, wallets, assets, destinations, profiles, anchors, required_approvals } = chain;
    let adapter_of = |network_id: &NetworkId| {
        profiles.iter().find(|p| &p.network_id == network_id).map(|p| p.adapter_id.clone())
    };
    let rules = assets
        .iter()
        .map(|a| -> OicResult<PolicyRule> {
            let adapter = adapter_of(&a.network_id).ok_or_else(|| io(format!("asset {} has no chain profile", a.asset_id)))?;
            let (per_operation, rolling) = match network {
                NetworkKind::Simulator => (Amount(10u128.pow(19)), Amount(10u128.pow(20))),
                NetworkKind::Testnet | NetworkKind::Mainnet => {
                    // Refuse, before any state is written, a token whose
                    // 10-unit and 100-unit limits do not fit in base units.
                    let limit = |units: u128| {
                        10u128.checked_pow(u32::from(a.decimals)).and_then(|unit| unit.checked_mul(units)).map(Amount)
                    };
                    match (limit(10), limit(100)) {
                        (Some(op), Some(day)) => (op, day),
                        _ => return Err(io(format!("asset {} has {} decimals; its policy limits do not fit in base units", a.asset_id, a.decimals))),
                    }
                }
            };
            Ok(PolicyRule {
            rule_id: format!("local-{}", a.asset_id),
            vaults: vec![vault_id()],
            assets: vec![a.asset_id.clone()],
            destinations: vec![],
            purposes: vec![OperationPurpose::Settlement],
            max_amount_per_operation: per_operation,
            max_native_fee_per_operation: max_native_fee(&adapter, network),
            rolling_limits: vec![ExposureLimit {
                window_seconds: 86_400,
                max_outflow_base_units: rolling,
            }],
            required_approvals,
            approval_roles: vec![ApprovalRole::TreasuryApprover],
            exclude_proposer: true,
            operating_window: None,
            vault_tiers: vec![],
            rolling_native_fee_limits: vec![],
            allowed_authenticator_aaguids: vec![], approval_tiers: vec![], cosigner: None,
        })
        })
        .collect::<OicResult<Vec<_>>>()?;
    let mut policy = PolicyBundle {
        policy_id: PolicyId::unchecked("local-policy"),
        policy_epoch: Epoch(1),
        institution_id: inst(),
        environment_id: environment_id.clone(),
        rules,
        denied_destinations: vec![],
        denied_assets: vec![],
        max_evidence_age_seconds: 120,
        allowlist_version: 1,
        activation_epoch: Epoch(1),
        privilege_expansion_delay_seconds: 0,
        screening: vec![],
        administrative_signatures: vec![],
    };
    policy.administrative_signatures = signatures(admin_keys, policy_hash(&policy)?);
    let mut material_enrollment = material_enrollment(inst(), environment_id.clone(), Epoch(1), &assets, &wallets, [&vault_in(&environment_id)], &keys, &destinations)?;
    material_enrollment.administrative_signatures = signatures(admin_keys, material_enrollment_hash(&material_enrollment)?);
    let mut p = Provisioned {
        schema_version: 2,
        genesis,
        simulator_seeds,
        ledger_seeds,
        admins: admin_keys
            .iter()
            .map(|(id, k)| (id.clone(), Bytes(k.verifying_key().to_bytes().to_vec())))
            .collect(),
        approver_public_key: Bytes(approval_public_key.to_vec()),
        keys,
        sealed,
        wallets,
        assets,
        destinations,
        profiles,
        policy,
        material_enrollment,
        trust_config: None,
        admin_roster: None,
        environment_id: environment_id.clone(),
        network,
        anchors,
    };
    let mut trust_config = genesis_trust(&p, SigningKey::from_bytes(&secrets.authority).verifying_key())?;
    trust_config.administrative_signatures = signatures(admin_keys, oic_signer::signer_trust_hash(&trust_config)?);
    p.trust_config = Some(trust_config);
    let mut roster = genesis_roster(&p)?;
    roster.administrative_signatures = signatures(admin_keys, oic_signer::admin_roster_hash(&roster)?);
    p.admin_roster = Some(roster);
    // The at-rest key comes first: every Class C store, starting with
    // provisioned.json (destinations), is sealed under it. A key left by a
    // bootstrap that crashed before provisioned.json sealed nothing yet, so
    // it is reused rather than refused.
    let key_path = state.join(STORAGE_KEY);
    let storage_key = if key_path.exists() { oic_at_rest::AtRestKey::load(&key_path)? } else { oic_at_rest::AtRestKey::create(&key_path)? };
    write_new_sealed(&state.join("provisioned.json"), &p, &storage_key, PROVISIONED_PURPOSE)?;
    write_new(&state.join("secrets.json"), secrets)?;
    // DEVELOPMENT ONLY: keep the admin keys and a freeze responder key so the
    // local stack can finish governance flows (see dev_admin.rs).
    write_new(&state.join(crate::dev_admin::FILE), &crate::dev_admin::DevelopmentAdminKeys::generate(admin_keys))?;
    let stack = Stack::open_inner(state, true, false)?;
    stack.api.coordinator.authority().set_policy(&p.policy)?;
    let credential = approver_credentials(&p)?.remove(0);
    let change = oic_authorization_state::CredentialChange {
        institution_id: inst(),
        environment_id: environment_id.clone(),
        credential_id: approver(),
        previous_change: 0,
        credential: Some(credential),
    };
    let hash = change.hash()?;
    stack
        .api
        .coordinator
        .authority()
        .change_credential(change, signatures(admin_keys, hash))?;
    for (profile, height, hash) in &p.anchors {
        stack.api.reconciler.anchor(profile, *height, hash.clone())?;
    }
    stack.enroll()?;
    write_new(
        &handoff.join("console.json"),
        &json!({"token":secrets.console,"credential_id":proposer(),"scopes":["read","propose","propose_for_members","submit","manage_users"]}),
    )?;
    write_new_bytes(
        &handoff.join("console.env"),
        format!(
            "OIC_CONSOLE_CUSTODY_ORIGIN=http://127.0.0.1:8787\nOIC_CONSOLE_CUSTODY_TOKEN={}\n",
            secrets.console
        )
        .as_bytes(),
    )?;
    write_new(
        &handoff.join("reader.json"),
        &json!({"token":secrets.reader,"scopes":["read"]}),
    )?;
    write_new(
        &handoff.join("approval.json"),
        &json!({"token":secrets.approval,"credential_id":approver(),"scopes":["read","approve"]}),
    )?;
    if let Some(token) = &secrets.administrator {
        write_new(
            &handoff.join("administrator.json"),
            &json!({"token":token,"credential_id":administrator(),"scopes":["read","administer","recover"]}),
        )?;
    }
    if let Some(token) = &secrets.auditor {
        write_new(
            &handoff.join("auditor.json"),
            &json!({"token":token,"credential_id":auditor(),"scopes":["read","audit"]}),
        )?;
    }
    write_new(
        &handoff.join("operator.json"),
        &json!({"token":secrets.operator,"scopes":["local_simulator_control"]}),
    )?;
    // This is the public wire format consumed by the existing oic-approve CLI.
    write_new(
        &handoff.join("trust.json"),
        &json!({"schema_version":1,"admin_keys":p.admins.iter().map(|(id,k)|json!({"credential_id":id,"public_key_hex":hex::encode(k.as_slice())})).collect::<Vec<_>>(),"admin_quorum":2,"chain_profiles":p.profiles,"accepted_verifier_builds":builds()}),
    )?;
    write_new(&handoff.join("catalog.json"), &stack.catalog()?)?;
    write_new(
        &state.join("ready.json"),
        &json!({"schema_version":1,"profile":crate::profile_label(p.network)}),
    )?;
    protect_files(state)?;
    Ok(())
}

/// The pinned adapter for each enrolled chain profile, in profile order.
/// Refuses (`UnsupportedCapability`) a profile whose adapter this stack
/// does not compile.
pub(crate) fn adapters_for_profiles(profiles: &[oic_adapter_api::ChainProfile]) -> OicResult<Vec<Arc<dyn oic_adapter_api::ChainAdapter>>> {
    profiles
        .iter()
        .map(|p| -> OicResult<Arc<dyn oic_adapter_api::ChainAdapter>> {
            Ok(match p.adapter_id.as_str() {
                oic_adapter_evm::ADAPTER_ID => Arc::new(oic_adapter_evm::EvmAdapter),
                oic_adapter_solana::ADAPTER_ID => Arc::new(oic_adapter_solana::SolanaAdapter),
                oic_adapter_bitcoin::ADAPTER_ID => Arc::new(oic_adapter_bitcoin::BitcoinAdapter),
                oic_adapter_xrpl::ADAPTER_ID => Arc::new(oic_adapter_xrpl::XrplAdapter),
                other => return Err(OicError::unsupported(format!("no adapter `{other}` in this local stack"))),
            })
        })
        .collect()
}

/// Sepolia USDC (Circle's test token), 6 decimals.
pub const SEPOLIA_USDC: &str = "0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238";
/// Solana devnet USDC mint (Circle's test token), 6 decimals.
pub const DEVNET_USDC_MINT: &str = "4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU";

/// One token a live install registers beside the native coins: an ERC-20
/// on the EVM network (`address` is the contract) or a classic SPL token on
/// Solana (`address` is the mint).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenSpec {
    /// `evm` or `solana`.
    pub chain: String,
    pub symbol: String,
    pub decimals: u8,
    pub address: String,
}

/// Tokens from `OIC_TESTNET_TOKENS` (a JSON array of [`TokenSpec`]), or
/// test USDC on Sepolia and Solana devnet when unset (Sepolia only when
/// Singularity takes devnet's place: Circle's mint is not on it).
pub fn tokens_from_env() -> OicResult<Vec<TokenSpec>> {
    match std::env::var("OIC_TESTNET_TOKENS").ok().filter(|v| !v.trim().is_empty()) {
        Some(v) => serde_json::from_str(&v).map_err(|e| OicError::invalid_request(format!("OIC_TESTNET_TOKENS: {e}"))),
        None => {
            let mut tokens = vec![TokenSpec { chain: "evm".into(), symbol: "USDC".into(), decimals: 6, address: SEPOLIA_USDC.into() }];
            if crate::testnet::singularity_genesis()?.is_none() {
                tokens.push(TokenSpec { chain: "solana".into(), symbol: "USDC".into(), decimals: 6, address: DEVNET_USDC_MINT.into() });
            }
            Ok(tokens)
        }
    }
}

/// Beneficiary addresses from `OIC_TESTNET_DESTINATIONS`
/// (`{"evm":"0x…","solana":"…","bitcoin":"tb1q…"}`); a chain left out gets a
/// fresh address whose key nobody keeps, so test coins sent there are spent.
#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct DestinationSpec {
    evm: Option<String>,
    solana: Option<String>,
    bitcoin: Option<String>,
    xrpl: Option<String>,
}

/// How to show a Bitcoin wallet script as the address an operator funds:
/// `bc1…` on mainnet, `tb1…` on signet and the testnets.
///
/// Verify: `cargo test -p oic-service-local-stack --lib bitcoin_wallet_displays_a_payment_address`
pub(crate) fn bitcoin_address(script: &[u8], kind: NetworkKind) -> OicResult<String> {
    use oic_adapter_bitcoin::address::{script_to_address, AddressNetwork};
    let network = if kind == NetworkKind::Mainnet { AddressNetwork::Mainnet } else { AddressNetwork::Testnet };
    script_to_address(script, network)
}

fn live_destination(chain: &str, spec: Option<&String>) -> OicResult<(Vec<u8>, String)> {
    use oic_adapter_bitcoin::address::{address_to_script, AddressNetwork};
    match (chain, spec) {
        ("evm", Some(a)) => {
            let bytes = hex::decode(a.trim_start_matches("0x")).map_err(io)?;
            let addr: [u8; 20] = bytes.as_slice().try_into().map_err(|_| OicError::invalid_request("EVM destination must be 20 bytes"))?;
            Ok((bytes, oic_adapter_evm::address::eip55(&addr)))
        }
        ("evm", None) => {
            let mut addr = [0u8; 20];
            OsRng.fill_bytes(&mut addr);
            Ok((addr.to_vec(), oic_adapter_evm::address::eip55(&addr)))
        }
        ("solana", Some(a)) => Ok((oic_adapter_solana::address::from_base58(a)?.to_vec(), a.clone())),
        ("solana", None) => {
            let k = SigningKey::from_bytes(&seed()).verifying_key().to_bytes();
            Ok((k.to_vec(), oic_adapter_solana::address::to_base58(&k)))
        }
        ("bitcoin", Some(a)) => Ok((address_to_script(a, AddressNetwork::Testnet)?, a.clone())),
        ("bitcoin", None) => {
            let sk = k256::ecdsa::SigningKey::from_bytes(&seed().into()).map_err(io)?;
            let pk = sk.verifying_key().to_encoded_point(true).as_bytes().to_vec();
            let script = oic_adapter_bitcoin::descriptor::WalletDescriptor::from_public_key(&pk)?.script_pubkey();
            Ok((script.clone(), oic_adapter_bitcoin::address::script_to_address(&script, AddressNetwork::Testnet)?))
        }
        // A classic `r…` address; a destination tag is not configurable here.
        ("xrpl", Some(a)) => {
            let bytes = oic_adapter_xrpl::address::destination_bytes(&oic_adapter_xrpl::address::decode_classic(a)?, None);
            Ok((bytes, a.clone()))
        }
        // A fresh account that does not exist yet: the first payment to it
        // must cover the account reserve, which the adapter checks.
        ("xrpl", None) => {
            let account = oic_chain_simulator::xrpl::account_of(&SigningKey::from_bytes(&seed()));
            let bytes = oic_adapter_xrpl::address::destination_bytes(&account, None);
            let display = oic_adapter_xrpl::address::destination_display(&bytes)?;
            Ok((bytes, display))
        }
        _ => Err(OicError::invalid_request(format!("unknown chain {chain}"))),
    }
}

/// Provision a live testnet install from the key ceremony and scan anchors
/// that `oic-local-stack keys` wrote into `state`. The ceremony's keys and
/// sealed shares become the wallets; Sepolia ETH, devnet SOL, signet BTC,
/// testnet XRP (when the ceremony has an XRPL key) and the
/// [`tokens_from_env`] tokens become assets; every network gets one
/// admin-quorum-signed beneficiary. `kind` must be `Testnet`; `Mainnet` is
/// refused unless the compiled gate is enabled (`crate::network`).
///
/// Not audited; never use with real funds.
/// Move an unfinished live bootstrap's files into
/// `state/incomplete-bootstrap-<unix seconds>/` (state files, and the
/// handoff files under `handoff/`), leaving only the key ceremony, the scan
/// anchors and the process lock in place.
///
/// How it stays retryable: handoff files move first and `provisioned.json`
/// moves last, so if any move fails `provisioned.json` is still in place
/// and the next bootstrap runs this again for the files that remain. A
/// handoff directory on another filesystem is copied, synced, then removed.
///
/// Verify: `cargo test -p oic-service-local-stack --lib set_aside`
fn set_aside_incomplete(state: &Path, handoff: &Path) -> OicResult<()> {
    set_aside_with(state, handoff, &|from, to| std::fs::rename(from, to))
}

/// [`set_aside_incomplete`] with the rename it uses passed in, so tests can
/// fail a chosen move or report a cross-filesystem rename.
fn set_aside_with(state: &Path, handoff: &Path, rename: &dyn Fn(&Path, &Path) -> std::io::Result<()>) -> OicResult<()> {
    use crate::testnet::{ANCHORS_FILE, CEREMONY_FILE, EVIDENCE_KEYS_FILE};
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_err(io)?.as_secs();
    let aside = state.join(format!("incomplete-bootstrap-{now}"));
    private_directory(&aside)?;
    private_directory(&aside.join("handoff"))?;
    for entry in handoff.read_dir().map_err(io)? {
        let name = entry.map_err(io)?.file_name();
        move_file(rename, &handoff.join(&name), &aside.join("handoff").join(&name))?;
    }
    for entry in state.read_dir().map_err(io)? {
        let name = entry.map_err(io)?.file_name();
        let keep = [CEREMONY_FILE, ANCHORS_FILE, EVIDENCE_KEYS_FILE, "process.lock", BOOTSTRAP_LOCK, PENDING_FILE, "provisioned.json"].iter().any(|k| name == *k)
            || name.to_string_lossy().starts_with("incomplete-bootstrap-");
        if !keep {
            rename(&state.join(&name), &aside.join(&name)).map_err(io)?;
        }
    }
    rename(&state.join("provisioned.json"), &aside.join("provisioned.json")).map_err(io)?;
    eprintln!("Moved an unfinished bootstrap aside to {}; the key ceremony, evidence keys and scan anchors stay in place.", aside.display());
    Ok(())
}

/// Take the exclusive `state/bootstrap.lock`; refuse when another
/// bootstrap holds it. The lock is released when the file is dropped.
fn bootstrap_lock(state: &Path) -> OicResult<std::fs::File> {
    use fs2::FileExt;
    use std::os::unix::fs::OpenOptionsExt;
    let file = std::fs::OpenOptions::new().create(true).write(true).truncate(false).mode(0o600).open(state.join(BOOTSTRAP_LOCK)).map_err(io)?;
    file.try_lock_exclusive()
        .map_err(|_| OicError::new(ErrorCode::AuthorityUnavailable, "another bootstrap of this state directory is running; wait for it to finish"))?;
    Ok(file)
}

/// The file a live bootstrap locks for its whole run.
pub(crate) const BOOTSTRAP_LOCK: &str = "bootstrap.lock";

/// Present from before `provisioned.json` until after `ready.json` of a live
/// bootstrap; see [`PendingBootstrap`].
pub(crate) const PENDING_FILE: &str = "bootstrap-pending.json";

/// Marks a live bootstrap in progress and binds it to its handoff directory.
#[derive(Serialize, Deserialize)]
pub(crate) struct PendingBootstrap {
    /// Canonical path of the handoff directory this bootstrap writes.
    handoff: std::path::PathBuf,
}

/// Rename one file; across filesystems, copy it (keeping its mode), sync
/// the copy, then remove the source.
fn move_file(rename: &dyn Fn(&Path, &Path) -> std::io::Result<()>, from: &Path, to: &Path) -> OicResult<()> {
    match rename(from, to) {
        Err(e) if e.kind() == std::io::ErrorKind::CrossesDevices => {
            std::fs::copy(from, to).map_err(io)?;
            std::fs::File::open(to).and_then(|f| f.sync_all()).map_err(io)?;
            std::fs::remove_file(from).map_err(io)
        }
        other => other.map_err(io),
    }
}

/// Provision a live-network install whose transfers each need
/// `required_approvals` different people, none of them the proposer.
pub fn bootstrap_live(state: &Path, handoff: &Path, approval_public_key: [u8; 32], kind: NetworkKind, required_approvals: u8) -> OicResult<()> {
    use crate::testnet;
    if required_approvals == 0 {
        return Err(OicError::invalid_request("a transfer needs at least one approval"));
    }
    VerifyingKey::from_bytes(&approval_public_key).map_err(io)?;
    if kind == NetworkKind::Simulator {
        return Err(OicError::invalid_request("use bootstrap for the simulator profile"));
    }
    let mainnet_enabled = crate::network::mainnet_enabled(state, kind)?;
    private_directory(state)?;
    private_directory(handoff)?;
    let (state_real, handoff_real) = (state.canonicalize().map_err(io)?, handoff.canonicalize().map_err(io)?);
    if handoff_real.starts_with(&state_real) || state_real.starts_with(&handoff_real) {
        return Err(OicError::invalid_request("handoff and server-state directories must be disjoint"));
    }
    // Hold `bootstrap.lock` until this returns, so a second bootstrap of
    // the same state refuses instead of mistaking this one's
    // provisioned.json for an abandoned run and moving its stores aside.
    // (`start` never locks an unfinished install: it checks ready.json first.)
    let _bootstrap = bootstrap_lock(state)?;
    if state.join("ready.json").exists() {
        return Err(OicError::invalid_request("bootstrap never reruns on an existing installation"));
    }
    // `bootstrap-pending.json` exists from before provisioned.json until
    // after ready.json, and names this bootstrap's handoff directory. Only
    // with it is a directory an interrupted bootstrap that never served;
    // only into that handoff may a retry write or move files.
    let pending: Option<PendingBootstrap> = read(&state.join(PENDING_FILE)).ok();
    if let Some(p) = &pending {
        if p.handoff != handoff_real {
            return Err(OicError::invalid_request(format!(
                "this unfinished bootstrap wrote to the handoff directory {}; rerun with that --handoff, never another installation's",
                p.handoff.display()
            )));
        }
    }
    if state.join("provisioned.json").exists() {
        if pending.is_none() {
            return Err(OicError::invalid_request(
                "provisioned.json without ready.json or bootstrap-pending.json: this installation may have served. Restore ready.json (or the whole state directory) from your copy; do not bootstrap again, payment state may be unresolved",
            ));
        }
        // It stopped after provisioned.json but before ready.json and never
        // served or signed: move its files aside, keep the key ceremony and
        // scan anchors, and provision again.
        set_aside_incomplete(state, handoff)?;
    }
    if handoff.read_dir().map_err(io)?.next().is_some() {
        return Err(OicError::invalid_request("bootstrap needs an empty handoff directory"));
    }
    if pending.is_none() {
        write_new(&state.join(PENDING_FILE), &PendingBootstrap { handoff: handoff_real.clone() })?;
    }
    let ceremony: testnet::KeyCeremonyRecord = read(&state.join(testnet::CEREMONY_FILE))
        .map_err(|_| OicError::invalid_request("run `oic-local-stack keys --state <dir>` first: it generates the keys and records the scan anchors"))?;
    let mut anchors: Vec<testnet::ScanAnchor> = read(&state.join(testnet::ANCHORS_FILE))?;
    // A ceremony from before XRPL was added provisions three chains.
    let count = ceremony.chain_count()?;
    let evidence_keys = testnet::evidence_keys(state)?;
    let chains = crate::live::LiveChains::connect(crate::live::LiveConfig::from_env(kind, mainnet_enabled), &evidence_keys, count == 4)?;
    let profiles = chains.profiles();
    // An anchor is valid when the live chain has its block, whatever profile
    // label it was recorded under (profile ids were renamed per network);
    // the reconciler checks the same hash again on every sync.
    if anchors.len() != count {
        return Err(io("scan-anchors.json must hold one anchor per key in key-ceremony.json: EVM, Solana, Bitcoin, then XRPL"));
    }
    for ((a, source), p) in anchors.iter_mut().zip(chains.block_sources()).zip(&profiles) {
        if retry_stale(ANCHOR_READ_DELAY, || source.block(a.height))?.state.hash != a.hash {
            return Err(OicError::scope(format!("the {} block at the recorded scan anchor height has a different hash; these keys were anchored on another network", p.display_name)));
        }
        a.chain_profile_id = p.chain_profile_id.clone();
    }
    let environment_id = ceremony.environment_id.clone();
    let names = testnet::CHAINS;
    let solana_symbol = crate::live::Expected::for_kind(kind)?.solana_symbol;
    let destination_spec: DestinationSpec = match std::env::var("OIC_TESTNET_DESTINATIONS").ok().filter(|v| !v.trim().is_empty()) {
        Some(v) => serde_json::from_str(&v).map_err(|e| OicError::invalid_request(format!("OIC_TESTNET_DESTINATIONS: {e}")))?,
        None => DestinationSpec::default(),
    };
    let admin_keys = new_admin_keys();
    let (mut keys, mut sealed, mut wallets, mut assets, mut destinations) = (vec![], vec![], vec![], vec![], vec![]);
    for (i, adapter) in adapters_for_profiles(&profiles)?.iter().enumerate() {
        let k = ceremony.key(names[i])?;
        if k.descriptor.networks.iter().all(|n| n != &profiles[i].network_id) {
            return Err(io(format!("the {} key was not generated for {}", names[i], profiles[i].network_id)));
        }
        keys.push(k.descriptor.clone());
        sealed.push(k.shares.iter().map(|s| (s.participant_id.clone(), s.sealed_share.clone())).collect::<Vec<_>>());
        let (address, mut display) = adapter.derive_address(&k.descriptor.public_key)?;
        if names[i] == "bitcoin" {
            // The adapter displays a `wpkh(...)` descriptor; the console
            // copies and QR-encodes this field as the receive address.
            display = bitcoin_address(address.as_slice(), kind)?;
        }
        wallets.push(ChainWallet {
            chain_wallet_id: ChainWalletId::unchecked(format!("wallet-{}", names[i])),
            vault_id: vault_id(),
            chain_profile_id: profiles[i].chain_profile_id.clone(),
            network_id: profiles[i].network_id.clone(),
            key_id: k.descriptor.key_id.clone(),
            key_epoch: k.descriptor.key_epoch,
            address,
            address_display: display,
            active: true,
        });
        let (symbol, decimals) = [("ETH", 18), (solana_symbol, 9), ("BTC", 8), ("XRP", 6)][i];
        let native = AssetId::unchecked(format!("native-{}", names[i]));
        assets.push(Asset {
            asset_id: native.clone(),
            network_id: profiles[i].network_id.clone(),
            asset: AssetKind::Native,
            decimals,
            symbol: symbol.into(),
            behavior: AssetBehaviorProfile::Standard,
        });
        let mut allowed = vec![native];
        for t in tokens_from_env()?.into_iter().filter(|t| t.chain == names[i]) {
            let asset = match names[i] {
                "evm" => AssetKind::Erc20 { contract: Bytes(hex::decode(t.address.trim_start_matches("0x")).map_err(io)?) },
                "solana" => AssetKind::SplToken {
                    mint: Bytes(oic_adapter_solana::address::from_base58(&t.address)?.to_vec()),
                    token_program: Bytes(oic_adapter_solana::address::TOKEN_PROGRAM_ID.to_vec()),
                },
                chain => return Err(OicError::invalid_request(format!("{chain} has no tokens in this profile"))),
            };
            let id = AssetId::unchecked(format!("{}-{}", names[i], t.symbol.to_ascii_lowercase()));
            allowed.push(id.clone());
            assets.push(Asset { asset_id: id, network_id: profiles[i].network_id.clone(), asset, decimals: t.decimals, symbol: t.symbol, behavior: AssetBehaviorProfile::Standard });
        }
        let spec = [&destination_spec.evm, &destination_spec.solana, &destination_spec.bitcoin, &destination_spec.xrpl][i].as_ref();
        let (address, display) = live_destination(names[i], spec)?;
        let mut destination = CounterpartyDestination {
            destination_id: DestinationId::unchecked(format!("beneficiary-{}", names[i])),
            version: 1,
            network_id: profiles[i].network_id.clone(),
            address: Bytes(address),
            address_display: display,
            display_name: format!("{} test beneficiary", profiles[i].display_name),
            allowed_assets: allowed,
            verification_evidence: "Testnet beneficiary chosen at bootstrap; not a real counterparty enrollment".into(),
            activation_epoch: Epoch(1),
            administrative_signatures: vec![],
        };
        destination.administrative_signatures = signatures(&admin_keys, destination_hash(&destination)?);
        destinations.push(destination);
    }
    finish(
        state,
        handoff,
        &new_secrets(),
        &admin_keys,
        approval_public_key,
        ChainSetup {
            environment_id,
            network: kind,
            genesis: oic_authorization_state::SystemClock.now(),
            simulator_seeds: ([0; 32], [0; 32]),
            ledger_seeds: None,
            keys,
            sealed,
            wallets,
            assets,
            destinations,
            profiles,
            anchors: anchors.into_iter().map(|a| (a.chain_profile_id, a.height, a.hash)).collect(),
            required_approvals,
        },
    )?;
    std::fs::remove_file(state.join(PENDING_FILE)).map_err(io)
}

/// Tries of one anchor read, and the wait between them.
const ANCHOR_READ_TRIES: usize = 5;
const ANCHOR_READ_DELAY: std::time::Duration = std::time::Duration::from_secs(3);

/// Repeat `read` while it reports `StaleEvidence`: public endpoints are load
/// balanced, and a replica can lag the block another one just reported.
fn retry_stale<T>(delay: std::time::Duration, mut read: impl FnMut() -> OicResult<T>) -> OicResult<T> {
    for _ in 1..ANCHOR_READ_TRIES {
        match read() {
            Err(e) if e.code == ErrorCode::StaleEvidence => std::thread::sleep(delay),
            done => return done,
        }
    }
    read()
}

/// The pinned adapters, in wallet order, for an install of `kind`.

#[cfg(test)]
mod tests {
    use super::*;

    /// The wallet's receive address is a payment address, not the
    /// adapter's `wpkh(...)` descriptor. BIP-173 P2WPKH vectors.
    #[test]
    fn bitcoin_wallet_displays_a_payment_address() {
        use oic_adapter_api::ChainAdapter;
        let key = PublicKey {
            scheme: oic_adapter_bitcoin::SCHEME,
            bytes: Bytes(hex::decode("0279BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798").unwrap()),
        };
        let (script, descriptor) = oic_adapter_bitcoin::BitcoinAdapter.derive_address(&key).unwrap();
        assert!(descriptor.starts_with("wpkh("));
        assert_eq!(bitcoin_address(script.as_slice(), NetworkKind::Testnet).unwrap(), "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx");
        assert_eq!(bitcoin_address(script.as_slice(), NetworkKind::Mainnet).unwrap(), "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4");
    }

    /// A state directory with an unfinished bootstrap: provisioned.json,
    /// one store, the key ceremony, and two handoff files.
    fn unfinished() -> (tempfile::TempDir, std::path::PathBuf, std::path::PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let (state, handoff) = (dir.path().join("state"), dir.path().join("handoff"));
        private_directory(&state).unwrap();
        private_directory(&handoff).unwrap();
        for f in ["provisioned.json", "authority.json", crate::testnet::CEREMONY_FILE] {
            std::fs::write(state.join(f), "{}").unwrap();
        }
        for f in ["approval.json", "console.env"] {
            std::fs::write(handoff.join(f), f).unwrap();
        }
        (dir, state, handoff)
    }

    fn assert_set_aside(state: &Path, handoff: &Path) {
        assert_eq!(handoff.read_dir().unwrap().count(), 0, "the handoff directory is empty");
        assert!(!state.join("provisioned.json").exists() && !state.join("authority.json").exists());
        assert!(state.join(crate::testnet::CEREMONY_FILE).exists(), "the key ceremony stays");
        // Every handoff file ended up in some incomplete-bootstrap-*/handoff.
        let mut moved: Vec<String> = Vec::new();
        for aside in state.read_dir().unwrap().map(|e| e.unwrap().path()).filter(|p| p.is_dir()) {
            moved.extend(aside.join("handoff").read_dir().unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()));
        }
        moved.sort();
        assert_eq!(moved, ["approval.json", "console.env"]);
    }

    /// CodeRabbit follow-up on PR #76: the second move fails after the
    /// first succeeded; provisioned.json stays and a retry finishes.
    #[test]
    fn set_aside_resumes_after_a_move_fails_partway() {
        let (_dir, state, handoff) = unfinished();
        let calls = std::cell::Cell::new(0);
        let flaky = |from: &Path, to: &Path| {
            calls.set(calls.get() + 1);
            if calls.get() == 2 { Err(std::io::Error::other("injected failure")) } else { std::fs::rename(from, to) }
        };
        assert!(set_aside_with(&state, &handoff, &flaky).is_err());
        assert_eq!(handoff.read_dir().unwrap().count(), 1, "one handoff file moved before the failure");
        assert!(state.join("provisioned.json").exists(), "the retry trigger stays in place");
        set_aside_incomplete(&state, &handoff).unwrap();
        assert_set_aside(&state, &handoff);
    }

    /// CodeRabbit follow-up on PR #76: a rename that crosses filesystems
    /// falls back to copy, sync, remove, keeping each file's contents.
    #[test]
    fn set_aside_copies_handoff_files_across_filesystems() {
        let (_dir, state, handoff) = unfinished();
        let cross = |from: &Path, to: &Path| {
            if from.starts_with(&handoff) { Err(std::io::Error::from(std::io::ErrorKind::CrossesDevices)) } else { std::fs::rename(from, to) }
        };
        set_aside_with(&state, &handoff, &cross).unwrap();
        assert_set_aside(&state, &handoff);
        let aside = state.read_dir().unwrap().map(|e| e.unwrap().path()).find(|p| p.is_dir()).unwrap();
        assert_eq!(std::fs::read_to_string(aside.join("handoff/console.env")).unwrap(), "console.env");
    }

    #[test]
    fn a_lagging_endpoint_is_retried_and_other_errors_are_not() {
        let mut calls = 0;
        let mut run = |errors: usize, e: fn() -> OicError| {
            calls = 0;
            let r = retry_stale(std::time::Duration::ZERO, || {
                calls += 1;
                if calls <= errors { Err(e()) } else { Ok(calls) }
            });
            (r.map_err(|e| e.code), calls)
        };
        assert_eq!(run(2, || OicError::stale_evidence("lag")), (Ok(3), 3));
        assert_eq!(run(99, || OicError::stale_evidence("lag")), (Err(ErrorCode::StaleEvidence), ANCHOR_READ_TRIES));
        assert_eq!(run(99, || OicError::scope("wrong chain")), (Err(ErrorCode::ScopeMismatch), 1));
    }

    fn approver_key() -> [u8; 32] {
        ed25519_dalek::SigningKey::from_bytes(&[3; 32]).verifying_key().to_bytes()
    }

    /// CodeRabbit finding on PR #76: provisioned.json without ready.json is
    /// an interrupted bootstrap only when bootstrap-pending.json says so; an
    /// installation that lost ready.json after serving keeps its stores.
    #[test]
    fn a_retry_sets_aside_nothing_without_a_pending_bootstrap() {
        let (_dir, state, handoff) = unfinished();
        std::fs::remove_file(handoff.join("approval.json")).unwrap();
        std::fs::remove_file(handoff.join("console.env")).unwrap();
        let err = bootstrap_live(&state, &handoff, approver_key(), NetworkKind::Testnet, 1).unwrap_err();
        assert!(err.detail.contains("may have served"), "{}", err.detail);
        assert!(state.join("authority.json").exists() && state.join("provisioned.json").exists(), "no store was moved");
    }

    /// CodeRabbit finding on PR #76: a retry pointed at another
    /// installation's handoff directory refuses before moving its files.
    #[test]
    fn a_retry_refuses_a_handoff_the_bootstrap_did_not_write() {
        let (dir, state, handoff) = unfinished();
        let other = dir.path().join("other-handoff");
        private_directory(&other).unwrap();
        std::fs::write(other.join("approval.json"), "another installation").unwrap();
        write_new(&state.join(PENDING_FILE), &PendingBootstrap { handoff: handoff.canonicalize().unwrap() }).unwrap();
        let err = bootstrap_live(&state, &other, approver_key(), NetworkKind::Testnet, 1).unwrap_err();
        assert!(err.detail.contains("rerun with that --handoff"), "{}", err.detail);
        assert_eq!(std::fs::read_to_string(other.join("approval.json")).unwrap(), "another installation");
        assert!(state.join("authority.json").exists() && handoff.join("console.env").exists(), "nothing was moved");
    }

    /// Codex finding on PR #83: while one live bootstrap runs, a second one
    /// must refuse before touching its files.
    #[test]
    fn a_second_bootstrap_refuses_while_one_runs() {
        let dir = tempfile::tempdir().unwrap();
        let (state, handoff) = (dir.path().join("state"), dir.path().join("handoff"));
        private_directory(&state).unwrap();
        std::fs::write(state.join("provisioned.json"), "{}").unwrap();
        let running = bootstrap_lock(&state).unwrap();
        let err = bootstrap_live(&state, &handoff, approver_key(), NetworkKind::Testnet, 1).unwrap_err();
        assert!(err.detail.contains("another bootstrap"), "{}", err.detail);
        assert!(state.join("provisioned.json").exists(), "nothing was moved aside");
        drop(running);
        assert!(bootstrap_lock(&state).is_ok(), "the lock is free once the first bootstrap ends");
    }
}
