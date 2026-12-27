//! Threshold key ceremony for the live public testnet profile.
//!
//! **Not audited; never use with real funds.** Testnet coins only.
//!
//! How to use it: call [`key_ceremony`] with the state directory. The first
//! call runs four in-process distributed key generations and writes
//! `key-ceremony.json` (mode 0600) before anything else is provisioned:
//!
//! * EVM: cggmp24 2-of-3 threshold ECDSA (Keccak-256 digests), one key for
//!   Ethereum Sepolia and Base Sepolia, so both share one address.
//! * Solana devnet: FROST Ed25519 2-of-3.
//! * Bitcoin signet: cggmp24 2-of-3 threshold ECDSA (SHA-256d digests), a
//!   P2WPKH (segwit v0) wallet.
//! * XRPL testnet: FROST Ed25519 2-of-3, an `r…` classic account.
//!
//! A ceremony written before XRPL was added holds three keys; it stays
//! valid and provisions an install without XRPL.
//!
//! Later calls load the same file and never generate a key again, so the
//! funding addresses printed by `oic-local-stack keys` stay the addresses
//! bootstrap enrolls. All shares sit under one OS account on one machine:
//! this is a threshold protocol run co-resident, not independent custody.
//! [`TestnetAddresses`] lists the addresses to fund.
//!
//! Verify: `cargo test -p oic-service-local-stack --lib testnet`, and with
//! network access `cargo test -p oic-service-local-stack --test testnet_xrpl -- --ignored`.
use crate::storage::*;
use oic_adapter_api::ChainAdapter;
use oic_crypto_provider::KeygenCeremony;
use oic_crypto_provider_cggmp24_secp256k1::{Cggmp24Secp256k1Provider, Primes};
use oic_crypto_provider_frost_ed25519::{run_dkg as frost_dkg, FrostEd25519Provider};
use oic_domain_types::*;
use serde::{Deserialize, Serialize};
use std::path::Path;

/// Environment id of every testnet key, policy and intent. The policy kernel
/// accepts single-provider evidence here and refuses it on `mainnet`.
pub const ENVIRONMENT: &str = "testnet";
/// File in the state directory that holds the ceremony output.
pub const CEREMONY_FILE: &str = "key-ceremony.json";
/// Network id of Ethereum Sepolia (`evm-<chain id>`, as `oic-service-chain-rpc` names it).
pub const SEPOLIA: &str = "evm-11155111";
/// Network id of Base Sepolia.
pub const BASE_SEPOLIA: &str = "evm-84532";
/// Solana devnet genesis hash (base58); the RPC client checks it on connect.
pub const SOLANA_DEVNET_GENESIS: &str = "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG";
/// Network id of Solana devnet: `solana-` and the first 8 genesis characters.
pub const SOLANA_DEVNET: &str = "solana-EtWTRABZ";
/// Genesis hash (base58) of the Singularity chain a testnet install uses in
/// place of Solana devnet, from `OIC_SINGULARITY_GENESIS`; `None` keeps
/// devnet. Set it for `keys`, `bootstrap` and every start: a start without it
/// is refused, because the enrolled profile names the Singularity chain. The
/// internal chain gets a new genesis on every reset, and wallets do not carry
/// over. Refuses (`InvalidRequest`) a value that is not a 32-byte hash.
pub fn singularity_genesis() -> OicResult<Option<String>> {
    match std::env::var("OIC_SINGULARITY_GENESIS").ok().filter(|v| !v.is_empty()) {
        Some(g) => parse_genesis(&g).map(Some),
        None => Ok(None),
    }
}

fn parse_genesis(value: &str) -> OicResult<String> {
    oic_adapter_solana::address::from_base58(value)
        .map(|hash| oic_adapter_solana::address::to_base58(&hash))
        .map_err(|e| OicError::invalid_request(format!("OIC_SINGULARITY_GENESIS: {}", e.detail)))
}

/// Network id of a Solana-API chain, as `oic-service-chain-rpc` names it.
fn solana_network_id(genesis: Option<&str>) -> String {
    genesis.map_or(SOLANA_DEVNET.into(), |g| format!("solana-{}", &g[..8]))
}

/// Network id of Bitcoin signet.
pub const BITCOIN_SIGNET: &str = "bitcoin-signet";
/// Network id of the XRPL testnet (NetworkID 1).
pub const XRPL_TESTNET: &str = "xrpl-testnet";
/// Chains of a ceremony, in wallet order. A record written before XRPL was
/// added holds the first three.
pub const CHAINS: [&str; 4] = ["evm", "solana", "bitcoin", "xrpl"];

/// One participant's share of one key, sealed under its own sealing key.
#[derive(Clone, Serialize, Deserialize)]
pub struct CeremonyShare {
    pub participant_id: ParticipantId,
    pub sealing_key: [u8; 32],
    /// Ed25519 seed that signs this participant's cggmp24 round messages;
    /// `None` for FROST.
    pub identity_seed: Option<[u8; 32]>,
    pub sealed_share: Bytes,
}

/// One generated key: `chain` is `evm`, `solana`, `bitcoin` or `xrpl`.
#[derive(Clone, Serialize, Deserialize)]
pub struct CeremonyKey {
    pub chain: String,
    pub descriptor: KeyDescriptor,
    pub shares: Vec<CeremonyShare>,
}

/// Contents of `key-ceremony.json`.
#[derive(Clone, Serialize, Deserialize)]
pub struct KeyCeremonyRecord {
    pub schema_version: u16,
    pub environment_id: EnvironmentId,
    pub keys: Vec<CeremonyKey>,
}

impl KeyCeremonyRecord {
    /// The key generated for `chain`.
    pub fn key(&self, chain: &str) -> OicResult<&CeremonyKey> {
        self.keys
            .iter()
            .find(|k| k.chain == chain)
            .ok_or_else(|| io(format!("key ceremony has no {chain} key")))
    }

    /// How many chains this ceremony provisions: 4, or 3 for a record
    /// written before XRPL was added. Refuses keys out of [`CHAINS`] order.
    pub fn chain_count(&self) -> OicResult<usize> {
        let n = self.keys.len();
        if !(3..=CHAINS.len()).contains(&n) || self.keys.iter().zip(CHAINS).any(|(k, c)| k.chain != c) {
            return Err(io("key-ceremony.json must hold the EVM, Solana and Bitcoin keys, then optionally the XRPL key, in that order"));
        }
        Ok(n)
    }
}

/// Public funding addresses derived from the ceremony's keys.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TestnetAddresses {
    /// EIP-55 address, the same on Sepolia and Base Sepolia.
    pub evm: String,
    /// Base58 address on Solana devnet.
    pub solana: String,
    /// `tb1q…` P2WPKH address on Bitcoin signet.
    pub bitcoin: String,
    /// `r…` classic address on the XRPL testnet; absent for a ceremony
    /// written before XRPL was added.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub xrpl: Option<String>,
}

fn participants(prefix: &str) -> Vec<ParticipantId> {
    (1..=3)
        .map(|i| ParticipantId::unchecked(format!("{prefix}-{i}")))
        .collect()
}

fn ceremony(key: &str, participants: Vec<ParticipantId>, networks: &[&str]) -> KeygenCeremony {
    KeygenCeremony {
        key_id: KeyId::unchecked(key),
        key_epoch: Epoch(1),
        institution_id: crate::provision::inst(),
        environment_id: EnvironmentId::unchecked(ENVIRONMENT),
        participants,
        threshold: 2,
        networks: networks.iter().map(|n| NetworkId::unchecked(*n)).collect(),
        recovery_profile:
            "TESTNET co-resident 2-of-3 shares under one OS account; not audited, never real funds"
                .into(),
    }
}

/// cggmp24 2-of-3 for `scheme`. Safe primes are generated on parallel
/// threads (about a minute each with the optimized big-integer crates).
fn cggmp(scheme: SchemeId, key: &str, prefix: &str, networks: &[&str]) -> OicResult<CeremonyKey> {
    let ids = participants(prefix);
    let primes: Vec<Primes> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..ids.len())
            .map(|_| s.spawn(|| Primes::generate(&mut rand::rngs::OsRng)))
            .collect();
        handles.into_iter().map(|h| h.join().expect("prime generation thread")).collect()
    });
    let mut shares = Vec::new();
    let mut providers = Vec::new();
    for id in &ids {
        let (sealing_key, identity_seed) = (crate::provision::seed(), crate::provision::seed());
        let p = Cggmp24Secp256k1Provider::for_scheme(
            scheme,
            id.clone(),
            sealing_key,
            Box::new(rand::rngs::OsRng),
        )?;
        p.set_identity_key(identity_seed);
        shares.push((sealing_key, identity_seed));
        providers.push(p);
    }
    for a in &providers {
        for b in &providers {
            if a.participant() != b.participant() {
                a.set_peer_identity(b.participant(), b.identity_public_key()?)?;
            }
        }
    }
    let refs: Vec<&Cggmp24Secp256k1Provider> = providers.iter().collect();
    let result = oic_crypto_provider_cggmp24_secp256k1::run_dkg(&refs, &ceremony(key, ids, networks), primes)?;
    Ok(CeremonyKey {
        chain: String::new(),
        descriptor: result.descriptor,
        shares: result
            .sealed_shares
            .into_iter()
            .zip(shares)
            .map(|((participant_id, sealed_share), (sealing_key, identity_seed))| CeremonyShare {
                participant_id,
                sealing_key,
                identity_seed: Some(identity_seed),
                sealed_share,
            })
            .collect(),
    })
}

fn frost(key: &str, prefix: &str, networks: &[&str]) -> OicResult<CeremonyKey> {
    let ids = participants(prefix);
    let sealing: Vec<[u8; 32]> = ids.iter().map(|_| crate::provision::seed()).collect();
    let providers = ids
        .iter()
        .zip(&sealing)
        .map(|(id, s)| FrostEd25519Provider::with_os_rng(id.clone(), *s))
        .collect::<OicResult<Vec<_>>>()?;
    let result = frost_dkg(&providers.iter().collect::<Vec<_>>(), &ceremony(key, ids, networks))?;
    Ok(CeremonyKey {
        chain: String::new(),
        descriptor: result.descriptor,
        shares: result
            .sealed_shares
            .into_iter()
            .zip(sealing)
            .map(|((participant_id, sealed_share), sealing_key)| CeremonyShare {
                participant_id,
                sealing_key,
                identity_seed: None,
                sealed_share,
            })
            .collect(),
    })
}

/// Load `state/key-ceremony.json`, or run the four ceremonies and write it.
/// Refuses (`RecoveryRequired`) when the state directory is not a private
/// 0700 directory or the existing file does not parse.
pub fn key_ceremony(state: &Path) -> OicResult<KeyCeremonyRecord> {
    private_directory(state)?;
    let path = state.join(CEREMONY_FILE);
    if path.exists() {
        return read(&path);
    }
    let with_chain = |chain: &str, mut k: CeremonyKey| {
        k.chain = chain.into();
        k
    };
    let solana_network = solana_network_id(singularity_genesis()?.as_deref());
    let record = KeyCeremonyRecord {
        schema_version: 1,
        environment_id: EnvironmentId::unchecked(ENVIRONMENT),
        keys: vec![
            with_chain(
                "evm",
                cggmp(SchemeId::EcdsaSecp256k1Keccak256Prehashed, "testnet-evm", "evm", &[SEPOLIA, BASE_SEPOLIA])?,
            ),
            with_chain("solana", frost("testnet-solana", "sol", &[&solana_network])?),
            with_chain(
                "bitcoin",
                cggmp(SchemeId::EcdsaSecp256k1Sha256dPrehashed, "testnet-bitcoin", "btc", &[BITCOIN_SIGNET])?,
            ),
            with_chain("xrpl", frost("testnet-xrpl", "xrp", &[XRPL_TESTNET])?),
        ],
    };
    write_new(&path, &record)?;
    Ok(record)
}

/// File in the state directory that holds the live clients' evidence keys.
pub const EVIDENCE_KEYS_FILE: &str = "evidence-keys.json";

/// Ed25519 secrets the live EVM, Solana, Bitcoin and XRPL clients attest
/// their evidence with (RFC 0001 §12.3). Their public keys are enrolled in the
/// chain profiles this install commits to, so they must stay fixed for the
/// install's life: a new key is a new profile.
#[derive(Clone, Serialize, Deserialize)]
pub struct EvidenceKeys {
    pub evm: [u8; 32],
    pub solana: [u8; 32],
    pub bitcoin: [u8; 32],
    /// Absent in a file written before XRPL was added; such an install has
    /// no XRPL wallet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xrpl: Option<[u8; 32]>,
}

/// Load `state/evidence-keys.json`, or draw four keys and write it (0600).
/// Call it with [`key_ceremony`], before the profiles are enrolled.
/// Refuses (`RecoveryRequired`) when the state directory is not a private
/// 0700 directory.
pub fn evidence_keys(state: &Path) -> OicResult<EvidenceKeys> {
    private_directory(state)?;
    let path = state.join(EVIDENCE_KEYS_FILE);
    if path.exists() {
        return read(&path);
    }
    let random = oic_service_chain_rpc::evidence_key::random_seed;
    let keys = EvidenceKeys { evm: random(), solana: random(), bitcoin: random(), xrpl: Some(random()) };
    write_new(&path, &keys)?;
    Ok(keys)
}

/// Funding addresses of the ceremony's keys, derived by the pinned adapters.
pub fn addresses(record: &KeyCeremonyRecord) -> OicResult<TestnetAddresses> {
    let evm = oic_adapter_evm::EvmAdapter.derive_address(&record.key("evm")?.descriptor.public_key)?.1;
    let solana = oic_adapter_solana::SolanaAdapter
        .derive_address(&record.key("solana")?.descriptor.public_key)?
        .1;
    let script = oic_adapter_bitcoin::BitcoinAdapter
        .derive_address(&record.key("bitcoin")?.descriptor.public_key)?
        .0;
    let bitcoin = crate::provision::bitcoin_address(script.as_slice(), crate::provision::NetworkKind::Testnet)?;
    let xrpl = match record.chain_count()? {
        4 => Some(oic_adapter_xrpl::XrplAdapter.derive_address(&record.key("xrpl")?.descriptor.public_key)?.1),
        _ => None,
    };
    Ok(TestnetAddresses { evm, solana, bitcoin, xrpl })
}

/// File in the state directory that holds the scan anchors.
pub const ANCHORS_FILE: &str = "scan-anchors.json";

/// One chain profile's scan anchor: reconciliation starts after this block.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanAnchor {
    pub chain_profile_id: ChainProfileId,
    pub height: u64,
    pub hash: Bytes,
}

/// Load `state/scan-anchors.json`, or record each chain's finalized block
/// now and write it. Call it right after [`key_ceremony`], before anyone
/// funds the addresses: deposits at or below an anchor are never observed.
/// Refuses (`StaleEvidence`) when an endpoint does not answer.
pub fn scan_anchors(state: &Path, record: &KeyCeremonyRecord, chains: &crate::live::LiveChains) -> OicResult<Vec<ScanAnchor>> {
    let path = state.join(ANCHORS_FILE);
    if path.exists() {
        return read(&path);
    }
    let mut anchors = Vec::new();
    let sources = chains.block_sources();
    if sources.len() != record.chain_count()? {
        return Err(OicError::invalid_request("connect the XRPL client exactly when the key ceremony has an XRPL key"));
    }
    for source in sources {
        let f = source.finalized();
        if f.hash.0.is_empty() {
            return Err(OicError::stale_evidence(format!("{} did not report a finalized block", source.profile().display_name)));
        }
        anchors.push(ScanAnchor { chain_profile_id: source.profile().chain_profile_id, height: f.height, hash: f.hash });
    }
    write_new(&path, &anchors)?;
    Ok(anchors)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_singularity_genesis_names_the_network_and_a_malformed_one_is_refused() {
        let genesis = parse_genesis("48e8a6FHB3CANQetLYE83frAu5zUy12uBiE75bdq5tYo").unwrap();
        assert_eq!(solana_network_id(Some(&genesis)), "solana-48e8a6FH");
        assert_eq!(solana_network_id(None), SOLANA_DEVNET);
        for bad in ["devnet", "48e8a6FH", "0OIl"] {
            assert_eq!(parse_genesis(bad).unwrap_err().code, oic_domain_types::ErrorCode::InvalidRequest, "{bad}");
        }
    }
}
