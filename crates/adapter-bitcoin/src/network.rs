//! Bitcoin network profiles: signet, testnet4, regtest, and a mainnet
//! profile that stays refused unless the operator turns `mainnet_enabled` on.
//!
//! **Not audited; never use with real funds.** The owner's rule is that
//! mainnet is enabled only after the testnet end-to-end run passes and
//! Naman signs off as reviewer. This module never enables it: the caller
//! passes the operator's `mainnet_enabled` setting (default `false`), and
//! [`chain_profile`] refuses [`BitcoinNetwork::Mainnet`] with
//! `PolicyDenied` while it is off.
//!
//! ## How to use it
//!
//! 1. Pick the network, and the wallet kinds the profile accepts
//!    ([`crate::VERSION_PSBT_P2WPKH`], [`crate::VERSION_PSBT_P2TR`]).
//! 2. Call [`chain_profile`] with the operator's `mainnet_enabled` flag and
//!    enrol the returned [`ChainProfile`]. Its `network_id`
//!    (`bitcoin-signet`, `bitcoin-testnet4`, `bitcoin-regtest`,
//!    `bitcoin-mainnet`) matches `oic-service-chain-rpc`'s Esplora client,
//!    and its `network_binding` is the genesis block hash.
//! 3. Show addresses with [`BitcoinNetwork::address_network`]: `tb1q`/`tb1p`
//!    on signet and testnet4, `bcrt1` on regtest, `bc1q`/`bc1p` on mainnet.
//!
//! ```
//! use oic_adapter_bitcoin::network::*;
//! use oic_adapter_bitcoin::{VERSION_PSBT_P2TR, VERSION_PSBT_P2WPKH};
//! let p = chain_profile(BitcoinNetwork::Signet, &[VERSION_PSBT_P2WPKH, VERSION_PSBT_P2TR], false).unwrap();
//! assert_eq!(p.network_id.as_str(), "bitcoin-signet");
//! assert!(chain_profile(BitcoinNetwork::Mainnet, &[VERSION_PSBT_P2TR], false).is_err());
//! ```
//!
//! Verify: `cargo test --locked -p oic-adapter-bitcoin --test taproot network`

use crate::address::AddressNetwork;
use crate::{network_binding_for_genesis, ADAPTER_ID, VERSION_PSBT_P2TR, VERSION_PSBT_P2WPKH};
use oic_adapter_api::ChainProfile;
use oic_domain_types::*;

/// A Bitcoin network this adapter has a profile for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BitcoinNetwork {
    /// The default signet (BIP-325).
    Signet,
    /// testnet4 (BIP-94).
    Testnet4,
    /// Local regtest.
    Regtest,
    /// Mainnet: refused unless `mainnet_enabled`.
    Mainnet,
}

impl BitcoinNetwork {
    /// `ChainProfile.network_id`.
    pub fn network_id(self) -> &'static str {
        match self {
            BitcoinNetwork::Signet => "bitcoin-signet",
            BitcoinNetwork::Testnet4 => "bitcoin-testnet4",
            BitcoinNetwork::Regtest => "bitcoin-regtest",
            BitcoinNetwork::Mainnet => "bitcoin-mainnet",
        }
    }

    /// Genesis block hash in display (RPC, explorer) byte order.
    pub fn genesis_display_hex(self) -> &'static str {
        match self {
            BitcoinNetwork::Signet => "00000008819873e925422c1ff0f99f7cc9bbb232af63a077a480a3633bee1ef6",
            BitcoinNetwork::Testnet4 => "00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043",
            BitcoinNetwork::Regtest => "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206",
            BitcoinNetwork::Mainnet => "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f",
        }
    }

    /// Genesis block hash in internal byte order (as in the block header),
    /// the form [`network_binding_for_genesis`] takes.
    pub fn genesis(self) -> [u8; 32] {
        crate::tx::txid_from_display(self.genesis_display_hex()).expect("constant genesis hashes are 64 hex characters")
    }

    /// Address prefixes for display and destination parsing.
    pub fn address_network(self) -> AddressNetwork {
        match self {
            BitcoinNetwork::Signet | BitcoinNetwork::Testnet4 => AddressNetwork::Testnet,
            BitcoinNetwork::Regtest => AddressNetwork::Regtest,
            BitcoinNetwork::Mainnet => AddressNetwork::Mainnet,
        }
    }

    /// Confirmations before a transaction counts as final on this network.
    pub fn finality_depth(self) -> u64 {
        match self {
            BitcoinNetwork::Regtest => 1,
            _ => 6,
        }
    }
}

/// The [`ChainProfile`] of `network` accepting the wallet kinds in
/// `versions`. Accepted evidence: a validating node or a cross-checked
/// trusted provider everywhere; a single provider (such as one Esplora
/// endpoint) also on signet, testnet4 and regtest, where the policy kernel
/// allows it for `testnet` and `dev` environments only; the development
/// simulator on regtest only.
///
/// Refuses: [`BitcoinNetwork::Mainnet`] while `mainnet_enabled` is false
/// (`PolicyDenied`); no versions, or a version this adapter does not know
/// (`UnsupportedCapability`).
pub fn chain_profile(network: BitcoinNetwork, versions: &[&str], mainnet_enabled: bool) -> OicResult<ChainProfile> {
    if network == BitcoinNetwork::Mainnet && !mainnet_enabled {
        return Err(OicError::policy_denied(
            "Bitcoin mainnet is refused: mainnet_enabled is off (not audited; never use with real funds; enabled only after the testnet run passes and the specialist review signs off)",
        ));
    }
    if versions.is_empty() {
        return Err(OicError::unsupported("a Bitcoin profile must accept at least one wallet kind"));
    }
    if let Some(v) = versions.iter().find(|v| **v != VERSION_PSBT_P2WPKH && **v != VERSION_PSBT_P2TR) {
        return Err(OicError::unsupported(format!("unknown Bitcoin profile version `{v}`")));
    }
    let depth = network.finality_depth();
    let mut trust = vec![EvidenceTrustLevel::ValidatingNode, EvidenceTrustLevel::TrustedProviderCrossChecked];
    if network != BitcoinNetwork::Mainnet {
        trust.push(EvidenceTrustLevel::SingleProvider);
    }
    if network == BitcoinNetwork::Regtest {
        trust.push(EvidenceTrustLevel::DevelopmentSimulator);
    }
    Ok(ChainProfile { evidence_sources: Vec::new(),
        chain_profile_id: ChainProfileId::unchecked(format!("{}-v1", network.network_id())),
        adapter_id: AdapterId::unchecked(ADAPTER_ID),
        network_id: NetworkId::unchecked(network.network_id()),
        network_binding: network_binding_for_genesis(&network.genesis()),
        display_name: format!("Bitcoin {}", &network.network_id()["bitcoin-".len()..]),
        accepted_versions: versions.iter().map(|v| v.to_string()).collect(),
        finality_commitment: format!("{depth}-confirmations"),
        finality_depth: depth,
        max_evidence_age_seconds: 120,
        accepted_trust_levels: trust,
    })
}
