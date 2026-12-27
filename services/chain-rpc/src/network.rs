//! Mainnet switch shared by every live chain client in this crate.
//!
//! How to use it: each `*RpcConfig` carries `mainnet_enabled` (false by
//! default). `connect` classifies the network the endpoint actually serves
//! with [`evm_network_class`], [`solana_network_class`],
//! [`xrpl_network_class`] or the configured `BitcoinNetwork`, then calls [`require_enabled`], which refuses a
//! [`NetworkClass::Mainnet`] network unless the switch is set. Deployment
//! configuration (the local stack's `mainnet_enabled` plus its reviewer
//! sign-off record) is the first gate; this check is the second.
//!
//! EVM classification fails closed: only the chain ids in
//! [`EVM_TEST_CHAIN_IDS`] count as test networks, so an EVM chain this list
//! does not know is treated as mainnet. Solana local validators get a fresh
//! random genesis on every start, so Solana is classified by the known
//! mainnet-beta genesis hash instead. A Singularity node serves the Solana
//! API and also reports an EVM chain id, so it is classified by that id:
//! release-0 (6174) is a mainnet, whatever its genesis hash. XRPL servers report a NetworkID; only
//! the public testnet (1) and devnet (2) count as test networks, and a
//! server that reports none is treated as mainnet.
//!
//! Not audited; never use with real funds. Nothing in this repository sets
//! `mainnet_enabled`.
//!
//! Verify: `cargo test -p oic-service-chain-rpc --lib network`.

use oic_domain_types::{OicError, OicResult};

/// Whether a network holds real value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetworkClass {
    /// A public test network or a local development node.
    Testnet,
    /// A network whose assets have real value.
    Mainnet,
}

/// EVM chain ids treated as test networks: local nodes (anvil, hardhat),
/// Ethereum Sepolia, Holesky and Hoodi, and the public testnets of Base,
/// Arbitrum, Optimism, Polygon, HyperEVM, Monad and BNB Smart Chain, and
/// Singularity's practice chain. Singularity release-0 is 6174 and stays out.
pub const EVM_TEST_CHAIN_IDS: &[(u64, &str)] = &[
    (31_337, "anvil / hardhat"),
    (1_337, "local development"),
    (11_155_111, "Ethereum Sepolia"),
    (17_000, "Ethereum Holesky"),
    (560_048, "Ethereum Hoodi"),
    (84_532, "Base Sepolia"),
    (421_614, "Arbitrum Sepolia"),
    (11_155_420, "OP Sepolia"),
    (80_002, "Polygon Amoy"),
    (998, "HyperEVM testnet"),
    (10_143, "Monad testnet"),
    (97, "BNB Smart Chain testnet"),
    (17_743, "Singularity practice chain"),
];

/// Base58 genesis hash of Solana mainnet-beta.
pub const SOLANA_MAINNET_GENESIS: &str = "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d";

/// Class of the EVM chain `chain_id`: [`NetworkClass::Testnet`] only for
/// ids in [`EVM_TEST_CHAIN_IDS`], [`NetworkClass::Mainnet`] for every other id.
pub fn evm_network_class(chain_id: u64) -> NetworkClass {
    if EVM_TEST_CHAIN_IDS.iter().any(|(id, _)| *id == chain_id) {
        NetworkClass::Testnet
    } else {
        NetworkClass::Mainnet
    }
}

/// Class of the Solana-API network whose base58 genesis hash is `genesis`.
///
/// `evm_chain_id` is what the same endpoint reports for `eth_chainId`: `None`
/// on a Solana cluster, which has no such method, and an id on a Singularity
/// node, which is then classed by [`evm_network_class`].
pub fn solana_network_class(genesis: &str, evm_chain_id: Option<u64>) -> NetworkClass {
    if genesis == SOLANA_MAINNET_GENESIS {
        return NetworkClass::Mainnet;
    }
    evm_chain_id.map_or(NetworkClass::Testnet, evm_network_class)
}

/// Class of the XRPL network whose server reports `network_id`
/// (`server_state.state.network_id`): [`NetworkClass::Testnet`] only for 1
/// (testnet) and 2 (devnet); 0 (mainnet), a missing id and every other id
/// are [`NetworkClass::Mainnet`].
pub fn xrpl_network_class(network_id: Option<u32>) -> NetworkClass {
    match network_id {
        Some(1 | 2) => NetworkClass::Testnet,
        _ => NetworkClass::Mainnet,
    }
}

/// Aptos chain id of mainnet. Testnet is 2 and a local node is 4; devnet
/// takes a new id on every reset, so it cannot be listed.
pub const APTOS_MAINNET_CHAIN_ID: u8 = 1;

/// Class of the Aptos network whose ledger reports `chain_id`: only
/// [`APTOS_MAINNET_CHAIN_ID`] is [`NetworkClass::Mainnet`]. The client also
/// requires the id its configured network expects (2 for testnet, 1 for
/// mainnet, anything but 1 for devnet), so a mainnet endpoint reached
/// through a devnet config is still refused.
pub fn aptos_network_class(chain_id: u8) -> NetworkClass {
    if chain_id == APTOS_MAINNET_CHAIN_ID {
        NetworkClass::Mainnet
    } else {
        NetworkClass::Testnet
    }
}

/// Base58 chain identifier (genesis checkpoint digest) of Sui mainnet.
pub const SUI_MAINNET_CHAIN_IDENTIFIER: &str = "4btiuiMPvEENsttpZC7CZ53DruC3MAgfznDbASZ7DR6S";
/// Base58 chain identifier of Sui testnet. Devnet takes a new one on every
/// reset, so it cannot be listed.
pub const SUI_TESTNET_CHAIN_IDENTIFIER: &str = "69WiPg3DAQiwdxfncX6wYQ2siKwAe6L9BZthQea3JNMD";

/// Class of the Sui network whose base58 chain identifier is `identifier`:
/// only [`SUI_MAINNET_CHAIN_IDENTIFIER`] is [`NetworkClass::Mainnet`].
pub fn sui_network_class(identifier: &str) -> NetworkClass {
    if identifier == SUI_MAINNET_CHAIN_IDENTIFIER {
        NetworkClass::Mainnet
    } else {
        NetworkClass::Testnet
    }
}

/// Refuse `class == Mainnet` unless `mainnet_enabled`; `what` names the
/// network in the error.
pub fn require_enabled(class: NetworkClass, mainnet_enabled: bool, what: &str) -> OicResult<()> {
    if class == NetworkClass::Mainnet && !mainnet_enabled {
        return Err(OicError::invalid_request(format!(
            "{what} is a mainnet and mainnet is disabled: set mainnet_enabled only after the testnet end-to-end run passes and the \
             specialist cryptography review signs off (not audited; never use with real funds)"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_evm_mainnet_ids_and_unknown_ids_are_mainnet() {
        for id in [1, 8_453, 42_161, 10, 137, 999, 143, 56, 6_174, 424_242] {
            assert_eq!(evm_network_class(id), NetworkClass::Mainnet, "chain id {id}");
        }
        for id in [31_337, 11_155_111, 84_532, 421_614, 11_155_420, 80_002, 998, 10_143, 97, 17_743] {
            assert_eq!(evm_network_class(id), NetworkClass::Testnet, "chain id {id}");
        }
    }

    #[test]
    fn network_solana_mainnet_beta_genesis_is_mainnet() {
        assert_eq!(solana_network_class(SOLANA_MAINNET_GENESIS, None), NetworkClass::Mainnet);
        assert_eq!(solana_network_class(SOLANA_MAINNET_GENESIS, Some(17_743)), NetworkClass::Mainnet);
        assert_eq!(solana_network_class("EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG", None), NetworkClass::Testnet);
    }

    /// A Singularity genesis hash is not known in advance, so the EVM chain
    /// id decides: release-0 and any unlisted id are mainnets.
    #[test]
    fn network_singularity_is_classed_by_its_evm_chain_id() {
        let genesis = "48e8a6FHB3CANQetLYE83frAu5zUy12uBiE75bdq5tYo";
        assert_eq!(solana_network_class(genesis, Some(6_174)), NetworkClass::Mainnet);
        assert_eq!(solana_network_class(genesis, Some(424_242)), NetworkClass::Mainnet);
        assert_eq!(solana_network_class(genesis, Some(17_743)), NetworkClass::Testnet);
    }

    #[test]
    fn network_xrpl_only_testnet_and_devnet_ids_are_test_networks() {
        for id in [None, Some(0), Some(3), Some(21_337)] {
            assert_eq!(xrpl_network_class(id), NetworkClass::Mainnet, "network id {id:?}");
        }
        assert_eq!(xrpl_network_class(Some(1)), NetworkClass::Testnet);
        assert_eq!(xrpl_network_class(Some(2)), NetworkClass::Testnet);
    }

    #[test]
    fn network_aptos_chain_id_1_is_mainnet() {
        assert_eq!(aptos_network_class(1), NetworkClass::Mainnet);
        for id in [2, 4, 228] {
            assert_eq!(aptos_network_class(id), NetworkClass::Testnet, "chain id {id}");
        }
    }

    #[test]
    fn network_sui_mainnet_genesis_is_mainnet() {
        assert_eq!(sui_network_class(SUI_MAINNET_CHAIN_IDENTIFIER), NetworkClass::Mainnet);
        assert_eq!(sui_network_class(SUI_TESTNET_CHAIN_IDENTIFIER), NetworkClass::Testnet);
        assert_eq!(sui_network_class("2BhtWzQZYPHGDqmkFFW6s1emDnM9CPnhJpGV5Kfci9bt"), NetworkClass::Testnet);
    }

    #[test]
    fn network_mainnet_is_refused_unless_enabled() {
        let err = require_enabled(NetworkClass::Mainnet, false, "evm-1").unwrap_err();
        assert!(err.detail.contains("mainnet_enabled"), "{}", err.detail);
        require_enabled(NetworkClass::Mainnet, true, "evm-1").unwrap();
        require_enabled(NetworkClass::Testnet, false, "evm-11155111").unwrap();
    }
}
