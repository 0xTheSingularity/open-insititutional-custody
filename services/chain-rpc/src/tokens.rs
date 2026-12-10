//! Token facts and balances read from a live chain, for the token list and
//! the add-token flow.
//!
//! How to use it: hold an `Arc<dyn TokenDirectory>` per network (both
//! [`crate::solana::SolanaRpcClient`] and [`crate::evm::EvmRpcClient`]
//! implement it), call [`TokenDirectory::token_facts`] with the mint or
//! contract address a person typed, show the decimals and symbol it read,
//! and enroll the asset through the admin-quorum asset proposal. Read
//! balances with [`TokenDirectory::balance`] for an enrolled asset. Decimals
//! and symbols are display data: amounts stay base units everywhere.
//!
//! Verify: OIC_DEVNET_RPC=https://api.devnet.solana.com OIC_SEPOLIA_RPC=https://ethereum-sepolia-rpc.publicnode.com cargo test --locked -p oic-service-chain-rpc --test tokens_live

use oic_domain_types::{Amount, AssetBehaviorProfile, AssetKind, Bytes, NetworkId, OicResult};

/// What the chain says about one token, before anyone enrolls it.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TokenFacts {
    /// Network the token lives on.
    pub network_id: NetworkId,
    /// Chain-native identity: an SPL mint with its owning program, or an
    /// ERC-20 contract.
    pub asset: AssetKind,
    /// `decimals` as stored in the mint or returned by `decimals()`.
    pub decimals: u8,
    /// Symbol from Metaplex token metadata or `symbol()`; `None` when the
    /// chain has none, and then the proposer types one.
    pub symbol: Option<String>,
    /// `Standard` when the program or contract is one the adapters send;
    /// `Nonstandard` (watch only) for Token-2022 mints, whose extensions can
    /// add transfer hooks and fees the adapter does not model.
    pub behavior: AssetBehaviorProfile,
    /// Why a token is watch only, or what to check before enrolling it.
    pub note: Option<String>,
}

/// Reads token facts and balances from one network's RPC node.
pub trait TokenDirectory: Send + Sync {
    /// The network this node serves.
    fn token_network(&self) -> NetworkId;
    /// Facts for the mint (base58) or contract (0x hex) at `address`.
    /// Fails with `InvalidRequest` when the address is malformed or is not a
    /// token on this network, and `StaleEvidence` when the node fails.
    fn token_facts(&self, address: &str) -> OicResult<TokenFacts>;
    /// Balance of `owner` (the wallet's address bytes) in base units at the
    /// node's latest view. A missing SPL associated token account is zero.
    fn balance(&self, owner: &Bytes, asset: &AssetKind) -> OicResult<Amount>;
}

/// The trimmed symbol, or `None` when it is empty or not printable.
pub(crate) fn clean_symbol(raw: &[u8]) -> Option<String> {
    let s = String::from_utf8_lossy(raw).trim_matches(|c: char| c == '\0' || c.is_whitespace()).to_string();
    (!s.is_empty() && s.len() <= 32 && s.chars().all(|c| !c.is_control())).then_some(s)
}
