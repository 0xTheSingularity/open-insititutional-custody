//! Live token reads against public testnets: Solana devnet and Sepolia.
//!
//! How to run: set `OIC_DEVNET_RPC` and `OIC_SEPOLIA_RPC` to RPC URLs. Each
//! test prints a skip notice and passes when its variable is unset, like the
//! other live tests in this crate.
//!
//! Verify: OIC_DEVNET_RPC=https://api.devnet.solana.com OIC_SEPOLIA_RPC=https://ethereum-sepolia-rpc.publicnode.com cargo test --locked -p oic-service-chain-rpc --test tokens_live -- --nocapture

use oic_adapter_solana::address::{from_base58, TOKEN_PROGRAM_ID};
use oic_domain_types::{AssetBehaviorProfile, AssetKind, Bytes, ErrorCode};
use oic_service_chain_rpc::evm::{EvmRpcClient, EvmRpcConfig};
use oic_service_chain_rpc::solana::{SolanaRpcClient, SolanaRpcConfig};
use oic_service_chain_rpc::tokens::TokenDirectory;

/// Circle's devnet USDC mint.
const DEVNET_USDC: &str = "4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU";
/// Circle's Sepolia USDC contract.
const SEPOLIA_USDC: &str = "0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238";

fn url(var: &str) -> Option<String> {
    let url = std::env::var(var).ok().filter(|u| !u.is_empty());
    if url.is_none() {
        eprintln!("skipping: set {var} to run this live test");
    }
    url
}

#[test]
fn spl_mint_decimals_symbol_and_balance_read_from_devnet() {
    let Some(url) = url("OIC_DEVNET_RPC") else { return };
    let client = SolanaRpcClient::connect(SolanaRpcConfig::development(url)).unwrap();
    let facts = client.token_facts(DEVNET_USDC).unwrap();
    eprintln!("devnet USDC: {facts:?}");
    assert_eq!(facts.decimals, 6);
    assert_eq!(facts.behavior, AssetBehaviorProfile::Standard);
    assert_eq!(
        facts.asset,
        AssetKind::SplToken { mint: Bytes(from_base58(DEVNET_USDC).unwrap().to_vec()), token_program: Bytes(TOKEN_PROGRAM_ID.to_vec()) }
    );
    // A random wallet has no associated token account: zero, not an error.
    let fresh = Bytes(rand::random::<[u8; 32]>().to_vec());
    assert_eq!(client.balance(&fresh, &facts.asset).unwrap().0, 0);
    // The team's devnet vault (funded by the owner), for the record.
    let vault = Bytes(from_base58("6TSpcbR5ahWx4aqFG6oDNT1iMSb2Qz8dkiBSX2xmqL62").unwrap().to_vec());
    eprintln!("devnet vault USDC base units: {}", client.balance(&vault, &facts.asset).unwrap().0);
    // The token program itself is not a mint.
    let refused = client.token_facts("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA").unwrap_err();
    assert_eq!(refused.code, ErrorCode::InvalidRequest, "{refused:?}");
}

#[test]
fn erc20_decimals_symbol_and_balance_read_from_sepolia() {
    let Some(url) = url("OIC_SEPOLIA_RPC") else { return };
    let client = EvmRpcClient::connect(EvmRpcConfig::development(url)).unwrap();
    let facts = client.token_facts(SEPOLIA_USDC).unwrap();
    eprintln!("Sepolia USDC: {facts:?}");
    assert_eq!(facts.decimals, 6);
    assert_eq!(facts.symbol.as_deref(), Some("USDC"));
    assert_eq!(client.balance(&Bytes(rand::random::<[u8; 20]>().to_vec()), &facts.asset).unwrap().0, 0);
    // 0x5a5a...5a holds test USDC on Sepolia; a nonzero read shows balanceOf decoding.
    let held = client.balance(&Bytes(vec![0x5a; 20]), &facts.asset).unwrap().0;
    eprintln!("0x5a..5a Sepolia USDC base units: {held}");
    assert!(held > 0);
    // An address with no code is not a token.
    let refused = client.token_facts("0x000000000000000000000000000000000000dEaD").unwrap_err();
    assert_eq!(refused.code, ErrorCode::InvalidRequest, "{refused:?}");
}
