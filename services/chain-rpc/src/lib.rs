//! # oic-service-chain-rpc
//!
//! Chain clients for live nodes, speaking each network's standard RPC.
//!
//! The development simulators stay the conformance oracle; these clients
//! implement the same traits against a real endpoint so the money loop runs
//! on an actual development network (RFC 0002, Gate B). Evidence bundles
//! follow the adapter-documented item contracts byte for byte, and movement
//! ids reuse the simulator formats so both source kinds deduplicate
//! identically.
//!
//! Signing honesty (RFC 0002 §3.1): the repository's threshold backend is
//! FROST over Ed25519, so only Solana transactions are threshold-signed
//! today. EVM transactions are signed by a single development k256 key; no
//! reviewed threshold-ECDSA backend exists here, and none is improvised.
//! State that plainly anywhere these clients are demonstrated.
//!
//! How to use it: build an [`evm::EvmRpcConfig`] or [`solana::SolanaRpcConfig`]
//! (`development(url)` for a local node), or a [`bitcoin::BitcoinRpcConfig`]
//! (`public(network)` for public signet or testnet4 over Esplora), or an
//! [`xrpl::XrplRpcConfig`] (`public(network)` for the public XRPL testnet),
//! or an [`aptos::AptosRpcConfig`] (`public(network)` for Aptos devnet;
//! call `watch` for each monitored address), or a [`sui::SuiRpcConfig`]
//! (`public(network)` for Sui devnet over GraphQL; `watch` too),
//! `connect`, enroll the client's
//! `profile()`, and pass the client to `Broadcaster::register_network` (it is
//! a `ChainClient`) and to the reconciler (it is a `BlockSource`). Node
//! failures surface as `StaleEvidence`, never as chain evidence.
//!
//! Tests: `tests/evm_anvil.rs` (anvil), `tests/evm_vault.rs` (an on-chain
//! 2-of-3 quorum vault), `tests/evm_reconciler_live.rs` and
//! `tests/solana_validator.rs` (`solana-test-validator`, FROST-signed) each
//! print a skip notice and pass when their node binary is not installed; CI
//! installs them and runs them for real. `tests/bitcoin_esplora.rs` runs its
//! offline checks by default; its live signet and testnet4 tests are
//! `#[ignore]`d because they need the public internet, as are all of
//! `tests/public_testnets.rs` (Ethereum Sepolia, Solana devnet, and the
//! mainnet refusals) and the live tests in `tests/xrpl_testnet.rs`,
//! `tests/aptos_devnet.rs` and `tests/sui_devnet.rs`. For a public EVM
//! network use [`evm::EvmRpcConfig::named`], which pins the network's
//! identity blocks and fee model; `tests/evm_l2_testnets.rs` checks the
//! Base, OP, Arbitrum, Polygon, HyperEVM and Monad testnets (`#[ignore]`d).
//!
//! Verify: `cargo test -p oic-service-chain-rpc`, then
//! `cargo test -p oic-service-chain-rpc --test bitcoin_esplora -- --ignored`
//! and `cargo test -p oic-service-chain-rpc --test evm_l2_testnets -- --ignored`.

pub mod aptos;
pub mod bitcoin;
pub mod evidence_key;
pub mod evm;
pub mod jsonrpc;
pub mod network;
pub mod solana;
pub mod sui;
pub mod tokens;
pub mod xrpl;
