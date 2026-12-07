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
//! (`development(url)` for a local node), `connect`, enroll the client's
//! `profile()`, and pass the client to `Broadcaster::register_network` (it is
//! a `ChainClient`) and to the reconciler (it is a `BlockSource`). Node
//! failures surface as `StaleEvidence`, never as chain evidence.
//!
//! Tests: `tests/evm_anvil.rs` (anvil), `tests/evm_vault.rs` (an on-chain
//! 2-of-3 quorum vault), `tests/evm_reconciler_live.rs` and
//! `tests/solana_validator.rs` (`solana-test-validator`, FROST-signed). Each
//! prints a skip notice and passes when its node binary is not installed;
//! CI installs them and runs them for real.

pub mod evm;
pub mod jsonrpc;
pub mod solana;
pub mod tokens;
