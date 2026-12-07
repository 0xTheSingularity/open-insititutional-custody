//! # Super wallet user share, without a signing backend
//!
//! **Not audited; never use with real funds.** A specialist cryptography
//! review comes before any funded use.
//!
//! A super wallet key per signature scheme is `X_u = A_u + X_net + tau_u*G`
//! (see `oic_crypto_provider::user_share`). The user registers `A_u = a_u*G`
//! with a proof of knowledge of `a_u` that is bound to the root id. This
//! crate holds the parts of that registration that need no signing backend,
//! so the user's device, or a verifier outside OIC such as ETO, can link it
//! without FROST or cggmp24:
//!
//! * [`secp256k1`]: the secp256k1 user share `a_u` (EVM, and Bitcoin segwit
//!   v0 under ECDSA over sha256d) and its Schnorr proof of knowledge.
//! * [`eip191`]: the EVM wallet's `personal_sign` signature check, and the
//!   wallet share source for an EVM wallet.
//!
//! Signing with a user share stays in the backend crates
//! (`oic-crypto-provider-frost-ed25519`, `oic-crypto-provider-cggmp24-secp256k1`).

pub mod eip191;
pub mod secp256k1;
