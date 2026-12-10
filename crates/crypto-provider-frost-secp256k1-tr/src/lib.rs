//! # oic-crypto-provider-frost-secp256k1-tr
//!
//! [`FrostTaprootProvider`]: one participant's instance of FROST(secp256k1,
//! SHA-256) t-of-n threshold signing with BIP340 Schnorr signatures, over the
//! pinned `frost-secp256k1-tr` 2.2.0 crate, implementing [`CryptoProvider`]
//! for Bitcoin Taproot (P2TR key-path spends).
//!
//! **Not audited; never use with real funds.** The threshold BIP340 path,
//! the BIP341 tweak of ad-hoc user packages and this crate's composition
//! have had no specialist cryptography review; Naman's review comes before
//! any funded use. Mainnet stays refused by configuration.
//!
//! ## What it does
//!
//! * **Separate network key.** Generate a dedicated key with [`run_dkg`] (or
//!   `dkg_part1..3`) under its own `KeyId`. BIP340 advises against using one
//!   key for two signature schemes, so never reuse the ECDSA (cggmp24) or
//!   Ed25519 network key here; the backend id, share format and curve id
//!   all differ, so a share or user derivation from another backend does
//!   not load.
//! * **Taproot output key.** The DKG applies BIP341's unspendable
//!   script-path tweak (`frost-secp256k1-tr`'s `post_dkg`), so the group key
//!   is a Taproot output key. [`KeyDescriptor::public_key`] holds its 32-byte
//!   x-only form; the P2TR script is `OP_1 <key>`.
//! * **Signatures** are 64-byte BIP340 signatures over the payload message
//!   (for Taproot, the 32-byte BIP341 sighash). `aggregate` and
//!   [`CryptoProvider::verify_result`] check them with `k256`'s BIP340
//!   verifier, independently of frost.
//! * **Identifiable abort, message binding and one-time state** work as in
//!   `oic-crypto-provider-frost-ed25519`: the same code runs here.
//!
//! ## Super wallet user share (BIP340)
//!
//! [`user_share`] gives each user `X_u = A_u + X_net + tau_u*G` on the BIP340
//! network key, registration with a BIP340 Schnorr proof of knowledge of
//! `a_u`, user + any `t` validators signing on ad-hoc key packages,
//! rotation, committee resharing, escrow and backup recovery, exactly as
//! for Ed25519. Two BIP340 differences:
//!
//! * **Even Y.** `X_u` is a full point. Its x coordinate is the BIP341
//!   internal key; signing first moves the ad-hoc packages to the even-Y
//!   point (negating every share if needed), as BIP340 requires.
//! * **Key-path tweak.** Each session tweaks the ad-hoc packages by
//!   `t = hash_TapTweak(x(X_u))` (no script tree), so the signature verifies
//!   under the output key `Q = even(X_u) + t*G`.
//!   [`user_share::UserKeyView::address_public_key`] returns `x(Q)`, and
//!   [`user_share::p2tr_script`] the P2TR script. Rotation and resharing
//!   keep `X_u`, so `Q` and the address stay byte-identical.
//!
//! ## How to use it
//!
//! 1. One [`FrostTaprootProvider::new`] per validator with a 32-byte sealing
//!    key; [`run_dkg`] (or `dkg_part1..3`) for the network key; each
//!    validator calls `set_identity_key` and `set_peer_identity` for its
//!    peers (identity keys stay Ed25519; they only attest commitments).
//! 2. The user derives `UserShareKey::derive(&root_id, &secret)` and sends
//!    `key.register(&root_id, rng)` to every validator's `register_user`.
//! 3. The user builds [`user_share::FrostTaprootUserSigner`] from the key and
//!    the view; each payload runs `start_user_signing_session` on `t`
//!    validators and `start_session` on the user, round-1 messages to every
//!    party, [`build_signing_package`] from
//!    [`user_share::user_round1_commitments`], one share each, `aggregate`.
//! 4. Hand the BIP340 signature to `oic-adapter-bitcoin`'s
//!    `assemble_signed_transaction` for a P2TR wallet.
//!
//! `tests/taproot.rs` runs each step against Bitcoin consensus script
//! verification (`ac01_*`, `ac04_ac28_*`, `ac05_*`, `ac06_ac26_*`, `ac07_*`).
//!
//! ## Source layout
//!
//! The provider code is shared with the FROST(Ed25519) backend: it lives in
//! `crates/crypto-provider-frost/src` and is compiled here against
//! [`suite`]'s secp256k1 items. [`FrostTaprootProvider`] and
//! [`user_share::FrostTaprootUserSigner`] name this crate's instances.
//!
//! Verify: `cargo test --locked -p oic-crypto-provider-frost-secp256k1-tr`

pub mod suite;
include!("../../crypto-provider-frost/src/core.rs");

/// This crate's provider: [`FrostProvider`] over FROST(secp256k1, BIP340/Taproot).
pub type FrostTaprootProvider = FrostProvider;
