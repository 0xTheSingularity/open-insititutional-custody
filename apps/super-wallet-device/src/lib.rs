//! # Super wallet device: the user side of a FROST Ed25519 super wallet
//!
//! **Not audited; never use with real funds.** It wraps
//! `oic_crypto_provider_frost_ed25519::user_share`, whose ad-hoc FROST key
//! packages wait for a specialist cryptography review.
//!
//! The browser is the user's device: it holds `a_u`, the API never does.
//! This crate is the crypto the console runs in the browser, as plain Rust
//! (tested natively) plus a `wasm32` binding (`src/browser.rs`) that only
//! passes JSON strings and byte arrays. How to use it:
//!
//! 1. Pick the root id: [`root_from_solana_wallet`] or
//!    [`root_from_address`]. For a passkey, run WebAuthn with the PRF
//!    extension and salt [`prf_salt`], then [`UserSecret::from_prf_output`].
//!    For a wallet, show [`enrollment_message`], ask for two signatures and
//!    call [`UserSecret::from_ed25519_wallet`] (a wallet that signs twice
//!    with different results is refused).
//! 2. Send [`UserSecret::register`] to `POST /v1/users` as `registration`.
//! 3. Per session listed by `GET /v1/users/{root}/sessions`:
//!    - `open`: [`inspect_open`] needs no secret and returns the statement;
//!      run one WebAuthn `get` with that statement as the challenge (and the
//!      PRF extension, so the same call also yields the share secret), then
//!      build a [`DeviceSession`] and call [`DeviceSession::open`]; post
//!      [`opened_reply`] with its round-1 message and the assertion.
//!    - `release`: post [`DeviceSession::release`].
//!    - `abort`: post [`DeviceSession::abort`].
//! 4. Lifecycle signatures ([`UserSecret::sign_backup_cancel`] and the
//!    others) take the `view` of `GET /v1/users/{root}`.
//!
//! The device's checks of an `open` step are a subset of
//! `UserSignerEndpoint::open_session`: see [`inspect_open`].
//!
//! Verify: `cargo test -p oic-super-wallet-device`
#![forbid(unsafe_code)]

pub mod wire;

#[cfg(target_arch = "wasm32")]
mod browser;

use oic_canonical_encoding::domain_hash;
use oic_crypto_provider::{
    user_key_network, user_participant_id, user_session_approval_hash, AgentCapability, AgentCapabilityChange, EscrowConsent, ExitAuthority,
    NativeNonceSlot, OneTimeStateLedger, ProtocolStep, RecoveryFactor, RootId, ShareSecret, UserParty,
};
use oic_crypto_provider_frost_ed25519::user_share::{
    share_secret_from_ed25519_wallet, solana_root_id, FrostEd25519UserSigner, SealedBackupDeal, SealedEscrowDeal, SealedUserDeal, UserKeyView,
    UserRegistration, UserShareKey,
};
use oic_domain_types::*;
use oic_policy_kernel::{asset_hash, chain_wallet_hash, destination_hash, intent_hash, key_descriptor_hash, policy_hash, vault_hash};
use rand_core::CryptoRngCore;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;
use wire::{PendingUserStep, UserReply, UserRoundMessage, UserStep};
use zeroize::Zeroizing;

fn ensure(ok: bool, err: impl FnOnce() -> OicError) -> OicResult<()> {
    if ok {
        Ok(())
    } else {
        Err(err())
    }
}

fn scope(detail: &'static str) -> impl FnOnce() -> OicError {
    move || OicError::scope(detail)
}

/// Parse a root id written as 64 lowercase hex characters (the form
/// `RootId::to_hex` and the API's `/v1/users/{root}` use).
///
/// Verify: `cargo test -p oic-super-wallet-device --test device prf_salt_and_roots_match_an_independent_derivation`
pub fn parse_root(hex: &str) -> OicResult<RootId> {
    if hex.len() != 64 || hex.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err(OicError::invalid_request("root id must be 64 lowercase hex characters"));
    }
    Hash32::from_hex(hex).map(RootId).ok_or_else(|| OicError::invalid_request("root id must be 64 lowercase hex characters"))
}

/// The WebAuthn PRF salt for `root`: pass it as `extensions.prf.eval.first`
/// when you create or use the passkey whose PRF output becomes the share
/// secret.
///
/// Verify: `cargo test -p oic-super-wallet-device --test device prf_salt_and_roots_match_an_independent_derivation`
pub fn prf_salt(root: &RootId) -> [u8; 32] {
    oic_crypto_provider::prf_salt(root)
}

/// Root id of a Solana wallet from its base58 public key. Refuses a string
/// that is not base58 of exactly 32 bytes (`InvalidRequest`).
///
/// Verify: `cargo test -p oic-super-wallet-device --test device prf_salt_and_roots_match_an_independent_derivation`
pub fn root_from_solana_wallet(public_key_b58: &str) -> OicResult<RootId> {
    solana_root_id(&solana_public_key(public_key_b58)?)
}

/// Root id from a wallet's canonical address string (for example an EVM
/// `0x…` address); refuses what `RootId::from_canonical_address` refuses.
///
/// Verify: `cargo test -p oic-super-wallet-device --test device prf_salt_and_roots_match_an_independent_derivation`
pub fn root_from_address(address: &str) -> OicResult<RootId> {
    RootId::from_canonical_address(address)
}

/// The fixed message `M(W)` the wallet signs twice for the wallet share
/// source; a passthrough of `oic_crypto_provider::enrollment_message`.
///
/// Verify: `cargo test -p oic-super-wallet-device --test device register_output_verifies_and_both_sources_give_the_derived_point`
pub fn enrollment_message(domain: &str, uri: &str, account_kind: &str, address: &str, chain_id: &str) -> OicResult<String> {
    oic_crypto_provider::enrollment_message(domain, uri, account_kind, address, chain_id)
}

fn solana_public_key(b58: &str) -> OicResult<[u8; 32]> {
    let bytes = bs58::decode(b58).into_vec().map_err(|_| OicError::invalid_request("wallet public key is not base58"))?;
    bytes.try_into().map_err(|_| OicError::invalid_request("wallet public key must be 32 bytes"))
}

/// The user's share secret and root id, from which `a_u` is derived on
/// demand. Zeroized on drop; `Debug` is redacted; nothing here returns
/// `a_u`.
///
/// Use: build it with [`UserSecret::from_prf_output`] or
/// [`UserSecret::from_ed25519_wallet`], call [`UserSecret::register`] or a
/// lifecycle signature, or hand it to [`DeviceSession::new`]. Drop it as
/// soon as you are done.
///
/// Verify: `cargo test -p oic-super-wallet-device --test device register_output_verifies_and_both_sources_give_the_derived_point`
pub struct UserSecret {
    root: RootId,
    secret: ShareSecret,
}

impl fmt::Debug for UserSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "UserSecret({}, [REDACTED])", self.root)
    }
}

impl UserSecret {
    /// Passkey source: the 32-byte PRF output the passkey returned for
    /// [`prf_salt`] of `root`.
    ///
    /// Verify: `cargo test -p oic-super-wallet-device --test device register_output_verifies_and_both_sources_give_the_derived_point`
    pub fn from_prf_output(root: RootId, output: [u8; 32]) -> UserSecret {
        UserSecret { root, secret: ShareSecret::from_prf_output(output) }
    }

    /// Wallet source for an Ed25519 (Solana) wallet: both signatures of
    /// `message` (normally [`enrollment_message`]) must verify under
    /// `wallet_b58` and be byte-identical. A hedged or threshold wallet
    /// signs twice with different results and is refused with the
    /// library's `InvalidRequest` text, which names the passkey PRF source
    /// instead. `root` is the super wallet's root id (for the first wallet,
    /// [`root_from_solana_wallet`] of the same key; a second wallet used as
    /// a backup factor keeps the user's root id).
    ///
    /// Verify: `cargo test -p oic-super-wallet-device --test device a_hedged_wallet_is_refused`
    pub fn from_ed25519_wallet(root: RootId, wallet_b58: &str, message: &[u8], first: &[u8], second: &[u8]) -> OicResult<UserSecret> {
        let key = solana_public_key(wallet_b58)?;
        Ok(UserSecret { root, secret: share_secret_from_ed25519_wallet(&key, message, first, second)? })
    }

    /// The root id this secret derives its share under.
    ///
    /// Verify: `cargo test -p oic-super-wallet-device --test device register_output_verifies_and_both_sources_give_the_derived_point`
    pub fn root_id(&self) -> RootId {
        self.root
    }

    fn key(&self) -> OicResult<UserShareKey> {
        UserShareKey::derive(&self.root, &self.secret)
    }

    fn key_for(&self, view: &UserKeyView) -> OicResult<UserShareKey> {
        ensure(view.root_id == self.root, scope("the view is for another root id than this secret"))?;
        self.key()
    }

    /// `A_u`, 32 bytes (public).
    ///
    /// Verify: `cargo test -p oic-super-wallet-device --test device register_output_verifies_and_both_sources_give_the_derived_point`
    pub fn user_point(&self) -> OicResult<[u8; 32]> {
        Ok(self.key()?.user_point())
    }

    /// `A_u` and its proof of knowledge bound to the root id: the
    /// `registration` of `POST /v1/users`.
    ///
    /// Verify: `cargo test -p oic-super-wallet-device --test device register_output_verifies_and_both_sources_give_the_derived_point`
    pub fn register<R: CryptoRngCore + ?Sized>(&self, rng: &mut R) -> OicResult<UserRegistration> {
        self.key()?.register(&self.root, rng)
    }

    /// Sign an agent capability for `grant_agent_capability`. Refuses a view
    /// for another root id (`ScopeMismatch`).
    ///
    /// Verify: `cargo test -p oic-super-wallet-device --test device lifecycle_signatures_reach_the_validators`
    pub fn sign_agent_capability<R: CryptoRngCore + ?Sized>(&self, view: &UserKeyView, capability: &AgentCapability, rng: &mut R) -> OicResult<Bytes> {
        self.key_for(view)?.sign_agent_capability(&view.root_id, capability, rng)
    }

    /// The primary's cancellation of a pending backup recovery
    /// (`UserShareKey::sign_backup_cancel`).
    ///
    /// Verify: `cargo test -p oic-super-wallet-device --test device lifecycle_signatures_reach_the_validators`
    pub fn sign_backup_cancel<R: CryptoRngCore + ?Sized>(&self, view: &UserKeyView, rng: &mut R) -> OicResult<Bytes> {
        self.key_for(view)?.sign_backup_cancel(view, rng)
    }

    /// The user's cancellation of a pending escrow recovery
    /// (`UserShareKey::sign_escrow_cancel`).
    ///
    /// Verify: `cargo test -p oic-super-wallet-device --test device lifecycle_signatures_reach_the_validators`
    pub fn sign_escrow_cancel<R: CryptoRngCore + ?Sized>(&self, view: &UserKeyView, rng: &mut R) -> OicResult<Bytes> {
        self.key_for(view)?.sign_escrow_cancel(view, rng)
    }

    /// The user's withdrawal of company escrow consent
    /// (`UserShareKey::sign_escrow_withdrawal`).
    ///
    /// Verify: `cargo test -p oic-super-wallet-device --test device lifecycle_signatures_reach_the_validators`
    pub fn sign_escrow_withdrawal<R: CryptoRngCore + ?Sized>(&self, view: &UserKeyView, rng: &mut R) -> OicResult<Bytes> {
        self.key_for(view)?.sign_escrow_withdrawal(view, rng)
    }

    /// The current share's binding of a new approval passkey
    /// (`UserShareKey::sign_approval_passkey`), the `signature` of
    /// `POST /v1/users/{root}/passkeys` that replaces the registered passkey
    /// after a rotation or recovery. Not audited; never use with real funds.
    ///
    /// Verify: `cargo test -p oic-super-wallet-device --test device lifecycle_signatures_reach_the_validators`
    pub fn sign_approval_passkey<R: CryptoRngCore + ?Sized>(&self, view: &UserKeyView, passkey_sec1: &[u8], rng: &mut R) -> OicResult<Bytes> {
        self.key_for(view)?.sign_approval_passkey(view, passkey_sec1, rng)
    }

    /// Lower or revoke the agent capability with the backup factor (`self`
    /// is the backup secret; `UserShareKey::sign_agent_change`).
    ///
    /// Verify: `cargo test -p oic-super-wallet-device --test device lifecycle_signatures_reach_the_validators`
    pub fn sign_agent_change<R: CryptoRngCore + ?Sized>(&self, view: &UserKeyView, change: &AgentCapabilityChange, rng: &mut R) -> OicResult<Bytes> {
        self.key_for(view)?.sign_agent_change(view, change, rng)
    }

    /// Cancel the primary rotation `view` shows as pending (`self` is the
    /// current share, the one the rotation would retire;
    /// `UserShareKey::sign_rotation_cancel`). Send it to
    /// `POST /v1/users/{root}/rotations/cancel`. Refuses a view with no
    /// pending rotation (`NotFound`). Not audited; never use with real funds.
    ///
    /// Verify: `cargo test -p oic-super-wallet-device --test device held_rotation_is_cancelled_and_the_holder_requests_escrow`
    pub fn sign_rotation_cancel<R: CryptoRngCore + ?Sized>(&self, view: &UserKeyView, rng: &mut R) -> OicResult<Bytes> {
        self.key_for(view)?.sign_rotation_cancel(view, rng)
    }

    /// The company escrow holder's recovery request for the next attempt
    /// (`self` is the escrow secret, with the user's root id;
    /// `UserShareKey::sign_escrow_request`). Send it to
    /// `POST /v1/users/{root}/escrow/requests`; the user can cancel during
    /// the delay. Not audited; never use with real funds.
    ///
    /// Verify: `cargo test -p oic-super-wallet-device --test device held_rotation_is_cancelled_and_the_holder_requests_escrow`
    pub fn sign_escrow_request<R: CryptoRngCore + ?Sized>(&self, view: &UserKeyView, rng: &mut R) -> OicResult<Bytes> {
        self.key_for(view)?.sign_escrow_request(view, rng)
    }

    /// Backup recovery step 1 (`self` is the backup secret;
    /// `UserShareKey::sign_backup_request`).
    ///
    /// Verify: `cargo test -p oic-super-wallet-device --test device lifecycle_signatures_reach_the_validators`
    pub fn sign_backup_request<R: CryptoRngCore + ?Sized>(&self, view: &UserKeyView, rng: &mut R) -> OicResult<Bytes> {
        self.key_for(view)?.sign_backup_request(view, rng)
    }

    /// Backup recovery step 2, after the backup delay: the mask that
    /// unseals the pre-dealt shares (`self` is the backup secret;
    /// `UserShareKey::backup_unseal_mask`). Send it to every validator over
    /// an encrypted channel.
    ///
    /// Verify: `cargo test -p oic-super-wallet-device --test device lifecycle_signatures_reach_the_validators`
    pub fn backup_unseal_mask(&self, view: &UserKeyView) -> OicResult<Zeroizing<[u8; 32]>> {
        self.key_for(view)?.backup_unseal_mask(view)
    }

    /// Rotate from this secret to `new` (same root id), keeping the
    /// address: `UserShareKey::rotation_deal` sealed to `identities` (the
    /// `validator_identities` of `GET /v1/users/{root}`), the `deal` of
    /// `POST /v1/users/{root}/rotations`. Refuses `new` under another root
    /// id (`ScopeMismatch`) and what `rotation_deal` and `seal` refuse.
    ///
    /// Verify: `cargo test -p oic-super-wallet-device --test device sealed_deals_open_at_the_validators`
    pub fn rotation<R: CryptoRngCore + ?Sized>(
        &self,
        new: &UserSecret,
        view: &UserKeyView,
        identities: &BTreeMap<ParticipantId, [u8; 32]>,
        rng: &mut R,
    ) -> OicResult<SealedUserDeal> {
        ensure(new.root == self.root, scope("the new secret is for another root id"))?;
        self.key_for(view)?.rotation_deal(&new.key()?, view, rng)?.seal(identities, rng)
    }

    /// Opt-in network delegation (validators can then sign without the
    /// user; it cannot be undone except by moving funds):
    /// `UserShareKey::network_delegation_deal` sealed to `identities`, the
    /// `deal` of `POST /v1/users/{root}/network-delegation`.
    ///
    /// Verify: `cargo test -p oic-super-wallet-device --test device sealed_deals_open_at_the_validators`
    pub fn network_delegation<R: CryptoRngCore + ?Sized>(
        &self,
        view: &UserKeyView,
        identities: &BTreeMap<ParticipantId, [u8; 32]>,
        rng: &mut R,
    ) -> OicResult<SealedUserDeal> {
        self.key_for(view)?.network_delegation_deal(view, rng)?.seal(identities, rng)
    }

    /// Backup factor enrollment, before `POST /v1/users` (its `backup`):
    /// `UserShareKey::backup_deal` from this secret to `backup` (the second
    /// wallet's or second passkey's secret under the same root id), sealed
    /// to `identities`. `committee`, `threshold` and `identities` come from
    /// `GET /v1/user-networks/{network_key_id}`. Refuses `backup` under
    /// another root id (`ScopeMismatch`) and what `backup_deal` and `seal`
    /// refuse.
    ///
    /// Verify: `cargo test -p oic-super-wallet-device --test device sealed_deals_open_at_the_validators`
    #[allow(clippy::too_many_arguments)]
    pub fn backup_deal<R: CryptoRngCore + ?Sized>(
        &self,
        backup: &UserSecret,
        factor: RecoveryFactor,
        exit: &ExitAuthority,
        committee: &[ParticipantId],
        threshold: u16,
        identities: &BTreeMap<ParticipantId, [u8; 32]>,
        rng: &mut R,
    ) -> OicResult<SealedBackupDeal> {
        ensure(backup.root == self.root, scope("the backup secret is for another root id"))?;
        self.key()?.backup_deal(&backup.key()?, factor, exit, &self.root, committee, threshold, rng)?.seal(identities, rng)
    }

    /// Company escrow opt-in, before `POST /v1/users` (its `escrow`):
    /// `UserShareKey::escrow_deal` sealed to `identities`. `escrow` is the
    /// escrow holder's secret under the same root id (the holder keeps it
    /// and later derives the same key to request a recovery). Refuses
    /// `escrow` under another root id (`ScopeMismatch`) and what
    /// `escrow_deal` and `seal` refuse.
    ///
    /// Verify: `cargo test -p oic-super-wallet-device --test device sealed_deals_open_at_the_validators`
    pub fn escrow_deal<R: CryptoRngCore + ?Sized>(
        &self,
        escrow: &UserSecret,
        consent: &EscrowConsent,
        committee: &[ParticipantId],
        threshold: u16,
        identities: &BTreeMap<ParticipantId, [u8; 32]>,
        rng: &mut R,
    ) -> OicResult<SealedEscrowDeal> {
        ensure(escrow.root == self.root, scope("the escrow secret is for another root id"))?;
        self.key()?.escrow_deal(&escrow.key()?, &self.root, consent, committee, threshold, rng)?.seal(identities, rng)
    }
}

/// Read the `validator_identities` map of `GET /v1/users/{root}` or
/// `GET /v1/user-networks/{id}` (hex `Bytes`) into 32-byte keys. Refuses a
/// key that is not 32 bytes (`InvalidRequest`).
///
/// Verify: `cargo test -p oic-super-wallet-device --test device sealed_deals_open_at_the_validators`
pub fn identity_keys(identities: &BTreeMap<ParticipantId, Bytes>) -> OicResult<BTreeMap<ParticipantId, [u8; 32]>> {
    identities
        .iter()
        .map(|(p, k)| {
            let key: [u8; 32] = k.as_slice().try_into().map_err(|_| OicError::invalid_request(format!("identity key of {p} is not 32 bytes")))?;
            Ok((p.clone(), key))
        })
        .collect()
}

/// What [`inspect_open`] derived from an `open` step: show the user the
/// operation and use `statement` as the WebAuthn challenge.
///
/// Verify: `cargo test -p oic-super-wallet-device --test device device_signs_with_two_of_three_validators_under_x_u`
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenCheck {
    /// The signer session.
    pub session_id: SigningSessionId,
    /// `user_session_approval_hash` of the session, recomputed by the
    /// device; equal to the step's `statement`.
    pub statement: Hash32,
    /// `SHA256("OIC/AUTHORIZATION/v2" || CanonicalEncode(body))`.
    pub envelope_body_hash: Hash32,
    /// User key, replay slot and operation, derived by the device.
    pub party: UserParty,
    /// The single payload the user co-signs.
    pub payload: NativeSigningPayload,
    /// The validators that co-sign, in envelope order.
    pub validators: Vec<ParticipantId>,
}

/// Check an `open` step against the user's `view` without the secret, and
/// return the statement to approve.
///
/// What it checks: the step names the envelope's session; the envelope and
/// key descriptor are this user's key (`X_u` from the view) on the view's
/// network key and epoch, with matching `public_key_hash` and
/// `key_descriptor_hash`; the wallet is at `X_u`, active, and every
/// material (wallet, asset, vault, intent, destination, policy) hashes to
/// the envelope's commitment; the candidate matches the envelope; the
/// reserved receipt names this body and session; the issuance deadline has
/// not passed at the step's `now`; the participant set holds the user
/// party once plus at least `t` distinct committee validators; exactly one
/// `Ed25519Pure` payload is for this key and it is one of the candidate's;
/// one native replay slot on the wallet's network; and the step's
/// `statement` equals the recomputed `user_session_approval_hash`.
///
/// What it does not check, unlike `UserSignerEndpoint::open_session`: the
/// admin signatures, material enrollment, approval grants, chain profile,
/// evidence and receipt signatures, and the chain adapter's decoding of the
/// native bytes. Those need trust roots and `oic-signer`, which the
/// browser does not have (`oic-signer` does not build for `wasm32`); the
/// validators run them.
///
/// Verify: `cargo test -p oic-super-wallet-device --test device a_tampered_open_step_is_refused`
pub fn inspect_open(view: &UserKeyView, pending: &PendingUserStep) -> OicResult<OpenCheck> {
    let UserStep::Open { envelope, materials, now, statement } = &pending.step else {
        return Err(OicError::invalid_request("the step is not an open step"));
    };
    let body = &envelope.body;
    let session = &body.signer_session_id;
    ensure(pending.session_id == *session, scope("the pending step's session id differs from the envelope's"))?;
    let user = view.user_key_id();
    let participant = user_participant_id(&view.root_id);
    let key = &materials.key;
    let address = view.address_public_key();

    // The envelope is for this user's key on the view's network key.
    ensure(body.key_id == user.key_id() && key.key_id == body.key_id, scope("the envelope is not for this user's key"))?;
    ensure(body.key_epoch == view.key_epoch && key.key_epoch == view.key_epoch, scope("the envelope is for another key epoch"))?;
    ensure(user_key_network(key).as_ref() == Some(&view.network_key_id), scope("the key descriptor names another network key"))?;
    ensure(key.scheme == SchemeId::Ed25519Pure && key.public_key == address, scope("the key descriptor's public key is not X_u"))?;
    ensure(body.public_key_hash == domain_hash(domains::PUBLIC_KEY, &address)?, scope("public_key_hash is not X_u's"))?;
    ensure(body.key_descriptor_hash == key_descriptor_hash(key)?, scope("the key descriptor does not hash to key_descriptor_hash"))?;
    ensure(
        key.institution_id == body.institution_id && key.environment_id == body.environment_id,
        scope("the key belongs to another institution or environment"),
    )?;

    // Every material hashes to what the envelope commits to.
    let w = &materials.wallet;
    ensure(chain_wallet_hash(w)? == body.wallet_hash, scope("the wallet does not hash to wallet_hash"))?;
    ensure(
        w.chain_wallet_id == body.chain_wallet_id
            && w.vault_id == body.vault_id
            && w.key_id == body.key_id
            && w.key_epoch == body.key_epoch
            && w.chain_profile_id == body.chain_profile_id
            && w.active,
        scope("the wallet does not match the envelope or is inactive"),
    )?;
    ensure(w.address == view.address_key, scope("the wallet address is not X_u"))?;
    ensure(asset_hash(&materials.asset)? == body.asset_hash, scope("the asset does not hash to asset_hash"))?;
    let v = &materials.vault;
    ensure(vault_hash(v)? == body.vault_hash && v.vault_id == body.vault_id && v.policy_id == body.policy_id, scope("the vault does not match the envelope"))?;
    let it = &materials.intent;
    ensure(intent_hash(it)? == body.intent_hash, scope("the intent does not hash to intent_hash"))?;
    ensure(
        it.intent_id == body.intent_id && it.vault_id == body.vault_id && it.chain_wallet_id == body.chain_wallet_id,
        scope("the intent does not match the envelope"),
    )?;
    ensure(destination_hash(&materials.destination)? == body.destination_hash, scope("the destination does not hash to destination_hash"))?;
    ensure(policy_hash(&materials.policy)? == body.policy_hash, scope("the policy does not hash to policy_hash"))?;
    let c = &materials.candidate;
    ensure(
        c.candidate_id == body.candidate_id
            && c.candidate_revision == body.candidate_revision
            && c.intent_id == body.intent_id
            && c.operation_family_id == body.operation_family_id
            && c.adapter_id == body.adapter_id
            && c.native_unsigned_bytes == body.native_unsigned_bytes
            && c.evidence_bundle_hash == body.evidence_bundle_hash,
        scope("the candidate does not match the envelope"),
    )?;

    // The reserved receipt binds this body and session (validators check its signature).
    let envelope_body_hash = domain_hash(domains::AUTHORIZATION, body)?;
    let r = &envelope.authorization_state_receipt.body;
    ensure(
        r.kind == ReceiptKind::Reserved
            && r.envelope_body_hash == envelope_body_hash
            && r.signer_session_id == *session
            && r.candidate_id == body.candidate_id
            && r.candidate_revision == body.candidate_revision,
        scope("the reserved receipt is not for this envelope and session"),
    )?;
    ensure(body.issuance_deadline >= *now, || OicError::policy_denied("issuance deadline has passed"))?;

    // The user party once, plus at least t distinct committee validators.
    let distinct: BTreeSet<&ParticipantId> = body.participant_set.iter().collect();
    ensure(distinct.len() == body.participant_set.len(), scope("the participant set contains duplicates"))?;
    ensure(distinct.contains(&participant), scope("the participant set lacks the user party"))?;
    let validators: Vec<ParticipantId> = body.participant_set.iter().filter(|p| **p != participant).cloned().collect();
    ensure(validators.iter().all(|p| view.committee.contains(p)), scope("the participant set includes a non-member of the committee"))?;
    ensure(validators.len() >= usize::from(view.threshold), scope("fewer validators than the network threshold"))?;

    // Exactly one payload for this key, taken from the candidate.
    let payload = match body.native_signing_payloads.iter().filter(|p| p.required_key_id == body.key_id).collect::<Vec<_>>().as_slice() {
        [one] => (*one).clone(),
        _ => return Err(OicError::unsupported("the user co-signs exactly one payload per session")),
    };
    ensure(payload.scheme_id == SchemeId::Ed25519Pure, scope("the payload is not Ed25519Pure"))?;
    ensure(c.signing_payloads.contains(&payload), scope("the payload is not one of the candidate's"))?;

    // The party and the statement the API asks the passkey to approve.
    let slot = NativeNonceSlot::from_resources(&body.resource_reservations)?;
    ensure(slot.network == w.network_id, scope("the replay slot is on another network than the wallet"))?;
    let party = UserParty::new(user, slot, body.operation_family_id.clone());
    let computed = user_session_approval_hash(session, &view.network_key_id, &party, payload.message_or_digest.as_slice(), &validators);
    ensure(computed == *statement, scope("the step's statement is not this session's approval statement"))?;
    Ok(OpenCheck { session_id: session.clone(), statement: computed, envelope_body_hash, party, payload, validators })
}

/// What [`DeviceSession::open`] returns: post [`opened_reply`] of `round1`
/// with the passkey assertion over `statement`.
///
/// Verify: `cargo test -p oic-super-wallet-device --test device device_signs_with_two_of_three_validators_under_x_u`
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Opened {
    /// The user's round-1 message (public commitments; the nonces stay in
    /// the session).
    pub round1: UserRoundMessage,
    /// The WebAuthn challenge.
    pub statement: Hash32,
}

/// The reply to an `open` step: the round-1 message and the passkey
/// assertion, encoded with `oic_webauthn::encode_assertion`. Refuses
/// fields over the WebAuthn crate's limits (`InvalidRequest`).
///
/// Verify: `cargo test -p oic-super-wallet-device --test device device_signs_with_two_of_three_validators_under_x_u`
pub fn opened_reply(round1: UserRoundMessage, assertion: oic_webauthn::Assertion<'_>) -> OicResult<UserReply> {
    let encoded = oic_webauthn::encode_assertion(assertion).map_err(|e| OicError::invalid_request(format!("passkey assertion: {e}")))?;
    Ok(UserReply::Opened { round1, assertion: Some(Bytes(encoded)) })
}

/// The user side of signing sessions on the device: the user's FROST
/// signer (holding `a_u` and each session's nonces, which are never
/// serialized), a one-time ledger, and the envelope body hash of every
/// session it opened.
///
/// Use: build it with [`DeviceSession::new`] right before
/// [`DeviceSession::open`] (for a passkey-PRF user, from the PRF output the
/// same WebAuthn call returned), keep it until that session's `release` or
/// `abort`, and give every session of one user the same ledger, so the
/// device never co-signs two operations at one replay slot.
///
/// Verify: `cargo test -p oic-super-wallet-device --test device device_signs_with_two_of_three_validators_under_x_u`
pub struct DeviceSession {
    signer: FrostEd25519UserSigner,
    ledger: Arc<dyn OneTimeStateLedger>,
    opened: BTreeMap<SigningSessionId, Hash32>,
}

impl fmt::Debug for DeviceSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DeviceSession({}, [REDACTED], {} open)", self.signer.participant(), self.opened.len())
    }
}

impl DeviceSession {
    /// Refuses a view for another root id or one whose `user_point` is not
    /// this secret's `A_u` (`ScopeMismatch`).
    ///
    /// Verify: `cargo test -p oic-super-wallet-device --test device device_signs_with_two_of_three_validators_under_x_u`
    pub fn new(secret: &UserSecret, view: UserKeyView, ledger: Arc<dyn OneTimeStateLedger>, rng: Box<dyn CryptoRngCore + Send>) -> OicResult<DeviceSession> {
        let key = secret.key_for(&view)?;
        Ok(DeviceSession { signer: FrostEd25519UserSigner::new(key, view, rng)?, ledger, opened: BTreeMap::new() })
    }

    /// Answer an `open` step: [`inspect_open`], then start the user side
    /// and return the round-1 message and the statement. Refuses what
    /// `inspect_open` refuses and a session this device already opened
    /// (`Conflict`).
    ///
    /// Verify: `cargo test -p oic-super-wallet-device --test device device_signs_with_two_of_three_validators_under_x_u`
    pub fn open(&mut self, pending: &PendingUserStep) -> OicResult<Opened> {
        let check = inspect_open(self.signer.view(), pending)?;
        if self.opened.contains_key(&check.session_id) {
            return Err(OicError::new(ErrorCode::Conflict, format!("session {} was already opened", check.session_id)));
        }
        let message = self.signer.start_approved_session(
            &check.session_id,
            &check.payload,
            &check.validators,
            &check.party.nonce_slot,
            &check.party.operation,
            None,
        )?;
        self.opened.insert(check.session_id, check.envelope_body_hash);
        Ok(Opened { round1: (&message).into(), statement: check.statement })
    }

    /// Answer a `release` step: check the release receipt names the body
    /// and session this device opened and is unexpired at the step's
    /// `now`, feed the validators' round-1 messages and then the signing
    /// package, claim the replay slot in the ledger, and return
    /// [`UserReply::Released`] with the share. On any refusal the session's
    /// nonces are wiped. Refuses a session this device did not open
    /// (`NotFound`) and a step without a signing package last
    /// (`InvalidRequest`).
    ///
    /// Verify: `cargo test -p oic-super-wallet-device --test device device_signs_with_two_of_three_validators_under_x_u`
    pub fn release(&mut self, pending: &PendingUserStep) -> OicResult<UserReply> {
        let UserStep::Release { messages, release_receipt, now } = &pending.step else {
            return Err(OicError::invalid_request("the step is not a release step"));
        };
        let session = &pending.session_id;
        let body_hash = *self.opened.get(session).ok_or_else(|| OicError::new(ErrorCode::NotFound, format!("this device did not open session {session}")))?;
        let result = (|| {
            let r = &release_receipt.body;
            ensure(
                r.kind == ReceiptKind::Release && r.signer_session_id == *session && r.envelope_body_hash == body_hash && *now < r.expires_at,
                scope("the release receipt is not for this session's envelope or has expired"),
            )?;
            let mut share = None;
            for m in messages {
                ensure(m.session_id == *session && share.is_none(), scope("a release message is for another session or follows the signing package"))?;
                match self.signer.advance(session, &m.clone().into(), self.ledger.as_ref())? {
                    ProtocolStep::Waiting => {}
                    ProtocolStep::Share(s) => share = Some(s),
                    ProtocolStep::Aborted(reason) => return Err(OicError::new(ErrorCode::SessionRejected, reason)),
                    _ => return Err(OicError::internal("unexpected step from the user signer")),
                }
            }
            share.ok_or_else(|| OicError::invalid_request("the release step carries no signing package"))
        })();
        self.opened.remove(session);
        match result {
            Ok(share) => Ok(UserReply::Released { share }),
            Err(e) => {
                let _ = self.signer.abort(session);
                Err(e)
            }
        }
    }

    /// Answer an `abort` step for `session`: wipe its nonces (if this device
    /// opened it) and return [`UserReply::Aborted`]. Never fails.
    ///
    /// Verify: `cargo test -p oic-super-wallet-device --test device device_signs_with_two_of_three_validators_under_x_u`
    pub fn abort(&mut self, session: &SigningSessionId) -> UserReply {
        self.opened.remove(session);
        let _ = self.signer.abort(session);
        UserReply::Aborted
    }
}
