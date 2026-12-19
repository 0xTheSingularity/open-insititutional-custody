//! # Super wallet user share: scheme-independent pieces
//!
//! **Not audited; never use with real funds.** A specialist cryptography
//! review by Naman, the named reviewer, comes before any funded use.
//!
//! A super wallet key per signature scheme is `X_u = A_u + X_net + tau_u*G`:
//! the user holds `a_u` (`A_u = a_u*G`), the validators share `x_net` t-of-n,
//! and `tau_u` is a public tweak. Validators alone cannot sign for `X_u`, and
//! neither can the user alone. This module holds what every backend
//! (FROST Ed25519 today, threshold ECDSA later) shares:
//!
//! * [`RootId`]: `SHA-256("SW/root/v1" || canonical_address(W))`, the
//!   identity of a super wallet. It never changes, even when the user rotates
//!   from wallet `W` to another wallet.
//! * [`UserKeyId`]: the per-user key id (root id plus scheme), with its
//!   [`KeyId`] string form `sw-user-key/<scheme>/<root hex>`.
//! * [`UserParty`]: the non-validator party passed to
//!   [`crate::CryptoProvider::start_user_signing_session`], carrying the
//!   user's participant id, its [`UserKeyId`], the [`NativeNonceSlot`]
//!   `(chain, account, nonce)` the payload spends, and the operation
//!   ([`OperationFamilyId`]) it belongs to. One operation signs at one nonce
//!   only; a fee bump re-signs the same operation at the same nonce.
//! * [`ShareSecret`]: the secret `s` the user's share is derived from, from a
//!   deterministic wallet signature asked for twice
//!   ([`ShareSecret::from_wallet_signatures`]) or from a WebAuthn PRF output
//!   evaluated with [`prf_salt`] ([`ShareSecret::from_prf_output`]).
//! * [`enrollment_message`]: the fixed EIP-4361-style message `M(W)` the
//!   wallet signs.
//! * [`user_session_approval_hash`]: the 32-byte statement a passkey signs to
//!   approve one user-side signing session.
//! * [`check_recovery_factor`]: refuses recovery factors that would let the
//!   validator quorum rebuild `a_u`, accepts a user-held backup factor
//!   (second wallet or passkey PRF), and accepts a company escrow only with
//!   the user's [`EscrowConsent`] given at enrollment. [`RECOVER_CONTEXT`]
//!   and [`BACKUP_MASK_TAG`] name the backup recovery's proof and seal, and
//!   [`ExitAuthority`] orders the primary (`W`) before the backup with a
//!   strictly longer backup delay.
//! * [`KeyHolder`]: the wallet record of who can co-sign, sign alone,
//!   rotate, delegate, cancel a recovery, recover, restrict an agent or
//!   withdraw escrow (the CMC rule).
//! * [`AgentCapability`]: the cap under which an agent may hold `a_u`, and
//!   [`AgentCapabilityChange`]: lowering or revoking it with a factor the
//!   agent does not hold.
//!
//! Scheme-specific steps (hashing to the curve's scalar field, the
//! registration proof, ad-hoc signing packages) live in each backend crate,
//! for example `oic_crypto_provider_frost_ed25519::user_share`.
//!
//! ## Example
//!
//! ```
//! use oic_crypto_provider::*;
//! use oic_domain_types::*;
//!
//! let root = RootId::from_canonical_address("7EcDhSYGxXyscszYEp35KHN8vvw3svAuLKTzXwCFLtV").unwrap();
//! let key = UserKeyId::new(root, SchemeId::Ed25519Pure);
//! assert_eq!(UserKeyId::parse(&key.key_id()).unwrap(), key);
//! let slot = NativeNonceSlot { network: NetworkId::unchecked("solana-devnet"), account: "7EcD...".into(), nonce: 7 };
//! let party = UserParty::new(key, slot, OperationFamilyId::unchecked("op-1"));
//! assert!(is_user_participant(&party.participant));
//! // Wallet signatures must repeat exactly, or the source is refused.
//! assert!(ShareSecret::from_wallet_signatures(b"sig", b"sig").is_ok());
//! assert!(ShareSecret::from_wallet_signatures(b"sig", b"other").is_err());
//! ```

use oic_domain_types::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;
use zeroize::Zeroizing;

/// Domain tag of [`RootId`].
pub const ROOT_TAG: &str = "SW/root/v1";
/// Domain tag of the user share derivation `a_u = H_c(tag || c || root_id || s)`.
pub const SHARE_TAG: &str = "SW/share/v1";
/// Domain tag of the public tweak `tau_u = H_c(tag || c || root_id)`.
pub const TWEAK_TAG: &str = "SW/tweak/v1";
/// Domain tag of the WebAuthn PRF salt ([`prf_salt`]).
pub const PRF_TAG: &str = "SW/prf/v1";
/// Context of the registration proof of knowledge of `a_u`.
pub const REGISTER_CONTEXT: &str = "SW/register/v1";
/// Context of the statements that enroll a backup factor (the backup's proof
/// of knowledge and the user's authorization of the sealed backup deal).
pub const BACKUP_CONTEXT: &str = "SW/backup/v1";
/// Context of the fresh proof of knowledge by the backup factor that
/// activates a backup recovery.
pub const RECOVER_CONTEXT: &str = "SW/recover/v1";
/// Domain tag of the mask that seals a backup deal:
/// `m_b = H_c(tag || c || root_id || a_backup)`. Only the backup factor can
/// recompute it.
pub const BACKUP_MASK_TAG: &str = "SW/backup-mask/v1";
/// Domain tag of [`AgentCapabilityChange::statement`].
pub const AGENT_CAPABILITY_CHANGE_TAG: &str = "SW/agent-capability-change/v1";
/// Version line carried in the enrollment message `M(W)`.
pub const ENROLL_VERSION: &str = "SW/enroll/v1";
/// Fixed `Issued At` of `M(W)`. The message must be byte-identical on every
/// enrollment and recovery, so it carries no clock value.
pub const ENROLL_ISSUED_AT: &str = "2026-01-01T00:00:00Z";
/// Domain tag of [`user_session_approval_hash`].
pub const APPROVAL_TAG: &str = "SW/approve/v1";
/// Domain tag of [`NativeNonceSlot::slot_id`].
pub const NONCE_SLOT_TAG: &str = "SW/nonce-slot/v1";
/// Domain tag of [`AgentCapability::statement`].
pub const AGENT_CAPABILITY_TAG: &str = "SW/agent-capability/v1";
/// Prefix of every user participant id. Validator ceremonies refuse it, so a
/// user party can never be enrolled in (or repaired into) a network key.
pub const USER_PARTICIPANT_PREFIX: &str = "sw-user:";
/// Prefix of the [`KeyId`] form of a [`UserKeyId`].
pub const USER_KEY_PREFIX: &str = "sw-user-key/";

/// Concatenate `u32be(len(field)) || field` for every field, so distinct
/// field lists never encode to the same bytes. Every super wallet hash and
/// signed statement uses this encoding.
///
/// ```
/// assert_eq!(oic_crypto_provider::length_prefixed(&[b"ab", b""]), vec![0, 0, 0, 2, b'a', b'b', 0, 0, 0, 0]);
/// ```
pub fn length_prefixed(fields: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::with_capacity(fields.iter().map(|f| f.len() + 4).sum());
    for f in fields {
        // Every caller passes bounded fields (ids, hashes, points, signatures).
        out.extend_from_slice(&(f.len() as u32).to_be_bytes());
        out.extend_from_slice(f);
    }
    out
}

fn sha256(bytes: &[u8]) -> Hash32 {
    Hash32(Sha256::digest(bytes).into())
}

/// Identity of one super wallet: `SHA-256("SW/root/v1" || canonical_address)`
/// (plain concatenation, no length prefix).
///
/// Use: compute it once at enrollment from the wallet `W`'s canonical address
/// (Solana: base58 of the 32-byte public key; EVM: lowercase `0x` hex). The
/// root id stays the same after a rotation to another wallet, so addresses do
/// not change. ENS names never feed it.
///
/// [`RootId::from_canonical_address`] refuses an empty address, one longer
/// than [`MAX_ID_LEN`] bytes, or one with characters outside printable ASCII.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RootId(pub Hash32);

impl RootId {
    /// Derive the root id from `W`'s canonical address. See the type docs.
    pub fn from_canonical_address(address: &str) -> OicResult<RootId> {
        if address.is_empty() || address.len() > MAX_ID_LEN || !address.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(OicError::invalid_request("canonical wallet address must be 1..=128 printable ASCII characters"));
        }
        let mut buf = ROOT_TAG.as_bytes().to_vec();
        buf.extend_from_slice(address.as_bytes());
        Ok(RootId(sha256(&buf)))
    }

    /// The 32 root id bytes.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0 .0
    }

    /// Lowercase hex of the root id.
    pub fn to_hex(&self) -> String {
        self.0.to_hex()
    }
}

impl fmt::Debug for RootId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RootId({})", self.to_hex())
    }
}

impl fmt::Display for RootId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

fn scheme_tag(scheme: SchemeId) -> &'static str {
    match scheme {
        SchemeId::EcdsaSecp256k1Keccak256Prehashed => "ecdsa_secp256k1_keccak256_prehashed",
        SchemeId::Ed25519Pure => "ed25519_pure",
        SchemeId::WebAuthnEs256 => "web_authn_es256",
        SchemeId::SchnorrBip340 => "schnorr_bip340",
        SchemeId::EcdsaSecp256k1Sha256dPrehashed => "ecdsa_secp256k1_sha256d_prehashed",
        SchemeId::EcdsaSecp256k1Sha256Prehashed => "ecdsa_secp256k1_sha256_prehashed",
    }
}

/// Per-user key id: one user share per (root id, scheme). Each scheme has
/// its own network key and its own user share.
///
/// Use: [`UserKeyId::key_id`] is the [`KeyId`] a [`NativeSigningPayload`]
/// for this user must name in `required_key_id`;
/// [`UserKeyId::parse`] reverses it and refuses any other string with
/// [`ErrorCode::InvalidRequest`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct UserKeyId {
    /// The super wallet's root id.
    pub root_id: RootId,
    /// The signature scheme of this user share.
    pub scheme: SchemeId,
}

impl UserKeyId {
    /// The user key for `scheme` under `root_id`.
    pub fn new(root_id: RootId, scheme: SchemeId) -> Self {
        UserKeyId { root_id, scheme }
    }

    /// `sw-user-key/<scheme snake_case>/<root id hex>` (at most 112 bytes).
    pub fn key_id(&self) -> KeyId {
        KeyId::unchecked(format!("{USER_KEY_PREFIX}{}/{}", scheme_tag(self.scheme), self.root_id.to_hex()))
    }

    /// Parse the form produced by [`UserKeyId::key_id`].
    pub fn parse(key_id: &KeyId) -> OicResult<UserKeyId> {
        let bad = || OicError::invalid_request(format!("{key_id} is not a user key id"));
        let rest = key_id.as_str().strip_prefix(USER_KEY_PREFIX).ok_or_else(bad)?;
        let (tag, hex) = rest.split_once('/').ok_or_else(bad)?;
        let scheme = [
            SchemeId::EcdsaSecp256k1Keccak256Prehashed,
            SchemeId::Ed25519Pure,
            SchemeId::WebAuthnEs256,
            SchemeId::SchnorrBip340,
            SchemeId::EcdsaSecp256k1Sha256dPrehashed,
            SchemeId::EcdsaSecp256k1Sha256Prehashed,
        ]
        .into_iter()
        .find(|s| scheme_tag(*s) == tag)
        .ok_or_else(bad)?;
        if hex.len() != 64 || hex.bytes().any(|b| b.is_ascii_uppercase()) {
            return Err(bad());
        }
        let root = Hash32::from_hex(hex).ok_or_else(bad)?;
        Ok(UserKeyId { root_id: RootId(root), scheme })
    }
}

/// The native replay slot a payload spends: `(chain, account, nonce)`.
///
/// Use: every user-party signing session names one slot and one operation.
/// The user side and each validator claim the pair in their own ledger with
/// [`crate::OneTimeStateLedger::claim_native_nonce`] before releasing a
/// share. The same operation at the same slot is accepted again (a retry,
/// or a fee bump with new transaction bytes); a different operation at a
/// claimed slot, and a claimed operation at any other slot, are refused.
/// `account` is the chain's native account string (Solana: base58 fee payer
/// or durable-nonce account).
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct NativeNonceSlot {
    /// Chain the payload is for.
    pub network: NetworkId,
    /// Native account string whose nonce is spent.
    pub account: String,
    /// Nonce (or sequence) value spent.
    pub nonce: u64,
}

impl NativeNonceSlot {
    /// Ledger key of the slot: hex `SHA-256(lp(tag) || lp(network) || lp(account) || u64be(nonce))`.
    pub fn slot_id(&self) -> String {
        let mut buf = length_prefixed(&[NONCE_SLOT_TAG.as_bytes(), self.network.as_str().as_bytes(), self.account.as_bytes()]);
        buf.extend_from_slice(&self.nonce.to_be_bytes());
        sha256(&buf).to_hex()
    }

    /// The replay slot a verified transaction spends, read from the
    /// adapter's resource claims (`VerifiedOperation::claims.resources`).
    ///
    /// Use: a signer calls this on the resources its own pinned adapter
    /// derived from the native bytes, never on values a coordinator supplies,
    /// and passes the result as [`UserParty::nonce_slot`]. The claims must
    /// hold exactly one resource; none or several is
    /// [`ErrorCode::UnsupportedCapability`], because a user session binds one
    /// operation to one slot. The mapping is injective per resource kind:
    ///
    /// | Resource | `account` | `nonce` |
    /// |---|---|---|
    /// | `EvmNonce` | `0x` + hex sender | nonce |
    /// | `SolanaBlockhash` | base58 fee payer `@` base58 blockhash | 0 |
    /// | `SolanaDurableNonce` | base58 nonce account `/` base58 nonce value | 0 |
    /// | `XrplSequence`, `AptosSequence`, `CosmosSequence` | hex account | sequence |
    /// | `SuiObject` | hex object id | version |
    /// | `BitcoinUtxo` | hex txid | vout |
    ///
    /// A Solana transaction in recent-blockhash mode has no nonce, so its
    /// slot is the `(fee payer, blockhash)` pair: a fee bump with the same
    /// blockhash is the same slot; the same operation with a new blockhash
    /// is a second slot and is refused by the ledger, and so is a different
    /// operation with the same fee payer and blockhash.
    ///
    /// ```
    /// use oic_crypto_provider::NativeNonceSlot;
    /// use oic_domain_types::*;
    /// let slot = NativeNonceSlot::from_resources(&[NativeResource::EvmNonce {
    ///     network_id: NetworkId::unchecked("evm-1"),
    ///     sender: Bytes(vec![0xab; 20]),
    ///     nonce: 9,
    /// }])
    /// .unwrap();
    /// assert_eq!((slot.account.as_str(), slot.nonce), ("0xabababababababababababababababababababab", 9));
    /// assert!(NativeNonceSlot::from_resources(&[]).is_err());
    /// ```
    pub fn from_resources(resources: &[NativeResource]) -> OicResult<NativeNonceSlot> {
        let [resource] = resources else {
            return Err(OicError::unsupported(format!(
                "a user-share session spends exactly one native replay slot; the transaction claims {} resources",
                resources.len()
            )));
        };
        let b58 = |b: &Bytes| bs58::encode(b.as_slice()).into_string();
        let (network, account, nonce) = match resource {
            NativeResource::EvmNonce { network_id, sender, nonce } => (network_id, format!("0x{}", sender.to_hex()), *nonce),
            NativeResource::SolanaBlockhash { network_id, fee_payer, blockhash } => (network_id, format!("{}@{}", b58(fee_payer), b58(blockhash)), 0),
            NativeResource::SolanaDurableNonce { network_id, nonce_account, nonce_value } => {
                (network_id, format!("{}/{}", b58(nonce_account), b58(nonce_value)), 0)
            }
            NativeResource::XrplSequence { network_id, account, sequence } => (network_id, account.to_hex(), u64::from(*sequence)),
            NativeResource::AptosSequence { network_id, sender, sequence } => (network_id, sender.to_hex(), *sequence),
            NativeResource::CosmosSequence { network_id, account, sequence } => (network_id, account.to_hex(), *sequence),
            NativeResource::SuiObject { network_id, object_id, version } => (network_id, object_id.to_hex(), *version),
            NativeResource::BitcoinUtxo { network_id, txid, vout } => (network_id, txid.to_hex(), u64::from(*vout)),
        };
        Ok(NativeNonceSlot { network: network.clone(), account, nonce })
    }
}

/// A Release 0 nonce claim: one native replay slot (network, executor
/// account, native nonce) bound to one operation **and** the exact
/// candidate bytes, in one durable decision (O02.08,
/// 0xTheSingularity/uvm#2344).
///
/// Use: a validator executor claims it with
/// [`crate::OneTimeStateLedger::claim_bound_nonce`] after it checked the
/// finalized reservation and before its first share. The identical claim
/// again is a no-op (a retry). Another operation at the slot, the operation
/// at another slot, or another `candidate_digest` at the same slot and
/// operation (a fee bump included) is refused. The generic
/// [`crate::OneTimeStateLedger::claim_native_nonce`] keeps its fee-bump
/// semantics outside this profile.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoundNonceClaim {
    /// Native replay slot the candidate spends; `account` is the executor.
    pub slot: NativeNonceSlot,
    /// Stable operation the candidate carries out.
    pub operation: OperationFamilyId,
    /// Digest of the verified candidate bytes.
    pub candidate_digest: Hash32,
}

/// A [`BoundNonceClaim`] as a ledger holds it, with the signature the
/// session completed with, once one was recorded.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoundNonceRecord {
    pub claim: BoundNonceClaim,
    /// Set by [`crate::OneTimeStateLedger::record_bound_signature`].
    pub signature: Option<SignatureBytes>,
}

/// Prefix of a user key descriptor's `recovery_profile`; the network key id
/// follows it (see [`user_key_descriptor`]).
pub const USER_KEY_PROFILE_PREFIX: &str = "sw-user-share/v1;network-key=";

/// The [`KeyDescriptor`] of a user's super wallet key under the network key
/// `network`: the descriptor a chain wallet, an envelope and a material
/// enrollment name for this user.
///
/// Use: a signer builds it with the address key its backend returns from
/// [`crate::CryptoProvider::user_address_key`] (for example
/// `oic_signer::Signer::load_user_key`), and the administrative quorum
/// enrolls its `key_descriptor_hash` like any other key. Fields: `key_id` is
/// [`UserKeyId::key_id`]; `public_key` is `X_u`; `recovery_profile` is
/// [`USER_KEY_PROFILE_PREFIX`] followed by the network key id, so the
/// enrollment commits to the network key; everything else (epoch, backend,
/// participants, threshold, institution, environment, networks) is the
/// network key's, because the same validators co-sign. Refuses
/// (`ScopeMismatch`) a user scheme or address key scheme other than the
/// network key's scheme.
pub fn user_key_descriptor(network: &KeyDescriptor, user: &UserKeyId, address_key: PublicKey) -> OicResult<KeyDescriptor> {
    if user.scheme != network.scheme || address_key.scheme != network.scheme {
        return Err(OicError::scope("user key scheme differs from the network key scheme"));
    }
    Ok(KeyDescriptor {
        key_id: user.key_id(),
        key_epoch: network.key_epoch,
        scheme: network.scheme,
        public_key: address_key,
        backend_id: network.backend_id.clone(),
        backend_commit: network.backend_commit.clone(),
        participants: network.participants.clone(),
        threshold: network.threshold,
        institution_id: network.institution_id.clone(),
        environment_id: network.environment_id.clone(),
        networks: network.networks.clone(),
        recovery_profile: format!("{USER_KEY_PROFILE_PREFIX}{}", network.key_id),
    })
}

/// The network key id a user key descriptor names, or `None` when
/// `descriptor` is not one ([`user_key_descriptor`] builds them).
///
/// Use: a node that finds a user key in an envelope looks up the roster
/// committee of the returned network key, because that committee co-signs.
pub fn user_key_network(descriptor: &KeyDescriptor) -> Option<KeyId> {
    UserKeyId::parse(&descriptor.key_id).ok()?;
    KeyId::new(descriptor.recovery_profile.strip_prefix(USER_KEY_PROFILE_PREFIX)?)
}

/// The participant id of the user party for `root_id`: `sw-user:<root hex>`.
pub fn user_participant_id(root_id: &RootId) -> ParticipantId {
    ParticipantId::unchecked(format!("{USER_PARTICIPANT_PREFIX}{}", root_id.to_hex()))
}

/// Whether `participant` is a user party id ([`USER_PARTICIPANT_PREFIX`]).
/// Backends refuse such ids in validator key ceremonies.
pub fn is_user_participant(participant: &ParticipantId) -> bool {
    participant.as_str().starts_with(USER_PARTICIPANT_PREFIX)
}

/// The non-validator user party of a signing session.
///
/// Use: build it with [`UserParty::new`] and pass it to
/// [`crate::CryptoProvider::start_user_signing_session`]. Include
/// `participant` in the session's participant list for a co-signed session;
/// leave it out only when the user opted in to network delegation.
/// `operation` names the operation the payload carries out; every candidate
/// of one operation (the original and its fee bumps) uses the same id.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserParty {
    /// Always [`user_participant_id`] of `key.root_id`.
    pub participant: ParticipantId,
    /// User key being signed for.
    pub key: UserKeyId,
    /// Native replay slot the payload spends.
    pub nonce_slot: NativeNonceSlot,
    /// Operation the payload carries out.
    pub operation: OperationFamilyId,
}

impl UserParty {
    /// The user party for `key`, carrying out `operation` at `nonce_slot`.
    pub fn new(key: UserKeyId, nonce_slot: NativeNonceSlot, operation: OperationFamilyId) -> Self {
        UserParty { participant: user_participant_id(&key.root_id), key, nonce_slot, operation }
    }
}

/// The secret `s` a user share is derived from. Zeroized on drop; `Debug`
/// is redacted.
///
/// Use one source per user, chosen at enrollment:
/// * Wallet signature: ask the wallet to sign [`enrollment_message`] twice and
///   call [`ShareSecret::from_wallet_signatures`]. It refuses
///   ([`ErrorCode::InvalidRequest`]) when the two signatures differ (threshold
///   or hedged wallets) or are empty; the error names the sources to offer
///   such a wallet instead (passkey PRF, or delegation to an agent). The caller verifies both signatures
///   against `W` first (for Ed25519 wallets,
///   `oic_crypto_provider_frost_ed25519::user_share::share_secret_from_ed25519_wallet`
///   does both).
/// * Passkey: evaluate the WebAuthn PRF extension with [`prf_salt`] on the
///   Singularity wallet domain and call [`ShareSecret::from_prf_output`].
pub struct ShareSecret(Zeroizing<Vec<u8>>);

impl ShareSecret {
    /// Wallet source: both signatures of `M(W)` must be byte-identical.
    pub fn from_wallet_signatures(first: &[u8], second: &[u8]) -> OicResult<ShareSecret> {
        if first.is_empty() {
            return Err(OicError::invalid_request("wallet signature is empty"));
        }
        if first != second {
            return Err(OicError::invalid_request(
                "the wallet signed M(W) twice with different results (threshold or hedged signer); this share source is refused. \
                 Offer instead: a passkey PRF source (ShareSecret::from_prf_output with prf_salt), or delegation \
                 (an agent holds the share under an AgentCapability)",
            ));
        }
        Ok(ShareSecret(Zeroizing::new(first.to_vec())))
    }

    /// Passkey source: the 32-byte PRF output for salt [`prf_salt`].
    pub fn from_prf_output(output: [u8; 32]) -> ShareSecret {
        let out = ShareSecret(Zeroizing::new(output.to_vec()));
        let mut output = output;
        zeroize::Zeroize::zeroize(&mut output);
        out
    }

    /// The secret bytes, for the backend's share derivation only.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for ShareSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ShareSecret([REDACTED])")
    }
}

/// WebAuthn PRF salt for the passkey share source: `SHA-256("SW/prf/v1" || root_id)`.
pub fn prf_salt(root_id: &RootId) -> [u8; 32] {
    let mut buf = PRF_TAG.as_bytes().to_vec();
    buf.extend_from_slice(root_id.as_bytes());
    sha256(&buf).0
}

/// The enrollment message `M(W)` in EIP-4361 (Sign-In with Ethereum) form.
///
/// Use: show it to the wallet `W` with a personal-message signature request,
/// twice, and pass both signatures to [`ShareSecret::from_wallet_signatures`].
/// `account_kind` is `"Ethereum"` or `"Solana"`; `chain_id` is the chain's
/// id string. The nonce is the first 16 hex characters of the root id and
/// `Issued At` is [`ENROLL_ISSUED_AT`], so the message is identical every
/// time. Refuses (`InvalidRequest`) fields containing line breaks, an
/// unknown `account_kind`, or an address [`RootId`] refuses.
pub fn enrollment_message(domain: &str, uri: &str, account_kind: &str, address: &str, chain_id: &str) -> OicResult<String> {
    if [domain, uri, chain_id].iter().any(|f| f.is_empty() || f.contains(['\n', '\r'])) {
        return Err(OicError::invalid_request("enrollment message fields must be non-empty single lines"));
    }
    if account_kind != "Ethereum" && account_kind != "Solana" {
        return Err(OicError::invalid_request("account_kind must be Ethereum or Solana"));
    }
    let root = RootId::from_canonical_address(address)?;
    Ok(format!(
        "{domain} wants you to sign in with your {account_kind} account:\n{address}\n\n\
         Singularity super wallet share ({ENROLL_VERSION}). WARNING: sign this message only on {domain}; \
         anyone who gets this signature gets half of your wallet key.\n\n\
         URI: {uri}\nVersion: 1\nChain ID: {chain_id}\nNonce: {}\nIssued At: {ENROLL_ISSUED_AT}",
        &root.to_hex()[..16]
    ))
}

/// The 32-byte statement a user approves for one signing session (for
/// example as the WebAuthn challenge of a passkey assertion):
/// `SHA-256(lp("SW/approve/v1") || lp(session) || lp(network key) ||
/// lp(user key id) || lp(user participant) || lp(slot id) || lp(operation) ||
/// lp(SHA-256(message)) || lp(validator ids sorted, joined by ","))`.
///
/// Use: the user side computes it before releasing its share and checks the
/// approval against it; see `FrostEd25519UserSigner::start_session` and the
/// test `passkey_assertion_approves_the_user_side_session`.
pub fn user_session_approval_hash(
    session_id: &SigningSessionId,
    network_key_id: &KeyId,
    user: &UserParty,
    message: &[u8],
    validators: &[ParticipantId],
) -> Hash32 {
    let mut sorted: Vec<&str> = validators.iter().map(|v| v.as_str()).collect();
    sorted.sort_unstable();
    sorted.dedup();
    let joined = sorted.join(",");
    let message_hash = sha256(message);
    let user_key = user.key.key_id();
    sha256(&length_prefixed(&[
        APPROVAL_TAG.as_bytes(),
        session_id.as_str().as_bytes(),
        network_key_id.as_str().as_bytes(),
        user_key.as_str().as_bytes(),
        user.participant.as_str().as_bytes(),
        user.nonce_slot.slot_id().as_bytes(),
        user.operation.as_str().as_bytes(),
        &message_hash.0,
        joined.as_bytes(),
    ]))
}

/// A backup factor offered at enrollment for later recovery.
///
/// Recovery moves the user position to a share `a_backup` derived from the
/// backup factor (with [`ShareSecret`] and the backend's share derivation,
/// under the same root id). The client pre-deals `a_u - a_backup`, sealed
/// with a mask only the backup factor can recompute, at enrollment (FROST
/// Ed25519: `UserShareKey::backup_deal`), so a backup must be a factor the
/// validators do not hold and cannot rebuild. Check every offered factor
/// with [`check_recovery_factor`]; only [`RecoveryFactor::SecondWallet`] and
/// [`RecoveryFactor::PasskeyPrf`] can be enrolled as a backup.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryFactor {
    /// A second wallet's deterministic signature of its own `M(W2)`.
    SecondWallet,
    /// A passkey PRF output on the Singularity wallet domain.
    PasskeyPrf,
    /// A backup encrypted so the validator quorum can decrypt it.
    QuorumDecryptable,
    /// Rebuilding the user share with FROST share repair from the validators.
    FrostRepair,
    /// An escrow held by the company that runs the validators. Only with the
    /// user's [`EscrowConsent`] at enrollment.
    CompanyEscrow,
}

impl RecoveryFactor {
    /// The snake_case name (`"second_wallet"`, `"passkey_prf"`, ...), the
    /// same as its serde form. Signed statements bind it, so a backup
    /// enrolled as one factor kind cannot be shown as another.
    pub fn as_str(&self) -> &'static str {
        match self {
            RecoveryFactor::SecondWallet => "second_wallet",
            RecoveryFactor::PasskeyPrf => "passkey_prf",
            RecoveryFactor::QuorumDecryptable => "quorum_decryptable",
            RecoveryFactor::FrostRepair => "frost_repair",
            RecoveryFactor::CompanyEscrow => "company_escrow",
        }
    }
}

/// Exit authority order on a user-share record (owner ruling from ETO): the
/// wallet `W`'s key (the current user share) is primary, and the backup
/// factor enrolled at enrollment is secondary.
///
/// * The primary moves the user position (a rotation signed with the
///   current share) at once when `primary_delay_seconds` is 0, or after that
///   short delay.
/// * The backup moves it only after `backup_delay_seconds`, which must be
///   strictly greater than `primary_delay_seconds`, and the primary can
///   cancel a pending backup recovery during that delay.
///
/// Use: pass it to the backend's backup enrollment (FROST Ed25519:
/// `UserShareKey::backup_deal`); the user's enrollment signature covers it,
/// and the wallet record shows it. [`ExitAuthority::default`] gives the
/// owner-delegated defaults, 24 h and 7 days. [`ExitAuthority::check`]
/// refuses a backup delay that is not strictly longer. Users who enrolled
/// no backup have no exit authority record, and their rotations apply at
/// once.
///
/// ```
/// use oic_crypto_provider::ExitAuthority;
/// assert!(ExitAuthority { primary_delay_seconds: 0, backup_delay_seconds: 7 * 86_400 }.check().is_ok());
/// assert!(ExitAuthority { primary_delay_seconds: 3_600, backup_delay_seconds: 3_600 }.check().is_err());
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExitAuthority {
    pub primary_delay_seconds: u64,
    pub backup_delay_seconds: u64,
}

/// Owner-delegated default primary (`W`) exit delay: 24 hours.
pub const DEFAULT_PRIMARY_EXIT_DELAY_SECONDS: u64 = 86_400;
/// Owner-delegated default backup claimant delay: 7 days.
pub const DEFAULT_BACKUP_EXIT_DELAY_SECONDS: u64 = 7 * 86_400;

impl Default for ExitAuthority {
    /// The owner-delegated defaults: [`DEFAULT_PRIMARY_EXIT_DELAY_SECONDS`]
    /// (24 h) for `W` and [`DEFAULT_BACKUP_EXIT_DELAY_SECONDS`] (7 days) for
    /// the backup.
    fn default() -> Self {
        ExitAuthority { primary_delay_seconds: DEFAULT_PRIMARY_EXIT_DELAY_SECONDS, backup_delay_seconds: DEFAULT_BACKUP_EXIT_DELAY_SECONDS }
    }
}

impl ExitAuthority {
    /// Refuse (`InvalidRequest`) a backup delay that is not strictly
    /// greater than the primary delay.
    pub fn check(&self) -> OicResult<()> {
        if self.backup_delay_seconds <= self.primary_delay_seconds {
            return Err(OicError::invalid_request(format!(
                "the backup delay ({} s) must be strictly longer than the primary delay ({} s)",
                self.backup_delay_seconds, self.primary_delay_seconds
            )));
        }
        Ok(())
    }
}

/// Smallest delay between a company escrow recovery request and its
/// completion, during which the user can cancel: 24 hours.
pub const MIN_ESCROW_DELAY_SECONDS: u64 = 86_400;

/// A user's opt-in to company escrow recovery, given at enrollment only.
///
/// With it, the escrow holder plus the validator quorum can move the user's
/// key to the escrow share after `delay_seconds`, unless the user cancels
/// first. The holder is listed as a [`KeyHolder`] with
/// [`KeyPower::Recover`] in the wallet record. Without it, the company plus
/// the quorum can never rebuild `a_u`. `holder` names the escrow holder (1 to
/// 128 printable ASCII characters, spaces allowed); `delay_seconds` is at
/// least [`MIN_ESCROW_DELAY_SECONDS`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EscrowConsent {
    /// Escrow holder's name.
    pub holder: String,
    /// Delay before an escrow recovery completes; at least
    /// [`MIN_ESCROW_DELAY_SECONDS`].
    pub delay_seconds: u64,
}

impl EscrowConsent {
    /// Refuse an empty or oversized holder name, control characters, or a
    /// delay below [`MIN_ESCROW_DELAY_SECONDS`] (`InvalidRequest`).
    pub fn check(&self) -> OicResult<()> {
        if self.holder.is_empty() || self.holder.len() > MAX_ID_LEN || !self.holder.bytes().all(|b| b == b' ' || b.is_ascii_graphic()) {
            return Err(OicError::invalid_request("escrow holder must be 1..=128 printable ASCII characters"));
        }
        if self.delay_seconds < MIN_ESCROW_DELAY_SECONDS {
            return Err(OicError::invalid_request(format!("escrow recovery delay must be at least {MIN_ESCROW_DELAY_SECONDS} seconds")));
        }
        Ok(())
    }
}

/// Check a recovery factor offered at enrollment.
///
/// * [`RecoveryFactor::SecondWallet`] and [`RecoveryFactor::PasskeyPrf`]:
///   `Ok`. They are user-held.
/// * [`RecoveryFactor::QuorumDecryptable`] and [`RecoveryFactor::FrostRepair`]:
///   always [`ErrorCode::PolicyDenied`], because they let the validators
///   rebuild `a_u` and sign alone.
/// * [`RecoveryFactor::CompanyEscrow`]: `Ok` only with `escrow` set to the
///   user's checked [`EscrowConsent`]; without consent
///   [`ErrorCode::PolicyDenied`] (the company plus the quorum must never
///   rebuild `a_u` for a user who did not opt in), and a bad consent
///   `InvalidRequest`.
pub fn check_recovery_factor(factor: RecoveryFactor, escrow: Option<&EscrowConsent>) -> OicResult<()> {
    match factor {
        RecoveryFactor::SecondWallet | RecoveryFactor::PasskeyPrf => Ok(()),
        RecoveryFactor::QuorumDecryptable => {
            Err(OicError::policy_denied("a quorum-decryptable backup lets the validators rebuild the user share and sign alone"))
        }
        RecoveryFactor::FrostRepair => {
            Err(OicError::policy_denied("FROST repair of the user share lets the validators rebuild it and sign alone"))
        }
        RecoveryFactor::CompanyEscrow => match escrow {
            Some(consent) => consent.check(),
            None => Err(OicError::policy_denied(
                "company escrow needs the user's opt-in at enrollment; without it the company plus the quorum can never rebuild the user share",
            )),
        },
    }
}

/// What one key holder can do with a super wallet key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyPower {
    /// Signs together with the other co-signing holders.
    CoSign,
    /// Signs without the user (network delegation).
    SignAlone,
    /// Rotates the user share to another wallet, keeping the address.
    Rotate,
    /// Grants agent or network delegation.
    Delegate,
    /// Cancels a pending escrow recovery during its delay.
    CancelRecovery,
    /// Takes over the user share position: the escrow holder after its
    /// delay, or the user's backup factor with a fresh proof.
    Recover,
    /// Lowers or revokes an agent capability. Held by the backup factor,
    /// which the agent does not hold.
    RestrictAgent,
    /// Withdraws the company escrow consent given at enrollment.
    WithdrawEscrow,
}

/// One entry of the wallet record of who holds which power (the CMC rule:
/// record who can sign, delegate, rotate and recover). Backends return the
/// full list with each user key view.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyHolder {
    /// Who holds the powers: the user participant id, the validator quorum, or an escrow holder.
    pub holder: String,
    /// Powers this holder has.
    pub powers: Vec<KeyPower>,
}

/// The cap under which an agent (the user's server or a TEE) holds `a_u`.
///
/// Use: the user signs [`AgentCapability::statement`] with its share and
/// registers it with every validator (FROST Ed25519:
/// `FrostEd25519Provider::grant_agent_capability`). From then on validators
/// co-sign for that user only on `networks`, and at most `max_sessions`
/// times. Network delegation (the share secret-shared to the validators) is a
/// separate, opt-in step. The agent holds the share, so the share cannot
/// replace or widen the capability; to lower or revoke it, sign an
/// [`AgentCapabilityChange`] with the backup factor enrolled at enrollment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentCapability {
    /// Networks the agent may co-sign for.
    pub networks: Vec<NetworkId>,
    /// Most signing sessions validators accept under this capability.
    pub max_sessions: u32,
}

impl AgentCapability {
    /// Bytes the user signs: `lp(tag) || lp(root) || lp(u32be(max_sessions)) || lp(network)...`.
    pub fn statement(&self, root_id: &RootId) -> Vec<u8> {
        let max = self.max_sessions.to_be_bytes();
        let mut fields: Vec<&[u8]> = vec![AGENT_CAPABILITY_TAG.as_bytes(), root_id.as_bytes(), &max];
        fields.extend(self.networks.iter().map(|n| n.as_str().as_bytes()));
        length_prefixed(&fields)
    }

    /// Whether the capability covers `network`.
    pub fn allows(&self, network: &NetworkId) -> bool {
        self.networks.contains(network)
    }

    /// Check that `lower` is a strict narrowing of this capability: every
    /// network of `lower` is one of these networks, `lower.max_sessions` is
    /// at most this one, and the two differ (as sets of networks plus the
    /// session cap). Refuses with [`ErrorCode::PolicyDenied`] when `lower`
    /// would widen anything (a new network or more sessions) and with
    /// [`ErrorCode::InvalidRequest`] when it changes nothing. Zero sessions
    /// or no networks are allowed; they stop the agent like a revocation.
    ///
    /// ```
    /// use oic_crypto_provider::*;
    /// use oic_domain_types::*;
    /// let dev = NetworkId::unchecked("solana-devnet");
    /// let cap = AgentCapability { networks: vec![dev.clone()], max_sessions: 5 };
    /// assert!(cap.check_lowering(&AgentCapability { networks: vec![dev.clone()], max_sessions: 2 }).is_ok());
    /// assert!(cap.check_lowering(&AgentCapability { networks: vec![dev], max_sessions: 6 }).is_err());
    /// ```
    pub fn check_lowering(&self, lower: &AgentCapability) -> OicResult<()> {
        use std::collections::BTreeSet;
        let current: BTreeSet<&NetworkId> = self.networks.iter().collect();
        let proposed: BTreeSet<&NetworkId> = lower.networks.iter().collect();
        if !proposed.is_subset(&current) || lower.max_sessions > self.max_sessions {
            return Err(OicError::policy_denied("an agent capability can only be lowered: no new networks and no more sessions"));
        }
        if proposed == current && lower.max_sessions == self.max_sessions {
            return Err(OicError::invalid_request("the new agent capability is the same as the current one"));
        }
        Ok(())
    }
}

/// A change to an agent capability that only a factor the agent does not
/// hold can sign (FROST Ed25519: the enrolled backup factor, with
/// `UserShareKey::sign_agent_change` and
/// `FrostEd25519Provider::change_agent_capability`). The agent holds the
/// user share, so the share itself never authorizes these.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentCapabilityChange {
    /// Replace the capability with a strict narrowing of it
    /// ([`AgentCapability::check_lowering`]).
    Lower(AgentCapability),
    /// Stop the agent: validators refuse every session of the current user
    /// share (and of any share it rotates to) until a backup recovery moves
    /// the user position to the backup factor.
    Revoke,
}

impl AgentCapabilityChange {
    /// Bytes the backup factor signs:
    /// `lp(tag) || lp(root) || lp(backup_point) || lp(current.statement(root)) || lp("lower" | "revoke") || lp(new.statement(root) | "")`.
    ///
    /// Binding `current` makes each signature good for one change only:
    /// once a change applies, the current capability differs, so the same
    /// signature no longer verifies. `backup_point` is the backup factor's
    /// public point in the backend's encoding.
    ///
    /// ```
    /// use oic_crypto_provider::*;
    /// use oic_domain_types::*;
    /// let root = RootId::from_canonical_address("7EcDhSYGxXyscszYEp35KHN8vvw3svAuLKTzXwCFLtV").unwrap();
    /// let cap = AgentCapability { networks: vec![NetworkId::unchecked("solana-devnet")], max_sessions: 5 };
    /// let lower = AgentCapabilityChange::Lower(AgentCapability { max_sessions: 1, ..cap.clone() });
    /// assert_ne!(lower.statement(&root, &[1; 32], &cap), AgentCapabilityChange::Revoke.statement(&root, &[1; 32], &cap));
    /// ```
    pub fn statement(&self, root_id: &RootId, backup_point: &[u8], current: &AgentCapability) -> Vec<u8> {
        let current = current.statement(root_id);
        let (kind, new) = match self {
            AgentCapabilityChange::Lower(new) => ("lower", new.statement(root_id)),
            AgentCapabilityChange::Revoke => ("revoke", Vec::new()),
        };
        length_prefixed(&[AGENT_CAPABILITY_CHANGE_TAG.as_bytes(), root_id.as_bytes(), backup_point, &current, kind.as_bytes(), &new])
    }
}
