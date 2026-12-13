//! Identity-signed signature shares (gap 0001-15, item 4b).
//!
//! **Not audited; never use with real funds.** A FROST signature share is 32
//! bytes with no sender in it. Whoever relays shares to the aggregating
//! signer chooses the `(participant, share)` labels, so a bad share could not
//! be pinned on the validator that produced it. This module wraps each
//! validator's share in the same kind of envelope the cggmp24 backend puts
//! around its round messages (`oic_crypto_provider_cggmp24_secp256k1::wire`,
//! `seal_round` and `open_round`): the sender's Ed25519 identity key signs a
//! header naming the session, key, epoch, sender and round, plus the hash of
//! the share. A signed share that fails FROST's per-share check therefore
//! proves who sent it; a relayer cannot move a share to another label or
//! forge one.
//!
//! * A [`FrostProvider`] whose identity key is set
//!   ([`FrostProvider::set_identity_key`]) releases signed shares, and its
//!   `aggregate` accepts only signed shares from validators (it needs every
//!   other validator's key from [`FrostProvider::set_peer_identity`]).
//!   Shares without a valid signature are refused (`InvalidSignature`)
//!   without blaming anyone.
//! * A provider without an identity key releases and accepts plain shares,
//!   as before, and refuses signed ones (`InvalidRequest`) so it never names
//!   an honest signer whose share it could not read.
//! * The user party has no identity key, so its share is never signed and
//!   its label is still unproven. [`FrostUserSigner`] verifies validators'
//!   signed shares when given their keys
//!   ([`FrostUserSigner::with_validator_identities`]).

use ed25519_dalek::{Signer as _, SigningKey, VerifyingKey};
use oic_canonical_encoding::{canonical_bytes, domain_hash, from_canonical_bytes, sha256};
use oic_domain_types::*;
use serde::{Deserialize, Serialize};

/// Domain tag of the identity signature on a signature share ([`sign_share`]).
pub const SHARE_SIGNATURE_DOMAIN: &str = "OIC/FROST_SIGNED_SHARE/v1";

/// Wire round of a FROST signature share, the output of signing round 2.
pub const SHARE_ROUND: u16 = 2;

/// Upper bound on a signed share envelope; honest ones are under 200 bytes.
const MAX_SIGNED_SHARE_BYTES: usize = 1024;

/// What a validator's identity key signs for one signature share: the
/// backend, session, key and epoch, sender, round and the hash of the share.
/// Mirrors the cggmp24 `RoundHeader` for a broadcast message
/// (`to == None`, round [`SHARE_ROUND`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShareHeader<'a> {
    pub session_id: &'a SigningSessionId,
    pub key_id: &'a KeyId,
    pub key_epoch: Epoch,
    pub from: &'a ParticipantId,
}

#[derive(Serialize)]
struct ShareStatement<'a> {
    backend_id: &'static str,
    session_id: &'a SigningSessionId,
    key_id: &'a KeyId,
    key_epoch: Epoch,
    from: &'a ParticipantId,
    to: Option<&'a ParticipantId>,
    round: u16,
    message_hash: Hash32,
}

#[derive(Serialize, Deserialize)]
struct SignedShare {
    message: Bytes,
    signature: Bytes,
}

fn share_statement(header: &ShareHeader<'_>, share: &[u8]) -> OicResult<Hash32> {
    domain_hash(
        SHARE_SIGNATURE_DOMAIN,
        &ShareStatement {
            backend_id: crate::BACKEND_ID,
            session_id: header.session_id,
            key_id: header.key_id,
            key_epoch: header.key_epoch,
            from: header.from,
            to: None,
            round: SHARE_ROUND,
            message_hash: sha256(share),
        },
    )
}

/// Sign `share` (the 32-byte `ProtocolStep::Share` bytes) as `header.from`
/// and return the payload to release:
/// `CanonicalEncode({message, signature})`, where `signature` is Ed25519 over
/// `SHA256("OIC/FROST_SIGNED_SHARE/v1" || CanonicalEncode({backend_id,
/// session_id, key_id, key_epoch, from, to: null, round: 2, message_hash}))`.
///
/// The provider calls it for every share it releases once its identity key is
/// set. Tests that play a cheating validator call it to sign a corrupted
/// share with that validator's own key, as a real cheater would.
pub fn sign_share(key: &SigningKey, header: &ShareHeader<'_>, share: &[u8]) -> OicResult<Bytes> {
    let statement = share_statement(header, share)?;
    let signature = key.sign(statement.as_ref());
    Ok(Bytes(canonical_bytes(&SignedShare { message: Bytes(share.to_vec()), signature: Bytes(signature.to_bytes().to_vec()) })?))
}

fn decode(bytes: &[u8]) -> Option<SignedShare> {
    if bytes.len() > MAX_SIGNED_SHARE_BYTES {
        return None;
    }
    from_canonical_bytes::<SignedShare>(bytes).ok().filter(|s| s.signature.as_slice().len() == 64)
}

/// Whether `bytes` is a signed share envelope rather than a plain share.
pub fn is_signed_share(bytes: &[u8]) -> bool {
    decode(bytes).is_some()
}

/// Check a signed share against `sender`'s identity key and return the
/// share bytes. Refuses (`InvalidRequest`) bytes that are not an envelope
/// and (`InvalidSignature`) a signature that does not verify for exactly
/// this header. Neither case proves anything against the sender: the
/// caller must not blame a participant for it.
pub fn open_signed_share(sender: &VerifyingKey, header: &ShareHeader<'_>, bytes: &[u8]) -> OicResult<Bytes> {
    let envelope = decode(bytes).ok_or_else(|| OicError::invalid_request(format!("share of {} is not a signed share", header.from)))?;
    let statement = share_statement(header, envelope.message.as_slice())?;
    let signature = ed25519_dalek::Signature::from_slice(envelope.signature.as_slice())
        .map_err(|_| OicError::invalid_signature(format!("share of {} carries a malformed identity signature", header.from)))?;
    sender
        .verify_strict(statement.as_ref(), &signature)
        .map_err(|_| OicError::invalid_signature(format!("share labelled {} does not carry that participant's identity signature for this session", header.from)))?;
    Ok(envelope.message)
}

/// Open every signature share in `shares` for aggregation.
///
/// `identity` returns the identity key of a labelled participant, or `None`
/// for one without a key (a refusal). `unsigned` names the labels whose share
/// is plain by design (the user party). Output keeps order and labels.
/// Refuses (`ScopeMismatch`) a labelled validator with no identity key.
pub(crate) fn open_all(
    session_id: &SigningSessionId,
    key_id: &KeyId,
    key_epoch: Epoch,
    shares: &[(ParticipantId, Bytes)],
    unsigned: impl Fn(&ParticipantId) -> bool,
    identity: impl Fn(&ParticipantId) -> Option<VerifyingKey>,
) -> OicResult<Vec<(ParticipantId, Bytes)>> {
    shares
        .iter()
        .map(|(p, bytes)| {
            if unsigned(p) {
                return Ok((p.clone(), bytes.clone()));
            }
            let sender = identity(p).ok_or_else(|| OicError::scope(format!("no identity key for {p}; cannot check the origin of its share")))?;
            let header = ShareHeader { session_id, key_id, key_epoch, from: p };
            Ok((p.clone(), open_signed_share(&sender, &header, bytes.as_slice())?))
        })
        .collect()
}

/// Refuse signed shares given to a verifier that has no identity keys, so
/// it never reads an envelope as an undecodable share and blames its sender.
pub(crate) fn refuse_signed(shares: &[(ParticipantId, Bytes)]) -> OicResult<()> {
    match shares.iter().find(|(_, b)| is_signed_share(b.as_slice())) {
        Some((p, _)) => Err(OicError::invalid_request(format!(
            "the share of {p} is identity-signed, but this instance has no identity key to check it; set_identity_key and set_peer_identity first"
        ))),
        None => Ok(()),
    }
}
