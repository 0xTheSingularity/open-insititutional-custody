//! Wire contract of the cggmp24 backend: round numbers, payload encoding,
//! and execution-id derivation.
//!
//! Use these helpers when you move cggmp24 messages between participants
//! (the coordinator driver does) or when you write a second implementation
//! that must interoperate. Every function here works on public data only.
//!
//! * A signing [`PeerMessage`](oic_crypto_provider::PeerMessage) carries one
//!   serialized [`SigningMsg`] in `payload`; its `round` must equal
//!   [`signing_round`] of that message, and its `to` must be `Some` exactly
//!   when [`is_p2p_round`] is true. The provider refuses any mismatch.
//! * Payloads are `serde_json` encodings of the cggmp24 message types, at
//!   most [`MAX_PAYLOAD_BYTES`]; [`decode`] refuses larger input before
//!   parsing it.
//! * [`signing_execution_id`] and [`ceremony_execution_id`] give the
//!   cggmp24 `ExecutionId` bytes. Every participant derives them from the
//!   session or ceremony it already verified, so no participant accepts an
//!   execution id from the network.
//! * Every signing payload, and every partial signature a signer returns as
//!   its share, is a signed round message: [`seal_round`] wraps the cggmp24
//!   message with the sender's Ed25519 identity signature over a
//!   [`RoundHeader`], and [`open_round`] checks it. A transcript of these
//!   payloads proves who sent each message, which is what lets
//!   [`crate::attribution`] name a culprit that cannot deny it.

use ed25519_dalek::{Signer as _, SigningKey, VerifyingKey};
use oic_canonical_encoding::{canonical_bytes, domain_hash, from_canonical_bytes, sha256};
use oic_crypto_provider::{KeygenCeremony, PeerMessage};
use oic_domain_types::*;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

/// The cggmp24 ciphersuite this backend runs: secp256k1 with SHA-256.
pub type Suite = cggmp24::suite::Secp256k1;
/// Security level of [`Suite`]: 1536-bit safe primes, 3072-bit Paillier moduli.
pub type Level = cggmp24::suite::SecurityLevel128;
/// The curve type of [`Suite`].
pub type Curve = cggmp24::generic_ec::curves::Secp256k1;
/// One signing-protocol message (rounds 1a, 1b, reliability check, 2, 3, 4).
pub type SigningMsg = cggmp24::signing::msg::Msg<Suite>;
/// One threshold key-generation message.
pub type KeygenMsg = cggmp24::keygen::ThresholdMsg<Suite>;
/// One auxiliary-info (Paillier and ring-Pedersen) generation message.
pub type AuxMsg = cggmp24::key_refresh::msg::Msg<Level>;
/// Pregenerated Paillier and ring-Pedersen safe primes for one party.
///
/// Make them with `Primes::generate(&mut OsRng)` (about one minute per party
/// in a release build on one core) and hand them to
/// [`crate::Cggmp24Secp256k1Provider::dkg_start`].
pub type Primes = cggmp24::PregeneratedPrimes<Level>;

/// Wire round of `Round1a` (broadcast; Paillier encryptions of `k_i`, `gamma_i`).
pub const ROUND_1A: u16 = 1;
/// Wire round of `Round1b` (point to point; encryption range proofs).
pub const ROUND_1B: u16 = 2;
/// Wire round of the reliable-broadcast check over every `Round1a` message.
pub const ROUND_RELIABILITY: u16 = 3;
/// Wire round of `Round2` (point to point; MtA ciphertexts and proofs).
pub const ROUND_2: u16 = 4;
/// Wire round of `Round3` (broadcast; presignature `delta_i`, `Delta_i`, `S_i`).
///
/// This is the backend's `share_producing_round`: a participant that has
/// every peer's `Round3` message computes its partial signature at once, so
/// the signer withholds incoming round-5 messages until the authority's
/// release receipt arrives.
pub const ROUND_3: u16 = 5;
/// Wire round of `Round4` (broadcast; the partial signature). It never
/// crosses `advance_protocol`: the provider returns it as
/// `ProtocolStep::Share`, and the aggregator receives the others through
/// `CryptoProvider::aggregate`.
pub const ROUND_4: u16 = 6;

/// Upper bound on a decoded payload. The largest honest message (signing
/// `Round2` at 3072-bit moduli) is far below it; anything larger is refused
/// before parsing, as cggmp24 asks of the transport.
pub const MAX_PAYLOAD_BYTES: usize = 256 * 1024;

/// Domain tag of [`signing_execution_id`] and [`ceremony_execution_id`].
pub const EXECUTION_ID_DOMAIN: &str = "OIC/CGGMP24_EXECUTION_ID/v1";

/// The wire round of a signing message (see the `ROUND_*` constants).
///
/// ```
/// use oic_crypto_provider_cggmp24_secp256k1::wire::{is_p2p_round, ROUND_1B, ROUND_3};
/// assert!(is_p2p_round(ROUND_1B));
/// assert!(!is_p2p_round(ROUND_3));
/// ```
pub fn signing_round(msg: &SigningMsg) -> u16 {
    use cggmp24::signing::msg::Msg;
    match msg {
        Msg::Round1a(_) => ROUND_1A,
        Msg::Round1b(_) => ROUND_1B,
        Msg::ReliabilityCheck(_) => ROUND_RELIABILITY,
        Msg::Round2(_) => ROUND_2,
        Msg::Round3(_) => ROUND_3,
        Msg::Round4(_) => ROUND_4,
    }
}

/// Whether a signing wire round is point to point (`to` must be `Some`)
/// rather than broadcast (`to` must be `None`).
pub fn is_p2p_round(round: u16) -> bool {
    matches!(round, ROUND_1B | ROUND_2)
}

/// Serialize a cggmp24 message or key share for the wire or for sealing.
///
/// Returns `Internal` if serde fails, which honest cggmp24 values never do.
pub fn encode<T: Serialize>(value: &T) -> OicResult<Bytes> {
    serde_json::to_vec(value).map(Bytes).map_err(|e| OicError::internal(format!("cggmp24 encode: {e}")))
}

/// Parse a payload produced by [`encode`].
///
/// Refuses (`InvalidRequest`) input longer than [`MAX_PAYLOAD_BYTES`] and
/// input that does not parse as `T`. cggmp24 validates the content
/// (proofs, ranges) when the message is fed to its state machine.
pub fn decode<T: DeserializeOwned>(bytes: &[u8]) -> OicResult<T> {
    if bytes.len() > MAX_PAYLOAD_BYTES {
        return Err(OicError::invalid_request(format!("cggmp24 payload of {} bytes exceeds {MAX_PAYLOAD_BYTES}", bytes.len())));
    }
    serde_json::from_slice(bytes).map_err(|e| OicError::invalid_request(format!("cggmp24 payload does not decode: {e}")))
}

#[derive(Serialize)]
struct SigningContext<'a> {
    purpose: &'static str,
    backend_id: &'static str,
    session_id: &'a SigningSessionId,
    key_id: &'a KeyId,
    key_epoch: Epoch,
    participants: &'a [ParticipantId],
    message: &'a Bytes,
}

/// cggmp24 execution id of one signing session:
/// `SHA256("OIC/CGGMP24_EXECUTION_ID/v1" || CanonicalEncode({purpose: "sign",
/// backend_id, session_id, key_id, key_epoch, participants, message}))`.
///
/// `participants` is the session's signing set in envelope order and
/// `message` the 32-byte digest being signed, so a message of one session
/// never verifies in another. Each signer computes it from the envelope it
/// verified. The test `signers_given_different_digests_produce_no_signature`
/// shows a digest mismatch failing at the first proofs, before any
/// one-time record is consumed.
pub fn signing_execution_id(
    session_id: &SigningSessionId,
    key_id: &KeyId,
    key_epoch: Epoch,
    participants: &[ParticipantId],
    message: &Bytes,
) -> OicResult<Hash32> {
    domain_hash(
        EXECUTION_ID_DOMAIN,
        &SigningContext { purpose: "sign", backend_id: crate::BACKEND_ID, session_id, key_id, key_epoch, participants, message },
    )
}

/// The two cggmp24 protocols a key ceremony runs side by side.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CeremonyPhase {
    /// Threshold distributed key generation (`cggmp24::keygen(..).set_threshold(t)`).
    Keygen,
    /// Auxiliary info generation (`cggmp24::aux_info_gen`): each party's
    /// Paillier key and ring-Pedersen parameters with their proofs.
    Aux,
}

#[derive(Serialize)]
struct CeremonyContext<'a> {
    purpose: CeremonyPhase,
    backend_id: &'static str,
    ceremony: &'a KeygenCeremony,
}

/// cggmp24 execution id of one ceremony phase:
/// `SHA256("OIC/CGGMP24_EXECUTION_ID/v1" || CanonicalEncode({purpose: phase,
/// backend_id, ceremony}))`.
///
/// cggmp24 requires that an execution id never repeats, so a ceremony that
/// failed must be retried with a new `key_id` or `key_epoch`.
pub fn ceremony_execution_id(phase: CeremonyPhase, ceremony: &KeygenCeremony) -> OicResult<Hash32> {
    domain_hash(EXECUTION_ID_DOMAIN, &CeremonyContext { purpose: phase, backend_id: crate::BACKEND_ID, ceremony })
}

/// Domain tag of the identity signature on every signed round message
/// ([`seal_round`]).
pub const ROUND_SIGNATURE_DOMAIN: &str = "OIC/CGGMP24_SIGNED_ROUND/v1";

/// What a signer's identity key signs for one round message: the session,
/// key and epoch, sender, recipient (`None` for a broadcast), and wire
/// round. Sequence numbers and generations are transport anti-replay fields
/// and are not signed; each sender emits at most one message per round and
/// recipient, so the header names exactly one message.
///
/// Build it from a received message with [`RoundHeader::of`]. A partial
/// signature (the `ProtocolStep::Share` bytes) uses round [`ROUND_4`] and
/// `to == None`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RoundHeader<'a> {
    pub session_id: &'a SigningSessionId,
    pub key_id: &'a KeyId,
    pub key_epoch: Epoch,
    pub from: &'a ParticipantId,
    pub to: Option<&'a ParticipantId>,
    pub round: u16,
}

impl<'a> RoundHeader<'a> {
    /// The header a signing [`PeerMessage`] claims.
    pub fn of(m: &'a PeerMessage) -> Self {
        RoundHeader { session_id: &m.session_id, key_id: &m.key_id, key_epoch: m.key_epoch, from: &m.from, to: m.to.as_ref(), round: m.round }
    }
}

#[derive(Serialize)]
struct RoundStatement<'a> {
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
struct SignedRound {
    message: Bytes,
    signature: Bytes,
}

fn round_statement(header: &RoundHeader<'_>, message: &[u8]) -> OicResult<Hash32> {
    domain_hash(
        ROUND_SIGNATURE_DOMAIN,
        &RoundStatement {
            backend_id: crate::BACKEND_ID,
            session_id: header.session_id,
            key_id: header.key_id,
            key_epoch: header.key_epoch,
            from: header.from,
            to: header.to,
            round: header.round,
            message_hash: sha256(message),
        },
    )
}

/// Sign `message` (an [`encode`]d cggmp24 message, or a 32-byte partial
/// signature) as `header.from` and return the payload to send:
/// `CanonicalEncode({message, signature})`, where `signature` is Ed25519
/// over `SHA256("OIC/CGGMP24_SIGNED_ROUND/v1" || CanonicalEncode({backend_id,
/// session_id, key_id, key_epoch, from, to, round, message_hash}))`.
///
/// The provider calls it for every message it emits, with the identity key
/// set by `Cggmp24Secp256k1Provider::set_identity_key`. Tests that play a
/// cheating signer call it to sign a corrupted message with that signer's
/// own key, as a real cheater would.
pub fn seal_round(identity: &SigningKey, header: &RoundHeader<'_>, message: &[u8]) -> OicResult<Bytes> {
    let signature = identity.sign(round_statement(header, message)?.as_ref());
    Ok(Bytes(canonical_bytes(&SignedRound { message: Bytes(message.to_vec()), signature: Bytes(signature.to_bytes().to_vec()) })?))
}

/// Check a payload made by [`seal_round`] against the sender's identity
/// public key and the header the receiver expects, and return the inner
/// message.
///
/// Refuses (`InvalidRequest`) a payload larger than [`MAX_PAYLOAD_BYTES`] or
/// that does not decode, and (`InvalidSignature`) a signature that does not
/// verify (`verify_strict`) for exactly this header and message. A refused
/// payload proves nothing about `header.from`: anyone on the path could have
/// altered it, so callers drop it without blaming the claimed sender.
pub fn open_round(identity: &VerifyingKey, header: &RoundHeader<'_>, payload: &[u8]) -> OicResult<Bytes> {
    if payload.len() > MAX_PAYLOAD_BYTES {
        return Err(OicError::invalid_request(format!("cggmp24 payload of {} bytes exceeds {MAX_PAYLOAD_BYTES}", payload.len())));
    }
    let signed: SignedRound = from_canonical_bytes(payload).map_err(|e| OicError::invalid_request(format!("signed round message does not decode: {}", e.detail)))?;
    let signature = ed25519_dalek::Signature::from_slice(signed.signature.as_slice()).map_err(|_| OicError::invalid_signature("round message signature must be 64 bytes"))?;
    identity
        .verify_strict(round_statement(header, signed.message.as_slice())?.as_ref(), &signature)
        .map_err(|_| OicError::invalid_signature(format!("round-{} message is not signed by {}'s identity key", header.round, header.from)))?;
    Ok(signed.message)
}

#[derive(Serialize)]
struct UserAuxContext<'a> {
    purpose: &'static str,
    backend_id: &'static str,
    network_key_id: &'a KeyId,
    key_epoch: Epoch,
    user_key: &'a KeyId,
    aux_epoch: u64,
    parties: &'a [ParticipantId],
}

/// cggmp24 execution id of one per-user auxiliary-info run:
/// `SHA256("OIC/CGGMP24_EXECUTION_ID/v1" || CanonicalEncode({purpose: "user-aux",
/// backend_id, network_key_id, key_epoch, user_key, aux_epoch, parties}))`.
///
/// `parties` is the user party followed by the network committee in
/// descriptor order, and `user_key` the per-user key id
/// (`sw-user-key/<scheme>/<root hex>`). Every party derives it from the
/// user view it holds, so a party with another view, network key epoch or
/// aux epoch fails the run's proofs. A failed run is retried with a higher
/// `aux_epoch`. See [`crate::user_share`].
pub fn user_aux_execution_id(network_key_id: &KeyId, key_epoch: Epoch, user_key: &KeyId, aux_epoch: u64, parties: &[ParticipantId]) -> OicResult<Hash32> {
    domain_hash(
        EXECUTION_ID_DOMAIN,
        &UserAuxContext { purpose: "user-aux", backend_id: crate::BACKEND_ID, network_key_id, key_epoch, user_key, aux_epoch, parties },
    )
}

/// What a user-party signing session binds, besides the session id.
///
/// Every field is public. Build it from the user view and the session's own
/// inputs and pass it to [`user_signing_execution_id`].
#[derive(Serialize)]
pub struct UserSigningContext<'a> {
    /// The network key (`x_net`) id.
    pub network_key_id: &'a KeyId,
    /// The network key's epoch.
    pub key_epoch: Epoch,
    /// The per-user key id, the payload's `required_key_id`.
    pub user_key: &'a KeyId,
    /// Aux epoch of the per-user auxiliary info both sides use.
    pub aux_epoch: u64,
    /// The current user point `A_u` (33-byte compressed SEC1).
    pub user_point: &'a Bytes,
    /// `NativeNonceSlot::slot_id` of the slot the payload spends.
    pub slot_id: &'a str,
    /// The operation the payload carries out.
    pub operation: &'a OperationFamilyId,
    /// The signing set (validators and the user party) in session order.
    pub participants: &'a [ParticipantId],
    /// The 32-byte digest being signed.
    pub message: &'a Bytes,
}

#[derive(Serialize)]
struct UserSigningEnvelope<'a> {
    purpose: &'static str,
    backend_id: &'static str,
    session_id: &'a SigningSessionId,
    context: &'a UserSigningContext<'a>,
}

/// cggmp24 execution id of one user-party signing session:
/// `SHA256("OIC/CGGMP24_EXECUTION_ID/v1" || CanonicalEncode({purpose: "user-sign",
/// backend_id, session_id, context}))`.
///
/// Because it binds the user point, the aux epoch, the nonce slot and the
/// operation, a party whose view or session inputs differ (for example the
/// user still signing with a share rotated away) fails the first proofs,
/// before any share is released.
pub fn user_signing_execution_id(session_id: &SigningSessionId, context: &UserSigningContext<'_>) -> OicResult<Hash32> {
    domain_hash(EXECUTION_ID_DOMAIN, &UserSigningEnvelope { purpose: "user-sign", backend_id: crate::BACKEND_ID, session_id, context })
}
