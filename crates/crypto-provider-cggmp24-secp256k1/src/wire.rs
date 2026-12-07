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

use oic_canonical_encoding::domain_hash;
use oic_crypto_provider::{KeygenCeremony, RootId, UserParty};
use oic_domain_types::*;
use serde::de::DeserializeOwned;
use serde::Serialize;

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

#[derive(Serialize)]
struct UserSigningContext<'a> {
    purpose: &'static str,
    backend_id: &'static str,
    session_id: &'a SigningSessionId,
    network_key_id: &'a KeyId,
    key_epoch: Epoch,
    user: &'a UserParty,
    address_key: &'a Bytes,
    participants: &'a [ParticipantId],
    message: &'a Bytes,
}

/// cggmp24 execution id of one super wallet user session:
/// `SHA256("OIC/CGGMP24_EXECUTION_ID/v1" || CanonicalEncode({purpose:
/// "user_sign", backend_id, session_id, network_key_id, key_epoch, user,
/// address_key, participants, message}))`.
///
/// `user` carries the user key, the native nonce slot and the operation;
/// `address_key` is `X_u`; `participants` is the ordered signing set with
/// the user party in it. A party given any other value computes another
/// execution id, so its peers' proofs fail at round 1, before any ledger
/// change ([`crate::user_share`]).
pub fn user_signing_execution_id(
    session_id: &SigningSessionId,
    network_key_id: &KeyId,
    key_epoch: Epoch,
    user: &UserParty,
    address_key: &Bytes,
    participants: &[ParticipantId],
    message: &Bytes,
) -> OicResult<Hash32> {
    let context = UserSigningContext {
        purpose: "user_sign",
        backend_id: crate::BACKEND_ID,
        session_id,
        network_key_id,
        key_epoch,
        user,
        address_key,
        participants,
        message,
    };
    domain_hash(EXECUTION_ID_DOMAIN, &context)
}

#[derive(Serialize)]
struct UserAuxContext<'a> {
    purpose: &'static str,
    backend_id: &'static str,
    scheme: SchemeId,
    network_key_id: &'a KeyId,
    key_epoch: Epoch,
    root_id: &'a RootId,
    parties: &'a [ParticipantId],
    attempt: u32,
}

/// cggmp24 execution id of one user auxiliary-info run:
/// `SHA256("OIC/CGGMP24_EXECUTION_ID/v1" || CanonicalEncode({purpose:
/// "user_aux", backend_id, scheme, network_key_id, key_epoch, root_id,
/// parties, attempt}))`.
///
/// `parties` is the run's party order: the user, then the committee in
/// key-generation order. An execution id must never repeat, so a failed run
/// is retried with a higher `attempt`.
pub fn user_aux_execution_id(
    scheme: SchemeId,
    network_key_id: &KeyId,
    key_epoch: Epoch,
    root_id: &RootId,
    parties: &[ParticipantId],
    attempt: u32,
) -> OicResult<Hash32> {
    let context = UserAuxContext { purpose: "user_aux", backend_id: crate::BACKEND_ID, scheme, network_key_id, key_epoch, root_id, parties, attempt };
    domain_hash(EXECUTION_ID_DOMAIN, &context)
}
