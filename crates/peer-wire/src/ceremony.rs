//! `mpc.ceremony` (channel 21) message kinds for networked distributed key
//! generation (RFC 0003 §8.3, §13.3).
//!
//! Every frame on channel 21 is a [`SignedPeerMessage`](crate::SignedPeerMessage)
//! signed by the sending participant's signer-core key and addressed to one
//! named participant, encoded with
//! `encode_point_to_point(FrameKind::MpcCeremony, ..)`. Its `round` selects
//! the message kind and its `session_id` is the ceremony id:
//!
//! | `round` | Kind | Payload |
//! |---|---|---|
//! | [`CEREMONY_OPEN`] | `CeremonyOpen` | canonical bytes of [`CeremonyOpen`] |
//! | [`CEREMONY_ROUND1`] | backend DKG round 1 | the sender's round-1 package, the same bytes to every peer |
//! | [`CEREMONY_ROUND2`] | backend DKG round 2 | the round-2 package for this recipient, encrypted to its participant key |
//! | [`CEREMONY_RESULT`] | `CeremonyResult{KeyDescriptor}` | canonical bytes of [`CeremonyResult`] |
//!
//! `sequence` equals `round`, `protocol_version` is [`CEREMONY_PROTOCOL_VERSION`],
//! and `key_id`/`key_epoch` are the ceremony's. Signing the open and the
//! result too means a compromised network process can neither start a
//! ceremony in a participant's name nor forge its result. Signer-core builds
//! and checks these frames (`SignerCore::open_ceremony`,
//! `SignerCore::deliver_ceremony`); the network process only relays them.

use oic_crypto_provider::KeygenCeremony;
use oic_domain_types::{KeyDescriptor, SigningSessionId, UnixSeconds};
use serde::{Deserialize, Serialize};

/// `protocol_version` of every `mpc.ceremony` message: FROST-Ed25519 DKG
/// with round-2 packages encrypted to the recipient's participant key.
pub const CEREMONY_PROTOCOL_VERSION: &str = "oic-frost-ed25519-dkg/1";
/// `round` of a signed [`CeremonyOpen`].
pub const CEREMONY_OPEN: u16 = 0;
/// `round` of a backend DKG round-1 package.
pub const CEREMONY_ROUND1: u16 = 1;
/// `round` of an encrypted backend DKG round-2 package.
pub const CEREMONY_ROUND2: u16 = 2;
/// `round` of a signed [`CeremonyResult`].
pub const CEREMONY_RESULT: u16 = 3;

/// Starts a key-generation ceremony (Class P content, carried as Class S).
///
/// Build one for a key committee the active roster lists (same `key_id`,
/// `key_epoch`, participants and threshold) and pass it to
/// `SignerCore::open_ceremony` on one participant; that core signs it and
/// sends it to every other participant, which joins after the same checks.
/// `ceremony_id` names the run and must be fresh for the key; `deadline` is
/// when every participant gives up and wipes its round secrets.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CeremonyOpen {
    /// Names this run; must be fresh for the key.
    pub ceremony_id: SigningSessionId,
    /// Key, epoch, participants, and threshold, matching a roster key committee.
    pub ceremony: KeygenCeremony,
    /// When every participant gives up and wipes its round secrets.
    pub deadline: UnixSeconds,
}

/// A participant's outcome of a ceremony: the public key descriptor it
/// derived. Each participant sends its own to every other participant; a
/// core reports the ceremony complete only when all of them are identical.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CeremonyResult {
    /// The public key descriptor this participant derived.
    pub descriptor: KeyDescriptor,
}
