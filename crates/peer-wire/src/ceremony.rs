//! `mpc.ceremony` (channel 21) message kinds for networked key ceremonies:
//! distributed key generation (RFC 0003 §8.3, §13.3), and share refresh and
//! lost-share repair (RFC 0001 §6.1, §7.4). [`CeremonyOpen::procedure`]
//! selects which one runs.
//!
//! Every frame on channel 21 is a [`SignedPeerMessage`](crate::SignedPeerMessage)
//! signed by the sending participant's signer-core key and addressed to one
//! named participant, encoded with
//! `encode_point_to_point(FrameKind::MpcCeremony, ..)`. Its `round` selects
//! the message kind and its `session_id` is the ceremony id:
//!
//! | `round` | [`CeremonyProcedure::Dkg`] and [`CeremonyProcedure::Refresh`] | [`CeremonyProcedure::Repair`] |
//! |---|---|---|
//! | [`CEREMONY_OPEN`] | canonical bytes of [`CeremonyOpen`], opener to every party | the same |
//! | [`CEREMONY_ROUND1`] | the sender's round-1 package (refresh: commitments to a zero-constant polynomial), the same bytes to every peer | helper to helper: one delta, encrypted to the recipient's participant key |
//! | [`CEREMONY_ROUND2`] | the round-2 package for this recipient, encrypted to its participant key | helper to the lost participant: its `RepairContribution`, encrypted |
//! | [`CEREMONY_RESULT`] | canonical bytes of [`CeremonyResult`], every participant to every peer | the lost participant to every helper |
//!
//! `sequence` equals `round`, `protocol_version` is [`CEREMONY_PROTOCOL_VERSION`],
//! and `key_id`/`key_epoch` are the ceremony's. Signing the open and the
//! result too means a compromised network process can neither start a
//! ceremony in a participant's name nor forge its result. Signer-core builds
//! and checks these frames (`SignerCore::open_ceremony`,
//! `SignerCore::deliver_ceremony`); the network process only relays them.

use oic_crypto_provider::KeygenCeremony;
use oic_domain_types::{Hash32, KeyDescriptor, ParticipantId, SigningSessionId, UnixSeconds};
use serde::{Deserialize, Serialize};

/// `protocol_version` of every `mpc.ceremony` message: FROST-Ed25519 DKG,
/// refresh or repair, with secret packages encrypted to the recipient's
/// participant key.
pub const CEREMONY_PROTOCOL_VERSION: &str = "oic-frost-ed25519-dkg/1";
/// `protocol_version` of every `mpc.ceremony` message of a cggmp24
/// secp256k1 refresh or repair (signer-core's `ecdsa_ceremony`). Its rounds:
/// [`CEREMONY_OPEN`] and [`CEREMONY_RESULT`] as above (`sequence` equals
/// `round`), and [`CEREMONY_ROUND2`] for an ordered stream from each party
/// to each other party (`sequence` 1, 2, ... per sender and recipient) of
/// encrypted chunks that carry the dealers' reshare deals and the cggmp24
/// aux-info protocol messages. Not audited; never use with real funds.
pub const CGGMP24_CEREMONY_PROTOCOL_VERSION: &str = "oic-cggmp24-secp256k1-refresh/1";
/// `round` of a signed [`CeremonyOpen`].
pub const CEREMONY_OPEN: u16 = 0;
/// `round` of a backend DKG round-1 package.
pub const CEREMONY_ROUND1: u16 = 1;
/// `round` of an encrypted backend DKG round-2 package.
pub const CEREMONY_ROUND2: u16 = 2;
/// `round` of a signed [`CeremonyResult`].
pub const CEREMONY_RESULT: u16 = 3;

/// Which key ceremony a [`CeremonyOpen`] starts.
///
/// * `Dkg`: generate the key `ceremony` names; every participant of
///   `ceremony` takes part.
/// * `Refresh`: give every participant of `ceremony` a new share of an
///   existing key, keeping its public key. `ceremony.key_epoch` is the new
///   epoch, and `ceremony.participants` (the old committee or a subset of
///   at least the threshold) all take part; members left out keep only a
///   retired share that no longer combines with the new ones.
/// * `Repair { helpers, target }`: rebuild `target`'s lost share of the key
///   at `ceremony.key_epoch` (unchanged) with at least `threshold`
///   `helpers`; only the helpers and the target take part. Never for a
///   user participant (`sw-user:*`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CeremonyProcedure {
    Dkg,
    Refresh,
    Repair { helpers: Vec<ParticipantId>, target: ParticipantId },
}

impl CeremonyProcedure {
    /// The participants that take part: `ceremony.participants` for a DKG
    /// or refresh, the helpers then the target for a repair.
    pub fn parties(&self, ceremony: &KeygenCeremony) -> Vec<ParticipantId> {
        match self {
            CeremonyProcedure::Dkg | CeremonyProcedure::Refresh => ceremony.participants.clone(),
            CeremonyProcedure::Repair { helpers, target } => helpers.iter().chain([target]).cloned().collect(),
        }
    }
}

/// Starts a key ceremony (Class P content, carried as Class S).
///
/// Build one for a key committee the active roster lists (same `key_id`,
/// `key_epoch`, participants and threshold; for a refresh, the committee of
/// the new epoch) and pass it to `SignerCore::open_ceremony` on one of the
/// procedure's parties ([`CeremonyProcedure::parties`]); that core signs it
/// and sends it to every other party, which joins after the same checks.
/// `ceremony_id` names the run and must be fresh for the key; `deadline` is
/// when every party gives up and wipes its round secrets.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CeremonyOpen {
    /// Names this run; must be fresh for the key.
    pub ceremony_id: SigningSessionId,
    /// Key, epoch, participants, and threshold, matching a roster key committee.
    pub ceremony: KeygenCeremony,
    /// Which procedure to run: a fresh DKG, a share refresh, or a repair.
    pub procedure: CeremonyProcedure,
    /// When every participant gives up and wipes its round secrets.
    pub deadline: UnixSeconds,
}

/// A participant's outcome of a ceremony: the public key descriptor it
/// derived and the SHA-256 of the serialized FROST public key package
/// (every verifying share). A DKG or refresh participant sends its own to
/// every peer, and a core reports the ceremony complete only when all of
/// them are identical; a repaired participant sends its own to every helper,
/// which compares it with the key it holds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CeremonyResult {
    /// The public key descriptor this participant derived.
    pub descriptor: KeyDescriptor,
    pub public_key_package: Hash32,
}
