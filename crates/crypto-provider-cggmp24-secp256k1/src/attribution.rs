//! Identifiable abort for cggmp24 0.7.0 signing, from public data only.
//!
//! **Not audited; never use with real funds.** cggmp24 0.7.0 does not
//! implement identifiable abort: when a partial signature is bad it fails
//! the whole combination without naming the sender. This module names the
//! sender anyway, where the protocol publishes enough to check one party on
//! its own:
//!
//! * **Round 4 (partial signatures).** Every signer broadcasts `Gamma_j` in
//!   round 2 and `(delta_j, S_j, Delta_j)` in round 3. From them anyone
//!   computes `Gamma = sum Gamma_j`, `delta = sum delta_j`, and party `j`'s
//!   presignature commitment `(Delta_j / delta, S_j / delta)`, and checks
//!   `sigma_j` alone with cggmp24's own per-party equation
//!   (`PartialSignature::combine` over that one commitment). A `sigma_j`
//!   that fails was not computed from `j`'s own round-3 values, so `j` is
//!   the culprit.
//! * **Equivocation and garbage.** Every message and partial signature is
//!   signed by its sender's identity key ([`crate::wire::seal_round`]). Two
//!   validly signed round-2 messages from `j` with different `Gamma_j`, two
//!   different round-3 broadcasts from `j`, or a validly signed message that
//!   does not decode, prove `j` cheated.
//!
//! Because the inputs are signed, the result is evidence, not an opinion:
//! the coordinator, or an auditor holding the same transcript and identity
//! keys, recomputes the same culprits with [`partial_signature_culprits`].
//! Messages that do not carry a valid identity signature are refused
//! instead of attributed, so whoever relays messages cannot frame a signer.
//!
//! What this does not cover: a round-3 `delta_j` or `S_j` that is
//! inconsistent with `j`'s secret values (cggmp24 aborts with "Delta !=
//! G * delta" and would need the extra proofs of the CGGMP paper, which
//! 0.7.0 does not implement), and proof failures in rounds 1 to 3, where the
//! provider reports cggmp24's own blame (see the crate docs).

use crate::wire::{self, RoundHeader, SigningMsg, Suite};
use cggmp24::generic_ec::{NonZero, Point, Scalar};
use cggmp24::signing::msg::Msg;
use cggmp24::signing::{PresignatureCommitment, PresignaturePublicData};
use cggmp24::{PartialSignature, PrehashedDataToSign};
use ed25519_dalek::VerifyingKey;
use oic_crypto_provider::PeerMessage;
use oic_domain_types::*;
use std::collections::{BTreeMap, BTreeSet};

type Curve = wire::Curve;
/// A signer's public round-3 values `(delta_j, S_j, Delta_j)`.
type Round3Values = (Scalar<Curve>, Point<Curve>, Point<Curve>);

/// The public facts of one signing session that every signer derived from
/// its verified envelope.
#[derive(Clone, Copy, Debug)]
pub struct SigningSession<'a> {
    pub session_id: &'a SigningSessionId,
    pub key_id: &'a KeyId,
    pub key_epoch: Epoch,
    /// The signing set in envelope order (position = cggmp24 signing index).
    pub participants: &'a [ParticipantId],
    /// The 32-byte digest the session signs.
    pub digest: &'a [u8],
}

/// Name every signer in `shares` whose partial signature, or whose signed
/// round-2 or round-3 messages, prove it cheated.
///
/// How to use it:
/// * `identities` holds the Ed25519 identity public key of every
///   participant (the keys given to `set_peer_identity`).
/// * `transcript` holds the session's signed round-2 and round-3 messages
///   as relayed: at least one round-2 message and the round-3 broadcast of
///   every participant. Other rounds are ignored. The coordinator passes
///   every message it relayed; a signer passes what it sent and received.
/// * `shares` holds `(participant, ProtocolStep::Share bytes)` pairs, each a
///   signed round-4 message.
///
/// Returns the sorted culprits; an empty list means every given share is
/// consistent with its sender's round-3 values. Refuses (`InvalidRequest`)
/// a transcript message for another session or key, a missing identity
/// key, or a transcript that lacks a participant's round-2 or round-3
/// message; (`ScopeMismatch`) a sender outside the signing set; and
/// (`InvalidSignature`) a transcript message or share whose identity
/// signature does not verify, because nobody can be blamed for bytes they
/// did not sign. The tests `a_bad_partial_signature_is_attributed_to_exactly_its_signer`
/// and the coordinator's `cggmp24_bad_partial_*` run it.
pub fn partial_signature_culprits(
    session: &SigningSession<'_>,
    identities: &BTreeMap<ParticipantId, [u8; 32]>,
    transcript: &[PeerMessage],
    shares: &[(ParticipantId, Bytes)],
) -> OicResult<Vec<ParticipantId>> {
    let mut keys: BTreeMap<&ParticipantId, VerifyingKey> = BTreeMap::new();
    for p in session.participants {
        let raw = identities.get(p).ok_or_else(|| OicError::invalid_request(format!("no identity key for {p}")))?;
        keys.insert(p, VerifyingKey::from_bytes(raw).map_err(|_| OicError::invalid_request(format!("identity key of {p} is not a valid Ed25519 key")))?);
    }
    let key_of = |p: &ParticipantId| keys.get(p).ok_or_else(|| OicError::scope(format!("{p} is not in the signing set")));

    let mut culprits: BTreeSet<ParticipantId> = BTreeSet::new();
    let mut gammas: BTreeMap<&ParticipantId, Point<Curve>> = BTreeMap::new();
    let mut round3: BTreeMap<&ParticipantId, Round3Values> = BTreeMap::new();
    for m in transcript.iter().filter(|m| m.round == wire::ROUND_2 || m.round == wire::ROUND_3) {
        if m.session_id != *session.session_id || m.key_id != *session.key_id || m.key_epoch != session.key_epoch {
            return Err(OicError::invalid_request("transcript holds a message of another session or key"));
        }
        let inner = wire::open_round(key_of(&m.from)?, &RoundHeader::of(m), m.payload.as_slice())?;
        let Some(from) = session.participants.iter().find(|p| **p == m.from) else { continue };
        match (m.round, wire::decode::<SigningMsg>(inner.as_slice())) {
            (wire::ROUND_2, Ok(Msg::Round2(r))) => {
                if gammas.insert(from, r.Gamma).is_some_and(|prev| prev != r.Gamma) {
                    culprits.insert(from.clone());
                }
            }
            (wire::ROUND_3, Ok(Msg::Round3(r))) => {
                let values = (r.delta, r.S, r.Delta);
                if round3.insert(from, values).is_some_and(|prev| prev != values) {
                    culprits.insert(from.clone());
                }
            }
            // Signed by its sender, yet not a message of the round it claims.
            _ => {
                culprits.insert(from.clone());
            }
        }
    }
    if !culprits.is_empty() {
        return Ok(culprits.into_iter().collect());
    }

    let mut gamma = Point::<Curve>::zero();
    let mut delta = Scalar::<Curve>::zero();
    for p in session.participants {
        let g = gammas.get(p).ok_or_else(|| OicError::invalid_request(format!("transcript lacks a round-2 message from {p}")))?;
        let (d, _, _) = round3.get(p).ok_or_else(|| OicError::invalid_request(format!("transcript lacks the round-3 message of {p}")))?;
        gamma += g;
        delta += d;
    }
    let gamma = NonZero::from_point(gamma).ok_or_else(|| OicError::invalid_request("presignature Gamma is the identity point"))?;
    let delta_inv = NonZero::from_scalar(delta).ok_or_else(|| OicError::invalid_request("presignature delta is zero"))?.invert();
    let digest: [u8; 32] = session.digest.try_into().map_err(|_| OicError::invalid_request("the session digest must be 32 bytes"))?;
    // The same `DataToSign` cggmp24 builds for this digest in full signing.
    let data = PrehashedDataToSign::<Suite>::from_scalar(Scalar::from_be_bytes_mod_order(digest)).insecure_assume_preimage_known();

    for (p, bytes) in shares {
        let header = RoundHeader { session_id: session.session_id, key_id: session.key_id, key_epoch: session.key_epoch, from: p, to: None, round: wire::ROUND_4 };
        let inner = wire::open_round(key_of(p)?, &header, bytes.as_slice())?;
        let Some((_, s, big_delta)) = round3.get(p) else {
            return Err(OicError::invalid_request(format!("transcript lacks the round-3 message of {p}")));
        };
        let sigma = <[u8; 32]>::try_from(inner.as_slice()).ok().and_then(|b| Scalar::<Curve>::from_be_bytes(b).ok());
        let consistent = sigma.is_some_and(|sigma| {
            let public = PresignaturePublicData {
                Gamma: gamma,
                commitments: vec![PresignatureCommitment { tilde_Delta: delta_inv * big_delta, tilde_S: delta_inv * s }],
            };
            PartialSignature::<Suite>::combine(&[PartialSignature { sigma }], &public, data).is_some()
        });
        if !consistent {
            culprits.insert(p.clone());
        }
    }
    Ok(culprits.into_iter().collect())
}
