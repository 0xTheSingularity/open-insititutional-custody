//! [`UserSide`] for FROST(Ed25519) (Solana and other Ed25519 chains).
//! Not audited; never use with real funds.
//!
//! FROST needs a relay step: once every party's round-1 commitments are
//! delivered, the relay builds the signing package and sends it to every
//! party as round 2. [`FrostUser::relay`] is that step, so the user's
//! driver is also the session's relay.

use crate::UserSide;
use oic_crypto_provider::*;
use oic_crypto_provider_frost_ed25519::build_signing_package;
use oic_crypto_provider_frost_ed25519::user_share::{user_round1_commitments, FrostEd25519UserSigner, USER_PROTOCOL_VERSION};
use oic_domain_types::*;

/// Sender id of the round-2 packages the relay builds. Validators and the
/// user check the package against their own round 1, not its sender.
pub const RELAY_PARTICIPANT: &str = "sw-cosign-relay";

/// The user's FROST(Ed25519) share holder. Sessions start without a passkey
/// approval, so a signer with an enrolled passkey refuses them.
pub struct FrostUser<'a>(pub &'a FrostEd25519UserSigner);

impl UserSide for FrostUser<'_> {
    fn participant(&self) -> &ParticipantId {
        self.0.participant()
    }

    fn start(&self, session_id: &SigningSessionId, payload: &NativeSigningPayload, participants: &[ParticipantId], party: &UserParty) -> OicResult<Vec<PeerMessage>> {
        let validators: Vec<ParticipantId> = participants.iter().filter(|p| *p != self.participant()).cloned().collect();
        Ok(vec![self.0.start_approved_session(session_id, payload, &validators, &party.nonce_slot, &party.operation, None)?])
    }

    fn advance(&self, session_id: &SigningSessionId, message: &PeerMessage, ledger: &dyn OneTimeStateLedger) -> OicResult<ProtocolStep> {
        self.0.advance(session_id, message, ledger)
    }

    fn relay(&self, seen: &[PeerMessage], payload: &NativeSigningPayload, participants: &[ParticipantId]) -> OicResult<Vec<PeerMessage>> {
        let round1: Vec<&PeerMessage> = seen.iter().filter(|m| m.round == 1).collect();
        if seen.iter().any(|m| m.round == 2) || !participants.iter().all(|p| round1.iter().any(|m| m.from == *p)) {
            return Ok(Vec::new());
        }
        let commitments = round1.iter().map(|m| Ok((m.from.clone(), user_round1_commitments(m)?))).collect::<OicResult<Vec<_>>>()?;
        let package = build_signing_package(&commitments, payload.message_or_digest.as_slice())?;
        let first = round1[0];
        Ok(participants
            .iter()
            .map(|to| PeerMessage {
                session_id: first.session_id.clone(),
                key_id: first.key_id.clone(),
                key_epoch: first.key_epoch,
                from: ParticipantId::unchecked(RELAY_PARTICIPANT),
                from_generation: Epoch(1),
                to: Some(to.clone()),
                round: 2,
                sequence: 1,
                protocol_version: USER_PROTOCOL_VERSION.into(),
                payload: package.clone(),
            })
            .collect())
    }

    fn aggregate(&self, session_id: &SigningSessionId, shares: &[(ParticipantId, Bytes)]) -> OicResult<SignatureBytes> {
        self.0.aggregate(session_id, shares)
    }

    fn abort(&self, session_id: &SigningSessionId) {
        let _ = self.0.abort(session_id);
    }
}
