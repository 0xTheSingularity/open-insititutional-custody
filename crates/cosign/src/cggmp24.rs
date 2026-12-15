//! [`UserSide`] for threshold ECDSA over cggmp24 (EVM and other secp256k1
//! chains). Not audited; never use with real funds.
//!
//! cggmp24 sessions need no relay step: the driver routes every message to
//! its addressees. The signing set must hold exactly `t` committee
//! validators and the user.

use crate::UserSide;
use oic_crypto_provider::*;
use oic_crypto_provider_cggmp24_secp256k1::user_share::Cggmp24UserSigner;
use oic_domain_types::*;

/// The user's cggmp24 share holder, with completed per-user aux info.
pub struct Cggmp24User<'a>(pub &'a Cggmp24UserSigner);

impl UserSide for Cggmp24User<'_> {
    fn participant(&self) -> &ParticipantId {
        self.0.participant()
    }

    fn start(&self, session_id: &SigningSessionId, payload: &NativeSigningPayload, participants: &[ParticipantId], party: &UserParty) -> OicResult<Vec<PeerMessage>> {
        match self.0.start_session(session_id, payload, participants, &party.nonce_slot, &party.operation)? {
            ProtocolStep::Send(messages) => Ok(messages),
            ProtocolStep::Waiting => Ok(Vec::new()),
            _ => Err(OicError::internal("cggmp24 user session started with an unexpected step")),
        }
    }

    fn advance(&self, session_id: &SigningSessionId, message: &PeerMessage, ledger: &dyn OneTimeStateLedger) -> OicResult<ProtocolStep> {
        self.0.advance(session_id, message, ledger)
    }

    fn relay(&self, _seen: &[PeerMessage], _payload: &NativeSigningPayload, _participants: &[ParticipantId]) -> OicResult<Vec<PeerMessage>> {
        Ok(Vec::new())
    }

    fn aggregate(&self, session_id: &SigningSessionId, shares: &[(ParticipantId, Bytes)]) -> OicResult<SignatureBytes> {
        self.0.aggregate(session_id, shares)
    }

    fn abort(&self, session_id: &SigningSessionId) {
        let _ = self.0.abort(session_id);
    }
}
