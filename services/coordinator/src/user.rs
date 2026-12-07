//! The user party of a super wallet session (not audited; never use with
//! real funds).
//!
//! A super wallet user key `sw-user-key/<scheme>/<root>` signs only when its
//! user party `sw-user:<root>` co-signs with at least `t` validators.
//! [`UserSignerEndpoint`] is that party as a [`SignerEndpoint`]: it wraps
//! the user's [`FrostEd25519UserSigner`], re-verifies every envelope with
//! its own [`PolicyVerifier`], asks the user's passkey for an approval of
//! exactly that session through a [`PasskeyPrompt`], and claims the
//! session's `(replay slot, operation)` in its own one-time ledger before
//! its share leaves.
//!
//! Wire it into a coordinator next to the validators' endpoints:
//!
//! ```text
//! let user = FrostEd25519UserSigner::new(share, view, rng)?.with_passkey(approver);
//! let endpoint = UserSignerEndpoint::new(user, verifier, ledger, Some(prompt));
//! SigningCoordinator::new(authority, vec![Arc::new(endpoint), validators...], ...)
//! ```
//!
//! and put `sw-user:<root>` in the job's participant set. With in-process
//! validators the driver relays every message; with networked cores
//! (`oic_service_signer_core::remote::RemoteSigner`) the coordinator hands
//! the user's public round-1 message to each core in its open request and
//! the cores' round-1 messages to the user (see
//! `SignerEndpoint::open_user_session`).

use crate::SignerEndpoint;
use oic_crypto_provider::{user_session_approval_hash, OneTimeStateLedger, PeerMessage, ProtocolStep, UserParty};
use oic_crypto_provider_frost_ed25519::user_share::{FrostEd25519UserSigner, UserApproval};
use oic_domain_types::*;
use oic_policy_kernel::Decision;
use oic_signer::{user_party, PolicyVerifier, SigningMaterials};
use parking_lot::Mutex;
use std::collections::BTreeMap;
use std::sync::Arc;

/// What the user is asked to approve for one session: the passkey signs
/// `statement`, which is `oic_crypto_provider::user_session_approval_hash`
/// of exactly these fields.
///
/// Show the user the payload's operation (the endpoint already re-verified
/// it) and the validators that co-sign; never ask for an approval of a
/// statement you did not compute from these fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserApprovalRequest {
    /// The signer session the approval covers; it is never reused.
    pub session_id: SigningSessionId,
    /// The network key whose validators co-sign.
    pub network_key_id: KeyId,
    /// The user key, replay slot and operation, derived by the endpoint.
    pub party: UserParty,
    /// The single payload the user co-signs, re-derived by the endpoint.
    pub payload: NativeSigningPayload,
    /// The validator part of the signing set, in envelope order.
    pub validators: Vec<ParticipantId>,
    /// The WebAuthn challenge: `user_session_approval_hash` of the fields above.
    pub statement: Hash32,
}

/// The user's passkey, as seen by a [`UserSignerEndpoint`].
///
/// Implement it on the channel that reaches the user's device: present the
/// request, run a WebAuthn `get` with `request.statement` as the challenge,
/// and return the assertion in the canonical carrier
/// (`oic_webauthn::encode_assertion`). Return an error when the user
/// declines or cannot be reached; the session is then refused before
/// anything is reserved past the open.
pub trait PasskeyPrompt: Send + Sync {
    /// Ask the user to approve `request`; return the canonical assertion
    /// bytes, or an error when the user declines or cannot be reached.
    fn approve(&self, request: &UserApprovalRequest) -> OicResult<Bytes>;
}

struct UserSessionState {
    /// Share-round messages held until release.
    buffered: Vec<PeerMessage>,
    released: bool,
}

/// The user party of super wallet sessions as a [`SignerEndpoint`].
///
/// Use: build it with [`UserSignerEndpoint::new`] and give it to
/// `SigningCoordinator::new` with the validators' endpoints. Per session it:
///
/// 1. re-runs the signer's checks 1 to 7 on the envelope with its own
///    `verifier` and requires `Allow` (a forged or altered envelope is
///    refused here, not only at the validators);
/// 2. derives the user party itself (`oic_signer::user_party`: replay slot
///    from its adapter's resource claims, operation from the envelope);
/// 3. asks `prompt` for a passkey approval of exactly this session and
///    passes it to [`FrostEd25519UserSigner::start_approved_session`], which
///    refuses a missing or wrong approval when a passkey is enrolled
///    (`InvalidSignature`); with no `prompt`, a user signer that has a
///    passkey refuses every session;
/// 4. holds the share-round message until [`SignerEndpoint::release`], then
///    signs, claiming `(slot, operation)` in `ledger` first, so it never
///    co-signs a second payload for one operation at another slot.
///
/// It does not check the authority's release receipt: the validators do,
/// and the user's share alone signs nothing. Its generation is always 0.
pub struct UserSignerEndpoint {
    signer: FrostEd25519UserSigner,
    verifier: PolicyVerifier,
    ledger: Arc<dyn OneTimeStateLedger>,
    prompt: Option<Arc<dyn PasskeyPrompt>>,
    sessions: Mutex<BTreeMap<SigningSessionId, UserSessionState>>,
}

impl UserSignerEndpoint {
    /// `ledger` is the user's own one-time ledger (for example a fenced
    /// `oic_one_time_state_ledger::FileLedger` on the user's device), never
    /// a validator's.
    pub fn new(signer: FrostEd25519UserSigner, verifier: PolicyVerifier, ledger: Arc<dyn OneTimeStateLedger>, prompt: Option<Arc<dyn PasskeyPrompt>>) -> Self {
        UserSignerEndpoint { signer, verifier, ledger, prompt, sessions: Mutex::new(BTreeMap::new()) }
    }

    fn start(&self, envelope: &AuthorizationEnvelope, materials: &SigningMaterials, now: UnixSeconds) -> OicResult<PeerMessage> {
        let body = &envelope.body;
        let evaluation = self.verifier.evaluate(body, materials, now)?;
        if !matches!(evaluation.decision, Decision::Allow { .. }) {
            return Err(OicError::policy_denied("the user's own policy check does not allow this envelope"));
        }
        let (network_key_id, party) =
            user_party(body, &materials.key, &evaluation.verified)?.ok_or_else(|| OicError::scope("the envelope is not for a super wallet user key"))?;
        if party.participant != *self.signer.participant() {
            return Err(OicError::scope("the envelope is for another user's key"));
        }
        let payload = match evaluation.verified.signing_payloads.iter().filter(|p| p.required_key_id == body.key_id).collect::<Vec<_>>().as_slice() {
            [one] => (*one).clone(),
            _ => return Err(OicError::unsupported("the user co-signs exactly one payload per session")),
        };
        let validators: Vec<ParticipantId> = body.participant_set.iter().filter(|p| **p != party.participant).cloned().collect();
        if validators.len() + 1 != body.participant_set.len() {
            return Err(OicError::scope("the participant set lacks the user party"));
        }
        let approval = match &self.prompt {
            None => None,
            Some(prompt) => {
                let statement = user_session_approval_hash(&body.signer_session_id, &network_key_id, &party, payload.message_or_digest.as_slice(), &validators);
                let request = UserApprovalRequest {
                    session_id: body.signer_session_id.clone(),
                    network_key_id,
                    party: party.clone(),
                    payload: payload.clone(),
                    validators: validators.clone(),
                    statement,
                };
                Some(prompt.approve(&request)?)
            }
        };
        self.signer.start_approved_session(
            &body.signer_session_id,
            &payload,
            &validators,
            &party.nonce_slot,
            &party.operation,
            approval.as_ref().map(|a| UserApproval::Encoded(a.as_slice())),
        )
    }
}

impl SignerEndpoint for UserSignerEndpoint {
    fn participant_id(&self) -> ParticipantId {
        self.signer.participant().clone()
    }

    fn generation(&self) -> Epoch {
        Epoch(0)
    }

    fn open_session(&self, envelope: &AuthorizationEnvelope, materials: &SigningMaterials, now: UnixSeconds) -> OicResult<ProtocolStep> {
        let id = &envelope.body.signer_session_id;
        if self.sessions.lock().contains_key(id) {
            return Err(OicError::new(ErrorCode::Conflict, format!("session {id} was already opened")));
        }
        let message = self.start(envelope, materials, now)?;
        self.sessions.lock().insert(id.clone(), UserSessionState { buffered: Vec::new(), released: false });
        Ok(ProtocolStep::Send(vec![message]))
    }

    fn receive(&self, session_id: &SigningSessionId, message: &PeerMessage) -> OicResult<ProtocolStep> {
        let mut sessions = self.sessions.lock();
        let state = sessions.get_mut(session_id).ok_or_else(|| OicError::new(ErrorCode::NotFound, format!("unknown session {session_id}")))?;
        if message.round >= 2 && !state.released {
            if state.buffered.len() >= 4 {
                return Err(OicError::invalid_request("too many buffered share-round messages for this session"));
            }
            state.buffered.push(message.clone());
            return Ok(ProtocolStep::Waiting);
        }
        self.signer.advance(session_id, message, self.ledger.as_ref())
    }

    fn release(&self, session_id: &SigningSessionId, _release_receipt: &AuthorityReceipt, _now: UnixSeconds) -> OicResult<Vec<ProtocolStep>> {
        let buffered = {
            let mut sessions = self.sessions.lock();
            let state = sessions.get_mut(session_id).ok_or_else(|| OicError::new(ErrorCode::NotFound, format!("unknown session {session_id}")))?;
            if state.released {
                return Err(OicError::new(ErrorCode::Conflict, "session already released"));
            }
            state.released = true;
            std::mem::take(&mut state.buffered)
        };
        buffered.iter().map(|m| self.signer.advance(session_id, m, self.ledger.as_ref())).collect()
    }

    fn aggregate(&self, session_id: &SigningSessionId, shares: &[(ParticipantId, Bytes)]) -> OicResult<SignatureBytes> {
        self.signer.aggregate(session_id, shares)
    }

    fn abort(&self, session_id: &SigningSessionId) -> OicResult<()> {
        if let Some(state) = self.sessions.lock().get_mut(session_id) {
            state.buffered.clear();
            state.released = true;
        }
        self.signer.abort(session_id)
    }
}
