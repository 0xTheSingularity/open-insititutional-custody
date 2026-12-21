//! # Executor-only co-signing (uvm O05, decision D83)
//!
//! **Not audited; never use with real funds.**
//!
//! [`crate::CosignValidator`] signs with a super wallet *user* key: the
//! user party takes part in every session. Under the Release-0 validator
//! policy (D83: four validators, threshold three, no user party) the
//! validators sign with the committee's executor key alone, after one
//! finalized authorization. [`ExecutorValidator`] is that signer.
//! [`SigningPolicy`] is the switch: its default is
//! [`SigningPolicy::Validator3of4`] (Naman's D83 ruling).
//! [`SigningPolicy::UserAssisted2of3`] keeps `CosignValidator`, the path in
//! which the user's own share takes part, so users keep ultimate ownership
//! and a user-held recovery path keeps working.
//!
//! Every session is held to a [`Binding`]:
//!
//! * [`check_executor_candidate`] runs before the ledger: the cut verifies
//!   and is open, the binding describes the reservation, the candidate's
//!   exact bytes are the committed ones, the verify context's key is the
//!   committee's executor at the binding's key epoch, the pinned
//!   adapter's decoded fields match the reservation, as in
//!   [`crate::check_candidate`] without its user-key steps, and last the
//!   owner's EIP-712 order the cut authenticates is the binding's, signed by
//!   the owner, unexpired, and names the derived payload at the bound slot.
//! * [`ExecutorValidator::new`] refuses to build without a [`CutVerifier`]
//!   (production: [`crate::finalized_cut::Release0Cut`]), for a policy other
//!   than [`SigningPolicy::Validator3of4`], or for a committee of another
//!   shape.
//! * [`ExecutorValidator::open`] then admits the participants with
//!   [`Committee::admit`] (this validator among them), claims
//!   `(nonce slot, operation, candidate digest)` in the ledger
//!   (`claim_bound_nonce`) and starts the provider's own
//!   threshold session on the executor key.
//! * [`ExecutorValidator::advance`] takes a fresh binding with every
//!   message: [`OpenBinding::recheck`] and the reservation's expiry must
//!   pass, or the session is aborted. A message must come from an admitted
//!   party ([`Admitted::check_peer`]) or, in a FROST session only, be a
//!   package from [`EXECUTOR_RELAY`] addressed to one
//!   ([`Admitted::check_relayed`]).
//!
//! Verify: `cargo test --locked -p oic-cosign --test o05_executor`

use crate::finalized::{candidate_binding_commitment, Admitted, AuthenticatedOrder, Binding, BindingRefusal, Committee, CommitteeRefusal, CutVerifier, OpenBinding, Seat};
use crate::mandate::{check_mandate, ExecutedMandate, K02Inputs, MandateRefusal, OrderView};
use crate::release0::{candidate_digest, payload_digest, recover_order_signer, ROLE_EVM};
use crate::spot::check_binding;
use crate::{CosignAbort, CosignTarget, FinalizedReservation, Field, ReservationSource};
use oic_adapter_api::{AuthorizationTarget, ChainAdapter, VerifyContext};
use oic_crypto_provider::*;
use oic_domain_types::*;
use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard};

/// Which co-signer a validator runs (decision D83).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SigningPolicy {
    /// Four validators sign with the committee's executor key at threshold
    /// three, with no user party: [`ExecutorValidator`]. The default.
    #[default]
    Validator3of4,
    /// Three validators at threshold two plus the user's own share:
    /// [`crate::CosignValidator`], the user-held path.
    UserAssisted2of3,
}

impl SigningPolicy {
    /// Committee members and threshold the policy requires.
    pub fn shape(self) -> (usize, usize) {
        match self {
            SigningPolicy::Validator3of4 => (4, 3),
            SigningPolicy::UserAssisted2of3 => (3, 2),
        }
    }

    /// Whether the policy signs with the executor key alone.
    pub fn executor_only(self) -> bool {
        self == SigningPolicy::Validator3of4
    }

    /// A [`Committee`] of exactly the policy's shape.
    pub fn committee(self, members: Vec<ParticipantId>, threshold: usize, key_epoch: Epoch, executor: KeyId) -> Result<Committee, CommitteeRefusal> {
        if (members.len(), threshold) != self.shape() {
            return Err(CommitteeRefusal::Invalid("committee shape differs from the signing policy"));
        }
        Committee::new(members, threshold, key_epoch, executor)
    }
}

/// Sender id of relayed packages (FROST round 2), as `frost::RELAY_PARTICIPANT`.
pub const EXECUTOR_RELAY: &str = "sw-cosign-relay";

/// Whether a key's scheme signs with FROST, whose round 2 a relay builds.
fn frost_scheme(scheme: SchemeId) -> bool {
    matches!(scheme, SchemeId::Ed25519Pure | SchemeId::SchnorrBip340)
}

/// What a matching candidate lets the executor sign, derived from its bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecutorCandidate {
    /// The one payload for the executor key.
    pub payload: NativeSigningPayload,
    /// The native replay slot the transaction spends.
    pub nonce_slot: NativeNonceSlot,
}

/// The pre-ledger checks of an executor co-sign of a transfer reservation,
/// in order. Writes nothing.
pub fn check_executor_candidate(
    adapter: &dyn ChainAdapter,
    candidate: &Candidate,
    ctx: &VerifyContext<'_>,
    reservation: &FinalizedReservation,
    binding: &Binding,
    verifier: &dyn CutVerifier,
    committee: &Committee,
) -> Result<ExecutorCandidate, BindingRefusal> {
    let order = check_cut_and_executor(candidate, ctx, reservation, binding, verifier, committee)?;
    let differs = |field| BindingRefusal::Cosign(CosignAbort::Differs(field));
    let adapter_refused = |e| BindingRefusal::Cosign(CosignAbort::Adapter(e));
    let e = &reservation.expectation;
    let decoded = adapter.decode_candidate(candidate, ctx).map_err(adapter_refused)?;
    if decoded.network_id() != &e.network || e.nonce_slot.network != e.network {
        return Err(differs(Field::Network));
    }
    if decoded.asset() != &e.asset {
        return Err(differs(Field::Asset));
    }
    match &e.target {
        CosignTarget::Recipient(r) if !decoded.is_cancellation() && decoded.recipient() == r => {}
        _ => return Err(differs(Field::Target)),
    }
    if decoded.amount() != e.amount {
        return Err(differs(Field::Amount));
    }
    if decoded.max_native_fee() > e.fee_ceiling {
        return Err(differs(Field::FeeCeiling));
    }
    let intent = crate::reserved_intent(candidate, ctx, e);
    let verified = adapter.verify_candidate(candidate, &AuthorizationTarget::Intent(&intent), ctx).map_err(adapter_refused)?;
    let payload = match verified.signing_payloads.iter().filter(|p| p.required_key_id == ctx.key.key_id).collect::<Vec<_>>().as_slice() {
        [one] => (*one).clone(),
        _ => return Err(adapter_refused(OicError::unsupported("an executor co-sign signs exactly one payload for the executor key"))),
    };
    let nonce_slot = NativeNonceSlot::from_resources(&verified.claims.resources).map_err(adapter_refused)?;
    if nonce_slot != e.nonce_slot || nonce_slot != binding.nonce_slot {
        return Err(differs(Field::NonceSlot));
    }
    let derived = payload_digest(&payload).map_err(adapter_refused)?;
    check_order(&order, binding, &derived)?;
    Ok(ExecutorCandidate { payload, nonce_slot })
}

/// The pre-ledger checks of an executor co-sign of a K02 `OrderAccount`
/// call, whose reservation carries a [`crate::spot::SpotBinding`] (D119),
/// in order. The cut, binding, candidate commitment, executor and
/// reservation checks are [`check_executor_candidate`]'s. Then: network;
/// the executed-mandate check ([`check_mandate`]) over the bytes and the
/// owner's order the cut authenticates, whose one EVM action must name the
/// mandate's digest (D100) and the slot the bytes spend; the worst-case
/// fee; the reserved and bound slot; the spot binding the candidate
/// presents against the reserved one; and last the order against the
/// binding. `inputs` may come from the requester: the reserved binding
/// pins the digests of its profile, manifest and order. Writes nothing.
#[allow(clippy::too_many_arguments)]
pub fn check_spot_executor_candidate(
    candidate: &Candidate,
    ctx: &VerifyContext<'_>,
    reservation: &FinalizedReservation,
    binding: &Binding,
    verifier: &dyn CutVerifier,
    committee: &Committee,
    inputs: Option<&K02Inputs>,
) -> Result<ExecutorCandidate, BindingRefusal> {
    let order = check_cut_and_executor(candidate, ctx, reservation, binding, verifier, committee)?;
    let differs = |field| BindingRefusal::Cosign(CosignAbort::Differs(field));
    let e = &reservation.expectation;
    let CosignTarget::Spot(reserved) = &e.target else {
        return Err(differs(Field::Target));
    };
    if ctx.profile.network_id != e.network || e.nonce_slot.network != e.network {
        return Err(differs(Field::Network));
    }
    let inputs = inputs.ok_or(BindingRefusal::Mandate(MandateRefusal::Adapter(OicError::invalid_request("a spot reservation needs the K02 call's inputs"))))?;
    let o = &order.order.order;
    let view = OrderView {
        digest: o.digest(),
        mandate: &o.mandate,
        grant_id: &o.grant_id,
        evm_actions: o.actions.iter().filter(|a| a.role == ROLE_EVM).map(|a| crate::mandate::OrderAction { payload_digest: &a.payload_digest, nonce_slot: a.nonce_slot.as_ref() }).collect(),
    };
    let checked = check_mandate(candidate, ctx, ExecutedMandate::EvmK02(inputs), &view).map_err(BindingRefusal::Mandate)?;
    if checked.worst_case_fee > e.fee_ceiling.0 {
        return Err(differs(Field::FeeCeiling));
    }
    if checked.nonce_slot != e.nonce_slot || checked.nonce_slot != binding.nonce_slot {
        return Err(differs(Field::NonceSlot));
    }
    check_binding(reserved, &checked.binding(binding.order_digest, binding.authority_revision, binding.key_epoch.0)).map_err(BindingRefusal::Spot)?;
    check_order(&order, binding, &checked.mandate_digest)?;
    Ok(ExecutorCandidate { payload: checked.payload, nonce_slot: checked.nonce_slot })
}

/// The checks both kinds of reservation share: the cut, the binding, the
/// certified candidate and executor, the committee's key and epoch, and
/// the reservation's finality, expiry and operation. Returns the owner's
/// order the cut authenticates.
fn check_cut_and_executor(
    candidate: &Candidate,
    ctx: &VerifyContext<'_>,
    reservation: &FinalizedReservation,
    binding: &Binding,
    verifier: &dyn CutVerifier,
    committee: &Committee,
) -> Result<AuthenticatedOrder, BindingRefusal> {
    let order = verifier.authenticated_order(binding).map_err(BindingRefusal::Unverified)?;
    binding.check_open()?;
    binding.check_reservation(reservation)?;
    if candidate_binding_commitment(candidate) != binding.candidate_commitment {
        return Err(BindingRefusal::CandidateCommitment);
    }
    // The certified binding, not the requester's commitment, names the one
    // candidate and the executor (D96).
    if candidate_digest(candidate) != order.candidate_digest {
        return Err(BindingRefusal::Order("candidate_digest"));
    }
    if ctx.wallet.address != order.executor {
        return Err(BindingRefusal::Order("executor"));
    }
    if ctx.key.key_id != binding.executor || ctx.key.key_id != *committee.executor() {
        return Err(BindingRefusal::Committee(CommitteeRefusal::WrongExecutor));
    }
    if ctx.key.key_epoch != binding.key_epoch {
        return Err(BindingRefusal::Committee(CommitteeRefusal::WrongEpoch { binding: binding.key_epoch, committee: ctx.key.key_epoch }));
    }
    let e = &reservation.expectation;
    let h = reservation.heights;
    if e.reservation_height > h.durable {
        return Err(BindingRefusal::Cosign(CosignAbort::NotFinal { reservation_height: e.reservation_height, durable_height: h.durable }));
    }
    if h.head >= e.expiry_height {
        return Err(BindingRefusal::Cosign(CosignAbort::Expired { expiry_height: e.expiry_height, head_height: h.head }));
    }
    if candidate.operation_family_id != e.operation {
        return Err(BindingRefusal::Cosign(CosignAbort::Differs(Field::Operation)));
    }
    Ok(order)
}

/// The owner's order authorizes exactly this binding and payload: its
/// EIP-712 digest is the binding's, the cut's owner signed it (low-s),
/// wallet, operation and revision are the binding's, its actions have not
/// expired at the cut's head, and its one EVM action names the bound slot
/// and `payload_digest`: the digest of the payload derived from a transfer
/// candidate, or the executed mandate's digest for a K02 call (D100).
fn check_order(order: &AuthenticatedOrder, binding: &Binding, payload_digest: &Hash32) -> Result<(), BindingRefusal> {
    let o = &order.order.order;
    let digest = o.digest();
    if digest != binding.order_digest {
        return Err(BindingRefusal::Order("digest"));
    }
    if recover_order_signer(&digest, order.order.signature.as_slice()) != Some(order.owner) {
        return Err(BindingRefusal::Order("signature"));
    }
    let differs = [("wallet", o.wallet != binding.wallet), ("operation", o.operation != binding.operation), ("wallet_revision", o.wallet_revision != binding.authority_revision)];
    if let Some((field, _)) = differs.iter().find(|(_, d)| *d) {
        return Err(BindingRefusal::Order(field));
    }
    if binding.cut.head >= o.action_expiry_height {
        return Err(BindingRefusal::Order("expired"));
    }
    let action = match o.actions.iter().filter(|a| a.role == ROLE_EVM).collect::<Vec<_>>().as_slice() {
        [one] if one.nonce_slot.as_ref() == Some(&binding.nonce_slot) => *one,
        _ => return Err(BindingRefusal::Order("evm_action")),
    };
    if action.payload_digest != *payload_digest {
        return Err(BindingRefusal::Order("payload_digest"));
    }
    Ok(())
}

/// What the relay asks one validator to open.
#[derive(Clone, Debug)]
pub struct ExecutorRequest<'a> {
    pub session_id: SigningSessionId,
    pub candidate: &'a Candidate,
    /// The validators of the session, in session order. No user party.
    pub participants: Vec<ParticipantId>,
    /// The node's binding of the reservation.
    pub binding: Binding,
    /// The K02 call's inputs, for a spot reservation
    /// ([`check_spot_executor_candidate`]).
    pub k02: Option<&'a K02Inputs>,
}

struct Session {
    binding: OpenBinding,
    admitted: Admitted,
    /// FROST sessions accept relayed round-2 packages.
    relayed: bool,
}

/// Why [`ExecutorValidator::new`] refused to build.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExecutorBuildRefusal {
    /// No [`CutVerifier`] is configured, so no cut can be authenticated.
    NoCutVerifier,
    /// The policy does not sign with the executor key alone.
    NotExecutorOnly(SigningPolicy),
    /// The committee is not of the policy's shape.
    Committee(CommitteeRefusal),
}

/// The validator side of an executor-only co-sign.
pub struct ExecutorValidator<'a> {
    /// This validator's participant id in the committee.
    pub participant: ParticipantId,
    pub provider: &'a dyn CryptoProvider,
    pub adapter: &'a dyn ChainAdapter,
    pub ledger: &'a dyn OneTimeStateLedger,
    pub reservations: &'a dyn ReservationSource,
    pub verifier: &'a dyn CutVerifier,
    committee: Committee,
    /// This signer instance's generation.
    pub generation: Epoch,
    sessions: Mutex<BTreeMap<SigningSessionId, Session>>,
}

impl<'a> ExecutorValidator<'a> {
    /// Build the validator, or refuse: `verifier` is required (a sidecar
    /// whose trust root is not configured passes `None`), `policy` must be
    /// executor-only and `committee` must have exactly its
    /// [`SigningPolicy::shape`].
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        participant: ParticipantId,
        policy: SigningPolicy,
        provider: &'a dyn CryptoProvider,
        adapter: &'a dyn ChainAdapter,
        ledger: &'a dyn OneTimeStateLedger,
        reservations: &'a dyn ReservationSource,
        verifier: Option<&'a dyn CutVerifier>,
        committee: Committee,
        generation: Epoch,
    ) -> Result<Self, ExecutorBuildRefusal> {
        let verifier = verifier.ok_or(ExecutorBuildRefusal::NoCutVerifier)?;
        if !policy.executor_only() {
            return Err(ExecutorBuildRefusal::NotExecutorOnly(policy));
        }
        if (committee.members().len(), committee.threshold()) != policy.shape() {
            return Err(ExecutorBuildRefusal::Committee(CommitteeRefusal::Invalid("committee shape differs from the signing policy")));
        }
        Ok(ExecutorValidator { participant, provider, adapter, ledger, reservations, verifier, committee, generation, sessions: Default::default() })
    }

    /// The committee this validator admits sessions from.
    pub fn committee(&self) -> &Committee {
        &self.committee
    }

    fn sessions(&self) -> MutexGuard<'_, BTreeMap<SigningSessionId, Session>> {
        self.sessions.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Sessions open on this validator.
    pub fn open_sessions(&self) -> usize {
        self.sessions().len()
    }

    /// Open a session: every check before the ledger, then the slot claim,
    /// then the provider's threshold session on the executor key.
    pub fn open(&self, request: &ExecutorRequest<'_>, ctx: &VerifyContext<'_>) -> Result<ProtocolStep, BindingRefusal> {
        let b = &request.binding;
        if self.sessions().contains_key(&request.session_id) {
            return Err(BindingRefusal::Cosign(CosignAbort::Session(OicError::invalid_request(format!("session {} is already open", request.session_id)))));
        }
        let reservation = self
            .reservations
            .finalized(&b.wallet, &b.operation)
            .map_err(|e| BindingRefusal::Cosign(CosignAbort::Source(e)))?
            .ok_or(BindingRefusal::Cosign(CosignAbort::NoReservation))?;
        let checked = match &reservation.expectation.target {
            CosignTarget::Spot(_) => check_spot_executor_candidate(request.candidate, ctx, &reservation, b, self.verifier, &self.committee, request.k02)?,
            _ => check_executor_candidate(self.adapter, request.candidate, ctx, &reservation, b, self.verifier, &self.committee)?,
        };
        let seats: Vec<Seat> = request.participants.iter().map(|p| Seat { participant: p.clone(), key_epoch: b.key_epoch }).collect();
        let admitted = self.committee.admit(b, &seats).map_err(BindingRefusal::Committee)?;
        if !admitted.participants.contains(&self.participant) {
            return Err(BindingRefusal::Committee(CommitteeRefusal::Unknown(self.participant.clone())));
        }
        let open = OpenBinding::open(b.clone(), self.verifier)?;
        // A digest-bound claim, as Release 0's executor makes, so either
        // path refuses the other's claim on the slot.
        let claim = BoundNonceClaim { slot: checked.nonce_slot.clone(), operation: b.operation.clone(), candidate_digest: crate::release0::candidate_digest(request.candidate) };
        self.ledger.claim_bound_nonce(&claim).map_err(|e| {
            BindingRefusal::Cosign(match e.code {
                ErrorCode::ResourceConflict => CosignAbort::SlotClaimed(e),
                _ => CosignAbort::Ledger(e),
            })
        })?;
        let step = self
            .provider
            .start_signing_session(&request.session_id, &b.executor, &checked.payload, &admitted.participants, self.ledger, self.generation)
            .map_err(|e| BindingRefusal::Cosign(CosignAbort::Session(e)))?;
        if let ProtocolStep::Aborted(reason) = step {
            let _ = self.provider.abort_session(&request.session_id, "aborted at open");
            return Err(BindingRefusal::Cosign(CosignAbort::Aborted(reason)));
        }
        self.sessions().insert(request.session_id.clone(), Session { binding: open, admitted, relayed: frost_scheme(ctx.key.scheme) });
        Ok(step)
    }

    /// Feed one message, with the round's fresh binding. A binding the
    /// session cannot accept, or a reservation that is gone or expired,
    /// aborts the session; a message from outside the admitted subset is
    /// refused and leaves the session open.
    pub fn advance(&self, session_id: &SigningSessionId, message: &PeerMessage, fresh: &Binding) -> Result<ProtocolStep, BindingRefusal> {
        let mut sessions = self.sessions();
        let session = sessions
            .get_mut(session_id)
            .ok_or_else(|| BindingRefusal::Cosign(CosignAbort::Session(OicError::new(ErrorCode::NotFound, format!("no executor session {session_id}")))))?;
        let relayed = session.relayed && message.from.as_str() == EXECUTOR_RELAY;
        let peer = if relayed { session.admitted.check_relayed(message) } else { session.admitted.check_peer(message) };
        peer.map_err(BindingRefusal::Committee)?;
        let (wallet, operation) = (session.binding.binding().wallet, session.binding.binding().operation.clone());
        let live = match session.binding.recheck(fresh, self.verifier) {
            Err(refusal) => Err(refusal),
            Ok(()) => match self.reservations.finalized(&wallet, &operation) {
                Err(e) => Err(BindingRefusal::Cosign(CosignAbort::Source(e))),
                Ok(None) => Err(BindingRefusal::Cosign(CosignAbort::NoReservation)),
                Ok(Some(r)) if r.heights.head >= r.expectation.expiry_height => {
                    Err(BindingRefusal::Cosign(CosignAbort::Expired { expiry_height: r.expectation.expiry_height, head_height: r.heights.head }))
                }
                Ok(Some(_)) => Ok(()),
            },
        };
        if let Err(refusal) = live {
            sessions.remove(session_id);
            drop(sessions);
            let _ = self.provider.abort_session(session_id, "binding or reservation no longer valid");
            return Err(refusal);
        }
        drop(sessions);
        let step = match self.provider.advance_protocol(session_id, message, self.ledger) {
            Ok(step) => step,
            Err(e) => return Err(BindingRefusal::Cosign(CosignAbort::Session(e))),
        };
        match step {
            ProtocolStep::Aborted(reason) => {
                self.sessions().remove(session_id);
                Err(BindingRefusal::Cosign(CosignAbort::Aborted(reason)))
            }
            step @ (ProtocolStep::Share(_) | ProtocolStep::Complete(_)) => {
                self.sessions().remove(session_id);
                Ok(step)
            }
            step => Ok(step),
        }
    }

    /// Stop a session that will not finish. The nonce claim stays.
    pub fn abort(&self, session_id: &SigningSessionId) {
        if self.sessions().remove(session_id).is_some() {
            let _ = self.provider.abort_session(session_id, "abandoned by the executor relay");
        }
    }
}
