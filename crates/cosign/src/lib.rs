//! # oic-cosign
//!
//! **Not audited; never use with real funds.**
//!
//! The co-sign engine of a super wallet (RFC signer-service O1, O2, O8;
//! ETO spec R4, R9, R29, R30): a validator releases a share for a user key
//! only for a transaction that matches a **finalized** ETO reservation.
//!
//! * [`CosignExpectation`] is what a reservation allows: wallet, operation,
//!   chain, asset, recipient or program, amount, fee ceiling, native nonce
//!   slot and expiry, plus the ETO height that committed it. This crate does
//!   not depend on ETO; the caller fills it from ETO's records.
//! * [`check_candidate`] decodes a candidate with the pinned adapter,
//!   compares every field with the expectation, and derives the payload and
//!   the nonce slot from the native bytes. It takes no digest: nothing a
//!   requester supplies reaches a signing session.
//! * [`CosignValidator::open`] is the validator side. It reads the
//!   reservation through its own [`ReservationSource`], runs
//!   [`check_candidate`], claims `(nonce slot, operation)` in its one-time
//!   ledger, and only then starts the backend session. Every refusal is a
//!   typed [`CosignAbort`].
//! * [`CosignDriver::sign`] is the user side. It checks the candidate
//!   against the user's own copy of the reservation, picks `t` validators,
//!   runs the session, and retries with another subset when a validator
//!   refuses or fails. [`UserSide`] adapts a backend's user signer; the
//!   `frost-ed25519` and `cggmp24` features provide the two adapters.
//!
//! ## Finality
//!
//! ETO publishes a block at its head height before its durability writer
//! makes it durable, and the head can run a bounded number of blocks ahead.
//! R9 requires a *committed* debit before a share leaves and does not say
//! whether a published but not yet durable block counts. This engine takes
//! the safe reading: a reservation counts only when its height is at or
//! below the durable height ([`EtoHeights::durable`]). The expiry is checked
//! against the head height ([`EtoHeights::head`]), at open and again before
//! every message a validator processes, so a lagging durable height never
//! extends a reservation's life and a slow session cannot outlive it.
//!
//! No async runtime, network or service code lives here: callers move
//! [`PeerMessage`]s between parties through [`ValidatorLink`].
//!
//! Verify: `cargo test --locked -p oic-cosign`

use oic_adapter_api::{AuthorizationTarget, ChainAdapter, VerifyContext};
use oic_crypto_provider::*;
use oic_domain_types::*;
use std::collections::BTreeSet;
use std::fmt;

#[cfg(feature = "cggmp24")]
pub mod cggmp24;
pub mod executor;
pub mod finalized;
/// O05: the production cut verifier, anchored on a validator set.
pub mod finalized_cut;
/// O05 (decision D83): the executor-only co-signer held to a finalized-cut binding.
/// Named apart from O01's [`executor`] module, which owns that path.
pub mod finalized_executor;
#[cfg(feature = "frost-ed25519")]
pub mod frost;
/// D119: the executed-mandate check O01, O02 and O05 share for K02 orders.
pub mod mandate;
/// Release 0 (O02): validator-executor signing for a finalized, authenticated reservation.
pub mod release0;
pub mod spot;

/// Where the reserved operation sends value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CosignTarget {
    /// A transfer to this recipient, in the adapter's decoded form (EVM:
    /// 20 address bytes; Solana: the 32-byte owner wallet).
    Recipient(Bytes),
    /// A call to `program` with the call data whose SHA-256 is
    /// `calldata_hash`. No adapter decodes program calls yet, so every
    /// candidate is refused against this target.
    Program { program: Bytes, calldata_hash: Hash32 },
    /// A K02 `OrderAccount` call (O03.02): the reserved spot binding.
    /// Executor co-signs check it with [`mandate::check_mandate`]; the
    /// user-key path ([`check_candidate`]) refuses it.
    Spot(Box<spot::SpotBinding>),
}

/// What one finalized ETO reservation lets the validators co-sign.
///
/// Fill it from ETO's committed records (the reservation keyed by
/// `operation_pda(wallet, operation_id)`, its co-sign action and its slot
/// record). Every field is compared with the decoded candidate by
/// [`check_candidate`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CosignExpectation {
    /// The super wallet's root id.
    pub wallet: RootId,
    /// The reserved operation. Its fee bumps carry the same id.
    pub operation: OperationFamilyId,
    /// Destination chain.
    pub network: NetworkId,
    /// Asset moved, as the adapter decodes it.
    pub asset: AssetKind,
    /// Recipient or program.
    pub target: CosignTarget,
    /// Exact amount moved, in base units.
    pub amount: Amount,
    /// Largest native fee the transaction may pay.
    pub fee_ceiling: Amount,
    /// The native replay slot the transaction must spend.
    pub nonce_slot: NativeNonceSlot,
    /// Validators refuse at this ETO height and later.
    pub expiry_height: u64,
    /// ETO height whose block committed the reservation.
    pub reservation_height: u64,
}

/// ETO heights a reservation is judged at. Read both from one snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EtoHeights {
    /// Highest height the durability writer has made durable.
    pub durable: u64,
    /// Highest published (committed) height; at or above `durable`.
    pub head: u64,
}

/// A reservation together with the heights it was read at.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FinalizedReservation {
    pub expectation: CosignExpectation,
    pub heights: EtoHeights,
}

/// A validator's own view of ETO's reservations.
///
/// Implement it over the node's committed state (ETO: the `eto_cosign*`
/// RPC methods plus its durable height). Never answer from what a
/// requester sent: the requester names the reservation, the source reads it.
pub trait ReservationSource: Send + Sync {
    /// The reservation of `operation` in `wallet`, or `None` when ETO has
    /// none.
    fn finalized(&self, wallet: &RootId, operation: &OperationFamilyId) -> OicResult<Option<FinalizedReservation>>;
}

/// A reservation field that the candidate does not match.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Field {
    Wallet,
    Operation,
    Network,
    Asset,
    Target,
    Amount,
    FeeCeiling,
    NonceSlot,
}

/// Why a co-sign stopped. Variants up to and including [`CosignAbort::Adapter`]
/// are decided before any ledger write ([`CosignAbort::before_ledger`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CosignAbort {
    /// The reservation source failed.
    Source(OicError),
    /// ETO holds no reservation for the operation.
    NoReservation,
    /// The reservation's block is not durable yet.
    NotFinal { reservation_height: u64, durable_height: u64 },
    /// ETO's head reached the reservation's expiry.
    Expired { expiry_height: u64, head_height: u64 },
    /// The signing key is not a super wallet user key.
    NotUserKey,
    /// The candidate differs from the reservation in this field.
    Differs(Field),
    /// The adapter refused to decode or verify the candidate.
    Adapter(OicError),
    /// The ledger already holds another operation at the slot, or this
    /// operation at another slot.
    SlotClaimed(OicError),
    /// The ledger failed to record the claim.
    Ledger(OicError),
    /// The backend refused or failed the session.
    Session(OicError),
    /// The backend aborted the session; its one-time state is spent.
    Aborted(String),
    /// The session ended without every party's share.
    Stalled,
}

impl CosignAbort {
    /// Whether the abort was decided before this party wrote to its ledger.
    pub fn before_ledger(&self) -> bool {
        matches!(
            self,
            CosignAbort::Source(_)
                | CosignAbort::NoReservation
                | CosignAbort::NotFinal { .. }
                | CosignAbort::Expired { .. }
                | CosignAbort::NotUserKey
                | CosignAbort::Differs(_)
                | CosignAbort::Adapter(_)
        )
    }
}

impl fmt::Display for CosignAbort {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CosignAbort::Source(e) => write!(f, "reservation source failed: {e}"),
            CosignAbort::NoReservation => f.write_str("ETO holds no reservation for this operation"),
            CosignAbort::NotFinal { reservation_height, durable_height } => {
                write!(f, "reservation at height {reservation_height} is above the durable height {durable_height}")
            }
            CosignAbort::Expired { expiry_height, head_height } => write!(f, "reservation expired at height {expiry_height} (head {head_height})"),
            CosignAbort::NotUserKey => f.write_str("the signing key is not a super wallet user key"),
            CosignAbort::Differs(field) => write!(f, "candidate {field:?} differs from the reservation"),
            CosignAbort::Adapter(e) => write!(f, "adapter refused the candidate: {e}"),
            CosignAbort::SlotClaimed(e) => write!(f, "nonce slot claim refused: {e}"),
            CosignAbort::Ledger(e) => write!(f, "ledger failed: {e}"),
            CosignAbort::Session(e) => write!(f, "session failed: {e}"),
            CosignAbort::Aborted(r) => write!(f, "session aborted: {r}"),
            CosignAbort::Stalled => f.write_str("session ended without every share"),
        }
    }
}

impl std::error::Error for CosignAbort {}

/// What a matching candidate lets a party sign, all derived from its bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckedCandidate {
    /// Network key whose validators co-sign.
    pub network_key_id: KeyId,
    /// User key, nonce slot (from the adapter) and operation (from the reservation).
    pub party: UserParty,
    /// The one payload for the user key, derived by the adapter.
    pub payload: NativeSigningPayload,
}

/// Check `candidate` against a finalized reservation.
///
/// In order: the reservation is durable and not expired; `ctx.key` is the
/// reservation wallet's user key; the adapter decodes the candidate and
/// its network, asset, recipient, amount and worst-case fee match; the
/// adapter verifies it against an exact intent of that amount and fee
/// ceiling (payloads re-derived from the bytes, evidence checks); and the
/// nonce slot it spends is the reserved one. Writes nothing.
pub fn check_candidate(
    adapter: &dyn ChainAdapter,
    candidate: &Candidate,
    ctx: &VerifyContext<'_>,
    reservation: &FinalizedReservation,
) -> Result<CheckedCandidate, CosignAbort> {
    let e = &reservation.expectation;
    let h = reservation.heights;
    if e.reservation_height > h.durable {
        return Err(CosignAbort::NotFinal { reservation_height: e.reservation_height, durable_height: h.durable });
    }
    if h.head >= e.expiry_height {
        return Err(CosignAbort::Expired { expiry_height: e.expiry_height, head_height: h.head });
    }
    let user = UserKeyId::parse(&ctx.key.key_id).map_err(|_| CosignAbort::NotUserKey)?;
    let network_key_id = user_key_network(ctx.key).ok_or(CosignAbort::NotUserKey)?;
    if user.root_id != e.wallet {
        return Err(CosignAbort::Differs(Field::Wallet));
    }
    if candidate.operation_family_id != e.operation {
        return Err(CosignAbort::Differs(Field::Operation));
    }
    let decoded = adapter.decode_candidate(candidate, ctx).map_err(CosignAbort::Adapter)?;
    if decoded.network_id() != &e.network || e.nonce_slot.network != e.network {
        return Err(CosignAbort::Differs(Field::Network));
    }
    if decoded.asset() != &e.asset {
        return Err(CosignAbort::Differs(Field::Asset));
    }
    match &e.target {
        CosignTarget::Recipient(r) if !decoded.is_cancellation() && decoded.recipient() == r => {}
        _ => return Err(CosignAbort::Differs(Field::Target)),
    }
    if decoded.amount() != e.amount {
        return Err(CosignAbort::Differs(Field::Amount));
    }
    if decoded.max_native_fee() > e.fee_ceiling {
        return Err(CosignAbort::Differs(Field::FeeCeiling));
    }
    let intent = reserved_intent(candidate, ctx, e);
    let verified = adapter.verify_candidate(candidate, &AuthorizationTarget::Intent(&intent), ctx).map_err(CosignAbort::Adapter)?;
    let payload = match verified.signing_payloads.iter().filter(|p| p.required_key_id == ctx.key.key_id).collect::<Vec<_>>().as_slice() {
        [one] => (*one).clone(),
        _ => return Err(CosignAbort::Adapter(OicError::unsupported("a co-sign signs exactly one payload for the user key"))),
    };
    let slot = NativeNonceSlot::from_resources(&verified.claims.resources).map_err(CosignAbort::Adapter)?;
    if slot != e.nonce_slot {
        return Err(CosignAbort::Differs(Field::NonceSlot));
    }
    Ok(CheckedCandidate { network_key_id, party: UserParty::new(user, slot, e.operation.clone()), payload })
}

/// The exact intent the reservation stands for, in the adapter's terms: the
/// registered wallet, asset and destination of `ctx`, the reserved amount,
/// and the fee ceiling as the fee limit. The adapter refuses `ctx` objects
/// that do not match the decoded bytes.
pub(crate) fn reserved_intent(candidate: &Candidate, ctx: &VerifyContext<'_>, e: &CosignExpectation) -> Intent {
    Intent {
        schema_version: 1,
        intent_id: candidate.intent_id.clone(),
        institution_id: ctx.key.institution_id.clone(),
        environment_id: ctx.key.environment_id.clone(),
        vault_id: ctx.wallet.vault_id.clone(),
        chain_wallet_id: ctx.wallet.chain_wallet_id.clone(),
        chain_profile_id: ctx.profile.chain_profile_id.clone(),
        operation: IntentOperation::AssetTransfer {
            asset_id: ctx.asset.asset_id.clone(),
            amount_base_units: e.amount,
            destination_id: ctx.destination.destination_id.clone(),
            destination_version: ctx.destination.version,
        },
        constraints: IntentConstraints {
            max_network_fee_base_units: e.fee_ceiling,
            approval_mode: ApprovalMode::ExactCandidate,
            maximum_successful_payments: 1,
        },
        purpose: OperationPurpose::Settlement,
        external_reference: String::new(),
        proposer_credential_id: CredentialId::unchecked("oic-cosign"),
        created_at: candidate.built_at,
    }
}

/// What a user asks a validator to co-sign. It names the reservation; it
/// never carries the expectation or a digest.
#[derive(Clone, Debug)]
pub struct SessionRequest<'a> {
    pub session_id: SigningSessionId,
    pub wallet: RootId,
    pub operation: OperationFamilyId,
    pub candidate: &'a Candidate,
    /// The chosen validators and the user party, in session order.
    pub participants: Vec<ParticipantId>,
}

/// The validator side of a co-sign.
pub struct CosignValidator<'a> {
    pub provider: &'a dyn CryptoProvider,
    pub adapter: &'a dyn ChainAdapter,
    pub ledger: &'a dyn OneTimeStateLedger,
    pub reservations: &'a dyn ReservationSource,
    /// This signer instance's generation (§6.3).
    pub generation: Epoch,
    /// The reservation each open session was opened for, so `advance`
    /// re-checks that reservation and not one a requester names later.
    sessions: std::sync::Mutex<std::collections::BTreeMap<SigningSessionId, (RootId, OperationFamilyId)>>,
}

impl<'a> CosignValidator<'a> {
    pub fn new(
        provider: &'a dyn CryptoProvider,
        adapter: &'a dyn ChainAdapter,
        ledger: &'a dyn OneTimeStateLedger,
        reservations: &'a dyn ReservationSource,
        generation: Epoch,
    ) -> Self {
        CosignValidator { provider, adapter, ledger, reservations, generation, sessions: Default::default() }
    }

    fn sessions(&self) -> std::sync::MutexGuard<'_, std::collections::BTreeMap<SigningSessionId, (RootId, OperationFamilyId)>> {
        self.sessions.lock().unwrap_or_else(|e| e.into_inner())
    }
    /// Open a session for `request`: look the reservation up, run
    /// [`check_candidate`] with `ctx` (this validator's registry objects and
    /// chain evidence), claim `(nonce slot, operation)` in the ledger, then
    /// start the backend's user session. Returns its first step.
    pub fn open(&self, request: &SessionRequest<'_>, ctx: &VerifyContext<'_>) -> Result<ProtocolStep, CosignAbort> {
        let reservation = self.reservations.finalized(&request.wallet, &request.operation).map_err(CosignAbort::Source)?.ok_or(CosignAbort::NoReservation)?;
        if reservation.expectation.wallet != request.wallet {
            return Err(CosignAbort::Differs(Field::Wallet));
        }
        if reservation.expectation.operation != request.operation {
            return Err(CosignAbort::Differs(Field::Operation));
        }
        let checked = check_candidate(self.adapter, request.candidate, ctx, &reservation)?;
        // The wallet key in `ctx` must be the address key this validator's
        // own backend holds for the user, so the sender is bound to it.
        let address_key = self.provider.user_address_key(&checked.network_key_id, &checked.party.key).map_err(|_| CosignAbort::NotUserKey)?;
        if address_key != ctx.key.public_key {
            return Err(CosignAbort::Differs(Field::Wallet));
        }
        claim(self.ledger, &checked.party)?;
        let step = self
            .provider
            .start_user_signing_session(
                &request.session_id,
                &checked.network_key_id,
                &checked.payload,
                &request.participants,
                &checked.party,
                self.ledger,
                self.generation,
            )
            .map_err(CosignAbort::Session)?;
        self.sessions().insert(request.session_id.clone(), (request.wallet, request.operation.clone()));
        step_result(step)
    }

    /// Feed one peer message to a session this validator opened. Reads the
    /// session's reservation again first: once ETO's head reaches its
    /// expiry, or the reservation is gone, the session is aborted and no
    /// share leaves.
    pub fn advance(&self, session_id: &SigningSessionId, message: &PeerMessage) -> Result<ProtocolStep, CosignAbort> {
        let (wallet, operation) = self
            .sessions()
            .get(session_id)
            .cloned()
            .ok_or_else(|| CosignAbort::Session(OicError::new(ErrorCode::NotFound, format!("no co-sign session {session_id}"))))?;
        let fresh = match self.reservations.finalized(&wallet, &operation) {
            Err(e) => Err(CosignAbort::Source(e)),
            Ok(None) => Err(CosignAbort::NoReservation),
            Ok(Some(r)) if r.heights.head >= r.expectation.expiry_height => {
                Err(CosignAbort::Expired { expiry_height: r.expectation.expiry_height, head_height: r.heights.head })
            }
            Ok(Some(_)) => Ok(()),
        };
        if let Err(abort) = fresh {
            self.abort(session_id);
            return Err(abort);
        }
        let step = step_result(self.provider.advance_protocol(session_id, message, self.ledger).map_err(CosignAbort::Session)?)?;
        if matches!(step, ProtocolStep::Share(_) | ProtocolStep::Complete(_)) {
            self.sessions().remove(session_id);
        }
        Ok(step)
    }

    /// Stop a session that will not finish: the backend wipes its one-time
    /// state. The native nonce claim stays in the ledger.
    pub fn abort(&self, session_id: &SigningSessionId) {
        if self.sessions().remove(session_id).is_some() {
            let _ = self.provider.abort_session(session_id, "abandoned by the co-sign driver");
        }
    }
}

fn claim(ledger: &dyn OneTimeStateLedger, party: &UserParty) -> Result<(), CosignAbort> {
    ledger.claim_native_nonce(&party.nonce_slot, &party.operation).map_err(|e| match e.code {
        ErrorCode::ResourceConflict => CosignAbort::SlotClaimed(e),
        _ => CosignAbort::Ledger(e),
    })
}

fn step_result(step: ProtocolStep) -> Result<ProtocolStep, CosignAbort> {
    match step {
        ProtocolStep::Aborted(reason) => Err(CosignAbort::Aborted(reason)),
        step => Ok(step),
    }
}

/// How the user side reaches one validator.
pub trait ValidatorLink {
    fn participant(&self) -> &ParticipantId;
    /// [`CosignValidator::open`] on that validator.
    fn open(&self, request: &SessionRequest<'_>) -> Result<ProtocolStep, CosignAbort>;
    /// [`CosignValidator::advance`] on that validator.
    fn advance(&self, session_id: &SigningSessionId, message: &PeerMessage) -> Result<ProtocolStep, CosignAbort>;
    /// [`CosignValidator::abort`] on that validator.
    fn abort(&self, session_id: &SigningSessionId);
}

/// An in-process validator: a [`CosignValidator`] with its verify context.
pub struct LocalValidator<'a> {
    pub participant: ParticipantId,
    pub validator: CosignValidator<'a>,
    pub ctx: VerifyContext<'a>,
}

impl ValidatorLink for LocalValidator<'_> {
    fn participant(&self) -> &ParticipantId {
        &self.participant
    }
    fn open(&self, request: &SessionRequest<'_>) -> Result<ProtocolStep, CosignAbort> {
        self.validator.open(request, &self.ctx)
    }
    fn advance(&self, session_id: &SigningSessionId, message: &PeerMessage) -> Result<ProtocolStep, CosignAbort> {
        self.validator.advance(session_id, message)
    }
    fn abort(&self, session_id: &SigningSessionId) {
        self.validator.abort(session_id)
    }
}

/// A backend's user-side signer, as the driver uses it.
pub trait UserSide {
    /// `sw-user:<root hex>`.
    fn participant(&self) -> &ParticipantId;
    /// Start the user's side of a session over `participants` (the
    /// validators, then the user); returns its first messages.
    fn start(&self, session_id: &SigningSessionId, payload: &NativeSigningPayload, participants: &[ParticipantId], party: &UserParty) -> OicResult<Vec<PeerMessage>>;
    /// Feed one message; the user's share leaves only after `ledger` holds the claim.
    fn advance(&self, session_id: &SigningSessionId, message: &PeerMessage, ledger: &dyn OneTimeStateLedger) -> OicResult<ProtocolStep>;
    /// Messages the relay itself sends once every message in `seen` (all
    /// delivered so far) is delivered: FROST's round-2 signing package.
    /// Backends without a relay step return none.
    fn relay(&self, seen: &[PeerMessage], payload: &NativeSigningPayload, participants: &[ParticipantId]) -> OicResult<Vec<PeerMessage>>;
    /// Combine every party's share into the user key's signature.
    fn aggregate(&self, session_id: &SigningSessionId, shares: &[(ParticipantId, Bytes)]) -> OicResult<SignatureBytes>;
    /// Stop a session that will not finish.
    fn abort(&self, session_id: &SigningSessionId);
}

/// One party's refusal or failure in one session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AbortEvidence {
    pub session_id: Option<SigningSessionId>,
    pub party: ParticipantId,
    pub abort: CosignAbort,
}

/// A co-signed transaction, verified by the adapter under the user key.
#[derive(Clone, Debug)]
pub struct Cosigned {
    pub transaction: oic_adapter_api::SignedTransaction,
    /// The user key's signature over the candidate's one payload.
    pub signature: SignatureBytes,
    pub session_id: SigningSessionId,
    /// The validators that co-signed.
    pub validators: Vec<ParticipantId>,
    /// Refusals and failures of earlier attempts.
    pub aborts: Vec<AbortEvidence>,
}

/// No co-signature: every attempt's evidence, in order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotCosigned {
    pub aborts: Vec<AbortEvidence>,
}

impl fmt::Display for NotCosigned {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "not co-signed after {} refusals", self.aborts.len())?;
        if let Some(last) = self.aborts.last() {
            write!(f, "; last: {} ({})", last.party, last.abort)?;
        }
        Ok(())
    }
}

impl std::error::Error for NotCosigned {}

/// The user side of a co-sign.
pub struct CosignDriver<'a> {
    pub user: &'a dyn UserSide,
    /// The user's own one-time ledger.
    pub ledger: &'a dyn OneTimeStateLedger,
    pub adapter: &'a dyn ChainAdapter,
    /// Validators needed, `t`.
    pub threshold: usize,
}

impl CosignDriver<'_> {
    /// Co-sign `candidate` for the user's copy of the reservation.
    ///
    /// Runs [`check_candidate`] first, so a mismatch stops before anything
    /// reaches a validator or the user's ledger. Then tries the first `t`
    /// validators that have not failed; when an attempt fails, the parties
    /// it names (a backend's culprits, else the party that failed) are left
    /// out of the next attempt, until fewer than `t` remain. Session ids are
    /// `<session_prefix>/<attempt>`. Returns the assembled transaction,
    /// verified by the adapter under `ctx.key`.
    pub fn sign(
        &self,
        session_prefix: &str,
        candidate: &Candidate,
        ctx: &VerifyContext<'_>,
        reservation: &FinalizedReservation,
        validators: &[&dyn ValidatorLink],
    ) -> Result<Cosigned, NotCosigned> {
        let me = self.user.participant().clone();
        let mut aborts = Vec::new();
        let checked = check_candidate(self.adapter, candidate, ctx, reservation)
            .map_err(|abort| NotCosigned { aborts: vec![AbortEvidence { session_id: None, party: me.clone(), abort }] })?;
        let mut failed: BTreeSet<ParticipantId> = BTreeSet::new();
        for attempt in 1.. {
            let chosen: Vec<&dyn ValidatorLink> = validators.iter().copied().filter(|v| !failed.contains(v.participant())).take(self.threshold).collect();
            if chosen.len() < self.threshold {
                break;
            }
            let Some(session_id) = SigningSessionId::new(format!("{session_prefix}/{attempt}")) else {
                aborts.push(AbortEvidence { session_id: None, party: me.clone(), abort: CosignAbort::Session(OicError::invalid_request("session prefix is not a valid id")) });
                break;
            };
            match self.attempt(&session_id, candidate, &checked, &chosen) {
                Ok(signature) => match self.adapter.assemble_signed_transaction(candidate, ctx.key, std::slice::from_ref(&signature)) {
                    Ok(transaction) => {
                        let validators = chosen.iter().map(|v| v.participant().clone()).collect();
                        return Ok(Cosigned { transaction, signature, session_id, validators, aborts });
                    }
                    Err(e) => {
                        aborts.push(AbortEvidence { session_id: Some(session_id), party: me.clone(), abort: CosignAbort::Adapter(e) });
                        break;
                    }
                },
                Err(evidence) => {
                    // `attempt` blames only the chosen validators or the
                    // user, so every pass either leaves a validator out of
                    // the next subset or stops here.
                    let user_failed = evidence.iter().any(|a| a.party == me);
                    let before = failed.len();
                    failed.extend(evidence.iter().filter(|a| chosen.iter().any(|v| *v.participant() == a.party)).map(|a| a.party.clone()));
                    aborts.extend(evidence);
                    if user_failed || failed.len() == before {
                        break;
                    }
                }
            }
        }
        Err(NotCosigned { aborts })
    }

    /// One session with `chosen`; on failure, the evidence naming whom to
    /// leave out. Evidence only ever names a chosen validator or the user.
    /// A failed attempt aborts the validator sessions it opened and the user
    /// session it started, and nothing else: another call's session under
    /// the same id is left alone.
    fn attempt(
        &self,
        session_id: &SigningSessionId,
        candidate: &Candidate,
        checked: &CheckedCandidate,
        chosen: &[&dyn ValidatorLink],
    ) -> Result<SignatureBytes, Vec<AbortEvidence>> {
        let (mut opened, mut user_started) = (0, false);
        let result = self.run(session_id, candidate, checked, chosen, &mut opened, &mut user_started);
        if result.is_err() {
            for v in &chosen[..opened] {
                v.abort(session_id);
            }
            if user_started {
                self.user.abort(session_id);
            }
        }
        result
    }

    fn run(
        &self,
        session_id: &SigningSessionId,
        candidate: &Candidate,
        checked: &CheckedCandidate,
        chosen: &[&dyn ValidatorLink],
        opened: &mut usize,
        user_started: &mut bool,
    ) -> Result<SignatureBytes, Vec<AbortEvidence>> {
        let me = self.user.participant().clone();
        let mut participants: Vec<ParticipantId> = chosen.iter().map(|v| v.participant().clone()).collect();
        participants.push(me.clone());
        let is_validator = |p: &ParticipantId| chosen.iter().any(|v| v.participant() == p);
        let evidence = |parties: Vec<ParticipantId>, abort: CosignAbort| -> Vec<AbortEvidence> {
            parties.into_iter().map(|p| AbortEvidence { session_id: Some(session_id.clone()), party: p, abort: abort.clone() }).collect()
        };
        // A backend's culprits count only when they are chosen validators;
        // otherwise blame `fallback`. A reporter cannot name an outsider
        // (or the user) to keep itself in the next subset.
        let blame = |fallback: Vec<ParticipantId>, abort: CosignAbort| -> Vec<AbortEvidence> {
            let culprits: Vec<ParticipantId> = match &abort {
                CosignAbort::Session(e) => e.culprits.iter().filter(|p| is_validator(p)).cloned().collect(),
                _ => Vec::new(),
            };
            evidence(if culprits.is_empty() { fallback } else { culprits }, abort)
        };
        // The validators to blame for a refusal of message `m` by `receiver`:
        // the receiver, and the sender when it is a validator.
        let receiver_and_sender = |receiver: &ParticipantId, m: &PeerMessage| -> Vec<ParticipantId> {
            let mut out = vec![receiver.clone()];
            if is_validator(&m.from) && m.from != *receiver {
                out.push(m.from.clone());
            }
            out
        };
        let request = SessionRequest {
            session_id: session_id.clone(),
            wallet: checked.party.key.root_id,
            operation: checked.party.operation.clone(),
            candidate,
            participants: participants.clone(),
        };
        let mut queue = std::collections::VecDeque::new();
        let mut shares: Vec<(ParticipantId, Bytes)> = Vec::new();
        let mut absorb = |who: &ParticipantId, step: ProtocolStep, queue: &mut std::collections::VecDeque<PeerMessage>| match step {
            ProtocolStep::Send(m) => queue.extend(m),
            ProtocolStep::Share(s) => shares.push((who.clone(), s)),
            ProtocolStep::Waiting | ProtocolStep::Complete(_) | ProtocolStep::Aborted(_) => {}
        };
        for v in chosen {
            let step = v.open(&request).map_err(|a| blame(vec![v.participant().clone()], a))?;
            *opened += 1;
            absorb(v.participant(), step, &mut queue);
        }
        let first = self.user.start(session_id, &checked.payload, &participants, &checked.party).map_err(|e| evidence(vec![me.clone()], CosignAbort::Session(e)))?;
        *user_started = true;
        queue.extend(first);
        let mut seen = Vec::new();
        loop {
            while let Some(m) = queue.pop_front() {
                for v in chosen.iter().filter(|v| *v.participant() != m.from && m.to.as_ref().is_none_or(|to| to == v.participant())) {
                    let step = v.advance(session_id, &m).map_err(|a| blame(receiver_and_sender(v.participant(), &m), a))?;
                    absorb(v.participant(), step, &mut queue);
                }
                if m.from != me && m.to.as_ref().is_none_or(|to| *to == me) {
                    // The user's own slot conflict stops the driver; any other
                    // refusal of a validator's message is that validator's.
                    let sender = if is_validator(&m.from) { vec![m.from.clone()] } else { vec![me.clone()] };
                    let step = self.user.advance(session_id, &m, self.ledger).map_err(|e| match user_abort(e) {
                        a @ CosignAbort::SlotClaimed(_) => evidence(vec![me.clone()], a),
                        a => blame(sender.clone(), a),
                    })?;
                    let step = step_result(step).map_err(|a| blame(sender.clone(), a))?;
                    absorb(&me, step, &mut queue);
                }
                seen.push(m);
            }
            let relayed = self.user.relay(&seen, &checked.payload, &participants).map_err(|e| evidence(vec![me.clone()], CosignAbort::Session(e)))?;
            if relayed.is_empty() {
                break;
            }
            queue.extend(relayed);
        }
        if shares.len() < participants.len() {
            // A silent validator blocks every share; blame the ones that sent
            // nothing, else the validators without a share, else the user.
            let silent: Vec<ParticipantId> = chosen.iter().map(|v| v.participant().clone()).filter(|p| !seen.iter().any(|m| m.from == *p)).collect();
            let unshared: Vec<ParticipantId> = chosen.iter().map(|v| v.participant().clone()).filter(|p| !shares.iter().any(|(s, _)| s == p)).collect();
            let parties = if !silent.is_empty() {
                silent
            } else if !unshared.is_empty() {
                unshared
            } else {
                vec![me.clone()]
            };
            return Err(evidence(parties, CosignAbort::Stalled));
        }
        self.user.aggregate(session_id, &shares).map_err(|e| blame(vec![me.clone()], CosignAbort::Session(e)))
    }
}

/// A user-side ledger refusal is a slot conflict like a validator's.
fn user_abort(e: OicError) -> CosignAbort {
    match e.code {
        ErrorCode::ResourceConflict => CosignAbort::SlotClaimed(e),
        _ => CosignAbort::Session(e),
    }
}
