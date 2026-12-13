use oic_adapter_api::{AuthorizationTarget, ChainAdapter, ChainProfile, VerifyContext, check_evidence_scope, decoded_operation_hash, evidence_hash};
use oic_approval_verifier::{DisplayInputs, IndependentVerifier};
use oic_authorization_state::{
    AuthorityCommand, AuthorityConfig, AuthorityEvent, AuthorityOutput, AuthorityState, BudgetKey, ReserveRequest, SignatureObservation, apply,
};
use oic_canonical_encoding::{domain_hash, sha256};
use oic_domain_types::*;
use oic_policy_kernel::{
    asset_hash, chain_wallet_hash, destination_hash, evaluate, intent_hash, key_descriptor_hash, policy_hash, preview_hash, vault_hash,
    verify_grants, ExposureView, NativeFeeWindowExposure, PolicyInput, WindowExposure,
};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, sync::Arc};

/// Independently provisioned registry snapshot. Proposal bodies cannot replace
/// registry entries or enroll a profile, verifier, wallet, vault, asset or key.
/// Changing this snapshot requires a new, independently approved deployment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Registry {
    /// Enrolled chain profiles.
    pub profiles: Vec<ChainProfile>,
    /// Vaults.
    pub vaults: Vec<Vault>,
    /// Chain wallets.
    pub wallets: Vec<ChainWallet>,
    /// Key descriptors.
    pub keys: Vec<KeyDescriptor>,
    /// Registry assets.
    pub assets: Vec<Asset>,
    /// Registry destinations.
    pub destinations: Vec<CounterpartyDestination>,
    /// Chain observers whose signed quorum settles a reservation
    /// (`Command::RecordObservation`). Without it D2 refuses every settling
    /// observation (`Unsupported`). Omitted from the encoding when absent,
    /// so a registry without observers keeps its genesis hash. See
    /// [`crate::SettlementTrust`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settlement: Option<crate::SettlementTrust>,
}

/// Confidential reservation proof. Every derived field is independently
/// recomputed, including the envelope binding and the claimed kernel decision.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReserveCandidate {
    /// The reservation the proposer asks for.
    pub request: ReserveRequest,
    /// The envelope body the reservation must bind.
    pub envelope: AuthorizationEnvelopeBody,
    /// The native candidate, evidence, and grants every replica re-verifies.
    pub package: ApprovalPackage,
}

impl std::fmt::Debug for ReserveCandidate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ReserveCandidate([REDACTED])")
    }
}

/// One ordered D2 authority command.
///
/// The D2 application deliberately refuses raw D1 `Reserve`,
/// `RecordObservation` and `RecordSignature` commands: neither a proposer's
/// Allow, an unverified settlement, nor a claimed signature is proof. Submit
/// [`Command::Reserve`] with native evidence instead of a raw `Reserve`,
/// [`Command::RecordSignature`] with the aggregated signatures instead of a
/// raw `RecordSignature`, and [`Command::RecordObservation`] with an observer
/// quorum instead of a raw `RecordObservation`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub enum Command {
    /// An authorization-state command other than raw `Reserve`,
    /// `RecordObservation`, and `RecordSignature`, which are refused.
    Authority(Box<AuthorityCommand>),
    /// Reserve with native evidence that every replica re-verifies and
    /// re-evaluates.
    Reserve(Box<ReserveCandidate>),
    /// Order `SIGNATURE_OBSERVED` for a released reservation (RFC 0003 §5
    /// step 7). Every replica assembles the signed transaction from the
    /// retained native candidate and these signatures, verifies it with the
    /// pinned adapter, and derives the `SignatureObservation` itself; a
    /// proposer cannot name a transaction id or hash. Refused with the
    /// adapter's error for a signature that does not verify, `NotFound` for
    /// an unknown reservation, and `Conflict` before release or for a second,
    /// different signature. `tests/contracts.rs::
    /// record_signature_requires_a_natively_verifying_signature` shows the
    /// refusals, and `signer-net/tests/finalized.rs::
    /// gateway_drives_the_d2_lifecycle_through_replica_submission` orders one
    /// after a live FROST signing session.
    RecordSignature {
        /// The released reservation that was signed.
        reservation_id: ReservationId,
        /// The aggregated signatures to assemble into the transaction.
        signatures: Vec<SignatureBytes>,
    },
    /// Order a chain observation for the latest possibly issued revision of
    /// `candidate_id` in `family_id` (RFC 0003 §5 step 8), applying the same
    /// `record_observation` transition as D1.
    ///
    /// How to build it: read the family's [`ObservationLog::applied`] from
    /// finalized state and set `sequence` to one more, so each observation
    /// applies exactly once however often it is resubmitted. Another gateway
    /// may take the same sequence first: after the sequence is finalized,
    /// check that [`ObservationLog::entries`] holds this observation's
    /// [`observation_identity`], and resubmit with the next sequence if not.
    /// Every replica then checks:
    /// - `sequence` is exactly the next one (`Conflict` otherwise: a
    ///   resubmitted copy of an applied observation, or a stale one);
    /// - an observation naming a transaction names the one
    ///   `RecordSignature` ordered for that candidate (`Conflict` before a
    ///   signature is ordered, `ScopeMismatch` for another transaction);
    /// - `Finalized` and `DefinitivelyInvalidated` carry `attestations` from
    ///   at least the pinned [`crate::SettlementTrust`] threshold of distinct
    ///   observers, each signing this observation
    ///   ([`crate::same_settlement`]; `Unsupported` with no observers pinned,
    ///   `Unverifiable` below the threshold), and a `Finalized` state uses
    ///   the chain profile's finality commitment;
    /// - `DefinitivelyInvalidated` targets a candidate whose signature was
    ///   ordered (`Conflict` otherwise: its signed bytes are unknown to the
    ///   replicas), and every attestation's `proven_transactions` contains
    ///   that ordered signed-transaction hash (`ScopeMismatch` otherwise).
    ///
    /// `Submitted`, `Included`, `Reorged` and `Conflict` only move the
    /// lifecycle or quarantine the family and never release or settle
    /// exposure, so they need no attestations. Accepted settlement
    /// attestations are kept in [`ObservationLog::settlements`] for
    /// equivocation checks. `tests/contracts.rs::
    /// d2_settles_only_on_an_observer_quorum_like_d1` shows each rule.
    RecordObservation {
        family_id: OperationFamilyId,
        candidate_id: CandidateId,
        sequence: u64,
        observation: ChainObservation,
        attestations: Vec<crate::ObservationAttestation>,
    },
    /// Order attributable evidence that a pinned observer signed two
    /// contradicting settlements for one candidate. Every replica checks it
    /// with [`crate::ObserverEquivocation::verify`], keeps it once in
    /// [`ReplicatedState::observer_equivocations`] (a repeat is `Conflict`),
    /// and quarantines the family as D1 does for conflicting chain evidence.
    /// The family must exist with a possibly issued revision of the
    /// candidate (`NotFound` otherwise). `tests/contracts.rs::
    /// observer_equivocation_is_ordered_attributable_evidence` shows it.
    ReportObserverEquivocation(Box<crate::ObserverEquivocation>),
}

impl ObservationLog {
    /// How many observations applied; the next one must carry `applied() + 1`.
    pub fn applied(&self) -> u64 {
        self.entries.len() as u64
    }
}

/// What a `Command::RecordObservation` records per sequence:
/// `domain_hash("OIC/D2_OBSERVATION_ENTRY/v1", (candidate_id, observation))`.
/// Attestations are not part of it, so two gateways ordering the same
/// observation produce the same identity.
pub fn observation_identity(candidate_id: &CandidateId, observation: &ChainObservation) -> OicResult<Hash32> {
    domain_hash("OIC/D2_OBSERVATION_ENTRY/v1", &(candidate_id, observation))
}

/// Per-family record of D2 chain observations.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObservationLog {
    /// The [`observation_identity`] of each applied
    /// `Command::RecordObservation`, in order: entry `i` is sequence `i + 1`.
    /// A gateway reads it to learn whether its observation, or another one,
    /// took a sequence.
    pub entries: Vec<Hash32>,
    /// The attestations every applied settling observation carried.
    pub settlements: Vec<crate::ObservationAttestation>,
}

/// Ordered D2 state: the authorization-state authority state plus the retained
/// reservations. Produce successors only with [`Executor::execute`]; its
/// [`hash`](Self::hash) is what blocks commit to through `state_hash`. `Debug`
/// is redacted.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplicatedState {
    /// Authorization-state authority state.
    pub authority: AuthorityState,
    /// Retained so Release is reverified from actual bytes under ordered state.
    pub reservations: BTreeMap<ReservationId, ReserveCandidate>,
    /// D2 chain observations per family. Omitted while empty so earlier
    /// states keep their hash.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub observations: BTreeMap<OperationFamilyId, ObservationLog>,
    /// Ordered observer equivocation evidence, each kept once.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub observer_equivocations: Vec<crate::ObserverEquivocation>,
}

impl ReplicatedState {
    /// Domain-separated hash of the whole state.
    pub fn hash(&self) -> OicResult<Hash32> {
        domain_hash("OIC/REPLICATED_AUTHORITY_STATE/v1", self)
    }
}

impl std::fmt::Debug for ReplicatedState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ReplicatedState([REDACTED])")
    }
}

/// Pure execution; no receipt key, wall clock, storage, consensus vote or I/O.
/// All replicas and followers must independently pin the same configuration.
#[derive(Clone)]
pub struct Executor {
    /// Authority configuration; no receipt key is used.
    pub authority: AuthorityConfig,
    /// The pinned registry snapshot.
    pub registry: Registry,
    /// Pinned chain adapters; their manifests enter every state hash.
    pub adapters: BTreeMap<AdapterId, Arc<dyn ChainAdapter>>,
}

impl Executor {
    /// Pin all execution configuration in the genesis and every successor root.
    /// An adapter manifest is only as trustworthy as its independently pinned
    /// build; a proposer cannot select adapters or their manifests.
    pub fn state_hash(&self, state: &ReplicatedState) -> OicResult<Hash32> {
        let config = &self.authority;
        let manifests: Vec<_> = self.adapters.iter().map(|(id, adapter)| (id, adapter.manifest())).collect();
        domain_hash("OIC/D2_EXECUTION/v1", &(
            &config.institution_id, &config.environment_id, &config.authority_key_id,
            &config.admin_keys, config.admin_quorum, &config.freeze_responders,
            config.release_receipt_ttl_seconds, config.max_clock_skew_seconds,
            &self.registry, manifests, state,
        ))
    }

    /// Apply an atomic command batch against the specific parent's state. A
    /// failed command yields no successor, output, or committed partial batch.
    pub fn execute(&self, mut state: ReplicatedState, commands: &[Command], now: UnixSeconds) -> OicResult<(ReplicatedState, Vec<AuthorityOutput>, Vec<AuthorityEvent>)> {
        let mut outputs = Vec::new();
        let mut events = Vec::new();
        for command in commands {
            let command = match command {
                Command::Authority(command) => {
                    match command.as_ref() {
                        AuthorityCommand::Reserve { .. } | AuthorityCommand::RecordObservation { .. } | AuthorityCommand::RecordSignature { .. } => {
                            return Err(OicError::invalid_request("D2 requires independently verifiable native evidence"));
                        }
                        // A screening or co-signer verdict carries no signature a
                        // replica can check, so a proposer could fabricate a Pass
                        // or a final Fail. Screened vaults therefore fail closed
                        // under D2; a co-signer's signed grant still applies.
                        AuthorityCommand::RecordCheck { .. } => {
                            return Err(OicError::invalid_request("D2 does not accept unauthenticated pre-sign check verdicts"));
                        }
                        AuthorityCommand::Release { request } => {
                            let record = state.authority.reservations.get(&request.reservation_id)
                                .ok_or_else(|| OicError::new(ErrorCode::NotFound, "reservation absent"))?;
                            if record.state == oic_authorization_state::ReservationState::Reserved {
                                let proof = state.reservations.get(&request.reservation_id)
                                    .ok_or_else(|| OicError::unverifiable("reservation lacks native proof"))?;
                                self.verify_reserve(&state.authority, proof, now)?;
                            }
                        }
                        _ => {}
                    }
                    *command.clone()
                }
                Command::Reserve(proof) => {
                    self.verify_reserve(&state.authority, proof, now)?;
                    state.reservations.insert(proof.envelope.budget_reservation_id.clone(), *proof.clone());
                    AuthorityCommand::Reserve { request: proof.request.clone() }
                }
                Command::RecordSignature { reservation_id, signatures } => AuthorityCommand::RecordSignature {
                    reservation_id: reservation_id.clone(),
                    observation: self.verify_signature(&state, reservation_id, signatures)?,
                },
                Command::RecordObservation { family_id, candidate_id, sequence, observation, attestations } => {
                    self.verify_observation(&state, family_id, candidate_id, *sequence, observation, attestations)?;
                    let identity = observation_identity(candidate_id, observation)?;
                    let log = state.observations.entry(family_id.clone()).or_default();
                    log.entries.push(identity);
                    if crate::needs_quorum(observation) {
                        log.settlements.extend(attestations.iter().cloned());
                    }
                    AuthorityCommand::RecordObservation { family_id: family_id.clone(), candidate_id: candidate_id.clone(), observation: observation.clone() }
                }
                Command::ReportObserverEquivocation(evidence) => {
                    let trust = self.registry.settlement.as_ref().ok_or_else(|| OicError::unsupported("no settlement observers pinned"))?;
                    let observer = evidence.verify(trust, &self.authority.institution_id, &self.authority.environment_id)?;
                    if state.observer_equivocations.contains(evidence) {
                        return Err(OicError::new(ErrorCode::Conflict, "observer equivocation already recorded"));
                    }
                    let body = &evidence.first.body;
                    Self::possibly_issued(&state, &body.operation_family_id, &body.candidate_id)?;
                    state.observer_equivocations.push(*evidence.clone());
                    AuthorityCommand::RecordObservation {
                        family_id: body.operation_family_id.clone(),
                        candidate_id: body.candidate_id.clone(),
                        observation: ChainObservation::Conflict {
                            sources: vec![],
                            detail: format!("settlement observer {} signed contradicting settlements", observer),
                        },
                    }
                }
            };
            let (authority, output, emitted) = apply(&self.authority, state.authority, command, now)?;
            state.authority = authority;
            outputs.push(output);
            events.extend(emitted);
        }
        Ok((state, outputs, events))
    }

    /// The reservation of the latest possibly issued revision of
    /// `candidate_id` in `family_id`, the one D1's `record_observation`
    /// applies an observation to.
    fn possibly_issued<'a>(state: &'a ReplicatedState, family_id: &OperationFamilyId, candidate_id: &CandidateId) -> OicResult<&'a ReservationId> {
        state
            .authority
            .families
            .get(family_id)
            .ok_or_else(|| OicError::new(ErrorCode::NotFound, "operation family not found"))?
            .candidates
            .iter()
            .rev()
            .find(|c| &c.candidate_id == candidate_id && c.possibly_issued)
            .map(|c| &c.reservation_id)
            .ok_or_else(|| OicError::new(ErrorCode::NotFound, "no possibly issued candidate with this id in the family"))
    }

    /// The replica-side checks of `Command::RecordObservation`; see its docs.
    fn verify_observation(
        &self,
        state: &ReplicatedState,
        family_id: &OperationFamilyId,
        candidate_id: &CandidateId,
        sequence: u64,
        observation: &ChainObservation,
        attestations: &[crate::ObservationAttestation],
    ) -> OicResult<()> {
        let applied = state.observations.get(family_id).map_or(0, ObservationLog::applied);
        if Some(sequence) != applied.checked_add(1) {
            return Err(OicError::new(ErrorCode::Conflict, "observation sequence is not the next one for this family"));
        }
        let rid = Self::possibly_issued(state, family_id, candidate_id)?;
        let record = state.authority.reservations.get(rid).ok_or_else(|| OicError::internal("reservation missing"))?;
        let tx_id = match observation {
            ChainObservation::Submitted { tx_id, .. }
            | ChainObservation::Included { tx_id, .. }
            | ChainObservation::Finalized { tx_id, .. }
            | ChainObservation::Reorged { tx_id, .. } => Some(tx_id),
            ChainObservation::DefinitivelyInvalidated { .. } | ChainObservation::Conflict { .. } => None,
        };
        if let Some(tx_id) = tx_id {
            let signed = record
                .observed_signature
                .as_ref()
                .ok_or_else(|| OicError::new(ErrorCode::Conflict, "order RecordSignature before observing its transaction"))?;
            if &signed.signed_tx_id != tx_id {
                return Err(OicError::scope("observation names a transaction other than the ordered signature's"));
            }
        }
        if !crate::needs_quorum(observation) {
            return Ok(());
        }
        let trust = self.registry.settlement.as_ref().ok_or_else(|| OicError::unsupported("no settlement observers pinned"))?;
        trust.verify_quorum(attestations, &self.authority.institution_id, &self.authority.environment_id, family_id, candidate_id, observation)?;
        if let ChainObservation::DefinitivelyInvalidated { .. } = observation {
            let target = record
                .observed_signature
                .as_ref()
                .ok_or_else(|| OicError::new(ErrorCode::Conflict, "order RecordSignature before proving its invalidation"))?;
            if attestations.iter().any(|a| !a.body.proven_transactions.contains(&target.signed_transaction_hash)) {
                return Err(OicError::scope("an invalidation attestation does not prove the target candidate's signed transaction"));
            }
        }
        if let ChainObservation::Finalized { state: reference, .. } = observation {
            let proof = state.reservations.get(rid).ok_or_else(|| OicError::unverifiable("reservation lacks native proof"))?;
            let profile = self
                .registry
                .profiles
                .iter()
                .find(|p| p.chain_profile_id == proof.package.candidate.chain_profile_id)
                .ok_or_else(|| OicError::scope("chain profile not pinned"))?;
            if reference.commitment != profile.finality_commitment {
                return Err(OicError::stale_evidence("finalized observation is not at the profile's finality commitment"));
            }
        }
        Ok(())
    }

    /// Assemble and natively verify the signed transaction for a retained
    /// reservation proof, then derive the observation from verified bytes.
    fn verify_signature(&self, state: &ReplicatedState, reservation_id: &ReservationId, signatures: &[SignatureBytes]) -> OicResult<SignatureObservation> {
        if !state.authority.reservations.contains_key(reservation_id) {
            return Err(OicError::new(ErrorCode::NotFound, "reservation absent"));
        }
        let proof = state.reservations.get(reservation_id).ok_or_else(|| OicError::unverifiable("reservation lacks native proof"))?;
        let p = &proof.package;
        let adapter = self.adapters.get(&p.candidate.adapter_id).ok_or_else(|| OicError::unsupported("adapter not pinned"))?;
        let signed = adapter.assemble_signed_transaction(&p.candidate, &p.key, signatures)?;
        let verified = adapter.verify_signed_transaction(&signed, &p.candidate, &p.key)?;
        Ok(SignatureObservation {
            envelope_body_hash: proof.request.envelope_body_hash,
            signer_session_id: proof.request.signer_session_id.clone(),
            signed_tx_id: verified.signed.chain_tx_id.clone(),
            signed_transaction_hash: sha256(verified.signed.signed_bytes.as_slice()),
        })
    }

    fn verify_reserve(&self, state: &AuthorityState, proof: &ReserveCandidate, now: UnixSeconds) -> OicResult<()> {
        let p = &proof.package;
        let b = &proof.envelope;
        let r = &proof.request;
        let policy = state.policy.as_ref().ok_or_else(|| OicError::new(ErrorCode::StalePolicy, "no active D2 policy"))?;
        if p.schema_version != ApprovalPackage::SCHEMA_VERSION || &p.policy != policy
            || !self.registry.vaults.contains(&p.vault) || !self.registry.wallets.contains(&p.wallet)
            || !self.registry.keys.contains(&p.key) || !self.registry.assets.contains(&p.asset)
            || !self.registry.destinations.contains(&p.destination)
        {
            return Err(OicError::scope("proposal differs from committed policy or pinned registry"));
        }
        if p.intent.institution_id != self.authority.institution_id || p.intent.environment_id != self.authority.environment_id
            || p.candidate.operation_family_id != oic_authorization_state::family_id_for(&p.intent.intent_id)?
        {
            return Err(OicError::scope("candidate authority scope or family differs"));
        }
        // Grants bind the registered intent hash, but a zero-approval rule has no
        // grants: without this check another intent body could reserve under the id.
        let registered = state.intents.get(&p.intent.intent_id).ok_or_else(|| OicError::new(ErrorCode::NotFound, "intent not registered"))?;
        if registered.intent_hash != intent_hash(&p.intent)? {
            return Err(OicError::scope("proposal intent differs from the registered intent"));
        }
        let profile = self.registry.profiles.iter().find(|profile| profile.chain_profile_id == p.intent.chain_profile_id)
            .ok_or_else(|| OicError::scope("chain profile not pinned"))?;
        let adapter = self.adapters.get(&profile.adapter_id).ok_or_else(|| OicError::unsupported("adapter not pinned"))?;
        // The roster ordered roster changes put in force, which signed the
        // active policy, not the genesis administrators.
        let roster = oic_authorization_state::admin_roster_in_force(&self.authority, state);
        let verifier = IndependentVerifier::new(self.adapters.clone(), self.registry.profiles.clone(), roster.admin_keys, roster.admin_quorum);
        let display = verifier.render(&DisplayInputs {
            intent: &p.intent, candidate: &p.candidate, wallet: &p.wallet, key: &p.key, vault: &p.vault,
            asset: &p.asset, destination: &p.destination, policy, evidence: &p.evidence,
        }, now)?;
        if !display.destination_matches_registry {
            return Err(OicError::policy_denied("decoded destination differs from registry"));
        }
        check_evidence_scope(profile, &p.evidence, Some(now))?;
        let context = VerifyContext { profile, wallet: &p.wallet, key: &p.key, asset: &p.asset, destination: &p.destination, evidence: &p.evidence };
        // Bytes that decode to a cancellation are verified only as one.
        let target = if adapter.decode_candidate(&p.candidate, &context)?.is_cancellation() {
            AuthorizationTarget::Cancellation(&p.intent)
        } else {
            AuthorizationTarget::Intent(&p.intent)
        };
        let verified = adapter.verify_candidate(&p.candidate, &target, &context)?;
        if decoded_operation_hash(&verified.decoded)? != verified.decoded_operation_hash
            || verified.signing_payloads != p.candidate.signing_payloads
        {
            return Err(OicError::unverifiable("native candidate verification is inconsistent"));
        }
        let enrolled = state.ordered_approvals.as_ref().ok_or_else(|| OicError::invalid_request("D2 requires ordered approval enrollment"))?;
        let approvers: Vec<_> = enrolled.credentials.values().filter_map(|entry| entry.credential.clone()).collect();
        verify_grants(&r.grants, &approvers, now)?;
        let preview = preview_hash(&p.candidate.candidate_id, p.candidate.candidate_revision, verified.decoded_operation_hash, evidence_hash(&p.evidence)?);
        // Remove only this exact candidate's existing reservation for idempotent
        // verification/release; every other outstanding exposure remains charged.
        let mut accounting = state.clone();
        accounting.reservations.remove(&b.budget_reservation_id);
        let mut exposure = ExposureView::default();
        for rule in &policy.rules {
            for limit in &rule.rolling_limits {
                for asset in self.registry.assets.iter().map(|asset| &asset.asset_id) {
                    if exposure.find(asset, limit.window_seconds).is_some() { continue; }
                    let budget = BudgetKey::Asset { asset_id: asset.clone() };
                    exposure.windows.push(WindowExposure {
                        asset_id: asset.clone(), window_seconds: limit.window_seconds,
                        settled: accounting.settled_in_window(&p.vault.vault_id, &budget, limit.window_seconds, now)
                            .ok_or_else(|| OicError::policy_denied("settled exposure overflow"))?,
                        outstanding: accounting.outstanding(&p.vault.vault_id, &budget)
                            .ok_or_else(|| OicError::policy_denied("outstanding exposure overflow"))?,
                    });
                }
            }
        }
        let fee_networks: std::collections::BTreeSet<&NetworkId> =
            verified.claims.native_fees.iter().map(|f| &f.network_id).chain([&p.asset.network_id]).collect();
        for rule in &policy.rules {
            for limit in &rule.rolling_native_fee_limits {
                for network_id in &fee_networks {
                    if exposure.find_native_fee(network_id, limit.window_seconds).is_some() { continue; }
                    let budget = BudgetKey::NativeFee { network_id: (*network_id).clone() };
                    exposure.native_fee_windows.push(NativeFeeWindowExposure {
                        network_id: (*network_id).clone(), window_seconds: limit.window_seconds,
                        settled: accounting.settled_in_window(&p.vault.vault_id, &budget, limit.window_seconds, now)
                            .ok_or_else(|| OicError::policy_denied("settled fee exposure overflow"))?,
                        outstanding: accounting.outstanding(&p.vault.vault_id, &budget)
                            .ok_or_else(|| OicError::policy_denied("outstanding fee exposure overflow"))?,
                    });
                }
            }
        }
        let decision = evaluate(&PolicyInput {
            policy, policy_hash: state.policy_hash, expected_policy_epoch: state.policy_epoch,
            intent: &p.intent, intent_hash: intent_hash(&p.intent)?, verified: &verified, grants: &r.grants,
            destination: &p.destination, asset: &p.asset, vault: &p.vault, evidence: &p.evidence,
            freshness: FreshnessContext { now }, exposure: &exposure,
            candidate_id: &p.candidate.candidate_id, candidate_revision: p.candidate.candidate_revision, preview_hash: preview,
        });
        if !decision.is_allow() || decision != r.policy_decision {
            return Err(OicError::policy_denied("replica policy evaluation rejects proposer's decision"));
        }
        // Reconstruct from independently verified inputs, not a builder result.
        // This keeps the execution boundary independent of signer/service code.
        let manifest = adapter.manifest();
        let expected = AuthorizationEnvelopeBody {
            institution_id: p.intent.institution_id.clone(), environment_id: p.intent.environment_id.clone(),
            vault_id: p.vault.vault_id.clone(), chain_wallet_id: p.wallet.chain_wallet_id.clone(),
            intent_id: p.intent.intent_id.clone(), intent_hash: intent_hash(&p.intent)?,
            operation_family_id: p.candidate.operation_family_id.clone(), candidate_id: p.candidate.candidate_id.clone(), candidate_revision: p.candidate.candidate_revision,
            chain_profile_id: profile.chain_profile_id.clone(), chain_profile_hash: profile.hash()?,
            key_id: p.key.key_id.clone(), key_epoch: p.key.key_epoch, public_key_hash: domain_hash(domains::PUBLIC_KEY, &p.key.public_key)?,
            adapter_id: manifest.adapter_id, adapter_version: manifest.adapter_version, verifier_build_hash: manifest.verifier_build_hash,
            policy_id: policy.policy_id.clone(), policy_epoch: policy.policy_epoch, policy_hash: policy_hash(policy)?, allowlist_version: policy.allowlist_version,
            native_unsigned_bytes: p.candidate.native_unsigned_bytes.clone(), native_signing_payloads: verified.signing_payloads.clone(),
            decoded_operation_hash: verified.decoded_operation_hash, evidence_bundle_hash: evidence_hash(&p.evidence)?, destination_hash: destination_hash(&p.destination)?,
            asset_hash: asset_hash(&p.asset)?, wallet_hash: chain_wallet_hash(&p.wallet)?,
            vault_hash: vault_hash(&p.vault)?, key_descriptor_hash: key_descriptor_hash(&p.key)?,
            approval_grants: r.grants.clone(), budget_reservation_id: oic_authorization_state::reservation_id_for(&r.family_id, &r.candidate_id, r.candidate_revision)?,
            reservation_version: 1, resource_reservations: verified.claims.resources.clone(), maximum_asset_outflows: verified.claims.asset_outflows.clone(),
            maximum_native_fees: verified.claims.native_fees.clone(), issuance_deadline: r.issuance_deadline,
            expected_chain_validity_constraints: adapter.validity_constraints(&p.candidate, &p.evidence)?, signer_session_id: r.signer_session_id.clone(),
            participant_set: b.participant_set.clone(),
        };
        let participants: std::collections::BTreeSet<_> = b.participant_set.iter().collect();
        if expected != *b || b.participant_set.len() != participants.len() || participants.len() < usize::from(p.key.threshold)
            || !b.participant_set.iter().all(|participant| p.key.participants.contains(participant))
            || r.envelope_body_hash != domain_hash(domains::AUTHORIZATION, b)?
            || r.family_id != p.candidate.operation_family_id || r.candidate_id != p.candidate.candidate_id
            || r.candidate_revision != p.candidate.candidate_revision || r.intent_id != p.intent.intent_id
            || r.vault_id != p.vault.vault_id || r.claims != verified.claims
            || r.policy_epoch != state.policy_epoch || r.policy_hash != policy_hash(policy)?
        {
            return Err(OicError::scope("reservation or envelope differs from native verification"));
        }
        Ok(())
    }
}
