//! Envelope verification (`Signer::verify_envelope`), in the binding order
//! documented on [`crate::Signer::verify_envelope`]. Every check fails closed.

use crate::{envelope_body_hash, public_key_hash, D1Authority, Signer, SigningMaterials, TrustRoots, VerifiedEnvelope};
use oic_adapter_api::{check_evidence_scope, decoded_operation_hash, evidence_hash, AuthorizationTarget, ChainAdapter, ChainProfile, VerifyContext};
use oic_approval_verifier::verify_grants;
use oic_authorization_state::{claims_hash, reservation_id_for, verify_receipt, ReceiptExpectation};
use oic_domain_types::*;
use oic_crypto_provider::{user_key_network, user_participant_id, UserKeyId};
use oic_policy_kernel::{
    asset_hash, chain_wallet_hash, destination_hash, evaluate, intent_hash, key_descriptor_hash, policy_hash, preview_hash, vault_hash,
    verify_destination_admin_signatures, verify_policy_admin_signatures,
    Decision, ExposureView, NativeFeeWindowExposure, PolicyInput, ReasonCode, WindowExposure,
};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

fn ensure(cond: bool, err: impl FnOnce() -> OicError) -> OicResult<()> {
    if cond {
        Ok(())
    } else {
        Err(err())
    }
}

fn scope(detail: &str) -> impl FnOnce() -> OicError + '_ {
    move || OicError::scope(detail)
}

fn code(code: ErrorCode, detail: &str) -> impl FnOnce() -> OicError + '_ {
    move || OicError::new(code, detail)
}

/// What this signer derived for the reservation it is asked to honour.
pub(crate) struct ReservationCommitment<'a> {
    pub envelope_body_hash: Hash32,
    pub intent_hash: Hash32,
    pub rule_id: &'a str,
    pub claims_hash: Hash32,
}

/// What a receipt (reserved or release) must bind, besides its kind.
pub(crate) struct ReceiptBinding<'a> {
    pub kind: ReceiptKind,
    pub envelope_body_hash: Hash32,
    pub signer_session_id: &'a SigningSessionId,
    pub candidate_id: &'a CandidateId,
    pub candidate_revision: u32,
    pub reservation_id: &'a ReservationId,
    pub reservation_version: u32,
    pub policy_epoch: Epoch,
    pub intent_hash: Hash32,
    pub rule_id: &'a str,
    pub claims_hash: Hash32,
}

impl Signer {
    /// Shared authority-receipt check: issuing key, signature, kind, envelope
    /// and session binding, candidate, policy epoch, institution/environment,
    /// reservation identity, and validity window (with bounded clock skew on
    /// `issued_at` only; expiry is never extended).
    ///
    /// `authority` is the D1 authority key to check against: the one in
    /// force when a session opens, the one the session recorded afterwards.
    /// `roots` is the caller's trust snapshot (for the clock-skew bound).
    pub(crate) fn check_receipt(&self, r: &AuthorityReceipt, authority: &D1Authority, want: &ReceiptBinding<'_>, now: UnixSeconds, roots: &TrustRoots) -> OicResult<()> {
        let rb = &r.body;
        ensure(r.authority_key_id == authority.key_id, || {
            OicError::invalid_signature(format!("receipt issued by authority key {} which is not the enrolled authority key", r.authority_key_id))
        })?;
        // A receipt over a different envelope body is a signature that does not
        // cover this envelope: report it as such, whatever else differs.
        ensure(rb.envelope_body_hash == want.envelope_body_hash, || {
            OicError::invalid_signature("authority receipt signature does not cover this envelope body")
        })?;
        let effective_now = if rb.issued_at > now {
            ensure(
                rb.issued_at.0 <= now.0.saturating_add(roots.max_clock_skew_seconds),
                scope("receipt issued in the future beyond the permitted clock skew"),
            )?;
            rb.issued_at
        } else {
            now
        };
        verify_receipt(
            r,
            &authority.pubkey,
            &ReceiptExpectation {
                kind: want.kind,
                envelope_body_hash: want.envelope_body_hash,
                signer_session_id: want.signer_session_id.clone(),
                candidate_id: want.candidate_id.clone(),
                candidate_revision: want.candidate_revision,
                now: effective_now,
                policy_epoch: want.policy_epoch,
            },
        )?;
        ensure(now < rb.expires_at, scope("receipt expired"))?;
        ensure(
            rb.institution_id == self.identity.institution_id && rb.environment_id == self.identity.environment_id,
            scope("receipt belongs to another institution or environment"),
        )?;
        ensure(
            &rb.reservation_id == want.reservation_id && rb.reservation_version == want.reservation_version,
            scope("receipt is for a different reservation or reservation version"),
        )?;
        // The authority charged limits with the claims and rule it was sent.
        // They must be exactly what this signer derived, or its shared-exposure
        // check did not cover this transaction.
        ensure(rb.intent_hash == want.intent_hash, scope("authority reserved a different intent than this envelope's intent"))?;
        ensure(rb.rule_id == want.rule_id, || {
            OicError::scope(format!(
                "authority charged policy rule {} but this signer's evaluation selects rule {}",
                rb.rule_id, want.rule_id
            ))
        })?;
        ensure(rb.claims_hash == want.claims_hash, scope("authority reserved claims that differ from this transaction's verified claims"))?;
        Ok(())
    }

    /// Verify `env` against the trust in force; also returns the D1
    /// authority key its Reserved receipt was checked against.
    pub(crate) fn verify_inner(&self, env: &AuthorizationEnvelope, m: &SigningMaterials, now: UnixSeconds) -> OicResult<(VerifiedEnvelope, D1Authority)> {
        if self.finalized.is_some() {
            return Err(OicError::new(ErrorCode::SessionRejected, "D2 signer requires locally finalized authorization, not a D1 receipt"));
        }
        let roots = self.roots();
        let authority = D1Authority { key_id: roots.governance().authority_key_id.clone(), pubkey: roots.governance().authority_pubkey };
        // One snapshot for the whole verification: the authority key, the
        // approvers and every policy, destination and profile check come
        // from the same configuration even if a trust change activates now.
        let v = self.verify_body(&env.body, m, now, &roots, &roots.governance().approvers, |derived| {
            let b = &env.body;
            self.check_receipt(
                &env.authorization_state_receipt,
                &authority,
                &ReceiptBinding {
                    kind: ReceiptKind::Reserved,
                    envelope_body_hash: derived.envelope_body_hash,
                    signer_session_id: &b.signer_session_id,
                    candidate_id: &b.candidate_id,
                    candidate_revision: b.candidate_revision,
                    reservation_id: &b.budget_reservation_id,
                    reservation_version: b.reservation_version,
                    policy_epoch: b.policy_epoch,
                    intent_hash: derived.intent_hash,
                    rule_id: derived.rule_id,
                    claims_hash: derived.claims_hash,
                },
                now,
                &roots,
            )
        })?;
        Ok((v, authority))
    }

    pub(crate) fn verify_body(
        &self,
        b: &AuthorizationEnvelopeBody,
        m: &SigningMaterials,
        now: UnixSeconds,
        roots: &TrustRoots,
        enrolled: &[oic_approval_verifier::ApproverCredential],
        check_reservation: impl FnOnce(&ReservationCommitment<'_>) -> OicResult<()>,
    ) -> OicResult<VerifiedEnvelope> {
        let id = &self.identity;

        // ---- 1. Scope: this signer's loaded key and participation -----------
        ensure(
            b.institution_id == id.institution_id && b.environment_id == id.environment_id,
            scope("envelope is for another institution or environment"),
        )?;
        ensure(b.key_id == m.key.key_id && b.key_epoch == m.key.key_epoch, scope("envelope key id/epoch does not match the key descriptor"))?;
        let (loaded, has_users) = {
            let keys = self.keys.lock();
            (keys.get(&b.key_id).cloned(), keys.values().any(|d| user_key_network(d).as_ref() == Some(&b.key_id)))
        };
        let loaded = loaded.ok_or_else(|| OicError::scope(format!("key {} is not loaded in this signer", b.key_id)))?;
        // A network key whose user key is loaded here signs only for that
        // user key, with the user party: a signature under X_net on z' is one
        // under X_u on a digest the user computes (ECDSA findings, section
        // 5.2). Network-owned funds use a separate key.
        ensure(
            !has_users,
            code(ErrorCode::ScopeMismatch, "the key is the network key of a loaded user key; validators alone never sign under it"),
        )?;
        ensure(loaded == m.key, scope("key descriptor differs from the descriptor loaded in this signer"))?;
        ensure(b.participant_set.contains(&id.participant_id), scope("this signer is not in the envelope participant set"))?;
        let distinct: BTreeSet<&ParticipantId> = b.participant_set.iter().collect();
        ensure(distinct.len() == b.participant_set.len(), scope("participant set contains duplicates"))?;
        // A user key co-signs with exactly its own user party; the other
        // members are validators of the network key.
        let user = match user_key_network(&m.key) {
            Some(_) => Some(user_participant_id(&UserKeyId::parse(&m.key.key_id)?.root_id)),
            None => None,
        };
        if let Some(party) = &user {
            ensure(
                b.participant_set.contains(party),
                code(ErrorCode::ScopeMismatch, "a user-share session needs the user party in the participant set; validators alone never sign for a user key"),
            )?;
        }
        let validators: Vec<&ParticipantId> = b.participant_set.iter().filter(|p| Some(*p) != user.as_ref()).collect();
        ensure(validators.iter().all(|p| m.key.participants.contains(p)), scope("participant set includes a non-member of the key"))?;
        ensure(validators.len() >= usize::from(m.key.threshold), scope("participant set is smaller than the key threshold"))?;

        // ---- 1 to 7. The checks an independent verifier also runs -------------
        let Derived { verified, decision, approvers, intent_hash: ih } =
            derive((&id.institution_id, &id.environment_id), roots, &self.adapters, b, m, now, enrolled)?;
        let rule_id = match &decision {
            Decision::Allow { rule_id } => rule_id.clone(),
            Decision::RequireApprovals { required, satisfied, .. } => {
                return Err(OicError::new(ErrorCode::ApprovalRequired, format!("policy requires {required} approvals; {satisfied} valid")));
            }
            Decision::Deny { reasons } => return Err(deny_error(reasons)),
        };

        // ---- 8. Authority reserved receipt ---------------------------------------
        let rid = reservation_id_for(&b.operation_family_id, &b.candidate_id, b.candidate_revision)?;
        ensure(b.budget_reservation_id == rid, scope("envelope reservation id is not the reservation for this candidate revision"))?;
        let ebh = envelope_body_hash(b)?;
        check_reservation(&ReservationCommitment { envelope_body_hash: ebh, intent_hash: ih, rule_id: &rule_id, claims_hash: claims_hash(&verified.claims)? })?;
        ensure(b.issuance_deadline >= now, code(ErrorCode::PolicyDenied, "issuance deadline has passed"))?;

        // ---- 9. Payload selection -------------------------------------------------
        let mine: Vec<&NativeSigningPayload> =
            verified.signing_payloads.iter().filter(|p| p.required_key_id == b.key_id && p.scheme_id == self.backend.scheme).collect();
        if mine.is_empty() {
            return Err(OicError::unsupported("no signing payload for this key under the backend's scheme"));
        }
        let payloads: Vec<NativeSigningPayload> = mine.into_iter().cloned().collect();
        if payloads.iter().enumerate().any(|(i, p)| payloads[..i].iter().any(|q| q.payload_index == p.payload_index)) {
            return Err(OicError::unverifiable("two signing payloads for this key share a payload index"));
        }

        Ok(VerifiedEnvelope { envelope_body_hash: ebh, verified, decision, approvers, payloads })
    }
}

/// Everything steps 1 to 7 derive from a body and its materials, before any
/// authority evidence, loaded key, or participant check.
pub(crate) struct Derived {
    pub verified: VerifiedOperation,
    pub decision: Decision,
    pub approvers: Vec<CredentialId>,
    pub intent_hash: Hash32,
}

/// Steps 1 to 7 of envelope verification for the institution and environment
/// in `scope_id`: material, profile, evidence, adapter, policy, destination,
/// grant, native re-derivation, and kernel checks. The kernel decision is
/// returned, not enforced. Shared by [`Signer::verify_body`] and the keyless
/// [`crate::PolicyVerifier`], so a verifier attests with exactly the checks a
/// signer runs.
#[allow(clippy::too_many_arguments)]
pub(crate) fn derive(
    scope_id: (&InstitutionId, &EnvironmentId),
    roots: &TrustRoots,
    adapters: &BTreeMap<AdapterId, Arc<dyn ChainAdapter>>,
    b: &AuthorizationEnvelopeBody,
    m: &SigningMaterials,
    now: UnixSeconds,
    enrolled: &[oic_approval_verifier::ApproverCredential],
) -> OicResult<Derived> {
    let cand = &m.candidate;

    // ---- 1. Scope ------------------------------------------------------
    ensure(
        b.institution_id == *scope_id.0 && b.environment_id == *scope_id.1,
        scope("envelope is for another institution or environment"),
    )?;
    ensure(b.key_id == m.key.key_id && b.key_epoch == m.key.key_epoch, scope("envelope key id/epoch does not match the key descriptor"))?;
    ensure(
        m.key.institution_id == *scope_id.0 && m.key.environment_id == *scope_id.1,
        scope("key belongs to another institution or environment"),
    )?;
    ensure(b.public_key_hash == public_key_hash(&m.key.public_key)?, scope("envelope public_key_hash does not match the key's public key"))?;
    // The envelope commits to the exact enrolled key descriptor, asset,
    // wallet, and vault (RFC 0001 §2 I2/I3): a coordinator supplying a
    // forged-but-internally-consistent materials set fails these hash
    // checks even when no human approval binds the package.
    ensure(key_descriptor_hash(&m.key)? == b.key_descriptor_hash, scope("key descriptor does not hash to the envelope key_descriptor_hash"))?;
    // The envelope hashes must also name records the administrative quorum
    // enrolled: otherwise a compromised D1 coordinator, which produces the
    // envelope, could commit to its own forged records and pass the checks
    // below.
    let pinned = roots
        .enrolled_materials
        .as_ref()
        .ok_or_else(scope("this signer has no administrative material enrollment"))?;
    ensure(pinned.keys.contains(&b.key_descriptor_hash), scope("envelope key_descriptor_hash is not an enrolled key descriptor"))?;
    ensure(pinned.assets.contains(&b.asset_hash), scope("envelope asset_hash is not an enrolled asset"))?;
    ensure(pinned.wallets.contains(&b.wallet_hash), scope("envelope wallet_hash is not an enrolled wallet"))?;
    ensure(pinned.vaults.contains(&b.vault_hash), scope("envelope vault_hash is not an enrolled vault"))?;
    let w = &m.wallet;
    ensure(chain_wallet_hash(w)? == b.wallet_hash, scope("wallet does not hash to the envelope wallet_hash"))?;
    ensure(w.chain_wallet_id == b.chain_wallet_id && w.vault_id == b.vault_id, scope("wallet id/vault does not match the envelope"))?;
    ensure(w.key_id == b.key_id && w.key_epoch == b.key_epoch, scope("wallet is bound to a different key or key epoch"))?;
    ensure(w.chain_profile_id == b.chain_profile_id, scope("wallet chain profile does not match the envelope"))?;
    ensure(w.active, scope("chain wallet is not active"))?;
    ensure(asset_hash(&m.asset)? == b.asset_hash, scope("asset does not hash to the envelope asset_hash"))?;
    let v = &m.vault;
    ensure(vault_hash(v)? == b.vault_hash, scope("vault does not hash to the envelope vault_hash"))?;
    ensure(v.vault_id == b.vault_id, scope("vault does not match the envelope"))?;
    ensure(
        v.institution_id == *scope_id.0 && v.environment_id == *scope_id.1,
        scope("vault belongs to another institution or environment"),
    )?;
    ensure(v.policy_id == b.policy_id, scope("vault is governed by a different policy"))?;
    let it = &m.intent;
    ensure(it.intent_id == b.intent_id, scope("intent id does not match the envelope"))?;
    ensure(
        it.institution_id == *scope_id.0 && it.environment_id == *scope_id.1,
        scope("intent belongs to another institution or environment"),
    )?;
    ensure(
        it.vault_id == b.vault_id && it.chain_wallet_id == b.chain_wallet_id && it.chain_profile_id == b.chain_profile_id,
        scope("intent vault/wallet/chain profile does not match the envelope"),
    )?;
    ensure(
        cand.candidate_id == b.candidate_id && cand.candidate_revision == b.candidate_revision,
        scope("candidate id/revision does not match the envelope"),
    )?;
    ensure(
        cand.intent_id == b.intent_id && cand.operation_family_id == b.operation_family_id,
        scope("candidate intent/operation family does not match the envelope"),
    )?;
    ensure(cand.chain_profile_id == b.chain_profile_id, scope("candidate chain profile does not match the envelope"))?;
    ensure(cand.adapter_id == b.adapter_id && cand.adapter_version == b.adapter_version, scope("candidate adapter does not match the envelope"))?;

    // ---- 2. Chain profile and evidence -----------------------------------
    let mut profile: Option<&ChainProfile> = None;
    for p in &roots.trust_config.chain_profiles {
        if p.chain_profile_id == b.chain_profile_id && p.hash()? == b.chain_profile_hash {
            profile = Some(p);
            break;
        }
    }
    let profile = profile.ok_or_else(|| OicError::scope("envelope chain profile id/hash is not an enrolled chain profile"))?;
    ensure(profile.adapter_id == b.adapter_id, scope("enrolled chain profile belongs to a different adapter"))?;
    check_evidence_scope(profile, &m.evidence, Some(now))?;
    let eh = evidence_hash(&m.evidence)?;
    ensure(
        eh == b.evidence_bundle_hash && eh == cand.evidence_bundle_hash,
        code(ErrorCode::StaleEvidence, "evidence bundle does not hash to the envelope/candidate evidence hash"),
    )?;

    // ---- 3. Adapter --------------------------------------------------------
    let adapter =
        adapters.get(&b.adapter_id).ok_or_else(|| OicError::unsupported(format!("no pinned adapter {} in this signer", b.adapter_id)))?;
    let manifest = adapter.manifest();
    ensure(
        manifest.adapter_id == b.adapter_id && manifest.adapter_version == b.adapter_version,
        code(ErrorCode::UnsupportedCapability, "pinned adapter version differs from the envelope"),
    )?;
    ensure(
        manifest.verifier_build_hash == b.verifier_build_hash,
        code(ErrorCode::UnsupportedCapability, "pinned verifier build differs from the envelope"),
    )?;
    let accepted = roots.trust_config.accepts_build(&b.adapter_id, &b.verifier_build_hash);
    ensure(accepted, code(ErrorCode::UnsupportedCapability, "verifier build hash is not accepted by the trust roots"))?;
    ensure(
        cand.native_unsigned_bytes == b.native_unsigned_bytes,
        code(ErrorCode::UnverifiableTransaction, "candidate native bytes differ from the envelope native bytes"),
    )?;

    // ---- 4. Policy ---------------------------------------------------------
    let pol = &m.policy;
    verify_policy_admin_signatures(pol, &roots.admin_roster.admin_keys, roots.admin_roster.admin_quorum)?;
    ensure(
        pol.institution_id == *scope_id.0 && pol.environment_id == *scope_id.1,
        scope("policy belongs to another institution or environment"),
    )?;
    ensure(pol.policy_id == b.policy_id, scope("policy id does not match the envelope"))?;
    ensure(pol.policy_epoch == b.policy_epoch, || {
        OicError::new(
            ErrorCode::StalePolicy,
            format!("policy bundle epoch {} differs from envelope policy epoch {}", pol.policy_epoch, b.policy_epoch),
        )
    })?;
    ensure(pol.activation_epoch <= pol.policy_epoch, code(ErrorCode::StalePolicy, "policy is not active at its own epoch"))?;
    ensure(policy_hash(pol)? == b.policy_hash, scope("policy bundle does not hash to the envelope policy_hash"))?;
    ensure(pol.allowlist_version == b.allowlist_version, code(ErrorCode::StalePolicy, "allowlist version differs from the envelope"))?;
    let ih = intent_hash(it)?;
    ensure(ih == b.intent_hash, scope("intent does not hash to the envelope intent_hash"))?;

    // ---- 4b. Destination registry ------------------------------------------
    // The destination is an admin-quorum-signed object; the envelope commits
    // to its hash, so neither the coordinator nor a console can substitute an
    // address under a registered destination id (closes the gap noted in
    // RFC 0001 §3.3 for zero-approval automated rules).
    let d = &m.destination;
    verify_destination_admin_signatures(d, &roots.admin_roster.admin_keys, roots.admin_roster.admin_quorum)?;
    ensure(destination_hash(d)? == b.destination_hash, scope("destination does not hash to the envelope destination_hash"))?;
    ensure(d.network_id == w.network_id, scope("destination is registered on a different network than the wallet"))?;

    // ---- 5. Grants ---------------------------------------------------------
    let approvers = verify_grants(&b.approval_grants, enrolled, now)?;
    for g in &b.approval_grants {
        let gb = &g.body;
        ensure(gb.intent_id == b.intent_id && gb.intent_hash == ih, scope("grant is bound to a different intent"))?;
        ensure(gb.vault_id == b.vault_id, scope("grant is bound to a different vault"))?;
        ensure(gb.policy_id == b.policy_id && gb.policy_epoch == b.policy_epoch, scope("grant is bound to a different policy or policy epoch"))?;
        ensure(
            gb.institution_id == *scope_id.0 && gb.environment_id == *scope_id.1,
            scope("grant belongs to another institution or environment"),
        )?;
    }

    // ---- 6. Native re-derivation -------------------------------------------
    let templates: Vec<&BoundedTransferTemplate> = b
        .approval_grants
        .iter()
        .filter_map(|g| match &g.body.scope {
            GrantScope::BoundedDirectTransfer { template } => Some(template),
            GrantScope::ExactCandidate { .. } => None,
        })
        .collect();
    let vctx = VerifyContext { profile, wallet: w, key: &m.key, asset: &m.asset, destination: &m.destination, evidence: &m.evidence };
    // The target follows from the native bytes, never from a label the
    // coordinator supplies: bytes that decode to a cancellation are verified
    // only as a cancellation of this intent (RFC 0001 §9.4), and the kernel
    // then accepts only exact grants over their preview.
    let cancellation = adapter.decode_candidate(cand, &vctx)?.is_cancellation();
    // An admin-signed but superseded destination version is not in the
    // current enrollment, so no payment to it is signable. A cancellation
    // pays no one, so it keeps the intent's historical (still admin-signed
    // and hash-bound) destination.
    ensure(
        cancellation || roots.enrolled_materials.as_ref().is_some_and(|e| e.destinations.contains(&b.destination_hash)),
        scope("envelope destination_hash is not a currently enrolled destination version"),
    )?;
    let bounded = !cancellation
        && !b.approval_grants.is_empty()
        && templates.len() == b.approval_grants.len()
        && it.constraints.approval_mode == ApprovalMode::BoundedDirectTransfer;
    let target = if cancellation {
        AuthorizationTarget::Cancellation(it)
    } else if bounded {
        let first = templates[0];
        ensure(templates.iter().all(|t| *t == first), scope("bounded grants carry different templates"))?;
        ensure(
            first.destination_address == m.destination.address,
            scope("template destination address differs from the registered destination"),
        )?;
        ensure(first.chain_wallet_id == b.chain_wallet_id, scope("template is for a different chain wallet"))?;
        AuthorizationTarget::Template(first)
    } else {
        AuthorizationTarget::Intent(it)
    };
    let IntentOperation::AssetTransfer { destination_id, destination_version, .. } = &it.operation;
    ensure(
        &m.destination.destination_id == destination_id && m.destination.version == *destination_version,
        scope("destination id/version differs from the intent"),
    )?;
    let verified = adapter.verify_candidate(cand, &target, &vctx)?;
    ensure(
        decoded_operation_hash(&verified.decoded)? == verified.decoded_operation_hash,
        code(ErrorCode::UnverifiableTransaction, "adapter decoded-operation hash is inconsistent"),
    )?;
    ensure(
        verified.decoded_operation_hash == b.decoded_operation_hash,
        code(ErrorCode::UnverifiableTransaction, "decoded operation differs from the envelope decoded_operation_hash"),
    )?;
    ensure(
        verified.signing_payloads == b.native_signing_payloads && verified.signing_payloads == cand.signing_payloads,
        code(ErrorCode::UnverifiableTransaction, "derived signing payloads differ from the envelope/candidate payloads"),
    )?;
    ensure(
        verified.verifier_build_hash == b.verifier_build_hash
            && verified.adapter_id == b.adapter_id
            && verified.adapter_version == b.adapter_version,
        code(ErrorCode::UnsupportedCapability, "verification ran under a different adapter build than the envelope names"),
    )?;
    ensure(verified.claims.resources == b.resource_reservations, scope("native resources differ from the envelope resource reservations"))?;
    for o in &verified.claims.asset_outflows {
        let max = b.maximum_asset_outflows.iter().find(|x| x.asset_id == o.asset_id);
        ensure(max.is_some_and(|x| o.amount_base_units <= x.amount_base_units), || {
            OicError::scope(format!("asset outflow for {} is not covered by the envelope maximum outflows", o.asset_id))
        })?;
    }
    for f in &verified.claims.native_fees {
        let max = b.maximum_native_fees.iter().find(|x| x.network_id == f.network_id);
        ensure(max.is_some_and(|x| f.amount_base_units <= x.amount_base_units), || {
            OicError::scope(format!("native fee on {} is not covered by the envelope maximum native fees", f.network_id))
        })?;
    }
    let ph = preview_hash(&b.candidate_id, b.candidate_revision, verified.decoded_operation_hash, eh);
    for g in &b.approval_grants {
        if let GrantScope::ExactCandidate { candidate_id, candidate_revision, preview_hash } = &g.body.scope {
            ensure(
                candidate_id == &b.candidate_id && *candidate_revision == b.candidate_revision && *preview_hash == ph,
                scope("exact-candidate grant does not cover this candidate preview"),
            )?;
        }
    }

    // ---- 7. Policy kernel (local rules) -------------------------------------
    let fee_networks: BTreeSet<NetworkId> =
        verified.claims.native_fees.iter().map(|f| f.network_id.clone()).chain([m.asset.network_id.clone()]).collect();
    let exposure = local_exposure_view(pol, it, &fee_networks);
    let decision = evaluate(&PolicyInput {
        policy: pol,
        policy_hash: b.policy_hash,
        expected_policy_epoch: b.policy_epoch,
        intent: it,
        intent_hash: ih,
        verified: &verified,
        grants: &b.approval_grants,
        destination: &m.destination,
        asset: &m.asset,
        vault: v,
        evidence: &m.evidence,
        freshness: FreshnessContext { now },
        exposure: &exposure,
        candidate_id: &b.candidate_id,
        candidate_revision: b.candidate_revision,
        preview_hash: ph,
    });
    Ok(Derived { verified, decision, approvers, intent_hash: ih })
}

/// Map kernel denial reasons to a stable error code: stale policy binding and
/// stale evidence keep their own codes; everything else is `PolicyDenied`.
fn deny_error(reasons: &[ReasonCode]) -> OicError {
    let c = if reasons.iter().any(|r| matches!(r, ReasonCode::PolicyEpochMismatch | ReasonCode::PolicyNotActive)) {
        ErrorCode::StalePolicy
    } else if reasons.iter().any(|r| matches!(r, ReasonCode::EvidenceStale | ReasonCode::EvidenceFromFuture)) {
        ErrorCode::StaleEvidence
    } else {
        ErrorCode::PolicyDenied
    };
    OicError::new(c, format!("policy kernel denied: {reasons:?}"))
}

/// The signer has no view of global exposure. It supplies zero prior
/// exposure for every rolling window any rule declares for the intent's
/// asset, so the kernel still checks that this one operation alone fits
/// every window; the cumulative check (I4) is the authority's, proven by its
/// receipt. Native-fee windows for `fee_networks` get the same treatment.
pub(crate) fn local_exposure_view(policy: &PolicyBundle, intent: &Intent, fee_networks: &BTreeSet<NetworkId>) -> ExposureView {
    let IntentOperation::AssetTransfer { asset_id, .. } = &intent.operation;
    let windows: BTreeSet<u64> = policy.rules.iter().flat_map(|r| r.rolling_limits.iter().map(|l| l.window_seconds)).collect();
    let fee_windows: BTreeSet<u64> = policy.rules.iter().flat_map(|r| r.rolling_native_fee_limits.iter().map(|l| l.window_seconds)).collect();
    ExposureView {
        windows: windows
            .into_iter()
            .map(|window_seconds| WindowExposure { asset_id: asset_id.clone(), window_seconds, settled: Amount::ZERO, outstanding: Amount::ZERO })
            .collect(),
        native_fee_windows: fee_networks
            .iter()
            .flat_map(|n| fee_windows.iter().map(move |w| (n, *w)))
            .map(|(network_id, window_seconds)| NativeFeeWindowExposure {
                network_id: network_id.clone(),
                window_seconds,
                settled: Amount::ZERO,
                outstanding: Amount::ZERO,
            })
            .collect(),
    }
}
