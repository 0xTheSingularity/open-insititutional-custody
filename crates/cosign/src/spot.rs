//! Spot action binding for co-signing (O03.02, 0xTheSingularity/uvm#2448).
//! **Not audited; never use with real funds.**
//!
//! A recipient and an amount cannot tell two contract calls apart. A
//! [`SpotBinding`] carries what O02's authenticated reservation fixes for a
//! spot action: the signed order digest, mandate, wallet revision, executor
//! epoch, funded account, UTH manifest digest, spot profile digest,
//! permitted action and the exact candidate commitment.
//!
//! [`SpotCosignValidator`] wraps a [`CosignValidator`]. On open it reads
//! the reserved binding through its own [`SpotBindingSource`] and compares
//! it with the requester's binding and with the candidate's bytes *before*
//! the inner validator runs, so a refusal opens no session and writes
//! nothing to the ledger. On every later message it reads the binding and
//! the live executor epoch again; a change aborts the session, and the
//! nonce claim already in the ledger stays (a consumed slot is never
//! reopened). Heights may advance between rounds; the binding has none.

use crate::{CosignAbort, CosignValidator, SessionRequest};
use oic_adapter_api::VerifyContext;
use oic_crypto_provider::{PeerMessage, ProtocolStep, RootId};
use oic_domain_types::*;
use std::collections::BTreeMap;
use std::sync::Mutex;

/// What a finalized spot reservation binds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpotBinding {
    /// Digest of the signed order.
    pub order_digest: Hash32,
    /// Digest of the mandate the order was signed under.
    pub mandate_digest: Hash32,
    /// Wallet revision the reservation was authorized at.
    pub wallet_revision: u64,
    /// Executor key epoch.
    pub executor_epoch: u64,
    /// The funded account the action spends from.
    pub funded_account: Bytes,
    /// Digest of the UTH manifest (D02).
    pub uth_manifest_digest: Hash32,
    /// Digest of the EVM spot profile (O03.01).
    pub profile_digest: Hash32,
    /// The permitted action kind, by name.
    pub permitted_action: String,
    /// SHA-256 of the exact unsigned native candidate bytes.
    pub candidate_commitment: Hash32,
}

/// The binding field a request or candidate does not match.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum SpotField {
    Order,
    Mandate,
    WalletRevision,
    ExecutorEpoch,
    FundedAccount,
    UthManifest,
    Profile,
    Action,
    Candidate,
}

/// Why a spot co-sign stopped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SpotAbort {
    /// The binding source failed.
    Source(OicError),
    /// The reservation carries no spot binding.
    NoBinding,
    /// A field differs from the reserved binding (decided before the ledger).
    Differs(SpotField),
    /// The inner co-sign stopped.
    Cosign(CosignAbort),
}

impl SpotAbort {
    /// Whether the abort was decided before this party wrote to its ledger.
    pub fn before_ledger(&self) -> bool {
        match self {
            SpotAbort::Source(_) | SpotAbort::NoBinding | SpotAbort::Differs(_) => true,
            SpotAbort::Cosign(c) => c.before_ledger(),
        }
    }
}

/// SHA-256 of a candidate's unsigned native bytes; equals
/// `oic_adapter_evm::spot::VerifiedSpot::candidate_commitment`.
pub fn candidate_commitment(candidate: &Candidate) -> Hash32 {
    oic_canonical_encoding::sha256(candidate.native_unsigned_bytes.as_slice())
}

/// Compare `presented` with `reserved`, field by field, in a fixed order.
pub fn check_binding(reserved: &SpotBinding, presented: &SpotBinding) -> Result<(), SpotField> {
    let checks = [
        (reserved.order_digest == presented.order_digest, SpotField::Order),
        (reserved.mandate_digest == presented.mandate_digest, SpotField::Mandate),
        (reserved.wallet_revision == presented.wallet_revision, SpotField::WalletRevision),
        (reserved.executor_epoch == presented.executor_epoch, SpotField::ExecutorEpoch),
        (reserved.funded_account == presented.funded_account, SpotField::FundedAccount),
        (reserved.uth_manifest_digest == presented.uth_manifest_digest, SpotField::UthManifest),
        (reserved.profile_digest == presented.profile_digest, SpotField::Profile),
        (reserved.permitted_action == presented.permitted_action, SpotField::Action),
        (reserved.candidate_commitment == presented.candidate_commitment, SpotField::Candidate),
    ];
    match checks.iter().find(|(ok, _)| !ok) {
        Some((_, field)) => Err(*field),
        None => Ok(()),
    }
}

/// A validator's own view of spot bindings and the live executor epoch.
pub trait SpotBindingSource: Send + Sync {
    /// The binding ETO finalized for `operation` in `wallet`.
    fn reserved(&self, wallet: &RootId, operation: &OperationFamilyId) -> OicResult<Option<SpotBinding>>;
    /// The executor epoch in force now.
    fn current_executor_epoch(&self) -> OicResult<u64>;
}

/// A [`CosignValidator`] that also enforces the spot binding.
pub struct SpotCosignValidator<'a> {
    pub inner: &'a CosignValidator<'a>,
    pub bindings: &'a dyn SpotBindingSource,
    sessions: Mutex<BTreeMap<SigningSessionId, (RootId, OperationFamilyId, SpotBinding)>>,
}

impl<'a> SpotCosignValidator<'a> {
    pub fn new(inner: &'a CosignValidator<'a>, bindings: &'a dyn SpotBindingSource) -> Self {
        SpotCosignValidator { inner, bindings, sessions: Mutex::default() }
    }

    fn reserved_and_live(&self, wallet: &RootId, operation: &OperationFamilyId) -> Result<SpotBinding, SpotAbort> {
        let reserved = self.bindings.reserved(wallet, operation).map_err(SpotAbort::Source)?.ok_or(SpotAbort::NoBinding)?;
        let epoch = self.bindings.current_executor_epoch().map_err(SpotAbort::Source)?;
        if epoch != reserved.executor_epoch {
            return Err(SpotAbort::Differs(SpotField::ExecutorEpoch));
        }
        Ok(reserved)
    }

    /// Check the binding, then open the inner session.
    pub fn open(&self, request: &SessionRequest<'_>, presented: &SpotBinding, ctx: &VerifyContext<'_>) -> Result<ProtocolStep, SpotAbort> {
        let reserved = self.reserved_and_live(&request.wallet, &request.operation)?;
        check_binding(&reserved, presented).map_err(SpotAbort::Differs)?;
        if candidate_commitment(request.candidate) != reserved.candidate_commitment {
            return Err(SpotAbort::Differs(SpotField::Candidate));
        }
        let step = self.inner.open(request, ctx).map_err(SpotAbort::Cosign)?;
        self.sessions.lock().unwrap_or_else(|e| e.into_inner()).insert(request.session_id.clone(), (request.wallet, request.operation.clone(), reserved));
        Ok(step)
    }

    /// Re-check the binding and the live epoch, then advance. A change
    /// aborts the session; the ledger keeps its claim.
    pub fn advance(&self, session_id: &SigningSessionId, message: &PeerMessage) -> Result<ProtocolStep, SpotAbort> {
        let opened = self.sessions.lock().unwrap_or_else(|e| e.into_inner()).get(session_id).cloned();
        let Some((wallet, operation, bound)) = opened else {
            return Err(SpotAbort::Cosign(CosignAbort::Session(OicError::new(ErrorCode::NotFound, format!("no spot session {session_id}")))));
        };
        let fresh = self.reserved_and_live(&wallet, &operation).and_then(|now| check_binding(&bound, &now).map_err(SpotAbort::Differs));
        if let Err(abort) = fresh {
            self.abort(session_id);
            return Err(abort);
        }
        self.inner.advance(session_id, message).map_err(SpotAbort::Cosign)
    }

    /// Abort the session; the nonce claim stays.
    pub fn abort(&self, session_id: &SigningSessionId) {
        self.sessions.lock().unwrap_or_else(|e| e.into_inner()).remove(session_id);
        self.inner.abort(session_id);
    }
}

