//! D2 signing consumes a capability from the signer's locally re-executing
//! follower. It never accepts an unsigned state, inclusion claim or D1 receipt.

use crate::{SessionAuthorization, Signer, SignerEvent, SigningMaterials, VerifiedEnvelope};
use oic_crypto_provider::ProtocolStep;
use oic_domain_types::*;
use oic_replicated_authority::{FinalizedFloor, LogAnchor, VerifiedLog};
use parking_lot::Mutex;

/// Provision these independently of the gateway and retain the returned floor
/// outside the signer's rollback domain. The same bounded age applies to the
/// log view and the finalized Release; neither gains freshness from a retry.
pub struct FinalizedAuthorityConfig {
    /// Genesis and committee of the replicated authority's log; a log view with
    /// another anchor fails with `InvalidSignature`.
    pub anchor: LogAnchor,
    /// Lowest finalized height and digest the signer accepts; views below it
    /// fail with `RecoveryRequired`.
    pub minimum_floor: FinalizedFloor,
    /// How old a finalized log view may be; non-zero.
    pub max_age_seconds: u64,
}

pub(crate) struct FinalizedAuthority {
    config: FinalizedAuthorityConfig,
    floor: Mutex<FinalizedFloor>,
}

impl Signer {
    /// Select D2 before loading keys or opening sessions. This irreversibly
    /// disables this instance's D1 entrypoints. Legacy authority public-key
    /// fields in TrustRoots are unused; no D1 private/signing key is needed.
    ///
    ///
    /// Refuses with `InvalidRequest` when called twice, after keys or sessions
    /// exist, with `max_age_seconds == 0`, or with a height-0 floor that is not
    /// the anchor's genesis. Test:
    /// `only_exact_fresh_finalized_release_enables_once_only_native_signing` in
    /// `crates/replicated-authority/tests/signing.rs`.
    pub fn with_finalized_authority(mut self, config: FinalizedAuthorityConfig) -> OicResult<Self> {
        if self.finalized.is_some()
            || !self.keys.lock().is_empty()
            || !self.sessions.lock().is_empty()
            || config.max_age_seconds == 0
            || (config.minimum_floor.height == 0 && config.minimum_floor.digest != config.anchor.genesis)
        {
            return Err(OicError::invalid_request("D2 trust must be pinned once before loading keys or sessions"));
        }
        self.finalized = Some(FinalizedAuthority { floor: Mutex::new(config.minimum_floor), config });
        Ok(self)
    }

    /// The pinned log anchor, or `None` for a D1 signer.
    pub fn finalized_anchor(&self) -> Option<LogAnchor> {
        self.finalized.as_ref().map(|authority| authority.config.anchor)
    }

    /// The highest finalized floor this instance has accepted, or `None` for a
    /// D1 signer. Persist it outside the signer and pass it back as
    /// `minimum_floor` on the next open.
    pub fn finalized_floor(&self) -> Option<FinalizedFloor> {
        self.finalized.as_ref().map(|authority| *authority.floor.lock())
    }

    fn check_finalized_log(&self, log: &VerifiedLog, now: UnixSeconds) -> OicResult<()> {
        let authority =
            self.finalized.as_ref().ok_or_else(|| OicError::new(ErrorCode::SessionRejected, "D1 signer cannot accept D2 authorization"))?;
        if log.anchor() != authority.config.anchor {
            return Err(OicError::invalid_signature("finalized history differs from independently pinned genesis or committee"));
        }
        if log.timestamp().0 > now.0.saturating_add(self.roots().max_clock_skew_seconds)
            || now.0 > log.timestamp().0.saturating_add(authority.config.max_age_seconds)
        {
            return Err(OicError::stale_evidence("finalized log view exceeds freshness bound"));
        }
        let mut floor = authority.floor.lock();
        let actual = log.floor();
        if actual.height < floor.height || (actual.height == floor.height && actual.digest != floor.digest) {
            return Err(OicError::new(ErrorCode::RecoveryRequired, "finalized log view regressed below signer floor"));
        }
        *floor = actual;
        Ok(())
    }

    /// Run every envelope check of [`Signer::verify_envelope`] with the
    /// authorization taken from the finalized log `log` instead of a D1 receipt.
    ///
    /// Refuses with `SessionRejected` on a D1 signer, `InvalidSignature` for a log
    /// with another anchor, `StaleEvidence` for a view outside the freshness
    /// bound, and `RecoveryRequired` for a view below the floor already reached.
    pub fn verify_finalized_envelope(
        &self,
        body: &AuthorizationEnvelopeBody,
        materials: &SigningMaterials,
        log: &VerifiedLog,
        now: UnixSeconds,
    ) -> OicResult<VerifiedEnvelope> {
        let result = (|| {
            self.check_finalized_log(log, now)?;
            let approvers = log.approvers();
            self.verify_body(body, materials, now, &self.roots(), &approvers, |_| log.authorize(body).map(|_| ()))
        })();
        self.emit(vec![match &result {
            Ok(verified) => {
                SignerEvent::EnvelopeVerified { envelope_body_hash: verified.envelope_body_hash, session: body.signer_session_id.clone() }
            }
            Err(error) => SignerEvent::EnvelopeRejected { code: error.code, detail: error.detail.clone() },
        }]);
        result
    }

    /// All local native/policy/approval checks still run, using credentials
    /// enrolled in finalized state. Reserve/notarization cannot start signing.
    pub fn open_finalized_session(
        &self,
        body: &AuthorizationEnvelopeBody,
        materials: &SigningMaterials,
        log: &VerifiedLog,
        now: UnixSeconds,
    ) -> OicResult<ProtocolStep> {
        let verified = self.verify_finalized_envelope(body, materials, log, now)?;
        verified.single_payload()?;
        let mut opened = self.open_verified_sessions(body, materials, verified, SessionAuthorization::D2(Box::new(body.clone())))?;
        Ok(opened.remove(0).1)
    }

    /// [`Self::open_finalized_session`] for an envelope with one or more
    /// payloads for this key: starts one backend session per payload, as
    /// [`Self::open_payload_sessions`] does for a D1 envelope, and returns
    /// each payload session's id and first step in payload order.
    /// [`Self::release_finalized`] takes each payload session id.
    pub fn open_finalized_payload_sessions(
        &self,
        body: &AuthorizationEnvelopeBody,
        materials: &SigningMaterials,
        log: &VerifiedLog,
        now: UnixSeconds,
    ) -> OicResult<Vec<(SigningSessionId, ProtocolStep)>> {
        let verified = self.verify_finalized_envelope(body, materials, log, now)?;
        self.open_verified_sessions(body, materials, verified, SessionAuthorization::D2(Box::new(body.clone())))
    }

    /// Recheck the latest local finalized history before releasing any buffered
    /// share-producing round. A D1 receipt cannot release this session.
    pub fn release_finalized(&self, session: &SigningSessionId, log: &VerifiedLog, now: UnixSeconds) -> OicResult<Vec<ProtocolStep>> {
        let mut events = Vec::new();
        let result = (|| {
            let mut sessions = self.sessions.lock();
            let record = sessions.get_mut(session).ok_or_else(|| OicError::new(ErrorCode::NotFound, "unknown signing session"))?;
            Self::check_live(record)?;
            if record.released {
                return Err(OicError::new(ErrorCode::Conflict, "session already released"));
            }
            let SessionAuthorization::D2(body) = &record.authorization else {
                return Err(OicError::new(ErrorCode::SessionRejected, "D2 evidence cannot release a D1 session"));
            };
            self.check_finalized_log(log, now)?;
            let issuance = log.authorize(body)?;
            let age = self.finalized.as_ref().expect("checked D2 authority").config.max_age_seconds;
            if body.issuance_deadline < now || now.0 > issuance.committed_at.0.saturating_add(age) {
                return Err(OicError::stale_evidence("finalized release is too old to enable signing"));
            }
            oic_approval_verifier::verify_grants(&body.approval_grants, &log.approvers(), now)?;
            self.release_buffered(session, record, issuance.commit_sequence, &mut events)
        })();
        self.emit(events);
        result
    }
}
