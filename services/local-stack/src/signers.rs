//! DEVELOPMENT-ONLY domain-local signer halt and the signer roster the API
//! reports (`GET /v1/signers`; RFC 004 S20/S21, RFC 0003 §10.1).
//!
//! Every local signer runs co-resident in this process, so there are no
//! independent trust domains: the install's operator credential stands in
//! for each signer's domain operator. A halt is recorded durably in
//! `halt-<i>.json` before it takes effect, survives restart, and makes that
//! signer's endpoint refuse to open or release any session (`NodeHalted`).
//! It never freezes authorization state: the API signs with another
//! threshold subset of the key while one remains, so halting one signer of a
//! 2-of-3 key only reduces availability, while halting a 1-of-1 development
//! key stops it signing. Resuming needs the same credential.
//!
//! How to use: `POST /local/v1/signers/{participant}/halt` and
//! `.../resume` with the operator bearer and `{"reason":"..."}`.
//! Verify: `cargo test -p oic-service-local-stack --test money_loop halting_one_frost_signer`.

use crate::storage::{read, replace};
use oic_authorization_state::{Authority, FileAuthorityStore};
use oic_domain_types::*;
use oic_service_api::{DomainHalt, SignerDomains, SignerStatus};
use oic_signer::Signer;
use parking_lot::Mutex;
use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

/// One in-process signer and its domain-local halt.
pub(crate) struct LocalSigner {
    index: usize,
    signer: Arc<Signer>,
    key: KeyDescriptor,
    path: PathBuf,
    halt: Mutex<DomainHalt>,
    /// When this process opened the signer's current generation.
    opened_at: UnixSeconds,
}

impl LocalSigner {
    /// Load the signer's recorded halt from `state/halt-<index>.json`; a
    /// signer never halted is running.
    pub(crate) fn open(state: &Path, index: usize, signer: Arc<Signer>, key: KeyDescriptor, opened_at: UnixSeconds) -> OicResult<Arc<Self>> {
        let path = state.join(format!("halt-{index}.json"));
        let halt = if path.is_file() { read(&path)? } else { DomainHalt::Running { sequence: 0 } };
        Ok(Arc::new(Self { index, signer, key, path, halt: Mutex::new(halt), opened_at }))
    }

    /// Run `f` while its domain has it running, holding the halt record so
    /// [`LocalSigners::set_halt`] waits for `f`: a halt recorded before `f`
    /// starts refuses it, and none can be recorded while `f` runs.
    pub(crate) fn while_running<T>(&self, f: impl FnOnce() -> OicResult<T>) -> OicResult<T> {
        let halt = self.halt.lock();
        if matches!(*halt, DomainHalt::Halted { .. }) {
            return Err(OicError::new(ErrorCode::NodeHalted, format!("{} is halted by its domain", self.participant())));
        }
        f()
    }

    fn participant(&self) -> ParticipantId {
        self.signer.identity().participant_id.clone()
    }
}

/// Every local signer, for the API and the operator halt routes.
pub(crate) struct LocalSigners {
    pub(crate) signers: Vec<Arc<LocalSigner>>,
    pub(crate) authority: Arc<Authority<FileAuthorityStore>>,
    /// The Solana key's signers exchange rounds over Commonware.
    pub(crate) commonware: bool,
}

impl LocalSigners {
    /// Halt (`halted`) or resume one signer, recording it durably first.
    /// `NotFound` for an unknown participant, `ResourceConflict` when it is
    /// already in that state, `InvalidRequest` for a blank reason.
    pub(crate) fn set_halt(&self, participant: &ParticipantId, halted: bool, by: &str, reason: &str, now: UnixSeconds) -> OicResult<SignerStatus> {
        if reason.trim().is_empty() {
            return Err(OicError::invalid_request("a halt or resume needs a reason"));
        }
        let signer = self
            .signers
            .iter()
            .find(|s| &s.participant() == participant)
            .ok_or_else(|| OicError::new(ErrorCode::NotFound, "signer"))?;
        {
            let mut current = signer.halt.lock();
            let sequence = match &*current {
                DomainHalt::Running { .. } if !halted => return Err(OicError::resource_conflict("signer is not halted")),
                DomainHalt::Halted { .. } if halted => return Err(OicError::resource_conflict("signer is already halted")),
                DomainHalt::Running { sequence } | DomainHalt::Halted { sequence, .. } => sequence + 1,
            };
            let next = if halted {
                DomainHalt::Halted { sequence, at: now, by: by.to_string(), reason: reason.trim().to_string() }
            } else {
                DomainHalt::Running { sequence }
            };
            replace(&signer.path, &next)?;
            *current = next;
        }
        self.status(signer)
    }

    fn status(&self, s: &LocalSigner) -> OicResult<SignerStatus> {
        let ledger_id = format!("local-signer-ledger-{}", s.index);
        Ok(SignerStatus {
            participant_id: s.participant(),
            key_id: s.key.key_id.clone(),
            key_epoch: s.key.key_epoch,
            key_threshold: s.key.threshold,
            key_participants: s.key.participants.len() as u16,
            generation: s.signer.generation(),
            generation_since: s.opened_at,
            backend: s.signer.backend().clone(),
            verifier_builds: s.signer.verifier_builds(),
            ledger_mark: Some(self.authority.ledger_mark(&ledger_id)?),
            ledger_id: Some(ledger_id),
            domain_id: None,
            halt: s.halt.lock().clone(),
        })
    }
}

impl SignerDomains for LocalSigners {
    fn signers(&self) -> OicResult<Vec<SignerStatus>> {
        self.signers.iter().map(|s| self.status(s)).collect()
    }

    fn deployment(&self) -> String {
        let network = if self.commonware { " The Solana or Singularity key's signers exchange signing rounds as separate Commonware nodes on 127.0.0.1." } else { "" };
        format!("DEVELOPMENT: every signer runs co-resident in this one local-stack process. There are no independent trust domains; the install's operator credential stands in for each signer's domain operator.{network}")
    }
}
