//! DEVELOPMENT ONLY: generate the reference topology's chain key over the
//! network (RFC 0003 §8.3, §13.3) and enroll it.
//!
//! `provision` does not generate the chain key. Start the three signers
//! (`oic-node run`), wait until they converge (`run --check` on the gateway),
//! then run `oic-node ceremony --base <topology>`. It waits until every
//! signer's transport also sees every other signer (`files::CONVERGED_PEERS`;
//! the gateway check does not prove those links), then opens the ceremony on
//! signer 0's core over its local socket; the cores run the FROST DKG among
//! themselves on `mpc.ceremony` (channel 21), each storing its own sealed
//! share under `<node dir>/keys/`. Once every core reports the same key, the
//! development admins sign a material enrollment one epoch above the current
//! one that adds the key, and it replaces `roots.bin` in every signer
//! directory. A signer core loads the key from its store at every later
//! start and verifies the new enrollment when it next opens.
//!
//! When the roster requires attestation of a signer (`provision
//! --tee-measurement`), the ceremony first checks that signer's attestation
//! document with the root its operator pins (`--tee-root-certificate`,
//! default the AWS Nitro Enclaves Root-G1 certificate), independently of the
//! root the signer's own `node.json` names, and refuses to open the ceremony
//! when any signer fails: an unapproved or debug image is dealt no share
//! (RFC 0001 A38). In this development topology it reads each document from
//! the signer's directory on the same machine; across real domains it would
//! fetch it from the node.
//!
//! `refresh_or_repair` (`oic-node refresh`, `oic-node repair --target N`)
//! moves the key to its next epoch among the running signers the same way,
//! for both chains: FROST and cggmp24 refresh and repair run as signer-core
//! ceremonies on `mpc.ceremony`. Not audited; never use with real funds; the
//! cggmp24 reshare awaits specialist cryptography review.
//!
//! Development honesty: the admin keys come from `admin-ceremony/` only
//! because `provision` generated this topology on one machine. In production
//! each administrator signs the enrollment with their own credential.

use crate::files::{self, ProvisionedRoots, Role};
use ed25519_dalek::SigningKey;
use oic_crypto_provider::KeygenCeremony;
use oic_domain_types::*;
use oic_membership::{CommitteeKind, SignedRoster};
use oic_peer_wire::{CeremonyOpen, CeremonyProcedure};
use oic_service_signer_core::{ipc, CeremonyStatus};
use std::path::Path;
use std::time::{Duration, Instant};

/// How long the cores may take; well inside the core's 600-second cap.
const CEREMONY_SECONDS: u64 = 300;

/// The key epoch the chain key (`files::key_id()`) is generated at: the
/// lowest epoch the roster lists a committee for. `InvalidRequest` when the
/// roster lists none.
pub fn chain_key_epoch(roster: &SignedRoster) -> OicResult<Epoch> {
    chain_key_epochs(roster).into_iter().min().ok_or_else(|| OicError::invalid_request("the roster lists no committee for the chain key"))
}

/// Every epoch the roster lists a chain-key committee for.
pub fn chain_key_epochs(roster: &SignedRoster) -> Vec<Epoch> {
    roster
        .body
        .committees
        .iter()
        .filter_map(|c| match &c.kind {
            CommitteeKind::Key { key_id, key_epoch, .. } if *key_id == files::key_id() => Some(*key_epoch),
            _ => None,
        })
        .collect()
}

/// Generate the chain key of the topology at `base` among its running
/// signers, enroll it, and return its descriptor.
///
/// Preconditions: `base` was written by `oic-node provision`, and all three
/// signers run (`<base>/node-N/core.sock` answers) and have converged, since
/// every participant must receive every round. Errors: a core refuses the
/// open (`Conflict` when the key was already generated), any core aborts the
/// ceremony (an equivocating peer, a dealing that does not decrypt, or
/// disagreeing results), the `budget` passes, or the cores report different
/// descriptors. `roots.bin` is replaced only after every core completed.
/// Before anything else, every signer the roster requires attestation of
/// must pass `files::check_attestation` with `verifier` (`PeerNotAdmitted`
/// otherwise). The real-process test
/// `provisioned_topology_converges_across_real_processes` runs it between
/// first convergence and the loss drills;
/// `token_sealed_and_attested_topology_generates_its_key` runs it with
/// token-sealed shares and attestation.
pub fn generate(base: &Path, now: UnixSeconds, budget: Duration, verifier: &dyn oic_tee_attestation::AttestationVerifier) -> OicResult<KeyDescriptor> {
    let signers: Vec<std::path::PathBuf> = (0..crate::provision::SIGNERS).map(|i| base.join(format!("node-{i}"))).collect();
    for dir in &signers {
        if files::read_config(dir)?.role != Role::Signer {
            return Err(OicError::invalid_request(format!("{} is not a signer directory", dir.display())));
        }
    }
    let roster: SignedRoster = files::read_canonical(&signers[0], "roster.bin")?;
    // Check the administrators' signatures before trusting the roster's
    // attestation requirements, exactly as `corerun` does before opening a
    // core: an edited roster.bin cannot switch the attestation gate off.
    let previous: Option<SignedRoster> =
        signers[0].join("roster-previous.bin").exists().then(|| files::read_canonical(&signers[0], "roster-previous.bin")).transpose()?;
    let (threshold, credentials): (u16, std::collections::BTreeMap<CredentialId, PublicKey>) = files::read_canonical(&signers[0], "admins.bin")?;
    oic_membership::validate_roster(
        &roster,
        &oic_membership::AdminTrust { threshold, credentials },
        &files::institution(),
        &files::environment(),
        previous.as_ref(),
        now,
        oic_membership::roster_hash(&roster.body)?,
    )?;
    for (index, dir) in signers.iter().enumerate() {
        if let Some(attested) = files::check_attestation(dir, &files::read_config(dir)?, &roster, &files::node_id(index), verifier, now)? {
            println!("node-{index} attests approved build {}", attested.build_hash.to_hex());
        }
    }
    if !files::read_config(&signers[0])?.chain.frost() {
        return Err(OicError::new(ErrorCode::Conflict, "a cggmp24 (EVM or Bitcoin) topology's key was generated by `provision`; refresh or repair it instead"));
    }
    let first = chain_key_epoch(&roster)?;
    let committee = roster
        .body
        .committees
        .iter()
        .find(|c| matches!(&c.kind, CommitteeKind::Key { key_id, key_epoch, .. } if *key_id == files::key_id() && *key_epoch == first))
        .ok_or_else(|| OicError::invalid_request("the roster lists no committee for the chain key"))?;
    let CommitteeKind::Key { key_id, key_epoch, participants, .. } = &committee.kind else {
        return Err(OicError::internal("unreachable committee kind"));
    };
    let waited = wait_for_signer_links(&signers, budget)?;
    let now = UnixSeconds(now.0 + waited.as_secs());
    let open = CeremonyOpen {
        ceremony_id: SigningSessionId::unchecked(format!("dev-chain-key-{}-{}", key_epoch.0, now.0)),
        ceremony: KeygenCeremony {
            key_id: key_id.clone(),
            key_epoch: *key_epoch,
            institution_id: files::institution(),
            environment_id: files::environment(),
            participants: participants.clone(),
            threshold: committee.threshold,
            networks: vec![NetworkId::unchecked("dev-reference")],
            recovery_profile: "development-only".into(),
        },
        procedure: CeremonyProcedure::Dkg,
        deadline: UnixSeconds(now.0 + CEREMONY_SECONDS),
    };
    let descriptor = run(base, &signers, 0, open, budget.saturating_sub(waited))?;
    println!(
        "DEVELOPMENT ONLY: generated {} over the network; group key {}",
        descriptor.key_id,
        oic_signer::public_key_hash(&descriptor.public_key)?.to_hex()
    );
    Ok(descriptor)
}

/// What one signer's core answered while [`wait_for_all`] polled it. Times
/// count from the start of the wait.
#[derive(Default)]
struct Progress {
    descriptor: Option<KeyDescriptor>,
    state: Option<(&'static str, Duration)>,
    error: Option<(OicError, Duration)>,
}

/// Poll `status` of every signer until all `count` completed, and return
/// their descriptors in signer order. An abort by any signer
/// (`SessionRejected`) and the `budget` passing (`AuthorityUnavailable`)
/// report each signer's last state and last status error.
///
/// A status error does not end the wait: a core answers `NotFound` until the
/// open reaches it. It answers `NotFound` again once it drops an unfinished
/// ceremony at the ceremony's deadline, so the last state is kept from every
/// poll rather than read when the budget passes.
fn wait_for_all(count: usize, budget: Duration, status: impl Fn(usize) -> OicResult<CeremonyStatus>) -> OicResult<Vec<KeyDescriptor>> {
    let started = Instant::now();
    let mut signers: Vec<Progress> = (0..count).map(|_| Progress::default()).collect();
    loop {
        let mut aborted = None;
        for (index, signer) in signers.iter_mut().enumerate().filter(|(_, s)| s.descriptor.is_none()) {
            let answer = status(index);
            let at = started.elapsed();
            match answer {
                Ok(CeremonyStatus::Running) => signer.state = Some(("running", at)),
                Ok(CeremonyStatus::Complete(descriptor)) => {
                    signer.state = Some(("complete", at));
                    signer.descriptor = Some(*descriptor);
                }
                Ok(CeremonyStatus::Aborted) => {
                    signer.state = Some(("aborted", at));
                    aborted = aborted.or(Some(index));
                }
                Err(e) => signer.error = Some((e, at)),
            }
        }
        if let Some(index) = aborted {
            return Err(OicError::new(ErrorCode::SessionRejected, format!("node-{index} aborted the key ceremony: {}", report(&signers))));
        }
        if signers.iter().all(|s| s.descriptor.is_some()) {
            return Ok(signers.into_iter().filter_map(|s| s.descriptor).collect());
        }
        if started.elapsed() >= budget {
            return Err(OicError::new(ErrorCode::AuthorityUnavailable, format!("the key ceremony did not complete in {}s: {}", budget.as_secs(), report(&signers))));
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// Every signer's last state and last status error, on one line.
fn report(signers: &[Progress]) -> String {
    let one = |(index, signer): (usize, &Progress)| {
        let state = signer.state.map_or("never reported a state".into(), |(state, at)| format!("last {state} at {}s", at.as_secs()));
        let error = signer.error.as_ref().map_or("no status error".into(), |(e, at)| format!("last status error at {}s: {:?} ({})", at.as_secs(), e.code, e.detail));
        format!("node-{index} {state}, {error}")
    };
    signers.iter().enumerate().map(one).collect::<Vec<_>>().join("; ")
}

/// Wait until every signer's transport sees every other signer, and return
/// how long that took. Call it before fixing a ceremony's deadline.
///
/// Every round of a key ceremony crosses every pair of signers, but `run
/// --check` proves only the gateway's links to them. Under the production
/// transport profile (one handshake per IP every five seconds, all nodes on
/// one address here) a link between two signers can come up minutes after
/// the check passes. A ceremony opened before that spends the wait from its
/// fixed deadline, and the cores drop it when the link takes long enough
/// (issue #134). Each running
/// signer publishes its view in `files::CONVERGED_PEERS`; a signer without
/// one sees nobody. When `budget` passes first: `AuthorityUnavailable`
/// naming each missing link, and no ceremony is opened.
fn wait_for_signer_links(signers: &[std::path::PathBuf], budget: Duration) -> OicResult<Duration> {
    let started = Instant::now();
    let mut waiting = false;
    loop {
        let missing = missing_links(signers);
        if missing.is_empty() {
            if waiting {
                eprintln!("oic-node: every signer sees every other signer after {}s; opening the key ceremony", started.elapsed().as_secs());
            }
            return Ok(started.elapsed());
        }
        if started.elapsed() >= budget {
            return Err(OicError::new(
                ErrorCode::AuthorityUnavailable,
                format!("the signers did not all see each other within {}s, so no key ceremony was opened: {}", budget.as_secs(), missing.join("; ")),
            ));
        }
        if !waiting {
            eprintln!("oic-node: waiting until every signer sees every other signer before opening the key ceremony: {}", missing.join("; "));
            waiting = true;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// "node-i does not see node-j" for every signer `i` whose published view
/// lacks signer `j`.
fn missing_links(signers: &[std::path::PathBuf]) -> Vec<String> {
    let mut missing = Vec::new();
    for (index, dir) in signers.iter().enumerate() {
        let seen: std::collections::BTreeSet<NodeId> = files::read_canonical(dir, files::CONVERGED_PEERS).unwrap_or_default();
        for other in (0..signers.len()).filter(|other| *other != index && !seen.contains(&files::node_id(*other))) {
            missing.push(format!("node-{index} does not see node-{other}"));
        }
    }
    missing
}

/// Open `open` on signer `opener`'s core, wait until every signer's core
/// completed it with the same descriptor, then enroll that descriptor.
fn run(base: &Path, signers: &[std::path::PathBuf], opener: usize, open: CeremonyOpen, budget: Duration) -> OicResult<KeyDescriptor> {
    let clients: Vec<ipc::Client> = signers.iter().map(|dir| ipc::Client::new(dir.join("core.sock"))).collect();
    clients[opener].open_ceremony(open.clone())?;
    let descriptors = wait_for_all(clients.len(), budget, |index| clients[index].ceremony_status(&open.ceremony_id))?;
    let descriptor = descriptors[0].clone();
    if descriptors.iter().any(|d| *d != descriptor) {
        return Err(OicError::internal("signers completed the ceremony with different descriptors"));
    }
    // The super wallet users' shares moved with the key, so their key
    // descriptors at the new epoch are enrolled with it; `roots.bin` keeps
    // the new enrollment for restarts. It adds a key hash, so it widens: the
    // running cores take it at once under this topology's zero expansion
    // delay, and under a configured delay put it in force when it passes.
    // Every core reloaded them at the new epoch; they must all agree.
    let users = clients[opener].loaded_user_keys(&descriptor.key_id)?;
    for (index, client) in clients.iter().enumerate() {
        if client.loaded_user_keys(&descriptor.key_id)? != users || users.iter().any(|u| u.key_epoch != descriptor.key_epoch) {
            return Err(OicError::internal(format!("node-{index} holds other super wallet user keys than node-{opener} at the new epoch")));
        }
    }
    let mut enrolled = vec![descriptor.clone()];
    enrolled.extend(users);
    let enrollment = enroll_all(base, &enrolled)?;
    for (index, client) in clients.iter().enumerate() {
        let state = client
            .advance_material_enrollment(enrollment.clone())
            .map_err(|e| OicError::new(e.code, format!("node-{index} did not take the new material enrollment ({}); restart it to load roots.bin", e.detail)))?;
        if let oic_signer::TrustChangeState::Scheduled { activates_at } = state {
            eprintln!("node-{index} schedules the new material enrollment for {}: the key signs at the new epoch from then on", activates_at.0);
        }
    }
    Ok(descriptor)
}

/// Refresh (`target: None`) or repair (`target: Some(index)`) the chain key
/// of the topology at `base` among its running signers, and enroll the
/// result (RFC 0001 §6.1, §7.4; not audited, never use with real funds).
///
/// A refresh moves every signer to a new share of the same key one epoch
/// above the newest stored one and erases the old shares, which can then
/// never load again (each core's durable epoch floor). A repair gives
/// signer `index`, whose core runs without its share (for example a
/// replaced disk, after `readmit` approved its new instance), a share of the
/// same key with the other two signers helping: at the current epoch for
/// FROST, at the next epoch for cggmp24, whose helpers refresh with it.
/// Preconditions: every signer runs and the
/// roster lists a committee for the target epoch (`provision` lists epochs
/// 1 to `files::KEY_EPOCHS`). Errors as for [`generate`]: a core's refusal
/// (`Conflict` for a key without a share, or a repair target that still
/// holds one), an abort, or the `budget` passing.
pub fn refresh_or_repair(base: &Path, target: Option<usize>, now: UnixSeconds, budget: Duration) -> OicResult<KeyDescriptor> {
    let signers: Vec<std::path::PathBuf> = (0..crate::provision::SIGNERS).map(|i| base.join(format!("node-{i}"))).collect();
    for dir in &signers {
        if files::read_config(dir)?.role != Role::Signer {
            return Err(OicError::invalid_request(format!("{} is not a signer directory", dir.display())));
        }
    }
    if target.is_some_and(|t| t >= signers.len()) {
        return Err(OicError::invalid_request("the repair target is not a signer of this topology"));
    }
    let helper = (0..signers.len()).find(|i| Some(*i) != target).ok_or_else(|| OicError::internal("the topology has no signers"))?;
    let roster: SignedRoster = files::read_canonical(&signers[helper], "roster.bin")?;
    let (current, _) = crate::corerun::stored_chain_key(&signers[helper], &roster)?
        .ok_or_else(|| OicError::new(ErrorCode::NotFound, format!("node-{helper} holds no chain key: run `oic-node ceremony` first")))?;
    // A FROST repair rebuilds the target's share of the current epoch; a
    // refresh, and a cggmp24 repair (a refresh the target joins), move to
    // the next epoch.
    let next = if target.is_some() && files::read_config(&signers[helper])?.chain.frost() {
        current.key_epoch
    } else {
        Epoch(current.key_epoch.0.checked_add(1).ok_or_else(|| OicError::invalid_request("key epoch exhausted"))?)
    };
    let committee = roster
        .body
        .committees
        .iter()
        .find(|c| matches!(&c.kind, CommitteeKind::Key { key_id, key_epoch, .. } if *key_id == files::key_id() && *key_epoch == next))
        .ok_or_else(|| OicError::invalid_request(format!("the roster lists no chain-key committee for epoch {}: the admins must sign one first", next.0)))?;
    let CommitteeKind::Key { participants, .. } = &committee.kind else {
        return Err(OicError::internal("unreachable committee kind"));
    };
    let (procedure, verb) = match target {
        None => (CeremonyProcedure::Refresh, "refresh"),
        Some(index) => {
            let target = files::participant(index);
            (CeremonyProcedure::Repair { helpers: participants.iter().filter(|p| **p != target).cloned().collect(), target }, "repair")
        }
    };
    let waited = wait_for_signer_links(&signers, budget)?;
    let now = UnixSeconds(now.0 + waited.as_secs());
    let open = CeremonyOpen {
        ceremony_id: SigningSessionId::unchecked(format!("dev-chain-key-{verb}-{}-{}", next.0, now.0)),
        ceremony: KeygenCeremony {
            key_id: current.key_id.clone(),
            key_epoch: next,
            institution_id: current.institution_id.clone(),
            environment_id: current.environment_id.clone(),
            participants: participants.clone(),
            threshold: committee.threshold,
            networks: current.networks.clone(),
            recovery_profile: current.recovery_profile.clone(),
        },
        procedure,
        deadline: UnixSeconds(now.0 + CEREMONY_SECONDS),
    };
    let descriptor = run(base, &signers, helper, open, budget.saturating_sub(waited))?;
    if descriptor.public_key != current.public_key {
        return Err(OicError::internal("the ceremony changed the group key"));
    }
    println!("DEVELOPMENT ONLY: {verb} of {} completed at epoch {}; group key unchanged", descriptor.key_id, descriptor.key_epoch.0);
    Ok(descriptor)
}

/// Replace `roots.bin` in every signer directory with an enrollment one
/// epoch above the current one that also enrolls `descriptor`, signed by
/// two of the development admins.
pub fn enroll(base: &Path, descriptor: &KeyDescriptor) -> OicResult<()> {
    enroll_all(base, std::slice::from_ref(descriptor)).map(|_| ())
}

/// [`enroll`] for several descriptors in one new enrollment, which it
/// returns.
fn enroll_all(base: &Path, descriptors: &[KeyDescriptor]) -> OicResult<MaterialEnrollment> {
    let signers: Vec<std::path::PathBuf> = (0..crate::provision::SIGNERS).map(|i| base.join(format!("node-{i}"))).collect();
    let mut roots: ProvisionedRoots = files::read_canonical(&signers[0], "roots.bin")?;
    let mut enrollment = roots.material_enrollment.clone();
    enrollment.enrollment_epoch = Epoch(enrollment.enrollment_epoch.0.checked_add(1).ok_or_else(|| OicError::internal("enrollment epoch exhausted"))?);
    for descriptor in descriptors {
        enrollment.keys.insert(oic_policy_kernel::key_descriptor_hash(descriptor)?);
    }
    let admin_dir = base.join("admin-ceremony");
    let admins = (1..=2)
        .map(|n| {
            let id = CredentialId::unchecked(format!("dev-admin-{n}"));
            Ok((id.clone(), SigningKey::from_bytes(&files::read_key32(&admin_dir, &format!("{}.key", id.as_str()))?)))
        })
        .collect::<OicResult<Vec<_>>>()?;
    roots.material_enrollment = oic_policy_kernel::sign_material_enrollment(enrollment, &admins)?;
    for dir in &signers {
        files::replace_canonical(&dir.join("roots.bin"), &roots)?;
    }
    Ok(roots.material_enrollment)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    fn descriptor() -> KeyDescriptor {
        KeyDescriptor {
            key_id: files::key_id(),
            key_epoch: Epoch(2),
            scheme: SchemeId::Ed25519Pure,
            public_key: PublicKey { scheme: SchemeId::Ed25519Pure, bytes: Bytes(vec![7; 32]) },
            backend_id: "test".into(),
            backend_commit: "test".into(),
            participants: (0..3).map(files::participant).collect(),
            threshold: 2,
            institution_id: files::institution(),
            environment_id: files::environment(),
            networks: vec![],
            recovery_profile: "none".into(),
        }
    }

    /// Issue #134: the timeout named only node-0, whichever signer stalled.
    #[test]
    fn a_ceremony_timeout_reports_every_signers_last_state_and_error() {
        let node_0_polls = RefCell::new(0);
        let error = wait_for_all(3, Duration::from_millis(100), |index| match index {
            // Running, then dropped at the ceremony's deadline.
            0 => {
                *node_0_polls.borrow_mut() += 1;
                if *node_0_polls.borrow() == 1 { Ok(CeremonyStatus::Running) } else { Err(OicError::new(ErrorCode::NotFound, "dropped")) }
            }
            1 => Ok(CeremonyStatus::Complete(Box::new(descriptor()))),
            _ => Err(OicError::new(ErrorCode::AuthorityUnavailable, "no socket")),
        })
        .unwrap_err();
        assert_eq!(error.code, ErrorCode::AuthorityUnavailable);
        for expected in [
            "node-0 last running at 0s, last status error at 0s: NotFound (dropped)",
            "node-1 last complete at 0s, no status error",
            "node-2 never reported a state, last status error at 0s: AuthorityUnavailable (no socket)",
        ] {
            assert!(error.detail.contains(expected), "{expected:?} missing from {:?}", error.detail);
        }
    }

    /// Issue #134: the gateway check passed while two signers could not yet
    /// reach each other. Each direction counts, and a signer that published
    /// no view sees nobody.
    #[test]
    fn a_ceremony_waits_until_every_signer_sees_every_other_signer() {
        use std::os::unix::fs::PermissionsExt;
        let base = tempfile::tempdir().unwrap();
        let signers: Vec<std::path::PathBuf> = (0..3).map(|i| base.path().join(format!("node-{i}"))).collect();
        for dir in &signers {
            std::fs::create_dir(dir).unwrap();
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let publish = |index: usize, sees: &[usize]| {
            let peers: std::collections::BTreeSet<NodeId> = sees.iter().map(|i| files::node_id(*i)).collect();
            files::replace_canonical(&signers[index].join(files::CONVERGED_PEERS), &peers).unwrap();
        };
        publish(0, &[1, 2]);
        publish(1, &[0, 4]);
        let error = wait_for_signer_links(&signers, Duration::ZERO).unwrap_err();
        assert_eq!(error.code, ErrorCode::AuthorityUnavailable);
        assert!(
            error.detail.ends_with("node-1 does not see node-2; node-2 does not see node-0; node-2 does not see node-1"),
            "{:?}",
            error.detail
        );
        publish(1, &[0, 2]);
        publish(2, &[0, 1, 3]);
        assert!(wait_for_signer_links(&signers, Duration::ZERO).is_ok());
    }

    #[test]
    fn an_abort_ends_the_wait_while_an_earlier_signer_still_runs() {
        let started = Instant::now();
        let error = wait_for_all(3, Duration::from_secs(60), |index| Ok(if index == 2 { CeremonyStatus::Aborted } else { CeremonyStatus::Running })).unwrap_err();
        assert!(started.elapsed() < Duration::from_secs(30), "the abort did not end the wait");
        assert_eq!(error.code, ErrorCode::SessionRejected);
        assert!(error.detail.starts_with("node-2 aborted") && error.detail.contains("node-0 last running"), "{:?}", error.detail);
    }

    #[test]
    fn a_status_error_before_the_open_arrives_does_not_end_the_wait() {
        let polls = RefCell::new(0);
        let descriptors = wait_for_all(3, Duration::from_secs(60), |index| {
            *polls.borrow_mut() += 1;
            if index == 1 && *polls.borrow() < 4 { Err(OicError::new(ErrorCode::NotFound, "not open yet")) } else { Ok(CeremonyStatus::Complete(Box::new(descriptor()))) }
        });
        assert_eq!(descriptors.unwrap(), vec![descriptor(); 3]);
    }
}
