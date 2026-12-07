//! DEVELOPMENT ONLY halt issuer for the reference topology (RFC 0003 §10.1).
//!
//! `oic-node halt --base <topology> --node <N> [--unhalt]` signs a local
//! emergency halt (or unhalt) for signer `N` with the administrator
//! credential the roster lists for that signer's trust domain, delivers it
//! to the running core over its local socket, and then raises the issuer's
//! floor `<topology>/halt-floors/node-N` to the delivered sequence. The
//! signer's `run --halt-floor` passes that floor to the core, which refuses
//! to start when its own halt file is older, so restoring a node snapshot
//! cannot undo a halt.
//!
//! Development honesty: the credential key is read from `admin-ceremony/`
//! only because `provision` generated this topology on one machine. A
//! production domain administrator signs with their own credential, and the
//! floor lives wherever that administrator keeps state.

use crate::files::{self, Role};
use ed25519_dalek::SigningKey;
use oic_domain_types::*;
use oic_membership::SignedRoster;
use oic_service_signer_core::{ipc, sign_halt, HaltBody};
use std::path::Path;

/// How long a signed halt stays valid; the core accepts at most 120 seconds.
const VALIDITY_SECONDS: u64 = 60;

/// Read a halt floor file written by `provision` or [`issue`].
///
/// Refuses (instead of returning 0) when the file or its directory is
/// missing, group/other accessible, or not a canonical `u64`.
pub fn read_floor(path: &Path) -> OicResult<u64> {
    let (dir, name) = split(path)?;
    files::read_canonical(dir, name)
}

fn split(path: &Path) -> OicResult<(&Path, &str)> {
    let dir = path.parent().ok_or_else(|| OicError::invalid_request("halt floor path has no directory"))?;
    let name = path.file_name().and_then(|n| n.to_str()).ok_or_else(|| OicError::invalid_request("halt floor path has no file name"))?;
    Ok((dir, name))
}

/// Halt (`halted = true`) or unhalt signer `index` of the topology at `base`.
///
/// Preconditions: `base` was written by `oic-node provision`, and signer
/// `index` is running (`oic-node run`), so `<base>/node-<index>/core.sock`
/// answers. The command's sequence is the floor plus one. Errors: a non-signer
/// index, a missing floor or credential key, or the core refusing the command
/// (for example `InvalidRequest` when the node's sequence differs from the
/// floor, `InvalidSignature` for a credential outside the node's domain). The
/// floor is raised only after the core accepted and persisted the command.
/// The test `halt_issuer_binds_the_floor_into_core_startup` shows it in use.
pub fn issue(base: &Path, index: usize, halted: bool, now: UnixSeconds) -> OicResult<()> {
    let dir = base.join(format!("node-{index}"));
    if files::read_config(&dir)?.role != Role::Signer {
        return Err(OicError::invalid_request(format!("node-{index} is not a signer; only signers accept a halt")));
    }
    let roster: SignedRoster = files::read_canonical(&dir, "roster.bin")?;
    let node_id = files::node_id(index);
    let domain = roster.node(&node_id).map(|n| n.domain_id.clone()).ok_or_else(|| OicError::invalid_request(format!("{node_id} is not in the roster")))?;
    let credential = roster
        .body
        .trust_domains
        .iter()
        .find(|d| d.domain_id == domain)
        .and_then(|d| d.administrators.first())
        .cloned()
        .ok_or_else(|| OicError::invalid_request(format!("{domain} lists no administrator")))?;
    let key = SigningKey::from_bytes(&files::read_key32(&base.join("admin-ceremony"), &format!("{}.key", credential.as_str()))?);
    let floor_path = base.join("halt-floors").join(format!("node-{index}"));
    let floor = read_floor(&floor_path)?;
    let sequence = floor.checked_add(1).ok_or_else(|| OicError::internal("halt sequence exhausted"))?;
    let command = sign_halt(
        HaltBody {
            institution_id: files::institution(),
            environment_id: files::environment(),
            node_id,
            roster_epoch: roster.body.roster_epoch,
            sequence,
            halted,
            issued_at: now,
            expires_at: UnixSeconds(now.0 + VALIDITY_SECONDS),
        },
        credential,
        &key,
    )?;
    ipc::Client::new(dir.join("core.sock")).halt(command)?;
    files::replace_canonical(&floor_path, &sequence)?;
    println!("DEVELOPMENT ONLY: node-{index} {} at halt sequence {sequence}", if halted { "halted" } else { "unhalted" });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{corerun, provision, readmit};
    use oic_peer_wire::SessionControl;
    use std::net::SocketAddr;
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    fn now() -> UnixSeconds {
        UnixSeconds(SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs())
    }

    /// Start node-0's core in a thread with `floor` and wait for its socket.
    fn start_core(base: &Path, floor: &Path) -> std::thread::JoinHandle<OicResult<()>> {
        let dir = base.join("node-0");
        for stale in ["ready", "stop"] {
            let _ = std::fs::remove_file(dir.join(stale));
        }
        let floor = floor.to_path_buf();
        let handle = std::thread::spawn(move || corerun::run(&dir, &floor));
        let started = Instant::now();
        while !base.join("node-0/ready").exists() {
            if handle.is_finished() {
                panic!("the core exited during startup: {:?}", handle.join().unwrap().err());
            }
            assert!(started.elapsed() < Duration::from_secs(60), "the core missed its startup deadline");
            std::thread::sleep(Duration::from_millis(20));
        }
        handle
    }

    fn stop_core(base: &Path, handle: std::thread::JoinHandle<OicResult<()>>) {
        std::fs::write(base.join("node-0/stop"), []).unwrap();
        handle.join().unwrap().unwrap();
    }

    fn halted(base: &Path) -> bool {
        let probe = SessionControl::Status { request_id: 1, session_id: SigningSessionId::unchecked("halt-probe") };
        let reply = ipc::Client::new(base.join("node-0/core.sock")).control(&files::node_id(provision::GATEWAY), probe, None).unwrap();
        reply.result.unwrap_err().code == ErrorCode::NodeHalted
    }

    /// Node-0's state files (everything but the staged rosters, which the
    /// admins replace, and the transient socket/ready/stop files).
    fn state_files(base: &Path) -> Vec<String> {
        std::fs::read_dir(base.join("node-0"))
            .unwrap()
            .map(|e| e.unwrap())
            .filter(|e| e.file_type().unwrap().is_file())
            .map(|e| e.file_name().into_string().unwrap())
            .filter(|n| !n.starts_with("roster") && !["ready", "stop", "core.sock"].contains(&n.as_str()))
            .collect()
    }

    /// Node-0's external ledger high-water mark, which `provision` keeps
    /// outside the node directory (RFC 0001 §6.3).
    fn ledger_mark(base: &Path) -> std::path::PathBuf {
        base.join("ledger-witness/node-0.hwm")
    }

    /// Snapshot node-0's state files into `to/node` and its external ledger
    /// mark into `to/ledger.hwm`.
    fn snapshot(base: &Path, to: &Path) {
        std::fs::create_dir_all(to.join("node")).unwrap();
        for name in state_files(base) {
            std::fs::copy(base.join("node-0").join(&name), to.join("node").join(&name)).unwrap();
        }
        std::fs::copy(ledger_mark(base), to.join("ledger.hwm")).unwrap();
    }

    /// Restore node-0's state files from `from`, deleting any created since,
    /// and roll its external ledger mark back with them, so the ledger fence
    /// is not what refuses the next start. Then pin the next signer
    /// generation so the generation fence is not either: only the halt floor
    /// remains to catch the rollback.
    fn restore(base: &Path, from: &Path) {
        for name in state_files(base) {
            std::fs::remove_file(base.join("node-0").join(&name)).unwrap();
        }
        for entry in std::fs::read_dir(from.join("node")).unwrap() {
            let entry = entry.unwrap();
            std::fs::copy(entry.path(), base.join("node-0").join(entry.file_name())).unwrap();
        }
        std::fs::copy(from.join("ledger.hwm"), ledger_mark(base)).unwrap();
        readmit::readmit(base, now()).unwrap();
    }

    /// Audit 0003-14: the issuer signs with the node's domain administrator,
    /// its floor becomes the core's `minimum_halt_sequence`, and a node disk
    /// restored to before the halt refuses to start instead of running
    /// unhalted, even when the restore also rolls back the external ledger
    /// mark (audit 0001-07), so the ledger fence cannot catch it first.
    #[test]
    fn halt_issuer_binds_the_floor_into_core_startup() {
        let out = tempfile::tempdir().unwrap();
        let base = out.path().join("topology");
        let addresses: Vec<_> = (0..provision::NODES).map(|i| SocketAddr::from(([127, 0, 0, 1], 21000 + i as u16))).collect();
        provision::provision(&base, &addresses, now(), &provision::ProvisionOptions::default()).unwrap();
        let floor = base.join("halt-floors/node-0");
        assert_eq!(read_floor(&floor).unwrap(), 0);
        assert!(issue(&base, provision::GATEWAY, true, now()).is_err(), "only signers accept a halt");

        // A clean start with no halt, then a whole-node snapshot: ledger and
        // its high-water mark, generation store, audit journal, no halt file.
        let core = start_core(&base, &floor);
        assert!(!halted(&base));
        stop_core(&base, core);
        let snap = out.path().join("snapshot");
        snapshot(&base, &snap);
        assert!(!snap.join("node/halt").exists());

        readmit::readmit(&base, now()).unwrap();
        let core = start_core(&base, &floor);
        issue(&base, 0, true, now()).unwrap();
        assert!(halted(&base));
        assert_eq!(read_floor(&floor).unwrap(), 1);
        // A command the core refuses leaves the floor where it was.
        files::replace_canonical(&floor, &5u64).unwrap();
        assert_eq!(issue(&base, 0, false, now()).unwrap_err().code, ErrorCode::InvalidRequest);
        assert_eq!(read_floor(&floor).unwrap(), 5);
        files::replace_canonical(&floor, &1u64).unwrap();
        assert!(halted(&base));
        stop_core(&base, core);

        // Control: restored from the snapshot with a zero floor, the node
        // starts unhalted. This is the rollback the issuer floor catches.
        restore(&base, &snap);
        let zero = base.join("halt-floors/zero");
        files::write_canonical(&zero, &0u64).unwrap();
        let core = start_core(&base, &zero);
        assert!(!halted(&base));
        stop_core(&base, core);

        // With the issuer's floor the same restored node refuses to start.
        restore(&base, &snap);
        let dir = base.join("node-0");
        let _ = std::fs::remove_file(dir.join("stop"));
        let refused = corerun::run(&dir, &floor).unwrap_err();
        assert_eq!(refused.code, ErrorCode::RecoveryRequired);
        // The core's halt check refused it, not the ledger fence.
        assert_eq!(refused.detail, "signer-core request rejected");
        // A missing floor is an error, never a zero floor.
        assert!(corerun::run(&dir, &base.join("halt-floors/absent")).is_err());
    }
}
