//! DEVELOPMENT ONLY: generate the reference topology's chain key over the
//! network (RFC 0003 §8.3, §13.3) and enroll it.
//!
//! `provision` does not generate the chain key. Start the three signers
//! (`oic-node run`), wait until they converge (`run --check` on the gateway),
//! then run `oic-node ceremony --base <topology>`. It opens the ceremony on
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

/// The key epoch of the roster's committee for the chain key
/// (`files::key_id()`). `InvalidRequest` when the roster lists no such committee.
pub fn chain_key_epoch(roster: &SignedRoster) -> OicResult<Epoch> {
    roster
        .body
        .committees
        .iter()
        .find_map(|c| match &c.kind {
            CommitteeKind::Key { key_id, key_epoch, .. } if *key_id == files::key_id() => Some(*key_epoch),
            _ => None,
        })
        .ok_or_else(|| OicError::invalid_request("the roster lists no committee for the chain key"))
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
    let committee = roster
        .body
        .committees
        .iter()
        .find(|c| matches!(&c.kind, CommitteeKind::Key { key_id, .. } if *key_id == files::key_id()))
        .ok_or_else(|| OicError::invalid_request("the roster lists no committee for the chain key"))?;
    let CommitteeKind::Key { key_id, key_epoch, participants, .. } = &committee.kind else {
        return Err(OicError::internal("unreachable committee kind"));
    };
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
    let clients: Vec<ipc::Client> = signers.iter().map(|dir| ipc::Client::new(dir.join("core.sock"))).collect();
    clients[0].open_ceremony(open.clone())?;
    let deadline = Instant::now() + budget;
    let mut descriptors = Vec::new();
    for (index, client) in clients.iter().enumerate() {
        let descriptor = loop {
            match client.ceremony_status(&open.ceremony_id) {
                Ok(CeremonyStatus::Complete(descriptor)) => break *descriptor,
                Ok(CeremonyStatus::Aborted) => return Err(OicError::new(ErrorCode::SessionRejected, format!("node-{index} aborted the key ceremony"))),
                // NotFound until the open reaches this core.
                Ok(CeremonyStatus::Running) | Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(200)),
                Ok(CeremonyStatus::Running) | Err(_) => {
                    return Err(OicError::new(ErrorCode::AuthorityUnavailable, format!("node-{index} did not complete the key ceremony in time")))
                }
            }
        };
        descriptors.push(descriptor);
    }
    let descriptor = descriptors[0].clone();
    if descriptors.iter().any(|d| *d != descriptor) {
        return Err(OicError::internal("signers completed the ceremony with different descriptors"));
    }
    enroll(base, &descriptor)?;
    println!(
        "DEVELOPMENT ONLY: generated {} over the network; group key {}",
        descriptor.key_id,
        oic_signer::public_key_hash(&descriptor.public_key)?.to_hex()
    );
    Ok(descriptor)
}

/// Replace `roots.bin` in every signer directory with an enrollment one
/// epoch above the current one that also enrolls `descriptor`, signed by
/// two of the development admins.
pub fn enroll(base: &Path, descriptor: &KeyDescriptor) -> OicResult<()> {
    let signers: Vec<std::path::PathBuf> = (0..crate::provision::SIGNERS).map(|i| base.join(format!("node-{i}"))).collect();
    let mut roots: ProvisionedRoots = files::read_canonical(&signers[0], "roots.bin")?;
    let mut enrollment = roots.material_enrollment.clone();
    enrollment.enrollment_epoch = Epoch(enrollment.enrollment_epoch.0.checked_add(1).ok_or_else(|| OicError::internal("enrollment epoch exhausted"))?);
    enrollment.keys.insert(oic_policy_kernel::key_descriptor_hash(descriptor)?);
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
    Ok(())
}
