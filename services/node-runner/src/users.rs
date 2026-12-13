//! DEVELOPMENT ONLY: register a super wallet user with every signer of the
//! reference topology (not audited; never use with real funds).
//!
//! How to use it: after `oic-node ceremony` generated the chain key, stop the
//! three signers, then run
//! `oic-node register-user --base <topology> --registration <file.json>`.
//! The file is the user's `UserRegistration` (`root_id`, `user_point` `A_u`
//! and its Schnorr proof of knowledge bound to `root_id`, from
//! `UserShareKey::register`). For each signer it opens the provider with the
//! sealed per-user state (`corerun::provider`), loads the stored chain key,
//! and calls `register_user`, which refuses a registration whose proof does
//! not verify. Every signer must return the same `UserKeyView`; it is
//! printed as JSON. Then the development admins enroll the user key
//! descriptor `sw-user-key/ed25519_pure/<root>` (`ceremony::enroll`), so
//! envelopes for the user's wallet at `X_u` pass the signers' material
//! check. Start the signers again: each core reloads the state and loads the
//! user key before it serves (`corerun`).
//!
//! Signers must be stopped: a running core owns its `user-state` file, so
//! `register-user` refuses while `<node dir>/core.sock` answers. Repeating
//! the same registration returns the stored view; if an earlier run stopped
//! before every signer's roots enrolled the user key, it enrolls it. Like the
//! ceremony, this opens each signer's sealing key on this machine, which is
//! only acceptable because the development topology lives on one machine.
//!
//! Verify: `cargo test -p oic-service-node-runner users`

use crate::files::{self, Role};
use oic_crypto_provider::{user_key_descriptor, CryptoProvider as _, UserKeyId};
use oic_crypto_provider_frost_ed25519::user_share::{UserKeyView, UserRegistration};
use oic_domain_types::*;
use oic_membership::SignedRoster;
use std::path::Path;

/// Register `registration` with every signer of the topology at `base` and
/// enroll the user key descriptor; return the signers' common view. See the
/// module docs for the preconditions and refusals.
///
/// Verify: `cargo test -p oic-service-node-runner users`
pub fn register(base: &Path, registration: &UserRegistration) -> OicResult<UserKeyView> {
    // Refuse a missing or wrong proof before any signer's state is touched.
    registration.verify()?;
    let mut views = Vec::new();
    let mut network = None;
    for index in 0..crate::provision::SIGNERS {
        let dir = base.join(format!("node-{index}"));
        let config = files::read_config(&dir)?;
        if config.role != Role::Signer {
            return Err(OicError::invalid_request(format!("{} is not a signer directory", dir.display())));
        }
        if std::os::unix::net::UnixStream::connect(dir.join("core.sock")).is_ok() {
            return Err(OicError::new(ErrorCode::Conflict, format!("node-{index} is running: stop the signers before `register-user`")));
        }
        if config.chain != files::Chain::Solana {
            return Err(OicError::unsupported("super wallet users are registered only in Solana (FROST) topologies"));
        }
        let roster: SignedRoster = files::read_canonical(&dir, "roster.bin")?;
        let provider = crate::corerun::provider(&dir, &config, &roster)?;
        let (descriptor, sealed) = crate::corerun::stored_chain_key(&dir, &roster)?
            .ok_or_else(|| OicError::new(ErrorCode::NotFound, format!("node-{index} has no chain key: run `oic-node ceremony` first")))?;
        provider.load_share(&descriptor, &files::participant(index), &sealed)?;
        let view = match provider.user_view(&descriptor.key_id, &registration.root_id) {
            Ok(view) if view.user_point == registration.user_point => view,
            Ok(_) => return Err(OicError::new(ErrorCode::Conflict, "this root id is registered with another user point; rotate it instead")),
            Err(e) if e.code == ErrorCode::NotFound => provider.register_user(&descriptor.key_id, registration)?,
            Err(e) => return Err(e),
        };
        views.push(view);
        network = Some(descriptor);
    }
    let (Some(view), Some(network)) = (views.first().cloned(), network) else {
        return Err(OicError::internal("the topology has no signers"));
    };
    if views.iter().any(|v| *v != view) {
        return Err(OicError::internal("signers returned different user views"));
    }
    let user = user_key_descriptor(&network, &UserKeyId::new(registration.root_id, SchemeId::Ed25519Pure), view.address_public_key())?;
    // `ceremony::enroll` rewrites the signers' roots one by one, so an
    // interrupted run can leave some without the key: check every signer,
    // not only node-0, before treating the enrollment as done.
    let hash = oic_policy_kernel::key_descriptor_hash(&user)?;
    for index in 0..crate::provision::SIGNERS {
        let roots: files::ProvisionedRoots = files::read_canonical(&base.join(format!("node-{index}")), "roots.bin")?;
        if !roots.material_enrollment.keys.contains(&hash) {
            crate::ceremony::enroll(base, &user)?;
            break;
        }
    }
    Ok(view)
}

#[cfg(test)]
mod tests {
    use super::*;
    use oic_crypto_provider::{KeygenCeremony, RootId, ShareSecret};
    use oic_crypto_provider_frost_ed25519::{run_dkg, user_share::UserShareKey, FrostEd25519Provider};
    use oic_membership::CommitteeKind;
    use rand::SeedableRng;

    /// A provisioned topology whose chain key was generated locally with the
    /// signers' own sealing keys and stored and enrolled as the networked
    /// ceremony does, so the test needs no running network.
    fn topology_with_chain_key() -> (tempfile::TempDir, KeyDescriptor) {
        let out = tempfile::tempdir().unwrap();
        let base = out.path().join("topology");
        let addresses: Vec<std::net::SocketAddr> = (0..6).map(|i| format!("127.0.0.1:{}", 47000 + i).parse().unwrap()).collect();
        crate::provision::provision(&base, &addresses, crate::wall_clock(), &crate::provision::ProvisionOptions::default()).unwrap();
        let roster: SignedRoster = files::read_canonical(&base.join("node-0"), "roster.bin").unwrap();
        let committee = roster.body.committees.iter().find(|c| matches!(&c.kind, CommitteeKind::Key { key_id, .. } if *key_id == files::key_id())).unwrap();
        let CommitteeKind::Key { key_id, key_epoch, participants, .. } = &committee.kind else { unreachable!() };
        let providers: Vec<FrostEd25519Provider> = (0..3)
            .map(|i| FrostEd25519Provider::with_os_rng(files::participant(i), files::read_key32(&base.join(format!("node-{i}")), "sealing.key").unwrap()).unwrap())
            .collect();
        let dkg = run_dkg(
            &providers.iter().collect::<Vec<_>>(),
            &KeygenCeremony {
                key_id: key_id.clone(),
                key_epoch: *key_epoch,
                institution_id: files::institution(),
                environment_id: files::environment(),
                participants: participants.clone(),
                threshold: committee.threshold,
                networks: vec![NetworkId::unchecked("dev-reference")],
                recovery_profile: "development-only".into(),
            },
        )
        .unwrap();
        for (i, (participant, sealed)) in dkg.sealed_shares.iter().enumerate() {
            assert_eq!(*participant, files::participant(i));
            let (descriptor_path, share_path) = oic_service_signer_core::ceremony_key_paths(&base.join(format!("node-{i}/keys")), key_id, *key_epoch);
            files::private_dir(descriptor_path.parent().unwrap()).unwrap();
            files::write_secret(&share_path, sealed.as_slice()).unwrap();
            files::write_canonical(&descriptor_path, &dkg.descriptor).unwrap();
        }
        crate::ceremony::enroll(&base, &dkg.descriptor).unwrap();
        (out, dkg.descriptor)
    }

    fn registration() -> (RootId, UserRegistration) {
        let root = RootId::from_canonical_address("0x1111111111111111111111111111111111111111").unwrap();
        let share = UserShareKey::derive(&root, &ShareSecret::from_prf_output([9; 32])).unwrap();
        (root, share.register(&root, &mut rand::rngs::StdRng::seed_from_u64(7)).unwrap())
    }

    /// `register-user` refuses a registration without a valid proof, then
    /// registers a valid one with every signer and enrolls its key; each core
    /// reloads the sealed per-user state at start, loads the user key, and
    /// carries the roster's participant keys as co-sign identities.
    #[test]
    fn users_registered_offline_are_loaded_by_every_core_at_start() {
        let (out, network) = topology_with_chain_key();
        let base = out.path().join("topology");
        let (root, good) = registration();
        let mut forged = good.clone();
        forged.proof.0[0] ^= 1;
        assert_eq!(register(&base, &forged).unwrap_err().code, ErrorCode::InvalidSignature);
        let before = std::fs::read(base.join("node-1/roots.bin")).unwrap();
        let view = register(&base, &good).unwrap();
        assert_eq!(register(&base, &good).unwrap(), view, "a repeated registration changes nothing");
        let user = UserKeyId::new(root, SchemeId::Ed25519Pure);
        let expected = user_key_descriptor(&network, &user, view.address_public_key()).unwrap();
        // An enrollment interrupted after node-0: retrying repairs node-1.
        std::fs::write(base.join("node-1/roots.bin"), before).unwrap();
        assert_eq!(register(&base, &good).unwrap(), view);
        let hash = oic_policy_kernel::key_descriptor_hash(&expected).unwrap();
        for index in 0..3 {
            let roots: files::ProvisionedRoots = files::read_canonical(&base.join(format!("node-{index}")), "roots.bin").unwrap();
            assert!(roots.material_enrollment.keys.contains(&hash), "node-{index} enrolls the user key");
        }
        let roster: SignedRoster = files::read_canonical(&base.join("node-0"), "roster.bin").unwrap();
        for index in 0..3 {
            let dir = base.join(format!("node-{index}"));
            // One open per directory: like a restarted process, the core
            // reads everything from disk (a second open would need a readmit).
            let (_core, signer, provider) = crate::corerun::open(&dir, &base.join(format!("halt-floors/node-{index}"))).unwrap();
            let provider = provider.expect("a Solana topology has a FROST provider");
            assert_eq!(signer.loaded_key(&user.key_id()), Some(expected.clone()), "node-{index} serves the user key");
            assert_eq!(provider.user_view(&network.key_id, &root).unwrap(), view);
            let peer = ed25519_dalek::SigningKey::from_bytes(&files::read_key32(&dir, "peer.key").unwrap());
            assert_eq!(provider.identity_public_key().unwrap(), peer.verifying_key().to_bytes());
            assert!(roster.body.nodes.iter().any(|n| n.participant_keys.get(&files::participant(index)).is_some_and(|k| k.bytes.as_slice() == peer.verifying_key().as_bytes())));
        }

        // The fence lives outside the node directory: restoring node-0's
        // older user-state file after a second registration stops its core.
        let older = std::fs::read(base.join("node-0/user-state")).unwrap();
        let root2 = RootId::from_canonical_address("0x2222222222222222222222222222222222222222").unwrap();
        let second = UserShareKey::derive(&root2, &ShareSecret::from_prf_output([8; 32])).unwrap().register(&root2, &mut rand::rngs::StdRng::seed_from_u64(8)).unwrap();
        register(&base, &second).unwrap();
        std::fs::write(base.join("node-0/user-state"), older).unwrap();
        let refused = crate::corerun::open(&base.join("node-0"), &base.join("halt-floors/node-0")).err().expect("a rolled-back user state must not open");
        assert_eq!(refused.code, ErrorCode::RecoveryRequired, "{refused}");
    }
}
