//! How cggmp24 share refresh and lost-share repair behave (A33 for
//! secp256k1): the network key and every user address stay the same, old
//! shares stop combining, the refresh is staged and frozen until it is
//! installed, an aborted member resumes from its staged share, and the
//! per-user ECDSA addends are re-shared with it.
//!
//! Not audited; never use with real funds. The construction (a Feldman
//! reshare at a higher epoch, see `src/refresh.rs`) awaits Naman's
//! specialist cryptography review. Signatures are checked with `k256`, not
//! with the code under test.
//!
//! Verify: `cargo test --locked -p oic-crypto-provider-cggmp24-secp256k1 --test refresh`

mod common;

use common::*;
use oic_crypto_provider::*;
use oic_crypto_provider_cggmp24_secp256k1::refresh::run_refresh;
use oic_crypto_provider_cggmp24_secp256k1::user_share::*;
use oic_crypto_provider_cggmp24_secp256k1::{CeremonyMessage, Cggmp24Secp256k1Provider};
use oic_domain_types::*;
use oic_one_time_state_ledger::InMemoryLedger;
use std::collections::{BTreeMap, VecDeque};

const DEVNET: &str = "evm-devsim";

/// Validator-only cggmp24 signature of `d` by `vs` under `key`: `Err` when
/// any party refuses or aborts, or the shares do not aggregate.
fn validators_sign(key: &KeyId, vs: &[&Cggmp24Secp256k1Provider], session: &str, d: [u8; 32]) -> OicResult<SignatureBytes> {
    let set: Vec<ParticipantId> = vs.iter().map(|v| v.participant().clone()).collect();
    let p = NativeSigningPayload { required_key_id: key.clone(), ..payload(EVM, d) };
    let session = SigningSessionId::unchecked(session);
    let ledgers: Vec<InMemoryLedger> = vs.iter().map(|_| InMemoryLedger::new()).collect();
    let mut queue = VecDeque::new();
    let mut shares = Vec::new();
    let mut absorb = |who: &ParticipantId, step: ProtocolStep, queue: &mut VecDeque<PeerMessage>| -> OicResult<()> {
        match step {
            ProtocolStep::Send(m) => queue.extend(m),
            ProtocolStep::Share(s) => shares.push((who.clone(), s)),
            ProtocolStep::Aborted(r) => return Err(OicError::invalid_signature(format!("aborted: {r}"))),
            _ => {}
        }
        Ok(())
    };
    for (i, v) in vs.iter().enumerate() {
        let step = v.start_signing_session(&session, key, &p, &set, &ledgers[i], Epoch(1))?;
        absorb(v.participant(), step, &mut queue)?;
    }
    while let Some(m) = queue.pop_front() {
        for (i, v) in vs.iter().enumerate().filter(|(_, v)| *v.participant() != m.from && m.to.as_ref().is_none_or(|t| t == v.participant())) {
            let step = v.advance_protocol(&session, &m, &ledgers[i])?;
            absorb(v.participant(), step, &mut queue)?;
        }
    }
    if shares.len() != vs.len() {
        return Err(OicError::invalid_signature("not every signer released a share"));
    }
    vs[0].aggregate(&session, &shares)
}

/// Deals from `dealers` and `refresh_start` on every `members` instance for
/// a refresh of `n` to `epoch` onto `committee`; returns the first messages.
fn start_refresh(n: &Net, dealers: &[&Cggmp24Secp256k1Provider], members: &[&Cggmp24Secp256k1Provider], committee: &[String], epoch: u64) -> VecDeque<CeremonyMessage> {
    let ids: Vec<ParticipantId> = dealers.iter().map(|d| d.participant().clone()).collect();
    let c = ceremony(n.key_id.as_str(), committee, 2, epoch);
    let old = dealers[0].network_public(&n.key_id).unwrap();
    let deals: Vec<ReshareDeal> = dealers.iter().map(|d| d.refresh_deal(&n.key_id, &ids, &c.participants).unwrap()).collect();
    let mut queue = VecDeque::new();
    for (m, p) in members.iter().zip(validator_primes()) {
        queue.extend(m.refresh_start(&c, &old, &deals, p).unwrap());
    }
    queue
}

/// Deliver until nothing is left; returns each member's staged output.
fn deliver(key: &KeyId, members: &[&Cggmp24Secp256k1Provider], mut queue: VecDeque<CeremonyMessage>) -> BTreeMap<ParticipantId, (KeyDescriptor, Bytes)> {
    let mut done = BTreeMap::new();
    while let Some(m) = queue.pop_front() {
        for v in members.iter().filter(|v| *v.participant() != m.from && m.to.as_ref().is_none_or(|to| to == v.participant())) {
            let step = v.dkg_receive(key, &m).unwrap();
            queue.extend(step.outgoing);
            if let Some(out) = step.finished {
                done.insert(v.participant().clone(), out);
            }
        }
    }
    done
}

#[test]
fn descriptor_declares_refresh_and_repair() {
    let caps = provider(EVM, "v1", 1).capabilities();
    assert!(caps.supports_refresh && caps.supports_recover_or_replace);
    assert!(caps.security_note.contains("NOT AUDITED"));
}

/// A33: after a refresh the network key and the threshold stay, the new
/// shares sign, an old share no longer combines with a new one, a refreshed
/// instance refuses to load its old share, and a member left out of the
/// committee is cut off.
#[test]
fn old_share_cannot_sign_after_refresh() {
    let n = Net::new(EVM, "net-refresh", &names("v", 3), 2, validator_primes(), 1_100);
    let old = n.vs[0].network_public(&n.key_id).unwrap();
    let d = digest("after refresh");
    let before = validators_sign(&n.key_id, &n.by_name(&["v1", "v2"]), "before", d).unwrap();
    assert!(k256_verify(old.descriptor.public_key.bytes.as_slice(), &d, &before));

    // Refresh 1 -> 2 onto {v1, v2}: v3 is left out.
    let committee = vec!["v1".to_string(), "v2".to_string()];
    let members = n.by_name(&["v1", "v2"]);
    let c = ceremony(n.key_id.as_str(), &committee, 2, 2);
    let out = run_refresh(&members, &members, &c, &old, validator_primes()[..2].to_vec()).unwrap();
    assert_eq!(out.descriptor.public_key, old.descriptor.public_key, "X_net is unchanged");
    assert_eq!((out.descriptor.key_epoch, out.descriptor.threshold), (Epoch(2), 2));
    let new = n.vs[0].network_public(&n.key_id).unwrap();
    assert_ne!(new.public_shares[0], old.public_shares[0], "every share moved to a new polynomial");

    let sig = validators_sign(&n.key_id, &members, "after", d).unwrap();
    assert!(k256_verify(out.descriptor.public_key.bytes.as_slice(), &d, &sig), "the refreshed shares sign for the same key");

    // v1's old (epoch 1) share in a fresh process, with v2's refreshed share: no signature.
    let stale = provider(EVM, "v1", 1_100);
    stale.load_share(&n.dkg.descriptor, &pid("v1"), &n.dkg.sealed_shares[0].1).unwrap();
    introduce(&[&stale, &n.vs[1]], None);
    let mixed = validators_sign(&n.key_id, &[&stale, &n.vs[1]], "mixed", d);
    assert!(mixed.as_ref().map_or(true, |s| !k256_verify(out.descriptor.public_key.bytes.as_slice(), &d, s)), "an old share combined with a new one");
    // The removed member v3 with v1's refreshed share: no signature either.
    let removed = validators_sign(&n.key_id, &[&n.vs[0], &n.vs[2]], "removed", d);
    assert!(removed.as_ref().map_or(true, |s| !k256_verify(out.descriptor.public_key.bytes.as_slice(), &d, s)), "a removed member signed");

    // The refreshed instance retires epoch 1 and keeps epoch 2 bound to its material.
    let err = n.vs[0].load_share(&n.dkg.descriptor, &pid("v1"), &n.dkg.sealed_shares[0].1).unwrap_err();
    assert_eq!(err.code, ErrorCode::ResourceConflict, "{}", err.detail);
    n.vs[0].load_share(&out.descriptor, &pid("v1"), &out.sealed_shares[0].1).expect("an exact reload is accepted");
}

/// A member that stopped after staging its share (it crashed before the
/// install) restarts on its old epoch, resumes from the staged blob and
/// installs the same refreshed key as a member that already moved. Meanwhile the
/// staged refresh freezes user changes on it.
#[test]
fn aborted_refresh_resumes_from_its_staged_share() {
    let n = Net::new(EVM, "net-refresh-resume", &names("v", 3), 2, validator_primes(), 1_200);
    let view = enroll(&n.refs(), &n.key_id, &share_key(EVM, 1));
    let committee = names("v", 3);
    let queue = start_refresh(&n, &n.by_name(&["v1", "v2"]), &n.refs(), &committee, 2);
    // During the ceremony, user changes are frozen.
    let deal = share_key(EVM, 1).rotation_deal(&share_key(EVM, 2), &view, &mut rng(1_201)).unwrap();
    assert_eq!(n.vs[2].accept_user_deal(&n.key_id, &deal.public, &deal.shares[&pid("v3")]).unwrap_err().code, ErrorCode::ResourceConflict);
    let staged = deliver(&n.key_id, &n.refs(), queue);
    assert_eq!(staged.len(), 3);
    let descriptor = staged[&pid("v1")].0.clone();
    assert!(staged.values().all(|(d, _)| *d == descriptor), "every member staged the same descriptor");
    // Staged, not installed: users stay frozen, and validators alone still
    // never sign under a network key that has a user (#94).
    assert_eq!(n.vs[0].staged_refresh(&n.key_id), Some(descriptor.clone()));
    assert_eq!(validators_sign(&n.key_id, &n.by_name(&["v1", "v3"]), "still-epoch-1", digest("staged")).unwrap_err().code, ErrorCode::ScopeMismatch);
    assert_eq!(n.vs[2].accept_user_deal(&n.key_id, &deal.public, &deal.shares[&pid("v3")]).unwrap_err().code, ErrorCode::ResourceConflict);

    // v1 and v2 install; v3 crashes before it does.
    for v in n.by_name(&["v1", "v2"]) {
        v.install_refresh(&n.key_id, Epoch(2)).unwrap();
    }
    // Review finding on #90: had v3 aborted instead, the freeze lifts and a
    // rotation lands; resuming its older staged blob would undo that
    // rotation, so the install refuses and the output stays staged.
    let v3 = &n.vs[2];
    assert!(v3.abort_refresh(&n.key_id));
    v3.accept_user_deal(&n.key_id, &deal.public, &deal.shares[&pid("v3")]).unwrap();
    v3.resume_refresh(&descriptor, &staged[&pid("v3")].1).unwrap();
    assert_eq!(v3.install_refresh(&n.key_id, Epoch(2)).unwrap_err().code, ErrorCode::ResourceConflict);
    assert_eq!(v3.staged_refresh(&n.key_id), Some(descriptor.clone()));

    let restarted = provider(EVM, "v3", 1_202);
    restarted.load_share(&n.dkg.descriptor, &pid("v3"), &n.dkg.sealed_shares[2].1).unwrap();
    // A blob sealed for another participant does not open here.
    assert!(restarted.resume_refresh(&descriptor, &staged[&pid("v2")].1).is_err());
    restarted.resume_refresh(&descriptor, &staged[&pid("v3")].1).unwrap();
    restarted.install_refresh(&n.key_id, Epoch(2)).unwrap();
    assert_eq!(restarted.network_public(&n.key_id).unwrap(), n.vs[0].network_public(&n.key_id).unwrap(), "the resumed member holds the refreshed key");
    assert_eq!(restarted.load_share(&n.dkg.descriptor, &pid("v3"), &n.dkg.sealed_shares[2].1).unwrap_err().code, ErrorCode::ResourceConflict);
}

/// A stalled refresh is aborted on every member: its messages are refused,
/// the user freeze lifts, the old epoch keeps signing, and a new refresh at
/// a higher epoch completes on the same instances.
#[test]
fn abort_refresh_lifts_the_freeze_and_a_new_refresh_completes() {
    let n = Net::new(EVM, "net-refresh-abort", &names("v", 3), 2, validator_primes(), 1_300);
    let view = enroll(&n.refs(), &n.key_id, &share_key(EVM, 1));
    let committee = names("v", 3);
    let stale = start_refresh(&n, &n.by_name(&["v1", "v2"]), &n.refs(), &committee, 2);
    for v in n.refs() {
        assert!(v.abort_refresh(&n.key_id));
        assert!(!v.abort_refresh(&n.key_id), "nothing is left to abort");
    }
    let m = stale.iter().find(|m| m.from != pid("v1") && m.to.as_ref().is_none_or(|t| *t == pid("v1"))).unwrap();
    assert_eq!(n.vs[0].dkg_receive(&n.key_id, m).err().unwrap().code, ErrorCode::NotFound);
    let deal = share_key(EVM, 1).rotation_deal(&share_key(EVM, 2), &view, &mut rng(1_301)).unwrap();
    for v in n.refs() {
        v.accept_user_deal(&n.key_id, &deal.public, &deal.shares[v.participant()]).unwrap();
    }
    // Validators alone never sign under a network key that has a user (#94).
    assert_eq!(validators_sign(&n.key_id, &n.by_name(&["v2", "v3"]), "epoch-1", digest("aborted")).unwrap_err().code, ErrorCode::ScopeMismatch);
    let staged = deliver(&n.key_id, &n.refs(), start_refresh(&n, &n.by_name(&["v1", "v2"]), &n.refs(), &committee, 3));
    assert_eq!(staged.len(), 3);
    for v in n.refs() {
        v.install_refresh(&n.key_id, Epoch(3)).unwrap();
        assert_eq!(v.user_view(&n.key_id, &root()).unwrap().key_epoch, Epoch(3));
    }
}

/// The per-user ECDSA addend `e` (left by a rotation) is re-shared with the
/// network share: after the refresh the user's address is unchanged, the
/// addend's commitment is new, the rotated user plus t refreshed validators
/// sign for `X_u` once the user runs a new per-user aux generation, and the
/// retired user share still cannot sign.
#[test]
fn refresh_reshares_the_user_addends_and_keeps_every_address() {
    let n = Net::new(EVM, "net-refresh-user", &names("v", 3), 2, validator_primes(), 1_400);
    let view = enroll(&n.refs(), &n.key_id, &share_key(EVM, 1));
    let deal = share_key(EVM, 1).rotation_deal(&share_key(EVM, 2), &view, &mut rng(1_401)).unwrap();
    let rotated: Vec<UserKeyView> = n.refs().iter().map(|v| v.accept_user_deal(&n.key_id, &deal.public, &deal.shares[v.participant()]).unwrap()).collect();
    assert!(!rotated[0].addend_commitment.is_empty(), "the rotation left a per-user addend");

    let old = n.vs[0].network_public(&n.key_id).unwrap();
    let c = ceremony(n.key_id.as_str(), &names("v", 3), 2, 2);
    run_refresh(&n.by_name(&["v2", "v3"]), &n.refs(), &c, &old, validator_primes()).unwrap();
    let views: Vec<UserKeyView> = n.refs().iter().map(|v| v.user_view(&n.key_id, &root()).unwrap()).collect();
    assert!(views.windows(2).all(|w| w[0] == w[1]), "every validator holds the same view");
    let after = &views[0];
    assert_eq!((after.key_epoch, &after.address_key, &after.user_point), (Epoch(2), &view.address_key, &rotated[0].user_point));
    assert_ne!(after.addend_commitment, rotated[0].addend_commitment, "the addend shares moved to a new polynomial");

    let mut primes = more_primes();
    let user = user_with_aux(&n.refs(), share_key(EVM, 2), after, 1, validator_primes(), primes.swap_remove(20));
    let d = digest("user after refresh");
    let party = party(EVM, &slot(DEVNET, 0), &op("op-after-refresh"));
    let sig = sign(&n.key_id, &n.by_name(&["v1", "v3"]), Some(&user), "user-after", &payload(EVM, d), &party, &mut Ledgers::default()).unwrap();
    assert!(k256_verify(view.address_key.as_slice(), &d, &sig), "rotated user + 2 refreshed validators sign for the unchanged X_u");
    let retired = Cggmp24UserSigner::new(share_key(EVM, 1), after.clone(), Box::new(rng(1_402)));
    assert_eq!(retired.err().map(|e| e.code), Some(ErrorCode::ScopeMismatch), "the retired user share is not the registered one");
}

/// With the per-user state sealed at rest (`with_user_state`, #70), the
/// install seals the re-shared user records before it installs them: a
/// validator restarted after the refresh reloads the new epoch's record,
/// not the one the refresh retired.
#[test]
fn refresh_seals_the_reshared_user_records_and_a_restart_reloads_them() {
    let dir = tempfile::tempdir().unwrap();
    let at_rest = [0x61; 32];
    let stored = |name: &str, seed: u64| {
        let path = dir.path().join(format!("{name}.user-state"));
        let mut hwm = path.as_os_str().to_owned();
        hwm.push(".hwm");
        let mark = std::sync::Arc::new(oic_one_time_state_ledger::FileHighWater::new(hwm));
        provider(EVM, name, seed).with_user_state(&path, oic_at_rest::AtRestKey::from_bytes(at_rest), mark).unwrap()
    };
    let names = names("v", 3);
    let key_id = KeyId::unchecked("net-refresh-sealed");
    let vs: Vec<_> = names.iter().enumerate().map(|(i, n)| stored(n, 1_600 + i as u64)).collect();
    let refs: Vec<_> = vs.iter().collect();
    oic_crypto_provider_cggmp24_secp256k1::run_dkg(&refs, &ceremony(key_id.as_str(), &names, 2, 1), validator_primes()).unwrap();
    introduce(&refs, None);
    let view = enroll(&refs, &key_id, &share_key(EVM, 1));
    let deal = share_key(EVM, 1).rotation_deal(&share_key(EVM, 2), &view, &mut rng(1_601)).unwrap();
    let rotated = refs[0].accept_user_deal(&key_id, &deal.public, &deal.shares[&pid("v1")]).unwrap();
    for v in &refs[1..] {
        v.accept_user_deal(&key_id, &deal.public, &deal.shares[v.participant()]).unwrap();
    }

    let old = refs[0].network_public(&key_id).unwrap();
    let out = run_refresh(&refs[..2], &refs, &ceremony(key_id.as_str(), &names, 2, 2), &old, validator_primes()).unwrap();
    let after = refs[0].user_view(&key_id, &root()).unwrap();
    assert_eq!((after.key_epoch, &after.address_key), (Epoch(2), &view.address_key));
    assert_ne!(after.addend_commitment, rotated.addend_commitment);
    drop(refs);
    drop(vs);

    let restarted = stored("v1", 1_600);
    restarted.load_share(&out.descriptor, &pid("v1"), &out.sealed_shares[0].1).unwrap();
    assert_eq!(restarted.user_view(&key_id, &root()).unwrap(), after, "the sealed file holds the refreshed record");
}

/// Repair: v3's share is lost. A replacement v3 with an empty store joins a
/// refresh dealt by v1 and v2 and ends with a working share of the same key
/// at the next epoch. User parties never join a refresh.
#[test]
fn lost_share_is_repaired_by_t_helpers_and_signs() {
    let n = Net::new(EVM, "net-repair", &names("v", 3), 2, validator_primes(), 1_500);
    let old = n.vs[0].network_public(&n.key_id).unwrap();
    let replacement = provider(EVM, "v3", 1_590);
    introduce(&[&n.vs[0], &n.vs[1], &replacement], None);
    let c = ceremony(n.key_id.as_str(), &names("v", 3), 2, 2);
    let out = run_refresh(&n.by_name(&["v1", "v2"]), &[&n.vs[0], &n.vs[1], &replacement], &c, &old, validator_primes()).unwrap();
    assert_eq!(out.descriptor.public_key, old.descriptor.public_key);
    let d = digest("repaired");
    let sig = validators_sign(&n.key_id, &[&replacement, &n.vs[1]], "repaired", d).unwrap();
    assert!(k256_verify(old.descriptor.public_key.bytes.as_slice(), &d, &sig));

    // A refresh never adds a member, and never a user party.
    let mut outsider = names("v", 3);
    outsider.push(user_participant_id(&root()).as_str().to_string());
    let deal = n.vs[0].refresh_deal(&n.key_id, &[pid("v1"), pid("v2")], &outsider.iter().map(|s| pid(s)).collect::<Vec<_>>());
    assert_eq!(deal.unwrap_err().code, ErrorCode::ScopeMismatch);
}

/// A33, durable floor: an instance that installed the refreshed epoch
/// records it outside its share store, so a fresh process of the same
/// validator restored from a backup taken before the refresh refuses the
/// old share. Without the floor the old share would load.
#[test]
fn durable_floor_refuses_a_restored_old_share() {
    use oic_one_time_state_ledger::FileKeyEpochFloor;
    use std::sync::Arc;
    let n = Net::new(EVM, "net-floor", &names("v", 3), 2, validator_primes(), 1_200);
    let old = n.vs[0].network_public(&n.key_id).unwrap();
    let c = ceremony(n.key_id.as_str(), &names("v", 3), 2, 2);
    let out = run_refresh(&n.refs(), &n.refs(), &c, &old, validator_primes()).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let floors = dir.path().join("floors");

    let moved = provider(EVM, "v1", 1_200).with_epoch_floor(Arc::new(FileKeyEpochFloor::new(&floors)));
    moved.load_share(&out.descriptor, &pid("v1"), &out.sealed_shares[0].1).unwrap();
    drop(moved);

    // A restart restored from the old backup: same validator, same floor.
    let restarted = provider(EVM, "v1", 1_200).with_epoch_floor(Arc::new(FileKeyEpochFloor::new(&floors)));
    let err = restarted.load_share(&n.dkg.descriptor, &pid("v1"), &n.dkg.sealed_shares[0].1).unwrap_err();
    assert_eq!(err.code, ErrorCode::ResourceConflict, "{}", err.detail);
    assert!(err.detail.contains("durable floor"), "{}", err.detail);
    restarted.load_share(&out.descriptor, &pid("v1"), &out.sealed_shares[0].1).expect("the current epoch still loads");

    // The memory-only floor of a fresh instance would have let it in.
    provider(EVM, "v1", 1_200).load_share(&n.dkg.descriptor, &pid("v1"), &n.dkg.sealed_shares[0].1).expect("without a durable floor the old share loads");
}

/// A fresh key generation cannot reuse a key ID the instance holds, in
/// memory or behind its durable floor: it would raise the floor (retiring
/// the old share) for a different key and drop the old key's user records,
/// and a failed user-record write after that would leave neither share.
#[test]
fn key_generation_refuses_a_held_key_id() {
    use oic_one_time_state_ledger::FileKeyEpochFloor;
    use std::sync::Arc;
    let n = Net::new(EVM, "net-reuse", &names("v", 3), 2, validator_primes(), 1_300);
    let again = ceremony(n.key_id.as_str(), &names("v", 3), 2, 2);
    let err = n.vs[0].dkg_start(&again, validator_primes().remove(0)).unwrap_err();
    assert_eq!(err.code, ErrorCode::ResourceConflict, "{}", err.detail);
    assert!(err.detail.contains("new key ID"), "{}", err.detail);
    n.vs[0].network_public(&n.key_id).expect("the held key is untouched");

    // After a restart the durable floor alone still refuses it.
    let dir = tempfile::tempdir().unwrap();
    let floors = dir.path().join("floors");
    let first = provider(EVM, "v1", 1_300).with_epoch_floor(Arc::new(FileKeyEpochFloor::new(&floors)));
    first.load_share(&n.dkg.descriptor, &pid("v1"), &n.dkg.sealed_shares[0].1).unwrap();
    drop(first);
    let restarted = provider(EVM, "v1", 1_300).with_epoch_floor(Arc::new(FileKeyEpochFloor::new(&floors)));
    let err = restarted.dkg_start(&again, validator_primes().remove(0)).unwrap_err();
    assert_eq!(err.code, ErrorCode::ResourceConflict, "{}", err.detail);

    // A new key ID still starts.
    let fresh = ceremony("net-reuse-2", &names("v", 3), 2, 1);
    restarted.dkg_start(&fresh, validator_primes().remove(0)).expect("a new key ID starts");

    // A share for the key ID loaded while a key generation for it runs
    // (`load_share` does not wait for the ceremony) is not replaced when
    // it finishes, though the new epoch is above the loaded one.
    let racing: Vec<_> = (0..3).map(|i| provider(EVM, &format!("v{}", i + 1), 1_300 + i)).collect();
    let epoch2 = ceremony(n.key_id.as_str(), &names("v", 3), 2, 2);
    let mut queue: VecDeque<CeremonyMessage> = VecDeque::new();
    for (p, primes) in racing.iter().zip(validator_primes()) {
        queue.extend(p.dkg_start(&epoch2, primes).unwrap());
    }
    racing[0].load_share(&n.dkg.descriptor, &pid("v1"), &n.dkg.sealed_shares[0].1).unwrap();
    let mut refused = Vec::new();
    while let Some(m) = queue.pop_front() {
        for (i, p) in racing.iter().enumerate().filter(|(_, p)| *p.participant() != m.from && m.to.as_ref().is_none_or(|to| to == p.participant())) {
            match p.dkg_receive(&epoch2.key_id, &m) {
                Ok(step) => queue.extend(step.outgoing),
                Err(e) => refused.push((i, e)),
            }
        }
    }
    let (i, err) = refused.first().expect("v1 refuses to finish");
    assert_eq!((*i, err.code), (0, ErrorCode::ResourceConflict), "{}", err.detail);
    assert_eq!(racing[0].network_public(&n.key_id).unwrap().descriptor, n.dkg.descriptor, "the loaded key is untouched");
}
