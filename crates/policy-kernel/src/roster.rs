//! The institution's administrative roster (RFC 0001 §4.2): the keys and
//! quorum that authorize policies, destinations, enrollments, credential
//! changes, unfreezes and the next roster.
//!
//! How to use: one [`AdminRoster`] is shared by the D1 authority and every
//! signer, and each verifies it independently. The first roster
//! (`roster_epoch` 1, see [`admin_roster`]) is provisioned out of band. A
//! successor is exactly one epoch above the roster in force, names its hash,
//! and carries a quorum of the administrators in force
//! ([`verify_admin_roster_succession`]) and a quorum of its own
//! ([`verify_admin_roster`]), so the outgoing quorum authorizes its
//! replacement and the incoming administrators hold their keys. Whether it
//! widens (a new or changed key, a lower quorum) or narrows is decided by the
//! holder's diff; a widening roster waits for the holder's
//! privilege-expansion delay.

use crate::count_quorum_signatures;
use ed25519_dalek::VerifyingKey;
use oic_canonical_encoding::domain_hash;
use oic_domain_types::*;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// The administrative keys and quorum in force, signed by administrators.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminRoster {
    /// Institution (security root) this roster belongs to.
    pub institution_id: InstitutionId,
    /// Environment this roster belongs to.
    pub environment_id: EnvironmentId,
    /// Position in the roster sequence; the first is 1.
    pub roster_epoch: Epoch,
    /// [`admin_roster_hash`] of the roster at `roster_epoch - 1`; `None`
    /// exactly at epoch 1.
    pub previous_roster_hash: Option<Hash32>,
    /// Administrative credentials and their Ed25519 keys; ids are unique.
    pub admin_keys: Vec<(CredentialId, VerifyingKey)>,
    /// Distinct administrative signatures an administrative act needs; at
    /// least 1 and at most `admin_keys.len()`.
    pub admin_quorum: u8,
    /// Administrative signatures over [`admin_roster_hash`].
    pub administrative_signatures: Vec<CredentialSignature>,
}

/// Every field of [`AdminRoster`] except `administrative_signatures`: the
/// preimage of [`admin_roster_hash`].
#[derive(Clone, Debug, Serialize)]
pub struct AdminRosterUnsigned<'a> {
    /// See [`AdminRoster`].
    pub institution_id: &'a InstitutionId,
    /// See [`AdminRoster`].
    pub environment_id: &'a EnvironmentId,
    /// See [`AdminRoster`].
    pub roster_epoch: Epoch,
    /// See [`AdminRoster`].
    pub previous_roster_hash: Option<Hash32>,
    /// See [`AdminRoster`].
    pub admin_keys: &'a [(CredentialId, VerifyingKey)],
    /// See [`AdminRoster`].
    pub admin_quorum: u8,
}

impl<'a> From<&'a AdminRoster> for AdminRosterUnsigned<'a> {
    fn from(r: &'a AdminRoster) -> Self {
        AdminRosterUnsigned {
            institution_id: &r.institution_id,
            environment_id: &r.environment_id,
            roster_epoch: r.roster_epoch,
            previous_roster_hash: r.previous_roster_hash,
            admin_keys: &r.admin_keys,
            admin_quorum: r.admin_quorum,
        }
    }
}

impl AdminRoster {
    /// An unsigned successor: one epoch up, naming this roster's hash, with
    /// the same keys and quorum and no signatures. Change it, then collect
    /// signatures.
    pub fn successor(&self) -> OicResult<Self> {
        Ok(AdminRoster {
            roster_epoch: Epoch(self.roster_epoch.0.checked_add(1).ok_or_else(|| OicError::invalid_request("roster epoch exhausted"))?),
            previous_roster_hash: Some(admin_roster_hash(self)?),
            administrative_signatures: vec![],
            ..self.clone()
        })
    }
}

/// `SHA256("OIC/ADMIN_ROSTER/v1" || CanonicalEncode(AdminRosterUnsigned))`.
pub fn admin_roster_hash(r: &AdminRoster) -> OicResult<Hash32> {
    domain_hash(domains::ADMIN_ROSTER, &AdminRosterUnsigned::from(r))
}

/// The unsigned first roster (`roster_epoch` 1, no predecessor).
pub fn admin_roster(institution_id: InstitutionId, environment_id: EnvironmentId, admin_keys: Vec<(CredentialId, VerifyingKey)>, admin_quorum: u8) -> AdminRoster {
    AdminRoster {
        institution_id,
        environment_id,
        roster_epoch: Epoch(1),
        previous_roster_hash: None,
        admin_keys,
        admin_quorum,
        administrative_signatures: vec![],
    }
}

/// Add `admins`' Ed25519 signatures over [`admin_roster_hash`].
pub fn sign_admin_roster(mut r: AdminRoster, admins: &[(CredentialId, ed25519_dalek::SigningKey)]) -> OicResult<AdminRoster> {
    use ed25519_dalek::Signer as _;
    let h = admin_roster_hash(&r)?;
    r.administrative_signatures = admins
        .iter()
        .map(|(id, k)| CredentialSignature {
            credential_id: id.clone(),
            signature: SignatureBytes { scheme: SchemeId::Ed25519Pure, bytes: Bytes(k.sign(&h.0).to_bytes().to_vec()) },
        })
        .collect();
    Ok(r)
}

/// Check `r`'s content without its signatures: this institution and
/// environment, a predecessor exactly when the epoch is above 1, unique
/// credential ids, and a quorum between 1 and the number of keys
/// (`InvalidRequest` for each). Use it on an unsigned proposal.
pub fn check_admin_roster_shape(r: &AdminRoster, institution_id: &InstitutionId, environment_id: &EnvironmentId) -> OicResult<()> {
    if &r.institution_id != institution_id || &r.environment_id != environment_id {
        return Err(OicError::invalid_request("admin roster belongs to another institution or environment"));
    }
    if r.roster_epoch.0 == 0 || (r.roster_epoch.0 == 1) != r.previous_roster_hash.is_none() {
        return Err(OicError::invalid_request("admin roster names a predecessor exactly when its epoch is above 1"));
    }
    let ids: BTreeSet<_> = r.admin_keys.iter().map(|(id, _)| id).collect();
    if ids.len() != r.admin_keys.len() {
        return Err(OicError::invalid_request("admin roster lists a credential id twice"));
    }
    if r.admin_quorum == 0 || r.admin_keys.len() < usize::from(r.admin_quorum) {
        return Err(OicError::invalid_request("administrative quorum must be at least 1 and satisfiable"));
    }
    Ok(())
}

/// Check `r` on its own: [`check_admin_roster_shape`], then at least
/// `admin_quorum` distinct signatures by its own keys over
/// [`admin_roster_hash`] (`InvalidSignature`). A successor must also pass
/// [`verify_admin_roster_succession`].
pub fn verify_admin_roster(r: &AdminRoster, institution_id: &InstitutionId, environment_id: &EnvironmentId) -> OicResult<()> {
    check_admin_roster_shape(r, institution_id, environment_id)?;
    let n = count_quorum_signatures(&admin_roster_hash(r)?.0, &r.administrative_signatures, &r.admin_keys);
    if n < usize::from(r.admin_quorum) {
        return Err(OicError::invalid_signature(format!("admin roster quorum of its own administrators not met: {n} of {}", r.admin_quorum)));
    }
    Ok(())
}

/// Check, without signatures, that `next` can follow `current`: exactly one
/// epoch above it and naming its hash (`Conflict` otherwise), and keeping
/// the key of every credential it keeps (`InvalidRequest`). A credential
/// signs once, so a new key under a kept id could never meet both the
/// outgoing and the incoming quorum: rotate a key by adding it under a new
/// credential id, then removing the old one.
pub fn check_admin_roster_order(current: &AdminRoster, next: &AdminRoster) -> OicResult<()> {
    if next.roster_epoch.0 != current.roster_epoch.0.saturating_add(1) || next.previous_roster_hash != Some(admin_roster_hash(current)?) {
        return Err(OicError::new(
            ErrorCode::Conflict,
            format!("admin roster must be epoch {} naming the roster {} in force", current.roster_epoch.0 + 1, current.roster_epoch),
        ));
    }
    if let Some((id, _)) = next.admin_keys.iter().find(|(id, k)| current.admin_keys.iter().any(|(c, old)| c == id && old != k)) {
        return Err(OicError::invalid_request(format!(
            "administrator {id} keeps its credential id with a new key; add the new key under a new credential id, then remove the old one"
        )));
    }
    Ok(())
}

/// Check that `next` follows `current` ([`check_admin_roster_order`]) and
/// is signed by a quorum of `current`'s administrators (`InvalidSignature`).
pub fn verify_admin_roster_succession(current: &AdminRoster, next: &AdminRoster) -> OicResult<()> {
    check_admin_roster_order(current, next)?;
    let n = count_quorum_signatures(&admin_roster_hash(next)?.0, &next.administrative_signatures, &current.admin_keys);
    if n < usize::from(current.admin_quorum) {
        return Err(OicError::invalid_signature(format!("the administrators in force did not authorize this roster: {n} of {}", current.admin_quorum)));
    }
    Ok(())
}
