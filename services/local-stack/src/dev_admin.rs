//! DEVELOPMENT-ONLY administrative and freeze-responder signing keys.
//!
//! A real deployment keeps every administrator key on its holder's own
//! device and a freeze responder key with its designated responder; no
//! server ever holds them. The local stack is one process on one machine
//! with simulator funds, so bootstrap keeps its three generated admin keys
//! and one freeze-responder key in `<state>/development-admin-keys.json`
//! (mode 0600, inside the 0700 state directory, never in the handoff
//! directory). The local routes in `http.rs` use them to sign exactly the
//! object being submitted (a configuration proposal's `signed_hash`, a
//! `FreezeProposal`, an `UnfreezeProposal`), never a caller-supplied hash.
//!
//! How to use: [`DevelopmentAdminKeys::generate`] at bootstrap, then
//! [`DevelopmentAdminKeys::load`] when the stack opens. Installs bootstrapped
//! before this file existed load `None`: they keep working, with no freeze
//! responder and no local signing routes.

use crate::{provision::Provisioned, storage::*, PROFILE};
use ed25519_dalek::{Signer as _, SigningKey, VerifyingKey};
use oic_domain_types::*;
use serde::{Deserialize, Serialize};
use std::path::Path;

/// File name under the state directory.
pub(crate) const FILE: &str = "development-admin-keys.json";

/// The persisted development keys. Secret key bytes; never log or export.
#[derive(Serialize, Deserialize)]
pub(crate) struct DevelopmentAdminKeys {
    warning: String,
    profile: String,
    admins: Vec<(CredentialId, [u8; 32])>,
    freeze_responder: (CredentialId, [u8; 32]),
}

fn signature(key: &SigningKey, hash: &Hash32) -> SignatureBytes {
    SignatureBytes { scheme: SchemeId::Ed25519Pure, bytes: Bytes(key.sign(&hash.0).to_bytes().to_vec()) }
}

impl DevelopmentAdminKeys {
    /// Keep bootstrap's admin keys and generate the freeze responder key.
    pub(crate) fn generate(admins: &[(CredentialId, SigningKey)]) -> Self {
        DevelopmentAdminKeys {
            warning: "DEVELOPMENT ONLY: administrator and freeze-responder private keys for the local simulator stack. Never copy them into another profile, deployment, or repository.".into(),
            profile: PROFILE.into(),
            admins: admins.iter().map(|(id, k)| (id.clone(), k.to_bytes())).collect(),
            freeze_responder: (CredentialId::unchecked("local-freeze-responder"), crate::provision::seed()),
        }
    }

    /// Load the keys for an opened install, or `None` when the file is
    /// absent. Refuses (`RecoveryRequired`) a file for another profile or
    /// whose admin keys are not exactly the install's enrolled admin keys.
    pub(crate) fn load(state: &Path, provisioned: &Provisioned) -> OicResult<Option<Self>> {
        let path = state.join(FILE);
        if !path.exists() {
            return Ok(None);
        }
        let keys: Self = read(&path)?;
        let public: Vec<(CredentialId, Bytes)> =
            keys.admins.iter().map(|(id, k)| (id.clone(), Bytes(SigningKey::from_bytes(k).verifying_key().to_bytes().to_vec()))).collect();
        // Empty once people took over (`admin_people.rs`).
        if keys.profile != PROFILE || !(public.is_empty() || public == provisioned.admins) {
            return Err(io("development admin keys do not belong to this local install"));
        }
        Ok(Some(keys))
    }

    /// Delete the administrator keys from the file, keeping the freeze
    /// responder's: a freeze only stops things.
    pub(crate) fn forget_admins(state: &Path) -> OicResult<()> {
        let path = state.join(FILE);
        if !path.exists() {
            return Ok(());
        }
        let mut keys: Self = read(&path)?;
        keys.admins.clear();
        crate::storage::replace(&path, &keys)
    }

    /// The administrators on `roster` whose key is held here.
    pub(crate) fn on_roster(&self, roster: &oic_signer::AdminRoster) -> Vec<&CredentialId> {
        let held = |id: &CredentialId, k: &[u8; 32]| roster.admin_keys.contains(&(id.clone(), SigningKey::from_bytes(k).verifying_key().into()));
        self.admins.iter().filter(|(id, k)| held(id, k)).map(|(id, _)| id).collect()
    }

    /// The designated freeze responder the authority is configured with.
    pub(crate) fn responder(&self) -> (CredentialId, VerifyingKey) {
        (self.freeze_responder.0.clone(), SigningKey::from_bytes(&self.freeze_responder.1).verifying_key())
    }

    /// The responder's id and signature over `hash` (a `FreezeProposal` hash).
    pub(crate) fn responder_sign(&self, hash: &Hash32) -> (CredentialId, SignatureBytes) {
        (self.freeze_responder.0.clone(), signature(&SigningKey::from_bytes(&self.freeze_responder.1), hash))
    }

    /// One administrator's signature over `hash`; `NotFound` for an unknown id.
    pub(crate) fn admin_sign(&self, credential_id: &CredentialId, hash: &Hash32) -> OicResult<CredentialSignature> {
        let (id, key) = self
            .admins
            .iter()
            .find(|(id, _)| id == credential_id)
            .ok_or_else(|| OicError::new(ErrorCode::NotFound, "no development admin key with this credential id"))?;
        Ok(CredentialSignature { credential_id: id.clone(), signature: signature(&SigningKey::from_bytes(key), hash) })
    }

    /// Signatures over `hash` of every development administrator on
    /// `roster` (with the same key): the administrators whose signatures
    /// count once the roster changed.
    pub(crate) fn roster_sign(&self, roster: &oic_signer::AdminRoster, hash: &Hash32) -> OicResult<Vec<CredentialSignature>> {
        self.on_roster(roster).into_iter().map(|id| self.admin_sign(id, hash)).collect()
    }

    /// Signatures of the first two administrators (the genesis quorum) over
    /// `hash`, for the genesis roster and signer trust configuration.
    pub(crate) fn quorum_sign(&self, hash: &Hash32) -> OicResult<Vec<CredentialSignature>> {
        self.admins.iter().take(2).map(|(id, _)| self.admin_sign(id, hash)).collect()
    }

    /// Signatures of every development administrator over `hash`, for an
    /// object whose verifier counts its own roster's members among them
    /// (signatures from credentials outside that roster do not count).
    pub(crate) fn sign_all(&self, hash: &Hash32) -> OicResult<Vec<CredentialSignature>> {
        self.admins.iter().map(|(id, _)| self.admin_sign(id, hash)).collect()
    }
}
