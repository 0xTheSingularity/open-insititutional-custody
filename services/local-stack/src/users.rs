//! Super wallet users on the local stack's FROST 2-of-3 Solana key.
//! DEVELOPMENT ONLY. Not audited; never use with real funds.
//!
//! [`Stack::open`] gives each Solana validator sealed per-user state
//! (`<state>/user-state-<i>`, sealed with a key derived from that signer's
//! sealing secret and fenced by a high-water mark kept in the local
//! authority, like the signer ledgers), an Ed25519 identity key derived the
//! same way, and its peers' identity keys; then it loads every registered
//! user key into each Solana signer before serving. The API's `/v1/users`
//! routes run over [`LocalUsers`], and the coordinator relays the user party
//! to the user's device through the same `UserDesk`.
//!
//! How a client enrolls a user and pays from the user's wallet, in order:
//!
//! 1. `GET /v1/user-networks/<solana key id>` (read): committee, threshold
//!    and validator identity keys, if the device deals a backup or escrow.
//! 2. `POST /v1/users` (administrator bearer) with
//!    `{network_key_id, registration[, backup, escrow]}`. The development
//!    admins also enroll the user key descriptor in every signer's material
//!    enrollment.
//! 3. `POST /v1/users/{root}/passkeys` (administrator) with the passkey.
//! 4. `POST /v1/vaults/operating/wallets` (administrator) with
//!    `{wallet, key}`: `key` is the reply's `key`, `wallet` a Solana
//!    `ChainWallet` in vault `operating` at the adapter's address for it.
//! 5. `POST /local/v1/configuration-proposals/{proposal}/approve` with
//!    `{"credential_id":"local-admin-1"}`, then `local-admin-2`
//!    (administrator): the wallet activates (the local policy has no
//!    expansion delay).
//! 6. `POST /local/v1/users/{root}/materials` (administrator): the
//!    development admins sign a material enrollment one epoch higher that
//!    also lists every active wallet at the user's key, and every signer
//!    takes it at once (`Signer::advance_material_enrollment`). The reply is
//!    that enrollment; a device verifies envelopes against it.
//! 7. Fund the wallet: `POST /local/v1/controls` (operator) with
//!    `{"id":..,"chain":"solana","action":"receive","amount":..,"to":"0x<X_u>"}`.
//! 8. Intents from the wallet as usual; while submit runs, the device answers
//!    `GET /v1/users/{root}/sessions` (console bearer, which holds submit).
//!
//! Verify: `cargo test -p oic-service-local-stack --test money_loop super_wallet`
use crate::{storage::*, AuthorityLedgerMark, Stack};
use axum::{
    extract::{Path as UrlPath, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use oic_authorization_state::{Authority, FileAuthorityStore};
use oic_crypto_provider::{RootId, UserKeyId};
use oic_crypto_provider_frost_ed25519::user_share::{UserKeyView, UserRegistration};
use oic_crypto_provider_frost_ed25519::FrostEd25519Provider;
use oic_domain_types::*;
use oic_service_api::{ApiStore, Scope, UserCall, UserDesk, UserRegistry};
use oic_signer::Signer;
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};

/// The latest admin-signed material enrollment, kept beside the stores; a
/// restart opens every signer with it.
const ENROLLMENT_FILE: &str = "material-enrollment.json";
/// How long a signing job waits for the user's device at each step.
const DEVICE_REPLY_TIMEOUT: Duration = Duration::from_secs(60);

fn derived(label: &str, sealing: &[u8; 32]) -> [u8; 32] {
    oic_canonical_encoding::sha256(&[label.as_bytes(), sealing.as_slice()].concat()).0
}

/// The FROST provider of Solana signer `index` with sealed per-user state
/// and an identity key, both derived from its sealing secret.
pub(crate) fn provider(
    state: &Path,
    sealing: &[u8; 32],
    participant: &ParticipantId,
    index: usize,
    authority: &Arc<Authority<FileAuthorityStore>>,
) -> OicResult<Arc<FrostEd25519Provider>> {
    let at_rest = oic_at_rest::AtRestKey::from_bytes(derived("oic-local-stack/user-state-key/v1", sealing));
    let mark = AuthorityLedgerMark { authority: authority.clone(), ledger_id: format!("local-user-state-{index}") };
    let provider = FrostEd25519Provider::with_os_rng(participant.clone(), *sealing)?.with_user_state(
        state.join(format!("user-state-{index}")),
        at_rest,
        Arc::new(mark),
    )?;
    provider.set_identity_key(derived("oic-local-stack/identity-key/v1", sealing));
    Ok(Arc::new(provider))
}

/// The material enrollment every signer opens with: the newest one the
/// development admins signed ([`ENROLLMENT_FILE`]), else the bootstrap one.
pub(crate) fn material_enrollment(state: &Path, bootstrap: &MaterialEnrollment) -> OicResult<MaterialEnrollment> {
    let path = state.join(ENROLLMENT_FILE);
    if !path.exists() {
        return Ok(bootstrap.clone());
    }
    let stored: MaterialEnrollment = read(&path)?;
    if stored.institution_id != bootstrap.institution_id || stored.environment_id != bootstrap.environment_id || stored.enrollment_epoch <= bootstrap.enrollment_epoch {
        return Err(io(format!("{} does not extend this install's material enrollment", path.display())));
    }
    Ok(stored)
}

/// The in-process validators of the Solana key as the API's user registry,
/// plus the development admins' material enrollment of user keys and
/// wallets.
pub(crate) struct LocalUsers {
    state: PathBuf,
    network: KeyId,
    validators: Vec<(Arc<FrostEd25519Provider>, Arc<Signer>)>,
    signers: Vec<Arc<Signer>>,
    enrollment: Mutex<MaterialEnrollment>,
    admins: Option<crate::dev_admin::DevelopmentAdminKeys>,
}

impl LocalUsers {
    /// Introduce the validators to each other and load every registered
    /// user key into its signer (after `Signer::load_key`).
    pub(crate) fn open(
        state: &Path,
        p: &crate::provision::Provisioned,
        network: &KeyDescriptor,
        validators: Vec<(Arc<FrostEd25519Provider>, Arc<Signer>)>,
        signers: &[Arc<Signer>],
        enrollment: MaterialEnrollment,
    ) -> OicResult<Arc<Self>> {
        for (a, _) in &validators {
            for (b, _) in &validators {
                if a.participant() != b.participant() {
                    a.set_peer_identity(b.participant(), b.identity_public_key()?)?;
                }
            }
        }
        for (provider, signer) in &validators {
            for root in provider.registered_users(&network.key_id) {
                signer.load_user_key(&network.key_id, &UserKeyId::new(root, SchemeId::Ed25519Pure))?;
            }
        }
        Ok(Arc::new(LocalUsers {
            state: state.to_path_buf(),
            network: network.key_id.clone(),
            validators,
            signers: signers.to_vec(),
            enrollment: Mutex::new(enrollment),
            admins: crate::dev_admin::DevelopmentAdminKeys::load(state, p)?,
        }))
    }

    /// A user desk over `store` relaying to the user's device.
    pub(crate) fn desk(self: &Arc<Self>, store: Arc<ApiStore>) -> Arc<UserDesk> {
        Arc::new(UserDesk::new(store, self.clone(), DEVICE_REPLY_TIMEOUT))
    }

    /// Add `keys` and `wallets` to the material enrollment: the development
    /// admins sign it one epoch higher, it is written to [`ENROLLMENT_FILE`]
    /// and every signer takes it. Returns the enrollment in force.
    fn enroll(&self, keys: &[KeyDescriptor], wallets: &[ChainWallet]) -> OicResult<MaterialEnrollment> {
        let mut current = self.enrollment.lock().map_err(|_| OicError::internal("material enrollment lock poisoned"))?;
        let mut next = current.clone();
        for k in keys {
            next.keys.insert(oic_policy_kernel::key_descriptor_hash(k)?);
        }
        for w in wallets {
            next.wallets.insert(oic_policy_kernel::chain_wallet_hash(w)?);
        }
        if next.keys == current.keys && next.wallets == current.wallets {
            return Ok(current.clone());
        }
        let admins = self.admins.as_ref().ok_or_else(|| {
            OicError::new(ErrorCode::Conflict, "this install has no development admin keys; bootstrap a new install to sign for super wallet users")
        })?;
        next.enrollment_epoch = Epoch(next.enrollment_epoch.0.checked_add(1).ok_or_else(|| OicError::internal("enrollment epoch exhausted"))?);
        next.administrative_signatures = admins.quorum_sign(&oic_policy_kernel::material_enrollment_hash(&next)?)?;
        replace(&self.state.join(ENROLLMENT_FILE), &next)?;
        for signer in &self.signers {
            signer.advance_material_enrollment(next.clone())?;
        }
        *current = next.clone();
        Ok(next)
    }

    /// The user key descriptor every validator loaded for `root`.
    fn user_key(&self, root: &RootId) -> OicResult<KeyDescriptor> {
        let user = UserKeyId::new(*root, SchemeId::Ed25519Pure);
        self.validators
            .first()
            .and_then(|(_, s)| s.loaded_key(&user.key_id()))
            .ok_or_else(|| OicError::new(ErrorCode::NotFound, "this user is not registered with the Solana validators"))
    }

    /// Run `f` on each validator, load the user key into each signer, and
    /// enroll the user key descriptor.
    fn on_each(&self, root: &RootId, f: impl Fn(&FrostEd25519Provider) -> OicResult<UserKeyView>) -> OicResult<Vec<UserKeyView>> {
        let mut views = Vec::new();
        for (provider, signer) in &self.validators {
            let view = f(provider)?;
            signer.load_user_key(&self.network, &view.user_key_id())?;
            views.push(view);
        }
        self.enroll(&[self.user_key(root)?], &[])?;
        Ok(views)
    }
}

/// An earlier, interrupted registration may have reached some validators:
/// keep a view registered with the same point, register the rest.
fn register_or_resume(provider: &FrostEd25519Provider, key: &KeyId, registration: &UserRegistration, register: impl Fn() -> OicResult<UserKeyView>) -> OicResult<UserKeyView> {
    match provider.user_view(key, &registration.root_id) {
        Ok(view) if view.user_point == registration.user_point => Ok(view),
        Ok(_) => Err(OicError::new(ErrorCode::Conflict, "this root id is registered with another user point")),
        Err(e) if e.code == ErrorCode::NotFound => register(),
        Err(e) => Err(e),
    }
}

impl UserRegistry for LocalUsers {
    fn register(&self, network_key_id: &KeyId, registration: &UserRegistration) -> OicResult<Vec<UserKeyView>> {
        if *network_key_id != self.network {
            return Err(OicError::new(ErrorCode::NotFound, "super wallet users run on the local Solana FROST key only"));
        }
        self.on_each(&registration.root_id, |p| register_or_resume(p, network_key_id, registration, || p.register_user(network_key_id, registration)))
    }

    fn call(&self, network_key_id: &KeyId, call: &UserCall) -> OicResult<Vec<UserKeyView>> {
        if *network_key_id != self.network {
            return Err(OicError::new(ErrorCode::NotFound, "super wallet users run on the local Solana FROST key only"));
        }
        match call {
            UserCall::Register { registration, .. } => {
                self.on_each(&registration.root_id, |p| register_or_resume(p, network_key_id, registration, || call.apply(p, network_key_id)))
            }
            _ => self.validators.iter().map(|(p, _)| call.apply(p, network_key_id)).collect(),
        }
    }

    fn validator_identities(&self, network_key_id: &KeyId) -> OicResult<BTreeMap<ParticipantId, [u8; 32]>> {
        if *network_key_id != self.network {
            return Err(OicError::new(ErrorCode::NotFound, "super wallet users run on the local Solana FROST key only"));
        }
        self.validators.iter().map(|(p, _)| Ok((p.participant().clone(), p.identity_public_key()?))).collect()
    }
}

/// `POST /local/v1/users/{root}/materials` (administer on every vault):
/// the development admins enroll the user key and every active wallet at it
/// in the signers' material enrollment (step 6 of the module docs). Replies
/// with the enrollment in force. 401 without a valid bearer, 403 without
/// administer, 404 for a user the validators do not hold.
///
/// Verify: `cargo test -p oic-service-local-stack --test money_loop super_wallet`
pub(crate) async fn enroll_materials(State(s): State<Arc<Stack>>, h: HeaderMap, UrlPath(root): UrlPath<String>) -> Response {
    let token = h.get("authorization").and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer ")).map(str::to_string);
    let result = tokio::task::spawn_blocking(move || {
        let p = s.api.authenticate(token.as_deref().unwrap_or_default()).map_err(|e| (StatusCode::UNAUTHORIZED, e))?;
        let run = || {
            s.api.authorize_institution(&p, Scope::Administer)?;
            let root = Hash32::from_hex(&root).map(RootId).ok_or_else(|| OicError::invalid_request("root id must be 64 hex characters"))?;
            let key = s.users.user_key(&root)?;
            let wallets: Vec<ChainWallet> = s.api.wallets()?.into_iter().filter(|w| w.key_id == key.key_id && w.key_epoch == key.key_epoch && w.active).collect();
            s.users.enroll(&[key], &wallets)
        };
        run().map_err(|e| {
            let status = match e.code {
                ErrorCode::ScopeMismatch | ErrorCode::InvalidSignature => StatusCode::FORBIDDEN,
                ErrorCode::InvalidRequest => StatusCode::BAD_REQUEST,
                ErrorCode::NotFound => StatusCode::NOT_FOUND,
                ErrorCode::Conflict | ErrorCode::ResourceConflict => StatusCode::CONFLICT,
                _ => StatusCode::SERVICE_UNAVAILABLE,
            };
            (status, e)
        })
    })
    .await;
    match result {
        Ok(Ok(enrollment)) => Json(enrollment).into_response(),
        Ok(Err((status, e))) => (status, Json(e)).into_response(),
        Err(_) => (StatusCode::SERVICE_UNAVAILABLE, Json(OicError::internal("worker stopped"))).into_response(),
    }
}
