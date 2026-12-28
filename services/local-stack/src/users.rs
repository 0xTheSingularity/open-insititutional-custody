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
//! How a client enrolls a user and pays from the user's wallet, in order.
//! The handoff's `console.json` bearer (read, propose, submit,
//! manage_users) does every step except funding and approval:
//!
//! 1. `GET /v1/user-networks/<solana key id>`: committee, threshold and
//!    validator identity keys, if the device deals a backup or escrow.
//! 2. `POST /v1/users` with `{network_key_id, registration[, backup, escrow]}`.
//!    The development admins also enroll the user key descriptor in every
//!    signer's material enrollment.
//! 3. `POST /v1/users/{root}/passkeys` with the passkey.
//! 4. `POST /local/v1/users/{root}/wallet` (no body): enrolls and activates
//!    the Solana wallet `sw-user-wallet-<root hex>` at `X_u` in vault
//!    `operating` with both development admins, and every signer takes a
//!    material enrollment that lists it. Replies `{wallet,
//!    material_enrollment}`; a device verifies envelopes against the
//!    enrollment. Repeating it returns the same wallet.
//! 5. Fund the wallet with the simulator operator bearer (not the
//!    console's): `POST /local/v1/controls` with
//!    `{"id":..,"chain":"solana","action":"receive","amount":"..","to":"0x<X_u hex>"}`.
//! 6. Intents from the wallet as usual (the approver still approves); while
//!    submit runs, the device answers `GET /v1/users/{root}/sessions`.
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

/// The material enrollment every signer opens with: the newest of the
/// bootstrap one, the one the development admins last signed for users
/// ([`ENROLLMENT_FILE`], from installs before the API store kept it) and
/// the API store's (`store`, which user enrollments and asset proposals
/// both advance).
///
/// Verify: `cargo test -p oic-service-local-stack --test money_loop super_wallet`
pub(crate) fn material_enrollment(state: &Path, bootstrap: &MaterialEnrollment, store: &ApiStore) -> OicResult<MaterialEnrollment> {
    let path = state.join(ENROLLMENT_FILE);
    let mut newest = bootstrap.clone();
    if path.exists() {
        let stored: MaterialEnrollment = read(&path)?;
        if stored.institution_id != bootstrap.institution_id || stored.environment_id != bootstrap.environment_id || stored.enrollment_epoch <= bootstrap.enrollment_epoch {
            return Err(io(format!("{} does not extend this install's material enrollment", path.display())));
        }
        newest = stored;
    }
    match store.material_enrollment()? {
        Some(e) if e.enrollment_epoch > newest.enrollment_epoch => Ok(e),
        _ => Ok(newest),
    }
}

/// The in-process validators of the Solana key as the API's user registry,
/// plus the development admins' material enrollment of user keys and
/// wallets.
pub(crate) struct LocalUsers {
    state: PathBuf,
    network: KeyId,
    validators: Vec<(Arc<FrostEd25519Provider>, Arc<Signer>)>,
    signers: Vec<Arc<Signer>>,
    /// Keeps the material enrollment in force; held while one is signed.
    store: Arc<ApiStore>,
    enrollment: Mutex<MaterialEnrollment>,
    admins: Option<crate::dev_admin::DevelopmentAdminKeys>,
    /// Held for each whole call across the validators, so two calls (say a
    /// backup and an escrow completion) cannot interleave validator by
    /// validator and leave them at different user points.
    lifecycle: Mutex<()>,
    /// The API this registry serves, set once by [`LocalUsers::bind`]
    /// after the stack builds it; weak, as the API holds this registry.
    api: std::sync::OnceLock<std::sync::Weak<oic_service_api::Api<oic_authorization_state::FileAuthorityStore>>>,
}

impl LocalUsers {
    /// Bind the API whose admin roster checks each enrollment this
    /// registry signs. Call once, right after the API is built.
    pub(crate) fn bind(&self, api: &Arc<oic_service_api::Api<oic_authorization_state::FileAuthorityStore>>) {
        let _ = self.api.set(Arc::downgrade(api));
    }

    /// Introduce the validators to each other and load every registered
    /// user key into its signer (after `Signer::load_key`).
    pub(crate) fn open(
        state: &Path,
        p: &crate::provision::Provisioned,
        network: &KeyDescriptor,
        validators: Vec<(Arc<FrostEd25519Provider>, Arc<Signer>)>,
        signers: &[Arc<Signer>],
        store: Arc<ApiStore>,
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
            store,
            enrollment: Mutex::new(enrollment),
            admins: crate::dev_admin::DevelopmentAdminKeys::load(state, p)?,
            lifecycle: Mutex::new(()),
            api: std::sync::OnceLock::new(),
        }))
    }

    /// A user desk over `store` relaying to the user's device.
    pub(crate) fn desk(self: &Arc<Self>, store: Arc<ApiStore>) -> Arc<UserDesk> {
        Arc::new(UserDesk::new(store, self.clone(), DEVICE_REPLY_TIMEOUT))
    }

    /// Add `keys` and `wallets` to the material enrollment in force (the
    /// API store's, which an activated asset proposal also advances): the
    /// development admins sign it one epoch higher, the API store and
    /// [`ENROLLMENT_FILE`] keep it, and every signer takes it. Returns the
    /// enrollment in force in the API and, when a signer's privilege
    /// expansion delay scheduled it, the latest time a signer puts it in
    /// force (`None` once every signer holds it). A repeat after a partial
    /// earlier call finishes the file write and the signer hand-off.
    /// `Conflict` when an asset proposal moved it at the same moment; repeat
    /// the call. `InvalidSignature`, with nothing stored, when the
    /// development admins do not make up the quorum of the admin roster in
    /// force or a scheduled one.
    fn enroll(&self, keys: &[KeyDescriptor], wallets: &[ChainWallet]) -> OicResult<(MaterialEnrollment, Option<UnixSeconds>)> {
        let mut current = self.enrollment.lock().map_err(|_| OicError::internal("material enrollment lock poisoned"))?;
        self.catch_up(&mut current)?;
        let Some(next) = self.signed_next(&current, keys, wallets)? else {
            // The store may hold it from an earlier call that stopped before
            // the file or the signers took it.
            let pending = self.hand_off(&current)?;
            return Ok((current.clone(), pending));
        };
        // The checked write refuses, before anything is stored, an
        // enrollment the roster in force or a scheduled one lacks.
        self.api()?.advance_signed_material_enrollment(&next)?;
        let pending = self.hand_off(&next)?;
        *current = next.clone();
        Ok((next, pending))
    }

    /// `InvalidSignature` when the development admins could not sign the
    /// enrollment that adds `keys` and `wallets` with the quorums of the
    /// admin roster in force and of a scheduled one; stores nothing.
    fn check_enrollable(&self, keys: &[KeyDescriptor], wallets: &[ChainWallet]) -> OicResult<()> {
        let mut current = self.enrollment.lock().map_err(|_| OicError::internal("material enrollment lock poisoned"))?;
        self.catch_up(&mut current)?;
        match self.signed_next(&current, keys, wallets)? {
            Some(next) => self.api()?.check_signer_quorums(&next),
            None => Ok(()),
        }
    }

    /// The API this registry is bound to.
    fn api(&self) -> OicResult<Arc<oic_service_api::Api<oic_authorization_state::FileAuthorityStore>>> {
        self.api.get().and_then(std::sync::Weak::upgrade).ok_or_else(|| OicError::internal("super wallet users are not bound to the API"))
    }

    /// Move `current` up to the API store's enrollment when that is newer.
    fn catch_up(&self, current: &mut MaterialEnrollment) -> OicResult<()> {
        if let Some(stored) = self.store.material_enrollment()? {
            if stored.enrollment_epoch > current.enrollment_epoch {
                *current = stored;
            }
        }
        Ok(())
    }

    /// `current` with `keys` and `wallets` added, one epoch higher and
    /// signed by every development admin (the signers count those on the
    /// roster they hold); `None` when `current` holds them all.
    fn signed_next(&self, current: &MaterialEnrollment, keys: &[KeyDescriptor], wallets: &[ChainWallet]) -> OicResult<Option<MaterialEnrollment>> {
        let mut next = current.clone();
        for k in keys {
            next.keys.insert(oic_policy_kernel::key_descriptor_hash(k)?);
        }
        for w in wallets {
            next.wallets.insert(oic_policy_kernel::chain_wallet_hash(w)?);
        }
        if next.keys == current.keys && next.wallets == current.wallets {
            return Ok(None);
        }
        let admins = self.admins.as_ref().ok_or_else(|| {
            OicError::new(ErrorCode::Conflict, "this install has no development admin keys; bootstrap a new install to sign for super wallet users")
        })?;
        next.enrollment_epoch = Epoch(next.enrollment_epoch.0.checked_add(1).ok_or_else(|| OicError::internal("enrollment epoch exhausted"))?);
        next.administrative_signatures = admins.sign_all(&oic_policy_kernel::material_enrollment_hash(&next)?)?;
        Ok(Some(next))
    }

    /// Keep `enrollment`, already stored in the API, in [`ENROLLMENT_FILE`]
    /// and hand it to every signer holding an older one. Repeats are
    /// harmless: a signer reports the outcome it already holds. Returns the
    /// latest time a signer's privilege expansion delay puts it in force,
    /// `None` when every signer holds it in force.
    fn hand_off(&self, enrollment: &MaterialEnrollment) -> OicResult<Option<UnixSeconds>> {
        let path = self.state.join(ENROLLMENT_FILE);
        let filed: Option<MaterialEnrollment> = if path.exists() { Some(read(&path)?) } else { None };
        if filed.as_ref() != Some(enrollment) {
            replace(&path, enrollment)?;
        }
        let behind = |s: &Signer| s.material_enrollment().is_none_or(|held| held.enrollment_epoch < enrollment.enrollment_epoch);
        if self.signers.iter().any(|s| behind(s)) {
            crate::record_enrollment_handoff(&self.state, enrollment)?;
        }
        let now = oic_authorization_state::Clock::now(&oic_authorization_state::SystemClock);
        let mut pending = None;
        for signer in self.signers.iter().filter(|s| behind(s)) {
            let outcome = signer.propose_trust_change(oic_signer::TrustChange::MaterialEnrollment(enrollment.clone()), now)?;
            if let oic_signer::TrustChangeState::Scheduled { activates_at } = outcome.state {
                pending = pending.max(Some(activates_at));
            }
        }
        Ok(pending)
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
    fn on_each(&self, root: &RootId, mut f: impl FnMut(&FrostEd25519Provider) -> OicResult<UserKeyView>) -> OicResult<Vec<UserKeyView>> {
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

impl UserRegistry for LocalUsers {
    fn register(&self, network_key_id: &KeyId, registration: &UserRegistration) -> OicResult<Vec<UserKeyView>> {
        if *network_key_id != self.network {
            return Err(OicError::new(ErrorCode::NotFound, "super wallet users run on the local Solana FROST key only"));
        }
        self.call(network_key_id, &UserCall::Register { registration: registration.clone(), escrow: None, backup: None })
    }

    fn call(&self, network_key_id: &KeyId, call: &UserCall) -> OicResult<Vec<UserKeyView>> {
        if *network_key_id != self.network {
            return Err(OicError::new(ErrorCode::NotFound, "super wallet users run on the local Solana FROST key only"));
        }
        let _one = self.lifecycle.lock().map_err(|_| OicError::internal("user lifecycle lock poisoned"))?;
        match call {
            UserCall::Register { registration, escrow, backup } => {
                // Check the registration and every sealed share on every
                // validator before any registers, so one bad share refuses
                // the enrollment everywhere. A validator that registered the
                // root in an interrupted earlier call passes only if it holds
                // this very enrollment; it keeps it and the rest register.
                let mut registered = Vec::new();
                for (p, _) in &self.validators {
                    p.check_user_registration_with_sealed_recovery(network_key_id, registration, escrow.as_ref(), backup.as_ref())?;
                    registered.push(p.user_view(network_key_id, &registration.root_id).is_ok());
                }
                let mut held = registered.into_iter();
                self.on_each(&registration.root_id, |p| {
                    if held.next() == Some(true) {
                        p.user_view(network_key_id, &registration.root_id)
                    } else {
                        call.apply(p, network_key_id)
                    }
                })
            }
            UserCall::AcceptDeal { deal, .. } => {
                // Each validator opens its own sealed share. Check them all
                // before any validator commits, so one bad ciphertext refuses
                // the deal everywhere instead of splitting the user's state.
                for (p, _) in &self.validators {
                    p.check_sealed_user_deal(network_key_id, deal)?;
                }
                self.validators.iter().map(|(p, _)| call.apply(p, network_key_id)).collect()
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

/// Reply of `POST /local/v1/users/{root}/wallet`: the user's active
/// Solana wallet at `X_u`, the material enrollment in force in the API (a
/// device's envelope verifier needs it), and `signers_activate_at`: `null`
/// when every signer holds that enrollment in force, otherwise the time
/// the signers' privilege expansion delay puts it in force; until then the
/// signers refuse envelopes from the wallet, while deposits are monitored.
///
/// Verify: `cargo test -p oic-service-local-stack --test money_loop super_wallet`
#[derive(serde::Serialize)]
pub(crate) struct UserWallet {
    wallet: ChainWallet,
    material_enrollment: MaterialEnrollment,
    signers_activate_at: Option<UnixSeconds>,
}

/// The wallet id of `root`'s Solana wallet: `sw-user-wallet-<root hex>`.
fn wallet_id(root: &RootId) -> ChainWalletId {
    ChainWalletId::unchecked(format!("sw-user-wallet-{}", root.to_hex()))
}

/// Enroll and activate `root`'s Solana wallet at `X_u` in vault `operating`
/// as the local administrator credential and the two development admins,
/// add the user key and the wallet to every signer's material enrollment,
/// then enroll and activate the address with the reconciler. Each step is
/// idempotent.
fn enroll_user_wallet(s: &Stack, root: &RootId) -> OicResult<UserWallet> {
    let keys = s.dev_admin.as_ref().ok_or_else(|| {
        OicError::new(ErrorCode::Conflict, "this install has no development admin keys; bootstrap a new install to enroll super wallet users' wallets")
    })?;
    if !s.server_signs()? {
        return Err(OicError::new(ErrorCode::Conflict, "people hold the administrator keys, and enrolling a super wallet user's wallet still needs the ones this host had"));
    }
    let admin = s.api.credentials.iter().find(|c| c.credential_id == crate::provision::administrator()).cloned().ok_or_else(|| {
        OicError::new(ErrorCode::Conflict, "this install has no administrator credential; bootstrap a new install to enroll super wallet users' wallets")
    })?;
    let key = s.users.user_key(root)?;
    let profile = &s.provisioned.profiles[1];
    let adapter = s.api.catalog.adapters.get(&profile.adapter_id).ok_or_else(|| OicError::internal("no Solana adapter"))?;
    let (address, address_display) = adapter.derive_address(&key.public_key)?;
    let wallet = ChainWallet {
        chain_wallet_id: wallet_id(root),
        vault_id: crate::provision::vault_id(),
        chain_profile_id: profile.chain_profile_id.clone(),
        network_id: profile.network_id.clone(),
        key_id: key.key_id.clone(),
        key_epoch: key.key_epoch,
        address,
        address_display,
        active: false,
    };
    // Refuse before the wallet goes active in the API when the development
    // admins lack a signer quorum, so a refusal leaves no active wallet
    // without deposit monitoring. Should signer governance change between
    // this check and the enrollment, the wallet stays active and a repeat
    // finishes the enrollment and the monitoring once the admins sign.
    s.users.check_enrollable(std::slice::from_ref(&key), std::slice::from_ref(&wallet))?;
    let proposal = s.api.enroll_wallet(&admin, &wallet.vault_id, wallet.clone(), key.clone())?;
    // The administrators on the roster in force, until the quorum is met
    // (a later approval of a settled proposal is a conflict).
    let roster = s.api.coordinator.authority().admin_roster()?;
    for signature in keys.roster_sign(&roster, &proposal.signed_hash)? {
        if s.api.approve_configuration(&admin, &proposal.proposal_id, signature)?.state != oic_service_api::ProposalState::PendingApprovals {
            break;
        }
    }
    let (wallet, _) = s.api.wallet(&wallet.chain_wallet_id)?;
    if !wallet.active {
        return Err(OicError::policy_denied("the wallet enrollment is scheduled by the policy's privilege expansion delay; call again once it activates"));
    }
    let (material_enrollment, signers_activate_at) = s.users.enroll(&[key], std::slice::from_ref(&wallet))?;
    // The reconciler watches the address for the network's native coin, so
    // funding it shows in the journal and in reconciliation checkpoints.
    let native: Vec<Asset> = s.provisioned.assets.iter().filter(|a| a.network_id == wallet.network_id && a.asset == AssetKind::Native).cloned().collect();
    s.monitor(&wallet, &native)?;
    Ok(UserWallet { wallet, material_enrollment, signers_activate_at })
}

/// `POST /local/v1/users/{root}/wallet` (`manage_users` or `administer` on
/// every vault; DEVELOPMENT ONLY): enroll the user's Solana wallet at `X_u`
/// in vault `operating` (id `sw-user-wallet-<root hex>`), approve the
/// configuration proposal with both development admins, and add the user
/// key and the wallet to the material enrollment of every running signer.
/// Replies `{wallet, material_enrollment, signers_activate_at}` (see
/// [`UserWallet`]); calling it again returns the same wallet and finishes
/// an enrollment an earlier call left half done. 403 when the development
/// admins lack the signer quorum, before the wallet goes active. 401 without a valid bearer, 403 without the scope, 404 for
/// a user the validators do not hold, 409 for an install without
/// `development-admin-keys.json` or a scheduled (not yet active) wallet.
///
/// Verify: `cargo test -p oic-service-local-stack --test money_loop super_wallet`
pub(crate) async fn enroll_wallet(State(s): State<Arc<Stack>>, h: HeaderMap, UrlPath(root): UrlPath<String>) -> Response {
    let token = h.get("authorization").and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer ")).map(str::to_string);
    let result = tokio::task::spawn_blocking(move || {
        let p = s.api.authenticate(token.as_deref().unwrap_or_default()).map_err(|e| (StatusCode::UNAUTHORIZED, e))?;
        let run = || {
            s.api.authorize_institution(&p, Scope::ManageUsers)?;
            let root = Hash32::from_hex(&root).map(RootId).ok_or_else(|| OicError::invalid_request("root id must be 64 hex characters"))?;
            enroll_user_wallet(&s, &root)
        };
        run().map_err(|e| {
            let status = match e.code {
                ErrorCode::ScopeMismatch | ErrorCode::InvalidSignature => StatusCode::FORBIDDEN,
                ErrorCode::InvalidRequest => StatusCode::BAD_REQUEST,
                ErrorCode::NotFound => StatusCode::NOT_FOUND,
                ErrorCode::Conflict | ErrorCode::ResourceConflict | ErrorCode::PolicyDenied => StatusCode::CONFLICT,
                _ => StatusCode::SERVICE_UNAVAILABLE,
            };
            (status, e)
        })
    })
    .await;
    match result {
        Ok(Ok(reply)) => Json(reply).into_response(),
        Ok(Err((status, e))) => (status, Json(e)).into_response(),
        Err(_) => (StatusCode::SERVICE_UNAVAILABLE, Json(OicError::internal("worker stopped"))).into_response(),
    }
}
