//! WASM bindings for the device core, compiled only for `wasm32` (not
//! audited; never use with real funds).
//!
//! Every function takes and returns JSON strings (or byte arrays for
//! WebAuthn and wallet bytes). Errors reach JavaScript as a string
//! `JsValue` holding an `OicError` as JSON, `{"code":"…","detail":"…"}`, so
//! the console can `JSON.parse` it and post `{"refused":{"error":…}}`.
//! Byte results are `0x`-prefixed hex, the API's `Bytes` form. No function
//! returns `a_u`; call `.free()` on a `UserSecret` or `DeviceSession` as
//! soon as you are done, which zeroizes it. Randomness comes from the
//! browser's `crypto.getRandomValues` (getrandom `js`).
//!
//! Verify: `apps/super-wallet-device/build-web.sh /tmp/sw-web && node apps/super-wallet-device/web/smoke.mjs /tmp/sw-web/pkg`

use crate::wire::{PendingUserStep, UserNetwork, UserRoundMessage};
use crate::*;
use oic_crypto_provider_frost_ed25519::user_share::UserKeyView;
use rand_core::OsRng;
use wasm_bindgen::prelude::*;
use zeroize::Zeroize;

/// Largest JSON argument accepted (an `open` step carries the envelope
/// and every material).
const MAX_JSON: usize = 4 * 1024 * 1024;

fn js(error: OicError) -> JsValue {
    JsValue::from_str(&serde_json::to_string(&error).unwrap_or_else(|_| error.to_string()))
}

fn json<T: for<'de> Deserialize<'de>>(text: &str) -> Result<T, JsValue> {
    if text.len() > MAX_JSON {
        return Err(js(OicError::invalid_request("JSON argument exceeds the size limit")));
    }
    serde_json::from_str(text).map_err(|e| js(OicError::invalid_request(format!("JSON: {e}"))))
}

fn out<T: Serialize>(value: &T) -> Result<String, JsValue> {
    serde_json::to_string(value).map_err(|e| js(OicError::internal(format!("JSON: {e}"))))
}

fn hex0x(bytes: &[u8]) -> String {
    format!("0x{}", hex::encode(bytes))
}

fn root(hex: &str) -> Result<RootId, JsValue> {
    parse_root(hex).map_err(js)
}

fn identities(text: &str) -> Result<BTreeMap<ParticipantId, [u8; 32]>, JsValue> {
    identity_keys(&json(text)?).map_err(js)
}

/// The WebAuthn PRF salt for `root_hex` (32 bytes), for
/// `extensions.prf.eval.first`.
///
/// Verify: `node apps/super-wallet-device/web/smoke.mjs /tmp/sw-web/pkg`
#[wasm_bindgen]
pub fn prf_salt(root_hex: &str) -> Result<Vec<u8>, JsValue> {
    Ok(crate::prf_salt(&root(root_hex)?).to_vec())
}

/// Root id hex of a Solana wallet from its base58 public key.
///
/// Verify: `node apps/super-wallet-device/web/smoke.mjs /tmp/sw-web/pkg`
#[wasm_bindgen]
pub fn root_from_solana_wallet(public_key_b58: &str) -> Result<String, JsValue> {
    Ok(crate::root_from_solana_wallet(public_key_b58).map_err(js)?.to_hex())
}

/// Root id hex from a wallet's canonical address string.
///
/// Verify: `node apps/super-wallet-device/web/smoke.mjs /tmp/sw-web/pkg`
#[wasm_bindgen]
pub fn root_from_address(address: &str) -> Result<String, JsValue> {
    Ok(crate::root_from_address(address).map_err(js)?.to_hex())
}

/// The message `M(W)` the wallet signs twice (sign its UTF-8 bytes).
///
/// Verify: `node apps/super-wallet-device/web/smoke.mjs /tmp/sw-web/pkg`
#[wasm_bindgen]
pub fn enrollment_message(domain: &str, uri: &str, account_kind: &str, address: &str, chain_id: &str) -> Result<String, JsValue> {
    crate::enrollment_message(domain, uri, account_kind, address, chain_id).map_err(js)
}

/// Check an `open` step (one element of `GET /v1/users/{root}/sessions`)
/// against the user's view (`EnrolledUser.view`) without the secret;
/// returns the `OpenCheck` JSON, whose `statement` is the WebAuthn
/// challenge. Call it before the WebAuthn `get`.
///
/// Verify: `node apps/super-wallet-device/web/smoke.mjs /tmp/sw-web/pkg`
#[wasm_bindgen]
pub fn inspect_open(view_json: &str, step_json: &str) -> Result<String, JsValue> {
    let view: UserKeyView = json(view_json)?;
    out(&crate::inspect_open(&view, &json::<PendingUserStep>(step_json)?).map_err(js)?)
}

/// The `opened` reply JSON: `round1_json` is the `round1` of
/// `DeviceSession.open`, the other three are the WebAuthn assertion
/// response's `authenticatorData`, `clientDataJSON` and DER `signature`.
///
/// Verify: `node apps/super-wallet-device/web/smoke.mjs /tmp/sw-web/pkg`
#[wasm_bindgen]
pub fn opened_reply(round1_json: &str, authenticator_data: &[u8], client_data_json: &[u8], signature: &[u8]) -> Result<String, JsValue> {
    let round1: UserRoundMessage = json(round1_json)?;
    out(&crate::opened_reply(round1, oic_webauthn::Assertion { authenticator_data, client_data_json, signature }).map_err(js)?)
}

/// The user's share secret under one root id; see [`crate::UserSecret`].
/// Never returns `a_u`; `.free()` zeroizes it.
#[wasm_bindgen(js_name = UserSecret)]
pub struct BrowserSecret(crate::UserSecret);

#[wasm_bindgen(js_class = UserSecret)]
impl BrowserSecret {
    /// Passkey source: the 32-byte PRF output for `prf_salt(root_hex)`.
    /// The wasm copy of `prf_output` is wiped; wipe the JS one yourself.
    ///
    /// Verify: `node apps/super-wallet-device/web/smoke.mjs /tmp/sw-web/pkg`
    pub fn from_prf_output(root_hex: &str, mut prf_output: Vec<u8>) -> Result<BrowserSecret, JsValue> {
        let root = root(root_hex);
        let output: Result<[u8; 32], _> = prf_output.as_slice().try_into();
        prf_output.zeroize();
        let output = output.map_err(|_| js(OicError::invalid_request("the PRF output must be 32 bytes")))?;
        Ok(BrowserSecret(crate::UserSecret::from_prf_output(root?, output)))
    }

    /// Wallet source: `message` (bytes the wallet signed) and its two
    /// signatures under the base58 Ed25519 key `wallet_b58`; refuses a
    /// wallet that signs twice with different results.
    ///
    /// Verify: `node apps/super-wallet-device/web/smoke.mjs /tmp/sw-web/pkg`
    pub fn from_ed25519_wallet(root_hex: &str, wallet_b58: &str, message: &[u8], mut first: Vec<u8>, mut second: Vec<u8>) -> Result<BrowserSecret, JsValue> {
        let secret = root(root_hex).and_then(|r| crate::UserSecret::from_ed25519_wallet(r, wallet_b58, message, &first, &second).map_err(js));
        first.zeroize();
        second.zeroize();
        Ok(BrowserSecret(secret?))
    }

    /// Root id hex.
    ///
    /// Verify: `node apps/super-wallet-device/web/smoke.mjs /tmp/sw-web/pkg`
    pub fn root_id(&self) -> String {
        self.0.root_id().to_hex()
    }

    /// `A_u` as `0x` hex.
    ///
    /// Verify: `node apps/super-wallet-device/web/smoke.mjs /tmp/sw-web/pkg`
    pub fn user_point(&self) -> Result<String, JsValue> {
        Ok(hex0x(&self.0.user_point().map_err(js)?))
    }

    /// `UserRegistration` JSON, the `registration` of `POST /v1/users`.
    ///
    /// Verify: `node apps/super-wallet-device/web/smoke.mjs /tmp/sw-web/pkg`
    pub fn register(&self) -> Result<String, JsValue> {
        out(&self.0.register(&mut OsRng).map_err(js)?)
    }

    /// `0x` signature of an `AgentCapability` JSON.
    ///
    /// Verify: `cargo test -p oic-super-wallet-device --test device lifecycle_signatures_reach_the_validators`
    pub fn sign_agent_capability(&self, view_json: &str, capability_json: &str) -> Result<String, JsValue> {
        Ok(hex0x(self.0.sign_agent_capability(&json(view_json)?, &json(capability_json)?, &mut OsRng).map_err(js)?.as_slice()))
    }

    /// `0x` signature cancelling the pending backup recovery.
    ///
    /// Verify: `cargo test -p oic-super-wallet-device --test device lifecycle_signatures_reach_the_validators`
    pub fn sign_backup_cancel(&self, view_json: &str) -> Result<String, JsValue> {
        Ok(hex0x(self.0.sign_backup_cancel(&json(view_json)?, &mut OsRng).map_err(js)?.as_slice()))
    }

    /// `0x` signature cancelling the pending escrow recovery.
    ///
    /// Verify: `cargo test -p oic-super-wallet-device --test device lifecycle_signatures_reach_the_validators`
    pub fn sign_escrow_cancel(&self, view_json: &str) -> Result<String, JsValue> {
        Ok(hex0x(self.0.sign_escrow_cancel(&json(view_json)?, &mut OsRng).map_err(js)?.as_slice()))
    }

    /// `0x` signature withdrawing company escrow consent.
    ///
    /// Verify: `cargo test -p oic-super-wallet-device --test device lifecycle_signatures_reach_the_validators`
    pub fn sign_escrow_withdrawal(&self, view_json: &str) -> Result<String, JsValue> {
        Ok(hex0x(self.0.sign_escrow_withdrawal(&json(view_json)?, &mut OsRng).map_err(js)?.as_slice()))
    }

    /// `0x` signature binding a new approval passkey (`passkey_sec1_hex`,
    /// `0x` SEC1 public key) to the current share, for `signature` in
    /// `POST /v1/users/{root}/passkeys` after a rotation or recovery.
    ///
    /// Verify: `node apps/super-wallet-device/web/smoke.mjs /tmp/sw-web/pkg`
    pub fn sign_approval_passkey(&self, view_json: &str, passkey_sec1_hex: &str) -> Result<String, JsValue> {
        let sec1: Bytes = json(&serde_json::Value::String(passkey_sec1_hex.to_owned()).to_string())?;
        Ok(hex0x(self.0.sign_approval_passkey(&json(view_json)?, sec1.as_slice(), &mut OsRng).map_err(js)?.as_slice()))
    }

    /// `0x` signature of an `AgentCapabilityChange` JSON (backup secret).
    ///
    /// Verify: `cargo test -p oic-super-wallet-device --test device lifecycle_signatures_reach_the_validators`
    pub fn sign_agent_change(&self, view_json: &str, change_json: &str) -> Result<String, JsValue> {
        Ok(hex0x(self.0.sign_agent_change(&json(view_json)?, &json(change_json)?, &mut OsRng).map_err(js)?.as_slice()))
    }

    /// `0x` signature cancelling the pending primary rotation (current share).
    ///
    /// Verify: `cargo test -p oic-super-wallet-device --test device held_rotation_is_cancelled_and_the_holder_requests_escrow`
    pub fn sign_rotation_cancel(&self, view_json: &str) -> Result<String, JsValue> {
        Ok(hex0x(self.0.sign_rotation_cancel(&json(view_json)?, &mut OsRng).map_err(js)?.as_slice()))
    }

    /// `0x` escrow recovery request (escrow holder's secret).
    ///
    /// Verify: `cargo test -p oic-super-wallet-device --test device held_rotation_is_cancelled_and_the_holder_requests_escrow`
    pub fn sign_escrow_request(&self, view_json: &str) -> Result<String, JsValue> {
        Ok(hex0x(self.0.sign_escrow_request(&json(view_json)?, &mut OsRng).map_err(js)?.as_slice()))
    }

    /// `0x` proof requesting a backup recovery (backup secret).
    ///
    /// Verify: `cargo test -p oic-super-wallet-device --test device lifecycle_signatures_reach_the_validators`
    pub fn sign_backup_request(&self, view_json: &str) -> Result<String, JsValue> {
        Ok(hex0x(self.0.sign_backup_request(&json(view_json)?, &mut OsRng).map_err(js)?.as_slice()))
    }

    /// `0x` unseal mask completing a backup recovery (backup secret).
    ///
    /// Verify: `cargo test -p oic-super-wallet-device --test device lifecycle_signatures_reach_the_validators`
    pub fn backup_unseal_mask(&self, view_json: &str) -> Result<String, JsValue> {
        Ok(hex0x(self.0.backup_unseal_mask(&json(view_json)?).map_err(js)?.as_slice()))
    }

    /// `SealedUserDeal` JSON rotating to `new_secret`; `identities_json` is
    /// the `validator_identities` of `GET /v1/users/{root}`.
    ///
    /// Verify: `cargo test -p oic-super-wallet-device --test device sealed_deals_open_at_the_validators`
    pub fn rotation(&self, new_secret: &BrowserSecret, view_json: &str, identities_json: &str) -> Result<String, JsValue> {
        out(&self.0.rotation(&new_secret.0, &json(view_json)?, &identities(identities_json)?, &mut OsRng).map_err(js)?)
    }

    /// `SealedUserDeal` JSON delegating the share to the network (opt-in,
    /// cannot be undone except by moving funds).
    ///
    /// Verify: `cargo test -p oic-super-wallet-device --test device sealed_deals_open_at_the_validators`
    pub fn network_delegation(&self, view_json: &str, identities_json: &str) -> Result<String, JsValue> {
        out(&self.0.network_delegation(&json(view_json)?, &identities(identities_json)?, &mut OsRng).map_err(js)?)
    }

    /// `SealedBackupDeal` JSON for `POST /v1/users`'s `backup`. `factor` is
    /// `"second_wallet"` or `"passkey_prf"`; `exit_json` is an
    /// `ExitAuthority`; `network_json` is `GET /v1/user-networks/{id}`.
    ///
    /// Verify: `cargo test -p oic-super-wallet-device --test device sealed_deals_open_at_the_validators`
    pub fn backup_deal(&self, backup_secret: &BrowserSecret, factor: &str, exit_json: &str, network_json: &str) -> Result<String, JsValue> {
        let factor: RecoveryFactor = json(&out(&factor)?)?;
        let n: UserNetwork = json(network_json)?;
        let ids = identity_keys(&n.validator_identities).map_err(js)?;
        out(&self.0.backup_deal(&backup_secret.0, factor, &json(exit_json)?, &n.committee, n.threshold, &ids, &mut OsRng).map_err(js)?)
    }

    /// `SealedEscrowDeal` JSON for `POST /v1/users`'s `escrow`;
    /// `consent_json` is an `EscrowConsent`.
    ///
    /// Verify: `cargo test -p oic-super-wallet-device --test device sealed_deals_open_at_the_validators`
    pub fn escrow_deal(&self, escrow_secret: &BrowserSecret, consent_json: &str, network_json: &str) -> Result<String, JsValue> {
        let n: UserNetwork = json(network_json)?;
        let ids = identity_keys(&n.validator_identities).map_err(js)?;
        out(&self.0.escrow_deal(&escrow_secret.0, &json(consent_json)?, &n.committee, n.threshold, &ids, &mut OsRng).map_err(js)?)
    }
}

/// The user side of signing sessions; see [`crate::DeviceSession`]. Its
/// one-time ledger lives in memory, so keep one object per page for all
/// sessions of a user.
#[wasm_bindgen(js_name = DeviceSession)]
pub struct BrowserSession(crate::DeviceSession);

#[wasm_bindgen(js_class = DeviceSession)]
impl BrowserSession {
    /// From the secret and `EnrolledUser.view` JSON.
    ///
    /// Verify: `cargo test -p oic-super-wallet-device --test device device_signs_with_two_of_three_validators_under_x_u`
    #[wasm_bindgen(constructor)]
    pub fn new(secret: &BrowserSecret, view_json: &str) -> Result<BrowserSession, JsValue> {
        let ledger = Arc::new(oic_one_time_state_ledger::InMemoryLedger::new());
        Ok(BrowserSession(crate::DeviceSession::new(&secret.0, json(view_json)?, ledger, Box::new(OsRng)).map_err(js)?))
    }

    /// Answer an `open` step; returns `{"round1": UserRoundMessage,
    /// "statement": "<hex>"}`.
    ///
    /// Verify: `cargo test -p oic-super-wallet-device --test device device_signs_with_two_of_three_validators_under_x_u`
    pub fn open(&mut self, step_json: &str) -> Result<String, JsValue> {
        out(&self.0.open(&json(step_json)?).map_err(js)?)
    }

    /// Answer a `release` step; returns the `released` reply JSON.
    ///
    /// Verify: `cargo test -p oic-super-wallet-device --test device device_signs_with_two_of_three_validators_under_x_u`
    pub fn release(&mut self, step_json: &str) -> Result<String, JsValue> {
        out(&self.0.release(&json(step_json)?).map_err(js)?)
    }

    /// Answer an `abort` step; returns `"aborted"`.
    ///
    /// Verify: `cargo test -p oic-super-wallet-device --test device device_signs_with_two_of_three_validators_under_x_u`
    pub fn abort(&mut self, session_id: &str) -> Result<String, JsValue> {
        out(&self.0.abort(&SigningSessionId::unchecked(session_id)))
    }
}
