//! # oic-approval-web
//!
//! The browser approver for the local stack: `oic-approve`'s review and
//! signing ([`oic_approval_client::commands::review`] and
//! [`oic_approval_client::commands::sign_grant`]) compiled to WebAssembly.
//! Not audited; never use with real funds.
//!
//! How to use it from the page (`web/app.js`):
//!
//! 1. Fetch the trust roots and the approval package from the stack, then
//!    call [`review_package`] with both byte arrays and the current Unix
//!    time. It recomputes the approval card from the package bytes and
//!    returns it as JSON, or refuses (destination mismatch, stale evidence,
//!    bad signatures). Show only that card; never a card the console sent.
//! 2. Call [`ApproverSession::unlock`] with the encrypted key file and the
//!    passphrase. The decrypted key lives only in this object's memory and
//!    zeroizes when the page calls `free()` or unloads.
//! 3. After the person confirms the card, call [`ApproverSession::sign`]
//!    with the same trust roots and package bytes. It reviews the package
//!    again itself, signs a grant for exactly that card and returns the
//!    grant JSON for `POST /v1/intents/{id}/approvals`.
//!
//! With a passkey, YubiKey or Ledger, [`passkey_request`] and
//! [`passkey_grant`] replace steps 2 and 3: the first returns the unsigned
//! grant for the reviewed card and its WebAuthn challenge, the second turns
//! the authenticator's answer into the grant JSON.
//!
//! Verify: cargo test -p oic-approval-web passes, and
//! scripts/local-stack/build-approval-web.sh builds the wasm bundle.

mod admin;
pub use admin::{admin_request, admin_signature};

use oic_approval_client::commands::{package_inputs, parse_package, review, sign_grant};
use oic_approval_client::keyfile::{ApproverKeyFile, UnlockedApproverKey};
use oic_approval_client::trust::TrustRoots;
use oic_approval_client::ClientError;
use oic_domain_types::{ApprovalGrant, ApprovalGrantBody, ApprovalRole, Bytes, CredentialId, GrantId, Hash32, SchemeId, SignatureBytes, UnixSeconds};
use oic_policy_kernel::grant_signing_hash;
use serde::{Deserialize, Serialize};
#[cfg(target_arch = "wasm32")]
use wasm_bindgen::prelude::*;

/// Approval grants from the browser expire after this many seconds: the day a
/// bounded transfer stays payable. A grant for one exact transaction still
/// stops working when that transaction's evidence is too old for policy.
pub const GRANT_TTL_SECONDS: u64 = 24 * 60 * 60;

fn message(e: ClientError) -> String {
    match e {
        ClientError::DestinationMismatch(d) => format!("Destination mismatch, do not approve: {d}"),
        ClientError::Refused(e) => format!("Refused: {}", e.detail),
        ClientError::Usage(d) => format!("Invalid input: {d}"),
        ClientError::Io(d) => format!("Unreadable input: {d}"),
    }
}

/// Recompute the approval card from `package` (the stack's
/// `/v1/intents/{id}/preview` reply) against `trust` (the installation's
/// `trust.json`) at Unix time `now`, and return it as JSON. Errors are
/// human-readable refusals; nothing is signed.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen(js_name = reviewPackage))]
pub fn review_package(trust: &[u8], package: &[u8], now: u64) -> Result<String, String> {
    let trust = TrustRoots::parse(trust).map_err(message)?;
    let package = parse_package(package).map_err(message)?;
    let display = review(&trust, &package, UnixSeconds(now)).map_err(message)?;
    serde_json::to_string(&display).map_err(|e| format!("Unreadable input. {e}"))
}

/// What [`passkey_request`] hands the page: `body` goes back to
/// [`passkey_grant`] unchanged, `challenge` to `navigator.credentials.get`.
#[derive(Serialize)]
struct PasskeyRequest {
    body: ApprovalGrantBody,
    challenge: Hash32,
}

/// The authenticator's answer, each field lowercase hex.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PasskeyAnswer {
    authenticator_data: Bytes,
    client_data_json: Bytes,
    signature: Bytes,
}

impl PasskeyAnswer {
    fn signature(&self) -> Result<SignatureBytes, String> {
        let bytes = oic_webauthn::encode_assertion(oic_webauthn::Assertion {
            authenticator_data: &self.authenticator_data.0,
            client_data_json: &self.client_data_json.0,
            signature: &self.signature.0,
        })
        .map_err(|e| format!("This key's answer cannot be used: {e}"))?;
        Ok(SignatureBytes { scheme: SchemeId::WebAuthnEs256, bytes: Bytes(bytes) })
    }
}

/// Review the package again and build the grant one passkey will sign for
/// exactly that card, valid for [`GRANT_TTL_SECONDS`]. Returns JSON with the
/// unsigned `body` and the `challenge` (hex) its signature must cover.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen(js_name = passkeyRequest))]
pub fn passkey_request(trust: &[u8], package: &[u8], now: u64, grant_id: &str, credential_id: &str, role: &str) -> Result<String, String> {
    let trust = TrustRoots::parse(trust).map_err(message)?;
    let package = parse_package(package).map_err(message)?;
    let now = UnixSeconds(now);
    let display = review(&trust, &package, now).map_err(message)?;
    let grant_id = GrantId::new(grant_id).ok_or("Invalid input. grant id")?;
    let credential_id = CredentialId::new(credential_id).ok_or("Invalid input. credential id")?;
    let role: ApprovalRole = serde_json::from_value(role.into()).map_err(|_| "Invalid input. approval role")?;
    let body = trust
        .verifier()
        .and_then(|v| v.grant_body(&display, &package_inputs(&package), (credential_id, role), grant_id, now, GRANT_TTL_SECONDS))
        .map_err(|e| message(e.into()))?;
    let challenge = grant_signing_hash(&body).map_err(|e| message(e.into()))?;
    serde_json::to_string(&PasskeyRequest { body, challenge }).map_err(|e| format!("Unreadable input. {e}"))
}

/// Assemble the grant JSON to post from [`passkey_request`]'s `body` and the
/// authenticator's answer. The custody service and every signer verify the
/// assertion against the enrolled key; this only encodes it.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen(js_name = passkeyGrant))]
pub fn passkey_grant(body: &str, answer: &str) -> Result<String, String> {
    let body: ApprovalGrantBody = serde_json::from_str(body).map_err(|e| format!("Unreadable input. {e}"))?;
    let a: PasskeyAnswer = serde_json::from_str(answer).map_err(|e| format!("Unreadable input. {e}"))?;
    let grant = ApprovalGrant { body, signature: a.signature()? };
    serde_json::to_string(&grant).map_err(|e| format!("Unreadable input. {e}"))
}

/// An unlocked approver key held in memory for one page.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub struct ApproverSession {
    key: UnlockedApproverKey,
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
impl ApproverSession {
    /// Decrypt the key file (`independent/approver.json`) with the
    /// passphrase. A wrong passphrase or a modified file is refused.
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen(constructor))]
    pub fn unlock(keyfile: &[u8], passphrase: &str) -> Result<ApproverSession, String> {
        let file: ApproverKeyFile =
            serde_json::from_slice(keyfile).map_err(|e| format!("Unreadable key file. {e}"))?;
        let passphrase = zeroize::Zeroizing::new(passphrase.as_bytes().to_vec());
        let key = file.open(&passphrase).map_err(|e| message(e.into()))?;
        Ok(ApproverSession { key })
    }

    /// The credential this key approves as.
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen(getter, js_name = credentialId))]
    pub fn credential_id(&self) -> String {
        self.key.credential_id.to_string()
    }

    /// Review the package again and sign a grant for exactly that card,
    /// valid for [`GRANT_TTL_SECONDS`]. Returns the grant JSON to post.
    pub fn sign(&self, trust: &[u8], package: &[u8], now: u64, grant_id: &str) -> Result<String, String> {
        let trust = TrustRoots::parse(trust).map_err(message)?;
        let package = parse_package(package).map_err(message)?;
        let now = UnixSeconds(now);
        let display = review(&trust, &package, now).map_err(message)?;
        let grant_id = GrantId::new(grant_id).ok_or("Invalid input. grant id")?;
        let grant = sign_grant(&trust, &package, &display, &self.key, grant_id, now, GRANT_TTL_SECONDS)
            .map_err(message)?;
        serde_json::to_string(&grant).map_err(|e| format!("Unreadable input. {e}"))
    }
}
