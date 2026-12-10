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
//! A passkey signer can replace step 2 and 3 later: [`review_package`] does
//! not depend on how the grant is signed.
//!
//! Verify: cargo test -p oic-approval-web passes, and
//! scripts/local-stack/build-approval-web.sh builds the wasm bundle.

use oic_approval_client::commands::{parse_package, review, sign_grant};
use oic_approval_client::keyfile::{ApproverKeyFile, UnlockedApproverKey};
use oic_approval_client::trust::TrustRoots;
use oic_approval_client::ClientError;
use oic_domain_types::{GrantId, UnixSeconds};
#[cfg(target_arch = "wasm32")]
use wasm_bindgen::prelude::*;

/// Approval grants from the browser expire after this many seconds.
pub const GRANT_TTL_SECONDS: u64 = 300;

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
