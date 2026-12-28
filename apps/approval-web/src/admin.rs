//! What an administrator reviews and signs in the browser.
//!
//! How to use it from the page: fetch a request from the stack, call
//! [`admin_request`] with it, show only what comes back, and give
//! `signed_hash` to `navigator.credentials.get` as the challenge. [`admin_signature`] turns the answer into the
//! `CredentialSignature` to post. The hash is rebuilt here from the change
//! itself, and a request that reports another one is refused.

use crate::PasskeyAnswer;
use oic_authorization_state::{CredentialChange, UnfreezeProposal};
use oic_domain_types::*;
use oic_policy_kernel::*;
use oic_approval_verifier::{signer_trust_hash, SignerTrustConfig};
use serde::{Deserialize, Serialize};
#[cfg(target_arch = "wasm32")]
use wasm_bindgen::prelude::*;

/// The changes this page can show. Any other kind fails to parse, so it is
/// never signed unseen.
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Change {
    Destination { destination: CounterpartyDestination },
    Policy { bundle: PolicyBundle },
    ApprovalCredential { change: CredentialChange },
    Asset { asset: Asset, enrollment: MaterialEnrollment },
    Enrollment { enrollment: MaterialEnrollment },
    SignerTrust { config: Box<SignerTrustConfig> },
    ApiCredential { change: ApiCredentialChange },
    AdminRoster { roster: Box<AdminRoster> },
    Reanchor { reanchor: Box<ScanReanchor> },
    Unfreeze { proposal: UnfreezeProposal },
    Correction { correction: Box<JournalCorrection> },
}

/// The part of a stored proposal this page reads.
#[derive(Deserialize)]
struct Request {
    change: Change,
    signed_hash: Hash32,
}

/// What [`admin_request`] returns.
#[derive(Serialize)]
struct Card {
    signed_hash: Hash32,
    title: String,
    rows: Vec<(String, String)>,
    /// Every field, for whoever wants more than the rows.
    details: String,
}

fn row(rows: &mut Vec<(String, String)>, label: impl Into<String>, value: impl std::fmt::Display) {
    rows.push((label.into(), oic_approval_verifier::sanitize_display_text(&value.to_string())));
}

fn list<T: std::fmt::Display>(items: &[T], none: &str) -> String {
    if items.is_empty() { none.into() } else { items.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ") }
}

fn approver(c: &ApproverCredential) -> String {
    format!("{} for person {} (key {})", c.credential_id, c.person_id, AdminKey::Passkey(c.verifying_key.clone()).public_key_hex())
}

fn card(change: &Change) -> OicResult<Card> {
    let mut rows = Vec::new();
    let r = &mut rows;
    let (title, signed_hash) = match change {
        Change::Destination { destination: d } => {
            row(r, "Name", &d.display_name);
            row(r, "Address", &d.address_display);
            row(r, "Address bytes", hex(&d.address));
            row(r, "Network", &d.network_id);
            row(r, "How it was checked", &d.verification_evidence);
            row(r, "Version", d.version);
            (format!("Allow payments to {}", d.display_name), destination_hash(d)?)
        }
        Change::Policy { bundle: b } => {
            for rule in &b.rules {
                let name = |what: &str| format!("Rule {}: {what}", rule.rule_id);
                row(r, name("assets"), list(&rule.assets, "every asset"));
                row(r, name("most per payment"), format!("{} base units", rule.max_amount_per_operation.0));
                for l in &rule.rolling_limits {
                    row(r, name(&format!("most in {} h", l.window_seconds / 3600)), format!("{} base units", l.max_outflow_base_units.0));
                }
                row(r, name("approvals needed"), rule.required_approvals);
                row(r, name("proposer can approve their own"), if rule.exclude_proposer { "no" } else { "yes" });
                row(r, name("addresses"), list(&rule.destinations, "every allowed address"));
            }
            row(r, "Wait before a looser policy applies", format!("{} s", b.privilege_expansion_delay_seconds));
            row(r, "Policy number", b.policy_epoch.0);
            ("Change the payment rules".into(), policy_hash(b)?)
        }
        Change::ApprovalCredential { change: c } => {
            let title = match &c.credential {
                Some(k) => {
                    row(r, "Key", approver(k));
                    "Let this key approve payments"
                }
                None => {
                    row(r, "Key", &c.credential_id);
                    "Stop this key approving payments"
                }
            };
            (title.into(), c.hash()?)
        }
        Change::Asset { asset, enrollment } => {
            row(r, "Token", &asset.symbol);
            row(r, "On chain", oic_approval_verifier::format_asset_identity(&asset.asset)?);
            row(r, "Decimals", asset.decimals);
            contents(r, enrollment);
            // The records an enrollment pins are hashes; check this token is one.
            if !enrollment.assets.contains(&asset_hash(asset)?) {
                return Err(OicError::scope("the enrollment does not contain the token it is shown for"));
            }
            (format!("Hold {}", asset.symbol), material_enrollment_hash(enrollment)?)
        }
        Change::Enrollment { enrollment } => {
            contents(r, enrollment);
            ("Confirm what the signers accept".into(), material_enrollment_hash(enrollment)?)
        }
        Change::SignerTrust { config: c } => {
            row(r, "Keys that approve payments", c.governance.approvers.len());
            for a in &c.governance.approvers {
                row(r, "Key", approver(a));
            }
            for p in &c.chain_profiles {
                row(r, "Network", &p.display_name);
            }
            row(r, "Version", c.config_epoch.0);
            ("Confirm who the signers trust".into(), signer_trust_hash(c)?)
        }
        Change::ApiCredential { change: c } => {
            row(r, "Name", &c.credential_id);
            row(r, "Can", serde_json::to_string(&c.scopes).map_err(|e| OicError::internal(e.to_string()))?);
            row(r, "On vaults", list(&c.vaults, "none"));
            row(r, "Reason", &c.reason);
            (if c.revoke { "Revoke API access" } else { "Give API access" }.into(), c.hash()?)
        }
        Change::AdminRoster { roster: a } => {
            row(r, "Signatures an Admin change needs", format!("{} of {}", a.admin_quorum, a.admin_keys.len()));
            for (id, key) in &a.admin_keys {
                let kind = if matches!(key, AdminKey::Passkey(_)) { "passkey" } else { "server key" };
                row(r, format!("Admin {id}"), format!("{kind} {}", key.public_key_hex()));
            }
            row(r, "Version", a.roster_epoch.0);
            ("Set the Admins".into(), admin_roster_hash(a)?)
        }
        Change::Reanchor { reanchor: m } => {
            row(r, "Network", &m.chain_profile_id);
            row(r, "Reason", &m.reason);
            row(r, "Last block read", m.last_scanned.0);
            row(r, "Start again after block", m.new_anchor.0);
            for b in &m.balances {
                row(r, format!("{} in {}", b.asset_id, b.chain_wallet_id), format!("{} on chain, {} in the books (base units)", b.chain_balance.0, b.journal_balance.0));
            }
            ("Skip blocks the wallet missed".into(), m.hash()?)
        }
        Change::Unfreeze { proposal: u } => {
            row(r, "Scope", serde_json::to_string(&u.scope).map_err(|e| OicError::internal(e.to_string()))?);
            row(r, "Freeze number", u.freeze_commit_sequence);
            ("Lift a freeze".into(), u.hash()?)
        }
        Change::Correction { correction: c } => {
            row(r, "Asset", &c.asset_id);
            row(r, "Wallet", &c.chain_wallet_id);
            row(r, "Change", format!("{:?} {} base units", c.side, c.amount.0));
            row(r, "Reason", &c.reason);
            ("Correct the books".into(), c.hash()?)
        }
    };
    let details = serde_json::to_string_pretty(change).map_err(|e| OicError::internal(e.to_string()))?;
    Ok(Card { signed_hash, title: oic_approval_verifier::sanitize_display_text(&title), rows, details })
}

fn contents(rows: &mut Vec<(String, String)>, e: &MaterialEnrollment) {
    row(rows, "Contents", format!("{} tokens, {} wallets, {} vaults, {} keys, {} addresses", e.assets.len(), e.wallets.len(), e.vaults.len(), e.keys.len(), e.destinations.len()));
    row(rows, "Version", e.enrollment_epoch.0);
}

fn hex(b: &Bytes) -> String {
    b.0.iter().map(|b| format!("{b:02x}")).collect()
}

/// Rebuild the card and hash of one administrative request
/// (`{change, signed_hash}`, as the stack stores a proposal). Returns
/// `{signed_hash, title, rows: [[label, value]], details}`, or a refusal for
/// a change this page cannot show or whose hash is not the reported one.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen(js_name = adminRequest))]
pub fn admin_request(request: &str) -> Result<String, String> {
    let Request { change, signed_hash } = serde_json::from_str(request).map_err(|e| format!("This page cannot show this change, so it cannot be signed here. {e}"))?;
    let card = card(&change).map_err(|e| format!("Refused: {}", e.detail))?;
    if card.signed_hash != signed_hash {
        return Err("Refused: the wallet asked for a signature on something other than what it described. Nothing was signed.".into());
    }
    serde_json::to_string(&card).map_err(|e| format!("Unreadable input. {e}"))
}

/// The signature to post, from the authenticator's answer (hex fields).
#[cfg_attr(target_arch = "wasm32", wasm_bindgen(js_name = adminSignature))]
pub fn admin_signature(credential_id: &str, answer: &str) -> Result<String, String> {
    let credential_id = CredentialId::new(credential_id).ok_or("Invalid input. credential id")?;
    let answer: PasskeyAnswer = serde_json::from_str(answer).map_err(|e| format!("Unreadable input. {e}"))?;
    serde_json::to_string(&CredentialSignature { credential_id, signature: answer.signature()? }).map_err(|e| format!("Unreadable input. {e}"))
}
