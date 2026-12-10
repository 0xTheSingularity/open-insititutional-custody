//! The mainnet switch of the local stack.
//!
//! **Not audited; never use with real funds.** Mainnet stays refused until a
//! specialist cryptography review signs off.
//!
//! How to enable mainnet (one reviewed change): edit
//! `services/local-stack/config/mainnet-gate.json` in a pull request, set
//! `"mainnet_enabled": true` and fill `"sign_off"` with the reviewer's name,
//! the review date (`YYYY-MM-DD`) and the full commit hash they reviewed:
//!
//! ```json
//! { "mainnet_enabled": true,
//!   "sign_off": { "reviewer": "…", "date": "2027-01-15", "commit": "<40 hex>" } }
//! ```
//!
//! The file is compiled into the binary, so a local edit to an installed
//! copy changes nothing; only a rebuilt, reviewed commit does. Without both
//! fields, [`mainnet_enabled`] refuses every mainnet install, and every
//! live chain client still runs its own refusal
//! (`oic_service_chain_rpc::network::require_enabled`). Testnet installs
//! never pass `true` to those clients, so a testnet install cannot reach a
//! mainnet endpoint either.
//!
//! Verify: `cargo test -p oic-service-local-stack --lib network`.
use crate::provision::NetworkKind;
use oic_domain_types::*;
use serde::{Deserialize, Serialize};
use std::path::Path;

/// The compiled-in gate file.
pub const GATE: &str = include_str!("../config/mainnet-gate.json");

/// Who reviewed what, recorded before mainnet may be enabled.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignOff {
    pub reviewer: String,
    pub date: String,
    pub commit: String,
}

/// Contents of `config/mainnet-gate.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MainnetGate {
    pub mainnet_enabled: bool,
    pub sign_off: Option<SignOff>,
}

impl MainnetGate {
    /// Parse a gate file and refuse an enabled gate without a complete
    /// sign-off (`InvalidRequest`).
    pub fn parse(text: &str) -> OicResult<Self> {
        let gate: MainnetGate = serde_json::from_str(text).map_err(|e| OicError::invalid_request(format!("mainnet gate: {e}")))?;
        if gate.mainnet_enabled {
            let s = gate.sign_off.as_ref().ok_or_else(|| OicError::invalid_request("mainnet gate: mainnet_enabled needs a sign_off record"))?;
            let date_ok = s.date.len() == 10 && s.date.bytes().enumerate().all(|(i, b)| if i == 4 || i == 7 { b == b'-' } else { b.is_ascii_digit() });
            let commit_ok = s.commit.len() == 40 && s.commit.bytes().all(|b| b.is_ascii_hexdigit());
            if s.reviewer.trim().is_empty() || !date_ok || !commit_ok {
                return Err(OicError::invalid_request(
                    "mainnet gate: sign_off needs a reviewer, a YYYY-MM-DD date and the 40-character commit hash reviewed",
                ));
            }
        }
        Ok(gate)
    }

    /// The gate compiled into this binary.
    pub fn compiled() -> OicResult<Self> {
        Self::parse(GATE)
    }
}

/// Whether the live chain clients of an install of `kind` may connect to a
/// mainnet: `false` for simulator and testnet installs; for a mainnet
/// install, `true` only when the compiled gate is enabled with a sign-off,
/// otherwise `InvalidRequest`. `_state` is reserved for per-install records.
pub fn mainnet_enabled(_state: &Path, kind: NetworkKind) -> OicResult<bool> {
    match kind {
        NetworkKind::Simulator | NetworkKind::Testnet => Ok(false),
        NetworkKind::Mainnet => {
            let gate = MainnetGate::compiled()?;
            if !gate.mainnet_enabled {
                return Err(OicError::invalid_request(
                    "mainnet is disabled in services/local-stack/config/mainnet-gate.json; it is enabled only by a reviewed change that records the specialist sign-off. Not audited; never use with real funds",
                ));
            }
            Ok(true)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compiled_gate_is_off_and_enabling_needs_a_complete_sign_off() {
        assert!(!MainnetGate::compiled().unwrap().mainnet_enabled);
        assert!(mainnet_enabled(Path::new("."), NetworkKind::Mainnet).is_err());
        assert!(!mainnet_enabled(Path::new("."), NetworkKind::Testnet).unwrap());
        assert!(MainnetGate::parse(r#"{"mainnet_enabled":true,"sign_off":null}"#).is_err());
        let commit = "a".repeat(40);
        let ok = format!(r#"{{"mainnet_enabled":true,"sign_off":{{"reviewer":"Naman","date":"2027-01-15","commit":"{commit}"}}}}"#);
        assert!(MainnetGate::parse(&ok).unwrap().mainnet_enabled);
        for bad in [ok.replace("Naman", " "), ok.replace("2027-01-15", "15/01/2027"), ok.replace(&commit, "abc123")] {
            assert!(MainnetGate::parse(&bad).is_err(), "{bad}");
        }
    }
}
