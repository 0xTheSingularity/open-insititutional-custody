//! Pure grant authentication shared by authority, signers, and approval clients.

use crate::ed25519_signature;
use ed25519_dalek::VerifyingKey;
use oic_canonical_encoding::domain_hash;
use oic_domain_types::*;
use serde::{Deserialize, Serialize};

/// Trusted approval-only enrollment. The administrator binds a stable person
/// identity, not one identity per authenticator. This is not identity proofing.
/// Never enroll login, administrative, transport, or receipt-signing keys here.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApproverCredential {
    /// The credential named in grants.
    pub credential_id: CredentialId,
    /// The person behind the credential; distinct-person rules use it.
    pub person_id: CredentialId,
    /// The approval-only key that signs grants.
    pub verifying_key: ApproverKey,
    /// The approval role this credential may use.
    pub role: ApprovalRole,
}

/// How an approver signs grants: an Ed25519 key, or an enrolled WebAuthn ES256
/// credential checked with `oic_webauthn`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub enum ApproverKey {
    /// Pure Ed25519 over the grant signing hash.
    Ed25519(VerifyingKey),
    /// A WebAuthn ES256 passkey whose challenge is the grant signing hash.
    WebAuthn {
        /// Compressed SEC1 only, so equivalent encodings cannot alias a key.
        public_key_sec1: Bytes,
        /// Relying party id the authenticator data must hash to.
        rp_id: String,
        /// Exact origins the client data may name.
        allowed_origins: Vec<String>,
        /// Authenticated BE must equal the value established at enrollment.
        /// Enrollment/attestation policy is outside assertion verification.
        backup_eligible: bool,
        /// The authenticator's 16-byte AAGUID from the attestation the admin
        /// quorum verified at enrollment; `None` for a passkey enrolled
        /// without attestation (typically synced). Assertions do not carry
        /// it, so it is trusted only as admin-signed configuration. Checked
        /// against a rule's `allowed_authenticator_aaguids` by
        /// [`check_authenticator_allowlist`]. Omitted from the encoding when
        /// `None`, so existing enrollments keep their hash.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        aaguid: Option<Bytes>,
    },
}

impl From<VerifyingKey> for ApproverKey {
    fn from(key: VerifyingKey) -> Self {
        Self::Ed25519(key)
    }
}

impl ApproverKey {
    /// Check the key itself before enrolling it: a non-weak Ed25519 key, or a
    /// valid WebAuthn key, RP, origins, and 16-byte AAGUID (`InvalidRequest`).
    pub fn validate(&self) -> OicResult<()> {
        match self {
            ApproverKey::Ed25519(key) if key.is_weak() => Err(OicError::invalid_request("weak approval key")),
            ApproverKey::Ed25519(_) => Ok(()),
            ApproverKey::WebAuthn { aaguid: Some(aaguid), .. } if aaguid.len() != 16 => Err(OicError::invalid_request("AAGUID must be 16 bytes")),
            ApproverKey::WebAuthn { public_key_sec1, rp_id, allowed_origins, .. } => {
                if public_key_sec1.len() != 33 || !matches!(public_key_sec1.0.first(), Some(2 | 3)) {
                    return Err(OicError::invalid_request("approval key must use compressed SEC1"));
                }
                let origins: Vec<_> = allowed_origins.iter().map(String::as_str).collect();
                oic_webauthn::validate_credential(&oic_webauthn::EnrolledCredential { public_key_sec1: &public_key_sec1.0, rp_id, allowed_origins: &origins })
                    .map_err(|_| OicError::invalid_request("invalid WebAuthn enrollment"))
            }
        }
    }

    /// Verify `signature` over the domain-separated hash `h`, returning a
    /// WebAuthn assertion's signature counter (`None` for Ed25519).
    pub fn verify(&self, h: &Hash32, signature: &SignatureBytes) -> OicResult<Option<u32>> {
        match (self, signature.scheme) {
            (ApproverKey::Ed25519(key), SchemeId::Ed25519Pure) => {
                let sig = ed25519_signature(signature)?;
                key.verify_strict(&h.0, &sig).map_err(|_| OicError::invalid_signature("approval signature does not verify"))?;
                Ok(None)
            }
            (ApproverKey::WebAuthn { public_key_sec1, rp_id, allowed_origins, backup_eligible, .. }, SchemeId::WebAuthnEs256) => {
                let origins: Vec<_> = allowed_origins.iter().map(String::as_str).collect();
                let verified = oic_webauthn::verify_canonical_assertion(
                    &oic_webauthn::EnrolledCredential { public_key_sec1: &public_key_sec1.0, rp_id, allowed_origins: &origins },
                    &h.0,
                    &signature.bytes.0,
                )
                .map_err(|_| OicError::invalid_signature("WebAuthn approval does not verify"))?;
                if verified.backup_eligible != *backup_eligible {
                    return Err(OicError::invalid_signature("authenticator backup eligibility changed"));
                }
                Ok(Some(verified.sign_count))
            }
            _ => Err(OicError::invalid_signature("approval signature scheme differs from enrollment")),
        }
    }
}

impl ApproverCredential {
    /// Check an enrollment before storing it: valid identifiers, a non-weak
    /// Ed25519 key, or a valid WebAuthn key, RP, origins, and 16-byte AAGUID.
    /// Failures are `InvalidRequest`.
    pub fn validate(&self) -> OicResult<()> {
        if CredentialId::new(self.credential_id.as_str()).is_none() || CredentialId::new(self.person_id.as_str()).is_none() {
            return Err(OicError::invalid_request("invalid approval credential or person identity"));
        }
        self.verifying_key.validate()
    }
}

/// Enforce a policy rule's device-bound authenticator allowlist (RFC 0003
/// §15.6) for one approval credential.
///
/// Use: after [`crate::match_rule`] picks the rule for an intent, call this
/// with the approving credential before recording or counting its grant. An
/// empty `rule.allowed_authenticator_aaguids` accepts every credential. A
/// nonempty list accepts only a WebAuthn credential whose enrolled `aaguid`
/// is listed and returns `PolicyDenied` for anything else (Ed25519 approval
/// keys, passkeys enrolled without an AAGUID, unlisted AAGUIDs). The
/// authority calls it in `Approve`; see
/// `crates/authorization-state/tests/approvals.rs::aaguid_allowlist_refuses_unlisted_and_unattested_authenticators`.
///
/// ```
/// use oic_domain_types::*;
/// use oic_policy_kernel::{check_authenticator_allowlist, ApproverCredential, ApproverKey};
/// # let rule = |list: Vec<Bytes>| PolicyRule { rule_id: "r".into(), vaults: vec![], assets: vec![], destinations: vec![], purposes: vec![],
/// #     max_amount_per_operation: Amount(1), max_native_fee_per_operation: Amount(1), rolling_limits: vec![], required_approvals: 1,
/// #     approval_roles: vec![], exclude_proposer: true, operating_window: None, vault_tiers: vec![],
/// #     rolling_native_fee_limits: vec![], allowed_authenticator_aaguids: list, approval_tiers: vec![], cosigner: None };
/// let credential = |aaguid: Option<Bytes>| ApproverCredential {
///     credential_id: CredentialId::unchecked("c"), person_id: CredentialId::unchecked("p"), role: ApprovalRole::TreasuryApprover,
///     verifying_key: ApproverKey::WebAuthn { public_key_sec1: Bytes(vec![2; 33]), rp_id: "approve.example".into(),
///         allowed_origins: vec!["https://approve.example".into()], backup_eligible: false, aaguid },
/// };
/// let listed = Bytes(vec![7; 16]);
/// assert!(check_authenticator_allowlist(&rule(vec![]), &credential(None)).is_ok());
/// assert!(check_authenticator_allowlist(&rule(vec![listed.clone()]), &credential(Some(listed.clone()))).is_ok());
/// assert_eq!(check_authenticator_allowlist(&rule(vec![listed]), &credential(None)).unwrap_err().code, ErrorCode::PolicyDenied);
/// ```
pub fn check_authenticator_allowlist(rule: &PolicyRule, credential: &ApproverCredential) -> OicResult<()> {
    if rule.allowed_authenticator_aaguids.is_empty() {
        return Ok(());
    }
    match &credential.verifying_key {
        ApproverKey::WebAuthn { aaguid: Some(aaguid), .. } if rule.allowed_authenticator_aaguids.contains(aaguid) => Ok(()),
        _ => Err(OicError::policy_denied("policy requires an allowlisted device-bound authenticator")),
    }
}

/// `SHA256("OIC/APPROVAL/v1" || CanonicalEncode(body))`.
pub fn grant_signing_hash(body: &ApprovalGrantBody) -> OicResult<Hash32> {
    domain_hash(domains::APPROVAL, body)
}

/// Verify the enrolled role, lifetime, scheme and signature. Enrollment comes
/// from independent trusted state; assertions cannot choose a key/RP/origin.
/// Validity is `issued_at <= now < expires_at` in Unix seconds. A nonpositive
/// interval returns `InvalidRequest`, expiry returns `PolicyDenied`, and future
/// issuance returns `StaleEvidence`. Unknown credentials or invalid signatures
/// return `InvalidSignature`; a role mismatch returns `ScopeMismatch`.
/// Enrollment validation and grant hashing errors propagate.
pub fn verify_grant(grant: &ApprovalGrant, approvers: &[ApproverCredential], now: UnixSeconds) -> OicResult<()> {
    verify_grant_counter(grant, approvers, now).map(|_| ())
}

/// [`verify_grant`], also returning a WebAuthn grant's authenticator
/// signature counter (`None` for Ed25519 grants). Stateless verifiers cannot
/// use the counter; a stateful recorder compares it with the last one seen
/// for the credential (RFC 0003 §15.6 clone detection).
pub fn verify_grant_counter(grant: &ApprovalGrant, approvers: &[ApproverCredential], now: UnixSeconds) -> OicResult<Option<u32>> {
    let b = &grant.body;
    let mut matching = approvers.iter().filter(|c| c.credential_id == b.approver_credential_id);
    let cred = matching.next().ok_or_else(|| OicError::invalid_signature("approver credential is not enrolled"))?;
    if matching.next().is_some() {
        return Err(OicError::invalid_request("ambiguous approval credential enrollment"));
    }
    cred.validate()?;
    if cred.role != b.approver_role {
        return Err(OicError::scope("grant role differs from enrolled role"));
    }
    if b.expires_at <= b.issued_at {
        return Err(OicError::invalid_request("grant expiry is not after issuance"));
    }
    if now >= b.expires_at {
        return Err(OicError::policy_denied("approval grant expired"));
    }
    if now < b.issued_at {
        return Err(OicError::stale_evidence("approval grant is issued in the future"));
    }
    let h = grant_signing_hash(b)?;
    cred.verifying_key.verify(&h, &grant.signature)
}

/// Any invalid grant fails the whole set. Multiple authenticators belonging to
/// one enrolled person cannot satisfy a multi-person quorum. Exact duplicates
/// of one credential retain the existing distinct-credential return contract.
pub fn verify_grants(grants: &[ApprovalGrant], approvers: &[ApproverCredential], now: UnixSeconds) -> OicResult<Vec<CredentialId>> {
    if grants.len() > crate::MAX_GRANTS {
        return Err(OicError::invalid_request("approval grant limit exceeded"));
    }
    let mut distinct = Vec::new();
    let mut people = Vec::new();
    for grant in grants {
        verify_grant(grant, approvers, now)?;
        let id = &grant.body.approver_credential_id;
        if !distinct.contains(id) {
            let credential = approvers.iter().find(|c| &c.credential_id == id).expect("verified enrollment");
            if people.contains(&&credential.person_id) {
                return Err(OicError::policy_denied("multiple approval credentials belong to one person"));
            }
            people.push(&credential.person_id);
            distinct.push(id.clone());
        }
    }
    Ok(distinct)
}
