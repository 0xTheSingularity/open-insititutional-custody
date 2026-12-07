use oic_canonical_encoding::domain_hash;
use oic_domain_types::{
    domains, AuthorityReceipt, AuthorizationEnvelope, AuthorizationEnvelopeBody, Bytes, Candidate, Hash32, OicError, OicResult, ParticipantId,
    SignatureBytes, SigningSessionId,
};
use oic_policy_kernel::{asset_hash, chain_wallet_hash, destination_hash, intent_hash, key_descriptor_hash, policy_hash, vault_hash};
use oic_signer::SigningMaterials;
use serde::{Deserialize, Serialize};

/// `SHA256("OIC/CANDIDATE/v1" || CanonicalEncode(candidate))`: the content
/// hash of a candidate, the `{candidate_hash}` of the node API.
pub fn candidate_hash(candidate: &Candidate) -> OicResult<Hash32> {
    domain_hash(domains::CANDIDATE, candidate)
}

/// Content hashes of the nine objects a signing session needs (RFC 0003 §7:
/// "content is fetched over `content` before evaluation, checked against
/// the bound hashes, and passed in").
///
/// Use: the gateway stores the [`SigningMaterials`] in its sealed content
/// store and sends [`MaterialRefs::of`] in `SessionControl::Open` or
/// `OpenFinalized` instead of the objects. The signer's net process fetches
/// them with [`ContentMessage::Get`], and both it and signer-core call
/// [`MaterialRefs::check`] before use. Each hash is the one the envelope
/// binds (intent, vault, wallet, key descriptor, asset, destination,
/// policy, evidence), plus [`candidate_hash`], so a substituted object fails
/// here and again in signer verification.
///
/// ```
/// # use oic_peer_wire::MaterialRefs;
/// # fn demo(materials: &oic_signer::SigningMaterials) -> oic_domain_types::OicResult<()> {
/// let refs = MaterialRefs::of(materials)?;
/// refs.check(materials)?; // Ok: every object hashes to its reference
/// # Ok(()) }
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MaterialRefs {
    /// Intent hash.
    pub intent: Hash32,
    /// [`candidate_hash`] of the candidate.
    pub candidate: Hash32,
    /// Vault hash.
    pub vault: Hash32,
    /// Chain wallet hash.
    pub wallet: Hash32,
    /// Key descriptor hash.
    pub key: Hash32,
    /// Asset hash.
    pub asset: Hash32,
    /// Destination hash.
    pub destination: Hash32,
    /// Policy hash.
    pub policy: Hash32,
    /// Evidence bundle hash.
    pub evidence: Hash32,
}

impl MaterialRefs {
    /// The content hash of each object in `materials`.
    pub fn of(materials: &SigningMaterials) -> OicResult<Self> {
        Ok(Self {
            intent: intent_hash(&materials.intent)?,
            candidate: candidate_hash(&materials.candidate)?,
            vault: vault_hash(&materials.vault)?,
            wallet: chain_wallet_hash(&materials.wallet)?,
            key: key_descriptor_hash(&materials.key)?,
            asset: asset_hash(&materials.asset)?,
            destination: destination_hash(&materials.destination)?,
            policy: policy_hash(&materials.policy)?,
            evidence: oic_adapter_api::evidence_hash(&materials.evidence)?,
        })
    }

    /// `ScopeMismatch` unless every object in `materials` hashes to its reference.
    pub fn check(&self, materials: &SigningMaterials) -> OicResult<()> {
        if &Self::of(materials)? != self {
            return Err(OicError::scope("signing materials do not match their content hashes"));
        }
        Ok(())
    }
}

/// Class C content-channel messages (channel 10) between a signer's net
/// process and the gateway that opened a session.
///
/// Use: on receiving `SessionControl::Open { materials: refs, .. }` from a
/// gateway, the signer's net process sends `Get { request_id, refs }` to
/// that gateway; the gateway answers `Materials { request_id, result }`
/// from its sealed content store (`NotFound` when it holds no such
/// content). The receiver checks the result with [`MaterialRefs::check`].
/// Debug output is redacted.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub enum ContentMessage {
    /// Signer net process to gateway: send the materials with these `refs`;
    /// `request_id` is echoed in the answer.
    Get { request_id: u64, refs: MaterialRefs },
    /// Gateway answer to `Get` with the same `request_id`: the materials, or
    /// `NotFound`.
    Materials { request_id: u64, result: OicResult<SigningMaterials> },
}

/// Class C gateway/core requests. No clock or raw MPC frame is supplied by a
/// gateway: signer-core uses its own Clock and verifies the envelope/release.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
// Keep the agreed by-value IPC schema; Open is infrequent and frame-bounded.
#[allow(clippy::large_enum_variant)]
pub enum SessionControl {
    /// The materials travel by content hash; see [`MaterialRefs`].
    Open {
        /// Correlation id the reply echoes.
        request_id: u64,
        /// The reserved authorization envelope.
        envelope: AuthorizationEnvelope,
        /// Content hashes of the materials to fetch.
        materials: MaterialRefs,
    },
    /// Release the session's output with the authority's release receipt.
    Release {
        /// Correlation id the reply echoes.
        request_id: u64,
        /// The session to release.
        session_id: SigningSessionId,
        /// The authority's release receipt.
        receipt: AuthorityReceipt,
    },
    /// No evidence/state is trusted from this request. The core must consult
    /// its own authenticated, synced, re-executed D2 follower.
    OpenFinalized {
        /// Correlation id the reply echoes.
        request_id: u64,
        /// The envelope body to look up in the finalized D2 log.
        body: AuthorizationEnvelopeBody,
        /// Content hashes of the materials to fetch.
        materials: MaterialRefs,
    },
    /// Release a session whose release the core finds in its own D2 follower.
    ReleaseFinalized {
        /// Correlation id the reply echoes.
        request_id: u64,
        /// The session to release.
        session_id: SigningSessionId,
    },
    /// Combine released signature shares into a final signature.
    Aggregate {
        /// Correlation id the reply echoes.
        request_id: u64,
        /// The session the shares belong to.
        session_id: SigningSessionId,
        /// Each participant's released share.
        shares: Vec<(ParticipantId, Bytes)>,
    },
    /// Abort a session.
    Abort {
        /// Correlation id the reply echoes.
        request_id: u64,
        /// The session to abort.
        session_id: SigningSessionId,
    },
    /// Ask where a session stands.
    Status {
        /// Correlation id the reply echoes.
        request_id: u64,
        /// The session to query.
        session_id: SigningSessionId,
    },
    /// Open a super wallet user-key session (not audited; never use with
    /// real funds). Like `Open`, plus `user_commitment`: the payload of the
    /// user party's public round-1 message (its FROST commitment, protocol
    /// `frost-ed25519-user/1`), which the core feeds to its own signer and
    /// counts toward the signing package. The core answers
    /// `SessionResult::Round1` with its own round-1 payload for the user.
    /// Every FROST user-key session opens this way (cggmp24 ones open with
    /// `OpenUserRelay`); a core refuses `Open` and `OpenFinalized` for a
    /// user key, so no control reaches signing for a user key without the
    /// user side. Sent by
    /// `oic_service_signer_core::remote::RemoteSigner::open_user_session`.
    OpenUser {
        request_id: u64,
        envelope: AuthorizationEnvelope,
        materials: MaterialRefs,
        user_commitment: Bytes,
    },
    /// Open a threshold ECDSA (cggmp24) super wallet user-key session (not
    /// audited; never use with real funds). Like `Open`, plus the user
    /// party's first messages for this core (protocol
    /// `cggmp24-secp256k1-user/1`), which the core feeds to its own signer.
    /// The cores exchange their own rounds over peer frames; every message
    /// to or from the user travels through the coordinator in these controls
    /// and in `SessionResult::ToUser`. A core refuses a cggmp24 user key
    /// through any other open control. Sent by
    /// `oic_service_signer_core::remote::RemoteSigner` (`open_user_relay`).
    OpenUserRelay {
        request_id: u64,
        envelope: AuthorizationEnvelope,
        materials: MaterialRefs,
        user_messages: Vec<RelayedMessage>,
    },
    /// Hand the user party's next messages for this core to an open
    /// `OpenUserRelay` session (an empty list only collects the core's
    /// messages for the user). Answered with `SessionResult::ToUser`.
    UserRelay {
        request_id: u64,
        session_id: SigningSessionId,
        user_messages: Vec<RelayedMessage>,
    },
}

/// One cggmp24 user-session message relayed between the user party and a
/// core in `SessionControl::OpenUserRelay`, `SessionControl::UserRelay` and
/// `SessionResult::ToUser` (not audited; never use with real funds).
///
/// The session, key, protocol and sender are not carried: the receiver
/// fills them in from the session it holds (the user party for messages to
/// a core, that core for messages to the user). Every payload carries its
/// sender's identity signature over the full round header, so a relay that
/// changes any field makes the receiver drop it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayedMessage {
    /// The wire round (`oic_crypto_provider_cggmp24_secp256k1::wire::ROUND_*`).
    pub round: u16,
    /// The sender's per-session sequence number.
    pub sequence: u64,
    /// The recipient of a point-to-point round; `None` for a broadcast.
    pub to: Option<ParticipantId>,
    /// The identity-signed round payload.
    pub payload: Bytes,
}

/// Class C replies. A core may expose Share/Complete only after its release gate
/// permits public output. Commitments and other MPC rounds never travel here.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionReply {
    /// The request's correlation id; drop replies that do not match.
    pub request_id: u64,
    /// The outcome, or the core's refusal.
    pub result: OicResult<SessionResult>,
}

/// Successful outcome of one [`SessionControl`] request. See
/// `confidential_session_controls_and_replies_roundtrip_without_protocol_frames`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionResult {
    /// The request was accepted; the session is running.
    Accepted,
    /// The session is waiting for more rounds, shares, or a release.
    Waiting,
    /// This core's released signature share.
    Share(Bytes),
    /// The final aggregated signature.
    Complete(SignatureBytes),
    /// The session was aborted.
    Aborted,
    /// Reply to `SessionControl::OpenUser`: this core's public round-1
    /// payload (FROST commitment and identity-key co-sign attestation) for
    /// the user party.
    Round1(Bytes),
    /// Reply to `SessionControl::OpenUserRelay` and `UserRelay`: this
    /// core's messages for the user party queued since the last reply (in
    /// emission order, bounded per reply), and whether the core is prepared:
    /// it holds every other party's share-round message, has sent its own,
    /// and has nothing left queued for the user.
    ToUser { messages: Vec<RelayedMessage>, prepared: bool },
}

// Even Class C controls/results are not safe for logs or crash reports.
macro_rules! redacted_debug {
    ($($ty:ident),+ $(,)?) => { $(
        impl std::fmt::Debug for $ty {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(concat!(stringify!($ty), "([REDACTED])"))
            }
        }
    )+ };
}

redacted_debug!(SessionControl, SessionReply, SessionResult, ContentMessage, RelayedMessage);
