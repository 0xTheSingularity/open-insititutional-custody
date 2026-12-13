//! Backend message drivers (RFC 0001 §6.1, §6.4).
//!
//! A driver knows one threshold backend's wire contract well enough to move
//! its messages between participants. It carries no authority: every
//! message it produces is re-checked by each signer's scope checks
//! (`Signer::receive`) and by the backend itself, and every share-producing
//! message is withheld by the signers until the authority's release receipt
//! is presented.
//!
//! * [`FrostDriver`] (FROST Ed25519, and BIP-340 Taproot on
//!   `frost-secp256k1-tr`, which is not audited; never use with real
//!   funds): round 1 commitments are broadcast to the other
//!   session participants; the coordinator then builds the FROST
//!   `SigningPackage` from the collected commitments
//!   (`build_signing_package` of its [`FrostSuite`]) and relays it to each participant
//!   attributed to another session participant (the backend refuses
//!   `from == self`), with a sequence number above that participant's
//!   round-1 sequence.
//! * [`FrostUserDriver`] (super wallet user keys; not audited, never
//!   use with real funds): the same two rounds over protocol
//!   `frost-ed25519-user/1` (or `frost-secp256k1-tr-user/1`), with the user party `sw-user:<root>` as one more
//!   participant. Messages name the network key; the commitments inside
//!   each round-1 message are read with `user_round1_commitments`.
//! * [`DevSingleKeyDriver`]: no round-1 traffic; one release message per
//!   session, attributed to the signer itself at its own generation, whose
//!   payload is `SHA-256(message_or_digest)`.
//! * [`Cggmp24Secp256k1UserDriver`] (super wallet user keys on cggmp24; not
//!   audited, never use with real funds): the same routing over protocol
//!   `cggmp24-secp256k1-user/1`, with the user party as one more signer and
//!   exactly `t` validators.
//! * [`Cggmp24Secp256k1Driver`] (threshold ECDSA for EVM, Bitcoin and Cosmos; not audited, never
//!   use with real funds): the signers exchange several rounds themselves.
//!   The driver routes each message a signer emits, broadcasts to every
//!   other session participant and point-to-point messages to their
//!   recipient, through [`BackendDriver::relay_round1`] for the first
//!   messages and [`BackendDriver::relay_reply`] for every later one. The
//!   coordinator builds no message of its own; the round-3 messages are the
//!   share-producing round, which the signers buffer until release.

use oic_canonical_encoding::sha256;
use oic_crypto_provider::{is_user_participant, user_key_network, user_participant_id, PeerMessage, UserKeyId};
use oic_crypto_provider_cggmp24_secp256k1 as cggmp24_backend;
use oic_crypto_provider_frost_ed25519 as frost_ed25519;
use oic_crypto_provider_frost_secp256k1_tr as frost_taproot;
use oic_domain_types::*;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// One message to deliver to one participant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Delivery {
    /// The participant to deliver to.
    pub to: ParticipantId,
    /// The message, attributed to its sender.
    pub message: PeerMessage,
}

/// What a driver knows about the session it moves messages for.
#[derive(Clone, Copy, Debug)]
pub struct SessionContext<'a> {
    /// The signer session the messages belong to.
    pub session_id: &'a SigningSessionId,
    /// The key being used; selects the backend.
    pub key: &'a KeyDescriptor,
    /// The single payload this key signs in the session.
    pub payload: &'a NativeSigningPayload,
    /// The envelope's participant set, in envelope order.
    pub participants: &'a [ParticipantId],
    /// Current signer generation of every participant.
    pub generations: &'a BTreeMap<ParticipantId, Epoch>,
}

impl SessionContext<'_> {
    fn generation(&self, p: &ParticipantId) -> OicResult<Epoch> {
        self.generations.get(p).copied().ok_or_else(|| OicError::internal(format!("no generation known for participant {p}")))
    }
}

/// Round-1 output of each participant (`ProtocolStep::Send` messages from
/// `open_session`; an empty list for `Waiting`).
pub type Round1 = BTreeMap<ParticipantId, Vec<PeerMessage>>;

/// Moves one backend's protocol messages. See the module docs.
pub trait BackendDriver: Send + Sync {
    /// The `KeyDescriptor::backend_id` this driver speaks.
    fn backend_id(&self) -> &'static str;

    /// Refuse a key/participant set this backend cannot sign with, before
    /// anything is reserved.
    fn check_participants(&self, key: &KeyDescriptor, participants: &[ParticipantId]) -> OicResult<()>;

    /// Deliveries of the participants' round-1 messages to their peers.
    /// Every delivery must be answered with `Waiting`.
    fn relay_round1(&self, ctx: &SessionContext<'_>, round1: &Round1) -> OicResult<Vec<Delivery>>;

    /// The share-producing messages to deliver; signers buffer them until
    /// release.
    fn round2(&self, ctx: &SessionContext<'_>, round1: &Round1) -> OicResult<Vec<Delivery>>;

    /// Deliveries for the messages participant `from` sent in reply to a
    /// pre-release delivery (its `ProtocolStep::Send`).
    ///
    /// The coordinator calls it for every such reply until no delivery is
    /// left, then releases. Backends whose signers only answer `Waiting`
    /// before release keep this default, which refuses with `Internal`; a
    /// multi-round backend such as cggmp24 validates and routes the
    /// messages (see [`Cggmp24Secp256k1Driver`]).
    fn relay_reply(&self, _ctx: &SessionContext<'_>, from: &ParticipantId, _messages: Vec<PeerMessage>) -> OicResult<Vec<Delivery>> {
        Err(OicError::internal(format!("{from} answered a pre-release message with Send; backend {} has no reply rounds", self.backend_id())))
    }

    /// Recompute, from public data the coordinator itself relayed, which
    /// participants' shares are bad (identifiable abort), so the coordinator
    /// does not have to take the aggregating signer's word for it.
    ///
    /// `transcript` is every pre-release message the coordinator delivered,
    /// `shares` the `(participant, share)` pairs it collected after release,
    /// and `identities` the participants' Ed25519 identity public keys
    /// configured with [`crate::SigningCoordinator::with_participant_identities`].
    /// Returns the sorted culprits (empty: every share is consistent).
    ///
    /// The default refuses with `UnsupportedCapability`: the coordinator
    /// then records the aggregator's report as such. The cggmp24 driver
    /// implements it with
    /// `oic_crypto_provider_cggmp24_secp256k1::attribution::partial_signature_culprits`.
    fn attribute(
        &self,
        _ctx: &SessionContext<'_>,
        _transcript: &[PeerMessage],
        _shares: &[(ParticipantId, Bytes)],
        _identities: &BTreeMap<ParticipantId, [u8; 32]>,
        _public_package: Option<&Bytes>,
    ) -> OicResult<Vec<ParticipantId>> {
        Err(OicError::unsupported(format!("backend {} has no coordinator-side attribution", self.backend_id())))
    }
}

fn distinct_members(key: &KeyDescriptor, participants: &[ParticipantId]) -> OicResult<()> {
    let set: BTreeSet<&ParticipantId> = participants.iter().collect();
    if set.len() != participants.len() {
        return Err(OicError::invalid_request("participant set contains duplicates"));
    }
    if let Some(p) = participants.iter().find(|p| !key.participants.contains(p)) {
        return Err(OicError::scope(format!("{p} is not a participant of key {}", key.key_id)));
    }
    Ok(())
}

/// The FROST instance a [`FrostDriver`] or [`FrostUserDriver`] speaks. Both
/// backends run the same provider source (`crates/crypto-provider-frost`)
/// over different ciphersuites, so their wire contracts differ only in the
/// names below.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrostSuite {
    /// FROST(Ed25519, SHA-512), `oic-crypto-provider-frost-ed25519`:
    /// `Ed25519Pure` (Solana, XRPL and other Ed25519 chains).
    Ed25519,
    /// FROST(secp256k1, SHA-256) with BIP-340 signatures and the BIP-341
    /// key-path tweak, `oic-crypto-provider-frost-secp256k1-tr`:
    /// `SchnorrBip340` (Bitcoin Taproot). Not audited; never use with real
    /// funds.
    Taproot,
}

impl FrostSuite {
    /// The backend id of its keys.
    pub fn backend_id(self) -> &'static str {
        match self {
            FrostSuite::Ed25519 => frost_ed25519::BACKEND_ID,
            FrostSuite::Taproot => frost_taproot::suite::BACKEND_ID,
        }
    }

    /// The signature scheme of its keys.
    pub fn scheme(self) -> SchemeId {
        match self {
            FrostSuite::Ed25519 => SchemeId::Ed25519Pure,
            FrostSuite::Taproot => frost_taproot::suite::SCHEME,
        }
    }

    fn protocol_version(self) -> &'static str {
        match self {
            FrostSuite::Ed25519 => frost_ed25519::PROTOCOL_VERSION,
            FrostSuite::Taproot => frost_taproot::suite::PROTOCOL_VERSION,
        }
    }

    fn user_protocol_version(self) -> &'static str {
        match self {
            FrostSuite::Ed25519 => frost_ed25519::user_share::USER_PROTOCOL_VERSION,
            FrostSuite::Taproot => frost_taproot::suite::USER_PROTOCOL_VERSION,
        }
    }

    fn min_threshold(self) -> u16 {
        match self {
            FrostSuite::Ed25519 => frost_ed25519::MIN_THRESHOLD,
            FrostSuite::Taproot => frost_taproot::MIN_THRESHOLD,
        }
    }

    fn build_signing_package(self, commitments: &[(ParticipantId, Bytes)], message: &[u8]) -> OicResult<Bytes> {
        match self {
            FrostSuite::Ed25519 => frost_ed25519::build_signing_package(commitments, message),
            FrostSuite::Taproot => frost_taproot::build_signing_package(commitments, message),
        }
    }

    fn user_round1_commitments(self, message: &PeerMessage) -> OicResult<Bytes> {
        match self {
            FrostSuite::Ed25519 => frost_ed25519::user_share::user_round1_commitments(message),
            FrostSuite::Taproot => frost_taproot::user_share::user_round1_commitments(message),
        }
    }

    fn is_signed_share(self, share: &[u8]) -> bool {
        match self {
            FrostSuite::Ed25519 => frost_ed25519::signed_share::is_signed_share(share),
            FrostSuite::Taproot => frost_taproot::signed_share::is_signed_share(share),
        }
    }

    /// The suite's own check of identity-signed shares against its public
    /// and signing packages (each suite serializes its own group elements).
    #[allow(clippy::too_many_arguments)]
    fn attribute_signed_shares(
        self,
        public_package: &[u8],
        signing_package: &[u8],
        session_id: &SigningSessionId,
        key_id: &KeyId,
        key_epoch: Epoch,
        identities: &BTreeMap<ParticipantId, [u8; 32]>,
        shares: &[(ParticipantId, Bytes)],
    ) -> OicResult<Vec<ParticipantId>> {
        match self {
            FrostSuite::Ed25519 => frost_ed25519::attribute_signed_shares(public_package, signing_package, session_id, key_id, key_epoch, identities, shares),
            FrostSuite::Taproot => frost_taproot::attribute_signed_shares(public_package, signing_package, session_id, key_id, key_epoch, identities, shares),
        }
    }

    fn check_key(self, key: &KeyDescriptor) -> OicResult<()> {
        if key.backend_id != self.backend_id() || key.scheme != self.scheme() {
            return Err(OicError::unsupported(format!("this FROST driver requires a {:?} key of the {} backend", self.scheme(), self.backend_id())));
        }
        Ok(())
    }
}

/// Driver for the FROST backends' network keys
/// (`oic-crypto-provider-frost-ed25519`, `oic-crypto-provider-frost-secp256k1-tr`).
#[derive(Clone, Copy, Debug)]
pub struct FrostDriver {
    /// The backend it speaks.
    pub suite: FrostSuite,
}

impl FrostDriver {
    /// Validate that `round1` holds exactly one round-1 commitment from each
    /// participant, bound to this session and key; returns them in
    /// participant order with each sender's sequence number.
    fn commitments<'r>(&self, ctx: &SessionContext<'_>, round1: &'r Round1) -> OicResult<Vec<&'r PeerMessage>> {
        let ctx_suite = self.suite;
        if round1.len() != ctx.participants.len() || ctx.participants.iter().any(|p| !round1.contains_key(p)) {
            return Err(OicError::invalid_request("round-1 output must come from exactly the session participants"));
        }
        let mut out = Vec::with_capacity(ctx.participants.len());
        for p in ctx.participants {
            let msgs = &round1[p];
            let [m] = msgs.as_slice() else {
                return Err(OicError::invalid_request(format!("{p} must emit exactly one FROST round-1 commitment, emitted {}", msgs.len())));
            };
            if &m.from != p || m.round != 1 || m.to.is_some() {
                return Err(OicError::invalid_request(format!("{p}'s round-1 message is not its own broadcast commitment")));
            }
            if &m.session_id != ctx.session_id || m.key_id != ctx.key.key_id || m.key_epoch != ctx.key.key_epoch {
                return Err(OicError::scope(format!("{p}'s round-1 message is for another session or key")));
            }
            if m.protocol_version != ctx_suite.protocol_version() {
                return Err(OicError::invalid_request(format!("{p}'s round-1 message has protocol version {}", m.protocol_version)));
            }
            out.push(m);
        }
        Ok(out)
    }
}

impl BackendDriver for FrostDriver {
    fn backend_id(&self) -> &'static str {
        self.suite.backend_id()
    }

    fn check_participants(&self, key: &KeyDescriptor, participants: &[ParticipantId]) -> OicResult<()> {
        self.suite.check_key(key)?;
        distinct_members(key, participants)?;
        let needed = usize::from(key.threshold.max(self.suite.min_threshold()));
        if participants.len() < needed {
            return Err(OicError::invalid_request(format!("FROST signing needs at least {needed} participants, got {}", participants.len())));
        }
        Ok(())
    }

    fn relay_round1(&self, ctx: &SessionContext<'_>, round1: &Round1) -> OicResult<Vec<Delivery>> {
        let commitments = self.commitments(ctx, round1)?;
        let mut out = Vec::new();
        for m in commitments {
            for q in ctx.participants.iter().filter(|q| **q != m.from) {
                out.push(Delivery { to: q.clone(), message: m.clone() });
            }
        }
        Ok(out)
    }

    fn round2(&self, ctx: &SessionContext<'_>, round1: &Round1) -> OicResult<Vec<Delivery>> {
        let commitments = self.commitments(ctx, round1)?;
        let pairs: Vec<(ParticipantId, Bytes)> = commitments.iter().map(|m| (m.from.clone(), m.payload.clone())).collect();
        let package = self.suite.build_signing_package(&pairs, ctx.payload.message_or_digest.as_slice())?;
        let n = ctx.participants.len();
        let mut out = Vec::with_capacity(n);
        for (i, to) in ctx.participants.iter().enumerate() {
            let relay = commitments[(i + 1) % n];
            let sequence = relay.sequence.checked_add(1).ok_or_else(|| OicError::invalid_request("round-1 sequence exhausted"))?;
            out.push(Delivery {
                to: to.clone(),
                message: PeerMessage {
                    session_id: ctx.session_id.clone(),
                    key_id: ctx.key.key_id.clone(),
                    key_epoch: ctx.key.key_epoch,
                    from: relay.from.clone(),
                    from_generation: ctx.generation(&relay.from)?,
                    to: Some(to.clone()),
                    round: 2,
                    sequence,
                    protocol_version: self.suite.protocol_version().into(),
                    payload: package.clone(),
                },
            });
        }
        Ok(out)
    }

    /// Checks every identity-signed share against the network key's public
    /// package and the signing package the coordinator relayed, so the
    /// culprits are proven senders the coordinator confirmed itself. It
    /// needs the transcript (in-process endpoints; networked cores exchange
    /// their own commitments, so the transcript is empty) and the public
    /// package from `with_frost_public_package`; without either it refuses
    /// with `UnsupportedCapability` and the coordinator records the
    /// aggregator's report as unchecked. Not audited; never use with real
    /// funds.
    fn attribute(
        &self,
        ctx: &SessionContext<'_>,
        transcript: &[PeerMessage],
        shares: &[(ParticipantId, Bytes)],
        identities: &BTreeMap<ParticipantId, [u8; 32]>,
        public_package: Option<&Bytes>,
    ) -> OicResult<Vec<ParticipantId>> {
        let public = public_package.ok_or_else(|| OicError::unsupported(format!("no FROST public key package configured for key {} at epoch {}", ctx.key.key_id, ctx.key.key_epoch.0)))?;
        if !shares.iter().any(|(_, b)| self.suite.is_signed_share(b.as_slice())) {
            return Err(OicError::unsupported("the signers released plain shares (no identity keys), so a share's sender cannot be proven"));
        }
        let mut packages = transcript.iter().filter(|m| m.round == 2 && m.session_id == *ctx.session_id).map(|m| &m.payload);
        let package = packages.next().ok_or_else(|| OicError::unsupported("the coordinator relayed no signing package (networked signers exchange their own)"))?;
        if packages.any(|other| other != package) {
            return Err(OicError::invalid_request("the relayed signing packages differ"));
        }
        self.suite.attribute_signed_shares(public.as_slice(), package.as_slice(), ctx.session_id, &ctx.key.key_id, ctx.key.key_epoch, identities, shares)
    }
}

/// Driver for super wallet user keys on `oic-crypto-provider-frost-ed25519`
/// (not audited; never use with real funds).
///
/// Use it through [`driver_for`], which picks it for a key descriptor built
/// by `oic_crypto_provider::user_key_descriptor`.
/// [`BackendDriver::check_participants`] requires exactly one user party,
/// the key's own `sw-user:<root>`, and at least `threshold` distinct
/// validators of the network key, so a job without the user side is refused
/// before anything is reserved. Round 1 is relayed like
/// [`FrostDriver`]'s, checked to name the network key and protocol
/// `frost-ed25519-user/1`; round 2 builds the signing package from the
/// commitments inside each round-1 message and delivers it to every party,
/// the user included. The coordinator test
/// `ac04_user_plus_five_of_seven_validators_sign_a_solana_transfer_in_process`
/// runs it.
#[derive(Clone, Copy, Debug)]
pub struct FrostUserDriver {
    /// The backend it speaks.
    pub suite: FrostSuite,
}

impl FrostUserDriver {
    /// The network key a user key's protocol messages name.
    fn network_key(key: &KeyDescriptor) -> OicResult<KeyId> {
        user_key_network(key).ok_or_else(|| OicError::unsupported("the FROST user driver needs a super wallet user key"))
    }

    fn commitments<'r>(&self, ctx: &SessionContext<'_>, round1: &'r Round1) -> OicResult<Vec<&'r PeerMessage>> {
        let network = Self::network_key(ctx.key)?;
        if round1.len() != ctx.participants.len() || ctx.participants.iter().any(|p| !round1.contains_key(p)) {
            return Err(OicError::invalid_request("round-1 output must come from exactly the session participants"));
        }
        let mut out = Vec::with_capacity(ctx.participants.len());
        for p in ctx.participants {
            let [m] = round1[p].as_slice() else {
                return Err(OicError::invalid_request(format!("{p} must emit exactly one round-1 commitment, emitted {}", round1[p].len())));
            };
            if &m.from != p || m.round != 1 || m.to.is_some() {
                return Err(OicError::invalid_request(format!("{p}'s round-1 message is not its own broadcast commitment")));
            }
            if &m.session_id != ctx.session_id || m.key_id != network || m.key_epoch != ctx.key.key_epoch {
                return Err(OicError::scope(format!("{p}'s round-1 message is for another session or key")));
            }
            if m.protocol_version != self.suite.user_protocol_version() {
                return Err(OicError::invalid_request(format!("{p}'s round-1 message has protocol version {}", m.protocol_version)));
            }
            out.push(m);
        }
        Ok(out)
    }
}

impl BackendDriver for FrostUserDriver {
    fn backend_id(&self) -> &'static str {
        self.suite.backend_id()
    }

    fn check_participants(&self, key: &KeyDescriptor, participants: &[ParticipantId]) -> OicResult<()> {
        self.suite.check_key(key)?;
        Self::network_key(key)?;
        let user = user_participant_id(&UserKeyId::parse(&key.key_id)?.root_id);
        if !participants.contains(&user) {
            return Err(OicError::scope(format!("a user-share key signs only with its user party {user}; the participant set lacks it")));
        }
        if let Some(other) = participants.iter().find(|p| is_user_participant(p) && **p != user) {
            return Err(OicError::scope(format!("{other} is another user's party")));
        }
        let validators: Vec<ParticipantId> = participants.iter().filter(|p| **p != user).cloned().collect();
        distinct_members(key, &validators)?;
        if validators.len() + 1 != participants.len() {
            return Err(OicError::invalid_request("participant set contains duplicates"));
        }
        let needed = usize::from(key.threshold.max(self.suite.min_threshold()));
        if validators.len() < needed {
            return Err(OicError::invalid_request(format!("a user session needs at least {needed} validators, got {}", validators.len())));
        }
        Ok(())
    }

    fn relay_round1(&self, ctx: &SessionContext<'_>, round1: &Round1) -> OicResult<Vec<Delivery>> {
        let commitments = self.commitments(ctx, round1)?;
        let mut out = Vec::new();
        for m in commitments {
            for q in ctx.participants.iter().filter(|q| **q != m.from) {
                out.push(Delivery { to: q.clone(), message: m.clone() });
            }
        }
        Ok(out)
    }

    fn round2(&self, ctx: &SessionContext<'_>, round1: &Round1) -> OicResult<Vec<Delivery>> {
        let network = Self::network_key(ctx.key)?;
        let commitments = self.commitments(ctx, round1)?;
        let pairs = commitments.iter().map(|m| Ok((m.from.clone(), self.suite.user_round1_commitments(m)?))).collect::<OicResult<Vec<_>>>()?;
        let package = self.suite.build_signing_package(&pairs, ctx.payload.message_or_digest.as_slice())?;
        let n = ctx.participants.len();
        let mut out = Vec::with_capacity(n);
        for (i, to) in ctx.participants.iter().enumerate() {
            let relay = commitments[(i + 1) % n];
            let sequence = relay.sequence.checked_add(1).ok_or_else(|| OicError::invalid_request("round-1 sequence exhausted"))?;
            out.push(Delivery {
                to: to.clone(),
                message: PeerMessage {
                    session_id: ctx.session_id.clone(),
                    key_id: network.clone(),
                    key_epoch: ctx.key.key_epoch,
                    from: relay.from.clone(),
                    from_generation: ctx.generation(&relay.from)?,
                    to: Some(to.clone()),
                    round: 2,
                    sequence,
                    protocol_version: self.suite.user_protocol_version().into(),
                    payload: package.clone(),
                },
            });
        }
        Ok(out)
    }
}

/// Driver for `oic-crypto-provider-dev` (single key, development only).
#[derive(Clone, Copy, Debug, Default)]
pub struct DevSingleKeyDriver;

impl BackendDriver for DevSingleKeyDriver {
    fn backend_id(&self) -> &'static str {
        oic_crypto_provider_dev::BACKEND_ID
    }

    fn check_participants(&self, key: &KeyDescriptor, participants: &[ParticipantId]) -> OicResult<()> {
        if key.backend_id != self.backend_id() || !(key.scheme == SchemeId::Ed25519Pure || oic_crypto_provider_dev::SECP256K1_SCHEMES.contains(&key.scheme)) {
            return Err(OicError::unsupported("dev single-key driver requires a secp256k1 or Ed25519 key of the dev-single-key backend"));
        }
        distinct_members(key, participants)?;
        if participants.len() != 1 || key.participants.len() != 1 {
            return Err(OicError::invalid_request("the dev single-key backend signs with exactly its one participant"));
        }
        Ok(())
    }

    fn relay_round1(&self, ctx: &SessionContext<'_>, round1: &Round1) -> OicResult<Vec<Delivery>> {
        if round1.len() != ctx.participants.len() || round1.values().any(|m| !m.is_empty()) {
            return Err(OicError::invalid_request("the dev single-key backend emits no round-1 messages"));
        }
        Ok(Vec::new())
    }

    fn round2(&self, ctx: &SessionContext<'_>, round1: &Round1) -> OicResult<Vec<Delivery>> {
        self.relay_round1(ctx, round1)?;
        let [p] = ctx.participants else {
            return Err(OicError::invalid_request("the dev single-key backend signs with exactly one participant"));
        };
        Ok(vec![Delivery {
            to: p.clone(),
            message: PeerMessage {
                session_id: ctx.session_id.clone(),
                key_id: ctx.key.key_id.clone(),
                key_epoch: ctx.key.key_epoch,
                from: p.clone(),
                from_generation: ctx.generation(p)?,
                to: Some(p.clone()),
                round: 1,
                sequence: 1,
                protocol_version: oic_crypto_provider_dev::PROTOCOL_VERSION.into(),
                payload: Bytes(sha256(ctx.payload.message_or_digest.as_slice()).0.to_vec()),
            },
        }])
    }
}

/// Driver for `oic-crypto-provider-cggmp24-secp256k1` (threshold ECDSA;
/// not audited, never use with real funds).
///
/// Use it through [`driver_for`] for keys with scheme
/// `EcdsaSecp256k1Keccak256Prehashed` (EVM),
/// `EcdsaSecp256k1Sha256dPrehashed` (Bitcoin P2WPKH) or
/// `EcdsaSecp256k1Sha256Prehashed` (Cosmos SDK) on backend
/// `cggmp24-secp256k1`.
/// [`BackendDriver::check_participants`] requires exactly `threshold`
/// distinct key members, because cggmp24 signs with exactly `t` signers.
/// [`BackendDriver::relay_round1`] and [`BackendDriver::relay_reply`]
/// check that each message is the sender's own, for this session, key, and
/// epoch, of protocol version `cggmp24-secp256k1/1`, in rounds 1 to 5
/// (round 6, the partial signature, never travels through the coordinator),
/// and addressed as its round requires; they route broadcasts to every
/// other participant and point-to-point messages to their recipient.
/// [`BackendDriver::round2`] adds nothing. The coordinator tests
/// `evm_cggmp24_2_of_3_end_to_end_for_every_signing_pair`,
/// `bitcoin_p2wpkh_cggmp24_2_of_3_end_to_end_for_every_signing_pair` and
/// `cosmos_cggmp24_2_of_3_end_to_end_for_every_signing_pair` run it for EVM,
/// Bitcoin and Cosmos.
#[derive(Clone, Copy, Debug, Default)]
pub struct Cggmp24Secp256k1Driver;

impl Cggmp24Secp256k1Driver {
    fn route(ctx: &SessionContext<'_>, from: &ParticipantId, messages: &[PeerMessage]) -> OicResult<Vec<Delivery>> {
        route_cggmp24(ctx, &ctx.key.key_id, cggmp24_backend::PROTOCOL_VERSION, from, messages)
    }
}

/// Route cggmp24 signing messages `from` emitted, checked to name
/// `key_id` and `protocol`: broadcasts to every other session participant,
/// point-to-point messages to their recipient. Shared by
/// [`Cggmp24Secp256k1Driver`] and [`Cggmp24Secp256k1UserDriver`].
fn route_cggmp24(ctx: &SessionContext<'_>, key_id: &KeyId, protocol: &str, from: &ParticipantId, messages: &[PeerMessage]) -> OicResult<Vec<Delivery>> {
    use cggmp24_backend::wire;
    if !ctx.participants.contains(from) {
        return Err(OicError::scope(format!("{from} is not a session participant")));
    }
    let mut out = Vec::new();
    for m in messages {
        if &m.from != from {
            return Err(OicError::invalid_request(format!("{from} emitted a message attributed to {}", m.from)));
        }
        if &m.session_id != ctx.session_id || m.key_id != *key_id || m.key_epoch != ctx.key.key_epoch {
            return Err(OicError::scope(format!("{from}'s message is for another session or key")));
        }
        if m.protocol_version != protocol {
            return Err(OicError::invalid_request(format!("{from}'s message has protocol version {}", m.protocol_version)));
        }
        if !(wire::ROUND_1A..=wire::ROUND_3).contains(&m.round) {
            return Err(OicError::invalid_request(format!("{from} emitted a round-{} message before release", m.round)));
        }
        match (&m.to, wire::is_p2p_round(m.round)) {
            (Some(to), true) if to != from && ctx.participants.contains(to) => out.push(Delivery { to: to.clone(), message: m.clone() }),
            (None, false) => {
                for q in ctx.participants.iter().filter(|q| *q != from) {
                    out.push(Delivery { to: q.clone(), message: m.clone() });
                }
            }
            _ => return Err(OicError::invalid_request(format!("{from}'s round-{} message is addressed wrongly", m.round))),
        }
    }
    Ok(out)
}

impl BackendDriver for Cggmp24Secp256k1Driver {
    fn backend_id(&self) -> &'static str {
        cggmp24_backend::BACKEND_ID
    }

    fn check_participants(&self, key: &KeyDescriptor, participants: &[ParticipantId]) -> OicResult<()> {
        if key.backend_id != self.backend_id() || !cggmp24_backend::SCHEMES.contains(&key.scheme) {
            return Err(OicError::unsupported("cggmp24 driver requires a secp256k1 prehashed ECDSA key of the cggmp24-secp256k1 backend"));
        }
        distinct_members(key, participants)?;
        if participants.len() != usize::from(key.threshold) {
            return Err(OicError::invalid_request(format!("cggmp24 signs with exactly {} participants, got {}", key.threshold, participants.len())));
        }
        Ok(())
    }

    fn relay_round1(&self, ctx: &SessionContext<'_>, round1: &Round1) -> OicResult<Vec<Delivery>> {
        if round1.len() != ctx.participants.len() || ctx.participants.iter().any(|p| !round1.contains_key(p)) {
            return Err(OicError::invalid_request("round-1 output must come from exactly the session participants"));
        }
        let mut out = Vec::new();
        for p in ctx.participants {
            out.extend(Self::route(ctx, p, &round1[p])?);
        }
        Ok(out)
    }

    fn round2(&self, _ctx: &SessionContext<'_>, _round1: &Round1) -> OicResult<Vec<Delivery>> {
        Ok(Vec::new())
    }

    fn relay_reply(&self, ctx: &SessionContext<'_>, from: &ParticipantId, messages: Vec<PeerMessage>) -> OicResult<Vec<Delivery>> {
        Self::route(ctx, from, &messages)
    }

    /// Checks every partial signature against its sender's signed round-3
    /// values in the relayed transcript (every message is signed by its
    /// sender's identity key), so the result is the same one any auditor
    /// with the transcript computes. Not audited; never use with real funds.
    fn attribute(
        &self,
        ctx: &SessionContext<'_>,
        transcript: &[PeerMessage],
        shares: &[(ParticipantId, Bytes)],
        identities: &BTreeMap<ParticipantId, [u8; 32]>,
        _public_package: Option<&Bytes>,
    ) -> OicResult<Vec<ParticipantId>> {
        let session = cggmp24_backend::attribution::SigningSession {
            session_id: ctx.session_id,
            key_id: &ctx.key.key_id,
            key_epoch: ctx.key.key_epoch,
            participants: ctx.participants,
            digest: ctx.payload.message_or_digest.as_slice(),
        };
        cggmp24_backend::attribution::partial_signature_culprits(&session, identities, transcript, shares)
    }
}

/// Driver for super wallet user keys on `oic-crypto-provider-cggmp24-secp256k1`
/// (threshold ECDSA for EVM, Bitcoin P2WPKH and Cosmos; not audited, never use with
/// real funds).
///
/// Use it through [`driver_for`], which picks it for a secp256k1 user key
/// descriptor built by `oic_crypto_provider::user_key_descriptor` on the
/// `cggmp24-secp256k1` backend. [`BackendDriver::check_participants`]
/// requires the key's own user party `sw-user:<root>`, no other user's
/// party, and exactly `threshold` distinct validators of the network key
/// (cggmp24 signs with exactly `t` validators plus the user), so a job
/// without the user side is refused before anything is reserved. Messages
/// are routed like [`Cggmp24Secp256k1Driver`]'s, checked to name the network
/// key and protocol `cggmp24-secp256k1-user/1`; the user's messages travel
/// through the coordinator like every other party's. It adds no message of
/// its own and has no coordinator-side attribution: the aggregating party
/// still names a bad partial signature (`MisbehavingParticipant`).
///
/// Verify: `cargo test --locked -p oic-service-coordinator --test user_share_ecdsa`
#[derive(Clone, Copy, Debug, Default)]
pub struct Cggmp24Secp256k1UserDriver;

impl Cggmp24Secp256k1UserDriver {
    /// The network key a user key's protocol messages name.
    fn network_key(key: &KeyDescriptor) -> OicResult<KeyId> {
        user_key_network(key).ok_or_else(|| OicError::unsupported("the cggmp24 user driver needs a super wallet user key"))
    }

    fn route(ctx: &SessionContext<'_>, from: &ParticipantId, messages: &[PeerMessage]) -> OicResult<Vec<Delivery>> {
        route_cggmp24(ctx, &Self::network_key(ctx.key)?, cggmp24_backend::user_share::USER_PROTOCOL_VERSION, from, messages)
    }
}

impl BackendDriver for Cggmp24Secp256k1UserDriver {
    fn backend_id(&self) -> &'static str {
        cggmp24_backend::BACKEND_ID
    }

    fn check_participants(&self, key: &KeyDescriptor, participants: &[ParticipantId]) -> OicResult<()> {
        if key.backend_id != self.backend_id() || !cggmp24_backend::SCHEMES.contains(&key.scheme) {
            return Err(OicError::unsupported("cggmp24 user driver requires a secp256k1 prehashed ECDSA key of the cggmp24-secp256k1 backend"));
        }
        Self::network_key(key)?;
        let user = user_participant_id(&UserKeyId::parse(&key.key_id)?.root_id);
        if !participants.contains(&user) {
            return Err(OicError::scope(format!("a user-share key signs only with its user party {user}; the participant set lacks it")));
        }
        if let Some(other) = participants.iter().find(|p| is_user_participant(p) && **p != user) {
            return Err(OicError::scope(format!("{other} is another user's party")));
        }
        let validators: Vec<ParticipantId> = participants.iter().filter(|p| **p != user).cloned().collect();
        distinct_members(key, &validators)?;
        if validators.len() + 1 != participants.len() {
            return Err(OicError::invalid_request("participant set contains duplicates"));
        }
        if validators.len() != usize::from(key.threshold) {
            return Err(OicError::invalid_request(format!("cggmp24 signs with exactly {} validators plus the user, got {}", key.threshold, validators.len())));
        }
        Ok(())
    }

    fn relay_round1(&self, ctx: &SessionContext<'_>, round1: &Round1) -> OicResult<Vec<Delivery>> {
        if round1.len() != ctx.participants.len() || ctx.participants.iter().any(|p| !round1.contains_key(p)) {
            return Err(OicError::invalid_request("round-1 output must come from exactly the session participants"));
        }
        let mut out = Vec::new();
        for p in ctx.participants {
            out.extend(Self::route(ctx, p, &round1[p])?);
        }
        Ok(out)
    }

    fn round2(&self, _ctx: &SessionContext<'_>, _round1: &Round1) -> OicResult<Vec<Delivery>> {
        Ok(Vec::new())
    }

    fn relay_reply(&self, ctx: &SessionContext<'_>, from: &ParticipantId, messages: Vec<PeerMessage>) -> OicResult<Vec<Delivery>> {
        Self::route(ctx, from, &messages)
    }
}

/// The driver for a key, chosen by its signature scheme and backend:
/// a super wallet user key (`Ed25519Pure` on `frost-ed25519` or
/// `SchnorrBip340` on `frost-secp256k1-tr`) → [`FrostUserDriver`]; a super
/// wallet user key of an ECDSA secp256k1 scheme on `cggmp24-secp256k1` →
/// [`Cggmp24Secp256k1UserDriver`]; `Ed25519Pure` on `frost-ed25519` or
/// `SchnorrBip340` on `frost-secp256k1-tr` → [`FrostDriver`];
/// any scheme in `oic_crypto_provider_cggmp24_secp256k1::SCHEMES` (EVM,
/// Bitcoin P2WPKH, Cosmos) on `cggmp24-secp256k1` → [`Cggmp24Secp256k1Driver`];
/// `Ed25519Pure` or a scheme in `oic_crypto_provider_dev::SECP256K1_SCHEMES`
/// (EVM, Bitcoin P2WPKH) on `dev-single-key` → [`DevSingleKeyDriver`]. Anything else is `UnsupportedCapability`.
pub fn driver_for(key: &KeyDescriptor) -> OicResult<Arc<dyn BackendDriver>> {
    if user_key_network(key).is_some() {
        return match (key.scheme, key.backend_id.as_str()) {
            (SchemeId::Ed25519Pure, frost_ed25519::BACKEND_ID) => Ok(Arc::new(FrostUserDriver { suite: FrostSuite::Ed25519 })),
            (SchemeId::SchnorrBip340, frost_taproot::suite::BACKEND_ID) => Ok(Arc::new(FrostUserDriver { suite: FrostSuite::Taproot })),
            (scheme, cggmp24_backend::BACKEND_ID) if cggmp24_backend::SCHEMES.contains(&scheme) => Ok(Arc::new(Cggmp24Secp256k1UserDriver)),
            (scheme, backend) => Err(OicError::unsupported(format!("no coordinator driver for user keys of scheme {scheme:?} on backend `{backend}`"))),
        };
    }
    match (key.scheme, key.backend_id.as_str()) {
        (SchemeId::Ed25519Pure, frost_ed25519::BACKEND_ID) => Ok(Arc::new(FrostDriver { suite: FrostSuite::Ed25519 })),
        (SchemeId::SchnorrBip340, frost_taproot::suite::BACKEND_ID) => Ok(Arc::new(FrostDriver { suite: FrostSuite::Taproot })),
        (scheme, cggmp24_backend::BACKEND_ID) if cggmp24_backend::SCHEMES.contains(&scheme) => Ok(Arc::new(Cggmp24Secp256k1Driver)),
        (scheme, oic_crypto_provider_dev::BACKEND_ID) if scheme == SchemeId::Ed25519Pure || oic_crypto_provider_dev::SECP256K1_SCHEMES.contains(&scheme) => Ok(Arc::new(DevSingleKeyDriver)),
        (scheme, backend) => Err(OicError::unsupported(format!("no coordinator driver for scheme {scheme:?} on backend `{backend}`"))),
    }
}
