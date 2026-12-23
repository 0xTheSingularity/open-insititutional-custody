//! Validator-only executor signing (uvm O01, 0xTheSingularity/uvm#2131).
//! Not audited; never use with real funds.
//!
//! After one user signature on an order, a quorum of validators signs the
//! order's three actions with three dedicated threshold keys and no user
//! party:
//!
//! * [`ExecutorRole::Invocation`] signs the 120-byte SIDCAP proof-of-possession
//!   preimage (FROST Ed25519);
//! * [`ExecutorRole::EvmExecution`] signs the EVM transaction digest
//!   (cggmp24 ECDSA);
//! * [`ExecutorRole::SolanaExecution`] signs the Solana message (FROST Ed25519).
//!
//! The pieces:
//!
//! * [`ExecutorAuthorities`] holds the approved [`ExecutorBinding`] of each
//!   role: key id, epoch, public key, roster, threshold, wallet and wallet
//!   revision, and the approved mandate. Construction refuses
//!   a key shared between roles or with a C6, consensus or recovery key
//!   ([`ProtectedKey`]), a key allowed on more than one network, and a
//!   roster below [`AuthorityPolicy`].
//! * [`SignedOrder`] is the user's one signature and the desk ticket it
//!   binds. It names the mandate, the UIH root (the ticket's order id,
//!   D97), the wallet revision, each role's binding digest and each
//!   action's payload digest. [`Eip712OrderVerifier`] checks its EIP-712
//!   signature (D81); F01.02 pins the final typed data.
//! * [`ExecutorValidator`] is one validator. At open it checks membership,
//!   its own enrollment, the order and the grant. For an execution role its
//!   own adapter for the binding's network ([`Adapters`]) derives the
//!   payload and the native nonce slot from the candidate's bytes
//!   ([`NativeCandidate`]); the order must declare that slot. It claims the slot, then starts the backend's plain threshold
//!   session ([`CryptoProvider::start_signing_session`]). Before every
//!   later message it checks the sender (the coordinator only on a FROST
//!   session), the recipient, session, key epoch and grant again.
//! * [`ExecutorCoordinator`] drives one session over [`ExecutorLink`]s: the
//!   same checks first, so a refused order claims nothing, then routing,
//!   aggregation and verification under the binding's public key. It has
//!   no user, client or recovery interface.
//!
//! Decided defaults (uvm release-0 board): the order is EIP-712 (D81,
//! [`eip712`]), the committee is three of four per role (D83,
//! [`AuthorityPolicy::REHEARSAL`]; the key ceremony sets the real roster),
//! and a grant refuses at its expiry height (D92).
//!
//! Verify: `cargo test --locked -p oic-cosign --test o01_disconnected`
//! (and the other `o01_*` tests).

use oic_adapter_api::{AuthorizationTarget, ChainAdapter, VerifyContext};
use oic_canonical_encoding::{canonical_bytes, domain_hash};
use oic_crypto_provider::*;
use oic_domain_types::*;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::sync::Mutex;

/// Sender id of the messages the coordinator itself sends (FROST round 2).
pub const COORDINATOR: &str = "oic-executor-coordinator";

/// Length of uvm's SIDCAP proof-of-possession preimage.
pub const POP_PREIMAGE_LEN: usize = 120;

/// The message the invocation role signs, laid out as uvm's
/// `runtime/src/cap/pop.rs` `pop_preimage`: `cap_id(32) ‖ action_hash(32) ‖
/// slot(8, little-endian) ‖ chain_nonce(16) ‖ authenticated_principal(32)`.
pub fn pop_preimage(cap_id: &[u8; 32], action_hash: &[u8; 32], slot: u64, chain_nonce: &[u8; 16], principal: &[u8; 32]) -> [u8; POP_PREIMAGE_LEN] {
    let mut msg = [0u8; POP_PREIMAGE_LEN];
    msg[..32].copy_from_slice(cap_id);
    msg[32..64].copy_from_slice(action_hash);
    msg[64..72].copy_from_slice(&slot.to_le_bytes());
    msg[72..88].copy_from_slice(chain_nonce);
    msg[88..].copy_from_slice(principal);
    msg
}

/// One of the three signing authorities.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutorRole {
    /// SIDCAP invocation proof under the enrolled leaf.
    Invocation,
    /// EVM transaction execution key.
    EvmExecution,
    /// Solana transaction execution key.
    SolanaExecution,
}

impl ExecutorRole {
    pub const ALL: [ExecutorRole; 3] = [ExecutorRole::Invocation, ExecutorRole::EvmExecution, ExecutorRole::SolanaExecution];

    /// The one scheme the role's key signs with.
    pub fn scheme(self) -> SchemeId {
        match self {
            ExecutorRole::Invocation | ExecutorRole::SolanaExecution => SchemeId::Ed25519Pure,
            ExecutorRole::EvmExecution => SchemeId::EcdsaSecp256k1Keccak256Prehashed,
        }
    }

    /// Whether the role's actions spend a native nonce slot.
    pub fn spends_native_nonce(self) -> bool {
        self != ExecutorRole::Invocation
    }

    /// Whether the role's protocol has a coordinator step ([`FrostRelay`]).
    /// Only then may a message come from [`COORDINATOR`]; cggmp24 has none.
    pub fn has_relay(self) -> bool {
        self.scheme() == SchemeId::Ed25519Pure
    }
}

/// The approved binding of one executor authority.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutorBinding {
    pub role: ExecutorRole,
    /// Key id, epoch, public key, roster, threshold and its one network.
    pub key: KeyDescriptor,
    /// The wallet the executor acts for.
    pub wallet: RootId,
    /// The wallet revision the enrollment approved.
    pub wallet_revision: u64,
}

impl ExecutorBinding {
    /// SHA-256 of the public key's scheme tag and bytes.
    pub fn key_fingerprint(&self) -> Hash32 {
        key_fingerprint(&self.key.public_key)
    }

    /// Digest of the role, key id, epoch, sorted roster and threshold.
    pub fn membership_digest(&self) -> OicResult<Hash32> {
        let roster: BTreeSet<&ParticipantId> = self.key.participants.iter().collect();
        domain_hash("oic-cosign/executor-membership/v1", &(self.role, &self.key.key_id, self.key.key_epoch, roster, self.key.threshold))
    }

    /// Digest of the whole binding; an order names it.
    pub fn digest(&self) -> OicResult<Hash32> {
        domain_hash("oic-cosign/executor-binding/v1", self)
    }
}

/// SHA-256 of a public key's canonical encoding (scheme and bytes).
pub fn key_fingerprint(public_key: &PublicKey) -> Hash32 {
    let bytes = canonical_bytes(public_key).unwrap_or_else(|_| public_key.bytes.as_slice().to_vec());
    oic_canonical_encoding::sha256(&bytes)
}

/// Why a key is protected from executor use.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum KeyUse {
    Executor(ExecutorRole),
    /// A registered C6 (user ownership) key.
    C6,
    /// A validator consensus key.
    Consensus,
    /// A recovery key.
    Recovery,
}

/// A key no executor may reuse, by id and public key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProtectedKey {
    pub key_use: KeyUse,
    pub key_id: KeyId,
    pub public_key: PublicKey,
}

/// Roster bounds the bindings must meet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuthorityPolicy {
    pub min_members: usize,
    pub min_threshold: u16,
}

impl AuthorityPolicy {
    /// Three of four validators per role, the default D83 approved. The key
    /// ceremony sets the real members (A01/K01, uvm#2197, #2218).
    pub const REHEARSAL: AuthorityPolicy = AuthorityPolicy { min_members: 4, min_threshold: 3 };
}

/// Why [`ExecutorAuthorities::new`] refused the bindings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuthorityRefusal {
    MissingRole(ExecutorRole),
    DuplicateRole(ExecutorRole),
    /// The key's scheme is not the role's.
    WrongScheme(ExecutorRole),
    /// The role's key id or public key is also used as `other`.
    SharedKey {
        role: ExecutorRole,
        other: KeyUse,
    },
    /// The key may sign on more or fewer than one network.
    BlanketNetwork(ExecutorRole),
    /// Duplicate members, or a roster or threshold outside the policy.
    Roster(ExecutorRole),
    /// The bindings disagree on the wallet or its revision.
    Wallet(ExecutorRole),
    Encoding(OicError),
}

/// The approved bindings of the three roles and the approved mandate.
#[derive(Clone, Debug)]
pub struct ExecutorAuthorities {
    /// Digest of the approved mandate a transfer order must name. A K02
    /// order names its own executed mandate instead (D97, D119).
    pub mandate: Hash32,
    bindings: BTreeMap<ExecutorRole, (ExecutorBinding, Hash32)>,
}

impl ExecutorAuthorities {
    /// Check and hold one binding per role. Refuses before any session can
    /// use them; see [`AuthorityRefusal`].
    pub fn new(mandate: Hash32, bindings: Vec<ExecutorBinding>, protected: &[ProtectedKey], policy: AuthorityPolicy) -> Result<Self, AuthorityRefusal> {
        let mut by_role = BTreeMap::new();
        for b in bindings {
            let role = b.role;
            if b.key.scheme != role.scheme() || b.key.public_key.scheme != role.scheme() {
                return Err(AuthorityRefusal::WrongScheme(role));
            }
            if b.key.networks.len() != 1 {
                return Err(AuthorityRefusal::BlanketNetwork(role));
            }
            let members: BTreeSet<&ParticipantId> = b.key.participants.iter().collect();
            let t = b.key.threshold;
            if members.len() != b.key.participants.len() || members.len() < policy.min_members || t < policy.min_threshold.max(2) || usize::from(t) > members.len() {
                return Err(AuthorityRefusal::Roster(role));
            }
            let digest = b.digest().map_err(AuthorityRefusal::Encoding)?;
            if by_role.insert(role, (b, digest)).is_some() {
                return Err(AuthorityRefusal::DuplicateRole(role));
            }
        }
        if let Some(missing) = ExecutorRole::ALL.into_iter().find(|r| !by_role.contains_key(r)) {
            return Err(AuthorityRefusal::MissingRole(missing));
        }
        for role in ExecutorRole::ALL {
            let (b, _) = &by_role[&role];
            let (first, _) = &by_role[&ExecutorRole::Invocation];
            if b.wallet != first.wallet || b.wallet_revision != first.wallet_revision {
                return Err(AuthorityRefusal::Wallet(role));
            }
            let same = |id: &KeyId, pk: &PublicKey| *id == b.key.key_id || pk.bytes == b.key.public_key.bytes;
            if let Some(other) = ExecutorRole::ALL.iter().find(|o| **o != role && same(&by_role[*o].0.key.key_id, &by_role[*o].0.key.public_key)) {
                return Err(AuthorityRefusal::SharedKey { role, other: KeyUse::Executor(*other) });
            }
            if let Some(p) = protected.iter().find(|p| same(&p.key_id, &p.public_key)) {
                return Err(AuthorityRefusal::SharedKey { role, other: p.key_use });
            }
        }
        Ok(ExecutorAuthorities { mandate, bindings: by_role })
    }

    pub fn binding(&self, role: ExecutorRole) -> &ExecutorBinding {
        &self.bindings[&role].0
    }

    /// [`ExecutorBinding::digest`] of the role's binding.
    pub fn digest(&self, role: ExecutorRole) -> Hash32 {
        self.bindings[&role].1
    }
}

/// One action the order approves for one role.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrderAction {
    pub role: ExecutorRole,
    /// [`ExecutorBinding::digest`] of the executor that must sign.
    pub executor: Hash32,
    /// [`payload_digest`] of the exact payload to sign.
    pub payload_digest: Hash32,
    /// The native replay slot the action spends; `None` for invocation.
    /// Validators claim the slot the adapter derives from the candidate's
    /// bytes and refuse an order that declares another.
    pub nonce_slot: Option<NativeNonceSlot>,
}

/// What the user signs once. Synthetic until F01 freezes its vectors.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutorOrder {
    /// The operation every action belongs to; nonce claims bind to it.
    pub operation: OperationFamilyId,
    pub wallet: RootId,
    pub wallet_revision: u64,
    /// Digest of the mandate the order is under.
    pub mandate: Hash32,
    /// Root of the user's intent hierarchy (UIH). The order is the root,
    /// so this is the desk ticket's order id ([`OrderTicket::order_id`],
    /// D97).
    pub uih_root: Hash32,
    /// The grant that lets validators act; checked at open and every round.
    pub grant_id: String,
    /// ETO height at which the actions expire, apart from the grant's expiry.
    pub action_expiry_height: u64,
    pub actions: Vec<OrderAction>,
}

impl ExecutorOrder {
    /// The EIP-712 encoding the owner signs (D81):
    /// `0x19 0x01 ‖ domainSeparator ‖ hashStruct(order)`, 66 bytes. Its
    /// Keccak-256 is [`Self::digest`]; see [`eip712`] for the types.
    pub fn signing_bytes(&self) -> OicResult<Vec<u8>> {
        let mut out = b"\x19\x01".to_vec();
        out.extend_from_slice(&eip712::domain_separator());
        out.extend_from_slice(&eip712::hash_order(self)?);
        Ok(out)
    }

    /// The EIP-712 digest the owner's signature recovers from.
    pub fn digest(&self) -> OicResult<Hash32> {
        Ok(Hash32(eip712::keccak(&[&self.signing_bytes()?])))
    }
}

/// EIP-712 typed data of an [`ExecutorOrder`] (D81, provisional until
/// F01.02, uvm#2268, pins the order). The domain has no chain id, like the
/// Solana order account's, because one order spans every chain.
pub mod eip712 {
    use super::{ExecutorOrder, ExecutorRole, OrderAction};
    use oic_crypto_provider::NativeNonceSlot;
    use oic_domain_types::OicResult;
    use sha3::{Digest, Keccak256};

    pub const DOMAIN_TYPE: &str = "EIP712Domain(string name,string version)";
    pub const DOMAIN_NAME: &str = "UVM Executor Order";
    pub const DOMAIN_VERSION: &str = "0-provisional";
    pub const ACTION_TYPE: &str = "ExecutorAction(uint8 role,bytes32 executor,bytes32 payloadDigest,bytes32 nonceSlot)";
    /// The primary type followed by the type it references, as EIP-712 requires.
    pub const ORDER_TYPE: &str = "ExecutorOrder(string operation,bytes32 wallet,uint64 walletRevision,bytes32 mandate,bytes32 uihRoot,\
string grantId,uint64 actionExpiryHeight,ExecutorAction[] actions)\
ExecutorAction(uint8 role,bytes32 executor,bytes32 payloadDigest,bytes32 nonceSlot)";
    /// An action's `nonceSlot` is this struct's hash, or zero without a slot.
    pub const NONCE_SLOT_TYPE: &str = "NonceSlot(string network,string account,uint64 nonce)";

    pub fn keccak(parts: &[&[u8]]) -> [u8; 32] {
        let mut h = Keccak256::new();
        parts.iter().for_each(|p| h.update(p));
        h.finalize().into()
    }

    fn uint(v: u64) -> [u8; 32] {
        let mut w = [0u8; 32];
        w[24..].copy_from_slice(&v.to_be_bytes());
        w
    }

    pub fn domain_separator() -> [u8; 32] {
        keccak(&[&keccak(&[DOMAIN_TYPE.as_bytes()]), &keccak(&[DOMAIN_NAME.as_bytes()]), &keccak(&[DOMAIN_VERSION.as_bytes()])])
    }

    pub fn role_code(role: ExecutorRole) -> u8 {
        match role {
            ExecutorRole::Invocation => 0,
            ExecutorRole::EvmExecution => 1,
            ExecutorRole::SolanaExecution => 2,
        }
    }

    pub fn hash_nonce_slot(slot: Option<&NativeNonceSlot>) -> [u8; 32] {
        slot.map_or([0; 32], |s| keccak(&[&keccak(&[NONCE_SLOT_TYPE.as_bytes()]), &keccak(&[s.network.as_str().as_bytes()]), &keccak(&[s.account.as_bytes()]), &uint(s.nonce)]))
    }

    pub fn hash_action(a: &OrderAction) -> [u8; 32] {
        keccak(&[&keccak(&[ACTION_TYPE.as_bytes()]), &uint(role_code(a.role).into()), &a.executor.0, &a.payload_digest.0, &hash_nonce_slot(a.nonce_slot.as_ref())])
    }

    pub fn hash_order(o: &ExecutorOrder) -> OicResult<[u8; 32]> {
        let actions: Vec<[u8; 32]> = o.actions.iter().map(hash_action).collect();
        let actions = keccak(&actions.iter().map(|a| &a[..]).collect::<Vec<_>>());
        Ok(keccak(&[
            &keccak(&[ORDER_TYPE.as_bytes()]),
            &keccak(&[o.operation.as_str().as_bytes()]),
            &o.wallet.0 .0,
            &uint(o.wallet_revision),
            &o.mandate.0,
            &o.uih_root.0,
            &keccak(&[o.grant_id.as_bytes()]),
            &uint(o.action_expiry_height),
            &actions,
        ]))
    }
}

/// Half the secp256k1 group order; a larger `s` is the malleable twin.
const SECP256K1_HALF_ORDER: [u8; 32] = [
    0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x5d, 0x57, 0x6e, 0x73, 0x57, 0xa4, 0x50, 0x1d, 0xdf, 0xe9, 0x2f, 0x46, 0x68,
    0x1b, 0x20, 0xa0,
];

/// The default [`OrderVerifier`] (D81): an EIP-712 signature `r ‖ s ‖ v`
/// (65 bytes, `v` 27 or 28, low `s`) over [`ExecutorOrder::signing_bytes`]
/// that recovers the enrolled owner's Ethereum address.
pub struct Eip712OrderVerifier {
    pub owner: [u8; 20],
}

impl Eip712OrderVerifier {
    /// The Ethereum address of `signature` over `message`, refusing malleable
    /// or malformed signatures.
    pub fn recover(message: &[u8], signature: &SignatureBytes) -> OicResult<[u8; 20]> {
        let bad = |d: &str| OicError::invalid_signature(format!("order signature: {d}"));
        let b = signature.bytes.as_slice();
        if signature.scheme != SchemeId::EcdsaSecp256k1Keccak256Prehashed || b.len() != 65 {
            return Err(bad("not a 65-byte secp256k1 signature"));
        }
        let recid = match b[64] {
            27 => 0,
            28 => 1,
            _ => return Err(bad("v is not 27 or 28")),
        };
        if b[32..64] > SECP256K1_HALF_ORDER[..] {
            return Err(bad("high s"));
        }
        let sig = k256::ecdsa::Signature::from_slice(&b[..64]).map_err(|_| bad("malformed r or s"))?;
        let recid = k256::ecdsa::RecoveryId::from_byte(recid).ok_or_else(|| bad("recovery id"))?;
        let digest = eip712::keccak(&[message]);
        let key = k256::ecdsa::VerifyingKey::recover_from_prehash(&digest, &sig, recid).map_err(|_| bad("no key recovers"))?;
        let point = key.to_encoded_point(false);
        let mut address = [0u8; 20];
        address.copy_from_slice(&eip712::keccak(&[&point.as_bytes()[1..]])[12..]);
        Ok(address)
    }
}

impl OrderVerifier for Eip712OrderVerifier {
    fn verify(&self, message: &[u8], signature: &SignatureBytes) -> OicResult<()> {
        if Self::recover(message, signature)? != self.owner {
            return Err(OicError::invalid_signature("order signature: not the enrolled owner"));
        }
        Ok(())
    }
}

/// The digest an [`OrderAction`] names: scheme, key id, context and bytes.
pub fn payload_digest(payload: &NativeSigningPayload) -> OicResult<Hash32> {
    domain_hash("oic-cosign/executor-payload/v1", payload)
}

/// The desk ticket an order belongs to: the desk and its client order key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrderTicket {
    pub desk: String,
    pub client_order_id: String,
}

impl OrderTicket {
    /// The ticket's order id, as the desk and the gateway's ticket binding
    /// derive it: `SHA-256("gateway-private-ticket-v1\0" ‖ u32le(len) ‖ desk ‖
    /// u32le(len) ‖ client_order_id)`. The order names it as its UIH root
    /// (D97); it cannot name the order digest, which hashes the order.
    pub fn order_id(&self) -> Hash32 {
        let mut b = b"gateway-private-ticket-v1\0".to_vec();
        for part in [&self.desk, &self.client_order_id] {
            b.extend_from_slice(&(part.len() as u32).to_le_bytes());
            b.extend_from_slice(part.as_bytes());
        }
        oic_canonical_encoding::sha256(&b)
    }
}

/// An order, the user's one signature over [`ExecutorOrder::signing_bytes`],
/// and the ticket whose order id the order's UIH root must be.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedOrder {
    pub order: ExecutorOrder,
    pub signature: SignatureBytes,
    pub ticket: OrderTicket,
}

/// Checks the user's order signature under the enrolled holder key.
pub trait OrderVerifier: Send + Sync {
    fn verify(&self, message: &[u8], signature: &SignatureBytes) -> OicResult<()>;
}

/// What a grant source reports at one head height.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GrantObservation {
    pub revoked: bool,
    pub expiry_height: u64,
    /// The ETO head height the observation was read at.
    pub head: u64,
}

/// A party's own view of grant status. Never answer from a requester.
pub trait GrantSource: Send + Sync {
    fn observe(&self, grant_id: &str) -> OicResult<GrantObservation>;
}

/// Remembers the highest head, any revocation and the lowest expiry seen
/// per grant, so an older observation never reactivates a grant.
#[derive(Default)]
struct GrantGuard(Mutex<BTreeMap<String, GrantObservation>>);

impl GrantGuard {
    fn check(&self, source: &dyn GrantSource, grant_id: &str, action_expiry: u64) -> Result<(), ExecutorAbort> {
        let seen = source.observe(grant_id).map_err(ExecutorAbort::GrantSource)?;
        let mut all = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let g = all.entry(grant_id.to_string()).or_insert(seen);
        g.revoked |= seen.revoked;
        g.head = g.head.max(seen.head);
        g.expiry_height = g.expiry_height.min(seen.expiry_height);
        let g = *g;
        drop(all);
        // D92: a grant expiring at 200 authorizes at 199 and refuses at 200,
        // like [`crate::CosignExpectation::expiry_height`]. Order deadlines
        // (D61, D64) are inclusive; this rule differs on purpose.
        let expired = |expiry: u64| g.head >= expiry;
        if g.revoked {
            Err(ExecutorAbort::GrantRevoked)
        } else if expired(g.expiry_height) {
            Err(ExecutorAbort::GrantExpired { expiry_height: g.expiry_height, head: g.head })
        } else if g.head >= action_expiry {
            Err(ExecutorAbort::ActionExpired { expiry_height: action_expiry, head: g.head })
        } else {
            Ok(())
        }
    }
}

/// A field of the order that does not match the approved enrollment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OrderField {
    Wallet,
    WalletRevision,
    Mandate,
    /// The order's UIH root is not its ticket's order id (D97).
    UihRoot,
    /// The order names another binding (an older epoch or roster).
    Executor(ExecutorRole),
    /// The order has no single action for the role, or another payload.
    Action(ExecutorRole),
    /// The declared slot is not the one the candidate spends, or names
    /// another network.
    NonceSlot(ExecutorRole),
}

/// Why an executor session stopped. Variants before
/// [`ExecutorAbort::SlotClaimed`] are decided before any ledger write when
/// they come from open or the coordinator's pre-flight ([`Self::before_claim`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExecutorAbort {
    /// The order's signature does not verify.
    OrderSignature(OicError),
    OrderDiffers(OrderField),
    /// Fewer distinct members than the threshold.
    BelowThreshold {
        distinct: usize,
        threshold: u16,
    },
    DuplicateMember(ParticipantId),
    NotMember(ParticipantId),
    /// The participant's share was enrolled under another binding.
    StaleParticipant(ParticipantId),
    /// A message under another key or key epoch than the session's.
    WrongEpoch {
        from: ParticipantId,
        key_epoch: Epoch,
        expected: Epoch,
    },
    GrantRevoked,
    GrantExpired {
        expiry_height: u64,
        head: u64,
    },
    ActionExpired {
        expiry_height: u64,
        head: u64,
    },
    GrantSource(OicError),
    /// The adapter refused the candidate, or a role that spends a native
    /// nonce came without one.
    Candidate(OicError),
    /// The executed-mandate check refused a K02 call (D119).
    Mandate(crate::mandate::MandateRefusal),
    /// The ledger already binds the slot or operation elsewhere.
    SlotClaimed(OicError),
    Ledger(OicError),
    /// A message names another session.
    SessionMismatch {
        expected: SigningSessionId,
        got: SigningSessionId,
    },
    /// A message from or to a party outside the session.
    UnexpectedParticipant(ParticipantId),
    /// A party's backend refused, failed or is unreachable.
    Provider {
        participant: ParticipantId,
        error: OicError,
    },
    /// A party's backend aborted; its one-time state is spent.
    Aborted {
        participant: ParticipantId,
        reason: String,
    },
    /// The session ended without every party's share.
    Stalled,
    /// Aggregation failed or the aggregate does not verify.
    InvalidAggregate(OicError),
}

impl ExecutorAbort {
    /// Whether the refusal precedes every ledger write of the attempt.
    pub fn before_claim(&self) -> bool {
        !matches!(
            self,
            ExecutorAbort::SlotClaimed(_)
                | ExecutorAbort::Ledger(_)
                | ExecutorAbort::SessionMismatch { .. }
                | ExecutorAbort::UnexpectedParticipant(_)
                | ExecutorAbort::Provider { .. }
                | ExecutorAbort::Aborted { .. }
                | ExecutorAbort::Stalled
                | ExecutorAbort::InvalidAggregate(_)
                | ExecutorAbort::WrongEpoch { .. }
        )
    }
}

impl fmt::Display for ExecutorAbort {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for ExecutorAbort {}

/// Distinct roster members at or above the threshold.
fn check_members(binding: &ExecutorBinding, participants: &[ParticipantId]) -> Result<(), ExecutorAbort> {
    let mut distinct = BTreeSet::new();
    for p in participants {
        if !binding.key.participants.contains(p) {
            return Err(ExecutorAbort::NotMember(p.clone()));
        }
        if !distinct.insert(p) {
            return Err(ExecutorAbort::DuplicateMember(p.clone()));
        }
    }
    if distinct.len() < usize::from(binding.key.threshold) {
        return Err(ExecutorAbort::BelowThreshold { distinct: distinct.len(), threshold: binding.key.threshold });
    }
    Ok(())
}

/// Each party's own chain adapters, by network. A validator and the
/// coordinator each hold theirs and never take one from a request.
pub type Adapters<'a> = BTreeMap<NetworkId, &'a dyn ChainAdapter>;

/// The native transaction an execution role signs. The validator derives
/// the payload and the native nonce slot from its bytes with its own
/// adapter ([`Adapters`]) and never takes either, or the adapter, from the
/// order or the requester.
#[derive(Clone)]
pub struct NativeCandidate<'a> {
    pub candidate: &'a Candidate,
    /// What the adapter checks the candidate against.
    pub target: AuthorizationTarget<'a>,
    pub ctx: VerifyContext<'a>,
    /// For an EVM K02 `OrderAccount` call: what the executed-mandate check
    /// needs ([`crate::mandate`], D119). The action's `payloadDigest` is
    /// then the mandate's digest (D100) and the order's mandate is that
    /// digest rather than [`ExecutorAuthorities::mandate`], and `target`
    /// is not read. `None` keeps the transfer checks. A deposit is refused:
    /// O01 has no reservation to pin the profile that says whether the Base
    /// account admits the L1 account (D76).
    pub k02: Option<&'a crate::mandate::K02Inputs>,
}

impl fmt::Debug for NativeCandidate<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NativeCandidate").field("candidate", &self.candidate.candidate_id).field("key", &self.ctx.key.key_id).finish_non_exhaustive()
    }
}

/// The one payload for the role's key and the slot that this party's own
/// adapter for the binding's network derives from `native`; the payload
/// must be `payload`. A K02 call goes through the executed-mandate check
/// instead ([`crate::mandate::check_mandate`]), which also checks the
/// order's mandate, its one EVM action and that action's slot. Writes
/// nothing.
fn derive_native(binding: &ExecutorBinding, adapters: &Adapters<'_>, payload: &NativeSigningPayload, native: &NativeCandidate<'_>, order: &ExecutorOrder) -> Result<NativeNonceSlot, ExecutorAbort> {
    let role = binding.role;
    let network = binding.key.networks.first().ok_or(ExecutorAbort::OrderDiffers(OrderField::NonceSlot(role)))?;
    if native.ctx.key.key_id != binding.key.key_id || native.ctx.key.public_key != binding.key.public_key || native.ctx.profile.network_id != *network {
        return Err(ExecutorAbort::OrderDiffers(OrderField::Action(role)));
    }
    if let Some(inputs) = native.k02 {
        if let crate::mandate::K02Call::Deposit(_) = &inputs.call {
            return Err(ExecutorAbort::Candidate(OicError::unsupported("O01 has no reservation to pin a K02 deposit's profile")));
        }
        let view = crate::mandate::OrderView {
            digest: order.digest().map_err(ExecutorAbort::OrderSignature)?,
            mandate: &order.mandate,
            grant_id: &order.grant_id,
            evm_actions: order.actions.iter().filter(|a| a.role == ExecutorRole::EvmExecution).map(|a| crate::mandate::OrderAction { payload_digest: &a.payload_digest, nonce_slot: a.nonce_slot.as_ref() }).collect(),
        };
        let checked = crate::mandate::check_mandate(native.candidate, &native.ctx, crate::mandate::ExecutedMandate::EvmK02(inputs), &view).map_err(ExecutorAbort::Mandate)?;
        if checked.payload != *payload {
            return Err(ExecutorAbort::OrderDiffers(OrderField::Action(role)));
        }
        return Ok(checked.nonce_slot);
    }
    let adapter = adapters.get(network).ok_or_else(|| ExecutorAbort::Candidate(OicError::unsupported(format!("this party has no adapter for {network}"))))?;
    let verified = adapter.verify_candidate(native.candidate, &native.target, &native.ctx).map_err(ExecutorAbort::Candidate)?;
    match verified.signing_payloads.iter().filter(|p| p.required_key_id == binding.key.key_id).collect::<Vec<_>>().as_slice() {
        [one] if *one == payload => {}
        _ => return Err(ExecutorAbort::OrderDiffers(OrderField::Action(role))),
    }
    NativeNonceSlot::from_resources(&verified.claims.resources).map_err(ExecutorAbort::Candidate)
}

/// Check the signed order against the approved enrollment and `payload`;
/// returns the role's action. A role that spends a native nonce needs its
/// `native` candidate: the adapter derives the payload and the slot from
/// its bytes, and the order must declare that exact slot. Writes nothing.
pub fn check_order(
    authorities: &ExecutorAuthorities,
    verifier: &dyn OrderVerifier,
    signed: &SignedOrder,
    role: ExecutorRole,
    payload: &NativeSigningPayload,
    adapters: &Adapters<'_>,
    native: Option<&NativeCandidate<'_>>,
) -> Result<OrderAction, ExecutorAbort> {
    let o = &signed.order;
    let bytes = o.signing_bytes().map_err(ExecutorAbort::OrderSignature)?;
    verifier.verify(&bytes, &signed.signature).map_err(ExecutorAbort::OrderSignature)?;
    let binding = authorities.binding(role);
    if o.wallet != binding.wallet {
        return Err(ExecutorAbort::OrderDiffers(OrderField::Wallet));
    }
    if o.wallet_revision != binding.wallet_revision {
        return Err(ExecutorAbort::OrderDiffers(OrderField::WalletRevision));
    }
    // D97, D119: a K02 order names its own executed mandate, which
    // `derive_native` checks; any other order names the approved one.
    let k02 = native.is_some_and(|n| n.k02.is_some());
    if k02 && role != ExecutorRole::EvmExecution {
        return Err(ExecutorAbort::OrderDiffers(OrderField::Action(role)));
    }
    if !k02 && o.mandate != authorities.mandate {
        return Err(ExecutorAbort::OrderDiffers(OrderField::Mandate));
    }
    // D97: per order, the UIH root is the ticket's order id.
    if o.uih_root != signed.ticket.order_id() {
        return Err(ExecutorAbort::OrderDiffers(OrderField::UihRoot));
    }
    let action = match o.actions.iter().filter(|a| a.role == role).collect::<Vec<_>>().as_slice() {
        [one] => (*one).clone(),
        _ => return Err(ExecutorAbort::OrderDiffers(OrderField::Action(role))),
    };
    if action.executor != authorities.digest(role) {
        return Err(ExecutorAbort::OrderDiffers(OrderField::Executor(role)));
    }
    // D100: a K02 action names the mandate digest, checked in `derive_native`.
    let digest = payload_digest(payload).map_err(|_| ExecutorAbort::OrderDiffers(OrderField::Action(role)))?;
    if payload.required_key_id != binding.key.key_id || payload.scheme_id != role.scheme() || (!k02 && digest != action.payload_digest) {
        return Err(ExecutorAbort::OrderDiffers(OrderField::Action(role)));
    }
    let derived = match native {
        Some(n) if role.spends_native_nonce() => Some(derive_native(binding, adapters, payload, n, o)?),
        Some(_) => return Err(ExecutorAbort::OrderDiffers(OrderField::Action(role))),
        None if role.spends_native_nonce() => return Err(ExecutorAbort::Candidate(OicError::unsupported("an execution role signs only a candidate the adapter verifies"))),
        None => None,
    };
    match (&action.nonce_slot, &derived) {
        (Some(slot), Some(spent)) if slot == spent && binding.key.networks.first() == Some(&slot.network) => {}
        (None, None) => {}
        _ => return Err(ExecutorAbort::OrderDiffers(OrderField::NonceSlot(role))),
    }
    Ok(action)
}

/// What a coordinator asks a validator to sign.
#[derive(Clone, Debug)]
pub struct ExecutorRequest<'a> {
    pub session_id: SigningSessionId,
    pub role: ExecutorRole,
    pub order: &'a SignedOrder,
    pub payload: &'a NativeSigningPayload,
    /// The candidate of an execution role; `None` for invocation.
    pub native: Option<NativeCandidate<'a>>,
    /// The selected validators, in session order. No user party.
    pub participants: Vec<ParticipantId>,
}

struct OpenSession {
    key_id: KeyId,
    key_epoch: Epoch,
    participants: BTreeSet<ParticipantId>,
    grant_id: String,
    action_expiry: u64,
    relayed: bool,
}

/// One validator's side of an executor session.
pub struct ExecutorValidator<'a> {
    pub participant: ParticipantId,
    pub provider: &'a dyn CryptoProvider,
    pub ledger: &'a dyn OneTimeStateLedger,
    /// This validator's own view of the approved bindings.
    pub authorities: &'a ExecutorAuthorities,
    pub orders: &'a dyn OrderVerifier,
    pub grants: &'a dyn GrantSource,
    /// This validator's own chain adapters; never the requester's.
    pub adapters: Adapters<'a>,
    /// The binding this validator's share was enrolled under, per role.
    pub enrolled: BTreeMap<ExecutorRole, ExecutorBinding>,
    /// This signer instance's generation, apart from any key epoch.
    pub generation: Epoch,
    guard: GrantGuard,
    sessions: Mutex<BTreeMap<SigningSessionId, OpenSession>>,
}

impl<'a> ExecutorValidator<'a> {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        participant: ParticipantId,
        provider: &'a dyn CryptoProvider,
        ledger: &'a dyn OneTimeStateLedger,
        authorities: &'a ExecutorAuthorities,
        orders: &'a dyn OrderVerifier,
        grants: &'a dyn GrantSource,
        adapters: Adapters<'a>,
        enrolled: BTreeMap<ExecutorRole, ExecutorBinding>,
        generation: Epoch,
    ) -> Self {
        ExecutorValidator { participant, provider, ledger, authorities, orders, grants, adapters, enrolled, generation, guard: GrantGuard::default(), sessions: Default::default() }
    }

    fn sessions(&self) -> std::sync::MutexGuard<'_, BTreeMap<SigningSessionId, OpenSession>> {
        self.sessions.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Whether this validator's share for `role` is under the current binding.
    pub fn is_current(&self, role: ExecutorRole) -> bool {
        self.enrolled.get(&role).and_then(|b| b.digest().ok()) == Some(self.authorities.digest(role))
    }

    /// Check membership, enrollment, order and grant; claim the nonce slot;
    /// then start the backend session. Returns its first step.
    pub fn open(&self, request: &ExecutorRequest<'_>) -> Result<ProtocolStep, ExecutorAbort> {
        let role = request.role;
        let binding = self.authorities.binding(role);
        check_members(binding, &request.participants)?;
        if !request.participants.contains(&self.participant) {
            return Err(ExecutorAbort::NotMember(self.participant.clone()));
        }
        if !self.is_current(role) {
            return Err(ExecutorAbort::StaleParticipant(self.participant.clone()));
        }
        let action = check_order(self.authorities, self.orders, request.order, role, request.payload, &self.adapters, request.native.as_ref())?;
        let order = &request.order.order;
        self.guard.check(self.grants, &order.grant_id, order.action_expiry_height)?;
        if let Some(slot) = &action.nonce_slot {
            self.ledger.claim_native_nonce(slot, &order.operation).map_err(|e| match e.code {
                ErrorCode::ResourceConflict => ExecutorAbort::SlotClaimed(e),
                _ => ExecutorAbort::Ledger(e),
            })?;
        }
        let step = self
            .provider
            .start_signing_session(&request.session_id, &binding.key.key_id, request.payload, &request.participants, self.ledger, self.generation)
            .map_err(|error| ExecutorAbort::Provider { participant: self.participant.clone(), error })?;
        self.sessions().insert(
            request.session_id.clone(),
            OpenSession {
                key_id: binding.key.key_id.clone(),
                key_epoch: binding.key.key_epoch,
                participants: request.participants.iter().cloned().collect(),
                grant_id: order.grant_id.clone(),
                action_expiry: order.action_expiry_height,
                relayed: role.has_relay(),
            },
        );
        self.step(&request.session_id, step)
    }

    /// Feed one message. Refuses, and aborts the session, when the message
    /// names another session, key or epoch, comes from outside the session
    /// (the coordinator counts only on a FROST session), is addressed to
    /// another party, or the grant is no longer valid. No share leaves
    /// after a refusal.
    pub fn advance(&self, session_id: &SigningSessionId, message: &PeerMessage) -> Result<ProtocolStep, ExecutorAbort> {
        let checked = {
            let sessions = self.sessions();
            let Some(s) = sessions.get(session_id) else {
                return Err(ExecutorAbort::Provider {
                    participant: self.participant.clone(),
                    error: OicError::new(ErrorCode::NotFound, format!("no executor session {session_id}")),
                });
            };
            if message.session_id != *session_id {
                Err(ExecutorAbort::SessionMismatch { expected: session_id.clone(), got: message.session_id.clone() })
            } else if message.key_id != s.key_id || message.key_epoch != s.key_epoch {
                Err(ExecutorAbort::WrongEpoch { from: message.from.clone(), key_epoch: message.key_epoch, expected: s.key_epoch })
            } else if !s.participants.contains(&message.from) && !(s.relayed && message.from.as_str() == COORDINATOR) {
                Err(ExecutorAbort::UnexpectedParticipant(message.from.clone()))
            } else if let Some(to) = message.to.as_ref().filter(|to| **to != self.participant) {
                Err(ExecutorAbort::UnexpectedParticipant(to.clone()))
            } else {
                Ok((s.grant_id.clone(), s.action_expiry))
            }
        };
        let result = checked.and_then(|(grant, expiry)| self.guard.check(self.grants, &grant, expiry)).and_then(|()| {
            self.provider.advance_protocol(session_id, message, self.ledger).map_err(|error| ExecutorAbort::Provider { participant: self.participant.clone(), error })
        });
        match result {
            Ok(step) => self.step(session_id, step),
            Err(abort) => {
                self.abort(session_id);
                Err(abort)
            }
        }
    }

    fn step(&self, session_id: &SigningSessionId, step: ProtocolStep) -> Result<ProtocolStep, ExecutorAbort> {
        match step {
            ProtocolStep::Aborted(reason) => {
                self.sessions().remove(session_id);
                Err(ExecutorAbort::Aborted { participant: self.participant.clone(), reason })
            }
            ProtocolStep::Share(_) | ProtocolStep::Complete(_) => {
                self.sessions().remove(session_id);
                Ok(step)
            }
            step => Ok(step),
        }
    }

    /// Stop a session; the backend wipes its one-time state. Nonce claims
    /// and consumed records stay.
    pub fn abort(&self, session_id: &SigningSessionId) {
        if self.sessions().remove(session_id).is_some() {
            let _ = self.provider.abort_session(session_id, "abandoned by the executor coordinator");
        }
    }

    /// Sessions this validator holds open.
    pub fn open_sessions(&self) -> usize {
        self.sessions().len()
    }
}

/// How the coordinator reaches one validator.
pub trait ExecutorLink {
    fn participant(&self) -> &ParticipantId;
    /// Digest of the binding the validator's share for `role` is enrolled under.
    fn enrolled(&self, role: ExecutorRole) -> Option<Hash32>;
    fn open(&self, request: &ExecutorRequest<'_>) -> Result<ProtocolStep, ExecutorAbort>;
    fn advance(&self, session_id: &SigningSessionId, message: &PeerMessage) -> Result<ProtocolStep, ExecutorAbort>;
    fn aggregate(&self, session_id: &SigningSessionId, shares: &[(ParticipantId, Bytes)]) -> OicResult<SignatureBytes>;
    fn verify(&self, public_key: &PublicKey, payload: &NativeSigningPayload, signature: &SignatureBytes) -> OicResult<()>;
    fn abort(&self, session_id: &SigningSessionId);
}

impl ExecutorLink for ExecutorValidator<'_> {
    fn participant(&self) -> &ParticipantId {
        &self.participant
    }
    fn enrolled(&self, role: ExecutorRole) -> Option<Hash32> {
        self.enrolled.get(&role).and_then(|b| b.digest().ok())
    }
    fn open(&self, request: &ExecutorRequest<'_>) -> Result<ProtocolStep, ExecutorAbort> {
        ExecutorValidator::open(self, request)
    }
    fn advance(&self, session_id: &SigningSessionId, message: &PeerMessage) -> Result<ProtocolStep, ExecutorAbort> {
        ExecutorValidator::advance(self, session_id, message)
    }
    fn aggregate(&self, session_id: &SigningSessionId, shares: &[(ParticipantId, Bytes)]) -> OicResult<SignatureBytes> {
        self.provider.aggregate(session_id, shares)
    }
    fn verify(&self, public_key: &PublicKey, payload: &NativeSigningPayload, signature: &SignatureBytes) -> OicResult<()> {
        self.provider.verify_result(public_key, payload, signature)
    }
    fn abort(&self, session_id: &SigningSessionId) {
        ExecutorValidator::abort(self, session_id)
    }
}

/// Messages the coordinator itself sends once every message in `seen` is
/// delivered: FROST's round-2 signing package. cggmp24 needs none.
pub trait ExecutorRelay {
    fn relay(&self, seen: &[PeerMessage], payload: &NativeSigningPayload, participants: &[ParticipantId]) -> OicResult<Vec<PeerMessage>>;
}

/// The relay of backends that route every message themselves (cggmp24).
pub struct NoRelay;

impl ExecutorRelay for NoRelay {
    fn relay(&self, _seen: &[PeerMessage], _payload: &NativeSigningPayload, _participants: &[ParticipantId]) -> OicResult<Vec<PeerMessage>> {
        Ok(Vec::new())
    }
}

/// FROST(Ed25519): once every participant's round-1 commitment is
/// delivered, send each the signing package as round 2.
#[cfg(feature = "frost-ed25519")]
pub struct FrostRelay;

#[cfg(feature = "frost-ed25519")]
impl ExecutorRelay for FrostRelay {
    fn relay(&self, seen: &[PeerMessage], payload: &NativeSigningPayload, participants: &[ParticipantId]) -> OicResult<Vec<PeerMessage>> {
        let round1: Vec<&PeerMessage> = seen.iter().filter(|m| m.round == 1).collect();
        if seen.iter().any(|m| m.round == 2) || !participants.iter().all(|p| round1.iter().any(|m| m.from == *p)) {
            return Ok(Vec::new());
        }
        let commitments: Vec<(ParticipantId, Bytes)> = round1.iter().map(|m| (m.from.clone(), m.payload.clone())).collect();
        let package = oic_crypto_provider_frost_ed25519::build_signing_package(&commitments, payload.message_or_digest.as_slice())?;
        let first = round1[0];
        Ok(participants
            .iter()
            .map(|to| PeerMessage {
                session_id: first.session_id.clone(),
                key_id: first.key_id.clone(),
                key_epoch: first.key_epoch,
                from: ParticipantId::unchecked(COORDINATOR),
                from_generation: Epoch(1),
                to: Some(to.clone()),
                round: 2,
                sequence: 1,
                protocol_version: first.protocol_version.clone(),
                payload: package.clone(),
            })
            .collect())
    }
}

/// A verified validator-only signature.
#[derive(Clone, Debug)]
pub struct Executed {
    pub role: ExecutorRole,
    pub session_id: SigningSessionId,
    pub signature: SignatureBytes,
    /// The validators that signed, in session order.
    pub participants: Vec<ParticipantId>,
    /// [`ExecutorBinding::key_fingerprint`] the signature verified under.
    pub key_fingerprint: Hash32,
    /// Messages routed between validators (relay messages included).
    pub messages: usize,
}

/// A failed session: the abort, the party it came from, and the
/// validators whose sessions were opened (and then aborted).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecutorFailure {
    pub session_id: SigningSessionId,
    pub party: Option<ParticipantId>,
    pub abort: ExecutorAbort,
    pub opened: Vec<ParticipantId>,
}

/// Drives one validator-only session. Holds no user, client or recovery
/// material and has no interface to reach one.
pub struct ExecutorCoordinator<'a> {
    pub authorities: &'a ExecutorAuthorities,
    pub orders: &'a dyn OrderVerifier,
    pub grants: &'a dyn GrantSource,
    /// The coordinator's own adapters, for its pre-flight check only;
    /// every validator derives again with its own.
    pub adapters: Adapters<'a>,
    guard: GrantGuard,
}

impl<'a> ExecutorCoordinator<'a> {
    pub fn new(authorities: &'a ExecutorAuthorities, orders: &'a dyn OrderVerifier, grants: &'a dyn GrantSource, adapters: Adapters<'a>) -> Self {
        ExecutorCoordinator { authorities, orders, grants, adapters, guard: GrantGuard::default() }
    }

    /// Sign `payload` for `role` with exactly the validators in `links`;
    /// `native` is the candidate of an execution role ([`check_order`]).
    ///
    /// Before contacting any validator: distinct roster members at or above
    /// the threshold, the order, the grant, and every validator's
    /// enrollment under the current binding. Then each validator opens
    /// (and checks the same itself), messages are routed until each
    /// returns a share, the first validator aggregates, and the aggregate
    /// must verify under the binding's public key. Any failure aborts every
    /// opened session; nonce claims stay.
    // A failure is the rare path and callers match on it by value.
    #[allow(clippy::result_large_err, clippy::too_many_arguments)]
    pub fn sign(
        &self,
        session_id: &SigningSessionId,
        role: ExecutorRole,
        order: &SignedOrder,
        payload: &NativeSigningPayload,
        native: Option<NativeCandidate<'_>>,
        links: &[&dyn ExecutorLink],
        relay: &dyn ExecutorRelay,
    ) -> Result<Executed, ExecutorFailure> {
        let fail = |party: Option<ParticipantId>, abort: ExecutorAbort, opened: &[&dyn ExecutorLink]| ExecutorFailure {
            session_id: session_id.clone(),
            party,
            abort,
            opened: opened.iter().map(|l| l.participant().clone()).collect(),
        };
        let binding = self.authorities.binding(role);
        let participants: Vec<ParticipantId> = links.iter().map(|l| l.participant().clone()).collect();
        check_members(binding, &participants).map_err(|a| fail(None, a, &[]))?;
        check_order(self.authorities, self.orders, order, role, payload, &self.adapters, native.as_ref()).map_err(|a| fail(None, a, &[]))?;
        self.guard.check(self.grants, &order.order.grant_id, order.order.action_expiry_height).map_err(|a| fail(None, a, &[]))?;
        if let Some(stale) = links.iter().find(|l| l.enrolled(role) != Some(self.authorities.digest(role))) {
            return Err(fail(Some(stale.participant().clone()), ExecutorAbort::StaleParticipant(stale.participant().clone()), &[]));
        }
        let request = ExecutorRequest { session_id: session_id.clone(), role, order, payload, native, participants: participants.clone() };
        let mut opened = 0;
        let result = self.run(&request, links, relay, &mut opened);
        result.map_err(|(party, abort)| {
            for l in &links[..opened] {
                l.abort(session_id);
            }
            fail(party, abort, &links[..opened])
        })
    }

    #[allow(clippy::result_large_err)]
    fn run(
        &self,
        request: &ExecutorRequest<'_>,
        links: &[&dyn ExecutorLink],
        relay: &dyn ExecutorRelay,
        opened: &mut usize,
    ) -> Result<Executed, (Option<ParticipantId>, ExecutorAbort)> {
        let session_id = &request.session_id;
        let binding = self.authorities.binding(request.role);
        let is_member = |p: &ParticipantId| request.participants.contains(p);
        let mut queue = VecDeque::new();
        let mut shares: Vec<(ParticipantId, Bytes)> = Vec::new();
        // A validator sends only as itself; only the relay sends as COORDINATOR.
        let mut absorb = |who: &ParticipantId, step: ProtocolStep, queue: &mut VecDeque<PeerMessage>| match step {
            ProtocolStep::Send(m) => match m.iter().find(|m| m.from != *who) {
                Some(forged) => Err((Some(who.clone()), ExecutorAbort::UnexpectedParticipant(forged.from.clone()))),
                None => {
                    queue.extend(m);
                    Ok(())
                }
            },
            ProtocolStep::Share(s) => {
                shares.push((who.clone(), s));
                Ok(())
            }
            ProtocolStep::Waiting | ProtocolStep::Complete(_) | ProtocolStep::Aborted(_) => Ok(()),
        };
        for l in links {
            let step = l.open(request).map_err(|a| (Some(l.participant().clone()), a))?;
            *opened += 1;
            absorb(l.participant(), step, &mut queue)?;
        }
        let mut seen: Vec<PeerMessage> = Vec::new();
        loop {
            while let Some(m) = queue.pop_front() {
                if m.session_id != *session_id {
                    return Err((Some(m.from.clone()), ExecutorAbort::SessionMismatch { expected: session_id.clone(), got: m.session_id.clone() }));
                }
                if !is_member(&m.from) && !(request.role.has_relay() && m.from.as_str() == COORDINATOR) {
                    return Err((Some(m.from.clone()), ExecutorAbort::UnexpectedParticipant(m.from.clone())));
                }
                if let Some(to) = m.to.as_ref().filter(|to| !is_member(to)) {
                    return Err((Some(m.from.clone()), ExecutorAbort::UnexpectedParticipant(to.clone())));
                }
                for l in links.iter().filter(|l| *l.participant() != m.from && m.to.as_ref().is_none_or(|to| to == l.participant())) {
                    let step = l.advance(session_id, &m).map_err(|a| (Some(l.participant().clone()), a))?;
                    absorb(l.participant(), step, &mut queue)?;
                }
                seen.push(m);
            }
            let relayed = relay.relay(&seen, request.payload, &request.participants).map_err(|e| (None, ExecutorAbort::InvalidAggregate(e)))?;
            if relayed.is_empty() {
                break;
            }
            queue.extend(relayed);
        }
        if shares.len() != links.len() {
            return Err((None, ExecutorAbort::Stalled));
        }
        let first = links[0];
        let signature = first.aggregate(session_id, &shares).map_err(|e| (Some(first.participant().clone()), ExecutorAbort::InvalidAggregate(e)))?;
        first.verify(&binding.key.public_key, request.payload, &signature).map_err(|e| (Some(first.participant().clone()), ExecutorAbort::InvalidAggregate(e)))?;
        Ok(Executed {
            role: request.role,
            session_id: session_id.clone(),
            signature,
            participants: request.participants.clone(),
            key_fingerprint: binding.key_fingerprint(),
            messages: seen.len(),
        })
    }
}
