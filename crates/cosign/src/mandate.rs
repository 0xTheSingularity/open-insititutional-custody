//! # The executed-mandate check (D119, D100 (a))
//!
//! **Not audited; never use with real funds.**
//!
//! An EVM action's `payloadDigest` in an owner-signed `ExecutorOrder` is
//! the EIP-712 digest of the mandate the K02 `OrderAccount` executes
//! (`mandateDigest`, `burnDigest` or `depositDigest`), not the payload
//! digest of the outer transaction (D100 (a)). [`check_mandate`] is the one
//! place that checks it. O01's executor ([`crate::executor`]), O02's
//! Release 0 executor ([`crate::release0`]) and O05's finalized executor
//! ([`crate::finalized_executor`]) call it for a K02 order and keep their
//! transfer checks for everything else.
//!
//! [`ExecutedMandate`] dispatches by chain family: only the EVM K02 arm
//! exists. A Solana order-account arm (O04) is a new variant beside it.
//!
//! The K02 arm re-uses O03's verifiers, which already decode the candidate
//! bytes, check the outer transaction, the owner's order signature, the
//! mandate against the reservation and the account's constructor routes:
//! [`oic_adapter_evm::spot::verify_spot_action`] for `executeSwap` and
//! `executeBurn`, and [`oic_adapter_evm::spot::envelope::verify_envelope`]
//! plus [`oic_adapter_evm::spot::fallback::verify_k02_deposit`] for
//! `executeDeposit`. On top of them it requires, in order:
//!
//! 1. the order is the one the call carries: its EIP-712 digest is the
//!    order digest the reservation names, which the adapter matched to the
//!    calldata's order ([`MandateRefusal::OrderDigest`]);
//! 2. the order's `grantId` is 64 lowercase hex digits with no `0x`, the
//!    enrollment id's form (D107; [`MandateRefusal::GrantId`]). Callers that
//!    hold the enrollment id compare it exactly;
//! 3. the order's `mandate` is the executed mandate's digest
//!    ([`MandateRefusal::Mandate`]);
//! 4. the order has exactly one EVM action and its `payloadDigest` is that
//!    digest ([`MandateRefusal::Action`]); a digest of the outer payload
//!    is refused;
//! 5. the action's `nonceSlot` is the slot derived from the candidate's
//!    bytes: `("evm-<chain id>", the account the transaction calls, the
//!    mandate's orderNonce)`, as K02's fixture orders hash it
//!    ([`MandateRefusal::NonceSlot`]).
//!
//! Nothing here writes; the caller claims the slot afterwards.

use oic_adapter_api::VerifyContext;
use oic_adapter_evm::spot::envelope::{verify_envelope, EnvelopeExpectation};
use oic_adapter_evm::spot::fallback::{verify_k02_deposit, DepositRefs, FallbackPlan};
use oic_adapter_evm::spot::order_account::decode_header;
use oic_adapter_evm::spot::profile::{select_profile, SpotActionKind, SpotPolicy, SpotProfile, SpotProfileRef};
use oic_adapter_evm::spot::{assets::UthManifest, candidate_digest, verify_spot_action, SpotOrder};
use oic_adapter_evm::tx::EvmTx;
use oic_crypto_provider::NativeNonceSlot;
use oic_domain_types::*;
use std::fmt;

/// The executed action a mandate check runs over, by chain family.
#[derive(Clone, Copy, Debug)]
pub enum ExecutedMandate<'a> {
    /// A K02 `OrderAccount` call on an EVM chain.
    EvmK02(&'a K02Inputs),
}

/// What a K02 check needs beside the candidate and its verify context.
///
/// A requester may supply these. The reservation pins their digests
/// ([`crate::spot::SpotBinding`]: profile, UTH manifest, order, mandate and
/// candidate), and the owner's signature covers the order and so the
/// mandate, so another profile, manifest or order is refused. O01 has no
/// reservation to pin them, so it refuses a deposit ([`crate::executor`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct K02Inputs {
    /// The spot profiles the validator enrolled.
    pub enrolled: Vec<SpotProfile>,
    /// The UTH manifest the order was authorized under.
    pub manifest: UthManifest,
    pub policy: SpotPolicy,
    pub call: K02Call,
}

/// The K02 call the candidate makes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum K02Call {
    /// `executeSwap` or `executeBurn`, per [`SpotOrder::action`].
    Spot(Box<SpotOrder>),
    /// `executeDeposit` on the L1 account (O03.10).
    Deposit(Box<K02Deposit>),
}

/// What an `executeDeposit` reservation fixes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct K02Deposit {
    /// The L1 profile the reservation pins; its action is
    /// [`SpotActionKind::OpPortalDeposit`]. Its portal route carries the
    /// Base account's `l1Counterpart`, so the reservation pins that too.
    pub profile_ref: SpotProfileRef,
    /// Outer transaction expectation.
    pub envelope: EnvelopeExpectation,
    pub plan: FallbackPlan,
    pub refs: DepositRefs,
}

impl K02Inputs {
    /// Digest of the signed order the reservation names for this call.
    pub fn order_digest(&self) -> Option<Hash32> {
        match &self.call {
            K02Call::Spot(order) => order.order_account.as_ref().map(|t| Hash32(t.order_digest)),
            K02Call::Deposit(d) => Some(Hash32(d.refs.order_digest)),
        }
    }

    /// The reserved action kind.
    pub fn action(&self) -> SpotActionKind {
        match &self.call {
            K02Call::Spot(order) => order.action,
            K02Call::Deposit(_) => SpotActionKind::OpPortalDeposit,
        }
    }
}

/// One EVM action of the order, in either `ExecutorOrder` shape.
#[derive(Clone, Copy, Debug)]
pub struct OrderAction<'a> {
    pub payload_digest: &'a Hash32,
    pub nonce_slot: Option<&'a NativeNonceSlot>,
}

/// The parts of the owner's order the check reads. The caller has already
/// verified the owner's signature over the order with this `digest`.
#[derive(Clone, Debug)]
pub struct OrderView<'a> {
    pub digest: Hash32,
    pub mandate: &'a Hash32,
    pub grant_id: &'a str,
    /// Every EVM action (role 1) of the order.
    pub evm_actions: Vec<OrderAction<'a>>,
}

/// What a checked K02 candidate lets the executor sign, derived from its
/// bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckedMandate {
    /// The executed mandate's EIP-712 digest.
    pub mandate_digest: Hash32,
    /// The one payload for the executor key: the outer transaction's
    /// signing digest.
    pub payload: NativeSigningPayload,
    /// The slot the action spends: the account the transaction calls and
    /// the mandate's order nonce.
    pub nonce_slot: NativeNonceSlot,
    /// [`crate::release0::candidate_digest`] of the candidate's bytes.
    pub candidate_digest: Hash32,
    /// Digest of the spot profile used.
    pub profile_digest: Hash32,
    /// Digest of the UTH manifest.
    pub manifest_digest: Hash32,
    /// The funded account the transaction calls.
    pub funded_account: Bytes,
    pub action: SpotActionKind,
    /// Worst-case native fee of the outer transaction.
    pub worst_case_fee: u128,
}

impl CheckedMandate {
    /// The spot binding this candidate presents, for comparison with the
    /// reserved one ([`crate::spot::check_binding`]).
    pub fn binding(&self, order_digest: Hash32, wallet_revision: u64, executor_epoch: u64) -> crate::spot::SpotBinding {
        crate::spot::SpotBinding {
            order_digest,
            mandate_digest: self.mandate_digest,
            wallet_revision,
            executor_epoch,
            funded_account: self.funded_account.clone(),
            uth_manifest_digest: self.manifest_digest,
            profile_digest: self.profile_digest,
            permitted_action: format!("{:?}", self.action),
            candidate_digest: self.candidate_digest,
        }
    }
}

/// Why [`check_mandate`] refused. Every refusal precedes any ledger write.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MandateRefusal {
    /// The adapter refused the candidate bytes or the reservation's call.
    Adapter(OicError),
    /// The order is not the one the reservation and the call name.
    OrderDigest,
    /// The order's `grantId` is not 64 lowercase hex digits (D107).
    GrantId,
    /// The order names another mandate than the executed one.
    Mandate,
    /// The order has no single EVM action, or its `payloadDigest` is not
    /// the executed mandate's digest (D100).
    Action,
    /// The action's `nonceSlot` is not the slot the bytes spend.
    NonceSlot,
}

impl MandateRefusal {
    /// A stable code for refusal transcripts.
    pub fn code(&self) -> String {
        match self {
            MandateRefusal::Adapter(e) => format!("adapter:{:?}", e.code),
            MandateRefusal::OrderDigest => "order-digest".into(),
            MandateRefusal::GrantId => "grant-id".into(),
            MandateRefusal::Mandate => "mandate".into(),
            MandateRefusal::Action => "action".into(),
            MandateRefusal::NonceSlot => "nonce-slot".into(),
        }
    }
}

impl fmt::Display for MandateRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "executed mandate check refused: {}", self.code())
    }
}

/// Whether `grant_id` is the D107 form: 64 lowercase hex digits, no `0x`.
pub fn is_grant_id(grant_id: &str) -> bool {
    grant_id.len() == 64 && grant_id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// The slot a K02 call spends, from its unsigned type-2 bytes: `network`,
/// the account the transaction calls (`0x` and lowercase hex) and the
/// order nonce of the mandate in its calldata. An order's EVM action names
/// this slot, as K02's fixture orders hash it (`NonceSlot("evm-1",
/// account, orderNonce)`). Also returns the account's address bytes.
pub fn k02_nonce_slot(network: &NetworkId, bytes: &[u8]) -> OicResult<(NativeNonceSlot, Bytes)> {
    let EvmTx::Type2(tx) = EvmTx::decode_unsigned(bytes)? else {
        return Err(OicError::unsupported("a K02 call is a type-2 transaction"));
    };
    let header = decode_header(&tx.data)?;
    let account = Bytes(tx.to.to_vec());
    let slot = NativeNonceSlot::from_resources(&[NativeResource::EvmNonce { network_id: network.clone(), sender: account.clone(), nonce: header.order_nonce }])?;
    Ok((slot, account))
}

/// Check `candidate` and the owner's `order` against the executed mandate.
/// See the module docs for the order of checks. Writes nothing.
pub fn check_mandate(candidate: &Candidate, ctx: &VerifyContext<'_>, mandate: ExecutedMandate<'_>, order: &OrderView<'_>) -> Result<CheckedMandate, MandateRefusal> {
    match mandate {
        ExecutedMandate::EvmK02(inputs) => check_k02(candidate.native_unsigned_bytes.as_slice(), ctx, inputs, order),
    }
}

fn check_k02(bytes: &[u8], ctx: &VerifyContext<'_>, inputs: &K02Inputs, order: &OrderView<'_>) -> Result<CheckedMandate, MandateRefusal> {
    let adapter = MandateRefusal::Adapter;
    let (key, chain, evidence) = (ctx.key, ctx.profile, ctx.evidence);
    let (mandate_digest, profile, signing_digest, worst_case_fee) = match &inputs.call {
        K02Call::Spot(spot) => {
            let verified = verify_spot_action(bytes, chain, &inputs.enrolled, key, &inputs.manifest, spot, evidence, &inputs.policy).map_err(adapter)?;
            let digest = match verified.effect {
                oic_adapter_evm::spot::SpotEffect::OrderSwap { mandate_digest, .. } | oic_adapter_evm::spot::SpotEffect::OrderBurn { mandate_digest, .. } => mandate_digest,
                _ => return Err(adapter(OicError::unsupported("only a K02 OrderAccount call executes a mandate"))),
            };
            let profile = select_profile(&inputs.enrolled, spot.profile_ref.as_ref(), spot.action).map_err(adapter)?;
            (digest, profile, verified.signing_digest, verified.worst_case_fee)
        }
        K02Call::Deposit(d) => {
            let l1 = select_profile(&inputs.enrolled, Some(&d.profile_ref), SpotActionKind::OpPortalDeposit).map_err(adapter)?;
            let env = verify_envelope(bytes, chain, l1, key, &d.envelope, evidence).map_err(adapter)?;
            let call = verify_k02_deposit(&env.tx.data, l1, &d.plan, &d.refs).map_err(adapter)?;
            (call.mandate.digest(), l1, env.signing_digest, env.worst_case_fee)
        }
    };
    let (nonce_slot, funded) = k02_nonce_slot(&chain.network_id, bytes).map_err(adapter)?;

    if inputs.order_digest() != Some(order.digest) {
        return Err(MandateRefusal::OrderDigest);
    }
    if !is_grant_id(order.grant_id) {
        return Err(MandateRefusal::GrantId);
    }
    let mandate_digest = Hash32(mandate_digest);
    if *order.mandate != mandate_digest {
        return Err(MandateRefusal::Mandate);
    }
    let action = match order.evm_actions.as_slice() {
        [one] if *one.payload_digest == mandate_digest => one,
        _ => return Err(MandateRefusal::Action),
    };
    if action.nonce_slot != Some(&nonce_slot) {
        return Err(MandateRefusal::NonceSlot);
    }
    Ok(CheckedMandate {
        mandate_digest,
        payload: NativeSigningPayload {
            payload_index: 0,
            scheme_id: SchemeId::EcdsaSecp256k1Keccak256Prehashed,
            message_or_digest: Bytes(signing_digest.to_vec()),
            required_key_id: key.key_id.clone(),
            native_signing_context: oic_adapter_evm::SIGNING_CONTEXT_TYPE2.to_string(),
        },
        nonce_slot,
        candidate_digest: candidate_digest(bytes),
        profile_digest: profile.digest().map_err(adapter)?,
        manifest_digest: inputs.manifest.digest().map_err(adapter)?,
        funded_account: funded,
        action: inputs.action(),
        worst_case_fee,
    })
}
