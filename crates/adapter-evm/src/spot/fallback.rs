//! Base fallback calls (O03.10, 0xTheSingularity/uvm#2456).
//!
//! One parent order has three lane reservations: the direct Base
//! transaction, the Base nonce-burn no-op, and the Ethereum operation
//! deposit through the OP Stack portal. The deposit runs on L1 as the L1
//! funded contract's K02 `execute` with exactly one call,
//! `portal.depositTransaction(baseFundedContract, 0, gasLimit, false, payload)`,
//! where `payload` is byte for byte the authorized Base K02 calldata. Its
//! effective Base caller is the L1 funded contract under the OP Stack
//! address alias. Because the deposit replays the same Base reservation id,
//! the Base contract's one-use reservation check also stops a double
//! debit.
//!
//! [`decide_fence`] reads finalized Base evidence: a direct transaction
//! that consumed the nonce (success or revert) suppresses every deposit;
//! a finalized no-op at the disputed nonce makes exactly one deposit
//! eligible; anything else withholds. B01 owns dispatch and exclusivity;
//! this module verifies bytes and predecessor evidence.

use super::abi::{require_canonical, split_selector, word_addr, word_u128, Args, Enc, Tok};
use super::action::{decode_k02_action, K02Action};
use super::profile::VenueDeployment;
use crate::address::{to_address, Address};
use crate::evidence::{get_tx_observation, get_u64, nonce_key};
use crate::tx::EvmTx;
use crate::INTRINSIC_GAS;
use oic_adapter_api::ChainProfile;
use oic_domain_types::{Amount, Bytes, EvidenceBundle, Hash32, OicError, OicResult};
use serde::{Deserialize, Serialize};

/// `keccak256("depositTransaction(address,uint256,uint64,bool,bytes)")[..4]`.
pub const SELECTOR_DEPOSIT_TRANSACTION: [u8; 4] = [0xe9, 0xe0, 0x5c, 0x42];
/// OP Stack L1-to-L2 alias offset for contract senders.
pub const ALIAS_OFFSET: Address = [0x11, 0x11, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11];
/// The only [`FallbackRecord::schema_version`] this build reads.
pub const FALLBACK_RECORD_SCHEMA_VERSION: u32 = 1;

/// The L2 sender an L1 contract appears as: `l1 + 0x1111…1111 mod 2^160`.
pub fn apply_l1_to_l2_alias(l1: &Address) -> Address {
    let mut out = [0u8; 20];
    let mut carry = 0u16;
    for i in (0..20).rev() {
        let s = u16::from(l1[i]) + u16::from(ALIAS_OFFSET[i]) + carry;
        out[i] = s as u8;
        carry = s >> 8;
    }
    out
}

/// Decoded `depositTransaction`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PortalDeposit {
    /// L2 target.
    pub to: Address,
    /// L2 value.
    pub value: u128,
    /// L2 gas limit.
    pub gas_limit: u64,
    /// Contract creation flag.
    pub is_creation: bool,
    /// L2 calldata.
    pub data: Vec<u8>,
}

/// Canonical `depositTransaction` calldata.
pub fn encode_deposit_transaction(d: &PortalDeposit) -> Vec<u8> {
    Enc::call(
        SELECTOR_DEPOSIT_TRANSACTION,
        &[
            Tok::Word(word_addr(&d.to)),
            Tok::Word(word_u128(d.value)),
            Tok::Word(word_u128(u128::from(d.gas_limit))),
            Tok::Word(word_u128(u128::from(d.is_creation))),
            Tok::Bytes(d.data.clone()),
        ],
    )
}

/// Decode `depositTransaction` strictly.
pub fn decode_deposit_transaction(data: &[u8]) -> OicResult<PortalDeposit> {
    let (sel, args) = split_selector(data)?;
    if sel != SELECTOR_DEPOSIT_TRANSACTION {
        return Err(OicError::unsupported(format!("portal selector 0x{} is not depositTransaction", hex::encode(sel))));
    }
    let a = Args(args);
    let d = PortalDeposit { to: a.address(0)?, value: a.uint(1)?, gas_limit: a.uint_bits(2, 64)?, is_creation: a.boolean(3)?, data: a.bytes(4)?.to_vec() };
    require_canonical(data, &encode_deposit_transaction(&d), "depositTransaction")?;
    Ok(d)
}

/// The three lanes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Lane {
    /// The direct Base transaction.
    Direct,
    /// The Base nonce-burn no-op.
    NonceBurn,
    /// The Ethereum portal deposit.
    OperationDeposit,
}

/// One lane's reservation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaneReservation {
    /// Which lane.
    pub lane: Lane,
    /// Its own reservation id.
    pub reservation_id: Hash32,
    /// The parent principal reservation.
    pub parent: Hash32,
    /// Its own native fee budget.
    pub fee_budget: Amount,
}

/// Everything the fallback may do for one parent order.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FallbackPlan {
    /// Parent principal reservation.
    pub parent: Hash32,
    /// Principal the parent may debit once.
    pub principal_units: Amount,
    /// Direct, nonce-burn and deposit lanes, in that order.
    pub lanes: Vec<LaneReservation>,
    /// Base executor EOA (20 bytes).
    pub base_executor: Bytes,
    /// Base chain id.
    pub base_chain_id: u64,
    /// The nonce a direct send may have used.
    pub disputed_nonce: u64,
    /// The Base funded contract (20 bytes).
    pub base_funded_contract: Bytes,
    /// The L1 funded contract that calls the portal (20 bytes).
    pub l1_funded_contract: Bytes,
    /// The authorized Base K02 calldata, exactly.
    pub authorized_payload: Bytes,
    /// Its signed deadline.
    pub deadline: u64,
    /// The L2 gas limit the deposit may request.
    pub deposit_gas_limit: u64,
}

impl FallbackPlan {
    /// The lanes must be direct, nonce burn and deposit, in that order,
    /// with three distinct reservation ids under this parent.
    pub fn validate(&self) -> OicResult<()> {
        let order = [Lane::Direct, Lane::NonceBurn, Lane::OperationDeposit];
        if self.lanes.len() != 3 || self.lanes.iter().zip(order).any(|(l, o)| l.lane != o || l.parent != self.parent) {
            return Err(OicError::scope("fallback lanes must be direct, nonce burn and deposit under one parent"));
        }
        let ids: std::collections::BTreeSet<_> = self.lanes.iter().map(|l| l.reservation_id).collect();
        if ids.len() != 3 || ids.contains(&self.parent) {
            return Err(OicError::scope("fallback lanes need three distinct reservation ids, none equal to the parent"));
        }
        if self.principal_units.0 == 0 {
            return Err(OicError::invalid_request("a fallback parent must reserve a non-zero principal"));
        }
        Ok(())
    }

    /// The lane reservation of `lane`.
    pub fn lane(&self, lane: Lane) -> &LaneReservation {
        &self.lanes[lane as usize]
    }

    /// SHA-256 of the canonical plan.
    pub fn digest(&self) -> OicResult<Hash32> {
        Ok(oic_canonical_encoding::sha256(&oic_canonical_encoding::canonical_bytes(self)?))
    }
}

/// Verify the L1 funded contract's action as the authorized operation
/// deposit; returns the decoded deposit.
///
/// Refuses: a venue that is not the OP portal, or a plan that does not
/// validate (`ScopeMismatch`); and (`UnverifiableTransaction`) another lane
/// reservation or a widened deadline on the L1 action, any call but one
/// zero-value call to the portal, another L2 target, value, gas limit or a
/// creation, a payload that differs from the authorized one by any byte,
/// and a payload deadline or reservation that differs from the plan.
pub fn verify_portal_deposit(l1_action: &K02Action, venue: &VenueDeployment, plan: &FallbackPlan) -> OicResult<PortalDeposit> {
    plan.validate()?;
    let VenueDeployment::OpPortal { portal, l2_chain_id } = venue else {
        return Err(OicError::scope("spot profile venue is not the OP Stack portal"));
    };
    if *l2_chain_id != plan.base_chain_id {
        return Err(OicError::scope("portal deposits into another L2"));
    }
    if Hash32(l1_action.reservation_id) != plan.lane(Lane::OperationDeposit).reservation_id {
        return Err(OicError::unverifiable("L1 action is not the deposit lane's reservation"));
    }
    if l1_action.deadline != plan.deadline {
        return Err(OicError::unverifiable(format!("L1 deadline {} is not the signed deadline {}", l1_action.deadline, plan.deadline)));
    }
    let [call] = l1_action.calls.as_slice() else {
        return Err(OicError::unverifiable("an operation deposit is exactly one portal call"));
    };
    if call.target != to_address(portal.as_slice(), "portal")? || call.value != 0 {
        return Err(OicError::unverifiable("deposit is not a zero-value call to the profile's portal"));
    }
    let d = decode_deposit_transaction(&call.data)?;
    if d.to != to_address(plan.base_funded_contract.as_slice(), "Base funded contract")? || d.value != 0 || d.is_creation {
        return Err(OicError::unverifiable("deposit must call the Base funded contract with zero value and no creation"));
    }
    if d.gas_limit != plan.deposit_gas_limit {
        return Err(OicError::unverifiable(format!("deposit gas limit {} is not the planned {}", d.gas_limit, plan.deposit_gas_limit)));
    }
    if d.data != plan.authorized_payload.as_slice() {
        return Err(OicError::unverifiable("nested Base payload differs from the authorized payload"));
    }
    let nested = decode_k02_action(&d.data)?;
    if nested.deadline != plan.deadline || Hash32(nested.reservation_id) != plan.lane(Lane::Direct).reservation_id {
        return Err(OicError::unverifiable("nested payload deadline or reservation differs from the plan"));
    }
    Ok(d)
}

/// The mandate references a K02 deposit commits to beside the plan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DepositRefs {
    /// EIP-712 digest of the owner-signed `ExecutorOrder` the reservation
    /// authorizes for the deposit (D97).
    pub order_digest: [u8; 32],
    /// Grant the deposit mandate was signed under.
    pub grant_id: u64,
    /// Its X02 branch.
    pub branch: [u8; 32],
    /// Its order nonce on the L1 account.
    pub order_nonce: u64,
}

/// Verify the L1 funded account's K02 `executeDeposit` as the authorized
/// operation deposit (D75); returns the decoded call.
///
/// `l1` is the L1 profile (OP portal venue, the L1 account's record) and
/// `base_account` is the Base account's record. Refuses: a plan that does
/// not validate, a venue that is not the OP portal into the plan's L2, or
/// a Base account that does not admit the L1 alias as a caller, so the
/// deposit would revert there (`ScopeMismatch`); a mandate for another
/// network, account, grant, branch, order nonce, deadline or lane
/// reservation, another portal or L2 target, any value, another gas
/// limit, data other than the authorized payload or not hashing to
/// `dataHash`, and a payload that is not a K02 call for the direct lane on
/// the Base account, an order that names another mandate or is not the
/// reserved order (`UnverifiableTransaction`); an order signature other
/// than the L1 owner's (`InvalidSignature`).
pub fn verify_k02_deposit(data: &[u8], l1: &super::profile::SpotProfile, base_account: &super::profile::OrderAccountDeployment, plan: &FallbackPlan, refs: &DepositRefs) -> OicResult<super::order_account::ExecuteDeposit> {
    use super::order_account as oa;
    plan.validate()?;
    let VenueDeployment::OpPortal { portal, l2_chain_id } = &l1.venue else {
        return Err(OicError::scope("spot profile venue is not the OP Stack portal"));
    };
    if *l2_chain_id != plan.base_chain_id {
        return Err(OicError::scope("portal deposits into another L2"));
    }
    let record = l1.order_account.as_ref().ok_or_else(|| OicError::unsupported("L1 spot profile has no K02 OrderAccount record"))?;
    let l1_funded = to_address(plan.l1_funded_contract.as_slice(), "L1 funded contract")?;
    if l1.funded_contract_address()? != l1_funded {
        return Err(OicError::scope("the L1 profile's funded contract is not the plan's"));
    }
    let admits = base_account.l1_counterpart.as_ref().map(|c| c.as_slice() == l1_funded.as_slice()).unwrap_or(false);
    if !admits {
        return Err(OicError::scope("the Base account does not admit the L1 account's alias as a caller (l1Counterpart, D76)"));
    }
    let call = oa::decode_execute_deposit(data)?;
    let m = &call.mandate;
    super::check_mandate_authority(
        &m.header(),
        l1.chain_id,
        l1_funded,
        record,
        plan.lane(Lane::OperationDeposit).reservation_id.0,
        plan.deadline,
        super::MandateRefs { order_digest: refs.order_digest, grant_id: refs.grant_id, branch: refs.branch, order_nonce: refs.order_nonce },
        &call.order,
        &m.digest(),
        &call.signature,
    )?;
    if m.portal != to_address(portal.as_slice(), "portal")? {
        return Err(OicError::unverifiable("deposit mandate names another portal than the profile's"));
    }
    let base_funded = to_address(plan.base_funded_contract.as_slice(), "Base funded contract")?;
    if m.to != base_funded || m.value != 0 {
        return Err(OicError::unverifiable("deposit must call the Base funded contract with zero value"));
    }
    let id = m.route_id();
    let enrolled = record.portals.iter().try_fold(false, |found, r| -> OicResult<bool> {
        Ok(found || oa::portal_route_id(&to_address(r.portal.as_slice(), "route portal")?, &to_address(r.to.as_slice(), "route target")?) == id)
    })?;
    if !enrolled {
        return Err(OicError::scope(format!("portal route 0x{} is not one of the account's constructor routes", hex::encode(id))));
    }
    if m.gas_limit != plan.deposit_gas_limit {
        return Err(OicError::unverifiable(format!("deposit gas limit {} is not the planned {}", m.gas_limit, plan.deposit_gas_limit)));
    }
    if call.data != plan.authorized_payload.as_slice() {
        return Err(OicError::unverifiable("nested Base payload differs from the authorized payload"));
    }
    if crate::address::keccak256(&call.data) != m.data_hash {
        return Err(OicError::unverifiable("deposit data does not hash to the signed dataHash; the account would revert"));
    }
    let nested = oa::decode_header(&call.data)?;
    if nested.network != plan.base_chain_id || nested.account != base_funded || nested.deadline != plan.deadline || nested.entitlement != plan.lane(Lane::Direct).reservation_id.0 {
        return Err(OicError::unverifiable("nested payload is not the direct lane's K02 call on the Base account"));
    }
    Ok(call)
}

/// The Base caller the deposit executes as: always the L1 funded
/// contract under the OP Stack alias (D76, fixed).
pub fn effective_base_caller(plan: &FallbackPlan) -> OicResult<Address> {
    Ok(apply_l1_to_l2_alias(&to_address(plan.l1_funded_contract.as_slice(), "L1 funded contract")?))
}

/// Verify the no-op's unsigned bytes: a type-2 zero-value, empty-calldata
/// self-call by the Base executor at the disputed nonce with 21,000 gas
/// and a fee within the nonce-burn lane's budget.
pub fn verify_nonce_burn(bytes: &[u8], plan: &FallbackPlan) -> OicResult<[u8; 32]> {
    plan.validate()?;
    let tx = match EvmTx::decode_unsigned(bytes)? {
        EvmTx::Type2(t) => t,
        EvmTx::Legacy(_) => return Err(OicError::unsupported("the nonce burn must be a type-2 transaction")),
    };
    let executor = to_address(plan.base_executor.as_slice(), "Base executor")?;
    if tx.chain_id != plan.base_chain_id || tx.to != executor || tx.value != 0 || !tx.data.is_empty() || !tx.access_list.is_empty() {
        return Err(OicError::unverifiable("nonce burn must be a zero-value, empty self-call by the Base executor"));
    }
    if tx.nonce != plan.disputed_nonce || tx.gas_limit != INTRINSIC_GAS {
        return Err(OicError::unverifiable("nonce burn must use the disputed nonce and exactly 21,000 gas"));
    }
    let fee = (u128::from(tx.gas_limit)).checked_mul(tx.max_fee_per_gas).ok_or_else(|| OicError::budget("nonce burn fee overflows"))?;
    if fee > plan.lane(Lane::NonceBurn).fee_budget.0 {
        return Err(OicError::budget(format!("nonce burn fee {fee} exceeds its lane budget")));
    }
    Ok(EvmTx::Type2(tx).signing_digest())
}

/// What the finalized Base evidence permits.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum FenceDecision {
    /// The direct transaction consumed the nonce: no deposit, ever.
    NoDeposit,
    /// A finalized no-op consumed the nonce: one deposit is eligible.
    DepositEligible,
    /// Not proven either way: withhold.
    Withhold,
}

/// Decide from Base evidence whether an operation deposit may follow.
/// `direct_hash` is the hash of the possibly sent direct transaction and
/// `noop_hash` that of the signed no-op, when one exists.
pub fn decide_fence(plan: &FallbackPlan, base: &ChainProfile, direct_hash: &[u8; 32], noop_hash: Option<&[u8; 32]>, evidence: &EvidenceBundle) -> OicResult<FenceDecision> {
    plan.validate()?;
    oic_adapter_api::check_evidence_scope(base, evidence, None)?;
    if let Ok(direct) = get_tx_observation(evidence, direct_hash) {
        if direct.included {
            return Ok(FenceDecision::NoDeposit);
        }
    }
    if evidence.state.commitment != base.finality_commitment {
        return Ok(FenceDecision::Withhold);
    }
    let executor = to_address(plan.base_executor.as_slice(), "Base executor")?;
    let Ok(account_nonce) = get_u64(evidence, &nonce_key(&executor)) else { return Ok(FenceDecision::Withhold) };
    if account_nonce <= plan.disputed_nonce {
        return Ok(FenceDecision::Withhold);
    }
    let Some(noop_hash) = noop_hash else { return Ok(FenceDecision::Withhold) };
    match get_tx_observation(evidence, noop_hash) {
        Ok(noop) if noop.included && noop.confirmations >= base.finality_depth.max(1) => Ok(FenceDecision::DepositEligible),
        _ => Ok(FenceDecision::Withhold),
    }
}

/// Durable lane state of one parent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FallbackRecord {
    /// Must equal [`FALLBACK_RECORD_SCHEMA_VERSION`].
    pub schema_version: u32,
    /// The plan.
    pub plan: FallbackPlan,
    /// Operation deposits authorized so far (at most one).
    pub deposits_authorized: u32,
    /// Last fence decision.
    pub last_decision: Option<FenceDecision>,
}

impl FallbackRecord {
    /// A fresh record.
    pub fn new(plan: FallbackPlan) -> OicResult<Self> {
        plan.validate()?;
        Ok(FallbackRecord { schema_version: FALLBACK_RECORD_SCHEMA_VERSION, plan, deposits_authorized: 0, last_decision: None })
    }

    /// Canonical bytes for durable storage.
    pub fn to_bytes(&self) -> OicResult<Vec<u8>> {
        oic_canonical_encoding::canonical_bytes(self)
    }

    /// Restore; refuses another schema version or an invalid plan.
    pub fn from_bytes(b: &[u8]) -> OicResult<Self> {
        let r: FallbackRecord = oic_canonical_encoding::from_canonical_bytes(b)?;
        if r.schema_version != FALLBACK_RECORD_SCHEMA_VERSION {
            return Err(OicError::unsupported(format!("fallback record schema version {} is not {FALLBACK_RECORD_SCHEMA_VERSION}", r.schema_version)));
        }
        r.plan.validate()?;
        Ok(r)
    }

    /// Authorize the one operation deposit after `decision`.
    ///
    /// Refuses after a direct winner (once `NoDeposit` is recorded it
    /// stays), while withheld, and a second deposit.
    pub fn authorize_deposit(&mut self, decision: FenceDecision) -> OicResult<()> {
        if self.last_decision == Some(FenceDecision::NoDeposit) {
            return Err(OicError::resource_conflict("the direct transaction already consumed the nonce"));
        }
        self.last_decision = Some(decision);
        match decision {
            FenceDecision::NoDeposit => Err(OicError::resource_conflict("the direct transaction consumed the nonce; fallback suppressed")),
            FenceDecision::Withhold => Err(OicError::stale_evidence("no finalized no-op fence; deposit withheld")),
            FenceDecision::DepositEligible if self.deposits_authorized > 0 => Err(OicError::resource_conflict("an operation deposit was already authorized")),
            FenceDecision::DepositEligible => {
                self.deposits_authorized = 1;
                Ok(())
            }
        }
    }

    /// Principal debits the record permits: one, through exactly one of
    /// the direct transaction or the deposit; none while undecided.
    pub fn principal_debits(&self) -> u32 {
        match self.last_decision {
            Some(FenceDecision::NoDeposit) => 1,
            Some(FenceDecision::DepositEligible) => self.deposits_authorized,
            _ => 0,
        }
    }
}
