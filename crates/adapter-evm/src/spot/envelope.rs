//! The outer executor transaction (O03.03, 0xTheSingularity/uvm#2449).
//!
//! [`verify_envelope`] decodes the complete unsigned transaction, derives
//! its signing digest locally and matches chain id, transaction type,
//! executor key and epoch, the funded contract, native value, nonce, gas
//! limit and every fee component against the reservation's
//! [`EnvelopeExpectation`] and the spot profile. It also checks the funded
//! contract's code hash and the executor's native balance at the evidence
//! block. [`verify_signed_envelope`] recovers the signer of an assembled
//! transaction and requires the profile's executor.

use super::profile::SpotProfile;
use crate::address::Address;
use crate::evidence::{code_key, get_hash, get_u128, get_u64, nonce_key};
use crate::tx::{Eip1559Tx, EvmTx};
use crate::{check_key_scheme, check_network_evidence, check_profile, check_sender_has_no_code, max_native_fee, recover_address};
use oic_adapter_api::{check_evidence_scope, ChainProfile};
use oic_domain_types::{EvidenceBundle, KeyDescriptor, OicError, OicResult};

/// Key `balance:<address hex>` of an account's 16-byte big-endian native
/// balance at the evidence block. Only native balance pays gas; wrapped
/// inventory (WETH, WBNB) never counts.
pub fn native_balance_key(account: &Address) -> String {
    format!("balance:{}", hex::encode(account))
}

/// What the reservation fixes about the outer transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnvelopeExpectation {
    /// Executor account nonce the transaction must spend.
    pub nonce: u64,
    /// Native value sent to the funded contract.
    pub value: u128,
    /// Exact gas limit.
    pub gas_limit: u64,
    /// Ceiling on `max_fee_per_gas`.
    pub max_fee_per_gas: u128,
    /// Ceiling on `max_priority_fee_per_gas`.
    pub max_priority_fee_per_gas: u128,
    /// Ceiling on the worst-case native fee (gas plus any L1 data and
    /// operator fee).
    pub max_native_fee: u128,
}

/// A verified outer transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedEnvelope {
    /// The decoded transaction.
    pub tx: Eip1559Tx,
    /// keccak256 of `0x02 || rlp(unsigned)`, derived here.
    pub signing_digest: [u8; 32],
    /// Worst-case native fee under the chain profile's fee model.
    pub worst_case_fee: u128,
}

/// Verify `bytes` as the outer transaction of `spot` on `chain`.
///
/// Refuses, before any nonce claim: a profile/network mismatch or another
/// executor key or epoch (`ScopeMismatch`); anything but an EIP-1559 type-2
/// transaction, an access list, or an executor with code
/// (`UnsupportedCapability`); a destination other than the funded
/// contract, another value, nonce or gas limit, a fee field above its
/// ceiling, a funded contract whose code hash differs from the reviewed
/// one, or an executor whose native balance cannot pay the worst-case fee
/// (`UnverifiableTransaction`); a worst-case fee above the budget or an
/// overflow (`BudgetExceeded`); missing evidence or an already consumed
/// nonce (`StaleEvidence`, `ResourceConflict`).
pub fn verify_envelope(
    bytes: &[u8],
    chain: &ChainProfile,
    spot: &SpotProfile,
    executor_key: &KeyDescriptor,
    exp: &EnvelopeExpectation,
    evidence: &EvidenceBundle,
) -> OicResult<VerifiedEnvelope> {
    let binding = check_profile(chain)?;
    check_evidence_scope(chain, evidence, None)?;
    check_network_evidence(&binding, evidence)?;
    if spot.network_id != chain.network_id || spot.chain_id != binding.chain_id {
        return Err(OicError::scope("spot profile network or chain id differs from the chain profile"));
    }
    let executor = spot.executor_address()?;
    if check_key_scheme(executor_key)? != executor {
        return Err(OicError::scope("signing key is not the spot profile's executor"));
    }
    if executor_key.key_epoch.0 != spot.executor_epoch {
        return Err(OicError::scope(format!("executor key epoch {} is not the profile's epoch {}", executor_key.key_epoch.0, spot.executor_epoch)));
    }
    let tx = match EvmTx::decode_unsigned(bytes)? {
        EvmTx::Type2(t) => t,
        EvmTx::Legacy(_) => return Err(OicError::unsupported("a spot transaction must be an EIP-1559 type-2 transaction")),
    };
    if !tx.access_list.is_empty() {
        return Err(OicError::unsupported("a spot transaction carries no access list"));
    }
    if tx.chain_id != spot.chain_id {
        return Err(OicError::scope(format!("transaction chain id {} is not {}", tx.chain_id, spot.chain_id)));
    }
    let funded = spot.funded_contract_address()?;
    if tx.to != funded {
        return Err(OicError::unverifiable("transaction does not call the profile's funded contract"));
    }
    if tx.value != exp.value {
        return Err(OicError::unverifiable(format!("native value {} is not the reserved {}", tx.value, exp.value)));
    }
    if tx.nonce != exp.nonce {
        return Err(OicError::unverifiable(format!("nonce {} is not the reserved {}", tx.nonce, exp.nonce)));
    }
    let account_nonce = get_u64(evidence, &nonce_key(&executor))?;
    if tx.nonce < account_nonce {
        return Err(OicError::resource_conflict(format!("nonce {} already consumed (account nonce {account_nonce})", tx.nonce)));
    }
    if tx.gas_limit != exp.gas_limit || tx.gas_limit > spot.max_gas_limit {
        return Err(OicError::unverifiable(format!("gas limit {} is not the reserved {} within the profile bound {}", tx.gas_limit, exp.gas_limit, spot.max_gas_limit)));
    }
    if tx.max_fee_per_gas > exp.max_fee_per_gas {
        return Err(OicError::unverifiable(format!("max_fee_per_gas {} is above the ceiling {}", tx.max_fee_per_gas, exp.max_fee_per_gas)));
    }
    if tx.max_priority_fee_per_gas > exp.max_priority_fee_per_gas || tx.max_priority_fee_per_gas > tx.max_fee_per_gas {
        return Err(OicError::unverifiable("max_priority_fee_per_gas is above its ceiling or above max_fee_per_gas"));
    }
    let evm = EvmTx::Type2(tx.clone());
    let worst_case_fee = max_native_fee(&binding, &evm, evidence)?;
    if worst_case_fee > exp.max_native_fee {
        return Err(OicError::budget(format!("worst-case native fee {worst_case_fee} exceeds the reserved budget {}", exp.max_native_fee)));
    }
    if get_hash(evidence, &code_key(&funded))? != spot.funded_contract_code_hash.0 {
        return Err(OicError::unverifiable("funded contract code hash differs from the reviewed profile"));
    }
    check_sender_has_no_code(evidence, &executor)?;
    let balance = get_u128(evidence, &native_balance_key(&executor))?;
    let needed = worst_case_fee.checked_add(tx.value).ok_or_else(|| OicError::budget("fee plus value overflows u128"))?;
    if balance < needed {
        return Err(OicError::unverifiable(format!(
            "executor native balance {balance} cannot cover worst-case fee and value {needed}; wrapped inventory does not pay gas"
        )));
    }
    Ok(VerifiedEnvelope { signing_digest: evm.signing_digest(), tx, worst_case_fee })
}

/// Recover the signer of an assembled transaction and require that it
/// re-encodes to `unsigned` and was signed by the profile's executor.
pub fn verify_signed_envelope(signed: &[u8], unsigned: &[u8], spot: &SpotProfile) -> OicResult<Address> {
    let (tx, sig) = EvmTx::decode_signed(signed)?;
    if tx.encode_unsigned() != unsigned {
        return Err(OicError::unverifiable("signed transaction does not re-encode to the verified unsigned bytes"));
    }
    let who = recover_address(&tx.signing_digest(), &sig)?;
    if who != spot.executor_address()? {
        return Err(OicError::invalid_signature("recovered signer is not the profile's executor"));
    }
    Ok(who)
}
