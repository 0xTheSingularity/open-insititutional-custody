//! Pre-signed exit sweep: the Bitcoin user exit for super wallet keys.
//!
//! **Not audited; never use with real funds.**
//!
//! Owner decision: the Bitcoin exit is a sweep that keeps P2WPKH. While the
//! validators still cooperate, the user plus `t` validators pre-sign one
//! transaction that spends every wallet UTXO to the user's exit address
//! with an absolute time lock (`nLockTime`) of "now + exit delay"
//! ([`DEFAULT_EXIT_DELAY_SECONDS`], 24 h). The user keeps the signed bytes.
//! If the validators later stop serving the user, the user broadcasts it
//! once the lock time has passed.
//!
//! What enforces the delay: Bitcoin's transaction finality rule (`IsFinalTx`
//! with BIP-113 median time past), not the script interpreter. The witness
//! is a plain P2WPKH witness and passes script verification at any time; a
//! node refuses the transaction from mempool and blocks until the median
//! time past of the last 11 blocks exceeds `nLockTime`. Every input uses
//! sequence [`SEQUENCE_LOCKTIME`] (`0xfffffffe`), because a transaction
//! whose inputs all use `0xffffffff` ignores `nLockTime`.
//!
//! The sweep spends the UTXOs it was signed for; any later deposit needs a
//! new pre-signed sweep, and spending a swept UTXO elsewhere invalidates the
//! sweep. Signing it is an ordinary spend of the user key, so it goes
//! through the same user + validator signing and the same policy.
//!
//! ## How to use it
//!
//! 1. [`ExitSweep::build`] with the wallet's 33-byte public key (the user's
//!    composed address key `X_u`), the UTXOs, the exit P2WPKH script, a fee,
//!    and `lock_time = `[`exit_lock_time`]`(now, DEFAULT_EXIT_DELAY_SECONDS)`.
//! 2. Sign each digest of [`ExitSweep::digests`] (64-byte compact low-s
//!    `r || s`, scheme `EcdsaSecp256k1Sha256dPrehashed`).
//! 3. [`ExitSweep::assemble`] checks every signature against the key and
//!    returns the signed transaction bytes.

use crate::descriptor::WalletDescriptor;
use crate::tx::{OutPoint, Transaction, TxIn, TxOut, SIGHASH_ALL};
use crate::{compact_signature, script, TX_VERSION};
use k256::ecdsa::{signature::hazmat::PrehashVerifier, VerifyingKey};
use oic_domain_types::*;

/// Default exit delay: 24 hours.
pub const DEFAULT_EXIT_DELAY_SECONDS: u32 = 86_400;
/// `nLockTime` values at or above this are Unix times, below it block heights.
pub const LOCKTIME_THRESHOLD: u32 = 500_000_000;
/// Input sequence of an exit sweep: enables `nLockTime`, no relative lock.
pub const SEQUENCE_LOCKTIME: u32 = 0xffff_fffe;

/// The time-based `nLockTime` of an exit sweep signed at `now` (Unix
/// seconds): `now + delay`. Refuses (`InvalidRequest`) a result below
/// [`LOCKTIME_THRESHOLD`] (it would be read as a block height), a zero
/// delay, and overflow.
pub fn exit_lock_time(now: u32, delay: u32) -> OicResult<u32> {
    let t = now.checked_add(delay).ok_or_else(|| OicError::invalid_request("exit lock time overflows"))?;
    if delay == 0 || t < LOCKTIME_THRESHOLD {
        return Err(OicError::invalid_request("exit lock time must be a Unix time after now"));
    }
    Ok(t)
}

/// One wallet UTXO an exit sweep spends.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExitUtxo {
    /// The wallet output to sweep.
    pub outpoint: OutPoint,
    /// Its value in satoshis; BIP-143 signs it.
    pub value: u64,
}

/// An unsigned exit sweep; see the module docs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExitSweep {
    /// The unsigned transaction (version 2, `nLockTime` set, one output).
    pub tx: Transaction,
    /// Value of each input, in input order (BIP-143 needs them).
    pub values: Vec<u64>,
    wallet: WalletDescriptor,
}

impl ExitSweep {
    /// Build the sweep of `utxos` (all paid to `wpkh(wallet_public_key)`)
    /// to `exit_script` minus `fee`. Refuses (`InvalidRequest`): no or
    /// duplicate UTXOs, an exit script that is not P2WPKH (the exit keeps
    /// P2WPKH), a block-height or zero lock time, a fee that leaves the
    /// output below the dust threshold, and value overflow; (`ScopeMismatch`)
    /// a key that is not a compressed secp256k1 point.
    pub fn build(wallet_public_key: &[u8], utxos: &[ExitUtxo], exit_script: &[u8], fee: u64, lock_time: u32) -> OicResult<ExitSweep> {
        let wallet = WalletDescriptor::from_public_key(wallet_public_key).map_err(|e| OicError::scope(e.detail))?;
        if utxos.is_empty() {
            return Err(OicError::invalid_request("an exit sweep needs at least one UTXO"));
        }
        let mut seen = std::collections::BTreeSet::new();
        if utxos.iter().any(|u| !seen.insert((u.outpoint.txid, u.outpoint.vout))) {
            return Err(OicError::invalid_request("duplicate UTXO in the exit sweep"));
        }
        if exit_script.len() != 22 || exit_script[0] != 0x00 || exit_script[1] != 0x14 {
            return Err(OicError::invalid_request("the exit address must be P2WPKH"));
        }
        if lock_time < LOCKTIME_THRESHOLD {
            return Err(OicError::invalid_request("the exit lock time must be a Unix time"));
        }
        let total = utxos.iter().try_fold(0u64, |a, u| a.checked_add(u.value)).ok_or_else(|| OicError::invalid_request("UTXO values overflow"))?;
        let value = total.checked_sub(fee).ok_or_else(|| OicError::invalid_request("fee exceeds the swept value"))?;
        if value < script::dust_threshold(exit_script) {
            return Err(OicError::invalid_request("the swept value after fee is below the dust threshold"));
        }
        let tx = Transaction {
            version: TX_VERSION,
            inputs: utxos.iter().map(|u| TxIn { prevout: u.outpoint, script_sig: Vec::new(), sequence: SEQUENCE_LOCKTIME, witness: Vec::new() }).collect(),
            outputs: vec![TxOut { value, script_pubkey: exit_script.to_vec() }],
            lock_time,
        };
        Ok(ExitSweep { tx, values: utxos.iter().map(|u| u.value).collect(), wallet })
    }

    /// The BIP-143 `SIGHASH_ALL` digest of each input, in input order.
    pub fn digests(&self) -> OicResult<Vec<[u8; 32]>> {
        let kh = self.wallet.key_hash();
        (0..self.tx.inputs.len()).map(|i| self.tx.p2wpkh_sighash_all(i, &kh, self.values[i])).collect()
    }

    /// Put one 64-byte compact low-s signature per input into the
    /// witnesses (`[DER || 0x01, public key]`) after checking each against
    /// the wallet key, and return the signed transaction bytes. Refuses
    /// (`InvalidSignature`) a wrong count, a high-s or malformed signature,
    /// or one that does not verify.
    pub fn assemble(&self, signatures: &[SignatureBytes]) -> OicResult<Vec<u8>> {
        if signatures.len() != self.tx.inputs.len() {
            return Err(OicError::invalid_signature(format!("need {} signatures (one per input), got {}", self.tx.inputs.len(), signatures.len())));
        }
        let vk = VerifyingKey::from_sec1_bytes(&self.wallet.public_key).map_err(|_| OicError::scope("key is not a valid secp256k1 point"))?;
        let digests = self.digests()?;
        let mut tx = self.tx.clone();
        for (i, (input, sig)) in tx.inputs.iter_mut().zip(signatures).enumerate() {
            let s = compact_signature(sig)?;
            vk.verify_prehash(&digests[i], &s).map_err(|_| OicError::invalid_signature(format!("input {i} signature does not verify")))?;
            let mut der = s.to_der().as_bytes().to_vec();
            der.push(SIGHASH_ALL as u8);
            input.witness = vec![der, self.wallet.public_key.to_vec()];
        }
        Ok(tx.encode())
    }
}
