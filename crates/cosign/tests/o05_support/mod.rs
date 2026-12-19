//! Shared fixtures for the O05 (uvm#2148) finalized-binding tests: a keyed
//! cut verifier and a sample binding. Not audited; never use with real funds.
#![allow(dead_code)]

use oic_cosign::finalized::*;
use oic_crypto_provider::{length_prefixed, NativeNonceSlot, RootId};
use oic_domain_types::*;
use sha2::{Digest, Sha256};

/// A stand-in for O02's finalized-binding verifier: the proof is
/// `SHA-256(lp(key) || lp(binding encoded with an empty proof))`, so any
/// change to any field, made after the node signed it, fails.
pub struct KeyedCut(pub [u8; 32]);

pub const CUT_KEY: [u8; 32] = [0x5a; 32];

impl KeyedCut {
    pub fn prove(&self, binding: &Binding) -> Bytes {
        let mut unproven = binding.clone();
        unproven.proof = Bytes(Vec::new());
        Bytes(Sha256::digest(length_prefixed(&[&self.0, &unproven.encode()])).to_vec())
    }
    /// `binding` with a fresh proof under this key.
    pub fn sign(&self, mut binding: Binding) -> Binding {
        binding.proof = self.prove(&binding);
        binding
    }
}

impl CutVerifier for KeyedCut {
    fn verify(&self, binding: &Binding) -> OicResult<()> {
        if binding.proof != self.prove(binding) {
            return Err(OicError::new(
                ErrorCode::InvalidRequest,
                "cut proof does not verify",
            ));
        }
        Ok(())
    }
}

pub fn h(byte: u8) -> Hash32 {
    Hash32([byte; 32])
}

/// A sample binding at durable 100, head 104, expiring at 200, with an
/// unproven proof; sign it with [`KeyedCut::sign`].
pub fn sample(committee: Hash32, executor: &str, nonce_slot: NativeNonceSlot) -> Binding {
    Binding {
        network: nonce_slot.network.clone(),
        wallet: RootId(h(0x11)),
        operation: OperationFamilyId::unchecked("op-a"),
        cut: FinalizedCut {
            durable: 100,
            head: 104,
            state_commitment: h(0x22),
        },
        reservation_height: 90,
        expiry_height: 200,
        authority_revision: 7,
        key_epoch: Epoch(1),
        committee,
        executor: KeyId::unchecked(executor),
        order_digest: h(0x33),
        candidate_commitment: h(0x44),
        nonce_slot,
        proof: Bytes(Vec::new()),
    }
}

pub fn evm_slot() -> NativeNonceSlot {
    NativeNonceSlot {
        network: NetworkId::unchecked("evm-11155111"),
        account: "0x8ba1f109551bd432803012645ac136ddd64dba72".into(),
        nonce: 5,
    }
}
