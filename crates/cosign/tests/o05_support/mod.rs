//! Shared fixtures for the O05 (uvm#2148) finalized-binding tests: a keyed
//! cut verifier and a sample binding. Not audited; never use with real funds.
#![allow(dead_code)]

use oic_cosign::finalized::*;
use oic_cosign::release0::{payload_digest, ExecutorOrder, OrderAction, SignedOrder, ROLE_EVM};
use oic_crypto_provider::{length_prefixed, NativeNonceSlot, RootId};
use oic_domain_types::*;
use sha2::{Digest, Sha256};
use sha3::Keccak256;

/// A stand-in for O02's finalized-binding verifier: the proof is
/// `SHA-256(lp(key) || lp(binding encoded with an empty proof))`, so any
/// change to any field, made after the node signed it, fails.
pub struct KeyedCut(pub [u8; 32]);

pub const CUT_KEY: [u8; 32] = [0x5a; 32];

impl KeyedCut {
    pub fn prove(&self, binding: &Binding) -> Bytes {
        let mut unproven = binding.clone();
        unproven.proof = Bytes(Vec::new());
        Bytes(Sha256::digest(length_prefixed(&[&self.0, &unproven.encode().unwrap()])).to_vec())
    }
    /// `binding` with a fresh proof under this key.
    pub fn sign(&self, mut binding: Binding) -> Binding {
        binding.proof = self.prove(&binding);
        binding
    }
}

/// The stand-in authenticates no owner order, so the executor check
/// refuses it; executor tests wrap it in [`OrderedCut`].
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

/// Test secret of the wallet owner who signs executor orders.
pub const OWNER_SECRET: [u8; 32] = [0x07; 32];

/// The owner's 20-byte Ethereum address.
pub fn owner_address(secret: [u8; 32]) -> [u8; 20] {
    let key = k256::ecdsa::SigningKey::from_bytes(&secret.into()).unwrap();
    let point = key.verifying_key().to_encoded_point(false);
    Keccak256::digest(&point.as_bytes()[1..])[12..]
        .try_into()
        .unwrap()
}

/// Sign `order` with `secret`: `r || s || v`, v 27 or 28, low s.
pub fn sign_order(secret: [u8; 32], order: ExecutorOrder) -> SignedOrder {
    let (sig, recid) = k256::ecdsa::SigningKey::from_bytes(&secret.into())
        .unwrap()
        .sign_prehash_recoverable(&order.digest().0)
        .unwrap();
    let mut bytes = sig.to_bytes().to_vec();
    bytes.push(27 + recid.to_byte());
    SignedOrder {
        order,
        signature: Bytes(bytes),
    }
}

/// The owner's order for `binding`: one EVM action at the bound slot naming
/// `payload` (zero when `None`), expiring with the reservation.
pub fn order_for(binding: &Binding, payload: Option<&NativeSigningPayload>) -> ExecutorOrder {
    ExecutorOrder {
        operation: binding.operation.clone(),
        wallet: binding.wallet,
        wallet_revision: binding.authority_revision,
        mandate: h(0x02),
        uih_root: h(0x01),
        grant_id: h(0xab).to_hex(),
        action_expiry_height: binding.expiry_height,
        actions: vec![OrderAction {
            role: ROLE_EVM,
            executor: h(0x0e),
            payload_digest: payload.map_or(Hash32::ZERO, |p| payload_digest(p).unwrap()),
            nonce_slot: Some(binding.nonce_slot.clone()),
        }],
    }
}

/// [`KeyedCut`] that authenticates one signed order.
pub struct OrderedCut {
    pub key: KeyedCut,
    pub order: AuthenticatedOrder,
}

impl CutVerifier for OrderedCut {
    fn verify(&self, binding: &Binding) -> OicResult<()> {
        self.key.verify(binding)
    }

    fn authenticated_order(&self, binding: &Binding) -> OicResult<AuthenticatedOrder> {
        self.key.verify(binding)?;
        Ok(self.order.clone())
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
