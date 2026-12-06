//! Differential tests: the adapter's PSBT codec, transaction serialization,
//! txid, BIP-143 sighash, witness signatures and addresses are checked
//! against the independent `bitcoin` crate (rust-bitcoin 0.32, dev-only).
//!
//! Run with `cargo test -p oic-adapter-bitcoin --test differential`.

mod common;

use bitcoin::hashes::Hash;
use bitcoin::secp256k1::{Message, Secp256k1};
use common::*;
use oic_adapter_api::*;
use oic_adapter_bitcoin::address::{address_to_script, script_to_address, AddressNetwork};
use oic_adapter_bitcoin::tx::{OutPoint, Transaction, TxIn, TxOut};
use oic_adapter_bitcoin::*;
use oic_domain_types::*;
use proptest::prelude::*;

fn built(amount: u128) -> (Fx, Candidate) {
    let mut fx = fixture();
    fx.intent.operation = IntentOperation::AssetTransfer {
        asset_id: fx.asset.asset_id.clone(),
        amount_base_units: Amount(amount),
        destination_id: fx.destination.destination_id.clone(),
        destination_version: fx.destination.version,
    };
    let c = fx.build();
    (fx, c)
}

#[test]
fn psbt_sighash_and_signed_tx_match_rust_bitcoin() {
    let secp = Secp256k1::verification_only();
    for amount in [AMOUNT, 180_000] {
        let (fx, c) = built(amount);
        let bytes = c.native_unsigned_bytes.as_slice();
        let reference = bitcoin::psbt::Psbt::deserialize(bytes).expect("rust-bitcoin parses the candidate PSBT");
        assert_eq!(reference.serialize(), bytes, "rust-bitcoin re-serializes the candidate byte for byte");
        let unsigned = reference.unsigned_tx.clone();
        assert_eq!(unsigned.input.len(), c.signing_payloads.len());

        let mut cache = bitcoin::sighash::SighashCache::new(&unsigned);
        for (i, p) in c.signing_payloads.iter().enumerate() {
            let input = &reference.inputs[i];
            assert_eq!(input.sighash_type.unwrap().to_u32(), 1);
            let utxo = input.witness_utxo.as_ref().unwrap();
            let h = cache
                .p2wpkh_signature_hash(i, &utxo.script_pubkey, utxo.value, bitcoin::EcdsaSighashType::All)
                .unwrap();
            assert_eq!(h.to_byte_array().as_slice(), p.message_or_digest.as_slice(), "input {i} BIP-143 digest");
        }

        let signed = BitcoinAdapter.assemble_signed_transaction(&c, &fx.key, &fx.sign(&c)).unwrap();
        let tx: bitcoin::Transaction = bitcoin::consensus::deserialize(signed.signed_bytes.as_slice()).unwrap();
        assert_eq!(bitcoin::consensus::serialize(&tx), signed.signed_bytes.0);
        assert_eq!(tx.compute_txid().to_string(), signed.chain_tx_id.as_str());
        assert_eq!(tx.compute_txid(), unsigned.compute_txid());
        let mut cache = bitcoin::sighash::SighashCache::new(&tx);
        for (i, input) in tx.input.iter().enumerate() {
            let utxo = reference.inputs[i].witness_utxo.as_ref().unwrap();
            let sig = bitcoin::ecdsa::Signature::from_slice(&input.witness[0]).unwrap();
            assert_eq!(sig.sighash_type, bitcoin::EcdsaSighashType::All);
            let pk = bitcoin::PublicKey::from_slice(&input.witness[1]).unwrap();
            assert_eq!(bitcoin::ScriptBuf::new_p2wpkh(&pk.wpubkey_hash().unwrap()), utxo.script_pubkey);
            let h = cache.p2wpkh_signature_hash(i, &utxo.script_pubkey, utxo.value, bitcoin::EcdsaSighashType::All).unwrap();
            secp.verify_ecdsa(&Message::from_digest(h.to_byte_array()), &sig.signature, &pk.inner).expect("rust-bitcoin verifies the witness");
        }
    }
}

#[test]
fn wallet_script_and_addresses_match_rust_bitcoin() {
    let fx = fixture();
    let pk = bitcoin::PublicKey::from_slice(&fx.desc.public_key).unwrap();
    let reference = bitcoin::ScriptBuf::new_p2wpkh(&pk.wpubkey_hash().unwrap());
    assert_eq!(reference.as_bytes(), fx.desc.script_pubkey().as_slice());

    let mut scripts = vec![fx.desc.script_pubkey(), dest_script()];
    let mut p2pkh = vec![0x76, 0xa9, 0x14];
    p2pkh.extend_from_slice(&[0x31; 20]);
    p2pkh.extend_from_slice(&[0x88, 0xac]);
    scripts.push(p2pkh);
    let mut p2sh = vec![0xa9, 0x14];
    p2sh.extend_from_slice(&[0x42; 20]);
    p2sh.push(0x87);
    scripts.push(p2sh);
    let mut p2wsh = vec![0x00, 0x20];
    p2wsh.extend_from_slice(&[0x53; 32]);
    scripts.push(p2wsh);
    for (ours, theirs) in [
        (AddressNetwork::Mainnet, bitcoin::Network::Bitcoin),
        (AddressNetwork::Testnet, bitcoin::Network::Testnet),
        (AddressNetwork::Regtest, bitcoin::Network::Regtest),
    ] {
        for s in &scripts {
            let reference = bitcoin::Address::from_script(bitcoin::Script::from_bytes(s), theirs).unwrap().to_string();
            assert_eq!(script_to_address(s, ours).unwrap(), reference);
            assert_eq!(&address_to_script(&reference, ours).unwrap(), s);
        }
    }
}

fn arb_tx() -> impl Strategy<Value = Transaction> {
    let input = (any::<[u8; 32]>(), 0u32..10, any::<u32>(), proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..80), 0..3))
        .prop_map(|(txid, vout, sequence, witness)| TxIn { prevout: OutPoint { txid, vout }, script_sig: vec![], sequence, witness });
    let output = (0u64..=tx::MAX_MONEY, proptest::collection::vec(any::<u8>(), 0..60)).prop_map(|(value, script_pubkey)| TxOut { value, script_pubkey });
    (any::<i32>(), proptest::collection::vec(input, 1..5), proptest::collection::vec(output, 1..5), any::<u32>())
        .prop_map(|(version, inputs, outputs, lock_time)| Transaction { version, inputs, outputs, lock_time })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    /// Serialization, txid and the P2WPKH SIGHASH_ALL digest of arbitrary
    /// transactions agree with rust-bitcoin.
    #[test]
    fn arbitrary_transactions_match_rust_bitcoin(tx in arb_tx(), idx in 0usize..5, key_hash in any::<[u8; 20]>(), value in 0u64..=tx::MAX_MONEY) {
        let bytes = tx.encode();
        let reference: bitcoin::Transaction = bitcoin::consensus::deserialize(&bytes).unwrap();
        prop_assert_eq!(bitcoin::consensus::serialize(&reference), bytes.clone());
        prop_assert_eq!(reference.compute_txid().to_byte_array(), tx.txid());
        if tx.has_witness() {
            prop_assert_eq!(Transaction::decode(&bytes).unwrap(), tx.clone());
        }
        let i = idx % tx.inputs.len();
        let spk = bitcoin::ScriptBuf::from_bytes(oic_adapter_bitcoin::script::p2wpkh_script(&key_hash));
        let h = bitcoin::sighash::SighashCache::new(&reference)
            .p2wpkh_signature_hash(i, &spk, bitcoin::Amount::from_sat(value), bitcoin::EcdsaSighashType::All)
            .unwrap();
        prop_assert_eq!(h.to_byte_array(), tx.p2wpkh_sighash_all(i, &key_hash, value).unwrap());
    }
}
