//! P2TR key-path wallets: how a `rawtr()` wallet builds, signs and checks a
//! spend, and what it refuses. Each spend is checked against two
//! independent implementations: rust-bitcoin 0.32 (PSBT, BIP-341 sighash,
//! BIP-340 verification, vsize, addresses, genesis hashes) and
//! libbitcoinconsensus 26.0 with the taproot flags (script verification).
//!
//! Not audited; never use with real funds.
//!
//! Verify: `cargo test --locked -p oic-adapter-bitcoin --test taproot`

mod common;

use bitcoin::hashes::Hash;
use bitcoin::secp256k1::{schnorr, Message, Secp256k1, XOnlyPublicKey};
use common::*;
use oic_adapter_api::*;
use oic_adapter_bitcoin::address::{address_to_script, script_to_address, AddressNetwork};
use oic_adapter_bitcoin::network::{chain_profile, BitcoinNetwork};
use oic_adapter_bitcoin::psbt::Psbt;
use oic_adapter_bitcoin::tx::{OutPoint, Transaction, TxIn, TxOut, SIGHASH_ALL, SIGHASH_DEFAULT};
use oic_adapter_bitcoin::*;
use oic_domain_types::*;
use proptest::prelude::*;

fn code<T: std::fmt::Debug>(r: OicResult<T>) -> ErrorCode {
    r.unwrap_err().code
}

/// libbitcoinconsensus verification of every input of `signed` with all
/// flags including taproot; `spent` lists every spent output in input order.
pub fn consensus_verify_all(signed: &[u8], spent: &[(Vec<u8>, u64)]) -> Result<(), String> {
    let utxos: Vec<bitcoinconsensus::Utxo> = spent
        .iter()
        .map(|(s, v)| bitcoinconsensus::Utxo { script_pubkey: s.as_ptr(), script_pubkey_len: s.len() as u32, value: *v as i64 })
        .collect();
    for (i, (s, v)) in spent.iter().enumerate() {
        bitcoinconsensus::verify_with_flags(s, *v, signed, Some(&utxos), i, bitcoinconsensus::VERIFY_ALL_PRE_TAPROOT | bitcoinconsensus::VERIFY_TAPROOT)
            .map_err(|e| format!("input {i}: {e:?}"))?;
    }
    Ok(())
}

#[test]
fn p2tr_spend_matches_rust_bitcoin_and_passes_consensus_script_verification() {
    let fx = fixture_taproot();
    let c = fx.build();
    let v = fx.verify(&c).unwrap();
    assert!(c.signing_payloads.iter().all(|p| p.scheme_id == SCHEME_TAPROOT && p.native_signing_context == SIGNING_CONTEXT_P2TR));
    let DecodedOperation::DirectTransfer { native_detail, .. } = &v.decoded else { panic!("a transfer") };
    let detail: BitcoinNativeDetail = oic_canonical_encoding::from_canonical_bytes(native_detail.as_slice()).unwrap();
    assert_eq!(detail.sighash_type, "SIGHASH_DEFAULT");
    assert!(detail.descriptor.starts_with("rawtr("));

    let reference = bitcoin::psbt::Psbt::deserialize(c.native_unsigned_bytes.as_slice()).unwrap();
    assert_eq!(reference.serialize(), c.native_unsigned_bytes.0);
    let prevouts: Vec<bitcoin::TxOut> = reference.inputs.iter().map(|i| i.witness_utxo.clone().unwrap()).collect();
    let mut cache = bitcoin::sighash::SighashCache::new(&reference.unsigned_tx);
    for (i, p) in c.signing_payloads.iter().enumerate() {
        assert_eq!(reference.inputs[i].sighash_type.unwrap().to_u32(), SIGHASH_DEFAULT);
        let h = cache.taproot_key_spend_signature_hash(i, &bitcoin::sighash::Prevouts::All(&prevouts), bitcoin::TapSighashType::Default).unwrap();
        assert_eq!(h.to_byte_array().as_slice(), p.message_or_digest.as_slice(), "input {i} BIP-341 digest");
    }

    let signed = BitcoinAdapter.assemble_signed_transaction(&c, &fx.key, &fx.sign(&c)).unwrap();
    let vs = BitcoinAdapter.verify_signed_transaction(&signed, &c, &fx.key).unwrap();
    assert_eq!(vs.verified_signers, vec![fx.key.public_key.bytes.clone()]);
    let tx: bitcoin::Transaction = bitcoin::consensus::deserialize(signed.signed_bytes.as_slice()).unwrap();
    assert_eq!(tx.compute_txid().to_string(), signed.chain_tx_id.as_str());
    let secp = Secp256k1::verification_only();
    let key = XOnlyPublicKey::from_slice(fx.key.public_key.bytes.as_slice()).unwrap();
    for (i, input) in tx.input.iter().enumerate() {
        assert_eq!(input.witness.len(), 1, "key-path witness is the signature alone");
        let sig = schnorr::Signature::from_slice(&input.witness[0]).unwrap();
        let msg = Message::from_digest_slice(c.signing_payloads[i].message_or_digest.as_slice()).unwrap();
        secp.verify_schnorr(&sig, &msg, &key).expect("rust-bitcoin verifies the BIP-340 signature");
    }
    // Fee estimation is exact for key-path witnesses.
    let scripts: Vec<&[u8]> = tx.output.iter().map(|o| o.script_pubkey.as_bytes()).collect();
    assert_eq!(tx.vsize() as u64, max_vsize_taproot(tx.input.len(), &scripts));
    assert_eq!(detail.fee_sats, FEE_RATE * max_vsize_taproot(tx.input.len(), &scripts));

    let spent: Vec<(Vec<u8>, u64)> = prevouts.iter().map(|o| (o.script_pubkey.to_bytes(), o.value.to_sat())).collect();
    consensus_verify_all(signed.signed_bytes.as_slice(), &spent).expect("libbitcoinconsensus accepts the P2TR key-path spend");

    // Control: one flipped bit in the signature fails consensus.
    let mut bad = tx.clone();
    let mut w = bad.input[0].witness.to_vec();
    w[0][10] ^= 1;
    bad.input[0].witness = bitcoin::Witness::from_slice(&w);
    assert!(consensus_verify_all(&bitcoin::consensus::serialize(&bad), &spent).is_err());
}

#[test]
fn p2tr_refuses_other_sighash_types_sighash_bytes_wrong_schemes_and_bad_signatures() {
    let fx = fixture_taproot();
    let c = fx.build();
    // A PSBT asking for SIGHASH_ALL on a P2TR input (A26).
    let mut psbt = Psbt::decode(c.native_unsigned_bytes.as_slice()).unwrap();
    psbt.inputs[0].sighash_type = Some(SIGHASH_ALL);
    let mut all = c.clone();
    all.native_unsigned_bytes = Bytes(psbt.encode());
    assert_eq!(code(fx.verify(&all)), ErrorCode::UnsupportedCapability);
    assert_eq!(code(BitcoinAdapter.signing_payloads(&all.native_unsigned_bytes, &fx.key)), ErrorCode::UnsupportedCapability);

    let good = fx.sign(&c);
    // 65 bytes: an explicit sighash byte.
    let mut with_byte = good.clone();
    with_byte[0].bytes.0.push(0x01);
    assert_eq!(code(BitcoinAdapter.assemble_signed_transaction(&c, &fx.key, &with_byte)), ErrorCode::UnsupportedCapability);
    // An ECDSA-scheme signature, and a tampered BIP-340 signature.
    let mut ecdsa = good.clone();
    ecdsa[0].scheme = SCHEME;
    assert_eq!(code(BitcoinAdapter.assemble_signed_transaction(&c, &fx.key, &ecdsa)), ErrorCode::InvalidSignature);
    let mut tampered = good.clone();
    tampered[0].bytes.0[40] ^= 1;
    assert_eq!(code(BitcoinAdapter.assemble_signed_transaction(&c, &fx.key, &tampered)), ErrorCode::InvalidSignature);
    // A witness with an extra item (annex or script path) is refused.
    let signed = BitcoinAdapter.assemble_signed_transaction(&c, &fx.key, &good).unwrap();
    let mut tx = Transaction::decode(signed.signed_bytes.as_slice()).unwrap();
    tx.inputs[0].witness.push(vec![0x50, 0x00]);
    let forged = SignedTransaction { signed_bytes: Bytes(tx.encode()), ..signed.clone() };
    assert_eq!(code(BitcoinAdapter.verify_signed_transaction(&forged, &c, &fx.key)), ErrorCode::InvalidSignature);
}

#[test]
fn p2tr_wallet_needs_a_profile_that_accepts_p2tr_and_p2wpkh_keeps_working() {
    let mut fx = fixture_taproot();
    fx.profile.accepted_versions = vec![VERSION_PSBT_P2WPKH.into()];
    assert_eq!(code(BitcoinAdapter.build_candidate(&fx.build_ctx())), ErrorCode::UnsupportedCapability);
    // The P2WPKH fixture under a profile that accepts both still spends.
    let mut wpkh = fixture();
    wpkh.profile.accepted_versions = vec![VERSION_PSBT_P2WPKH.into(), VERSION_PSBT_P2TR.into()];
    let c = wpkh.build();
    assert!(c.signing_payloads.iter().all(|p| p.scheme_id == SCHEME && p.native_signing_context == SIGNING_CONTEXT));
    BitcoinAdapter.assemble_signed_transaction(&c, &wpkh.key, &wpkh.sign(&c)).unwrap();
}

#[test]
fn p2tr_rbf_replacement_spends_the_same_inputs_at_a_higher_fee() {
    let fx = fixture_taproot();
    let first = fx.build();
    let mut bump = fixture_taproot();
    bump.evidence.items.insert(evidence::KEY_FEE_RATE.into(), Bytes((FEE_RATE * 3).to_be_bytes().to_vec()));
    let mut ctx = bump.build_ctx();
    ctx.candidate_revision = 2;
    let second = BitcoinAdapter.build_candidate(&ctx).unwrap();
    let (a, b) = (Psbt::decode(first.native_unsigned_bytes.as_slice()).unwrap().tx, Psbt::decode(second.native_unsigned_bytes.as_slice()).unwrap().tx);
    assert_eq!(a.inputs.iter().map(|i| i.prevout).collect::<Vec<_>>(), b.inputs.iter().map(|i| i.prevout).collect::<Vec<_>>());
    assert!(a.inputs.iter().chain(&b.inputs).all(|i| i.sequence == tx::SEQUENCE_RBF));
    let fee = |t: &Transaction| UTXO_A - t.outputs.iter().map(|o| o.value).sum::<u64>();
    assert_eq!(fee(&b), 3 * fee(&a));
    assert_ne!(a.txid(), b.txid());
}

/// `build_fee_replacement` on a P2TR spend keeps the inputs and destination,
/// pays at least the incremental relay fee more, and the threshold-signed
/// bump passes libbitcoinconsensus with taproot flags.
#[test]
fn p2tr_fee_bump_spends_the_same_inputs_at_a_higher_fee_and_passes_consensus() {
    let fx = fixture_taproot();
    let original = fx.build();
    let mut ctx = fx.build_ctx();
    ctx.candidate_id = CandidateId::unchecked("btc-tr-cand-r2");
    ctx.candidate_revision = 2;
    let bump = BitcoinAdapter.build_fee_replacement(&ctx, &original).unwrap();
    let (a, b) = (Psbt::decode(original.native_unsigned_bytes.as_slice()).unwrap(), Psbt::decode(bump.native_unsigned_bytes.as_slice()).unwrap());
    assert_eq!(a.tx.inputs.iter().map(|i| i.prevout).collect::<Vec<_>>(), b.tx.inputs.iter().map(|i| i.prevout).collect::<Vec<_>>());
    assert!(b.tx.inputs.iter().all(|i| i.sequence == tx::SEQUENCE_RBF));
    assert_eq!(a.tx.outputs[0], b.tx.outputs[0], "the destination output is unchanged");
    let fee = |t: &Transaction| UTXO_A - t.outputs.iter().map(|o| o.value).sum::<u64>();
    let scripts: Vec<&[u8]> = b.tx.outputs.iter().map(|o| o.script_pubkey.as_slice()).collect();
    let vsize = max_vsize_taproot(b.tx.inputs.len(), &scripts);
    // Key-path witnesses have a fixed size, so the rate rises with the fee.
    assert!(fee(&b.tx) >= fee(&a.tx) + INCREMENTAL_RELAY_FEE_RATE * vsize, "{} -> {}", fee(&a.tx), fee(&b.tx));
    assert_ne!(a.tx.txid(), b.tx.txid());
    assert!(bump.signing_payloads.iter().all(|p| p.scheme_id == SCHEME_TAPROOT));

    let signed = BitcoinAdapter.assemble_signed_transaction(&bump, &fx.key, &fx.sign(&bump)).unwrap();
    BitcoinAdapter.verify_signed_transaction(&signed, &bump, &fx.key).unwrap();
    let spent: Vec<(Vec<u8>, u64)> = b.inputs.iter().map(|i| { let u = i.witness_utxo.clone().unwrap(); (u.script_pubkey, u.value) }).collect();
    consensus_verify_all(signed.signed_bytes.as_slice(), &spent).expect("libbitcoinconsensus accepts the P2TR bump");
}

#[test]
fn p2tr_addresses_match_rust_bitcoin_on_every_network() {
    let fx = fixture_taproot();
    let key = XOnlyPublicKey::from_slice(fx.key.public_key.bytes.as_slice()).unwrap();
    let tweaked = bitcoin::key::TweakedPublicKey::dangerous_assume_tweaked(key);
    assert_eq!(bitcoin::ScriptBuf::new_p2tr_tweaked(tweaked).as_bytes(), fx.wallet.address.as_slice());
    for (ours, theirs, prefix) in [
        (AddressNetwork::Mainnet, bitcoin::Network::Bitcoin, "bc1p"),
        (AddressNetwork::Testnet, bitcoin::Network::Signet, "tb1p"),
        (AddressNetwork::Regtest, bitcoin::Network::Regtest, "bcrt1p"),
    ] {
        let reference = bitcoin::Address::p2tr_tweaked(tweaked, theirs).to_string();
        let shown = script_to_address(fx.wallet.address.as_slice(), ours).unwrap();
        assert_eq!(shown, reference);
        assert!(shown.starts_with(prefix));
        assert_eq!(address_to_script(&reference, ours).unwrap(), fx.wallet.address.0);
    }
}

#[test]
fn network_profiles_bind_rust_bitcoins_genesis_hashes_and_mainnet_needs_mainnet_enabled() {
    for (ours, theirs) in [
        (BitcoinNetwork::Signet, bitcoin::Network::Signet),
        (BitcoinNetwork::Testnet4, bitcoin::Network::Testnet4),
        (BitcoinNetwork::Regtest, bitcoin::Network::Regtest),
        (BitcoinNetwork::Mainnet, bitcoin::Network::Bitcoin),
    ] {
        let genesis = bitcoin::blockdata::constants::genesis_block(theirs).block_hash();
        assert_eq!(genesis.to_byte_array(), ours.genesis(), "{ours:?}");
        assert_eq!(genesis.to_string(), ours.genesis_display_hex());
        let p = chain_profile(ours, &[VERSION_PSBT_P2WPKH, VERSION_PSBT_P2TR], true).unwrap();
        assert_eq!(p.network_binding.as_slice(), ours.genesis());
        assert_eq!(p.network_id.as_str(), ours.network_id());
    }
    // Off by default: mainnet is refused, the testnets are not.
    assert_eq!(code(chain_profile(BitcoinNetwork::Mainnet, &[VERSION_PSBT_P2TR], false)), ErrorCode::PolicyDenied);
    assert_eq!(chain_profile(BitcoinNetwork::Testnet4, &[VERSION_PSBT_P2TR], false).unwrap().network_id.as_str(), "bitcoin-testnet4");
    assert!(!chain_profile(BitcoinNetwork::Signet, &[VERSION_PSBT_P2TR], false).unwrap().accepted_trust_levels.contains(&EvidenceTrustLevel::DevelopmentSimulator));
    assert!(!chain_profile(BitcoinNetwork::Mainnet, &[VERSION_PSBT_P2TR], true).unwrap().accepted_trust_levels.contains(&EvidenceTrustLevel::SingleProvider));
    assert_eq!(code(chain_profile(BitcoinNetwork::Signet, &["psbt-v0-p2sh"], false)), ErrorCode::UnsupportedCapability);
    assert_eq!(BitcoinNetwork::Mainnet.address_network(), AddressNetwork::Mainnet);
    assert_eq!(BitcoinNetwork::Testnet4.address_network(), AddressNetwork::Testnet);
}

/// An arbitrary transaction with one arbitrary spent output per input.
fn arb_tx_and_spent() -> impl Strategy<Value = (Transaction, Vec<TxOut>)> {
    let input = (any::<[u8; 32]>(), 0u32..10, any::<u32>()).prop_map(|(txid, vout, sequence)| TxIn { prevout: OutPoint { txid, vout }, script_sig: vec![], sequence, witness: vec![] });
    let output = || (0u64..=tx::MAX_MONEY, proptest::collection::vec(any::<u8>(), 0..60)).prop_map(|(value, script_pubkey)| TxOut { value, script_pubkey });
    (any::<i32>(), proptest::collection::vec((input, output()), 1..5), proptest::collection::vec(output(), 1..5), any::<u32>()).prop_map(
        |(version, ins, outputs, lock_time)| {
            let (inputs, spent): (Vec<TxIn>, Vec<TxOut>) = ins.into_iter().unzip();
            (Transaction { version, inputs, outputs, lock_time }, spent)
        },
    )
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    /// The BIP-341 key-path SIGHASH_DEFAULT digest of arbitrary
    /// transactions and spent outputs agrees with rust-bitcoin.
    #[test]
    fn taproot_key_path_sighash_matches_rust_bitcoin((tx, spent) in arb_tx_and_spent(), idx in 0usize..5) {
        let reference: bitcoin::Transaction = bitcoin::consensus::deserialize(&tx.encode()).unwrap();
        let prevouts: Vec<bitcoin::TxOut> = spent
            .iter()
            .map(|o| bitcoin::TxOut { value: bitcoin::Amount::from_sat(o.value), script_pubkey: bitcoin::ScriptBuf::from_bytes(o.script_pubkey.clone()) })
            .collect();
        let i = idx % tx.inputs.len();
        let h = bitcoin::sighash::SighashCache::new(&reference)
            .taproot_key_spend_signature_hash(i, &bitcoin::sighash::Prevouts::All(&prevouts), bitcoin::TapSighashType::Default)
            .unwrap();
        prop_assert_eq!(h.to_byte_array(), tx.taproot_key_path_sighash_default(i, &spent).unwrap());
    }
}
