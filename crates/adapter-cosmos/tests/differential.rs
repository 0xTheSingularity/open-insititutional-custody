//! Differential tests: the hand-written Cosmos codec against reference libraries.
//!
//! Run with `cargo test -p oic-adapter-cosmos --test differential`. The
//! references are dev-dependencies only and never ship in the adapter:
//! `cosmos-sdk-proto =0.27.0` with `prost =0.13.5` for the `cosmos.tx.v1beta1`
//! types, and `bech32 =0.11.0` for addresses. Each test builds the same value
//! on both sides and requires identical bytes, then decodes each side's bytes
//! with the other.

mod common;

use common::*;
use cosmos_sdk_proto::cosmos::bank::v1beta1::MsgSend as PMsgSend;
use cosmos_sdk_proto::cosmos::base::v1beta1::Coin as PCoin;
use cosmos_sdk_proto::cosmos::crypto::secp256k1::PubKey as PPubKey;
use cosmos_sdk_proto::cosmos::tx::v1beta1::{mode_info, AuthInfo as PAuthInfo, Fee as PFee, ModeInfo, SignDoc as PSignDoc, SignerInfo as PSignerInfo, TxBody as PTxBody, TxRaw as PTxRaw};
use cosmos_sdk_proto::Any as PAny;
use oic_adapter_api::ChainAdapter;
use oic_adapter_cosmos::tx::*;
use oic_adapter_cosmos::*;
use proptest::prelude::*;
use prost::Message;
use sha2::{Digest, Sha256};

fn pcoin(c: &Coin) -> PCoin {
    PCoin { denom: c.denom.clone(), amount: c.amount.clone() }
}

fn pany(a: &Any) -> PAny {
    PAny { type_url: a.type_url.clone(), value: a.value.clone() }
}

fn their_body(b: &TxBody) -> PTxBody {
    PTxBody { messages: b.messages.iter().map(pany).collect(), memo: b.memo.clone(), timeout_height: b.timeout_height, extension_options: vec![], non_critical_extension_options: vec![] }
}

// The reference type still carries the deprecated `tip` field; it must be set to build the struct.
#[allow(deprecated)]
fn their_auth(a: &AuthInfo) -> PAuthInfo {
    PAuthInfo {
        signer_infos: a
            .signer_infos
            .iter()
            .map(|s| PSignerInfo { public_key: Some(pany(&s.public_key)), mode_info: Some(ModeInfo { sum: Some(mode_info::Sum::Single(mode_info::Single { mode: s.mode as i32 })) }), sequence: s.sequence })
            .collect(),
        fee: Some(PFee { amount: a.fee.amount.iter().map(pcoin).collect(), gas_limit: a.fee.gas_limit, payer: a.fee.payer.clone(), granter: a.fee.granter.clone() }),
        tip: None,
    }
}

#[test]
fn built_candidate_matches_cosmos_sdk_proto_byte_for_byte() {
    let fx = fixture();
    let c = fx.build();
    let bytes = c.native_unsigned_bytes.as_slice();
    // Decode with the reference and re-encode: identical bytes.
    let theirs = PSignDoc::decode(bytes).unwrap();
    assert_eq!(theirs.encode_to_vec(), bytes);
    assert_eq!(theirs.chain_id, CHAIN_ID);
    assert_eq!(theirs.account_number, ACCOUNT_NUMBER);
    let body = PTxBody::decode(theirs.body_bytes.as_slice()).unwrap();
    assert_eq!(body.encode_to_vec(), theirs.body_bytes);
    let [msg] = body.messages.as_slice() else { panic!("one message") };
    assert_eq!(msg.type_url, "/cosmos.bank.v1beta1.MsgSend");
    let send = PMsgSend::decode(msg.value.as_slice()).unwrap();
    assert_eq!(send.from_address, fx.wallet_bech32());
    assert_eq!(send.amount, vec![PCoin { denom: DENOM.into(), amount: AMOUNT.to_string() }]);
    let auth = PAuthInfo::decode(theirs.auth_info_bytes.as_slice()).unwrap();
    assert_eq!(auth.encode_to_vec(), theirs.auth_info_bytes);
    assert_eq!(auth.signer_infos[0].sequence, SEQUENCE);
    let pk = PPubKey::decode(auth.signer_infos[0].public_key.as_ref().unwrap().value.as_slice()).unwrap();
    assert_eq!(pk.key, fx.pk.to_vec());
    // Payload is SHA-256 of the SignDoc the reference serializes.
    assert_eq!(c.signing_payloads[0].message_or_digest.as_slice(), Sha256::digest(theirs.encode_to_vec()).as_slice());
    // The broadcast TxRaw decodes with the reference and hashes to the tx id.
    let sig = sign(&fx.sk, c.signing_payloads[0].message_or_digest.as_slice());
    let signed = CosmosAdapter.assemble_signed_transaction(&c, &fx.key, std::slice::from_ref(&sig)).unwrap();
    let raw = PTxRaw::decode(signed.signed_bytes.as_slice()).unwrap();
    assert_eq!(raw.encode_to_vec(), signed.signed_bytes.0);
    assert_eq!(raw.signatures, vec![sig.bytes.0]);
    assert_eq!(signed.chain_tx_id.as_str(), hex::encode_upper(Sha256::digest(&signed.signed_bytes.0)));
}

#[test]
fn bech32_matches_reference_crate() {
    let hrp = bech32::Hrp::parse(PREFIX).unwrap();
    for seed in 0u8..32 {
        let data: Vec<u8> = (0..20).map(|i| seed.wrapping_mul(31).wrapping_add(i)).collect();
        let ours = address::encode(PREFIX, &data);
        assert_eq!(ours, bech32::encode::<bech32::Bech32>(hrp, &data).unwrap());
        let (h, d) = bech32::decode(&ours).unwrap();
        assert_eq!((h, d), (hrp, data.clone()));
        assert_eq!(address::decode(PREFIX, &ours).unwrap(), data);
        // A bech32m string with the same payload is valid for the reference's
        // generic decoder but must be refused by ours.
        let m = bech32::encode::<bech32::Bech32m>(hrp, &data).unwrap();
        assert!(address::decode(PREFIX, &m).is_err());
    }
}

prop_compose! {
    fn arb_coin()(denom in "[a-z]{3,8}", amount in 0u128..u128::MAX) -> Coin {
        Coin { denom, amount: amount.to_string() }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]
    /// Random SignDocs encode identically on both sides and cross-decode.
    #[test]
    fn random_sign_docs_agree_with_prost(
        from in "[a-z0-9]{1,40}", to in "[a-z0-9]{1,40}", coins in proptest::collection::vec(arb_coin(), 0..3),
        memo in "[ -~]{0,20}", timeout in any::<u64>(), seq in any::<u64>(), gas in any::<u64>(), acct in any::<u64>(),
        chain in "[a-z0-9-]{1,20}", key in proptest::collection::vec(any::<u8>(), 33), fee in proptest::collection::vec(arb_coin(), 0..2),
        payer in "[a-z0-9]{0,10}", granter in "[a-z0-9]{0,10}", nmsg in 0usize..3,
    ) {
        let send = MsgSend { from_address: from, to_address: to, amount: coins };
        prop_assert_eq!(send.encode(), PMsgSend { from_address: send.from_address.clone(), to_address: send.to_address.clone(), amount: send.amount.iter().map(pcoin).collect() }.encode_to_vec());
        let body = TxBody { messages: vec![Any { type_url: MSG_SEND_TYPE_URL.into(), value: send.encode() }; nmsg], memo, timeout_height: timeout };
        let auth = AuthInfo {
            signer_infos: vec![SignerInfo { public_key: encode_secp256k1_pubkey(&key), mode: SIGN_MODE_DIRECT, sequence: seq }],
            fee: Fee { amount: fee, gas_limit: gas, payer, granter },
        };
        prop_assert_eq!(body.encode(), their_body(&body).encode_to_vec());
        prop_assert_eq!(auth.encode(), their_auth(&auth).encode_to_vec());
        prop_assert_eq!(encode_secp256k1_pubkey(&key).value, PPubKey { key: key.clone() }.encode_to_vec());
        let doc = SignDoc { body_bytes: body.encode(), auth_info_bytes: auth.encode(), chain_id: chain, account_number: acct };
        let theirs = PSignDoc { body_bytes: doc.body_bytes.clone(), auth_info_bytes: doc.auth_info_bytes.clone(), chain_id: doc.chain_id.clone(), account_number: acct };
        let bytes = doc.encode();
        prop_assert_eq!(&bytes, &theirs.encode_to_vec());
        prop_assert_eq!(SignDoc::decode(&theirs.encode_to_vec()).unwrap(), doc);
        prop_assert_eq!(TxBody::decode(&their_body(&body).encode_to_vec()).unwrap(), body);
        prop_assert_eq!(AuthInfo::decode(&their_auth(&auth).encode_to_vec()).unwrap(), auth);
    }
}
