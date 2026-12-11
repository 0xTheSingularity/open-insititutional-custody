//! Tests for the pre-signed Cosmos exit (`oic_adapter_cosmos::exit`).
//!
//! Run with `cargo test -p oic-adapter-cosmos --test exit`. The exit is the
//! Cosmos form of the super wallet exit (uvm spec R31, ruling "no cosmos exit
//! via drand"): the wallet key signs an authz `MsgGrant` of `MsgSend` to the
//! user's exit address, with no `timeout_height`. A drand time lock hides
//! the signed transaction until the exit delay ends. After it lands, the
//! exit key signs a `MsgExec` that sweeps the wallet.
//!
//! These tests cover the transaction shapes only. The time lock, the order
//! of re-signing at each sequence and the keep-alive are outside this crate.

mod common;

use common::*;
use cosmos_sdk_proto::cosmos::authz::v1beta1::{GenericAuthorization as PGeneric, Grant as PGrant, MsgExec as PMsgExec, MsgGrant as PMsgGrant};
use cosmos_sdk_proto::cosmos::bank::v1beta1::MsgSend as PMsgSend;
use cosmos_sdk_proto::cosmos::tx::v1beta1::{SignDoc as PSignDoc, TxBody as PTxBody, TxRaw as PTxRaw};
use cosmos_sdk_proto::Timestamp as PTimestamp;
use k256::ecdsa::SigningKey;
use oic_adapter_api::*;
use oic_adapter_cosmos::exit::*;
use oic_adapter_cosmos::tx::*;
use oic_adapter_cosmos::*;
use oic_domain_types::*;
use prost::Message;

const FEE_FLOAT: &str = "20000";
const EXIT_FEE: &str = "6000";

fn exit_sk() -> SigningKey {
    signing_key(9)
}

fn exit_address() -> [u8; 20] {
    address::account_address(&compressed(&exit_sk()))
}

fn coin(amount: &str) -> Coin {
    Coin { denom: DENOM.into(), amount: amount.into() }
}

fn grant_params(fx: &Fx) -> ExitGrantParams {
    ExitGrantParams {
        chain_id: CHAIN_ID.into(),
        bech32_prefix: PREFIX.into(),
        wallet_key: fx.pk,
        exit_address: exit_address(),
        account_number: ACCOUNT_NUMBER,
        sequence: SEQUENCE,
        fee: coin(EXIT_FEE),
        gas_limit: GAS_LIMIT,
        fee_float: coin(FEE_FLOAT),
        expiration: None,
    }
}

fn signed_grant(fx: &Fx, p: &ExitGrantParams) -> Vec<u8> {
    let g = ExitGrant::build(p).expect("build exit grant");
    let sig = sign(&fx.sk, &g.digest());
    g.assemble(sig.bytes.as_slice()).expect("assemble exit grant")
}

fn body_of(tx_raw: &[u8]) -> TxBody {
    TxBody::decode(&TxRaw::decode(tx_raw).unwrap().body_bytes).unwrap()
}

#[test]
fn exit_grant_signs_assembles_and_reads_back() {
    let fx = fixture();
    let p = grant_params(&fx);
    let raw = signed_grant(&fx, &p);
    let read = read_exit_grant(&raw, PREFIX, CHAIN_ID, ACCOUNT_NUMBER).expect("read back");
    assert_eq!(read.params, p);
    assert_eq!(read.tx_hash, tx_hash(&raw));
    assert_eq!(read.granter(), fx.wallet_bech32());
    assert_eq!(read.grantee(), address::encode(PREFIX, &exit_address()));
}

#[test]
fn exit_grant_has_no_timeout_height_and_a_tx_with_one_is_not_an_exit() {
    let fx = fixture();
    let p = grant_params(&fx);
    let raw = signed_grant(&fx, &p);
    assert_eq!(body_of(&raw).timeout_height, 0, "an exit must not expire before the user lands it");

    // The same grant with a timeout, signed by the wallet key, is refused by the reader.
    let g = ExitGrant::build(&p).unwrap();
    let mut doc = SignDoc::decode(&g.sign_doc_bytes()).unwrap();
    let mut body = TxBody::decode(&doc.body_bytes).unwrap();
    body.timeout_height = 1_100;
    doc.body_bytes = body.encode();
    let sig = sign(&fx.sk, &sha2_256(&doc.encode()));
    let raw = TxRaw { body_bytes: doc.body_bytes, auth_info_bytes: doc.auth_info_bytes, signatures: vec![sig.bytes.0] }.encode();
    let e = read_exit_grant(&raw, PREFIX, CHAIN_ID, ACCOUNT_NUMBER).expect_err("a timeout is not an exit");
    assert!(e.detail.contains("timeout_height"), "{e:?}");
}

#[test]
fn exit_grant_matches_cosmos_sdk_proto_byte_for_byte() {
    let fx = fixture();
    for expiration in [None, Some(Timestamp { seconds: 4_102_444_800, nanos: 0 }), Some(Timestamp { seconds: 1_800_000_000, nanos: 7 })] {
        let p = ExitGrantParams { expiration, ..grant_params(&fx) };
        let g = ExitGrant::build(&p).unwrap();
        let doc = PSignDoc::decode(g.sign_doc_bytes().as_slice()).unwrap();
        assert_eq!(doc.encode_to_vec(), g.sign_doc_bytes());
        let body = PTxBody::decode(doc.body_bytes.as_slice()).unwrap();
        assert_eq!(body.encode_to_vec(), doc.body_bytes);
        assert_eq!(body.timeout_height, 0);
        assert_eq!(body.messages.len(), 2);
        assert_eq!(body.messages[0].type_url, MSG_GRANT_TYPE_URL);
        let grant = PMsgGrant::decode(body.messages[0].value.as_slice()).unwrap();
        assert_eq!(grant.encode_to_vec(), body.messages[0].value);
        assert_eq!(grant.granter, fx.wallet_bech32());
        assert_eq!(grant.grantee, address::encode(PREFIX, &exit_address()));
        let PGrant { authorization, expiration: their_exp } = grant.grant.unwrap();
        let auth = authorization.unwrap();
        assert_eq!(auth.type_url, GENERIC_AUTHORIZATION_TYPE_URL);
        assert_eq!(PGeneric::decode(auth.value.as_slice()).unwrap().msg, MSG_SEND_TYPE_URL);
        assert_eq!(their_exp, expiration.map(|t| PTimestamp { seconds: t.seconds, nanos: t.nanos }));
        assert_eq!(body.messages[1].type_url, MSG_SEND_TYPE_URL);
        let float = PMsgSend::decode(body.messages[1].value.as_slice()).unwrap();
        assert_eq!(float.from_address, fx.wallet_bech32());
        assert_eq!(float.to_address, address::encode(PREFIX, &exit_address()));
        assert_eq!(float.amount.len(), 1);
        assert_eq!(float.amount[0].amount, FEE_FLOAT);
        // The reference library builds the same body bytes from the same values.
        let theirs = PTxBody { messages: body.messages.clone(), memo: String::new(), timeout_height: 0, extension_options: vec![], non_critical_extension_options: vec![] };
        assert_eq!(theirs.encode_to_vec(), doc.body_bytes);
    }
}

#[test]
fn the_chain_adapter_still_refuses_an_exit_grant() {
    let fx = fixture();
    let c = fx.build();
    let g = ExitGrant::build(&grant_params(&fx)).unwrap();
    let mut bad = c.clone();
    bad.native_unsigned_bytes = Bytes(g.sign_doc_bytes());
    bad.signing_payloads = CosmosAdapter.signing_payloads(&bad.native_unsigned_bytes, &fx.key).unwrap();
    let e = CosmosAdapter.verify_candidate(&bad, &AuthorizationTarget::Intent(&fx.intent), &fx.vctx()).expect_err("A27");
    assert_eq!(e.code, ErrorCode::UnsupportedCapability, "{e:?}");
    assert!(e.detail.contains(MSG_GRANT_TYPE_URL), "{e:?}");
}

#[test]
fn check_sign_doc_accepts_only_the_exact_exit_grant() {
    let fx = fixture();
    let p = grant_params(&fx);
    let good = ExitGrant::build(&p).unwrap().sign_doc_bytes();
    ExitGrant::check_sign_doc(&p, &good).expect("the exact exit grant passes");

    let attacker = [0xee; 20];
    let other = |f: &dyn Fn(&mut ExitGrantParams)| {
        let mut q = p.clone();
        f(&mut q);
        ExitGrant::build(&q).unwrap().sign_doc_bytes()
    };
    for (name, bytes) in [
        ("another grantee", other(&|q| q.exit_address = attacker)),
        ("another sequence", other(&|q| q.sequence += 1)),
        ("another account number", other(&|q| q.account_number += 1)),
        ("another chain", other(&|q| q.chain_id = "cosmoshub-4".into())),
        ("a bigger fee float", other(&|q| q.fee_float = coin("20001"))),
        ("an expiration", other(&|q| q.expiration = Some(Timestamp { seconds: 1_800_000_000, nanos: 0 }))),
        ("another fee", other(&|q| q.fee = coin("6001"))),
    ] {
        assert!(ExitGrant::check_sign_doc(&p, &bytes).is_err(), "{name}");
    }

    // Edits of the body that the builder never makes.
    let edit = |f: &dyn Fn(&mut TxBody, &mut AuthInfo)| {
        let mut doc = SignDoc::decode(&good).unwrap();
        let mut body = TxBody::decode(&doc.body_bytes).unwrap();
        let mut auth = AuthInfo::decode(&doc.auth_info_bytes).unwrap();
        f(&mut body, &mut auth);
        doc.body_bytes = body.encode();
        doc.auth_info_bytes = auth.encode();
        doc.encode()
    };
    let drain = MsgSend { from_address: fx.wallet_bech32(), to_address: address::encode(PREFIX, &attacker), amount: vec![coin("1")] };
    for (name, bytes) in [
        ("an extra send", edit(&|b, _| b.messages.push(Any { type_url: MSG_SEND_TYPE_URL.into(), value: drain.encode() }))),
        ("no fee float", edit(&|b, _| b.messages.truncate(1))),
        ("a memo", edit(&|b, _| b.memo = "x".into())),
        ("a timeout", edit(&|b, _| b.timeout_height = 5)),
        ("a fee granter", edit(&|_, a| a.fee.granter = address::encode(PREFIX, &attacker))),
    ] {
        assert!(ExitGrant::check_sign_doc(&p, &bytes).is_err(), "{name}");
    }
}

#[test]
fn assemble_needs_a_low_s_signature_of_the_wallet_key() {
    let fx = fixture();
    let g = ExitGrant::build(&grant_params(&fx)).unwrap();
    let good = sign(&fx.sk, &g.digest());
    g.assemble(good.bytes.as_slice()).unwrap();

    let by_exit_key = sign(&exit_sk(), &g.digest());
    assert_eq!(g.assemble(by_exit_key.bytes.as_slice()).unwrap_err().code, ErrorCode::InvalidSignature);

    let sig = k256::ecdsa::Signature::from_slice(good.bytes.as_slice()).unwrap();
    let (r, s) = sig.split_scalars();
    let high = k256::ecdsa::Signature::from_scalars(r, -*s).unwrap();
    assert_eq!(g.assemble(&high.to_bytes()).unwrap_err().code, ErrorCode::InvalidSignature);
    assert_eq!(g.assemble(&[0u8; 63]).unwrap_err().code, ErrorCode::InvalidSignature);
}

#[test]
fn read_exit_grant_checks_the_signature_chain_and_account_number() {
    let fx = fixture();
    let raw = signed_grant(&fx, &grant_params(&fx));
    assert!(read_exit_grant(&raw, PREFIX, "cosmoshub-4", ACCOUNT_NUMBER).is_err(), "other chain id");
    assert!(read_exit_grant(&raw, PREFIX, CHAIN_ID, ACCOUNT_NUMBER + 1).is_err(), "other account number");
    assert!(read_exit_grant(&raw, "osmo", CHAIN_ID, ACCOUNT_NUMBER).is_err(), "other prefix");
    let mut tx = TxRaw::decode(&raw).unwrap();
    tx.signatures[0][5] ^= 1;
    assert!(read_exit_grant(&tx.encode(), PREFIX, CHAIN_ID, ACCOUNT_NUMBER).is_err(), "bad signature");
    tx.signatures.clear();
    assert!(read_exit_grant(&tx.encode(), PREFIX, CHAIN_ID, ACCOUNT_NUMBER).is_err(), "no signature");
}

#[test]
fn build_refuses_parameters_the_chain_would_refuse() {
    let fx = fixture();
    let p = grant_params(&fx);
    let bad = |f: &dyn Fn(&mut ExitGrantParams)| {
        let mut q = p.clone();
        f(&mut q);
        ExitGrant::build(&q).expect_err("must refuse")
    };
    // x/authz: "granter and grantee cannot be same".
    bad(&|q| q.exit_address = address::account_address(&fx.pk));
    bad(&|q| q.gas_limit = 0);
    bad(&|q| q.fee_float = coin("0"));
    bad(&|q| q.fee_float = coin("01"));
    bad(&|q| q.fee = Coin { denom: String::new(), amount: "5".into() });
    bad(&|q| q.chain_id = String::new());
    bad(&|q| q.bech32_prefix = String::new());
    // Not a compressed point: an uncompressed prefix byte, and x >= p.
    bad(&|q| q.wallet_key = [4u8; 33]);
    bad(&|q| {
        q.wallet_key = [0xff; 33];
        q.wallet_key[0] = 2;
    });
    bad(&|q| q.expiration = Some(Timestamp { seconds: 1, nanos: 1_000_000_000 }));
    bad(&|q| q.expiration = Some(Timestamp { seconds: -1, nanos: 0 }));
    bad(&|q| q.expiration = Some(Timestamp { seconds: 253_402_300_800, nanos: 0 }));
}

fn sweep_params() -> ExitSweepParams {
    let fx = fixture();
    ExitSweepParams {
        chain_id: CHAIN_ID.into(),
        bech32_prefix: PREFIX.into(),
        exit_key: compressed(&exit_sk()),
        exit_account_number: 99,
        exit_sequence: 0,
        wallet_address: address::account_address(&fx.pk),
        destination: address::encode(PREFIX, &[0x42; 20]),
        amounts: vec![Coin { denom: "ibc/27394FB092D2ECCD56123C74F36E4C1F926001CEADA9CA97EA622B25F41E5EB2".into(), amount: "7".into() }, coin("1000000")],
        fee: coin("5000"),
        gas_limit: GAS_LIMIT,
        timeout_height: 0,
    }
}

#[test]
fn exit_sweep_signs_with_the_exit_key_and_matches_cosmos_sdk_proto() {
    let p = sweep_params();
    let s = ExitSweep::build(&p).expect("build sweep");
    let sig = sign(&exit_sk(), &s.digest());
    let raw = s.assemble(sig.bytes.as_slice()).expect("assemble sweep");
    let tx = PTxRaw::decode(raw.as_slice()).unwrap();
    assert_eq!(tx.encode_to_vec(), raw);
    let body = PTxBody::decode(tx.body_bytes.as_slice()).unwrap();
    let [m] = body.messages.as_slice() else { panic!("one MsgExec") };
    assert_eq!(m.type_url, MSG_EXEC_TYPE_URL);
    let exec = PMsgExec::decode(m.value.as_slice()).unwrap();
    assert_eq!(exec.encode_to_vec(), m.value);
    assert_eq!(exec.grantee, address::encode(PREFIX, &address::account_address(&p.exit_key)));
    let [inner] = exec.msgs.as_slice() else { panic!("one inner MsgSend") };
    assert_eq!(inner.type_url, MSG_SEND_TYPE_URL);
    let send = PMsgSend::decode(inner.value.as_slice()).unwrap();
    assert_eq!(send.from_address, address::encode(PREFIX, &p.wallet_address));
    assert_eq!(send.to_address, p.destination);
    assert_eq!(send.amount.len(), 2);
    // The wallet key cannot sign the sweep.
    let fx = fixture();
    assert!(s.assemble(sign(&fx.sk, &s.digest()).bytes.as_slice()).is_err());
}

#[test]
fn exit_sweep_refuses_coins_the_bank_module_would_refuse() {
    let p = sweep_params();
    let bad = |f: &dyn Fn(&mut ExitSweepParams)| {
        let mut q = p.clone();
        f(&mut q);
        ExitSweep::build(&q).expect_err("must refuse")
    };
    bad(&|q| q.amounts.clear());
    bad(&|q| q.amounts[1].amount = "0".into());
    bad(&|q| q.amounts.reverse());
    bad(&|q| q.amounts[0] = q.amounts[1].clone());
    bad(&|q| q.destination = address::encode("osmo", &[0x42; 20]));
    bad(&|q| q.destination = "cosmos1notanaddress".into());
    bad(&|q| q.wallet_address = address::account_address(&q.exit_key));
    bad(&|q| q.gas_limit = 0);
}

/// A 20-byte account address takes 39 characters after the prefix (the
/// separator, 32 data characters and 6 checksum characters), and bech32
/// strings end at 90 characters. So the longest usable prefix is 51.
#[test]
fn bech32_prefix_must_leave_room_for_a_90_character_address() {
    let fx = fixture();
    let longest = "a".repeat(51);
    let mut p = grant_params(&fx);
    p.bech32_prefix = longest.clone();
    let raw = signed_grant(&fx, &p);
    let read = read_exit_grant(&raw, &longest, CHAIN_ID, ACCOUNT_NUMBER).expect("a 51-character prefix reads back");
    assert_eq!(read.grantee().len(), 90);
    assert_eq!(address::decode(&longest, &read.grantee()).unwrap(), exit_address().to_vec());

    let mut s = sweep_params();
    s.bech32_prefix = longest.clone();
    s.destination = address::encode(&longest, &[0x42; 20]);
    ExitSweep::build(&s).expect("a 51-character prefix builds a sweep");

    let too_long = "a".repeat(52);
    p.bech32_prefix = too_long.clone();
    ExitGrant::build(&p).expect_err("a 52-character prefix makes a 91-character grantee");
    s.bech32_prefix = too_long.clone();
    s.destination = address::encode(&too_long, &[0x42; 20]);
    ExitSweep::build(&s).expect_err("a 52-character prefix makes a 91-character grantee");
}

/// The Cosmos SDK coin amount is a 256-bit `Int` (`MaxBitLen` 256). A sweep
/// moves the whole balance, so it must take every amount the chain holds,
/// not only the amounts that fit a `u128`.
#[test]
fn exit_sweep_accepts_every_amount_the_sdk_int_accepts() {
    const TWO_POW_128: &str = "340282366920938463463374607431768211456";
    const MAX_SDK_INT: &str = "115792089237316195423570985008687907853269984665640564039457584007913129639935";
    const TWO_POW_256: &str = "115792089237316195423570985008687907853269984665640564039457584007913129639936";
    let with = |amount: &str| {
        let mut q = sweep_params();
        q.amounts[1].amount = amount.into();
        ExitSweep::build(&q)
    };
    with(TWO_POW_128).expect("2^128 is a valid SDK amount");
    with(MAX_SDK_INT).expect("2^256 - 1 is the largest SDK amount");
    with(TWO_POW_256).expect_err("2^256 overflows the SDK Int");
    with(&format!("1{MAX_SDK_INT}")).expect_err("79 digits overflow the SDK Int");
    with("01000000").expect_err("a leading zero is not canonical");
    with("1e6").expect_err("only decimal digits");
    with("").expect_err("empty");
}

fn sha2_256(b: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(b).into()
}
