//! Native payload vectors for the RFC 0002 Gate E adapters: Cosmos
//! (`native-cosmos.json`), Sui (`native-sui.json`) and Aptos
//! (`native-aptos.json`).
//!
//! [`build`] returns the three files; `build_native_vectors` in the parent
//! module adds them, so `OIC_REGENERATE_VECTORS=1 cargo test -p
//! oic-golden-vectors --test generate` writes them and the conformance test
//! requires the committed files to equal a fresh build. Each vector is a
//! hand-built transfer the adapter accepts. Its `input` is a field-level JSON
//! description; the `*_from_json` functions rebuild the exact bytes from it,
//! and `tests/native_gate_e.rs` checks those bytes against the reference
//! library named in `differential`.

use super::native_vector;
use oic_adapter_api::*;
use oic_domain_types::*;
use oic_golden_vectors::NativeVector;
use serde_json::{json, Value};
use std::collections::BTreeMap;

fn key(id: &str, scheme: SchemeId, pk: Vec<u8>, network: &str) -> KeyDescriptor {
    KeyDescriptor {
        key_id: KeyId::unchecked(id),
        key_epoch: Epoch(1),
        scheme,
        public_key: PublicKey { scheme, bytes: Bytes(pk) },
        backend_id: "dev".into(),
        backend_commit: "dev".into(),
        participants: vec![],
        threshold: 1,
        institution_id: InstitutionId::unchecked("inst-1"),
        environment_id: EnvironmentId::unchecked("dev"),
        networks: vec![NetworkId::unchecked(network)],
        recovery_profile: "none".into(),
    }
}

fn profile(id: &str, adapter: &str, network: &str, binding: Bytes, version: &str, name: &str) -> ChainProfile {
    ChainProfile { evidence_sources: Vec::new(),
        chain_profile_id: ChainProfileId::unchecked(id),
        adapter_id: AdapterId::unchecked(adapter),
        network_id: NetworkId::unchecked(network),
        network_binding: binding,
        display_name: name.into(),
        accepted_versions: vec![version.into()],
        finality_commitment: "finalized".into(),
        finality_depth: 0,
        max_evidence_age_seconds: 120,
        accepted_trust_levels: vec![EvidenceTrustLevel::DevelopmentSimulator],
    }
}

fn hx(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

fn h32(v: &Value) -> [u8; 32] {
    hx(v).try_into().unwrap()
}

fn num(v: &Value) -> u64 {
    v.as_str().unwrap().parse().unwrap()
}

// ---------------------------------------------------------------------------
// Cosmos
// ---------------------------------------------------------------------------

/// Chain id the Cosmos profile binds.
pub const COSMOS_CHAIN_ID: &str = "theta-testnet-001";

/// The secp256k1 key the Cosmos vector is built for.
pub fn cosmos_signing_key() -> k256::ecdsa::SigningKey {
    k256::ecdsa::SigningKey::from_bytes((&[0x21u8; 32]).into()).unwrap()
}

/// Key descriptor `key-cosmos` for [`cosmos_signing_key`].
pub fn cosmos_key() -> KeyDescriptor {
    let pk = cosmos_signing_key().verifying_key().to_encoded_point(true).as_bytes().to_vec();
    key("key-cosmos", SchemeId::EcdsaSecp256k1Sha256Prehashed, pk, "cosmos-theta")
}

/// The Cosmos chain profile for [`COSMOS_CHAIN_ID`].
pub fn cosmos_profile() -> ChainProfile {
    let b = oic_adapter_cosmos::CosmosNetworkBinding { chain_id: COSMOS_CHAIN_ID.into(), bech32_prefix: "cosmos".into(), native_denom: "uatom".into(), max_timeout_blocks: 100 };
    profile("cosmos-theta-v1", "cosmos", "cosmos-theta", b.to_profile_bytes().unwrap(), oic_adapter_cosmos::VERSION_SIGN_MODE_DIRECT, "Cosmos Hub testnet")
}

/// Field-level description of a single-`MsgSend` `SignDoc`.
pub fn cosmos_json(bytes: &[u8]) -> Value {
    use oic_adapter_cosmos::tx::*;
    let doc = SignDoc::decode(bytes).unwrap();
    let body = TxBody::decode(&doc.body_bytes).unwrap();
    let auth = AuthInfo::decode(&doc.auth_info_bytes).unwrap();
    let [msg] = body.messages.as_slice() else { panic!("one message") };
    let send = MsgSend::decode(&msg.value).unwrap();
    let [signer] = auth.signer_infos.as_slice() else { panic!("one signer") };
    json!({
        "chain_id": doc.chain_id,
        "account_number": doc.account_number.to_string(),
        "messages": [{
            "type_url": msg.type_url,
            "from_address": send.from_address,
            "to_address": send.to_address,
            "amount": send.amount.iter().map(|c| json!({"denom": c.denom, "amount": c.amount})).collect::<Vec<_>>(),
        }],
        "memo": body.memo,
        "timeout_height": body.timeout_height.to_string(),
        "signer": {
            "public_key": hex::encode(decode_secp256k1_pubkey(&signer.public_key).unwrap()),
            "mode": signer.mode,
            "sequence": signer.sequence.to_string(),
        },
        "fee": {
            "amount": auth.fee.amount.iter().map(|c| json!({"denom": c.denom, "amount": c.amount})).collect::<Vec<_>>(),
            "gas_limit": auth.fee.gas_limit.to_string(),
            "payer": auth.fee.payer,
            "granter": auth.fee.granter,
        },
    })
}

/// Inverse of [`cosmos_json`]: the exact `SignDoc` bytes.
pub fn cosmos_from_json(v: &Value) -> Vec<u8> {
    use oic_adapter_cosmos::tx::*;
    let coins = |a: &Value| a.as_array().unwrap().iter().map(|c| Coin { denom: c["denom"].as_str().unwrap().into(), amount: c["amount"].as_str().unwrap().into() }).collect::<Vec<_>>();
    let m = &v["messages"][0];
    let send = MsgSend { from_address: m["from_address"].as_str().unwrap().into(), to_address: m["to_address"].as_str().unwrap().into(), amount: coins(&m["amount"]) };
    let body = TxBody { messages: vec![Any { type_url: m["type_url"].as_str().unwrap().into(), value: send.encode() }], memo: v["memo"].as_str().unwrap().into(), timeout_height: num(&v["timeout_height"]) };
    let s = &v["signer"];
    let auth = AuthInfo {
        signer_infos: vec![SignerInfo { public_key: encode_secp256k1_pubkey(&hx(&s["public_key"])), mode: s["mode"].as_u64().unwrap(), sequence: num(&s["sequence"]) }],
        fee: Fee { amount: coins(&v["fee"]["amount"]), gas_limit: num(&v["fee"]["gas_limit"]), payer: v["fee"]["payer"].as_str().unwrap().into(), granter: v["fee"]["granter"].as_str().unwrap().into() },
    };
    SignDoc { body_bytes: body.encode(), auth_info_bytes: auth.encode(), chain_id: v["chain_id"].as_str().unwrap().into(), account_number: num(&v["account_number"]) }.encode()
}

/// A 1 ATOM send at sequence 7, timeout height 1100.
pub fn cosmos_sign_doc() -> Vec<u8> {
    use oic_adapter_cosmos::address;
    let k = cosmos_key();
    let from = address::encode("cosmos", &address::account_address(k.public_key.bytes.as_slice()));
    cosmos_from_json(&json!({
        "chain_id": COSMOS_CHAIN_ID,
        "account_number": "42",
        "messages": [{
            "type_url": oic_adapter_cosmos::tx::MSG_SEND_TYPE_URL,
            "from_address": from,
            "to_address": address::encode("cosmos", &[0x5a; 20]),
            "amount": [{"denom": "uatom", "amount": "1000000"}],
        }],
        "memo": "",
        "timeout_height": "1100",
        "signer": {"public_key": hex::encode(k.public_key.bytes.as_slice()), "mode": 1, "sequence": "7"},
        "fee": {"amount": [{"denom": "uatom", "amount": "5000"}], "gas_limit": "200000", "payer": "", "granter": ""},
    }))
}

// ---------------------------------------------------------------------------
// Sui
// ---------------------------------------------------------------------------

/// The Ed25519 key the Sui vector is built for.
pub fn sui_signing_key() -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&[0x31; 32])
}

/// Key descriptor for [`sui_signing_key`].
pub fn sui_key() -> KeyDescriptor {
    key("key-sui", SchemeId::Ed25519Pure, sui_signing_key().verifying_key().to_bytes().to_vec(), "sui-testnet")
}

/// The Sui chain profile of the vector.
pub fn sui_profile() -> ChainProfile {
    let b = oic_adapter_sui::SuiNetworkBinding { chain_identifier: Bytes(vec![0x4c; 32]), max_expiration_epochs: 2 };
    profile("sui-testnet-v1", "sui", "sui-testnet", b.to_profile_bytes().unwrap(), oic_adapter_sui::VERSION_TRANSACTION_DATA_V1, "Sui testnet")
}

fn sui_arg_json(a: &oic_adapter_sui::tx::Argument) -> Value {
    use oic_adapter_sui::tx::Argument::*;
    match *a {
        Gas => json!("gas"),
        Input(i) => json!({"input": i}),
        Result(i) => json!({"result": i}),
        NestedResult(i, j) => json!({"nested_result": [i, j]}),
    }
}

fn sui_arg(v: &Value) -> oic_adapter_sui::tx::Argument {
    use oic_adapter_sui::tx::Argument;
    let n = |x: &Value| x.as_u64().unwrap() as u16;
    if v == "gas" {
        Argument::Gas
    } else if let Some(i) = v.get("input") {
        Argument::Input(n(i))
    } else if let Some(i) = v.get("result") {
        Argument::Result(n(i))
    } else {
        Argument::NestedResult(n(&v["nested_result"][0]), n(&v["nested_result"][1]))
    }
}

/// Field-level description of a programmable `TransactionData::V1`.
pub fn sui_json(bytes: &[u8]) -> Value {
    use oic_adapter_sui::tx::*;
    let tx = TransactionData::decode(bytes).unwrap();
    let oref = |o: &ObjectRef| json!({"object_id": hex::encode(o.object_id), "version": o.version.to_string(), "digest": hex::encode(o.digest)});
    let args = |a: &[Argument]| a.iter().map(sui_arg_json).collect::<Vec<_>>();
    json!({
        "inputs": tx.inputs.iter().map(|i| match i {
            CallArg::Pure(p) => json!({"pure": hex::encode(p)}),
            CallArg::ImmOrOwned(o) => json!({"imm_or_owned": oref(o)}),
        }).collect::<Vec<_>>(),
        "commands": tx.commands.iter().map(|c| match c {
            Command::SplitCoins { coin, amounts } => json!({"split_coins": {"coin": sui_arg_json(coin), "amounts": args(amounts)}}),
            Command::TransferObjects { objects, address } => json!({"transfer_objects": {"objects": args(objects), "address": sui_arg_json(address)}}),
            Command::MergeCoins { destination, sources } => json!({"merge_coins": {"destination": sui_arg_json(destination), "sources": args(sources)}}),
        }).collect::<Vec<_>>(),
        "sender": hex::encode(tx.sender),
        "gas": {
            "objects": tx.gas.objects.iter().map(oref).collect::<Vec<_>>(),
            "owner": hex::encode(tx.gas.owner),
            "price": tx.gas.price.to_string(),
            "budget": tx.gas.budget.to_string(),
        },
        "expiration": match tx.expiration { Expiration::None => json!(null), Expiration::Epoch(e) => json!({"epoch": e.to_string()}) },
    })
}

/// Inverse of [`sui_json`]: the exact BCS bytes.
pub fn sui_from_json(v: &Value) -> Vec<u8> {
    use oic_adapter_sui::tx::*;
    let oref = |o: &Value| ObjectRef { object_id: h32(&o["object_id"]), version: num(&o["version"]), digest: h32(&o["digest"]) };
    let args = |a: &Value| a.as_array().unwrap().iter().map(sui_arg).collect::<Vec<_>>();
    let inputs = v["inputs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| match i.get("pure") {
            Some(p) => CallArg::Pure(hx(p)),
            None => CallArg::ImmOrOwned(oref(&i["imm_or_owned"])),
        })
        .collect();
    let commands = v["commands"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| {
            if let Some(s) = c.get("split_coins") {
                Command::SplitCoins { coin: sui_arg(&s["coin"]), amounts: args(&s["amounts"]) }
            } else if let Some(t) = c.get("transfer_objects") {
                Command::TransferObjects { objects: args(&t["objects"]), address: sui_arg(&t["address"]) }
            } else {
                let m = &c["merge_coins"];
                Command::MergeCoins { destination: sui_arg(&m["destination"]), sources: args(&m["sources"]) }
            }
        })
        .collect();
    let g = &v["gas"];
    TransactionData {
        inputs,
        commands,
        sender: h32(&v["sender"]),
        gas: GasPayment { objects: g["objects"].as_array().unwrap().iter().map(oref).collect(), owner: h32(&g["owner"]), price: num(&g["price"]), budget: num(&g["budget"]) },
        expiration: if v["expiration"].is_null() { Expiration::None } else { Expiration::Epoch(num(&v["expiration"]["epoch"])) },
    }
    .encode()
}

/// 1 SUI split off the gas coin and sent, gas from one owned coin, expiring after epoch 302.
pub fn sui_transaction() -> Vec<u8> {
    let sender = hex::encode(oic_adapter_sui::tx::ed25519_address(&sui_signing_key().verifying_key().to_bytes()));
    sui_from_json(&json!({
        "inputs": [{"pure": hex::encode(1_000_000_000u64.to_le_bytes())}, {"pure": hex::encode([0x5a; 32])}],
        "commands": [
            {"split_coins": {"coin": "gas", "amounts": [{"input": 0}]}},
            {"transfer_objects": {"objects": [{"nested_result": [0, 0]}], "address": {"input": 1}}},
        ],
        "sender": sender,
        "gas": {"objects": [{"object_id": hex::encode([0xa1; 32]), "version": "17", "digest": hex::encode([1; 32])}], "owner": sender, "price": "750", "budget": "5000000"},
        "expiration": {"epoch": "302"},
    }))
}

// ---------------------------------------------------------------------------
// Aptos
// ---------------------------------------------------------------------------

/// The Ed25519 key the Aptos vector is built for.
pub fn aptos_signing_key() -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&[0x41; 32])
}

/// Key descriptor for [`aptos_signing_key`].
pub fn aptos_key() -> KeyDescriptor {
    key("key-aptos", SchemeId::Ed25519Pure, aptos_signing_key().verifying_key().to_bytes().to_vec(), "aptos-testnet")
}

/// The Aptos testnet chain profile of the vector.
pub fn aptos_profile() -> ChainProfile {
    let b = oic_adapter_aptos::AptosNetworkBinding { chain_id: 2, max_expiration_secs: 600 };
    profile("aptos-testnet-v1", "aptos", "aptos-testnet", b.to_profile_bytes().unwrap(), oic_adapter_aptos::VERSION_RAW_TRANSACTION, "Aptos testnet")
}

/// Field-level description of a `RawTransaction`.
pub fn aptos_json(bytes: &[u8]) -> Value {
    let raw = oic_adapter_aptos::tx::RawTransaction::decode(bytes).unwrap();
    json!({
        "sender": hex::encode(raw.sender),
        "sequence_number": raw.sequence_number.to_string(),
        "entry_function": {
            "module_address": hex::encode(raw.payload.module_address),
            "module_name": raw.payload.module_name,
            "function": raw.payload.function,
            "args": raw.payload.args.iter().map(hex::encode).collect::<Vec<_>>(),
        },
        "max_gas_amount": raw.max_gas_amount.to_string(),
        "gas_unit_price": raw.gas_unit_price.to_string(),
        "expiration_timestamp_secs": raw.expiration_timestamp_secs.to_string(),
        "chain_id": raw.chain_id,
    })
}

/// Inverse of [`aptos_json`]: the exact BCS bytes.
pub fn aptos_from_json(v: &Value) -> Vec<u8> {
    use oic_adapter_aptos::tx::*;
    let f = &v["entry_function"];
    RawTransaction {
        sender: h32(&v["sender"]),
        sequence_number: num(&v["sequence_number"]),
        payload: EntryFunction {
            module_address: h32(&f["module_address"]),
            module_name: f["module_name"].as_str().unwrap().into(),
            function: f["function"].as_str().unwrap().into(),
            args: f["args"].as_array().unwrap().iter().map(hx).collect(),
        },
        max_gas_amount: num(&v["max_gas_amount"]),
        gas_unit_price: num(&v["gas_unit_price"]),
        expiration_timestamp_secs: num(&v["expiration_timestamp_secs"]),
        chain_id: v["chain_id"].as_u64().unwrap() as u8,
    }
    .encode()
}

/// 1.5 APT via `0x1::aptos_account::transfer` at sequence 11 on testnet.
pub fn aptos_raw_transaction() -> Vec<u8> {
    use oic_adapter_aptos::tx::*;
    RawTransaction {
        sender: ed25519_authentication_key(&aptos_signing_key().verifying_key().to_bytes()),
        sequence_number: 11,
        payload: EntryFunction::apt_transfer(&[0x5a; 32], 150_000_000),
        max_gas_amount: 2_000,
        gas_unit_price: 100,
        expiration_timestamp_secs: 1_700_000_600,
        chain_id: 2,
    }
    .encode()
}

/// The three Gate E native vector files.
pub fn build() -> BTreeMap<String, Vec<NativeVector>> {
    let cosmos = cosmos_sign_doc();
    let sui = sui_transaction();
    let aptos = aptos_raw_transaction();
    let mut out = BTreeMap::new();
    out.insert(
        "native-cosmos.json".to_string(),
        vec![native_vector(
            "cosmos-sign-mode-direct-msgsend",
            &oic_adapter_cosmos::CosmosAdapter,
            &cosmos_profile(),
            cosmos_json(&cosmos),
            &cosmos,
            &cosmos_key(),
            "cosmos-sdk-proto =0.27.0 / prost =0.13.5 SignDoc decode+encode",
        )],
    );
    out.insert(
        "native-sui.json".to_string(),
        vec![native_vector(
            "sui-programmable-split-transfer",
            &oic_adapter_sui::SuiAdapter,
            &sui_profile(),
            sui_json(&sui),
            &sui,
            &sui_key(),
            "sui-sdk-types =0.5.0 Transaction BCS and signing_digest",
        )],
    );
    out.insert(
        "native-aptos.json".to_string(),
        vec![native_vector(
            "aptos-account-transfer",
            &oic_adapter_aptos::AptosAdapter,
            &aptos_profile(),
            aptos_json(&aptos),
            &aptos,
            &aptos_key(),
            "independent SHA3-256 signing message; BCS checked against aptos-sdk =0.8.1 in crates/adapter-aptos/reference",
        )],
    );
    out
}
