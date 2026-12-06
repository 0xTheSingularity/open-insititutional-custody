//! Differential tests: the hand-written BCS codec, digests and addresses
//! against `sui-sdk-types =0.5.0` (Mysten Labs) and `bcs =0.1.6`.
//!
//! Run with `cargo test -p oic-adapter-sui --test differential`. The
//! reference crates are dev-dependencies only; production code never links
//! them.

mod common;

use common::*;
use oic_adapter_api::*;
use oic_adapter_sui::tx::*;
use oic_adapter_sui::*;
use proptest::prelude::*;
use sui_sdk_types as sui;

fn to_ref(tx: &TransactionData) -> sui::Transaction {
    let arg = |a: &Argument| match *a {
        Argument::Gas => sui::Argument::Gas,
        Argument::Input(i) => sui::Argument::Input(i),
        Argument::Result(i) => sui::Argument::Result(i),
        Argument::NestedResult(i, j) => sui::Argument::NestedResult(i, j),
    };
    let oref = |o: &ObjectRef| sui::ObjectReference::new(sui::Address::new(o.object_id), o.version, sui::Digest::new(o.digest));
    let inputs = tx
        .inputs
        .iter()
        .map(|i| match i {
            CallArg::Pure(v) => sui::Input::Pure(v.clone()),
            CallArg::ImmOrOwned(o) => sui::Input::ImmutableOrOwned(oref(o)),
        })
        .collect();
    let commands = tx
        .commands
        .iter()
        .map(|c| match c {
            Command::TransferObjects { objects, address } => sui::Command::TransferObjects(sui::TransferObjects { objects: objects.iter().map(arg).collect(), address: arg(address) }),
            Command::SplitCoins { coin, amounts } => sui::Command::SplitCoins(sui::SplitCoins { coin: arg(coin), amounts: amounts.iter().map(arg).collect() }),
            Command::MergeCoins { destination, sources } => sui::Command::MergeCoins(sui::MergeCoins { coin: arg(destination), coins_to_merge: sources.iter().map(arg).collect() }),
        })
        .collect();
    sui::Transaction {
        kind: sui::TransactionKind::ProgrammableTransaction(sui::ProgrammableTransaction { inputs, commands }),
        sender: sui::Address::new(tx.sender),
        gas_payment: sui::GasPayment { objects: tx.gas.objects.iter().map(oref).collect(), owner: sui::Address::new(tx.gas.owner), price: tx.gas.price, budget: tx.gas.budget },
        expiration: match tx.expiration {
            Expiration::None => sui::TransactionExpiration::None,
            Expiration::Epoch(e) => sui::TransactionExpiration::Epoch(e),
        },
    }
}

fn check(tx: &TransactionData) {
    let ours = tx.encode();
    let reference = to_ref(tx);
    assert_eq!(ours, ::bcs::to_bytes(&reference).unwrap(), "BCS differs");
    assert_eq!(::bcs::from_bytes::<sui::Transaction>(&ours).unwrap(), reference);
    assert_eq!(transaction_digest(&ours), reference.digest().into_inner(), "transaction digest differs");
    assert_eq!(signing_digest(&ours), reference.signing_digest(), "intent signing digest differs");
}

#[test]
fn built_candidate_matches_sui_sdk_types() {
    let fx = fixture();
    let c = fx.build();
    let tx = tx_of(&c);
    check(&tx);

    // The signed transaction encodes as sui-sdk-types `SignedTransaction`
    // (TransactionData then Vec<UserSignature>), and the user signature is
    // the reference `flag || sig || pk` form.
    let sig = sign(&fx.sk, c.signing_payloads[0].message_or_digest.as_slice());
    let signed = SuiAdapter.assemble_signed_transaction(&c, &fx.key, &[sig]).unwrap();
    let reference: sui::SignedTransaction = ::bcs::from_bytes(signed.signed_bytes.as_slice()).unwrap();
    assert_eq!(reference.transaction, to_ref(&tx));
    let [user] = reference.signatures.as_slice() else { panic!("one signature") };
    assert_eq!(user.scheme(), sui::SignatureScheme::Ed25519);
    assert_eq!(::bcs::to_bytes(&reference).unwrap(), signed.signed_bytes.0);
    assert_eq!(signed.chain_tx_id.as_str(), reference.transaction.digest().to_string());
}

#[test]
fn ed25519_address_matches_reference() {
    for seed in [1u8, 7, 200] {
        let pk = signing_key(seed).verifying_key().to_bytes();
        assert_eq!(ed25519_address(&pk), sui::Ed25519PublicKey::new(pk).derive_address().into_inner());
    }
}

fn arb_arg() -> impl Strategy<Value = Argument> {
    prop_oneof![
        Just(Argument::Gas),
        proptest::arbitrary::any::<u16>().prop_map(Argument::Input),
        proptest::arbitrary::any::<u16>().prop_map(Argument::Result),
        (proptest::arbitrary::any::<u16>(), proptest::arbitrary::any::<u16>()).prop_map(|(i, j)| Argument::NestedResult(i, j)),
    ]
}

fn arb_ref() -> impl Strategy<Value = ObjectRef> {
    (proptest::arbitrary::any::<[u8; 32]>(), proptest::arbitrary::any::<u64>(), proptest::arbitrary::any::<[u8; 32]>())
        .prop_map(|(object_id, version, digest)| ObjectRef { object_id, version, digest })
}

fn arb_tx() -> impl Strategy<Value = TransactionData> {
    let input = prop_oneof![proptest::collection::vec(proptest::arbitrary::any::<u8>(), 0..200).prop_map(CallArg::Pure), arb_ref().prop_map(CallArg::ImmOrOwned)];
    let command = prop_oneof![
        (proptest::collection::vec(arb_arg(), 0..3), arb_arg()).prop_map(|(objects, address)| Command::TransferObjects { objects, address }),
        (arb_arg(), proptest::collection::vec(arb_arg(), 0..3)).prop_map(|(coin, amounts)| Command::SplitCoins { coin, amounts }),
        (arb_arg(), proptest::collection::vec(arb_arg(), 0..3)).prop_map(|(destination, sources)| Command::MergeCoins { destination, sources }),
    ];
    (
        proptest::collection::vec(input, 0..4),
        proptest::collection::vec(command, 0..4),
        proptest::arbitrary::any::<[u8; 32]>(),
        proptest::collection::vec(arb_ref(), 0..3),
        proptest::arbitrary::any::<([u8; 32], u64, u64)>(),
        proptest::option::of(proptest::arbitrary::any::<u64>()),
    )
        .prop_map(|(inputs, commands, sender, objects, (owner, price, budget), exp)| TransactionData {
            inputs,
            commands,
            sender,
            gas: GasPayment { objects, owner, price, budget },
            expiration: exp.map_or(Expiration::None, Expiration::Epoch),
        })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]
    /// Random transactions in the supported subset agree with sui-sdk-types
    /// on BCS bytes, decoding and both digests.
    #[test]
    fn random_transactions_agree_with_sui_sdk_types(tx in arb_tx()) {
        check(&tx);
        prop_assert_eq!(TransactionData::decode(&tx.encode()).unwrap(), tx);
    }
}
