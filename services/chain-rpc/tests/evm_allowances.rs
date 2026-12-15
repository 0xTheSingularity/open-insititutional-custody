//! Allowance inventory and proxy detection against a live node (audit
//! 0001-08): the evidence path reads every allowance the reconciler's logs
//! ever named at the evidence block, so an allowance changed without a log
//! is the chain's value, Permit2 allowances (the standing authority an
//! EIP-712 Permit2 permit grants, A20) are refused like ERC-20 ones,
//! and an EIP-2535 diamond is revealed by the loupe probe.
//!
//! Fixtures: contracts/test/AllowanceFixtures.sol. Needs `anvil`, `forge`
//! and `cast`; skips with a notice when absent.

use ed25519_dalek::SigningKey as AuditKey;
use oic_adapter_evm::evidence::{allowances_key, diamond_facets, loupe_key, AllowanceEntry, PERMIT2_ADDRESS};
use oic_domain_types::*;
use oic_service_broadcaster::Commitment;
use oic_service_reconciler::*;
use std::sync::Arc;

mod common;
use common::{artifact, connect, deploy, hex_addr, tool, Anvil, RELAYER_ADDRESS};

fn send(url: &str, to: &[u8; 20], signature: &str, args: &[&str]) {
    let to = hex_addr(to);
    let mut a = vec!["send", "--rpc-url", url, "--unlocked", "--from", RELAYER_ADDRESS, to.as_str(), signature];
    a.extend_from_slice(args);
    tool("cast", &a).unwrap();
}

fn word(v: u128) -> Bytes {
    let mut w = vec![0u8; 32];
    w[16..].copy_from_slice(&v.to_be_bytes());
    Bytes(w)
}

#[test]
fn live_allowances_follow_the_chain_not_the_logs() {
    let Some(anvil) = Anvil::start() else {
        eprintln!("SKIPPED: the `anvil` binary is not installed; install Foundry to run this test");
        return;
    };
    if tool("forge", &["--version"]).is_none() || tool("cast", &["--version"]).is_none() {
        eprintln!("SKIPPED: `forge`/`cast` are not installed; install Foundry to run this test");
        return;
    }
    let url = anvil.url.clone();
    let client = connect(&url);
    let profile = client.profile();
    let owner: [u8; 20] = hex::decode(RELAYER_ADDRESS.trim_start_matches("0x")).unwrap().try_into().unwrap();

    let token = deploy(&url, &artifact("AllowanceFixtures.sol", "SilentAllowanceToken"), "");
    // Permit2's allowance code at Permit2's canonical address.
    let permit2_impl = deploy(&url, &artifact("AllowanceFixtures.sol", "Permit2Allowances"), "");
    let runtime = tool("cast", &["code", "--rpc-url", &url, &hex_addr(&permit2_impl)]).unwrap();
    tool("cast", &["rpc", "--rpc-url", &url, "anvil_setCode", &hex_addr(&PERMIT2_ADDRESS), &runtime]).unwrap();
    let facet_arg = tool("cast", &["abi-encode", "constructor(address)", &hex_addr(&token)]).unwrap();
    let diamond = deploy(&url, &artifact("AllowanceFixtures.sol", "MiniDiamond"), &facet_arg);
    let spoofer = deploy(&url, &artifact("AllowanceFixtures.sol", "ApprovalSpoofer"), "");
    let hostile = artifact("AllowanceFixtures.sol", "HostileAllowance");
    let huge = deploy(&url, &hostile, &tool("cast", &["abi-encode", "constructor(bool)", "true"]).unwrap());
    let burner = deploy(&url, &hostile, &tool("cast", &["abi-encode", "constructor(bool)", "false"]).unwrap());

    let dir = tempfile::tempdir().unwrap();
    let reconciler = Reconciler::open(
        Arc::new(OperationsStore::open(&dir.path().join("operations.json")).unwrap()),
        InstitutionId::unchecked("live-institution"),
        EnvironmentId::unchecked("live-env"),
        KeyId::unchecked("live-reconciler"),
        AuditKey::from_bytes(&[45; 32]),
    )
    .unwrap();
    let asset = |id: &str, kind: AssetKind| Asset {
        asset_id: AssetId::unchecked(id),
        network_id: profile.network_id.clone(),
        asset: kind,
        decimals: 18,
        symbol: id.to_uppercase(),
        behavior: AssetBehaviorProfile::Standard,
    };
    let erc20 = |c: [u8; 20]| AssetKind::Erc20 { contract: Bytes(c.to_vec()) };
    // The silent token and the two hostile contracts are registered assets,
    // so their revoked pairs are read live; the spoofer is not.
    let assets = vec![
        asset("native-evm", AssetKind::Native),
        asset("silent", erc20(token)),
        asset("huge", erc20(huge)),
        asset("burner", erc20(burner)),
    ];
    reconciler
        .enroll(
            DepositAddress {
                deposit_address_id: DepositAddressId::unchecked("live-owner"),
                institution_id: InstitutionId::unchecked("live-institution"),
                environment_id: EnvironmentId::unchecked("live-env"),
                vault_id: VaultId::unchecked("live-vault"),
                chain_wallet_id: Some(ChainWalletId::unchecked("live-owner-wallet")),
                chain_profile_id: profile.chain_profile_id.clone(),
                network_id: profile.network_id.clone(),
                address: Bytes(owner.to_vec()),
                address_display: RELAYER_ADDRESS.into(),
                custody: AddressCustody::Controlled,
                supported_assets: assets.iter().map(|a| a.asset_id.clone()).collect(),
                routing_reference: None,
                state: DepositAddressState::Active,
                created_at: UnixSeconds(1),
                retired_at: None,
            },
            &assets,
            Amount(100),
        )
        .unwrap();

    let (a, b, c, d, e) = ([0xa1u8; 20], [0xb2u8; 20], [0xc3u8; 20], [0xd4u8; 20], [0xe5u8; 20]);
    // A: approved with a log, then spent to zero without one.
    send(&url, &token, "approve(address,uint256)", &[&hex_addr(&a), "100"]);
    send(&url, &token, "approveSilently(address,uint256)", &[&hex_addr(&a), "0"]);
    // C: granted and revoked with logs, then raised again without one.
    send(&url, &token, "approve(address,uint256)", &[&hex_addr(&c), "50"]);
    send(&url, &token, "approve(address,uint256)", &[&hex_addr(&c), "0"]);
    // E: only zero-value logs, as anyone can cause on an OpenZeppelin token
    // with transferFrom(owner, to, 0): never read, so never extra work.
    send(&url, &token, "approve(address,uint256)", &[&hex_addr(&e), "0"]);
    send(&url, &token, "approveSilently(address,uint256)", &[&hex_addr(&c), "7"]);
    // B: a Permit2 allowance; D: an allowance no log ever named.
    send(&url, &PERMIT2_ADDRESS, "approve(address,address,uint160,uint48)", &[&hex_addr(&token), &hex_addr(&b), "5", "1"]);
    send(&url, &token, "approveSilently(address,uint256)", &[&hex_addr(&d), "9"]);
    // A contract with no allowance() names the wallet in a zero-value log: it
    // cannot be read and must not block evidence.
    send(&url, &spoofer, "spoof(address,address,uint256)", &[RELAYER_ADDRESS, &hex_addr(&a), "0"]);
    // Registered tokens that granted and revoked, then answer 100 KB or burn
    // all their gas, are contained to their pair: bounded reads, the logged
    // zero kept.
    for hostile in [&huge, &burner] {
        send(&url, hostile, "spoof(address,address,uint256)", &[RELAYER_ADDRESS, &hex_addr(&a), "5"]);
        send(&url, hostile, "spoof(address,address,uint256)", &[RELAYER_ADDRESS, &hex_addr(&a), "0"]);
    }

    let inventory = |reconciler: &Reconciler| {
        let bundle = client.build_evidence(&[owner], &[], None, Commitment::Latest).unwrap();
        reconciler.sync(&client).unwrap();
        let pairs = reconciler.allowance_pairs(&profile.chain_profile_id, &owner, &bundle.state).unwrap();
        let mut bundle = bundle;
        let inv = client.live_allowance_inventory(&owner, &pairs, &bundle.state).unwrap();
        bundle.items.insert(allowances_key(&owner), Bytes(oic_canonical_encoding::canonical_bytes(&inv).unwrap()));
        (inv, bundle)
    };
    let (inv, bundle) = inventory(&reconciler);
    // The unregistered spoofer's zero-value log adds no pair to read.
    let head = client.build_evidence(&[owner], &[], None, Commitment::Latest).unwrap().state;
    reconciler.sync(&client).unwrap();
    let pairs = reconciler.allowance_pairs(&profile.chain_profile_id, &owner, &head).unwrap();
    assert!(pairs.pairs.iter().all(|p| p.token.as_slice() != spoofer && p.spender.as_slice() != e), "{pairs:?}");
    assert!(pairs.pairs.iter().any(|p| p.token.as_slice() == huge) && pairs.pairs.iter().any(|p| p.token.as_slice() == burner));
    // The logs alone say A holds 100 and C nothing; the chain says the opposite.
    let logged = reconciler.allowance_inventory(&profile.chain_profile_id, &owner).unwrap();
    assert!(logged.entries.iter().any(|e| e.spender.as_slice() == a), "{logged:?}");
    assert!(logged.entries.iter().all(|e| e.spender.as_slice() != c), "{logged:?}");
    let entry = |spender: [u8; 20], amount: u128, permit2| AllowanceEntry { token: Bytes(token.to_vec()), spender: Bytes(spender.to_vec()), amount: word(amount), permit2 };
    // D is outside the inventory: no node can enumerate it (the documented limit).
    // Sorted by (token, spender, permit2): B (0xb2) before C (0xc3).
    assert_eq!(inv.entries, vec![entry(b, 5, true), entry(c, 7, false)], "{inv:?}");
    let refused = oic_adapter_evm::check_allowances(&bundle, &owner).unwrap_err();
    assert_eq!(refused.code, ErrorCode::UnsupportedCapability, "{refused:?}");

    // Lockdown and a logged revocation of C leave only what no log named.
    let pair = format!("[({},{})]", hex_addr(&token), hex_addr(&b));
    send(&url, &PERMIT2_ADDRESS, "lockdown((address,address)[])", &[&pair]);
    send(&url, &token, "approve(address,uint256)", &[&hex_addr(&c), "0"]);
    let (inv, bundle) = inventory(&reconciler);
    assert_eq!(inv.entries, vec![], "{inv:?}");
    oic_adapter_evm::check_allowances(&bundle, &owner).unwrap();
    // An unreadable pair keeps the value its last log set: a non-zero spoof
    // is refused exactly as the logs alone would refuse it.
    send(&url, &spoofer, "spoof(address,address,uint256)", &[RELAYER_ADDRESS, &hex_addr(&a), "3"]);
    let (inv, bundle) = inventory(&reconciler);
    assert_eq!(inv.entries, vec![AllowanceEntry { token: Bytes(spoofer.to_vec()), spender: Bytes(a.to_vec()), amount: word(3), permit2: false }]);
    assert_eq!(oic_adapter_evm::check_allowances(&bundle, &owner).unwrap_err().code, ErrorCode::UnsupportedCapability);

    // The loupe probe reveals the diamond and nothing about the plain token.
    let ev = client.build_evidence(&[], &[diamond, token], None, Commitment::Latest).unwrap();
    assert_eq!(diamond_facets(ev.items[&loupe_key(&diamond)].as_slice()).unwrap(), Some(vec![token]));
    assert_eq!(diamond_facets(ev.items[&loupe_key(&token)].as_slice()).unwrap(), None);
    println!("live allowances: silent raise and silent spend read from state, Permit2 refused then locked down, spoofed logs fall back to their value, diamond detected");
}
