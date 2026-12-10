//! Bitcoin and XRPL block sources through the real reconciler: deposits are
//! observed, accepted only at the profile's finality, spends post fees and
//! net transfers, reorged observations are reversed, a `tec` result shows
//! only its fee, and the signed checkpoint agrees with independent balance
//! reads.
use ed25519_dalek::SigningKey as EdKey;
use k256::ecdsa::SigningKey as BtcKey;
use oic_adapter_bitcoin::tx::{Transaction, TxIn, TxOut, SEQUENCE_RBF};
use oic_adapter_xrpl::codec::Payment;
use oic_chain_simulator::{bitcoin, xrpl, SimClock};
use oic_domain_types::*;
use oic_service_reconciler::*;
use std::{collections::BTreeMap, sync::Arc};

const DUST: u128 = 1_000;

fn reconciler() -> Reconciler {
    Reconciler::open(
        Arc::new(OperationsStore::memory()),
        InstitutionId::unchecked("inst"),
        EnvironmentId::unchecked("dev"),
        KeyId::unchecked("reconciler"),
        EdKey::from_bytes(&[44; 32]),
    )
    .unwrap()
}

/// Enroll and activate `address` as a controlled native-only wallet.
fn enroll(
    r: &Reconciler,
    source: &dyn BlockSource,
    address: &[u8],
    name: &str,
) -> (ChainWalletId, AssetId) {
    let p = source.profile();
    let asset = Asset {
        asset_id: AssetId::unchecked(format!("native-{}", p.adapter_id)),
        network_id: p.network_id.clone(),
        asset: AssetKind::Native,
        decimals: 8,
        symbol: "DEV".into(),
        behavior: AssetBehaviorProfile::Standard,
    };
    let wallet = ChainWalletId::unchecked(name);
    let id = DepositAddressId::unchecked(name);
    r.enroll(
        DepositAddress {
            deposit_address_id: id.clone(),
            institution_id: InstitutionId::unchecked("inst"),
            environment_id: EnvironmentId::unchecked("dev"),
            vault_id: VaultId::unchecked("vault-1"),
            chain_wallet_id: Some(wallet.clone()),
            chain_profile_id: p.chain_profile_id.clone(),
            network_id: p.network_id.clone(),
            address: Bytes(address.to_vec()),
            address_display: name.into(),
            custody: AddressCustody::Controlled,
            supported_assets: vec![asset.asset_id.clone()],
            routing_reference: None,
            state: DepositAddressState::Active,
            created_at: source.now(),
            retired_at: None,
        },
        std::slice::from_ref(&asset),
        Amount(DUST),
    )
    .unwrap();
    let step = Some(ActivationStep {
        committed_at: source.now(),
        commitment: Hash32([1; 32]),
        actor: "domain-operator".into(),
    });
    r.activate(AddressActivation {
        deposit_address_id: id,
        public_key_agreement: step.clone(),
        asset_network_configuration: step.clone(),
        recovery_metadata: step.clone(),
        monitoring_registration: step,
    })
    .unwrap();
    (wallet, asset.asset_id)
}

fn movement(r: &Reconciler, tx: &ChainTxId, direction: MovementDirection) -> Vec<ObservedMovement> {
    r.export()
        .unwrap()
        .movements()
        .into_iter()
        .filter(|m| &m.tx_id == tx && m.direction == direction)
        .collect()
}

fn settled(r: &Reconciler, w: &ChainWalletId, a: &AssetId) -> u128 {
    r.holdings(w, a, Amount::ZERO).unwrap().settled.0
}

#[test]
fn bitcoin_deposit_spend_reorg_and_reconcile() {
    let sim = Arc::new(
        bitcoin::BitcoinSimulator::new(
            bitcoin::BitcoinSimConfig::with_seed([7; 32]),
            SimClock::default(),
        )
        .unwrap(),
    );
    assert_eq!(
        sim.profile().finality_depth,
        bitcoin::DEFAULT_FINALITY_DEPTH
    );
    let source = BitcoinBlocks(sim.clone());
    let sk = BtcKey::from_bytes(&[0x21; 32].into()).unwrap();
    let script = bitcoin::script_of(&sk);
    let r = reconciler();
    let (wallet, asset) = enroll(&r, &source, &script, "btc-hot");
    r.sync(&source).unwrap();

    // A deposit reorged out before finality is reversed and never credited.
    let lost = sim.fund(&script, 70_000).unwrap();
    sim.mine().unwrap();
    r.sync(&source).unwrap();
    let m = &movement(&r, &lost, MovementDirection::Inbound)[0];
    assert_eq!(
        (m.amount_base_units, m.mechanism, m.acceptance),
        (
            Amount(70_000),
            DiscoveryMechanism::BitcoinUtxoOutput,
            MovementAcceptance::Observed
        )
    );
    assert_eq!(
        r.holdings(&wallet, &asset, Amount::ZERO)
            .unwrap()
            .pending_inbound,
        Amount(70_000)
    );
    sim.reorg(1, std::slice::from_ref(&lost)).unwrap();
    r.sync(&source).unwrap();
    assert!(matches!(
        movement(&r, &lost, MovementDirection::Inbound)[0].canonicality,
        Canonicality::Reorged { .. }
    ));
    assert_eq!(settled(&r, &wallet, &asset), 0);

    // A deposit is accepted only once it is in the depth-final view.
    let deposit = sim.fund(&script, 500_000).unwrap();
    sim.mine().unwrap();
    sim.mine_blocks(bitcoin::DEFAULT_FINALITY_DEPTH - 2)
        .unwrap();
    r.sync(&source).unwrap();
    assert_eq!(
        movement(&r, &deposit, MovementDirection::Inbound)[0].acceptance,
        MovementAcceptance::Observed,
        "one confirmation short"
    );
    sim.mine().unwrap();
    r.sync(&source).unwrap();
    assert_eq!(
        movement(&r, &deposit, MovementDirection::Inbound)[0].acceptance,
        MovementAcceptance::Accepted
    );
    assert_eq!(settled(&r, &wallet, &asset), 500_000);

    // Spend to an external script with change: one fee leg and one net
    // outbound leg; the change output nets out instead of being a receipt.
    let (outpoint, prev) = sim.utxos(&script).into_iter().next().unwrap();
    let external = bitcoin::script_of(&BtcKey::from_bytes(&[0x22; 32].into()).unwrap());
    let fee = 1_000;
    let mut tx = Transaction {
        version: 2,
        inputs: vec![TxIn {
            prevout: outpoint,
            script_sig: vec![],
            sequence: SEQUENCE_RBF,
            witness: vec![],
        }],
        outputs: vec![
            TxOut {
                value: 120_000,
                script_pubkey: external,
            },
            TxOut {
                value: prev.value - 120_000 - fee,
                script_pubkey: script.clone(),
            },
        ],
        lock_time: 0,
    };
    bitcoin::sign_p2wpkh(&sk, &mut tx, &[prev.value]).unwrap();
    let spend = sim.submit(&tx.encode()).unwrap();
    sim.mine_blocks(bitcoin::DEFAULT_FINALITY_DEPTH).unwrap();
    r.sync(&source).unwrap();
    let out = movement(&r, &spend, MovementDirection::Outbound);
    let mut legs: Vec<_> = out
        .iter()
        .map(|m| (m.effect_index, m.amount_base_units.0, m.mechanism))
        .collect();
    legs.sort();
    assert_eq!(
        legs,
        vec![
            (0, fee as u128, DiscoveryMechanism::BitcoinUtxoSpend),
            (1, 120_000, DiscoveryMechanism::BitcoinUtxoSpend)
        ]
    );
    assert!(
        movement(&r, &spend, MovementDirection::Inbound).is_empty(),
        "change is not a receipt"
    );
    assert!(out
        .iter()
        .all(|m| m.acceptance == MovementAcceptance::Accepted));
    assert_eq!(
        settled(&r, &wallet, &asset),
        500_000 - 120_000 - fee as u128
    );

    let checkpoint = r.reconcile(&source, &BTreeMap::new()).unwrap();
    assert!(checkpoint.body.is_consistent());
    assert_eq!(
        checkpoint.body.balances[0].chain_balance,
        Amount(500_000 - 120_000 - fee as u128)
    );
    let entries = r.export().unwrap().journal;
    r.sync(&source).unwrap();
    assert_eq!(
        r.export().unwrap().journal,
        entries,
        "rescanning posts nothing twice"
    );
}

fn pay(sim: &xrpl::XrplSimulator, sk: &EdKey, to: [u8; 20], drops: u64) -> ChainTxId {
    let from = xrpl::account_of(sk);
    let mut p = Payment {
        network_id: None,
        flags: 0,
        sequence: sim.account(&from).sequence,
        destination_tag: None,
        last_ledger_sequence: sim.head().height as u32 + 20,
        amount_drops: drops,
        fee_drops: xrpl::DEFAULT_BASE_FEE,
        signing_pub_key: vec![],
        txn_signature: None,
        account: from,
        destination: to,
    };
    sim.submit(&xrpl::sign_payment(sk, &mut p)).unwrap()
}

#[test]
fn xrpl_payment_tec_fee_and_reconcile() {
    let sim = Arc::new(
        xrpl::XrplSimulator::new(xrpl::XrplSimConfig::with_seed([8; 32]), SimClock::default())
            .unwrap(),
    );
    let source = XrplBlocks(sim.clone());
    let sk = EdKey::from_bytes(&[0x31; 32]);
    let account = xrpl::account_of(&sk);
    let r = reconciler();
    let (wallet, asset) = enroll(&r, &source, &account, "xrpl-hot");
    r.sync(&source).unwrap();

    let deposit = sim.fund(account, 50_000_000).unwrap();
    sim.close_ledger().unwrap();
    r.sync(&source).unwrap();
    let m = &movement(&r, &deposit, MovementDirection::Inbound)[0];
    assert_eq!(
        (m.mechanism, m.acceptance),
        (
            DiscoveryMechanism::XrplDeliveredAmount,
            MovementAcceptance::Observed
        ),
        "closed, not validated"
    );
    sim.close_ledger().unwrap();
    r.sync(&source).unwrap();
    assert_eq!(
        movement(&r, &deposit, MovementDirection::Inbound)[0].acceptance,
        MovementAcceptance::Accepted
    );

    let external = xrpl::account_of(&EdKey::from_bytes(&[0x44; 32]));
    let ok = pay(&sim, &sk, external, 20_000_000);
    sim.close_ledgers(2).unwrap();
    // Above the spendable balance (reserve): included with tec, fee only.
    let tec = pay(&sim, &sk, external, 29_000_000);
    sim.close_ledgers(2).unwrap();
    r.sync(&source).unwrap();
    assert_eq!(
        sim.ledger(sim.head().height as u32 - 1)
            .unwrap()
            .transactions[0]
            .result,
        "tecUNFUNDED_PAYMENT"
    );
    let mut legs: Vec<_> = movement(&r, &ok, MovementDirection::Outbound)
        .iter()
        .map(|m| (m.effect_index, m.amount_base_units.0, m.mechanism))
        .collect();
    legs.sort();
    assert_eq!(
        legs,
        vec![
            (0, 10, DiscoveryMechanism::XrplAccountRootDelta),
            (1, 20_000_000, DiscoveryMechanism::XrplDeliveredAmount)
        ]
    );
    let tec_legs: Vec<_> = movement(&r, &tec, MovementDirection::Outbound)
        .iter()
        .map(|m| (m.effect_index, m.amount_base_units.0))
        .collect();
    assert_eq!(tec_legs, vec![(0, 10)], "a tec result moves only the fee");
    assert_eq!(settled(&r, &wallet, &asset), 50_000_000 - 20_000_000 - 20);

    let checkpoint = r.reconcile(&source, &BTreeMap::new()).unwrap();
    assert!(checkpoint.body.is_consistent());
    assert_eq!(
        checkpoint.body.balances[0].chain_balance,
        Amount(50_000_000 - 20_000_000 - 20)
    );
}

#[test]
fn xrpl_source_refuses_unclosed_ledgers_and_bad_addresses() {
    let sim = Arc::new(
        xrpl::XrplSimulator::new(xrpl::XrplSimConfig::with_seed([9; 32]), SimClock::default())
            .unwrap(),
    );
    let source = XrplBlocks(sim.clone());
    let anchor = source.block(0).unwrap();
    assert_eq!(
        source.block(1).unwrap().parent_hash,
        anchor.state.hash,
        "genesis links to the pre-genesis anchor"
    );
    assert_eq!(
        source.block(2).err().unwrap().code,
        ErrorCode::StaleEvidence
    );
    assert_eq!(
        source
            .balance(&source.head(), &Bytes(vec![1; 21]), &AssetKind::Native)
            .unwrap_err()
            .code,
        ErrorCode::InvalidRequest
    );
}

/// A live profile anchored at a block never observes history at or below it,
/// rescans stay above it, and an anchor from another chain fails closed.
#[test]
fn anchored_scan_skips_history_and_refuses_a_foreign_anchor() {
    let sim = Arc::new(bitcoin::BitcoinSimulator::new(bitcoin::BitcoinSimConfig::with_seed([8; 32]), SimClock::default()).unwrap());
    let source = BitcoinBlocks(sim.clone());
    let script = bitcoin::script_of(&BtcKey::from_bytes(&[0x22; 32].into()).unwrap());
    let before = sim.fund(&script, 50_000).unwrap();
    sim.mine().unwrap();
    let head = source.head();
    let r = reconciler();
    let profile = source.profile().chain_profile_id;
    r.anchor(&profile, head.height, head.hash.clone()).unwrap();
    r.anchor(&profile, head.height, head.hash.clone()).unwrap();
    assert_eq!(r.anchor(&profile, head.height, Bytes(vec![9; 32])).unwrap_err().code, ErrorCode::ResourceConflict);
    let (wallet, asset) = enroll(&r, &source, &script, "btc-anchored");
    let after = sim.fund(&script, 30_000).unwrap();
    for _ in 0..=bitcoin::DEFAULT_FINALITY_DEPTH {
        sim.mine().unwrap();
    }
    r.sync(&source).unwrap();
    assert!(movement(&r, &before, MovementDirection::Inbound).is_empty());
    assert_eq!(movement(&r, &after, MovementDirection::Inbound).len(), 1);
    assert_eq!(settled(&r, &wallet, &asset), 30_000);
    // Enrolling another address rescans, but only from the anchor.
    enroll(&r, &source, &bitcoin::script_of(&BtcKey::from_bytes(&[0x23; 32].into()).unwrap()), "btc-second");
    r.sync(&source).unwrap();
    assert!(movement(&r, &before, MovementDirection::Inbound).is_empty());
    assert_eq!(settled(&r, &wallet, &asset), 30_000);

    let foreign = reconciler();
    foreign.anchor(&profile, head.height, Bytes(vec![7; 32])).unwrap();
    assert_eq!(foreign.sync(&source).unwrap_err().code, ErrorCode::StaleEvidence);
    // A foreign anchor at the source's own head height is refused too, and
    // stays refused: the first sync must not prune it and commit.
    let tip = source.head();
    let at_tip = reconciler();
    at_tip.anchor(&profile, tip.height, Bytes(vec![6; 32])).unwrap();
    assert_eq!(at_tip.sync(&source).unwrap_err().code, ErrorCode::StaleEvidence);
    assert_eq!(at_tip.sync(&source).unwrap_err().code, ErrorCode::StaleEvidence);
    let matching = reconciler();
    matching.anchor(&profile, tip.height, tip.hash.clone()).unwrap();
    matching.sync(&source).unwrap();
    let late = reconciler();
    late.sync(&source).unwrap();
    assert_eq!(late.anchor(&profile, head.height, head.hash).unwrap_err().code, ErrorCode::ResourceConflict);
}

/// A source that refuses to serve the anchor block's transactions but still
/// names its hash, as a pruned or rate-limited live endpoint can.
struct NoAnchorBody {
    inner: BitcoinBlocks,
    anchor: u64,
}

impl BlockSource for NoAnchorBody {
    fn profile(&self) -> oic_adapter_api::ChainProfile {
        self.inner.profile()
    }
    fn source_id(&self) -> EvidenceSourceId {
        self.inner.source_id()
    }
    fn now(&self) -> UnixSeconds {
        self.inner.now()
    }
    fn head(&self) -> StateReference {
        self.inner.head()
    }
    fn finalized(&self) -> StateReference {
        self.inner.finalized()
    }
    fn block(&self, height: u64) -> OicResult<IndexedBlock> {
        if height == self.anchor {
            return Err(OicError::stale_evidence("anchor block body is not served"));
        }
        self.inner.block(height)
    }
    fn block_hash(&self, height: u64) -> OicResult<Bytes> {
        self.inner.block(height).map(|b| b.state.hash)
    }
    fn balance(&self, state: &StateReference, address: &Bytes, asset: &AssetKind) -> OicResult<Amount> {
        self.inner.balance(state, address, asset)
    }
}

/// CodeRabbit finding on PR #76: the anchor is compared by hash only, in
/// the explicit anchor check, the first sync's tip check and the fork walk,
/// so an endpoint that no longer serves the anchor's transactions still
/// syncs and still detects a reorg.
#[test]
fn anchored_sync_and_fork_walk_read_only_the_anchor_hash() {
    let sim = Arc::new(bitcoin::BitcoinSimulator::new(bitcoin::BitcoinSimConfig::with_seed([9; 32]), SimClock::default()).unwrap());
    sim.mine().unwrap();
    let anchor = sim_head(&sim);
    let source = NoAnchorBody { inner: BitcoinBlocks(sim.clone()), anchor: anchor.height };
    let r = reconciler();
    let profile = source.profile().chain_profile_id;
    r.anchor(&profile, anchor.height, anchor.hash).unwrap();
    let script = bitcoin::script_of(&BtcKey::from_bytes(&[0x24; 32].into()).unwrap());
    let (wallet, asset) = enroll(&r, &source.inner, &script, "btc-headers");
    let funded = sim.fund(&script, 40_000).unwrap();
    sim.mine().unwrap();
    r.sync(&source).unwrap();
    assert_eq!(movement(&r, &funded, MovementDirection::Inbound).len(), 1);
    // Replace the funding block: the fork walk starts at the anchor.
    sim.reorg(1, &[funded.clone()]).unwrap();
    r.sync(&source).unwrap();
    assert_eq!(settled(&r, &wallet, &asset), 0, "the reorged deposit is reversed");
}

fn sim_head(sim: &Arc<bitcoin::BitcoinSimulator>) -> StateReference {
    BitcoinBlocks(sim.clone()).head()
}
