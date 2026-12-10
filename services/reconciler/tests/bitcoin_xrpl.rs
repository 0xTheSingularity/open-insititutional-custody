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

/// A source whose chain closes one more ledger while a scan is running, as
/// a live network does: the first `block()` read of each scan closes a
/// ledger, so the head moves under the reconciler. While `down` is set its
/// head is unreadable: height 0 and an empty hash, as a live client reports
/// an outage. While `behind` is set its head is one ledger below finality,
/// as a lagging backend behind a load balancer answers. A `forged_final`
/// is returned by the next `finalized()` read instead of the real one.
struct MovingHead {
    inner: XrplBlocks,
    armed: std::sync::atomic::AtomicBool,
    down: std::sync::atomic::AtomicBool,
    behind: std::sync::atomic::AtomicBool,
    forged_final: std::sync::Mutex<Option<StateReference>>,
}

impl MovingHead {
    fn new(inner: XrplBlocks) -> Self {
        MovingHead { inner, armed: Default::default(), down: Default::default(), behind: Default::default(), forged_final: Default::default() }
    }

    /// The finalized height with a hash no block has.
    fn forge_final(&self) {
        let real = self.inner.finalized();
        *self.forged_final.lock().unwrap() = Some(StateReference { hash: Bytes(vec![0xee; 32]), ..real });
    }
}

impl BlockSource for MovingHead {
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
        if self.down.load(std::sync::atomic::Ordering::SeqCst) {
            return StateReference { height: 0, hash: Bytes(Vec::new()), commitment: "current".into() };
        }
        if self.behind.load(std::sync::atomic::Ordering::SeqCst) {
            return self.inner.block(self.inner.finalized().height - 1).unwrap().state;
        }
        self.inner.head()
    }
    fn finalized(&self) -> StateReference {
        self.forged_final.lock().unwrap().take().unwrap_or_else(|| self.inner.finalized())
    }
    fn block(&self, height: u64) -> OicResult<IndexedBlock> {
        if self.armed.swap(false, std::sync::atomic::Ordering::SeqCst) {
            self.inner.0.close_ledger().unwrap();
        }
        self.inner.block(height)
    }
    fn balance(&self, state: &StateReference, address: &Bytes, asset: &AssetKind) -> OicResult<Amount> {
        self.inner.balance(state, address, asset)
    }
}

/// Live networks have long histories and never stop: the reconciler starts
/// at an anchor ledger (nothing below it is read), and a head that moves
/// during a scan no longer fails the scan; a replaced scanned tip still does.
#[test]
fn xrpl_sync_starts_at_an_anchor_and_tolerates_a_moving_head() {
    let sim = Arc::new(xrpl::XrplSimulator::new(xrpl::XrplSimConfig::with_seed([10; 32]), SimClock::default()).unwrap());
    let sk = EdKey::from_bytes(&[0x32; 32]);
    let account = xrpl::account_of(&sk);
    // History before the anchor, including a deposit the anchor skips.
    let early = sim.fund(account, 7_000_000).unwrap();
    sim.close_ledgers(5).unwrap();
    let source = MovingHead::new(XrplBlocks(sim.clone()));
    let r = reconciler();
    let (wallet, asset) = enroll(&r, &source, &account, "xrpl-anchored");
    // A closed but unvalidated ledger can still be replaced: not an anchor.
    assert!(sim.head().height > sim.finalized().height);
    assert_eq!(r.start_at(&source, sim.head().height).unwrap_err().code, ErrorCode::InvalidRequest, "anchor must be final");
    let anchor = sim.finalized().height;
    let cursor = r.start_at(&source, anchor).unwrap();
    assert_eq!(cursor.last_scanned_height, Some(anchor));
    assert_eq!(r.start_at(&source, anchor).unwrap_err().code, ErrorCode::InvalidRequest, "anchor only a fresh profile");

    let deposit = sim.fund(account, 50_000_000).unwrap();
    sim.close_ledgers(2).unwrap();
    source.armed.store(true, std::sync::atomic::Ordering::SeqCst);
    let head_before = sim.head().height;
    let cursor = r.sync(&source).unwrap();
    assert!(sim.head().height > head_before, "the head moved during the scan");
    assert_eq!(cursor.last_scanned_height, Some(head_before), "scanned to the head it started from");
    assert!(movement(&r, &early, MovementDirection::Inbound).is_empty(), "below the anchor is never read");
    assert_eq!(movement(&r, &deposit, MovementDirection::Inbound)[0].acceptance, MovementAcceptance::Accepted);
    r.sync(&source).unwrap();
    assert_eq!(settled(&r, &wallet, &asset), 50_000_000);

    // An unreadable head is an outage, not a rewind to height 0: the sync
    // fails and the deposit stays canonical and settled.
    source.down.store(true, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(r.sync(&source).unwrap_err().code, ErrorCode::StaleEvidence);
    assert_eq!(movement(&r, &deposit, MovementDirection::Inbound)[0].canonicality, Canonicality::Canonical);
    assert_eq!(settled(&r, &wallet, &asset), 50_000_000);
    source.down.store(false, std::sync::atomic::Ordering::SeqCst);

    // A readable head below finality is a lagging backend, not a rewind:
    // the sync fails and nothing is reversed.
    source.behind.store(true, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(r.sync(&source).unwrap_err().code, ErrorCode::StaleEvidence);
    assert_eq!(movement(&r, &deposit, MovementDirection::Inbound)[0].canonicality, Canonicality::Canonical);
    assert_eq!(settled(&r, &wallet, &asset), 50_000_000);
    source.behind.store(false, std::sync::atomic::Ordering::SeqCst);

    // A finality checkpoint whose hash is not the block the scan recorded at
    // that height accepts nothing: the whole sync rolls back. Finality
    // advances during the scan (the first block read closes a ledger), so
    // the post-scan check at a higher height does not catch it.
    let second = sim.fund(account, 3_000_000).unwrap();
    sim.close_ledgers(2).unwrap();
    source.forge_final();
    source.armed.store(true, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(r.sync(&source).unwrap_err().code, ErrorCode::StaleEvidence);
    assert!(movement(&r, &second, MovementDirection::Inbound).is_empty(), "rolled back, not accepted");
    r.sync(&source).unwrap();
    assert_eq!(movement(&r, &second, MovementDirection::Inbound)[0].acceptance, MovementAcceptance::Accepted);

    // The same for an anchor: a finalized height whose block the source
    // serves with another hash is not anchored, nor is a final height below
    // the checkpoint (its ancestry is unproven). Each refusal leaves the
    // profile fresh, so a correct anchor still succeeds.
    let fresh = reconciler();
    enroll(&fresh, &source, &account, "xrpl-forged-anchor");
    source.forge_final();
    assert_eq!(fresh.start_at(&source, sim.finalized().height).unwrap_err().code, ErrorCode::StaleEvidence);
    assert_eq!(fresh.start_at(&source, sim.finalized().height - 1).unwrap_err().code, ErrorCode::StaleEvidence);
    assert_eq!(fresh.start_at(&source, sim.finalized().height).unwrap().last_scanned_height, Some(sim.finalized().height));
}
