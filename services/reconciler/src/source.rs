//! Explicit development-chain discovery profiles. EVM covers transaction
//! value and classic Transfer logs, not internal calls/traces. Solana covers
//! actual lamport and classic-token deltas, including failed-transaction fees.
//! Bitcoin covers net native value per scriptPubKey per transaction, with the
//! fee charged to the first input's owner. XRPL covers native XRP Payments:
//! the fee on every included transaction and the delivered amount on success.
//! Cosmos, Sui and Aptos cover the native asset only: the fee or gas each
//! committed transaction charged (also when it failed) and the amount a
//! successful transfer moved.
//!
//! How to use it: wrap a shared simulator in its source (for example
//! `EvmBlocks(sim.clone())`) and pass it to `Reconciler::sync`, `backfill`
//! and `reconcile`. `oic-service-chain-rpc` implements [`BlockSource`] for
//! live EVM and Solana nodes.
use oic_adapter_api::ChainProfile;
use oic_chain_simulator::aptos::AptosSimulator;
use oic_chain_simulator::cosmos::CosmosSimulator;
use oic_chain_simulator::sui::SuiSimulator;
use oic_chain_simulator::{bitcoin::BitcoinSimulator, evm::*, solana::*, xrpl::XrplSimulator};
use oic_domain_types::*;
use std::sync::Arc;

/// What one discovered leg represents in the journal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EffectKind {
    /// Value moved to or from the address.
    Transfer,
    /// A network fee the address paid.
    Fee,
    /// Rent or funding paid to create `account` (for example a Solana
    /// associated token account).
    AccountFunding { account: Bytes },
}

/// One balance change of one monitored address in one transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainEffect {
    /// The transaction that caused it.
    pub tx_id: ChainTxId,
    /// Unique per transaction *and leg*. Two monitored internal wallets do
    /// not collide on the deduplication identity.
    pub index: u32,
    /// The address whose balance changed.
    pub address: Bytes,
    /// The other side, when the chain names one.
    pub counterparty: Bytes,
    /// Inbound or outbound for `address`.
    pub direction: MovementDirection,
    /// The asset moved.
    pub asset: AssetKind,
    /// Amount in base units.
    pub amount: Amount,
    /// How it was discovered (value, log, balance delta, event).
    pub mechanism: DiscoveryMechanism,
    /// Its journal meaning.
    pub kind: EffectKind,
}

/// One canonical block (or slot or ledger) as a [`BlockSource`] returns it.
#[derive(Clone, Debug)]
pub struct IndexedBlock {
    /// Height and hash of the block.
    pub state: StateReference,
    /// Parent hash; the reconciler checks contiguity against it to detect
    /// reorgs.
    pub parent_hash: Bytes,
    /// Effects in chain order; the reconciler keeps those on enrolled
    /// addresses.
    pub effects: Vec<ChainEffect>,
    /// ERC-20 `Approval` logs of successful transactions, in block order
    /// (empty for non-EVM sources). The reconciler keeps the ones whose
    /// owner is an enrolled address and derives
    /// `Reconciler::allowance_inventory` from them.
    pub approvals: Vec<oic_adapter_evm::evidence::ApprovalLog>,
}

/// A canonical-chain reader for one network: blocks with their effects,
/// head and finalized checkpoints, and balances at a checkpoint.
///
/// Implemented by the simulator sources in this module and by
/// `oic-service-chain-rpc`'s live clients.
pub trait BlockSource: Send + Sync {
    /// Return the chain profile used to interpret blocks and finality.
    fn profile(&self) -> ChainProfile;
    /// Identify the observation source recorded in movements and checkpoints.
    fn source_id(&self) -> EvidenceSourceId;
    /// Return source time in Unix seconds for observation timestamps and freshness.
    fn now(&self) -> UnixSeconds;
    /// Return the current canonical head, which may change between calls.
    fn head(&self) -> StateReference;
    /// Return the checkpoint considered final under the source profile.
    fn finalized(&self) -> StateReference;
    /// Read canonical effects and parent linkage at a block height or slot.
    /// Missing history returns `StaleEvidence`; malformed discovered effects can
    /// return `UnverifiableTransaction` in the simulator sources.
    fn block(&self, height: u64) -> OicResult<IndexedBlock>;
    /// Return only the canonical hash at a height, as [`Self::block`] names
    /// it. The default reads the whole block; live clients override it with
    /// a header read, so checking an old anchor never downloads its
    /// transactions.
    fn block_hash(&self, height: u64) -> OicResult<Bytes> {
        self.block(height).map(|b| b.state.hash)
    }
    /// Read holdings in asset base units at an exact canonical checkpoint.
    /// Simulator sources reject wrong address lengths with `InvalidRequest` and
    /// propagate balance validation errors, including `StaleEvidence` for a
    /// missing or replaced checkpoint and `UnsupportedCapability` for an
    /// unsupported asset.
    fn balance(
        &self,
        state: &StateReference,
        address: &Bytes,
        asset: &AssetKind,
    ) -> OicResult<Amount>;
}

/// Report unavailable chain history as stale evidence requiring backfill.
fn missing() -> OicError {
    OicError::stale_evidence("missing block; backfill required")
}

/// Block source over the development EVM simulator: native value and ERC-20
/// `Transfer` logs (not internal calls), plus `Approval` logs.
///
/// Pass `EvmBlocks(sim.clone())` to `Reconciler::sync`, `backfill` and
/// `reconcile`. Shown by
/// `tests/money_loop.rs::evm_receive_authorize_send_restart_backfill_and_reconcile_actual_fees`.
pub struct EvmBlocks(pub Arc<EvmSimulator>);

impl BlockSource for EvmBlocks {
    fn profile(&self) -> ChainProfile {
        self.0.profile()
    }
    fn source_id(&self) -> EvidenceSourceId {
        EvidenceSourceId::unchecked(oic_chain_simulator::evm::SOURCE_ID)
    }
    fn now(&self) -> UnixSeconds {
        self.0.clock().now()
    }
    fn head(&self) -> StateReference {
        self.0.head()
    }
    fn finalized(&self) -> StateReference {
        self.0.finalized()
    }
    fn balance(
        &self,
        state: &StateReference,
        address: &Bytes,
        asset: &AssetKind,
    ) -> OicResult<Amount> {
        self.0.balance_at(
            state,
            &address
                .as_slice()
                .try_into()
                .map_err(|_| OicError::invalid_request("EVM address length"))?,
            asset,
        )
    }
    /// Discover nonzero fee, successful transaction-value, and classic ERC-20
    /// Transfer legs, plus simulator token deployment supplies. Failed execution
    /// contributes only fees. Missing blocks return `StaleEvidence`; malformed
    /// Transfer logs or unrepresentable effect indices return
    /// `UnverifiableTransaction`.
    fn block(&self, height: u64) -> OicResult<IndexedBlock> {
        let b = self.0.block(height).ok_or_else(missing)?;
        let state = StateReference {
            height,
            hash: Bytes(b.hash.to_vec()),
            commitment: "latest".into(),
        };
        let mut effects = Vec::new();
        let mut approvals = Vec::new();
        for tx in b.transactions {
            let id = oic_chain_simulator::evm::tx_id(&tx.hash);
            let mut push = |index,
                            address: [u8; 20],
                            counterparty: [u8; 20],
                            direction,
                            asset,
                            amount,
                            mechanism,
                            kind| {
                if amount > 0 {
                    effects.push(ChainEffect {
                        tx_id: id.clone(),
                        index,
                        address: Bytes(address.to_vec()),
                        counterparty: Bytes(counterparty.to_vec()),
                        direction,
                        asset,
                        amount: Amount(amount),
                        mechanism,
                        kind,
                    });
                }
            };
            push(
                0,
                tx.from,
                [0; 20],
                MovementDirection::Outbound,
                AssetKind::Native,
                tx.receipt.fee_paid(),
                DiscoveryMechanism::EvmTransactionValue,
                EffectKind::Fee,
            );
            if tx.receipt.success {
                push(
                    1,
                    tx.from,
                    tx.to,
                    MovementDirection::Outbound,
                    AssetKind::Native,
                    tx.value,
                    DiscoveryMechanism::EvmTransactionValue,
                    EffectKind::Transfer,
                );
                push(
                    2,
                    tx.to,
                    tx.from,
                    MovementDirection::Inbound,
                    AssetKind::Native,
                    tx.value,
                    DiscoveryMechanism::EvmTransactionValue,
                    EffectKind::Transfer,
                );
                for (i, log) in tx.receipt.logs.iter().enumerate() {
                    if let Some(a) = oic_adapter_evm::evidence::parse_approval_log(&log.address, &log.topics, &log.data)? {
                        approvals.push(a);
                        continue;
                    }
                    if log.topics.len() != 3 || log.topics[0] != transfer_topic0() {
                        continue;
                    }
                    if log.data.len() != 32
                        || log.data[..16].iter().any(|b| *b != 0)
                        || log.topics[1][..12]
                            .iter()
                            .chain(&log.topics[2][..12])
                            .any(|b| *b != 0)
                    {
                        return Err(OicError::unverifiable("malformed Transfer log"));
                    }
                    let from = log.topics[1][12..].try_into().expect("20 bytes");
                    let to = log.topics[2][12..].try_into().expect("20 bytes");
                    let amount = u128::from_be_bytes(log.data[16..].try_into().expect("16 bytes"));
                    let asset = AssetKind::Erc20 {
                        contract: Bytes(log.address.to_vec()),
                    };
                    let index = u32::try_from(i)
                        .ok()
                        .and_then(|i| i.checked_mul(2))
                        .and_then(|i| i.checked_add(3))
                        .ok_or_else(|| OicError::unverifiable("too many logs"))?;
                    push(
                        index,
                        from,
                        to,
                        MovementDirection::Outbound,
                        asset.clone(),
                        amount,
                        DiscoveryMechanism::EvmErc20TransferLog,
                        EffectKind::Transfer,
                    );
                    push(
                        index + 1,
                        to,
                        from,
                        MovementDirection::Inbound,
                        asset,
                        amount,
                        DiscoveryMechanism::EvmErc20TransferLog,
                        EffectKind::Transfer,
                    );
                }
            }
        }
        // Simulator-only mint setup is explicit evidence, never inferred revenue.
        for (i, op) in b.system_ops.iter().enumerate() {
            if let EvmSystemOp::DeployErc20 {
                address,
                holder,
                supply,
                ..
            } = op
            {
                if *supply > 0 {
                    effects.push(ChainEffect {
                        tx_id: ChainTxId::unchecked(format!(
                            "setup-evm-{}-{i}",
                            state.hash.to_hex()
                        )),
                        index: 0,
                        address: Bytes(holder.to_vec()),
                        counterparty: Bytes(vec![0; 20]),
                        direction: MovementDirection::Inbound,
                        asset: AssetKind::Erc20 {
                            contract: Bytes(address.to_vec()),
                        },
                        amount: Amount(*supply),
                        mechanism: DiscoveryMechanism::EvmErc20TransferLog,
                        kind: EffectKind::Transfer,
                    });
                }
            }
        }
        Ok(IndexedBlock {
            state,
            parent_hash: Bytes(b.parent_hash.to_vec()),
            effects,
            approvals,
        })
    }
}

/// Block source over the development Solana simulator: lamport and
/// classic-token deltas, including fees of failed transactions and token
/// account rent. Use it like [`EvmBlocks`]. Shown by
/// `tests/money_loop.rs::solana_spl_receive_send_including_ata_rent_and_frost_reconciles`.
pub struct SolanaBlocks(pub Arc<SolanaSimulator>);

impl BlockSource for SolanaBlocks {
    fn profile(&self) -> ChainProfile {
        self.0.profile()
    }
    fn source_id(&self) -> EvidenceSourceId {
        EvidenceSourceId::unchecked(oic_chain_simulator::solana::SOURCE_ID)
    }
    fn now(&self) -> UnixSeconds {
        self.0.clock().now()
    }
    fn head(&self) -> StateReference {
        self.0.head()
    }
    fn finalized(&self) -> StateReference {
        self.0.finalized()
    }
    fn balance(
        &self,
        state: &StateReference,
        address: &Bytes,
        asset: &AssetKind,
    ) -> OicResult<Amount> {
        self.0.balance_at(
            state,
            &address
                .as_slice()
                .try_into()
                .map_err(|_| OicError::invalid_request("Solana address length"))?,
            asset,
        )
    }
    /// Discover lamport and classic-token deltas, separating fees and newly
    /// funded token-account rent from transfers. Includes simulator mint setup.
    /// Missing slots return `StaleEvidence`; rent overflow or an unresolved
    /// setup account owner returns `UnverifiableTransaction`.
    fn block(&self, height: u64) -> OicResult<IndexedBlock> {
        let b = self.0.block(height).ok_or_else(missing)?;
        let state = StateReference {
            height,
            hash: Bytes(b.blockhash.to_vec()),
            commitment: "processed".into(),
        };
        let mut effects = Vec::new();
        for tx in b.transactions {
            let mut index = 0;
            let mut push = |address: [u8; 32], asset, pre: u128, post: u128, mechanism, kind| {
                if pre != post {
                    effects.push(ChainEffect {
                        tx_id: tx.tx_id(),
                        index,
                        address: Bytes(address.to_vec()),
                        counterparty: Bytes::default(),
                        direction: if pre > post {
                            MovementDirection::Outbound
                        } else {
                            MovementDirection::Inbound
                        },
                        asset,
                        amount: Amount(pre.abs_diff(post)),
                        mechanism,
                        kind,
                    });
                }
                index += 1;
            };
            if let Some(payer) = tx.account_keys.first() {
                push(
                    *payer,
                    AssetKind::Native,
                    tx.fee as u128,
                    0,
                    DiscoveryMechanism::SolanaLamportDelta,
                    EffectKind::Fee,
                );
            }
            // Attribute newly created token-account rent separately from fees.
            let created: Vec<_> = tx
                .post_token_balances
                .iter()
                .filter(|t| !tx.pre_token_balances.iter().any(|p| p.account == t.account))
                .collect();
            let mut rent = 0u128;
            for t in &created {
                let amount = tx.post_lamports[t.account_index] as u128;
                rent = rent
                    .checked_add(amount)
                    .ok_or_else(|| OicError::unverifiable("rent overflow"))?;
                push(
                    tx.account_keys[0],
                    AssetKind::Native,
                    amount,
                    0,
                    DiscoveryMechanism::SolanaLamportDelta,
                    EffectKind::AccountFunding {
                        account: Bytes(t.account.to_vec()),
                    },
                );
            }
            for (i, account) in tx.account_keys.iter().enumerate() {
                // Token-account rent is not the owner's spendable native holdings.
                if tx
                    .pre_token_balances
                    .iter()
                    .chain(&tx.post_token_balances)
                    .any(|t| t.account == *account)
                {
                    continue;
                }
                let post =
                    tx.post_lamports[i] as u128 + if i == 0 { tx.fee as u128 + rent } else { 0 };
                push(
                    *account,
                    AssetKind::Native,
                    tx.pre_lamports[i] as u128,
                    post,
                    DiscoveryMechanism::SolanaLamportDelta,
                    EffectKind::Transfer,
                );
            }
            for post in &tx.post_token_balances {
                let pre = tx
                    .pre_token_balances
                    .iter()
                    .find(|p| p.account == post.account)
                    .map(|p| p.amount)
                    .unwrap_or(0);
                push(
                    post.owner,
                    AssetKind::SplToken {
                        mint: Bytes(post.mint.to_vec()),
                        token_program: Bytes(
                            oic_adapter_solana::address::TOKEN_PROGRAM_ID.to_vec(),
                        ),
                    },
                    pre as u128,
                    post.amount as u128,
                    DiscoveryMechanism::SolanaTokenBalanceDelta,
                    EffectKind::Transfer,
                );
            }
        }
        for (i, op) in b.system_ops.iter().enumerate() {
            if let SolanaSystemOp::MintTo {
                mint,
                account,
                amount,
            } = op
            {
                // Setup operations precede transactions. Resolve the owner from the
                // account creation record, which remains available across forks.
                let owner = (0..=height)
                    .rev()
                    .filter_map(|h| self.0.block(h))
                    .flat_map(|b| b.system_ops)
                    .find_map(|op| match op {
                        SolanaSystemOp::CreateTokenAccount {
                            account: a, owner, ..
                        } if a == *account => Some(owner),
                        _ => None,
                    })
                    .ok_or_else(|| OicError::unverifiable("mint setup account owner missing"))?;
                effects.push(ChainEffect {
                    tx_id: ChainTxId::unchecked(format!("setup-sol-{}-{i}", state.hash.to_hex())),
                    index: 0,
                    address: Bytes(owner.to_vec()),
                    counterparty: Bytes::default(),
                    direction: MovementDirection::Inbound,
                    asset: AssetKind::SplToken {
                        mint: Bytes(mint.to_vec()),
                        token_program: Bytes(
                            oic_adapter_solana::address::TOKEN_PROGRAM_ID.to_vec(),
                        ),
                    },
                    amount: Amount(*amount as u128),
                    mechanism: DiscoveryMechanism::SolanaTokenBalanceDelta,
                    kind: EffectKind::Transfer,
                });
            }
        }
        Ok(IndexedBlock {
            state,
            parent_hash: Bytes(b.parent_blockhash.to_vec()),
            effects,
            approvals: Vec::new(),
        })
    }
}

/// Reconciler view of the Bitcoin development simulator: one block per
/// height, addresses are scriptPubKey bytes (the `wpkh()` wallet address the
/// Bitcoin adapter derives).
///
/// Construct it with `BitcoinBlocks(Arc::new(sim))` and pass it to
/// [`crate::Reconciler::sync`], `backfill` and `reconcile` like
/// [`EvmBlocks`]. Finality is the simulator's depth-final view, so a
/// deposit is accepted once it has `finality_depth` confirmations. See
/// `bitcoin_deposit_spend_reorg_and_reconcile` in
/// `services/reconciler/tests/bitcoin_xrpl.rs`.
pub struct BitcoinBlocks(pub Arc<BitcoinSimulator>);

impl BlockSource for BitcoinBlocks {
    fn profile(&self) -> ChainProfile {
        self.0.profile()
    }
    fn source_id(&self) -> EvidenceSourceId {
        EvidenceSourceId::unchecked(oic_chain_simulator::bitcoin::SOURCE_ID)
    }
    fn now(&self) -> UnixSeconds {
        self.0.clock().now()
    }
    fn head(&self) -> StateReference {
        self.0.head()
    }
    fn finalized(&self) -> StateReference {
        self.0.finalized()
    }
    /// Sum of the UTXOs paying `address` (a scriptPubKey) at `state`; stale
    /// or non-canonical states return `StaleEvidence`, non-native assets
    /// `UnsupportedCapability`.
    fn balance(
        &self,
        state: &StateReference,
        address: &Bytes,
        asset: &AssetKind,
    ) -> OicResult<Amount> {
        self.0.balance_at(state, address.as_slice(), asset)
    }
    /// Per transaction, emit the fee (index 0, `Fee`, `BitcoinUtxoSpend`)
    /// against the first spent input's script, then one net `Transfer` per
    /// script in first-appearance order (inputs, then outputs): outbound
    /// `BitcoinUtxoSpend` when the script lost value beyond its fee,
    /// inbound `BitcoinUtxoOutput` when it gained. Change back to the
    /// spender therefore nets out instead of appearing as a receipt.
    /// Missing heights return `StaleEvidence`; a fee larger than the value
    /// moved or an arithmetic overflow returns `UnverifiableTransaction`.
    fn block(&self, height: u64) -> OicResult<IndexedBlock> {
        let b = self.0.block(height).ok_or_else(missing)?;
        let state = StateReference {
            height,
            hash: Bytes(b.hash.to_vec()),
            commitment: oic_chain_simulator::bitcoin::LATEST_COMMITMENT.into(),
        };
        let bad = || OicError::unverifiable("Bitcoin value arithmetic overflow");
        let mut effects = Vec::new();
        for tx in &b.transactions {
            let id = oic_chain_simulator::bitcoin::tx_id(&tx.txid);
            // Net value per script: outputs received minus inputs spent.
            let mut net: Vec<(Vec<u8>, i128)> = Vec::new();
            let mut add = |script: &[u8], delta: i128| -> OicResult<()> {
                match net.iter_mut().find(|(s, _)| s.as_slice() == script) {
                    Some((_, v)) => *v = v.checked_add(delta).ok_or_else(bad)?,
                    None => net.push((script.to_vec(), delta)),
                }
                Ok(())
            };
            for (_, out) in &tx.spent {
                add(&out.script_pubkey, -(out.value as i128))?;
            }
            for out in &tx.tx.outputs {
                add(&out.script_pubkey, out.value as i128)?;
            }
            if let Some((_, payer)) = tx.spent.first().filter(|_| tx.fee > 0) {
                effects.push(ChainEffect {
                    tx_id: id.clone(),
                    index: 0,
                    address: Bytes(payer.script_pubkey.clone()),
                    counterparty: Bytes::default(),
                    direction: MovementDirection::Outbound,
                    asset: AssetKind::Native,
                    amount: Amount(tx.fee as u128),
                    mechanism: DiscoveryMechanism::BitcoinUtxoSpend,
                    kind: EffectKind::Fee,
                });
                let entry = net
                    .iter_mut()
                    .find(|(s, _)| *s == payer.script_pubkey)
                    .expect("payer spent an input");
                entry.1 = entry.1.checked_add(tx.fee as i128).ok_or_else(bad)?;
            }
            for (i, (script, delta)) in net.into_iter().enumerate() {
                if delta == 0 {
                    continue;
                }
                let index =
                    u32::try_from(i + 1).map_err(|_| OicError::unverifiable("too many scripts"))?;
                effects.push(ChainEffect {
                    tx_id: id.clone(),
                    index,
                    address: Bytes(script),
                    counterparty: Bytes::default(),
                    direction: if delta < 0 {
                        MovementDirection::Outbound
                    } else {
                        MovementDirection::Inbound
                    },
                    asset: AssetKind::Native,
                    amount: Amount(delta.unsigned_abs()),
                    mechanism: if delta < 0 {
                        DiscoveryMechanism::BitcoinUtxoSpend
                    } else {
                        DiscoveryMechanism::BitcoinUtxoOutput
                    },
                    kind: EffectKind::Transfer,
                });
            }
        }
        Ok(IndexedBlock {
            state,
            parent_hash: Bytes(b.parent_hash.to_vec()),
            effects,
            approvals: Vec::new(),
        })
    }
}

/// Reconciler view of the XRPL development simulator: addresses are 20-byte
/// AccountIDs and heights are ledger indexes.
///
/// Construct it with `XrplBlocks(Arc::new(sim))` and pass it to
/// [`crate::Reconciler::sync`], `backfill` and `reconcile` like
/// [`EvmBlocks`]. XRPL ledgers start at index 1, so height 0 is an empty
/// pre-genesis anchor whose hash is the genesis ledger's all-zero parent
/// hash; it lets the reconciler's contiguity check start at 0. Finality is
/// the validated ledger. See `xrpl_payment_tec_fee_and_reconcile` in
/// `services/reconciler/tests/bitcoin_xrpl.rs`.
pub struct XrplBlocks(pub Arc<XrplSimulator>);

impl BlockSource for XrplBlocks {
    fn profile(&self) -> ChainProfile {
        self.0.profile()
    }
    fn source_id(&self) -> EvidenceSourceId {
        EvidenceSourceId::unchecked(oic_chain_simulator::xrpl::SOURCE_ID)
    }
    fn now(&self) -> UnixSeconds {
        self.0.clock().now()
    }
    fn head(&self) -> StateReference {
        self.0.head()
    }
    fn finalized(&self) -> StateReference {
        self.0.finalized()
    }
    /// XRP drops held by the AccountID `address` after ledger `state`.
    /// Wrong address lengths return `InvalidRequest`; unknown or replaced
    /// ledgers `StaleEvidence`; non-native assets `UnsupportedCapability`.
    fn balance(
        &self,
        state: &StateReference,
        address: &Bytes,
        asset: &AssetKind,
    ) -> OicResult<Amount> {
        self.0.balance_at(
            state,
            &address
                .as_slice()
                .try_into()
                .map_err(|_| OicError::invalid_request("XRPL AccountID length"))?,
            asset,
        )
    }
    /// Per included Payment, emit the fee charged to the sender (index 0,
    /// `Fee`, `XrplAccountRootDelta`) whatever the result, and on a nonzero
    /// `delivered` amount an outbound sender leg (index 1) and inbound
    /// destination leg (index 2), both `XrplDeliveredAmount`. A `tec`
    /// result therefore shows only the fee. Ledgers not yet closed return
    /// `StaleEvidence`.
    fn block(&self, height: u64) -> OicResult<IndexedBlock> {
        if height == 0 {
            return Ok(IndexedBlock {
                state: StateReference {
                    height: 0,
                    hash: Bytes(vec![0; 32]),
                    commitment: oic_chain_simulator::xrpl::CURRENT_COMMITMENT.into(),
                },
                parent_hash: Bytes(vec![0; 32]),
                effects: vec![],
                approvals: Vec::new(),
            });
        }
        let l = u32::try_from(height)
            .ok()
            .and_then(|i| self.0.ledger(i))
            .ok_or_else(missing)?;
        let state = StateReference {
            height,
            hash: Bytes(l.hash.to_vec()),
            commitment: oic_chain_simulator::xrpl::CURRENT_COMMITMENT.into(),
        };
        let mut effects = Vec::new();
        for tx in &l.transactions {
            let id = oic_chain_simulator::xrpl::tx_id(&tx.hash);
            let p = &tx.payment;
            let mut push = |index,
                            address: [u8; 20],
                            counterparty: [u8; 20],
                            direction,
                            amount: u64,
                            mechanism,
                            kind| {
                if amount > 0 {
                    effects.push(ChainEffect {
                        tx_id: id.clone(),
                        index,
                        address: Bytes(address.to_vec()),
                        counterparty: Bytes(counterparty.to_vec()),
                        direction,
                        asset: AssetKind::Native,
                        amount: Amount(amount as u128),
                        mechanism,
                        kind,
                    });
                }
            };
            push(
                0,
                p.account,
                [0; 20],
                MovementDirection::Outbound,
                p.fee_drops,
                DiscoveryMechanism::XrplAccountRootDelta,
                EffectKind::Fee,
            );
            push(
                1,
                p.account,
                p.destination,
                MovementDirection::Outbound,
                tx.delivered,
                DiscoveryMechanism::XrplDeliveredAmount,
                EffectKind::Transfer,
            );
            push(
                2,
                p.destination,
                p.account,
                MovementDirection::Inbound,
                tx.delivered,
                DiscoveryMechanism::XrplDeliveredAmount,
                EffectKind::Transfer,
            );
        }
        Ok(IndexedBlock {
            state,
            parent_hash: Bytes(l.parent_hash.to_vec()),
            effects,
            approvals: Vec::new(),
        })
    }
}

/// One committed native transfer as the Cosmos, Sui and Aptos feeds report it.
struct NativeTx<'a> {
    tx_id: ChainTxId,
    from: &'a [u8],
    to: &'a [u8],
    fee: u128,
    /// Zero unless the transfer succeeded.
    amount: u128,
}

/// The fee leg (index 0) and, when `amount > 0`, the outbound (1) and
/// inbound (2) transfer legs of `tx`, in the shape [`EvmBlocks`] uses.
/// Zero-amount legs are omitted.
fn native_legs(effects: &mut Vec<ChainEffect>, tx: NativeTx<'_>, fee_mechanism: DiscoveryMechanism, transfer_mechanism: DiscoveryMechanism) {
    let legs = [
        (0, tx.from, &[][..], MovementDirection::Outbound, tx.fee, fee_mechanism, EffectKind::Fee),
        (1, tx.from, tx.to, MovementDirection::Outbound, tx.amount, transfer_mechanism, EffectKind::Transfer),
        (2, tx.to, tx.from, MovementDirection::Inbound, tx.amount, transfer_mechanism, EffectKind::Transfer),
    ];
    for (index, address, counterparty, direction, amount, mechanism, kind) in legs {
        if amount > 0 {
            effects.push(ChainEffect {
                tx_id: tx.tx_id.clone(),
                index,
                address: Bytes(address.to_vec()),
                counterparty: Bytes(counterparty.to_vec()),
                direction,
                asset: AssetKind::Native,
                amount: Amount(amount),
                mechanism,
                kind,
            });
        }
    }
}

/// Indexer feed over the Cosmos development simulator.
///
/// Each committed transaction contributes its fee (charged whatever the
/// ABCI code) and, for code 0, the bank send's two legs, all as
/// `DiscoveryMechanism::CosmosBankEvent` on the native denom. Use it like
/// [`EvmBlocks`]: `reconciler.sync(&CosmosBlocks(sim.clone()))`, then
/// `reconcile`. `balance` refuses an address that is not 20 bytes
/// (`InvalidRequest`). Shown by `services/reconciler/tests/cosmos_move.rs`.
pub struct CosmosBlocks(pub Arc<CosmosSimulator>);

impl BlockSource for CosmosBlocks {
    fn profile(&self) -> ChainProfile {
        self.0.profile()
    }
    fn source_id(&self) -> EvidenceSourceId {
        EvidenceSourceId::unchecked(oic_chain_simulator::cosmos::SOURCE_ID)
    }
    fn now(&self) -> UnixSeconds {
        self.0.clock().now()
    }
    fn head(&self) -> StateReference {
        self.0.head()
    }
    fn finalized(&self) -> StateReference {
        self.0.finalized()
    }
    fn balance(&self, state: &StateReference, address: &Bytes, asset: &AssetKind) -> OicResult<Amount> {
        self.0.balance_at(state, &address.as_slice().try_into().map_err(|_| OicError::invalid_request("Cosmos address length"))?, asset)
    }
    fn block(&self, height: u64) -> OicResult<IndexedBlock> {
        let b = self.0.block(height).ok_or_else(missing)?;
        let mut effects = Vec::new();
        for tx in &b.transactions {
            let t = NativeTx { tx_id: tx.tx_id(), from: &tx.from, to: &tx.to, fee: tx.fee, amount: tx.amount };
            native_legs(&mut effects, t, DiscoveryMechanism::CosmosBankEvent, DiscoveryMechanism::CosmosBankEvent);
        }
        Ok(IndexedBlock { state: StateReference { height, hash: Bytes(b.hash.to_vec()), commitment: "latest".into() }, parent_hash: Bytes(b.parent_hash.to_vec()), effects, approvals: Vec::new() })
    }
}

/// Indexer feed over the Sui development simulator, by checkpoint sequence.
///
/// Each executed transaction contributes the gas it was charged (also on
/// failure) and, on success, the transfer's two legs: the sender's and
/// recipient's `balanceChanges`, with gas split out as a `Fee` leg, all as
/// `DiscoveryMechanism::SuiBalanceChange` on native SUI. Use it like
/// [`EvmBlocks`]. `balance` refuses an address that is not 32 bytes
/// (`InvalidRequest`). Shown by `services/reconciler/tests/cosmos_move.rs`.
pub struct SuiBlocks(pub Arc<SuiSimulator>);

impl BlockSource for SuiBlocks {
    fn profile(&self) -> ChainProfile {
        self.0.profile()
    }
    fn source_id(&self) -> EvidenceSourceId {
        EvidenceSourceId::unchecked(oic_chain_simulator::sui::SOURCE_ID)
    }
    fn now(&self) -> UnixSeconds {
        self.0.clock().now()
    }
    fn head(&self) -> StateReference {
        self.0.head()
    }
    fn finalized(&self) -> StateReference {
        self.0.finalized()
    }
    fn balance(&self, state: &StateReference, address: &Bytes, asset: &AssetKind) -> OicResult<Amount> {
        self.0.balance_at(state, &address.as_slice().try_into().map_err(|_| OicError::invalid_request("Sui address length"))?, asset)
    }
    fn block(&self, height: u64) -> OicResult<IndexedBlock> {
        let c = self.0.checkpoint(height).ok_or_else(missing)?;
        let mut effects = Vec::new();
        for tx in &c.transactions {
            let t = NativeTx { tx_id: tx.tx_id(), from: &tx.sender, to: &tx.recipient, fee: tx.gas_charged as u128, amount: tx.amount as u128 };
            native_legs(&mut effects, t, DiscoveryMechanism::SuiBalanceChange, DiscoveryMechanism::SuiBalanceChange);
        }
        Ok(IndexedBlock { state: StateReference { height, hash: Bytes(c.digest.to_vec()), commitment: "latest".into() }, parent_hash: Bytes(c.previous_digest.to_vec()), effects, approvals: Vec::new() })
    }
}

/// Indexer feed over the Aptos development simulator, by **block height**
/// (not ledger version, which is what the adapter's evidence uses).
///
/// Each committed user transaction contributes `gas_used * gas_unit_price`
/// as a `Fee` leg (`DiscoveryMechanism::AptosGasFee`, also on failure) and,
/// on success, the withdraw/deposit legs of the APT transfer
/// (`DiscoveryMechanism::AptosFungibleAssetEvent`). Use it like
/// [`EvmBlocks`]; `head`/`finalized`/`balance` use the simulator's
/// block-height references. `balance` refuses an address that is not 32
/// bytes (`InvalidRequest`). Shown by `services/reconciler/tests/cosmos_move.rs`.
pub struct AptosBlocks(pub Arc<AptosSimulator>);

impl BlockSource for AptosBlocks {
    fn profile(&self) -> ChainProfile {
        self.0.profile()
    }
    fn source_id(&self) -> EvidenceSourceId {
        EvidenceSourceId::unchecked(oic_chain_simulator::aptos::SOURCE_ID)
    }
    fn now(&self) -> UnixSeconds {
        self.0.clock().now()
    }
    fn head(&self) -> StateReference {
        self.0.head_block()
    }
    fn finalized(&self) -> StateReference {
        self.0.finalized_block()
    }
    fn balance(&self, state: &StateReference, address: &Bytes, asset: &AssetKind) -> OicResult<Amount> {
        self.0.balance_at(state, &address.as_slice().try_into().map_err(|_| OicError::invalid_request("Aptos address length"))?, asset)
    }
    fn block(&self, height: u64) -> OicResult<IndexedBlock> {
        let b = self.0.block(height).ok_or_else(missing)?;
        let mut effects = Vec::new();
        for tx in &b.transactions {
            let t = NativeTx { tx_id: tx.tx_id(), from: &tx.sender, to: &tx.recipient, fee: tx.fee() as u128, amount: tx.amount as u128 };
            native_legs(&mut effects, t, DiscoveryMechanism::AptosGasFee, DiscoveryMechanism::AptosFungibleAssetEvent);
        }
        Ok(IndexedBlock { state: StateReference { height, hash: Bytes(b.hash.to_vec()), commitment: "latest".into() }, parent_hash: Bytes(b.parent_hash.to_vec()), effects, approvals: Vec::new() })
    }
}
