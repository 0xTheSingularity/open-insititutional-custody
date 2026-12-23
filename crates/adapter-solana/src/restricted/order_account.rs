//! The uvm Solana order-account program's executor and owner messages
//! (O04, 0xTheSingularity/uvm#2147; program K03 at uvm `b0c6b44a6`,
//! `contracts/solana/order-account`).
//!
//! The owner approves each order with one EIP-712 `ExecutorOrder` (D97)
//! whose `mandate` is the order's `SolanaOrder` digest. That digest binds the
//! order account, the network's genesis hash and every order field,
//! including the owner nonce of D118. This module rebuilds the digest, holds
//! it to the mandate the signer approved, and decodes the one program
//! instruction a message carries against the signed order, the same way
//! `oic-adapter-evm` holds K02's `executeSwap` to its order.
//!
//! Only `Open`, `Swap`, `Lock`, `Cancel` and `CancelBelow` decode. Every
//! other tag, including the program's own `Enroll`, `Settle`,
//! `RecordCredit`, `Revoke`, `Withdraw`, `Release` and `Rotate`, is refused,
//! as is any trailing byte, other program, second action or venue outside
//! the three Raydium programs. The synthetic test venue of the program's
//! fixtures is admitted only when [`OrderAccountBinding::admit_fixture_venue`]
//! is set; the default is off.
//!
//! No signing path calls this module yet. O02 names an executor payload by
//! the digest of the exact message, and an `Open` carries the owner's
//! signature over the `actions` that digest would sit in, so no `Open` can
//! satisfy it (#129 review 6450035511; `oic-cosign` test `o04_solana_open`).
//! What a Solana action's `payloadDigest` and `nonceSlot` name instead waits
//! on a ruling; until then the Solana adapter's candidate verifier refuses
//! order-account messages and O02 admits only an EVM action.
//!
//! Proposal 0 of the order format is synthetic: F01.02 (uvm#2268) has not
//! frozen it and nothing deploys the program. The layouts here follow uvm
//! `b0c6b44a64d5504caa9a175a3b28a02747f37171`; the tests replay its golden
//! fixtures byte for byte.

use super::signers::{check_signer_roles, SignerPlan, SignerPolicy, SignerRole};
use super::spot::RaydiumPoolKind;
use super::{parse, program_of, split_envelope, Envelope, Limits, Parsed};
use crate::address::{find_program_address, from_base58, Pubkey, SYSTEM_PROGRAM_ID};
use crate::instruction::{decode_instruction, SolanaInstruction};
use crate::message::CompiledInstruction;
use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};
use oic_domain_types::{Bytes, EvidenceBundle, NativeResource, NetworkId, OicError, OicResult};
use sha3::{Digest, Keccak256};

/// Instruction tags the decoder admits. The program's other tags (0, 4 to 9)
/// are refused.
pub const OPEN: u8 = 1;
pub const SWAP: u8 = 2;
pub const LOCK: u8 = 3;
pub const CANCEL: u8 = 10;
pub const CANCEL_BELOW: u8 = 11;

/// `EIP712Domain(string name,string version)`, shared by both domains.
pub const DOMAIN_TYPE: &[u8] = b"EIP712Domain(string name,string version)";
pub const ORDER_DOMAIN_NAME: &[u8] = b"UVM Solana Order Account";
pub const ORDER_DOMAIN_VERSION: &[u8] = b"0";
pub const ORDER_TYPE: &[u8] = b"SolanaOrder(bytes32 account,bytes32 genesis,bytes32 orderId,\
uint32 executorEpoch,uint64 nonce,uint64 maxIn,uint64 minOut,uint64 feeCap,int64 deadline,bytes32 venue,\
bytes32 pool,bytes32 recipient,bytes32 outputMint,bytes32 swapOperation,bytes32 lockCommitment,\
bytes32 credit)";
/// D97: OIC's `ExecutorOrder` domain (`crates/cosign/src/release0.rs`).
pub const EXECUTOR_DOMAIN_NAME: &[u8] = b"UVM Executor Order";
pub const EXECUTOR_DOMAIN_VERSION: &[u8] = b"0-provisional";
pub const EXECUTOR_ORDER_TYPE: &[u8] = b"ExecutorOrder(string operation,bytes32 wallet,\
uint64 walletRevision,bytes32 mandate,bytes32 uihRoot,string grantId,uint64 actionExpiryHeight,\
ExecutorAction[] actions)ExecutorAction(uint8 role,bytes32 executor,bytes32 payloadDigest,\
bytes32 nonceSlot)";
/// Tag of the X02 lock-terms commitment.
pub const LOCK_TAG: &[u8] = b"uvm-order-account/x02-lock/v0\0";

/// PDA seeds of the program's accounts.
pub const AUTHORITY_SEED: &[u8] = b"authority";
pub const ENTITLEMENT_SEED: &[u8] = b"entitlement";
pub const CREDIT_SEED: &[u8] = b"credit";
pub const CLAIM_SEED: &[u8] = b"claim";

/// Program id of the program fixtures' synthetic fixed-rate venue.
pub const FIXTURE_VENUE: Pubkey = [0x0b; 32];

/// Program error the order account returns for an order below the owner's
/// nonce floor (`OrderError::Cancelled`).
pub const ERROR_CANCELLED: u32 = 7024;

/// Half the secp256k1 group order: a larger `s` is the malleable twin.
const HALF_ORDER: [u8; 32] = [
    0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0x5d, 0x57, 0x6e, 0x73, 0x57, 0xa4, 0x50, 0x1d, 0xdf, 0xe9, 0x2f, 0x46, 0x68, 0x1b, 0x20, 0xa0,
];

fn keccak(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Keccak256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

fn uint(value: u64) -> [u8; 32] {
    let mut word = [0; 32];
    word[24..].copy_from_slice(&value.to_be_bytes());
    word
}

fn int(value: i64) -> [u8; 32] {
    let mut word = if value < 0 { [0xff; 32] } else { [0; 32] };
    word[24..].copy_from_slice(&value.to_be_bytes());
    word
}

fn domain_separator(name: &[u8], version: &[u8]) -> [u8; 32] {
    keccak(&[
        &keccak(&[DOMAIN_TYPE]),
        &keccak(&[name]),
        &keccak(&[version]),
    ])
}

/// Strict little-endian reader: a decode must consume every byte.
struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
    fn take<const N: usize>(&mut self) -> OicResult<[u8; N]> {
        if self.0.len() < N {
            return Err(OicError::unverifiable(
                "order-account instruction data is truncated",
            ));
        }
        let (head, tail) = self.0.split_at(N);
        self.0 = tail;
        let mut out = [0; N];
        out.copy_from_slice(head);
        Ok(out)
    }
    fn u32(&mut self) -> OicResult<u32> {
        Ok(u32::from_le_bytes(self.take()?))
    }
    fn u64(&mut self) -> OicResult<u64> {
        Ok(u64::from_le_bytes(self.take()?))
    }
    fn i64(&mut self) -> OicResult<i64> {
        Ok(i64::from_le_bytes(self.take()?))
    }
    fn finish(self) -> OicResult<()> {
        if !self.0.is_empty() {
            return Err(OicError::unverifiable(format!(
                "order-account instruction data has {} trailing bytes",
                self.0.len()
            )));
        }
        Ok(())
    }
}

/// The transmitted fields of a signed order. `account` and `genesis` are
/// not sent: the program fills them from the account it runs on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SolanaOrder {
    pub order_id: [u8; 32],
    pub executor_epoch: u32,
    /// Owner nonce (D118): `CancelBelow` cancels every lower nonce.
    pub nonce: u64,
    pub max_in: u64,
    pub min_out: u64,
    pub fee_cap: u64,
    pub deadline: i64,
    pub venue: Pubkey,
    pub pool: Pubkey,
    pub recipient: Pubkey,
    pub output_mint: Pubkey,
    /// Zero when no swap is permitted.
    pub swap_operation: [u8; 32],
    /// [`LockTerms::commitment`] of the X02 branch; zero when no lock.
    pub lock_commitment: [u8; 32],
    /// CCTP message hash of a recorded credit; zero for free principal.
    pub credit: [u8; 32],
}

/// Encoded length of a [`SolanaOrder`].
pub const ORDER_LEN: usize = 32 + 4 + 8 + 8 * 3 + 8 + 32 * 4 + 32 * 3;

impl SolanaOrder {
    fn read(r: &mut Reader) -> OicResult<Self> {
        Ok(Self {
            order_id: r.take()?,
            executor_epoch: r.u32()?,
            nonce: r.u64()?,
            max_in: r.u64()?,
            min_out: r.u64()?,
            fee_cap: r.u64()?,
            deadline: r.i64()?,
            venue: r.take()?,
            pool: r.take()?,
            recipient: r.take()?,
            output_mint: r.take()?,
            swap_operation: r.take()?,
            lock_commitment: r.take()?,
            credit: r.take()?,
        })
    }

    /// Strictly decode exactly [`ORDER_LEN`] bytes.
    pub fn decode(bytes: &[u8]) -> OicResult<Self> {
        let mut r = Reader(bytes);
        let order = Self::read(&mut r)?;
        r.finish()?;
        Ok(order)
    }

    /// The EIP-712 `SolanaOrder` digest for order account `account` on the
    /// network with genesis hash `genesis`: the `ExecutorOrder` mandate.
    pub fn digest(&self, account: &Pubkey, genesis: &[u8; 32]) -> [u8; 32] {
        let words: [[u8; 32]; 17] = [
            keccak(&[ORDER_TYPE]),
            *account,
            *genesis,
            self.order_id,
            uint(u64::from(self.executor_epoch)),
            uint(self.nonce),
            uint(self.max_in),
            uint(self.min_out),
            uint(self.fee_cap),
            int(self.deadline),
            self.venue,
            self.pool,
            self.recipient,
            self.output_mint,
            self.swap_operation,
            self.lock_commitment,
            self.credit,
        ];
        let parts: Vec<&[u8]> = words.iter().map(|w| &w[..]).collect();
        let order = keccak(&parts);
        keccak(&[
            b"\x19\x01",
            &domain_separator(ORDER_DOMAIN_NAME, ORDER_DOMAIN_VERSION),
            &order,
        ])
    }
}

/// The `ExecutorOrder` fields `Open` carries besides the order, its dynamic
/// members as their EIP-712 hashes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExecutorEnvelope {
    pub operation_hash: [u8; 32],
    pub wallet: [u8; 32],
    pub wallet_revision: u64,
    pub grant_hash: [u8; 32],
    pub action_expiry_height: u64,
    pub actions_hash: [u8; 32],
}

impl ExecutorEnvelope {
    fn read(r: &mut Reader) -> OicResult<Self> {
        Ok(Self {
            operation_hash: r.take()?,
            wallet: r.take()?,
            wallet_revision: r.u64()?,
            grant_hash: r.take()?,
            action_expiry_height: r.u64()?,
            actions_hash: r.take()?,
        })
    }

    /// Strictly decode the 144-byte envelope.
    pub fn decode(bytes: &[u8]) -> OicResult<Self> {
        let mut r = Reader(bytes);
        let envelope = Self::read(&mut r)?;
        r.finish()?;
        Ok(envelope)
    }

    /// The `ExecutorOrder` digest with `mandate` and `uih_root`.
    pub fn digest(&self, mandate: &[u8; 32], uih_root: &[u8; 32]) -> [u8; 32] {
        let hash = keccak(&[
            &keccak(&[EXECUTOR_ORDER_TYPE]),
            &self.operation_hash,
            &self.wallet,
            &uint(self.wallet_revision),
            mandate,
            uih_root,
            &self.grant_hash,
            &uint(self.action_expiry_height),
            &self.actions_hash,
        ]);
        keccak(&[
            b"\x19\x01",
            &domain_separator(EXECUTOR_DOMAIN_NAME, EXECUTOR_DOMAIN_VERSION),
            &hash,
        ])
    }
}

/// The X02 source-lock terms an order commits to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LockTerms {
    pub provider: Pubkey,
    pub units: u64,
    pub destination_usdc: [u8; 32],
    pub destination_eth: [u8; 32],
    pub usdc_units: u64,
    pub wei: u64,
    pub generation: u32,
    pub delivery_cutoff: i64,
    pub escalation_deadline: i64,
    pub proof_key: Pubkey,
}

impl LockTerms {
    fn read(r: &mut Reader) -> OicResult<Self> {
        Ok(Self {
            provider: r.take()?,
            units: r.u64()?,
            destination_usdc: r.take()?,
            destination_eth: r.take()?,
            usdc_units: r.u64()?,
            wei: r.u64()?,
            generation: r.u32()?,
            delivery_cutoff: r.i64()?,
            escalation_deadline: r.i64()?,
            proof_key: r.take()?,
        })
    }

    fn encode(&self) -> Vec<u8> {
        [
            &self.provider[..],
            &self.units.to_le_bytes(),
            &self.destination_usdc,
            &self.destination_eth,
            &self.usdc_units.to_le_bytes(),
            &self.wei.to_le_bytes(),
            &self.generation.to_le_bytes(),
            &self.delivery_cutoff.to_le_bytes(),
            &self.escalation_deadline.to_le_bytes(),
            &self.proof_key,
        ]
        .concat()
    }

    /// The commitment an order's `lock_commitment` names.
    pub fn commitment(&self, account: &Pubkey, order_id: &[u8; 32]) -> [u8; 32] {
        keccak(&[LOCK_TAG, account, order_id, &self.encode()])
    }
}

/// One decoded order-account instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum OrderInstruction {
    Open {
        order: SolanaOrder,
        envelope: ExecutorEnvelope,
        signature: [u8; 65],
    },
    Swap {
        order_id: [u8; 32],
        amount_in: u64,
    },
    Lock {
        order_id: [u8; 32],
        terms: LockTerms,
    },
    Cancel {
        order_id: [u8; 32],
    },
    CancelBelow {
        nonce: u64,
    },
}

impl OrderInstruction {
    /// Decode instruction data. Refuses an empty, unknown or unadmitted tag
    /// (`UnsupportedCapability`) and truncated or trailing bytes
    /// (`UnverifiableTransaction`).
    pub fn decode(data: &[u8]) -> OicResult<Self> {
        let (&tag, rest) = data
            .split_first()
            .ok_or_else(|| OicError::unverifiable("order-account instruction has no data"))?;
        let mut r = Reader(rest);
        let ix = match tag {
            OPEN => Self::Open {
                order: SolanaOrder::read(&mut r)?,
                envelope: ExecutorEnvelope::read(&mut r)?,
                signature: r.take()?,
            },
            SWAP => Self::Swap {
                order_id: r.take()?,
                amount_in: r.u64()?,
            },
            LOCK => Self::Lock {
                order_id: r.take()?,
                terms: LockTerms::read(&mut r)?,
            },
            CANCEL => Self::Cancel {
                order_id: r.take()?,
            },
            CANCEL_BELOW => Self::CancelBelow { nonce: r.u64()? },
            other => {
                return Err(OicError::unsupported(format!(
                    "order-account instruction tag {other} is not admitted"
                )))
            }
        };
        r.finish()?;
        Ok(ix)
    }
}

/// The Ethereum address that signed `digest`. `signature` is `r || s || v`
/// with `v` 27 or 28; a high `s` is refused, as the program refuses it.
pub fn recover_owner(digest: &[u8; 32], signature: &[u8; 65]) -> OicResult<[u8; 20]> {
    let bad = |why: &str| OicError::unverifiable(format!("owner signature {why}"));
    let recovery = match signature[64] {
        27 => RecoveryId::from_byte(0),
        28 => RecoveryId::from_byte(1),
        _ => None,
    }
    .ok_or_else(|| bad("has a recovery byte other than 27 or 28"))?;
    if signature[32..64] > HALF_ORDER[..] {
        return Err(bad("has a high s (the malleable twin)"));
    }
    let sig = Signature::from_slice(&signature[..64]).map_err(|_| bad("is malformed"))?;
    let key = VerifyingKey::recover_from_prehash(digest, &sig, recovery)
        .map_err(|_| bad("does not recover a key"))?;
    let point = key.to_encoded_point(false);
    let hash = keccak(&[&point.as_bytes()[1..]]);
    let mut address = [0; 20];
    address.copy_from_slice(&hash[12..]);
    Ok(address)
}

/// The enrolled identities of one order account, read from its rooted
/// state, and the switch for the fixture venue.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrderAccountBinding {
    pub program_id: Pubkey,
    /// The order account (state PDA): the `account` the owner signs.
    pub account: Pubkey,
    /// Genesis hash of the network the owner signs for.
    pub genesis: [u8; 32],
    /// The owner's Ethereum address.
    pub owner: [u8; 20],
    pub recovery: Pubkey,
    pub executor: Pubkey,
    pub payer: Pubkey,
    pub nonce_account: Pubkey,
    pub nonce_authority: Pubkey,
    pub vault: Pubkey,
    pub mint: Pubkey,
    pub token_program: Pubkey,
    /// Current executor epoch.
    pub executor_epoch: u32,
    /// The owner's cancel floor (D118): orders with a lower nonce are
    /// cancelled.
    pub nonce_floor: u64,
    /// Admit [`FIXTURE_VENUE`] next to Raydium. Off by default; only the
    /// program's `fixture-venue` test build calls it.
    pub admit_fixture_venue: bool,
}

/// What the signer approved for one order: the order and the
/// `ExecutorOrder` that names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignedOrder {
    pub order: SolanaOrder,
    /// The `ExecutorOrder`'s `mandate`. It must equal the order's
    /// [`SolanaOrder::digest`] on the bound account and network.
    pub mandate: [u8; 32],
    /// The `ExecutorOrder`'s EIP-712 digest. `Open` must carry an envelope
    /// that rebuilds it, and the owner's signature over it.
    pub executor_order_digest: [u8; 32],
}

/// A verified order-account message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedOrderAction {
    pub instruction: OrderInstruction,
    pub envelope: Envelope,
    /// Executor actions only; owner actions are checked by account shape.
    pub signers: Option<SignerPlan>,
    /// The message's blockhash: the durable nonce value it spends when
    /// [`Envelope::durable_nonce`] is set.
    pub recent_blockhash: [u8; 32],
}

impl VerifiedOrderAction {
    /// The native replay resource the message spends, mapped as the
    /// transfer verifier maps a durable-nonce message
    /// (`NativeResource::SolanaDurableNonce`), so
    /// `NativeNonceSlot::from_resources` gives one slot for both paths.
    /// `None` for a message without a durable nonce. The slot is the
    /// executor transaction's replay slot; it never carries the order's D118
    /// nonce, which [`check_signed_order`] holds to the floor.
    pub fn native_resource(&self, network_id: &NetworkId) -> Option<NativeResource> {
        self.envelope
            .durable_nonce
            .map(|account| NativeResource::SolanaDurableNonce {
                network_id: network_id.clone(),
                nonce_account: Bytes(account.to_vec()),
                nonce_value: Bytes(self.recent_blockhash.to_vec()),
            })
    }
}

/// A venue the program calls.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Venue {
    Raydium(RaydiumPoolKind),
    Fixture,
}

impl Venue {
    fn of(program: &Pubkey, binding: &OrderAccountBinding) -> OicResult<Self> {
        for kind in [
            RaydiumPoolKind::AmmV4,
            RaydiumPoolKind::Cpmm,
            RaydiumPoolKind::Clmm,
        ] {
            if *program == kind.program_id() {
                return Ok(Self::Raydium(kind));
            }
        }
        if binding.admit_fixture_venue && *program == FIXTURE_VENUE {
            return Ok(Self::Fixture);
        }
        Err(OicError::unsupported(format!(
            "venue {} is not one the order account calls",
            crate::address::to_base58(program)
        )))
    }

    /// Writable flags of the venue accounts after `Swap`'s 13 fixed ones,
    /// as the program's `VenueKind::accounts` lists them.
    fn accounts(self, count: usize) -> OicResult<Vec<bool>> {
        let (fixed, more): (&[bool], usize) = match self {
            Self::Raydium(RaydiumPoolKind::AmmV4) => (&[false, true, true], 0),
            Self::Raydium(RaydiumPoolKind::Cpmm) => (&[false, false, true, true, false, true], 0),
            Self::Raydium(RaydiumPoolKind::Clmm) => {
                (&[false, true, true, true, false, false, false, true], 3)
            }
            Self::Fixture => (&[true, true, false], 0),
        };
        if count < fixed.len() || count > fixed.len() + more {
            return Err(OicError::unverifiable(format!(
                "venue takes {} to {} accounts, found {count}",
                fixed.len(),
                fixed.len() + more
            )));
        }
        let mut flags = fixed.to_vec();
        flags.resize(count, true);
        Ok(flags)
    }
}

fn pda(binding: &OrderAccountBinding, seed: &[u8], id: &[u8; 32]) -> OicResult<Pubkey> {
    Ok(find_program_address(&[seed, &binding.account, id], &binding.program_id)?.0)
}

/// One expected account: its key (`None` for any) and its flag, `S` signer
/// and writable, `s` signer, `w` writable, `r` neither.
type Slot = (Option<Pubkey>, u8);

fn privileges(flag: u8) -> (bool, bool) {
    match flag {
        b'S' => (true, true),
        b's' => (true, false),
        b'w' => (false, true),
        _ => (false, false),
    }
}

/// Hold `ix`'s accounts to `slots`, position by position. A key shared by
/// several positions (D108: executor, payer and nonce authority may be one
/// key) is writable when any of them is, as the runtime gives it. A signer
/// in a position that does not sign is refused, although the program
/// itself would accept it: no admitted shape needs one. Returns the keys
/// in order.
fn check_shape(
    p: &Parsed,
    ix: &CompiledInstruction,
    slots: &[Slot],
    what: &str,
) -> OicResult<Vec<Pubkey>> {
    super::expect_accounts(ix, slots.len(), what)?;
    let idx: Vec<usize> = ix.accounts.iter().map(|&a| usize::from(a)).collect();
    let keys = idx
        .iter()
        .map(|&i| {
            p.keys
                .get(i)
                .copied()
                .ok_or_else(|| OicError::unverifiable("instruction account index out of range"))
        })
        .collect::<OicResult<Vec<Pubkey>>>()?;
    for (pos, ((want, flag), key)) in slots.iter().zip(&keys).enumerate() {
        if want.is_some_and(|w| w != *key) {
            return Err(OicError::unverifiable(format!(
                "{what} account {pos} is not the bound account"
            )));
        }
        let (signer, mut writable) = privileges(*flag);
        for ((_, other_flag), other) in slots.iter().zip(&keys) {
            if other == key {
                writable |= privileges(*other_flag).1;
            }
        }
        if (p.msg.is_signer(idx[pos]), p.msg.is_writable(idx[pos])) != (signer, writable) {
            return Err(OicError::unverifiable(format!("{what} account {pos} has other signer or writable privileges than the program admits")));
        }
    }
    Ok(keys)
}

/// Hold the signed order to the binding: its digest is the approved
/// mandate, its epoch current, its nonce at or above the floor.
pub fn check_signed_order(signed: &SignedOrder, binding: &OrderAccountBinding) -> OicResult<()> {
    let order = &signed.order;
    if order.digest(&binding.account, &binding.genesis) != signed.mandate {
        return Err(OicError::unverifiable("the SolanaOrder digest on this account and network differs from the ExecutorOrder mandate"));
    }
    if order.nonce < binding.nonce_floor {
        return Err(OicError::unverifiable(format!(
            "order nonce {} is below the owner's cancel floor {} (the program refuses it with {ERROR_CANCELLED})",
            order.nonce, binding.nonce_floor
        )));
    }
    if order.executor_epoch != binding.executor_epoch {
        return Err(OicError::unverifiable(format!(
            "order names executor epoch {}, the account is at {}",
            order.executor_epoch, binding.executor_epoch
        )));
    }
    if order.swap_operation == [0; 32] && order.lock_commitment == [0; 32] {
        return Err(OicError::unverifiable(
            "order permits neither a swap nor a lock",
        ));
    }
    if order.swap_operation != [0; 32] {
        Venue::of(&order.venue, binding)?;
    }
    Ok(())
}

/// The one body instruction of `p`, which must call the order account.
fn single_action<'a>(
    p: &'a Parsed,
    envelope: &Envelope,
    binding: &OrderAccountBinding,
) -> OicResult<&'a CompiledInstruction> {
    let [i] = envelope.body[..] else {
        return Err(OicError::unsupported(
            "an order-account message must carry exactly one action",
        ));
    };
    let ix = &p.msg.instructions[i];
    if program_of(&p.msg, ix)? != binding.program_id {
        return Err(OicError::unsupported(
            "the action does not call the bound order-account program",
        ));
    }
    Ok(ix)
}

/// Verify an executor message (`Open`, `Swap` or `Lock`) against the signed
/// order. The message must advance the bound durable nonce first under the
/// bound authority, and be signed by exactly the payer, executor and nonce
/// authority, which may share keys (D108).
///
/// Refuses: a mandate that is not the order's digest, an order below the
/// nonce floor or of another epoch, an owner signature that does not
/// recover the enrolled owner over the approved `ExecutorOrder`, any other
/// order, amount, venue, pool, recipient, lock terms, account or privilege,
/// and any owner, unknown or second instruction.
pub fn verify_executor_message(
    bytes: &[u8],
    binding: &OrderAccountBinding,
    signed: &SignedOrder,
    limits: &Limits,
    evidence: &EvidenceBundle,
) -> OicResult<VerifiedOrderAction> {
    super::require_rooted(evidence)?;
    check_signed_order(signed, binding)?;
    let order = &signed.order;
    let p = parse(bytes, evidence)?;
    let envelope = split_envelope(&p, limits)?;
    if envelope.durable_nonce != Some(binding.nonce_account) {
        return Err(OicError::unverifiable(
            "executor message does not advance the bound durable nonce first",
        ));
    }
    if let SolanaInstruction::AdvanceNonceAccount { authority, .. } =
        decode_instruction(&p.msg, &p.keys, &p.msg.instructions[0])?
    {
        if authority != binding.nonce_authority {
            return Err(OicError::unverifiable(
                "the durable nonce is advanced by another authority",
            ));
        }
    }
    let policy = SignerPolicy {
        roles: vec![
            (SignerRole::FeePayer, binding.payer),
            (SignerRole::Executor, binding.executor),
            (SignerRole::NonceAuthority, binding.nonce_authority),
        ],
        shared: vec![
            (SignerRole::FeePayer, SignerRole::Executor),
            (SignerRole::FeePayer, SignerRole::NonceAuthority),
            (SignerRole::Executor, SignerRole::NonceAuthority),
        ],
    };
    let signers = check_signer_roles(&p.msg, bytes, &policy)?;
    let ix = single_action(&p, &envelope, binding)?;
    let instruction = OrderInstruction::decode(&ix.data)?;

    let sysvar = |name: &str| from_base58(name).map(Some);
    let clock = sysvar("SysvarC1ock11111111111111111111111111111111")?;
    let rent = sysvar("SysvarRent111111111111111111111111111111111")?;
    let instructions = sysvar("Sysvar1nstructions1111111111111111111111111")?;
    let system = Some(SYSTEM_PROGRAM_ID);
    let b = binding;
    let entitlement = Some(pda(b, ENTITLEMENT_SEED, &order.order_id)?);
    let head = [
        (Some(b.payer), b'S'),
        (Some(b.executor), b's'),
        (Some(b.account), b'w'),
        (entitlement, b'w'),
    ];

    match &instruction {
        OrderInstruction::Open {
            order: sent,
            envelope: ee,
            signature,
        } => {
            if sent != order {
                return Err(OicError::unverifiable(
                    "Open carries another order than the signed one",
                ));
            }
            if ee.digest(&signed.mandate, &order.order_id) != signed.executor_order_digest {
                return Err(OicError::unverifiable(
                    "Open's envelope does not rebuild the approved ExecutorOrder",
                ));
            }
            if recover_owner(&signed.executor_order_digest, signature)? != b.owner {
                return Err(OicError::unverifiable(
                    "Open's signature does not recover the enrolled owner",
                ));
            }
            let mut slots = head.to_vec();
            slots.extend([
                (Some(b.vault), b'w'),
                (clock, b'r'),
                (rent, b'r'),
                (instructions, b'r'),
                (system, b'r'),
            ]);
            if order.credit != [0; 32] {
                slots.push((Some(pda(b, CREDIT_SEED, &order.credit)?), b'w'));
            }
            check_shape(&p, ix, &slots, "Open")?;
        }
        OrderInstruction::Swap {
            order_id,
            amount_in,
        } => {
            if *order_id != order.order_id || order.swap_operation == [0; 32] {
                return Err(OicError::unverifiable(
                    "Swap names another order, or the order permits no swap",
                ));
            }
            if *amount_in == 0 || *amount_in > order.max_in {
                return Err(OicError::unverifiable(format!(
                    "swap input {amount_in} is outside the signed 1..={}",
                    order.max_in
                )));
            }
            let venue = Venue::of(&order.venue, b)?;
            if ix.accounts.len() < 13 {
                return Err(OicError::unverifiable("Swap is missing its fixed accounts"));
            }
            let authority = find_program_address(&[AUTHORITY_SEED, &b.account], &b.program_id)?.0;
            let mut slots = head.to_vec();
            slots.extend([
                (Some(authority), b'r'),
                (Some(b.vault), b'w'),
                (Some(b.mint), b'r'),
                (Some(order.recipient), b'w'),
                (Some(b.token_program), b'r'),
                (Some(order.venue), b'r'),
                (
                    Some(order.pool),
                    if venue == Venue::Fixture { b'r' } else { b'w' },
                ),
                (clock, b'r'),
                (instructions, b'r'),
            ]);
            slots.extend(
                venue
                    .accounts(ix.accounts.len() - 13)?
                    .into_iter()
                    .map(|w| (None, if w { b'w' } else { b'r' })),
            );
            let keys = check_shape(&p, ix, &slots, "Swap")?;
            // A venue account may not alias a bound identity or signer.
            if keys[13..].iter().any(|k| keys[..13].contains(k)) {
                return Err(OicError::unverifiable(
                    "a venue account repeats one of Swap's fixed accounts",
                ));
            }
        }
        OrderInstruction::Lock { order_id, terms } => {
            if *order_id != order.order_id || order.lock_commitment == [0; 32] {
                return Err(OicError::unverifiable(
                    "Lock names another order, or the order permits no lock",
                ));
            }
            if terms.commitment(&b.account, order_id) != order.lock_commitment {
                return Err(OicError::unverifiable(
                    "Lock's terms differ from the signed lock commitment",
                ));
            }
            if terms.units == 0 || terms.units > order.max_in {
                return Err(OicError::unverifiable(format!(
                    "lock of {} units is outside the signed 1..={}",
                    terms.units, order.max_in
                )));
            }
            let mut slots = head.to_vec();
            slots.extend([
                (Some(pda(b, CLAIM_SEED, order_id)?), b'w'),
                (Some(terms.provider), b'r'),
                (clock, b'r'),
                (rent, b'r'),
                (instructions, b'r'),
                (system, b'r'),
            ]);
            check_shape(&p, ix, &slots, "Lock")?;
        }
        OrderInstruction::Cancel { .. } | OrderInstruction::CancelBelow { .. } => {
            return Err(OicError::unsupported(
                "Cancel and CancelBelow are the owner's recovery actions, not executor actions",
            ));
        }
    }
    Ok(VerifiedOrderAction {
        instruction,
        envelope,
        signers: Some(signers),
        recent_blockhash: p.msg.recent_blockhash,
    })
}

/// Verify an owner recovery message: one `Cancel` of `order_id` or one
/// `CancelBelow`, signed by the enrolled recovery key. `Cancel`'s funder
/// pays the cancelled record's rent and may be any signer. Every executor
/// instruction and unknown tag is refused.
pub fn verify_owner_cancel(
    bytes: &[u8],
    binding: &OrderAccountBinding,
    limits: &Limits,
    evidence: &EvidenceBundle,
) -> OicResult<VerifiedOrderAction> {
    super::require_rooted(evidence)?;
    let p = parse(bytes, evidence)?;
    let envelope = split_envelope(&p, limits)?;
    let ix = single_action(&p, &envelope, binding)?;
    let instruction = OrderInstruction::decode(&ix.data)?;
    let b = binding;
    match &instruction {
        OrderInstruction::Cancel { order_id } => {
            let rent = from_base58("SysvarRent111111111111111111111111111111111")?;
            let slots = [
                (Some(b.recovery), b's'),
                (None, b'S'),
                (Some(b.account), b'w'),
                (Some(pda(b, ENTITLEMENT_SEED, order_id)?), b'w'),
                (Some(rent), b'r'),
                (Some(SYSTEM_PROGRAM_ID), b'r'),
            ];
            check_shape(&p, ix, &slots, "Cancel")?;
        }
        OrderInstruction::CancelBelow { .. } => {
            check_shape(
                &p,
                ix,
                &[(Some(b.recovery), b's'), (Some(b.account), b'w')],
                "CancelBelow",
            )?;
        }
        _ => {
            return Err(OicError::unsupported(
                "an owner message may carry only Cancel or CancelBelow",
            ))
        }
    }
    Ok(VerifiedOrderAction {
        instruction,
        envelope,
        signers: None,
        recent_blockhash: p.msg.recent_blockhash,
    })
}
