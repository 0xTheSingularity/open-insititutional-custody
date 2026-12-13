//! The trusted approval display (RFC 0001 §4.3, RFC 0002 §8, A34/C15).
//!
//! An [`ApprovalDisplay`] is produced only by
//! [`IndependentVerifier::render`](crate::IndependentVerifier::render) from
//! verified objects: every value is either decoded from the candidate's
//! native bytes by the pinned adapter, recomputed (hashes, addresses, amount
//! formatting), or read from a registry/policy object whose identity the
//! approval binds. Nothing is copied from a console-supplied description.
//!
//! ## Amount formatting rule
//!
//! [`format_amount`] renders `base_units / 10^decimals` exactly, using only
//! integer/string arithmetic (no floating point):
//!
//! * the integer part has no leading zeros (a lone `0` when below one unit)
//!   and no thousands separators;
//! * the fractional part is written to full precision and then trailing
//!   zeros are trimmed;
//! * if the fractional part is entirely zero the decimal point is omitted.
//!
//! Examples: `(1_500_000, 6) -> "1.5"`, `(1_000_000, 6) -> "1"`,
//! `(1_000_000, 18) -> "0.000000000001"`, `(1_000_000, 9) -> "0.001"`,
//! `(0, 6) -> "0"`, `(42, 0) -> "42"`.
//!
//! ## Card rendering
//!
//! `Display` renders a fixed-width card of exactly [`CARD_WIDTH`] columns per
//! line, ASCII only. Every value is passed through [`sanitize_display_text`]
//! so control characters, ANSI escapes, bidi overrides, and other non-ASCII
//! code points are shown as visible `\u{..}` escapes and can never disguise
//! or reorder what the approver reads. Long values wrap onto continuation
//! lines; nothing is truncated.
//!
//! ```
//! use oic_approval_verifier::{format_amount, sanitize_display_text};
//! assert_eq!(format_amount(1_500_000, 6), "1.5");
//! assert_eq!(format_amount(1_000_000, 18), "0.000000000001");
//! // A right-to-left override cannot reorder what the approver reads.
//! assert_eq!(sanitize_display_text("pay\u{202e}evil"), "pay\\u{202e}evil");
//! ```
//!
//! The unit tests in this file (`amount_formatting_rule`,
//! `sanitizer_escapes_everything_but_printable_ascii`,
//! `address_and_asset_identity_formatting`) and
//! `card_rendering_is_fixed_width_ascii_and_sanitized` in `tests/display.rs`
//! show each rule.

use oic_adapter_evm::address::eip55;
use oic_adapter_solana::address::to_base58;
use oic_domain_types::*;
use serde::{Deserialize, Serialize};
use std::fmt;

/// Width in columns of every line of the rendered card.
pub const CARD_WIDTH: usize = 80;
const LABEL_WIDTH: usize = 22;
const INNER_WIDTH: usize = CARD_WIDTH - 4;
const VALUE_WIDTH: usize = INNER_WIDTH - LABEL_WIDTH;

/// Chain state the evidence bundle is anchored to. Part of
/// [`ApprovalDisplay`]; read it, do not build it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceStateDisplay {
    /// Block or slot height of the observed state.
    pub height: u64,
    /// `0x`-prefixed lowercase hex of the block/bank hash.
    pub hash: String,
    /// The evidence's commitment level, as the evidence bundle states it.
    pub commitment: String,
}

/// Summary of the bounded template an approver authorizes in
/// `BoundedDirectTransfer` mode. Present in [`ApprovalDisplay::template`]
/// only in that mode; see `bounded_mode_grants_bind_a_template`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TemplateSummary {
    /// Wallet the template may pay from.
    pub chain_wallet_id: ChainWalletId,
    /// Network the template is valid on.
    pub network_id: NetworkId,
    /// Registry asset being transferred.
    pub asset_id: AssetId,
    /// Exact amount in base units, as decimal text.
    pub amount_base_units: String,
    /// Registry destination the template pays.
    pub destination_id: DestinationId,
    /// Version of that destination record.
    pub destination_version: u32,
    /// Destination address in its chain's human form.
    pub destination_address_display: String,
    /// Fee ceiling in native base units, as decimal text.
    pub max_native_fee_base_units: String,
    /// How many successful payments the template allows.
    pub maximum_successful_payments: u8,
    /// Fields the builder may fill after approval.
    pub fillable: Vec<FillableField>,
}

/// What the independent approval client shows before an approver signs.
///
/// Get it from [`IndependentVerifier::render`](crate::IndependentVerifier::render),
/// show it (`to_string()` gives the card), and pass it unchanged to
/// [`IndependentVerifier::approve`](crate::IndependentVerifier::approve).
/// Never build or edit one yourself: `approve` refuses any display that does
/// not equal its own re-render.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalDisplay {
    /// Network of the enrolled chain profile.
    pub network_id: NetworkId,
    /// The enrolled chain profile the candidate was decoded under.
    pub chain_profile_id: ChainProfileId,
    /// Recomputed from the key descriptor by the adapter's `derive_address`.
    pub wallet_address_display: String,
    /// `"direct_transfer"`, or `"cancellation"` for a fee-only transaction
    /// that invalidates the intent's pending candidate (its amount is zero
    /// and its recipient is the wallet itself).
    pub operation_kind: String,
    /// `native`, `erc20 contract=0x…` (EIP-55), or `spl mint=… program=…` (base58).
    pub asset_identity: String,
    /// Symbol from the registry asset (a label, not an identity).
    pub asset_symbol_from_registry: String,
    /// Registry decimals used to format the amount.
    pub decimals: u8,
    /// Decoded amount in base units, as decimal text.
    pub amount_base_units: String,
    /// See the module-level amount formatting rule.
    pub amount_display: String,
    /// Formatted from the decoded recipient bytes.
    pub recipient_address_display: String,
    /// Registry destination the intent names.
    pub destination_id: DestinationId,
    /// Version of that destination record.
    pub destination_version: u32,
    /// Registry display name of the destination.
    pub destination_display_name: String,
    /// Decoded recipient bytes equal the registry destination's address on
    /// the profile's network.
    /// When false, `approve` refuses to sign.
    pub destination_matches_registry: bool,
    /// Decoded fee ceiling in native base units, as decimal text.
    pub max_native_fee_base_units: String,
    /// The intent's stated purpose.
    pub purpose: OperationPurpose,
    /// The intent being approved.
    pub intent_id: IntentId,
    /// The intent's external reference text.
    pub external_reference: String,
    /// The candidate that was decoded.
    pub candidate_id: CandidateId,
    /// That candidate's revision.
    pub candidate_revision: u32,
    /// The vault's policy.
    pub policy_id: PolicyId,
    /// The policy epoch the grant will bind.
    pub policy_epoch: Epoch,
    /// Recomputed preview hash an exact-candidate grant binds.
    pub preview_hash: Hash32,
    /// Recomputed intent hash every grant binds.
    pub intent_hash: Hash32,
    /// Chain state the evidence was observed at.
    pub evidence_state: EvidenceStateDisplay,
    /// Evidence age at render time; the only field `approve` lets change.
    pub evidence_age_seconds: u64,
    /// Exact-candidate or bounded-template approval.
    pub approval_mode: ApprovalMode,
    /// The bounded template, in bounded mode only.
    pub template: Option<TemplateSummary>,
    /// Warnings the approver must see: destination mismatch, simulator or
    /// single-provider evidence, stale or future evidence, inactive wallet.
    pub warnings: Vec<String>,
}

/// Exact decimal rendering of `base_units / 10^decimals`; see the module docs.
/// Never fails and never uses floating point.
pub fn format_amount(base_units: u128, decimals: u8) -> String {
    let digits = base_units.to_string();
    let d = usize::from(decimals);
    if d == 0 {
        return digits;
    }
    let padded = if digits.len() <= d { format!("{}{}", "0".repeat(d + 1 - digits.len()), digits) } else { digits };
    let (int_part, frac_part) = padded.split_at(padded.len() - d);
    let frac = frac_part.trim_end_matches('0');
    if frac.is_empty() {
        int_part.to_string()
    } else {
        format!("{int_part}.{frac}")
    }
}

/// Human form of a chain-native address on `profile`'s network: as
/// [`format_native_address`], except that a Bitcoin scriptPubKey becomes
/// its payment address for the profile's network (`bc1…` on
/// `bitcoin-mainnet`, `tb1…` on `bitcoin-signet` and `bitcoin-testnet4`,
/// `bcrt1…` on `bitcoin-regtest` and the `bitcoin-devsim` simulator).
///
/// A script with no standard address is `UnverifiableTransaction`; a
/// Bitcoin network not listed here is `UnsupportedCapability`.
pub fn format_profile_address(profile: &oic_adapter_api::ChainProfile, bytes: &[u8]) -> OicResult<String> {
    if profile.adapter_id.as_str() != oic_adapter_bitcoin::ADAPTER_ID {
        return format_native_address(&profile.adapter_id, bytes);
    }
    use oic_adapter_bitcoin::address::{script_to_address, AddressNetwork};
    let network = match profile.network_id.as_str() {
        "bitcoin-mainnet" => AddressNetwork::Mainnet,
        "bitcoin-signet" | "bitcoin-testnet4" => AddressNetwork::Testnet,
        "bitcoin-regtest" | "bitcoin-devsim" => AddressNetwork::Regtest,
        other => return Err(OicError::unsupported(format!("no Bitcoin address prefix for network `{other}`"))),
    };
    script_to_address(bytes, network).map_err(|e| OicError::unverifiable(format!("Bitcoin script has no payment address: {}", e.detail)))
}

/// Human form of a chain-native address for a pinned adapter: EIP-55 for
/// `evm` (20 bytes), base58 for `solana` (32 bytes), the classic `r…`
/// address for `xrpl` (20-byte AccountID, or 24 bytes with a destination
/// tag shown as `?dt=<tag>`). Bitcoin needs its network: use
/// [`format_profile_address`].
///
/// A wrong length is `UnverifiableTransaction`; another adapter is
/// `UnsupportedCapability`.
pub fn format_native_address(adapter_id: &AdapterId, bytes: &[u8]) -> OicResult<String> {
    match adapter_id.as_str() {
        oic_adapter_xrpl::ADAPTER_ID => oic_adapter_xrpl::address::destination_display(bytes)
            .map_err(|_| OicError::unverifiable(format!("XRPL address must be 20 or 24 bytes, got {}", bytes.len()))),
        oic_adapter_evm::ADAPTER_ID => {
            let a: [u8; 20] = bytes.try_into().map_err(|_| OicError::unverifiable(format!("EVM address must be 20 bytes, got {}", bytes.len())))?;
            Ok(eip55(&a))
        }
        oic_adapter_solana::ADAPTER_ID => {
            let a: [u8; 32] = bytes.try_into().map_err(|_| OicError::unverifiable(format!("Solana address must be 32 bytes, got {}", bytes.len())))?;
            Ok(to_base58(&a))
        }
        other => Err(OicError::unsupported(format!("no address formatter for adapter `{other}`"))),
    }
}

/// `native`, `erc20 contract=<EIP-55>`, or `spl mint=<base58> program=<base58>`.
/// Fails like [`format_native_address`] when an address has the wrong length.
pub fn format_asset_identity(asset: &AssetKind) -> OicResult<String> {
    match asset {
        AssetKind::Native => Ok("native".to_string()),
        AssetKind::Erc20 { contract } => {
            Ok(format!("erc20 contract={}", format_native_address(&AdapterId::unchecked(oic_adapter_evm::ADAPTER_ID), contract.as_slice())?))
        }
        AssetKind::SplToken { mint, token_program } => {
            let sol = AdapterId::unchecked(oic_adapter_solana::ADAPTER_ID);
            Ok(format!("spl mint={} program={}", format_native_address(&sol, mint.as_slice())?, format_native_address(&sol, token_program.as_slice())?))
        }
    }
}

/// Make text safe for a terminal or hardware screen: printable ASCII except
/// `\` passes through; `\` becomes `\\`; everything else (controls, escapes,
/// bidi overrides, any non-ASCII) becomes a visible `\u{XXXX}` escape.
///
/// Run every untrusted string through it before showing it on a terminal or
/// device screen; the card does this already.
pub fn sanitize_display_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            ' '..='~' => out.push(ch),
            other => out.push_str(&format!("\\u{{{:04x}}}", other as u32)),
        }
    }
    out
}

pub(crate) fn purpose_text(p: OperationPurpose) -> &'static str {
    match p {
        OperationPurpose::Settlement => "settlement",
        OperationPurpose::Treasury => "treasury",
        OperationPurpose::Payroll => "payroll",
        OperationPurpose::Fees => "fees",
        OperationPurpose::Internal => "internal",
        OperationPurpose::Other => "other",
    }
}

pub(crate) fn mode_text(m: ApprovalMode) -> &'static str {
    match m {
        ApprovalMode::ExactCandidate => "exact_candidate",
        ApprovalMode::BoundedDirectTransfer => "bounded_direct_transfer",
    }
}

fn fillable_text(f: FillableField) -> &'static str {
    match f {
        FillableField::SolanaRecentBlockhash => "solana_recent_blockhash",
        FillableField::EvmNonce => "evm_nonce",
        FillableField::EvmFeeFields => "evm_fee_fields",
        FillableField::EvmGasLimit => "evm_gas_limit",
    }
}

fn chunks(s: &str, width: usize) -> Vec<String> {
    let chars: Vec<char> = s.chars().collect();
    if chars.is_empty() {
        return vec![String::new()];
    }
    chars.chunks(width).map(|c| c.iter().collect()).collect()
}

struct Card<'a, 'b> {
    f: &'a mut fmt::Formatter<'b>,
}

impl Card<'_, '_> {
    fn rule(&mut self, c: char) -> fmt::Result {
        writeln!(self.f, "+{}+", c.to_string().repeat(CARD_WIDTH - 2))
    }
    fn text(&mut self, text: &str) -> fmt::Result {
        for line in chunks(&sanitize_display_text(text), INNER_WIDTH) {
            writeln!(self.f, "| {line:<INNER_WIDTH$} |")?;
        }
        Ok(())
    }
    fn row(&mut self, label: &str, value: &str) -> fmt::Result {
        for (i, line) in chunks(&sanitize_display_text(value), VALUE_WIDTH).into_iter().enumerate() {
            let l = if i == 0 { label } else { "" };
            writeln!(self.f, "| {l:<LABEL_WIDTH$}{line:<VALUE_WIDTH$} |")?;
        }
        Ok(())
    }
}

impl fmt::Display for ApprovalDisplay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut c = Card { f };
        c.rule('=')?;
        c.text("OIC INDEPENDENT APPROVAL - VERIFY EVERY LINE BEFORE SIGNING")?;
        c.rule('=')?;
        c.row("OPERATION", &self.operation_kind)?;
        c.row("NETWORK", self.network_id.as_str())?;
        c.row("CHAIN PROFILE", self.chain_profile_id.as_str())?;
        c.row("FROM WALLET", &self.wallet_address_display)?;
        c.rule('-')?;
        c.row("AMOUNT", &format!("{} {}", self.amount_display, self.asset_symbol_from_registry))?;
        c.row("AMOUNT (BASE UNITS)", &format!("{} (decimals {})", self.amount_base_units, self.decimals))?;
        c.row("ASSET", &self.asset_identity)?;
        c.row("TO ADDRESS", &self.recipient_address_display)?;
        c.row("DESTINATION", &self.destination_display_name)?;
        c.row("DESTINATION ID", &format!("{} v{}", self.destination_id, self.destination_version))?;
        c.row("REGISTRY MATCH", if self.destination_matches_registry { "YES" } else { "NO - DO NOT APPROVE" })?;
        c.row("MAX NETWORK FEE", &format!("{} native base units", self.max_native_fee_base_units))?;
        c.rule('-')?;
        c.row("PURPOSE", purpose_text(self.purpose))?;
        c.row("INTENT", self.intent_id.as_str())?;
        c.row("EXTERNAL REFERENCE", &self.external_reference)?;
        c.row("CANDIDATE", &format!("{} rev {}", self.candidate_id, self.candidate_revision))?;
        c.row("POLICY", &format!("{} epoch {}", self.policy_id, self.policy_epoch))?;
        c.row("APPROVAL MODE", mode_text(self.approval_mode))?;
        c.row("PREVIEW HASH", &self.preview_hash.to_hex())?;
        c.row("INTENT HASH", &self.intent_hash.to_hex())?;
        c.row("EVIDENCE", &format!("height {} ({})", self.evidence_state.height, self.evidence_state.commitment))?;
        c.row("EVIDENCE BLOCK HASH", &self.evidence_state.hash)?;
        c.row("EVIDENCE AGE", &format!("{}s", self.evidence_age_seconds))?;
        if let Some(t) = &self.template {
            c.rule('-')?;
            c.text("BOUNDED TEMPLATE (builder may fill only the listed fields)")?;
            c.row("TEMPLATE WALLET", t.chain_wallet_id.as_str())?;
            c.row("TEMPLATE NETWORK", t.network_id.as_str())?;
            c.row("TEMPLATE ASSET", t.asset_id.as_str())?;
            c.row("TEMPLATE AMOUNT", &t.amount_base_units)?;
            c.row("TEMPLATE DESTINATION", &format!("{} v{}", t.destination_id, t.destination_version))?;
            c.row("TEMPLATE ADDRESS", &t.destination_address_display)?;
            c.row("TEMPLATE MAX FEE", &t.max_native_fee_base_units)?;
            c.row("TEMPLATE MAX PAYMENTS", &t.maximum_successful_payments.to_string())?;
            let fill: Vec<&str> = t.fillable.iter().map(|f| fillable_text(*f)).collect();
            c.row("TEMPLATE FILLABLE", &fill.join(", "))?;
        }
        c.rule('-')?;
        if self.warnings.is_empty() {
            c.text("WARNINGS: none")?;
        } else {
            c.text(&format!("WARNINGS: {}", self.warnings.len()))?;
            for w in &self.warnings {
                c.text(&format!("! {w}"))?;
            }
        }
        c.rule('=')
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn amount_formatting_rule() {
        assert_eq!(format_amount(1_500_000, 6), "1.5");
        assert_eq!(format_amount(1_000_000, 6), "1");
        assert_eq!(format_amount(1_234_500, 6), "1.2345");
        assert_eq!(format_amount(1, 6), "0.000001");
        assert_eq!(format_amount(0, 6), "0");
        assert_eq!(format_amount(0, 0), "0");
        assert_eq!(format_amount(42, 0), "42");
        assert_eq!(format_amount(1_000_000, 18), "0.000000000001");
        assert_eq!(format_amount(1_250_000_000_000_000_000, 18), "1.25");
        assert_eq!(format_amount(10u128.pow(18), 18), "1");
        assert_eq!(format_amount(1_000_000, 9), "0.001");
        assert_eq!(format_amount(123_456_789_012, 9), "123.456789012");
        assert_eq!(format_amount(100, 2), "1");
        assert_eq!(format_amount(1_010, 2), "10.1");
        // u128::MAX = 340282366920938463463374607431768211455 (39 digits).
        assert_eq!(format_amount(u128::MAX, 18), "340282366920938463463.374607431768211455");
        assert_eq!(format_amount(u128::MAX, 39), "0.340282366920938463463374607431768211455");
        assert_eq!(format_amount(5, 255), format!("0.{}5", "0".repeat(254)));
    }

    #[test]
    fn sanitizer_escapes_everything_but_printable_ascii() {
        assert_eq!(sanitize_display_text("Acme LLC #1"), "Acme LLC #1");
        assert_eq!(sanitize_display_text("a\nb"), "a\\u{000a}b");
        assert_eq!(sanitize_display_text("\u{1b}[31m"), "\\u{001b}[31m");
        assert_eq!(sanitize_display_text("\u{202e}"), "\\u{202e}");
        assert_eq!(sanitize_display_text("é"), "\\u{00e9}");
        assert_eq!(sanitize_display_text("\\u{0041}"), "\\\\u{0041}");
        assert_eq!(sanitize_display_text("\u{1f600}"), "\\u{1f600}");
    }

    #[test]
    fn address_and_asset_identity_formatting() {
        let evm = AdapterId::unchecked("evm");
        let sol = AdapterId::unchecked("solana");
        // EIP-55 reference vector.
        let a = hex::decode("5aaeb6053f3e94c9b9a09f33669435e7ef1beaed").unwrap();
        assert_eq!(format_native_address(&evm, &a).unwrap(), "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed");
        assert_eq!(format_native_address(&sol, &[0u8; 32]).unwrap(), "11111111111111111111111111111111");
        assert_eq!(format_native_address(&evm, &[0u8; 32]).unwrap_err().code, ErrorCode::UnverifiableTransaction);
        assert_eq!(format_native_address(&sol, &[0u8; 20]).unwrap_err().code, ErrorCode::UnverifiableTransaction);
        assert_eq!(format_native_address(&AdapterId::unchecked("cosmos"), &[0u8; 20]).unwrap_err().code, ErrorCode::UnsupportedCapability);

        // XRPL: the classic address of the AccountID, with a destination tag.
        // Genesis account rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh is AccountID b5f762798a53d543a014caf8b297cff8f2f937e8.
        let xrpl = AdapterId::unchecked("xrpl");
        let genesis = hex::decode("b5f762798a53d543a014caf8b297cff8f2f937e8").unwrap();
        assert_eq!(format_native_address(&xrpl, &genesis).unwrap(), "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh");
        let mut tagged = genesis.clone();
        tagged.extend_from_slice(&12u32.to_be_bytes());
        assert_eq!(format_native_address(&xrpl, &tagged).unwrap(), "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh?dt=12");
        assert_eq!(format_native_address(&xrpl, &[0u8; 21]).unwrap_err().code, ErrorCode::UnverifiableTransaction);

        // Bitcoin: the profile's network picks the prefix (BIP-173 P2WPKH vector).
        let script = hex::decode("0014751e76e8199196d454941c45d1b3a323f1433bd6").unwrap();
        let btc = |network: &str| {
            use oic_adapter_bitcoin::network::{chain_profile, BitcoinNetwork};
            let mut profile = chain_profile(BitcoinNetwork::Regtest, &[oic_adapter_bitcoin::VERSION_PSBT_P2WPKH], false).unwrap();
            profile.network_id = NetworkId::unchecked(network);
            profile
        };
        assert_eq!(format_profile_address(&btc("bitcoin-mainnet"), &script).unwrap(), "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4");
        assert_eq!(format_profile_address(&btc("bitcoin-signet"), &script).unwrap(), "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx");
        assert!(format_profile_address(&btc("bitcoin-devsim"), &script).unwrap().starts_with("bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7k"));
        assert_eq!(format_profile_address(&btc("bitcoin-elsewhere"), &script).unwrap_err().code, ErrorCode::UnsupportedCapability);
        assert_eq!(format_profile_address(&btc("bitcoin-mainnet"), &[0x6a, 0x01, 0x00]).unwrap_err().code, ErrorCode::UnverifiableTransaction);
        assert_eq!(format_native_address(&AdapterId::unchecked("bitcoin"), &script).unwrap_err().code, ErrorCode::UnsupportedCapability, "Bitcoin needs its network");

        assert_eq!(format_asset_identity(&AssetKind::Native).unwrap(), "native");
        assert_eq!(
            format_asset_identity(&AssetKind::Erc20 { contract: Bytes(a.clone()) }).unwrap(),
            "erc20 contract=0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"
        );
        assert_eq!(
            format_asset_identity(&AssetKind::SplToken { mint: Bytes(vec![0; 32]), token_program: Bytes(vec![0; 32]) }).unwrap(),
            "spl mint=11111111111111111111111111111111 program=11111111111111111111111111111111"
        );
        assert!(format_asset_identity(&AssetKind::Erc20 { contract: Bytes(vec![1; 3]) }).is_err());
    }
}
