//! Output script templates the adapter recognises, and dust thresholds.
//!
//! Classify a scriptPubKey with [`classify`]: it returns the standard
//! template (P2PKH, P2SH, P2WPKH, P2WSH, P2TR) or fails with
//! `UnsupportedCapability`, so a candidate can never pay a bare, `OP_RETURN`
//! or otherwise non-standard script. Build the wallet's own script with
//! [`p2wpkh_script`] and get Bitcoin Core's relay dust limit with
//! [`dust_threshold`].
//!
//! ```
//! use oic_adapter_bitcoin::script::*;
//! let s = p2wpkh_script(&[0x11; 20]);
//! assert_eq!(classify(&s).unwrap(), ScriptKind::P2wpkh([0x11; 20]));
//! assert_eq!(dust_threshold(&s), 294);
//! assert!(classify(&[0x6a, 0x01, 0x00]).is_err()); // OP_RETURN
//! ```

use oic_domain_types::{OicError, OicResult};

/// A recognised standard output script.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScriptKind {
    P2pkh([u8; 20]),
    P2sh([u8; 20]),
    P2wpkh([u8; 20]),
    P2wsh([u8; 32]),
    P2tr([u8; 32]),
}

impl ScriptKind {
    /// True for SegWit (v0 and v1) templates.
    pub fn is_witness(&self) -> bool {
        matches!(self, ScriptKind::P2wpkh(_) | ScriptKind::P2wsh(_) | ScriptKind::P2tr(_))
    }

    /// Short name used in decoded details.
    pub fn name(&self) -> &'static str {
        match self {
            ScriptKind::P2pkh(_) => "p2pkh",
            ScriptKind::P2sh(_) => "p2sh",
            ScriptKind::P2wpkh(_) => "p2wpkh",
            ScriptKind::P2wsh(_) => "p2wsh",
            ScriptKind::P2tr(_) => "p2tr",
        }
    }
}

/// Recognise a standard output script; anything else is `UnsupportedCapability`.
pub fn classify(script: &[u8]) -> OicResult<ScriptKind> {
    match script {
        [0x76, 0xa9, 0x14, h @ .., 0x88, 0xac] if h.len() == 20 => Ok(ScriptKind::P2pkh(h.try_into().expect("20"))),
        [0xa9, 0x14, h @ .., 0x87] if h.len() == 20 => Ok(ScriptKind::P2sh(h.try_into().expect("20"))),
        [0x00, 0x14, h @ ..] if h.len() == 20 => Ok(ScriptKind::P2wpkh(h.try_into().expect("20"))),
        [0x00, 0x20, h @ ..] if h.len() == 32 => Ok(ScriptKind::P2wsh(h.try_into().expect("32"))),
        [0x51, 0x20, k @ ..] if k.len() == 32 => Ok(ScriptKind::P2tr(k.try_into().expect("32"))),
        _ => Err(OicError::unsupported("output script is not a standard P2PKH/P2SH/P2WPKH/P2WSH/P2TR template")),
    }
}

/// `OP_0 <20-byte key hash>`.
pub fn p2wpkh_script(key_hash: &[u8; 20]) -> Vec<u8> {
    let mut s = vec![0x00, 0x14];
    s.extend_from_slice(key_hash);
    s
}

/// `OP_1 <32-byte x-only output key>` (P2TR, SegWit v1).
pub fn p2tr_script(output_key: &[u8; 32]) -> Vec<u8> {
    let mut s = vec![0x51, 0x20];
    s.extend_from_slice(output_key);
    s
}

/// Bitcoin Core's dust threshold at the default 3000 sat/kvB dust relay fee:
/// `3 * (serialized output size + spend input size)`, where the spend size is
/// 67 vbytes for witness outputs and 148 for others (P2WPKH 294, P2TR/P2WSH
/// 330, P2SH 540, P2PKH 546).
pub fn dust_threshold(script: &[u8]) -> u64 {
    let out_size = 8 + crate::wire::compact_size_len(script.len() as u64) + script.len() as u64;
    let spend = match classify(script) {
        Ok(k) if k.is_witness() => 67,
        _ => 148,
    };
    3 * (out_size + spend)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dust_matches_bitcoin_core_values() {
        assert_eq!(dust_threshold(&p2wpkh_script(&[0; 20])), 294);
        let mut tr = vec![0x51, 0x20];
        tr.extend_from_slice(&[1; 32]);
        assert_eq!(dust_threshold(&tr), 330);
        let mut pkh = vec![0x76, 0xa9, 0x14];
        pkh.extend_from_slice(&[2; 20]);
        pkh.extend_from_slice(&[0x88, 0xac]);
        assert_eq!(dust_threshold(&pkh), 546);
        let mut sh = vec![0xa9, 0x14];
        sh.extend_from_slice(&[3; 20]);
        sh.push(0x87);
        assert_eq!(dust_threshold(&sh), 540);
    }

    #[test]
    fn near_miss_scripts_are_refused() {
        assert!(classify(&[0x00, 0x14]).is_err());
        let mut v1_20 = vec![0x51, 0x14];
        v1_20.extend_from_slice(&[0; 20]);
        assert!(classify(&v1_20).is_err());
        let mut v0_21 = vec![0x00, 0x15];
        v0_21.extend_from_slice(&[0; 21]);
        assert!(classify(&v0_21).is_err());
    }
}
