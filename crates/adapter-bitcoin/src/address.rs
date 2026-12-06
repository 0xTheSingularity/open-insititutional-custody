//! Bitcoin address encoding for display and for turning a user-entered
//! address into the scriptPubKey bytes the adapter stores.
//!
//! The adapter's native address form is the **scriptPubKey**: a
//! `ChainWallet.address` or `CounterpartyDestination.address` holds the
//! script bytes, and the human form is display only. Convert with:
//!
//! * [`script_to_address`]: script → BIP-173 bech32 (SegWit v0), BIP-350
//!   bech32m (v1+, Taproot), or base58check (P2PKH, P2SH) for a network;
//! * [`address_to_script`]: the reverse; it refuses a wrong network prefix,
//!   a bad checksum, mixed case, bech32 for v1+ or bech32m for v0.
//!
//! ```
//! use oic_adapter_bitcoin::address::*;
//! // BIP-173 example: P2WPKH for key hash 751e76e8...d6.
//! let script = address_to_script("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", AddressNetwork::Mainnet).unwrap();
//! assert_eq!(hex::encode(&script), "0014751e76e8199196d454941c45d1b3a323f1433bd6");
//! assert_eq!(script_to_address(&script, AddressNetwork::Mainnet).unwrap(), "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4");
//! assert!(address_to_script("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", AddressNetwork::Testnet).is_err());
//! ```

use crate::script::{classify, ScriptKind};
use crate::wire::sha256d;
use oic_domain_types::{OicError, OicResult};

/// Address prefixes of one Bitcoin network.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddressNetwork {
    /// `bc`, P2PKH version 0x00, P2SH 0x05.
    Mainnet,
    /// `tb` (testnet3/4, signet), P2PKH 0x6f, P2SH 0xc4.
    Testnet,
    /// `bcrt`, P2PKH 0x6f, P2SH 0xc4.
    Regtest,
}

impl AddressNetwork {
    /// Bech32 human-readable part.
    pub fn hrp(self) -> &'static str {
        match self {
            AddressNetwork::Mainnet => "bc",
            AddressNetwork::Testnet => "tb",
            AddressNetwork::Regtest => "bcrt",
        }
    }

    fn p2pkh_version(self) -> u8 {
        match self {
            AddressNetwork::Mainnet => 0x00,
            _ => 0x6f,
        }
    }

    fn p2sh_version(self) -> u8 {
        match self {
            AddressNetwork::Mainnet => 0x05,
            _ => 0xc4,
        }
    }
}

const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BECH32_CONST: u32 = 1;
const BECH32M_CONST: u32 = 0x2bc8_30a3;

fn polymod(values: &[u8]) -> u32 {
    const GEN: [u32; 5] = [0x3b6a_57b2, 0x2650_8e6d, 0x1ea1_19fa, 0x3d42_33dd, 0x2a14_62b3];
    let mut chk: u32 = 1;
    for v in values {
        let b = chk >> 25;
        chk = ((chk & 0x01ff_ffff) << 5) ^ (*v as u32);
        for (i, g) in GEN.iter().enumerate() {
            if (b >> i) & 1 == 1 {
                chk ^= g;
            }
        }
    }
    chk
}

fn hrp_expand(hrp: &str) -> Vec<u8> {
    let mut v: Vec<u8> = hrp.bytes().map(|c| c >> 5).collect();
    v.push(0);
    v.extend(hrp.bytes().map(|c| c & 31));
    v
}

fn convert_bits(data: &[u8], from: u32, to: u32, pad: bool) -> OicResult<Vec<u8>> {
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let maxv: u32 = (1 << to) - 1;
    let mut out = Vec::new();
    for v in data {
        let v = *v as u32;
        if v >> from != 0 {
            return Err(OicError::invalid_request("bech32 value out of range"));
        }
        acc = (acc << from) | v;
        bits += from;
        while bits >= to {
            bits -= to;
            out.push(((acc >> bits) & maxv) as u8);
        }
    }
    if pad {
        if bits > 0 {
            out.push(((acc << (to - bits)) & maxv) as u8);
        }
    } else if bits >= from || ((acc << (to - bits)) & maxv) != 0 {
        return Err(OicError::invalid_request("bech32 program has invalid padding"));
    }
    Ok(out)
}

fn segwit_encode(hrp: &str, version: u8, program: &[u8]) -> OicResult<String> {
    let mut data = vec![version];
    data.extend(convert_bits(program, 8, 5, true)?);
    let constant = if version == 0 { BECH32_CONST } else { BECH32M_CONST };
    let mut values = hrp_expand(hrp);
    values.extend(&data);
    values.extend([0u8; 6]);
    let pm = polymod(&values) ^ constant;
    let mut s = String::from(hrp);
    s.push('1');
    for d in &data {
        s.push(CHARSET[*d as usize] as char);
    }
    for i in 0..6 {
        s.push(CHARSET[((pm >> (5 * (5 - i))) & 31) as usize] as char);
    }
    Ok(s)
}

fn segwit_decode(hrp: &str, addr: &str) -> OicResult<(u8, Vec<u8>)> {
    let bad = |m: &str| OicError::invalid_request(format!("invalid bech32 address: {m}"));
    if addr.len() > 90 {
        return Err(bad("too long"));
    }
    let has_lower = addr.bytes().any(|c| c.is_ascii_lowercase());
    let has_upper = addr.bytes().any(|c| c.is_ascii_uppercase());
    if has_lower && has_upper {
        return Err(bad("mixed case"));
    }
    let addr = addr.to_ascii_lowercase();
    let pos = addr.rfind('1').ok_or_else(|| bad("no separator"))?;
    if &addr[..pos] != hrp {
        return Err(bad("wrong network prefix"));
    }
    let data: Vec<u8> = addr[pos + 1..]
        .bytes()
        .map(|c| CHARSET.iter().position(|x| *x == c).map(|p| p as u8))
        .collect::<Option<_>>()
        .ok_or_else(|| bad("character outside the bech32 alphabet"))?;
    if data.len() < 7 {
        return Err(bad("too short"));
    }
    let mut values = hrp_expand(hrp);
    values.extend(&data);
    let constant = polymod(&values);
    let version = data[0];
    let expected = if version == 0 { BECH32_CONST } else { BECH32M_CONST };
    if constant != expected {
        return Err(bad("checksum (or bech32/bech32m variant) does not match"));
    }
    if version > 16 {
        return Err(bad("witness version above 16"));
    }
    let program = convert_bits(&data[1..data.len() - 6], 5, 8, false)?;
    if program.len() < 2 || program.len() > 40 || (version == 0 && program.len() != 20 && program.len() != 32) {
        return Err(bad("witness program length"));
    }
    Ok((version, program))
}

fn base58check_encode(version: u8, payload: &[u8; 20]) -> String {
    let mut v = vec![version];
    v.extend_from_slice(payload);
    let c = sha256d(&v);
    v.extend_from_slice(&c[..4]);
    bs58::encode(v).into_string()
}

/// Human address of a standard script on `network`. Fails with
/// `UnsupportedCapability` for scripts [`classify`] does not recognise.
pub fn script_to_address(script: &[u8], network: AddressNetwork) -> OicResult<String> {
    match classify(script)? {
        ScriptKind::P2pkh(h) => Ok(base58check_encode(network.p2pkh_version(), &h)),
        ScriptKind::P2sh(h) => Ok(base58check_encode(network.p2sh_version(), &h)),
        ScriptKind::P2wpkh(h) => segwit_encode(network.hrp(), 0, &h),
        ScriptKind::P2wsh(h) => segwit_encode(network.hrp(), 0, &h),
        ScriptKind::P2tr(k) => segwit_encode(network.hrp(), 1, &k),
    }
}

/// scriptPubKey for a human address on `network`. Fails with
/// `InvalidRequest` on a malformed address or another network's address,
/// and `UnsupportedCapability` when the decoded script is not a recognised
/// template.
pub fn address_to_script(addr: &str, network: AddressNetwork) -> OicResult<Vec<u8>> {
    let lower = addr.to_ascii_lowercase();
    let script = if lower.starts_with(&format!("{}1", network.hrp())) {
        let (version, program) = segwit_decode(network.hrp(), addr)?;
        let mut s = vec![if version == 0 { 0x00 } else { 0x50 + version }, program.len() as u8];
        s.extend(program);
        s
    } else {
        let raw = bs58::decode(addr).into_vec().map_err(|_| OicError::invalid_request("address is neither bech32 nor base58"))?;
        if raw.len() != 25 || sha256d(&raw[..21])[..4] != raw[21..] {
            return Err(OicError::invalid_request("base58check address has a bad length or checksum"));
        }
        let h = &raw[1..21];
        if raw[0] == network.p2pkh_version() {
            let mut s = vec![0x76, 0xa9, 0x14];
            s.extend_from_slice(h);
            s.extend_from_slice(&[0x88, 0xac]);
            s
        } else if raw[0] == network.p2sh_version() {
            let mut s = vec![0xa9, 0x14];
            s.extend_from_slice(h);
            s.push(0x87);
            s
        } else {
            return Err(OicError::invalid_request("base58 address version is not this network's"));
        }
    };
    classify(&script)?;
    Ok(script)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bip350_taproot_and_base58_vectors() {
        // BIP-350 valid v1 example (mainnet).
        let s = address_to_script("bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0", AddressNetwork::Mainnet).unwrap();
        assert_eq!(hex::encode(&s), "512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");
        assert_eq!(script_to_address(&s, AddressNetwork::Mainnet).unwrap(), "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0");
        // A v1 program encoded with the bech32 (not bech32m) checksum is refused.
        assert!(address_to_script(&segwit_encode_with("bc", 1, &s[2..], BECH32_CONST), AddressNetwork::Mainnet).is_err());
        // Genesis coinbase P2PKH address.
        let p = address_to_script("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", AddressNetwork::Mainnet).unwrap();
        assert_eq!(hex::encode(&p), "76a91462e907b15cbf27d5425399ebf6f0fb50ebb88f1888ac");
        assert!(address_to_script("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb", AddressNetwork::Mainnet).is_err());
        assert!(address_to_script("BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4", AddressNetwork::Mainnet).is_ok());
        assert!(address_to_script("bc1qW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4", AddressNetwork::Mainnet).is_err());
    }

    fn segwit_encode_with(hrp: &str, version: u8, program: &[u8], constant: u32) -> String {
        let mut data = vec![version];
        data.extend(convert_bits(program, 8, 5, true).unwrap());
        let mut values = hrp_expand(hrp);
        values.extend(&data);
        values.extend([0u8; 6]);
        let pm = polymod(&values) ^ constant;
        let mut s = format!("{hrp}1");
        for d in &data {
            s.push(CHARSET[*d as usize] as char);
        }
        for i in 0..6 {
            s.push(CHARSET[((pm >> (5 * (5 - i))) & 31) as usize] as char);
        }
        s
    }
}
