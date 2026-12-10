#!/usr/bin/env python3
"""Independent check of the secp256k1 user share and EIP-191 vectors.

Shares no code with the Rust crate: Python's hashlib, hand-written affine
secp256k1 arithmetic and a hand-written Keccak-256 (after the Keccak team's
CompactFIPS202.py) only. It checks

* secp256k1_registration.json (written by the Rust crate): every
  derivation of A_u from (root_id, share secret), and the verdict of every
  registration;
* that at least one refused registration has R = s*G - c*A_u equal to the
  identity and c equal to the challenge over the identity's SEC1 encoding
  00. A verifier that skips the identity check, and encodes the identity as
  00, accepts that registration, so the vector finds a missing check;
* known answers: the Keccak-256 of the empty string, Foundry `cast
  hash-message` of "hello world" and of M(W) (the first vector of
  eip191.json), and the root id of Anvil account 0;
* eip191.json (written by the Rust crate): the verdict of every
  personal_sign signature;
* exit_keys.json (written by the Rust crate): every exit key and its HKDF
  output, from HKDF-SHA256 over hmac and hashlib, the secp256k1 arithmetic
  and Keccak-256 above, hashlib's RIPEMD-160, and hand-written Ed25519
  base point multiplication. Known answers come first: RFC 5869 test case
  1, RFC 8032 test 1, the EVM address of private key 1 and the program of
  BIP173's P2WPKH example.
* secp256k1_account_keys.json (written by the Rust crate): the test
  network keys, and for every account A_u, tau_u, X_u = A_u + X_net +
  tau_u*G under each network key, and the EVM address and P2WPKH program
  of X_u. No two accounts share an address.

Run from anywhere:

    python3 crates/user-share/tests/vectors/reference.py

It prints one summary line and exits non-zero on the first mismatch.
"""

import hashlib
import hmac
import json
import pathlib
import sys

P = 2**256 - 2**32 - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)


def add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    if a[0] == b[0] and (a[1] + b[1]) % P == 0:
        return None
    if a == b:
        lam = 3 * a[0] * a[0] * pow(2 * a[1], -1, P) % P
    else:
        lam = (b[1] - a[1]) * pow(b[0] - a[0], -1, P) % P
    x = (lam * lam - a[0] - b[0]) % P
    return (x, (lam * (a[0] - x) - a[1]) % P)


def mul(k, pt):
    out = None
    while k:
        if k & 1:
            out = add(out, pt)
        pt = add(pt, pt)
        k >>= 1
    return out


def neg(pt):
    return None if pt is None else (pt[0], (-pt[1]) % P)


def compress(pt):
    return bytes([2 + (pt[1] & 1)]) + pt[0].to_bytes(32, "big")


def decompress(data):
    """The point, or None for anything but a 33-byte compressed SEC1 point on the curve."""
    if len(data) != 33 or data[0] not in (2, 3):
        return None
    x = int.from_bytes(data[1:], "big")
    if x >= P:
        return None
    y2 = (pow(x, 3, P) + 7) % P
    y = pow(y2, (P + 1) // 4, P)
    if y * y % P != y2:
        return None
    if y & 1 != data[0] & 1:
        y = P - y
    return (x, y)


def lp(fields):
    return b"".join(len(f).to_bytes(4, "big") + f for f in fields)


def h_c(tag, fields):
    """SHA-512 over lp(tag) || lp("secp256k1") || lp(field)..., big-endian, mod n."""
    return int.from_bytes(hashlib.sha512(lp([tag, b"secp256k1"] + fields)).digest(), "big") % N


def statement(root_id, point):
    return lp([b"SW/register/v1", b"secp256k1", root_id, point])


def challenge(r, a, stmt):
    return int.from_bytes(hashlib.sha256(lp([b"SW/pok/secp256k1/v1", r, a, stmt])).digest(), "big") % N


def commitment(point, proof):
    """(c, R = s*G - c*A_u), or None when the point or the scalars are malformed.
    R is None when it is the identity."""
    user = decompress(point)
    if user is None or len(proof) != 64:
        return None
    c, s = int.from_bytes(proof[:32], "big"), int.from_bytes(proof[32:], "big")
    if c >= N or s >= N:
        return None
    return c, add(mul(s, G), neg(mul(c, user)))


def verdict(root_id, point, proof):
    if decompress(point) is None:
        return "InvalidRequest"
    parts = commitment(point, proof)
    if parts is None or parts[1] is None:
        return "InvalidSignature"
    c, r = parts
    return "accept" if challenge(compress(r), point, statement(root_id, point)) == c else "InvalidSignature"


def passes_without_identity_check(root_id, point, proof):
    """R is the identity and c is the challenge over its SEC1 encoding 00."""
    parts = commitment(point, proof)
    return (
        parts is not None
        and parts[1] is None
        and challenge(b"\x00", point, statement(root_id, point)) == parts[0]
    )


def keccak_f1600(lanes):
    """The Keccak-f[1600] permutation on lanes[x][y], 64-bit integers."""
    mask = (1 << 64) - 1

    def rol(value, n):
        n %= 64
        return ((value << n) | (value >> (64 - n))) & mask

    lfsr = 1
    for _ in range(24):
        c = [lanes[x][0] ^ lanes[x][1] ^ lanes[x][2] ^ lanes[x][3] ^ lanes[x][4] for x in range(5)]
        d = [c[(x + 4) % 5] ^ rol(c[(x + 1) % 5], 1) for x in range(5)]
        lanes = [[lanes[x][y] ^ d[x] for y in range(5)] for x in range(5)]
        x, y = 1, 0
        current = lanes[x][y]
        for t in range(24):
            x, y = y, (2 * x + 3 * y) % 5
            current, lanes[x][y] = lanes[x][y], rol(current, (t + 1) * (t + 2) // 2)
        for y in range(5):
            row = [lanes[x][y] for x in range(5)]
            for x in range(5):
                lanes[x][y] = row[x] ^ (~row[(x + 1) % 5] & row[(x + 2) % 5])
        for j in range(7):
            lfsr = ((lfsr << 1) ^ ((lfsr >> 7) * 0x71)) % 256
            if lfsr & 2:
                lanes[0][0] ^= 1 << ((1 << j) - 1)
    return lanes


def keccak256(data):
    """Keccak-256 as Ethereum uses it: rate 136 bytes, pad10*1 with suffix 0x01."""
    rate = 136
    padded = bytearray(data) + b"\x01" + bytes(-(len(data) + 1) % rate)
    padded[-1] |= 0x80
    lanes = [[0] * 5 for _ in range(5)]
    for offset in range(0, len(padded), rate):
        for i in range(rate // 8):
            word = padded[offset + 8 * i : offset + 8 * i + 8]
            lanes[i % 5][i // 5] ^= int.from_bytes(word, "little")
        lanes = keccak_f1600(lanes)
    return b"".join(lanes[i][0].to_bytes(8, "little") for i in range(4))


def personal_sign_hash(message):
    return keccak256(b"\x19Ethereum Signed Message:\n" + str(len(message)).encode() + message)


def personal_sign_verdict(address, message, sig):
    """accept or InvalidSignature, by the rules of verify_personal_sign."""
    if len(sig) != 65 or sig[64] not in (27, 28):
        return "InvalidSignature"
    r, s = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:64], "big")
    if not (0 < r < N and 0 < s <= N // 2):
        return "InvalidSignature"
    nonce_point = decompress(bytes([2 + sig[64] - 27]) + sig[:32])
    if nonce_point is None:
        return "InvalidSignature"
    z = int.from_bytes(personal_sign_hash(message), "big") % N
    r_inv = pow(r, -1, N)
    key = add(mul(-z * r_inv % N, G), mul(s * r_inv % N, nonce_point))
    if key is None:
        return "InvalidSignature"
    recovered = keccak256(key[0].to_bytes(32, "big") + key[1].to_bytes(32, "big"))[12:]
    return "accept" if recovered == address else "InvalidSignature"


EXIT_INFO_PREFIX = b"singularity/exit/v1/"
EXIT_FAMILIES = ["evm", "bitcoin", "solana"]

# Ed25519 (RFC 8032): -x^2 + y^2 = 1 + d*x^2*y^2 over GF(2^255 - 19).
ED_P = 2**255 - 19
ED_D = -121665 * pow(121666, -1, ED_P) % ED_P
ED_B = (
    15112221349535400772501151409588531511454012693041857206046113283949847762202,
    46316835694926478169428394003475163141307993866256225615783033603165251855960,
)


def hkdf_sha256(salt, ikm, info, length):
    """RFC 5869 with SHA-256."""
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    out, block, counter = b"", b"", 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        out += block
        counter += 1
    return out[:length]


def ed_add(a, b):
    t = ED_D * a[0] * b[0] * a[1] * b[1] % ED_P
    x = (a[0] * b[1] + b[0] * a[1]) * pow(1 + t, -1, ED_P) % ED_P
    y = (a[1] * b[1] + a[0] * b[0]) * pow(1 - t, -1, ED_P) % ED_P
    return (x, y)


def ed25519_public_key(seed):
    """RFC 8032 section 5.1.5: clamp the low half of SHA-512(seed), multiply the base point."""
    a = int.from_bytes(hashlib.sha512(seed).digest()[:32], "little")
    a = (a & ((1 << 254) - 8)) | (1 << 254)
    out, pt = (0, 1), ED_B
    while a:
        if a & 1:
            out = ed_add(out, pt)
        pt = ed_add(pt, pt)
        a >>= 1
    return (out[1] | (out[0] & 1) << 255).to_bytes(32, "little")


def hash160(data):
    try:
        return hashlib.new("ripemd160", hashlib.sha256(data).digest()).digest()
    except ValueError:
        fail("this Python's hashlib has no RIPEMD-160, so the bitcoin exit keys cannot be checked")


def exit_key(root_id, share_secret, family):
    """(okm, secret, public key, address) of one exit key."""
    info = EXIT_INFO_PREFIX + family.encode()
    if family == "solana":
        okm = hkdf_sha256(root_id, share_secret, info, 32)
        public = ed25519_public_key(okm)
        return okm, okm, public, public
    okm = hkdf_sha256(root_id, share_secret, info, 64)
    k = int.from_bytes(okm, "big") % N
    if k == 0:
        fail("an exit key reduced to zero")
    point = mul(k, G)
    if family == "evm":
        address = keccak256(point[0].to_bytes(32, "big") + point[1].to_bytes(32, "big"))[12:]
    else:
        address = hash160(compress(point))
    return okm, k.to_bytes(32, "big"), compress(point), address


def check_exit_keys(here):
    """Known answers for each primitive, then every key of exit_keys.json. Returns the key count."""
    okm = hkdf_sha256(bytes(range(13)), bytes([0x0B]) * 22, bytes(range(0xF0, 0xFA)), 42)
    if okm.hex() != (
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
    ):
        fail("HKDF-SHA256, RFC 5869 test case 1")
    rfc8032_1 = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    if ed25519_public_key(rfc8032_1).hex() != (
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    ):
        fail("Ed25519 public key, RFC 8032 section 7.1 test 1")
    if keccak256(G[0].to_bytes(32, "big") + G[1].to_bytes(32, "big"))[12:].hex() != (
        "7e5f4552091a69125d5dfcb7b8c2659029395bdf"
    ):
        fail("EVM address of private key 1")
    if hash160(compress(G)).hex() != "751e76e8199196d454941c45d1b3a323f1433bd6":
        fail("P2WPKH program of BIP173's example bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4")

    vectors = json.loads((here / "exit_keys.json").read_text())
    if vectors["info_prefix"].encode() != EXIT_INFO_PREFIX or vectors["families"] != EXIT_FAMILIES:
        fail("exit_keys.json pins another info prefix or other family strings")
    for v in vectors["keys"]:
        if v["family"] not in EXIT_FAMILIES or v["info"].encode() != EXIT_INFO_PREFIX + v["family"].encode():
            fail(f"exit key '{v['name']}': family or info")
        got = exit_key(bytes.fromhex(v["root_id"]), bytes.fromhex(v["share_secret"]), v["family"])
        for field, value in zip(["okm", "secret", "public_key", "address"], got):
            if value.hex() != v[field]:
                fail(f"exit key '{v['name']}': {field}")
    return len(vectors["keys"])


def check_account_keys(here):
    """Every account of secp256k1_account_keys.json. Returns the account count."""
    vectors = json.loads((here / "secp256k1_account_keys.json").read_text())
    networks = {}
    for label in ["evm", "bitcoin"]:
        k = int.from_bytes(hashlib.sha256(f"oic-user-share test network key {label}".encode()).digest(), "big") % N
        networks[label] = mul(k, G)
        if compress(networks[label]).hex() != vectors["network_keys"][label]:
            fail(f"test network key '{label}'")
    if sorted(vectors["network_keys"]) != sorted(networks):
        fail("secp256k1_account_keys.json pins other network keys")
    evm_addresses, programs = set(), set()
    for v in vectors["accounts"]:
        root_id = bytes.fromhex(v["root_id"])
        user_point = mul(h_c(b"SW/share/v1", [root_id, bytes.fromhex(v["share_secret"])]), G)
        if compress(user_point).hex() != v["user_point"]:
            fail(f"account '{v['name']}': user_point")
        tau = h_c(b"SW/tweak/v2", [root_id, compress(user_point)])
        if tau.to_bytes(32, "big").hex() != v["tweak"]:
            fail(f"account '{v['name']}': tweak")
        evm_key = add(add(user_point, networks["evm"]), mul(tau, G))
        bitcoin_key = add(add(user_point, networks["bitcoin"]), mul(tau, G))
        evm_address = keccak256(evm_key[0].to_bytes(32, "big") + evm_key[1].to_bytes(32, "big"))[12:]
        program = hash160(compress(bitcoin_key))
        for field, value in [
            ("account_key_evm", compress(evm_key)),
            ("evm_address", evm_address),
            ("account_key_bitcoin", compress(bitcoin_key)),
            ("p2wpkh_program", program),
        ]:
            if value.hex() != v[field]:
                fail(f"account '{v['name']}': {field}")
        evm_addresses.add(evm_address)
        programs.add(program)
    if len(evm_addresses) != len(vectors["accounts"]) or len(programs) != len(vectors["accounts"]):
        fail("two accounts share an EVM address or a P2WPKH program")
    return len(vectors["accounts"])


def fail(message):
    print(f"MISMATCH: {message}")
    sys.exit(1)


def main():
    here = pathlib.Path(__file__).resolve().parent
    oic = json.loads((here / "secp256k1_registration.json").read_text())
    for d in oic["derivations"]:
        a = h_c(b"SW/share/v1", [bytes.fromhex(d["root_id"]), bytes.fromhex(d["share_secret"])])
        if compress(mul(a, G)).hex() != d["user_point"]:
            fail(f"derivation {d['root_id']}")
    strong_identity = 0
    for r in oic["registrations"]:
        fields = (bytes.fromhex(r["root_id"]), bytes.fromhex(r["user_point"]), bytes.fromhex(r["proof"]))
        got = verdict(*fields)
        if got != r["verdict"]:
            fail(f"registration '{r['name']}': expected {r['verdict']}, got {got}")
        strong_identity += passes_without_identity_check(*fields)
    if strong_identity == 0:
        fail("no registration has R = identity with c over the SEC1 encoding 00")

    if keccak256(b"").hex() != "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470":
        fail("Keccak-256 of the empty string")
    if personal_sign_hash(b"hello world").hex() != "d9eba16ed0ecae432b71fe008c98cc872bb4cc214d3220a36f365326cf807d68":
        fail("personal_sign hash of 'hello world' (Foundry cast hash-message)")
    anvil_0 = "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266"
    if hashlib.sha256(b"SW/root/v1" + anvil_0.encode()).hexdigest() != (
        "3f9dcd77590b8265629ce9a5ffd556fdee398bde44127317c9d0366680258749"
    ):
        fail("root id of Anvil account 0")
    signatures = json.loads((here / "eip191.json").read_text())["signatures"]
    m_w = bytes.fromhex(signatures[0]["message"])
    if personal_sign_hash(m_w).hex() != "b9164068a01b7754be71a8d60f29b975cc93c2ffa4f172548bf09d14aa7da3f7":
        fail("personal_sign hash of M(W) (Foundry cast hash-message)")
    for v in signatures:
        got = personal_sign_verdict(
            bytes.fromhex(v["address"]), bytes.fromhex(v["message"]), bytes.fromhex(v["signature"])
        )
        if got != v["verdict"]:
            fail(f"personal_sign '{v['name']}': expected {v['verdict']}, got {got}")
    exit_keys = check_exit_keys(here)
    accounts = check_account_keys(here)
    print(
        f"ok: {len(oic['derivations'])} derivations and {len(oic['registrations'])} "
        f"registration verdicts agree; {strong_identity} refused registration has R = identity "
        f"and c over its SEC1 encoding 00; Keccak, M(W) hash and root id known answers agree; "
        f"{len(signatures)} personal_sign verdicts agree; HKDF, Ed25519, EVM address and P2WPKH "
        f"known answers agree; {exit_keys} exit keys agree; {accounts} account keys and their "
        f"addresses agree"
    )


if __name__ == "__main__":
    main()
