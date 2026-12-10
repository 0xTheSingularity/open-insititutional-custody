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
  personal_sign signature.

Run from anywhere:

    python3 crates/user-share/tests/vectors/reference.py

It prints one summary line and exits non-zero on the first mismatch.
"""

import hashlib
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
    print(
        f"ok: {len(oic['derivations'])} derivations and {len(oic['registrations'])} "
        f"registration verdicts agree; {strong_identity} refused registration has R = identity "
        f"and c over its SEC1 encoding 00; Keccak, M(W) hash and root id known answers agree; "
        f"{len(signatures)} personal_sign verdicts agree"
    )


if __name__ == "__main__":
    main()
