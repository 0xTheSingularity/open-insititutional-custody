#!/usr/bin/env python3
"""Independent check of the secp256k1 user share vectors.

Shares no code with the Rust crate: Python's hashlib and hand-written affine
secp256k1 arithmetic only. It checks secp256k1_registration.json (written by
the Rust crate):

* every derivation of A_u from (root_id, share secret);
* the verdict of every registration;
* that at least one refused registration has R = s*G - c*A_u equal to the
  identity and c equal to the challenge over the identity's SEC1 encoding
  00. A verifier that skips the identity check, and encodes the identity as
  00, accepts that registration, so the vector finds a missing check.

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
    print(
        f"ok: {len(oic['derivations'])} derivations and {len(oic['registrations'])} "
        f"registration verdicts agree; {strong_identity} refused registration has R = identity "
        f"and c over its SEC1 encoding 00"
    )


if __name__ == "__main__":
    main()
