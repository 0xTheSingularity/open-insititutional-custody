# O02 evidence (0xTheSingularity/uvm#2135)

Synthetic, public test data only: fixed test secrets, no real keys, no funded
accounts. `tests/o02_release0.rs` regenerates every file here with
`UPDATE_O02_FIXTURES=1 cargo test --locked -p oic-cosign --test o02_release0`
and otherwise fails when a file differs.

| File | Ticket | What it holds |
|---|---|---|
| `binding-v1.txt` | O02.01 (#2337) | v1 encoding of the reference binding and its commitment, checked against a hand-written encoder and `sha2`. The layout table is on `oic_cosign::release0::ReservationBinding`. |
| `order-eip712.txt` | D81 | The EIP-712 `ExecutorOrder` (domain "UVM Executor Order", "0-provisional", shared with oic-o01): domain separator, struct hash, digest, owner address and signature, recomputed with `alloy-primitives` and recovered with alloy. |
| `o01-order-eip712-vector.json` | D81 | oic-o01's eth-account vector (OIC `r0/pkg-oic-o01` at 6ddcc94), copied unchanged; `release0` reproduces its digest, signature and owner byte for byte. |
| `recovery-trace.txt` | O02.04 (#2340) | Target slot 90: no retry while absence is known only through 89, one fresh invocation at 90, one recovered reservation for a lost response, before and after a restart. |
| `finalized-cut.json` | O02.05 (#2341) | The positive bundle: eight records of one cut at height 100 (reservation 90, durable 100, head 104, expiry 200). |
| `finalized-cut.hashes` | O02.05 | SHA-256 of the JSON, the state root and each record digest, recomputed with `sha2`. |
| `finalized-cut-results.txt` | O02.05 | Every removal, substitution, alteration, mixed height and unfinalized cut, with its refusal. Zero accepted. |
| `refusals.txt` | O02.06 (#2342) | The mutation matrix and refusal codes; every case leaves the ledger at zero writes. |
| `evm-reference.txt` | O02.07 (#2343) | Unsigned type-2 bytes (chain 11155111, nonce 5, amount 1000000, fee ceiling 10^16), keccak256 payload and candidate digest. |
| `evm-refusals.txt` | O02.07 | Digest-only input and each changed field, refused before any claim. |
| `quorum-trace.txt` | O02.09 (#2345) | 3-of-4 executor key: ABC, ABD, ACD, BCD sign and recover the executor address with `k256`; singletons and pairs are refused; a claim failure emits no share. |
| `recovery-boundaries.txt` | O02.10 (#2346) | Crash after claim, after shares, after signature and after delivery; two reopens each; ledger sequences, the single signature the completing validator recorded, and which validator answered a reopen from its ledger. |
| `round-rechecks.txt` | O02.09 review | Each per-round check: a bad sender, session, key or epoch is refused and the session stays open; a revoked authority, advanced revision, revoked or settled grant, rotated epoch, settled reservation, reached expiry, changed binding or missing record aborts the session with no write. |

The ledger side of O02.08 (#2344) lives in
`crates/one-time-state-ledger/tests/o02_bound_claims.rs`, with the v1 log
fixture `crates/one-time-state-ledger/tests/fixtures/v1-ledger.log`
(SHA-256 `fa4d4387…5a9d`).

The state root stands in for ETO's authenticated state commitment. O05 wires
the production proof. The binding layout (D80), candidate digest (D82) and
EIP-712 order (D81) are approved defaults; F01.02 (uvm#2268) may still
replace the order's provisional version.
