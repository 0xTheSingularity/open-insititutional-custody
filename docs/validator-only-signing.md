# Validator-only signing (uvm O01)

**After one user signature on an order, a quorum of validators signs the order's invocation proof, EVM transaction and Solana message with three dedicated threshold keys and no user party.** This is an isolated rehearsal on test keys and simulated chain evidence. It is not audited and must never hold real funds.

The code is `oic_cosign::executor` ([crates/cosign/src/executor.rs](../crates/cosign/src/executor.rs)); the user-plus-validator co-sign path in the same crate is unchanged. It answers outcome O01 of uvm release 0 ([0xTheSingularity/uvm#2131](https://github.com/0xTheSingularity/uvm/issues/2131)). The rest of this page lists what each test proves, the defaults that wait on a decision, and what remains open.

## Three authorities, one order

| Role | Key | Signs | Independent check in the tests |
| --- | --- | --- | --- |
| Invocation | 3-of-4 FROST(Ed25519) leaf | uvm's 120-byte SIDCAP proof-of-possession preimage | `ed25519-dalek` `verify_strict`; uvm's `verify_pop` on the uvm branch |
| EVM execution | 3-of-4 cggmp24 (secp256k1) | `keccak256` of the unsigned type-2 transaction | `k256` recovery to the executor address |
| Solana execution | 3-of-4 FROST(Ed25519) | the whole durable-nonce message | `ed25519-dalek` `verify_strict`, byte comparison |

`ExecutorAuthorities` holds the approved binding of each role: key id, epoch, public key, roster, threshold, its one network, wallet and wallet revision. It refuses a key or key id shared with another role or with a C6, consensus or recovery key, a key allowed on more or fewer than one network, and a roster below the policy.

The user signs an `ExecutorOrder` once. It names the operation, wallet, wallet revision, mandate, UIH root, grant, action expiry, and for each role the binding digest, the exact payload digest and the native nonce slot. Every validator checks the order, its own enrollment, membership and the grant when a session opens, claims the nonce slot, and only then starts the backend's plain threshold session. Before every later message it checks the sender, session, key epoch and grant again. The coordinator runs the same checks before contacting anyone, so a refused order claims nothing. It routes messages, aggregates, and accepts only a signature that verifies under the binding's public key. It has no user, client or recovery interface.

## What each test proves

Run `cargo test --locked -p oic-cosign --test 'o01_*' -- --nocapture`; each test prints sanitized `O01 {...}` evidence lines (fingerprints, digests, participants, verdicts, ledger counters). Each binary runs its key ceremonies once, about 90 seconds for cggmp24 on a two-core machine.

| Ticket | Test file | Result |
| --- | --- | --- |
| O01.01 [#2297](https://github.com/0xTheSingularity/uvm/issues/2297) | `o01_disconnected.rs` | One order signature, client disconnected, all three roles sign; zero later client calls; order and payload digests match an independent computation; a changed mandate, wallet revision or order and a client party are refused before any ledger write |
| O01.02 [#2298](https://github.com/0xTheSingularity/uvm/issues/2298) | `o01_disconnected.rs` | Three distinct public keys; 30 substitutions (other roles' keys and key ids, C6, consensus and recovery keys) refused with zero sessions; blanket networks and bad rosters refused |
| O01.03 [#2299](https://github.com/0xTheSingularity/uvm/issues/2299) | `o01_disconnected.rs` | Validator-only completion with no open session left; an injected session id and a provider abort each stop with a typed outcome, abort every opened session and keep the nonce claims |
| O01.04 [#2300](https://github.com/0xTheSingularity/uvm/issues/2300) | `o01_invocation.rs` | Preimage equals an independently assembled 120-byte vector; each of the five fields changed alone breaks the proof and is refused; executor keys cannot stand in for the leaf; public vector `tests/fixtures/o01_invocation_vector.json` |
| O01.05 [#2301](https://github.com/0xTheSingularity/uvm/issues/2301) | `o01_executors.rs` | Executor address recovered from `keccak256(unsigned)` with `k256`; differs from the funded and C6 addresses; one changed byte no longer recovers it; a changed candidate is refused before any claim |
| O01.06 [#2302](https://github.com/0xTheSingularity/uvm/issues/2302) | `o01_executors.rs` | Aggregate verifies over the exact durable-nonce message paid by the executor; changed message and wrong key fail; a slot on another network is refused |
| O01.07 [#2303](https://github.com/0xTheSingularity/uvm/issues/2303) | `o01_quorum.rs` | Twelve positive cases (ABC, ABD, ACD, BCD for each role) from fresh state, each verified independently, the excluded validator untouched |
| O01.08 [#2304](https://github.com/0xTheSingularity/uvm/issues/2304) | `o01_quorum.rs` | Thirty below-threshold refusals and duplicate-member refusals with no ledger write; the backend refuses a pair too; a member lost mid-session stops the session, keeps the claims, cannot lower the threshold, and a fresh quorum completes |
| O01.09 [#2305](https://github.com/0xTheSingularity/uvm/issues/2305) | `o01_lifetime.rs` | Epoch-2 control verifies (and not under the epoch-1 key); a prior-epoch member is refused at open, and one that lies about its enrollment is refused at its first message; an order or coordinator holding the old descriptor is refused |
| O01.10 [#2306](https://github.com/0xTheSingularity/uvm/issues/2306) | `o01_lifetime.rs` | Expiry 200: head 199 signs, 200 and 201 refuse; revocation or expiry before opening and between rounds stops every further share; head 199 replayed after 200 revives nothing; action expiry is separate |

## Defaults that wait on a decision

| Default | Where | Decided by |
| --- | --- | --- |
| Three of four validators per role | `AuthorityPolicy::REHEARSAL` | A01/K01 membership and thresholds (uvm #2197, #2218) |
| A grant refuses at its expiry height, not after it | `GRANT_VALID_AT_EXPIRY = false` | K01.04 grant terms (uvm #2220) |
| The order signature scheme | `OrderVerifier` trait; the tests use Ed25519 | F01.02 (uvm #2268) |
| The order's fields and challenge inputs | `ExecutorOrder`, synthetic test values | F01.01, F01.04 (uvm #2267, #2270) |

## Open

Production sidecar and wire integration belong to O05, finalized-reservation binding to O02, full EVM and Solana instruction integration to O03 and O04, and funded-account enforcement and owner exit to K02, K03 and W01. Every ticket also requires an independent reviewer, which no test can supply.
