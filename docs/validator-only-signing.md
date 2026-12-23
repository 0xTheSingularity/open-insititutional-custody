# Validator-only signing (uvm O01)

**After one user signature on an order, a quorum of validators signs the order's invocation proof, EVM transaction and Solana message with three dedicated threshold keys and no user party.** This is an isolated rehearsal on test keys and simulated chain evidence. It is not audited and must never hold real funds.

The code is `oic_cosign::executor` ([crates/cosign/src/executor.rs](../crates/cosign/src/executor.rs)); the user-plus-validator co-sign path in the same crate is unchanged. It answers outcome O01 of uvm release 0 ([0xTheSingularity/uvm#2131](https://github.com/0xTheSingularity/uvm/issues/2131)). The rest of this page lists what each test proves, the defaults that wait on a decision, and what remains open.

## Three authorities, one order

| Role | Key | Signs | Independent check in the tests |
| --- | --- | --- | --- |
| Invocation | 3-of-4 FROST(Ed25519) leaf | uvm's 120-byte SIDCAP proof-of-possession preimage | `ed25519-dalek` `verify_strict`; uvm's `verify_pop` on the uvm branch |
| EVM execution | 3-of-4 cggmp24 (secp256k1) | `keccak256` of the unsigned type-2 transaction | `k256` recovery to the executor address |
| Solana execution | 3-of-4 FROST(Ed25519) | the whole durable-nonce message | `ed25519-dalek` `verify_strict`, byte comparison |

`ExecutorAuthorities` holds the approved binding of each role (key id, epoch, public key, roster, threshold, its one network, wallet and wallet revision), plus the approved mandate that every order must name. It refuses a key or key id shared with another role or with a C6, consensus or recovery key, a key allowed on more or fewer than one network, and a roster below the policy.

The user signs an `ExecutorOrder` once, as EIP-712 typed data (D81). It names the operation, wallet, wallet revision, mandate, UIH root (the desk ticket's order id, D97), grant, action expiry, and for each role the binding digest, the exact payload digest and the native nonce slot. Every validator checks the order, its own enrollment, membership and the grant when a session opens, claims the nonce slot, and only then starts the backend's plain threshold session.

An execution role signs only an adapter candidate. The validator runs its own adapter for the binding's network over the candidate's bytes, never an adapter the coordinator or requester supplies, which derives the one payload for the executor key and the native nonce slot the transaction spends. The payload must be the one the order names, and the order must declare that exact slot. The validator claims the derived slot, never one it reads from the order or the requester. Without this, a second order could declare another slot for a transaction at the same nonce and get a second signature, because the payload digest alone does not reveal the nonce.

Before every later message the validator checks the sender, the recipient, the session, the key epoch and the grant again. Only a FROST role (invocation, Solana) has a coordinator step, so only its sessions accept a message from the coordinator's id. On a cggmp24 (EVM) session such a message is refused, and on any session a message addressed to another party is refused. The coordinator runs the same checks before contacting anyone, so a refused order claims nothing. It refuses a validator message sent under another id, routes messages, aggregates, and accepts only a signature that verifies under the binding's public key. It has no user, client or recovery interface.

## What each test proves

Run `cargo test --locked -p oic-cosign --test 'o01_*' -- --nocapture`; each test prints sanitized `O01 {...}` evidence lines (fingerprints, digests, participants, verdicts, ledger counters). Each binary runs its key ceremonies once, about 90 seconds for cggmp24 on a two-core machine.

| Ticket | Test file | Result |
| --- | --- | --- |
| O01.01 [#2297](https://github.com/0xTheSingularity/uvm/issues/2297) | `o01_disconnected.rs` | One order signature, client disconnected, all three roles sign; zero later client calls; order and payload digests match an independent computation; a changed mandate, wallet revision or order, a UIH root that is not the ticket's order id, and a client party are refused before any ledger write; a forged coordinator message on an EVM session, a message addressed to another party, and a validator sending as the coordinator are refused |
| O01.02 [#2298](https://github.com/0xTheSingularity/uvm/issues/2298) | `o01_disconnected.rs` | Three distinct public keys; 30 substitutions (other roles' keys and key ids, C6, consensus and recovery keys) refused with zero sessions; blanket networks and bad rosters refused |
| O01.03 [#2299](https://github.com/0xTheSingularity/uvm/issues/2299) | `o01_disconnected.rs` | Validator-only completion with no open session left; an injected session id and a provider abort each stop with a typed outcome, abort every opened session and keep the nonce claims |
| O01.04 [#2300](https://github.com/0xTheSingularity/uvm/issues/2300) | `o01_invocation.rs` | Preimage equals an independently assembled 120-byte vector; each of the five fields changed alone breaks the proof and is refused; executor keys cannot stand in for the leaf, and the Solana executor refuses to sign the preimage; public vector `tests/fixtures/o01_invocation_vector.json` |
| O01.05 [#2301](https://github.com/0xTheSingularity/uvm/issues/2301) | `o01_executors.rs` | Executor address recovered from `keccak256(unsigned)` with `k256`; differs from the funded and C6 addresses; one changed byte no longer recovers it; a changed candidate, the approved payload over another candidate's bytes, and a payload with no candidate are refused before any claim; a second order for another transaction at the same nonce that declares another slot is refused before any claim, and declaring the true slot hits the first claim |
| O01.06 [#2302](https://github.com/0xTheSingularity/uvm/issues/2302) | `o01_executors.rs` | Aggregate verifies over the exact durable-nonce message paid by the executor; changed message and wrong key fail; a slot on another network is refused |
| O01.07 [#2303](https://github.com/0xTheSingularity/uvm/issues/2303) | `o01_quorum.rs` | Twelve positive cases (ABC, ABD, ACD, BCD for each role) from fresh state, each verified independently, the excluded validator untouched |
| O01.08 [#2304](https://github.com/0xTheSingularity/uvm/issues/2304) | `o01_quorum.rs` | Thirty below-threshold refusals and duplicate-member refusals with no ledger write; the backend refuses a pair too; a member lost mid-session stops the session, keeps the claims, cannot lower the threshold, and a fresh quorum completes |
| O01.09 [#2305](https://github.com/0xTheSingularity/uvm/issues/2305) | `o01_lifetime.rs` | Epoch-2 control verifies (and not under the epoch-1 key); a prior-epoch member is refused at open, and one that lies about its enrollment is refused at its first message; an order or coordinator holding the old descriptor is refused |
| O01.10 [#2306](https://github.com/0xTheSingularity/uvm/issues/2306) | `o01_lifetime.rs` | Expiry 200: head 199 signs, 200 and 201 refuse; revocation or expiry before opening and between rounds stops every further share; head 199 replayed after 200 revives nothing; action expiry is separate |

## Decisions applied

| Decision | What the code does | Where |
| --- | --- | --- |
| D81: the order signature is EIP-712, pinned later by F01.02 (uvm #2268) | The owner signs `ExecutorOrder` as EIP-712 typed data under domain `UVM Executor Order` / `0-provisional`, with no chain id. `Eip712OrderVerifier` accepts only a 65-byte `r ‖ s ‖ v` with v 27 or 28 and low s that recovers the enrolled owner's address. oic-o02 verifies the same types | `executor::eip712`, `Eip712OrderVerifier`; vector `tests/fixtures/o01_order_eip712_vector.json`, made with eth-account |
| D83: 3-of-4 validators per role | The default roster policy. The key ceremony sets the real members | `AuthorityPolicy::REHEARSAL` |
| D97: the UIH root is per order and equals the desk ticket's order id; the order is the root | Every validator and the coordinator refuse an order whose `uihRoot` is not `SHA-256("gateway-private-ticket-v1\0" ‖ u32le(len) ‖ desk ‖ u32le(len) ‖ clientOrderId)` of the ticket that comes with the signed order, as the desk's `ticketBinding` computes it, with `OrderField::UihRoot`. The order cannot name its own digest, which hashes the order. The Solana `lockCommitment` is zero for spot orders (D97); the K03 lock path carries a nonzero `lockCommitment`. That order account is outside this module | `OrderTicket::order_id`, `check_order`; the desk's `ticketBinding("desk1", "k1")` vector in `o01_disconnected.rs` |
| D112 (i): one root share per validator per curve, a public child key per network and role | `t = SHA-512("oic/key-derivation/v1\0" ‖ lp(curve) ‖ lp(root) ‖ lp(network) ‖ lp(purpose)) mod n`, with `lp` a u32le length prefix, read big-endian for secp256k1 and little-endian for Ed25519; child `X + t·G`. The root is the 33-byte compressed SEC1 key (prefix `02` or `03`) or the 32-byte Ed25519 key; any other secp256k1 encoding is refused before hashing. `network` is the profile's `NetworkId` (`evm-<chain id>`, `solana-mainnet`, `solana-devnet`, and uvm's release-0 id `uvm-r0-isolated`, ruled D137). `purpose` is `evm-executor`, `solana-executor` or `invocation-leaf`. Both strings are 1 to 128 bytes of printable ASCII with no space. uvm's K01 reference (`runtime/src/cap/enrollment_fixture/reference.py` at uvm `8cb4272`, written by the same author, so not an independent review) recomputes the root, digest, tweak and child of all 6 vectors (24 fields). No backend signs under a child key yet: FROST and cggmp24 return `UnsupportedCapability` from `start_derived_signing_session` and `derived_public_key` | `KeyDerivation::tweak`, `child_public_key`; vectors `crates/crypto-provider/tests/vectors/key_derivation_v1.json` |
| D92: a grant is invalid at its expiry height | Expiry 200 authorizes at 199 and refuses at 200. There is no switch | `GrantGuard::check` |

The EIP-712 types are:

```text
ExecutorOrder(string operation,bytes32 wallet,uint64 walletRevision,bytes32 mandate,bytes32 uihRoot,string grantId,uint64 actionExpiryHeight,ExecutorAction[] actions)
ExecutorAction(uint8 role,bytes32 executor,bytes32 payloadDigest,bytes32 nonceSlot)
NonceSlot(string network,string account,uint64 nonce)
```

`role` is 0 for invocation, 1 for EVM and 2 for Solana. `nonceSlot` is the `NonceSlot` struct hash, or zero when there is no slot. `grantId` is the lowercase hex of the 32-byte grant hash. `executor` is the `ExecutorBinding` digest, and `payloadDigest` is `payload_digest(payload)`.

The EVM order account (`Mandate`, domain `UVM OrderAccount`) and the Solana order account (`SolanaOrder`, domain `UVM Solana Order Account`) still each verify their own struct. One signature cannot cover all three until F01.02 freezes a single order.

## Open

Production sidecar and wire integration belong to O05, finalized-reservation binding to O02, full EVM and Solana instruction integration to O03 and O04, and funded-account enforcement and owner exit to K02, K03 and W01. Every ticket also requires an independent reviewer, which no test can supply.
