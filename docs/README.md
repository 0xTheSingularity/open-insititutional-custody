# Documentation

Start with [getting started](getting-started.md) to run a local transfer.
Then [follow a payment](payment-flow.md) from request to settlement.
Use [core concepts](concepts.md) when a custody term is unfamiliar.

## Guides

| Task | Guide |
| --- | --- |
| Follow one payment across the components | [Payment walkthrough](payment-flow.md) |
| Learn the vocabulary through a treasury payment | [Custody concepts from first principles](concepts.md) |
| Install prerequisites and run the current code | [Getting started](getting-started.md) |
| Run the custody demo as a check in CI | [Custody check in CI](custody-check.md) |
| Bootstrap and restart a development HTTP custody stack | [Local simulator stack](local-stack.md) |
| Set up local approval trust and credentials | [Approval client](approval-client.md) |
| Screen destinations before approval and require an automated co-signer (not audited) | [Screening and co-signer](screening-and-cosigner.md) |
| Exercise D1 signing and D2 consensus over Commonware | [Signer network](signer-network.md) |
| See what a production deployment still needs | [Production deployment](production-deployment.md) |
| See why the signer network cannot move funds yet | [Live-chain gaps](signer-network-live-chain.md) |
| Keep sealing keys in a PKCS#11 token and require TEE attestation (opt-in, not audited) | [HSM key protection and TEE attestation](hsm-and-tee.md) |
| See which RFC 0001 acceptance scenarios have tests | [Acceptance test coverage](acceptance-coverage.md) |
| Build the separate fixed-committee WASM/passkey verifier | [Independent D2 approver](../apps/approver-client/README.md) |
| Choose tests, check vectors and run the authority model | [Development](development.md) |
| Find a subsystem or trace its behavior | [OpenWiki quickstart](../openwiki/quickstart.md) |

## Reference by system

| System | Reference |
| --- | --- |
| Architecture and ownership | [System overview](../openwiki/architecture/system-overview.md) |
| Objects and signed formats | [Security objects and encoding](../openwiki/concepts/security-objects-and-encoding.md) |
| Policy rules and approvals | [Policy evaluation](../openwiki/concepts/policy-evaluation.md) |
| Global state and budgets | [Authorization authority](../openwiki/architecture/authorization-authority.md) |
| Candidate preparation and signing orchestration | [Build and coordinate](../openwiki/workflows/build-and-coordinate.md) |
| Independent approver verification | [Approval workflow](../openwiki/workflows/independent-approval.md) |
| Key-share boundary | [Signer verification](../openwiki/architecture/signer-boundary.md) |
| Chain semantics | [EVM](../openwiki/integrations/evm-adapter.md), [Solana](../openwiki/integrations/solana-adapter.md) |
| Cryptographic backends | [Crypto providers](../openwiki/integrations/crypto-providers.md) |
| Crash/rollback handling | [Durable state and recovery](../openwiki/operations/durable-state-and-recovery.md) |
| Signed history | [Audit log](../openwiki/operations/audit-log.md) |
| Delivery and settlement | [Broadcast and finality](../openwiki/workflows/broadcast-and-finality.md) |
| Test chains | [Simulators](../openwiki/testing/chain-simulators.md) |
| Test and conformance details | [Verification guide](../openwiki/testing/verification-guide.md) |
| Roadmap and readiness limits | [Implementation boundaries](../openwiki/concepts/implementation-boundaries.md) |

## Design documents

An RFC proposes requirements or a design. Source code and tests establish which
parts exist today.

- [RFC 0001](../spec/rfc-0001-open-institutional-custody.md): custody, authorization, signing, and chain behavior.
- [RFC 0002](../spec/rfc-0002-product-completion.md): treasury product, accounting, operation, and acceptance tests.
- [RFC 0003](../spec/rfc-0003-institution-operated-signer-network.md): proposed institution network and approver light client.
- [RFC 0004](../spec/RFC004/README.md): product experience, installation, migration, UI workflows, and illustrative mockups.

## Documentation ownership

`README.md` and `docs/` are the human-facing usage guides. `openwiki/` is the deeper
reference, authored by Codex from repository source and tests through OpenWiki's
resumable page/Claims lifecycle. OpenWiki manages its indexes, provenance and
claim metadata. The documents under `spec/` contain proposed requirements and
designs. They are not a list of completed features.

When the two disagree, verify the current source and focused tests, then update the
affected documentation. See [updating documentation](development.md#updating-documentation).

The [GitHub wiki](https://github.com/0xTheSingularity/open-insititutional-custody/wiki)
mirrors `docs/` and `openwiki/`. The Wiki sync workflow
(`.github/workflows/wiki-sync.yml`) rebuilds it from `main` and replaces every
page, so edit the files here, not the wiki.
