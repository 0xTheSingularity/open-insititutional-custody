# How to screen destinations and require an automated co-signer

> Not audited; never use with real funds. Mainnet stays refused unless
> `mainnet_enabled` is on, and nothing here changes that.

Both checks run inside the existing D1 authorization path, next to the
approval tiers and self-approval rule. They work the same way on every
chain adapter (Bitcoin, EVM, Solana, Sui, Aptos, XRPL, Cosmos), because the
authority and the policy kernel only see intents, chain-native address bytes,
grants and claims.

## Screen destinations before approvals count

1. Add a `screening` entry for the vault to the policy bundle and have the
   administrative quorum sign it:

   ```json
   "screening": [{
     "vault_id": "operating",
     "denied_addresses": [{ "network_id": "btc-signet", "address": "0x0014..." }],
     "providers": ["chain-screen"]
   }]
   ```

   `denied_addresses` are chain-native bytes on their network (copy them from
   the destination record, not its display string). Removing a vault, a
   denied address or a provider is a widening change, so it waits out the
   privilege-expansion delay.
2. Give the API each provider's endpoint through the environment or Amp
   secrets. No vendor key belongs in the repository:

   ```bash
   export OIC_SCREENING_CHAIN_SCREEN_URL=https://screening.example/v1/check
   export OIC_SCREENING_CHAIN_SCREEN_TOKEN=...   # sent as a bearer token
   export OIC_CHECK_TIMEOUT_MS=5000              # default 5000
   ```

   `<NAME>` is the provider name uppercased with `-` written as `_`.
   `oic-local-stack start` reads these variables at startup.
3. A provider receives `POST` with
   `{intent_id, vault_id, network_id, address, address_display, asset_id, amount_base_units}`
   and answers `{"decision":"allow"}` or `{"decision":"deny","reason":"..."}`.

What happens on `POST /v1/intents`:

| Result | Verdict recorded at D1 | Effect |
|---|---|---|
| Destination on `denied_addresses` | `fail` | Final. The kernel also denies with `SCREENING_DENIED_ADDRESS`. |
| A provider answers `deny` | `fail` | Final. No approval is recorded, nothing is reserved or signed. |
| Timeout, non-2xx, bad body, no endpoint configured | `unavailable` | Refuses like `fail`. `POST /v1/intents/{id}/screening` retries. |
| Every provider answers `allow` | `pass` | Approvals count from here on. |

The authority refuses `approve` and `reserve` for an intent in a screened
vault without a `pass` verdict for the vault's current screening
configuration. A verdict made under an older configuration does not count.

A verdict is bound to the signed screening entry (vault, deny-list and
provider names), not to the endpoint behind a name. Changing
`OIC_SCREENING_<NAME>_URL` therefore does not invalidate passes already
recorded. To stop relying on a retired provider's decisions, add the
replacement under a new name, such as `chain-screen-v2`, in a signed policy
change. Adding a provider is narrowing, so it applies at quorum and every
earlier pass stops counting; intents are rescreened with
`POST /v1/intents/{id}/screening`. Removing the old name later is a
widening change and waits out the privilege-expansion delay. Until that
removal activates, every rescreen still asks both providers and needs both
to allow, so keep the old endpoint running for the whole delay; while it is
down, screening records `unavailable` and transfers in that vault are
refused.
`GET /v1/intents/{id}/checks` lists the verdicts, and each one is an
`authority.check_recorded` event in the signed audit log. A verdict that
lands after the reservation (a second screening request) still stops the
release.

Verdicts are recorded only by an API that runs in-process with the D1
authority, as `oic-local-stack` does. A verdict is not signed by the
provider, so a remote gateway over the authority RPC and the D2 replicated
authority have no way to record one, and D2 refuses a raw `RecordCheck`.
In those deployments a screened vault fails closed: reserve refuses for want
of a `pass`. A co-signer still works, because its approval is a signed grant
recorded through the normal approval path; its reject cannot be recorded as
final, but without its grant the reservation is refused anyway.

## Require an automated co-signer for a rule

1. Enroll an Ed25519 approval credential with role `Automated`: a
   `CredentialChange` signed by the administrative quorum and applied with
   `Authority::change_credential`. The HTTP API has no enrollment route; it
   only proposes retirements.
2. Name it in the rule: `"cosigner": "risk-engine"`. Removing or swapping it
   is a widening change.
3. Point the API at the callback:

   ```bash
   export OIC_COSIGNER_RISK_ENGINE_URL=https://cosigner.internal.example/decide
   export OIC_COSIGNER_RISK_ENGINE_TOKEN=...
   ```

At `POST /v1/intents/{id}/submit` the API sends the callback the approval
package, the candidate id and revision, the preview hash, the intent hash
and, for a `BoundedDirectTransfer` intent, the bounded template.
The callback answers one of:

- `{"decision":"approve","grant":{...}}`: an `ApprovalGrant` with role
  `Automated`, signed by the enrolled key, scoped to the exact candidate or,
  for a bounded intent, to the template (`oic_client::cosigner_approve` does
  both). The API records it through the normal approval path. A rule's
  authenticator allowlist applies to human approvers, not to its co-signer.
- `{"decision":"reject","reason":"...","signature":"0x..."}`: an Ed25519
  signature over `cosigner_reject_hash(cosigner, intent_id, intent_hash, reason)`.
  The API verifies it and records a final `fail`; the submit returns
  `POLICY_DENIED` and the callback is not asked again.

A timeout, an unverifiable answer, a grant signed by another key, or no
configured callback refuses the submit with `APPROVAL_REQUIRED` and signs
nothing. Independently of the API, the policy kernel returns
`RequireApprovals` with `COSIGNER_APPROVAL_MISSING`, the D1 authority refuses
to reserve, and every signer refuses to open a session until the co-signer's
grant is in the envelope. The co-signer's grant never counts toward the
human quorum or the approval tiers.

## Tests

| Test | Command |
|---|---|
| `screening_deny_refuses`, `provider_timeout_fails_closed`, `cosigner_reject_refuses`, `missing_cosigner_signature_refuses` (D1, Bitcoin UTXO claims) | `cargo test -p oic-authorization-state --test checks` |
| `http_screening_deny_refuses` (EVM and Solana), `http_provider_timeout_fails_closed`, `http_cosigner_reject_refuses`, `http_missing_cosigner_signature_refuses`, `http_cosigner_approve_lets_submit_sign` | `cargo test -p oic-service-api --test checks` |
| `missing_cosigner_signature_refuses` (signer refuses without the grant) | `cargo test -p oic-signer --test cosigner` |
| `screening_denied_address_denies_on_every_chain`, `cosigner_grant_is_required_and_never_counts_toward_quorum` | `cargo test -p oic-policy-kernel -- screening_ cosigner_` |

Verify: `cargo test -p oic-authorization-state --test checks && cargo test -p oic-service-api --test checks && cargo test -p oic-signer --test cosigner`
