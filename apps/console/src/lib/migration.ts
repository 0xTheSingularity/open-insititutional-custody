/**
 * Staged migration manifests (RFC 004 F2, S24): semantic-gap report, canary
 * gating and receipt matching for moving funds from a source custodian into a
 * controlled deposit address.
 *
 * Flow: import watch-only source addresses (CSV, `/inventory`), create a
 * manifest of rows against one ready receive target, read {@link gapReport},
 * instruct the canary row in the source system (this console cannot sign for
 * it), record the source system's acknowledgement, then link the observed
 * chain movement with {@link receiptProblems}. A different security
 * administrator approves the remaining batch only after the canary is
 * received; the server enforces each step (`src/lib/console-routes.ts`).
 * Tests: `tests/models.test.ts` (gaps, receipt matching) and `tests/console-routes.test.ts` (canary, approval, audit).
 */
import type { Movement, ReceiveTarget } from "./operations-model";

/** Manifest row states, in the order a row normally moves through them. */
export const rowStates = [
  "planned",
  "instructed",
  "source_acknowledged",
  "received",
  "excluded",
] as const;
/** One of {@link rowStates}. */
export type RowState = (typeof rowStates)[number];

/** Display label of each row state; a source acknowledgement is not a chain
 * receipt. */
export const rowStateLabels: Record<RowState, string> = {
  planned: "Planned",
  instructed: "Instructed in source system",
  source_acknowledged: "Source acknowledged (not chain receipt)",
  received: "Chain receipt linked",
  excluded: "Excluded",
};

/** One source address to move; exactly one row per manifest is the canary. */
export type ManifestRow = {
  row_id: string;
  canary: boolean;
  source_network: string;
  source_address: string;
  source_label: string;
  amount_base_units: string;
  external_reference: string;
  status: RowState;
  instructed_at: number | null;
  source_ack_reference: string | null;
  movement_id: string | null;
  note: string;
  updated_by: string;
  updated_at: number;
};

/** A migration manifest into one target deposit address. */
export type Manifest = {
  manifest_id: string;
  name: string;
  purpose: string;
  owner_user_id: string;
  target_deposit_address_id: string;
  target_address: string;
  network_id: string;
  asset_id: string;
  status: "draft" | "approved";
  created_by: string;
  created_at: number;
  approved_by: string | null;
  approved_at: number | null;
  revision: number;
  rows: ManifestRow[];
};

/** One semantic gap from {@link gapReport}; `blocking` stops the row. */
export type Gap = {
  severity: "blocking" | "warning" | "info";
  message: string;
};

/**
 * Semantic gaps for one row against its target. Blocking gaps stop the row
 * from being instructed: a network that differs from the target, an asset the
 * target does not accept, a target that is not a ready controlled address, a
 * zero amount, a source equal to the target, or a reference used by another
 * row. Warnings and information never block but must be shown.
 */
export function gapReport(
  manifest: Pick<Manifest, "network_id" | "asset_id" | "target_address">,
  row: Pick<ManifestRow, "row_id" | "source_network" | "source_address" | "amount_base_units" | "external_reference">,
  target: ReceiveTarget | undefined,
  allRows: Pick<ManifestRow, "row_id" | "external_reference">[],
): Gap[] {
  const gaps: Gap[] = [];
  if (!target)
    gaps.push({ severity: "blocking", message: "The target address is no longer enrolled." });
  else {
    if (!target.ready)
      gaps.push({ severity: "blocking", message: `Target not ready: ${target.blockers.join(" ")}` });
    if (!target.deposit.supported_assets.includes(manifest.asset_id))
      gaps.push({ severity: "blocking", message: `Target does not accept ${manifest.asset_id}.` });
    if (BigInt(row.amount_base_units || "0") <= BigInt(target.deposit.dust_threshold) && row.amount_base_units !== "0")
      gaps.push({ severity: "warning", message: "Amount is at or below the target's dust threshold and would be quarantined." });
  }
  if (row.source_network !== manifest.network_id)
    gaps.push({
      severity: "blocking",
      message: `Source network ${row.source_network} differs from target network ${manifest.network_id}; cross-network migration is unsupported.`,
    });
  if (!/^[1-9][0-9]{0,38}$/.test(row.amount_base_units))
    gaps.push({ severity: "blocking", message: "Set a positive base-unit amount." });
  if (row.source_address.toLowerCase() === manifest.target_address.toLowerCase())
    gaps.push({ severity: "blocking", message: "Source and target are the same address." });
  if (
    !row.external_reference ||
    allRows.some((r) => r.row_id !== row.row_id && r.external_reference === row.external_reference)
  )
    gaps.push({ severity: "blocking", message: "Give the row a unique external reference." });
  gaps.push({
    severity: "info",
    message: "Watch-only source: the source custodian must approve and sign the outbound transfer; this console cannot.",
  });
  gaps.push({ severity: "info", message: "A source label is not legal-identity verification." });
  return gaps;
}

/** Manifest-wide gaps that no row edit can resolve. */
export const manifestGaps: Gap[] = [
  {
    severity: "info",
    message: "Source policies are not imported or translated. Any equivalent control needs a fresh administrative policy proposal.",
  },
  {
    severity: "info",
    message: "Addresses are not retained: funds move to the new target address; the source custodian is not decommissioned automatically.",
  },
];

/**
 * Why `movement` cannot be linked as the chain receipt for `row`; empty means
 * it can. Requires an inbound, canonical, accepted movement into the
 * manifest's target, of exactly the row amount and asset, observed no earlier
 * than the instruction, and not linked to another row. A counterparty that
 * differs from the source address is reported separately as a warning by the
 * caller, because faucets and omnibus wallets can send on the source's behalf.
 */
export function receiptProblems(
  manifest: Pick<Manifest, "target_deposit_address_id" | "asset_id">,
  row: Pick<ManifestRow, "row_id" | "amount_base_units" | "instructed_at">,
  movement: Movement | undefined,
  linkedElsewhere: boolean,
): string[] {
  if (!movement) return ["No such observed movement."];
  const problems: string[] = [];
  if (movement.direction !== "inbound") problems.push("Movement is not inbound.");
  if (movement.deposit_address_id !== manifest.target_deposit_address_id)
    problems.push("Movement did not arrive at the manifest's target address.");
  if (movement.asset_id !== manifest.asset_id) problems.push("Movement asset differs from the manifest asset.");
  if (movement.amount_base_units !== row.amount_base_units)
    problems.push(`Amount ${movement.amount_base_units} differs from the row amount ${row.amount_base_units}.`);
  if (movement.acceptance !== "accepted")
    problems.push(`Movement is ${movement.acceptance}, not accepted under the finality profile.`);
  if (movement.canonicality !== "canonical") problems.push("Movement is not canonical.");
  if (row.instructed_at === null) problems.push("The row has not been instructed yet.");
  else if (movement.observed_at < row.instructed_at)
    problems.push("Movement was observed before the row was instructed.");
  if (linkedElsewhere) problems.push("Movement is already linked to another row.");
  return problems;
}
