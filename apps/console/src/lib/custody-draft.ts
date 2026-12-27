/**
 * Browser-side preparation of a local custody transfer intent, and the
 * pending record kept in `localStorage` until the custody API acknowledges
 * it.
 *
 * Flow (`local-transfer-composer.tsx`): {@link prepareIntent} from the form,
 * store the {@link PendingIntent} under {@link pendingStorageKey}, POST it
 * with its idempotency key, and on reload {@link readPending} it and compare
 * any saved record with {@link sameIntent} before offering anything new.
 * Each function throws an `Error` whose message tells the operator what to
 * do. Tests: `tests/custody-model.test.ts`.
 */
import { parseDecimalUnits } from "./amount";
import {
  readIntent,
  signerReady,
  type CustodyIntent,
  type LocalCatalog,
  type Holdings,
} from "./custody-model";

/** Prefix of the `localStorage` key (and Web Lock name) of each member's one
 * pending, possibly unacknowledged intent; the composer appends
 * `:<user_id>`, so members sharing a browser never block each other. */
export const pendingStorageKey = "oic-local-custody-pending-v1";
/** An intent the browser sent or will send, bound to the installation's
 * event verifying key and its idempotency key (the intent id). */
export type PendingIntent = {
  installation: string;
  idempotencyKey: string;
  intent: CustodyIntent;
};

/** Whether every field of `expected` appears with the same value in
 * `actual`; extra fields the server adds do not matter. */
export function sameIntent(
  expected: CustodyIntent,
  actual: CustodyIntent,
): boolean {
  function matches(a: unknown, b: unknown): boolean {
    if (a === null || typeof a !== "object") return a === b;
    return (
      b !== null &&
      typeof b === "object" &&
      Object.entries(a).every(([key, value]) =>
        matches(value, (b as Record<string, unknown>)[key]),
      )
    );
  }
  return matches(expected, actual);
}

/** Parse a stored pending record and refuse one from another installation,
 * with a malformed idempotency key, or scoped to another institution,
 * environment, or proposer. `proposer` is the signed-in member's user ID,
 * so one member's pending request never resumes under another member. */
export function readPending(raw: string, catalog: LocalCatalog, proposer: string): PendingIntent {
  const value = JSON.parse(raw) as PendingIntent;
  if (
    !value ||
    value.installation !== catalog.event_verifying_key ||
    typeof value.idempotencyKey !== "string" ||
    !/^[A-Za-z0-9-]{1,128}$/.test(value.idempotencyKey)
  ) {
    throw new Error(
      "A pending request belongs to another installation or is unreadable. Preserve this browser record and inspect the original installation before creating another payment.",
    );
  }
  readIntent(value.intent);
  if (
    value.intent.institution_id !== catalog.institution_id ||
    value.intent.environment_id !== catalog.environment_id ||
    value.intent.proposer_credential_id !== proposer
  )
    throw new Error(
      "Pending request scope differs from the connected installation. Actions are paused.",
    );
  return value;
}

/**
 * Build an exact-candidate settlement intent for one transfer. Refuses an
 * inactive or unknown wallet, a destination on another network or not
 * allowing the asset, an amount or fee that is zero, inexact for the asset's
 * decimals, or above u128, an amount plus fee above observed available
 * holdings, a reference outside 1–80 UTF-8 bytes or with control
 * characters, and a reference already used (case-insensitive).
 */
export function prepareIntent(
  catalog: LocalCatalog,
  /** The wallet's holdings from `GET wallets/{id}/balances`; token
   * holdings are not in `GET status`. */
  holdings: Holdings[],
  input: {
    walletId: string;
    destination: string;
    amount: string;
    fee: string;
    reference: string;
    /** Asset to send; the wallet network's native coin when absent. */
    assetId?: string;
  },
  existingReferences: string[],
  id: string,
  now: number,
  proposer: string,
): PendingIntent {
  const wallet = catalog.wallets.find(
    (w) => w.chain_wallet_id === input.walletId && w.active,
  );
  const native = catalog.assets.find(
    (a) => a.network_id === wallet?.network_id && a.asset === "native",
  );
  const asset = input.assetId
    ? catalog.assets.find(
        (a) =>
          a.asset_id === input.assetId &&
          a.network_id === wallet?.network_id &&
          a.behavior === "standard" &&
          signerReady(catalog, a.asset_id),
      )
    : native;
  const destination = catalog.destinations.find(
    (d) =>
      `${d.destination_id}:${d.version}` === input.destination &&
      d.network_id === wallet?.network_id,
  );
  if (
    !wallet ||
    !asset ||
    !native ||
    !destination ||
    (destination.allowed_assets.length &&
      !destination.allowed_assets.includes(asset.asset_id))
  )
    throw new Error(
      "Select an active source and an enrolled destination on the same network.",
    );
  const amount = parseDecimalUnits(input.amount, asset.decimals);
  // Network fees are paid in the native coin, also for a token transfer.
  const fee = parseDecimalUnits(input.fee, native.decimals);
  const max = 340282366920938463463374607431768211455n;
  if (
    amount === null ||
    fee === null ||
    BigInt(amount) === 0n ||
    BigInt(fee) === 0n ||
    BigInt(amount) > max ||
    BigInt(fee) > max
  )
    throw new Error(
      `Enter a positive exact amount with at most ${asset.decimals} decimals and a fee with at most ${native.decimals}, within u128. No rounding or exponents.`,
    );
  const available = (assetId: string) => {
    const h = holdings.find(
      (h) => h.chain_wallet_id === wallet.chain_wallet_id && h.asset_id === assetId,
    );
    return h ? BigInt(h.available) : null;
  };
  const sending = available(asset.asset_id);
  const fees = available(native.asset_id);
  if (
    sending === null ||
    fees === null ||
    (asset.asset_id === native.asset_id
      ? BigInt(amount) + BigInt(fee) > sending
      : BigInt(amount) > sending || BigInt(fee) > fees)
  )
    throw new Error(
      asset.asset_id === native.asset_id
        ? "Amount plus maximum fee exceeds observed available holdings. Refresh funding and reservations first."
        : `The amount must fit the available ${asset.symbol} and the maximum fee the available ${native.symbol}. Refresh funding and reservations first.`,
    );
  const reference = input.reference.trim();
  if (
    !reference ||
    new TextEncoder().encode(reference).length > 80 ||
    /[\u0000-\u001f\u007f]/.test(reference)
  )
    throw new Error(
      "Enter a business reference of 1–80 UTF-8 bytes without control characters.",
    );
  if (
    existingReferences.some(
      (r) => r.trim().toLowerCase() === reference.toLowerCase(),
    )
  )
    throw new Error(
      "This reference already exists. Inspect that transfer before creating another payment.",
    );
  const intent: CustodyIntent = {
    schema_version: 1,
    intent_id: id,
    institution_id: catalog.institution_id,
    environment_id: catalog.environment_id,
    vault_id: wallet.vault_id,
    chain_wallet_id: wallet.chain_wallet_id,
    chain_profile_id: wallet.chain_profile_id,
    operation: {
      asset_transfer: {
        asset_id: asset.asset_id,
        amount_base_units: amount,
        destination_id: destination.destination_id,
        destination_version: destination.version,
      },
    },
    constraints: {
      max_network_fee_base_units: fee,
      // Bitcoin and XRPL adapters only accept approval of one exact transaction.
      approval_mode: ["evm", "solana"].includes(
        catalog.profiles.find((p) => p.chain_profile_id === wallet.chain_profile_id)?.adapter_id ?? "",
      )
        ? "bounded_direct_transfer"
        : "exact_candidate",
      maximum_successful_payments: 1,
    },
    purpose: "settlement",
    external_reference: reference,
    proposer_credential_id: proposer,
    created_at: now,
  };
  readIntent(intent);
  return {
    installation: catalog.event_verifying_key,
    idempotencyKey: id,
    intent,
  };
}
