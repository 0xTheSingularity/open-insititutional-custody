"use client";

import { useEffect, useRef, useState } from "react";
import Link from "next/link";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Amount } from "@/components/amount";
import { custodyRequest } from "@/lib/custody-client";
import {
  assetIdentity,
  readIntentIds,
  readIntentRecord,
  readWalletBalances,
  signerReady,
  type CustodyIntentRecord,
  type Holdings,
  type LocalCatalog,
  type LocalStatus,
} from "@/lib/custody-model";
import {
  pendingStorageKey,
  prepareIntent,
  readPending,
  sameIntent,
  type PendingIntent,
} from "@/lib/custody-draft";

/**
 * Create one local custody transfer intent. Builds it with `prepareIntent`,
 * keeps it in `localStorage` as the pending record before sending, sends it
 * with the intent id as idempotency key, and after an unknown outcome
 * matches saved records with `sameIntent` instead of offering a new payment.
 * `records` supplies existing references so duplicates are refused.
 */
export function LocalTransferComposer({
  proposer,
  initialWallet,
  initialAsset,
  catalog,
  status,
  records,
  disabled,
}: {
  /** The signed-in member's user ID; the intent names them as proposer. */
  proposer: string;
  /** Wallet and asset to preselect, such as from a Tokens row's Send link. */
  initialWallet?: string;
  initialAsset?: string;
  catalog: LocalCatalog;
  status: LocalStatus;
  records: CustodyIntentRecord[];
  disabled: boolean;
}) {
  const [walletId, setWalletId] = useState(
    catalog.wallets.find(
      (w) => w.active && w.chain_wallet_id === initialWallet,
    )?.chain_wallet_id ??
      catalog.wallets.find((w) => w.active)?.chain_wallet_id ??
      "",
  );
  const wallet = catalog.wallets.find((w) => w.chain_wallet_id === walletId);
  // Sendable assets on the wallet's network, native coin first; watch-only
  // tokens, and tokens the running signers have not loaded yet, are never
  // offered.
  const assets = catalog.assets
    .filter(
      (a) =>
        a.network_id === wallet?.network_id &&
        a.behavior === "standard" &&
        signerReady(catalog, a.asset_id),
    )
    .sort((a, b) => Number(b.asset === "native") - Number(a.asset === "native"));
  const native = assets.find((a) => a.asset === "native");
  const [assetId, setAssetId] = useState(initialAsset ?? "");
  const asset = assets.find((a) => a.asset_id === assetId) ?? assets[0];
  // The wallet's holdings of every enrolled asset, tokens included, from
  // `wallets/{id}/balances`; `status` lists only the native coins. Re-read
  // whenever the workspace refreshes status. Until the read returns, or if
  // it fails, only the native holdings in `status` count.
  const [walletHoldings, setWalletHoldings] = useState<Holdings[]>([]);
  useEffect(() => {
    let live = true;
    setWalletHoldings([]);
    if (walletId)
      custodyRequest(`wallets/${encodeURIComponent(walletId)}/balances`)
        .then((value) => {
          if (live) setWalletHoldings(readWalletBalances(value).balances);
        })
        .catch(() => {});
    return () => {
      live = false;
    };
  }, [walletId, status]);
  const holdings = [
    ...walletHoldings,
    // A row the reconciler refused (holdings null) has nothing to spend.
    ...status.balances
      .flatMap((b) => (b.holdings ? [b.holdings] : []))
      .filter(
        (h) =>
          !walletHoldings.some(
            (w) => w.chain_wallet_id === h.chain_wallet_id && w.asset_id === h.asset_id,
          ),
      ),
  ];
  const availableOf = (id: string | undefined) =>
    holdings.find((h) => h.chain_wallet_id === walletId && h.asset_id === id)
      ?.available;
  const destinations = catalog.destinations.filter(
    (d) =>
      d.network_id === wallet?.network_id &&
      (!d.allowed_assets.length ||
        d.allowed_assets.includes(asset?.asset_id ?? "")),
  );
  const [destinationId, setDestinationId] = useState("");
  const destination =
    destinations.find(
      (d) => `${d.destination_id}:${d.version}` === destinationId,
    ) ?? destinations[0];
  const [amount, setAmount] = useState("");
  const [fee, setFee] = useState("");
  const [reference, setReference] = useState("");
  const [review, setReview] = useState<PendingIntent | null>(null);
  const [pending, setPending] = useState<PendingIntent | null>(null);
  const [accepted, setAccepted] = useState(false);
  const [loaded, setLoaded] = useState(false);
  const [storageFailed, setStorageFailed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const flight = useRef(false);
  // One retained request per member: another member's record in this
  // browser stays put and does not block this member's composer.
  const storageKey = `${pendingStorageKey}:${proposer}`;
  // A record the console kept before team sign-in, under the unsuffixed key
  // and the installation's shared proposer. Its outcome may be unknown, so it
  // is shown to every member and blocks new requests until it is reconciled;
  // it is never rewritten to a member's identity.
  const [legacy, setLegacy] = useState(false);
  const retainedKey = legacy ? pendingStorageKey : storageKey;
  const heading = useRef<HTMLHeadingElement>(null);
  useEffect(() => {
    try {
      const raw = localStorage.getItem(storageKey);
      const old = raw ? null : localStorage.getItem(pendingStorageKey);
      setLegacy(Boolean(old));
      setPending(
        raw
          ? readPending(raw, catalog, proposer)
          : old
            ? readPending(old, catalog, catalog.proposer_credential_id)
            : null,
      );
      setAccepted(false);
      setLoaded(true);
    } catch (e) {
      setStorageFailed(true);
      setError((e as Error).message);
    }
  }, [catalog, proposer, storageKey]);
  const saved =
    pending && records.find((r) => sameIntent(pending.intent, r.intent));

  async function create() {
    if (!review || flight.current || disabled || pending || storageFailed)
      return;
    flight.current = true;
    setBusy(true);
    setError("");
    try {
      if (!navigator.locks)
        throw new Error(
          "This browser cannot safely coordinate local requests across tabs. Use a browser with Web Locks on loopback.",
        );
      await navigator.locks.request(storageKey, async () => {
        const raw = localStorage.getItem(storageKey);
        if (raw) {
          setPending(readPending(raw, catalog, proposer));
          throw new Error(
            "Another tab already prepared a request. Inspect the retained intent; no new request was sent.",
          );
        }
        if (localStorage.getItem(pendingStorageKey))
          throw new Error(
            "This browser retains a request from the previous console version. Reload and reconcile it; no new request was sent.",
          );
        // The rendered list may predate another tab's completed request.
        const ids = readIntentIds(await custodyRequest("intents"));
        for (const id of ids) {
          const existing = readIntentRecord(
            await custodyRequest(`intents/${encodeURIComponent(id)}`),
          );
          if (
            existing.intent.external_reference.trim().toLowerCase() ===
            review.intent.external_reference.toLowerCase()
          )
            throw new Error(
              "This reference now exists in the custody service. Inspect that transfer before creating another payment.",
            );
        }
        // Persist before the mutating request. A saved request is never
        // automatically sent or retried, even after an unacknowledged response.
        localStorage.setItem(storageKey, JSON.stringify(review));
        if (localStorage.getItem(storageKey) !== JSON.stringify(review))
          throw new Error(
            "The request identity could not be retained. No request was sent.",
          );
        setPending(review);
        const record = readIntentRecord(
          await custodyRequest("intents", {
            method: "POST",
            body: review.intent,
            idempotencyKey: review.idempotencyKey,
          }),
        );
        if (!sameIntent(review.intent, record.intent))
          throw new Error(
            "The response differs from the immutable request. Inspect the retained intent. No automatic retry is allowed.",
          );
        setAccepted(true);
      });
    } catch (e) {
      setError((e as Error).message);
    } finally {
      flight.current = false;
      setBusy(false);
    }
  }

  async function clearAccepted() {
    if (!pending || (!saved && !accepted) || busy) return;
    try {
      await navigator.locks.request(retainedKey, () => {
        const raw = localStorage.getItem(retainedKey);
        const owner = legacy ? catalog.proposer_credential_id : proposer;
        if (
          !raw ||
          !sameIntent(pending.intent, readPending(raw, catalog, owner).intent)
        )
          throw new Error(
            "The retained request changed in another tab. Reload before acting.",
          );
        localStorage.removeItem(retainedKey);
        setLegacy(false);
        setPending(null);
        setReview(null);
        setAccepted(false);
        setAmount("");
        setFee("");
        setReference("");
        setError("");
      });
    } catch (e) {
      setStorageFailed(true);
      setError((e as Error).message);
    }
  }

  const shown = pending ?? review;
  const shownAsset =
    shown &&
    catalog.assets.find(
      (a) => a.asset_id === shown.intent.operation.asset_transfer.asset_id,
    );
  return (
    <div className="space-y-6">
      {error && (
        <Alert variant="destructive" role="alert">
          <AlertTitle>Request paused</AlertTitle>
          <AlertDescription>{error}</AlertDescription>
        </Alert>
      )}
      {pending ? (
        <Card>
          <CardHeader>
            <CardTitle>
              <h2>
                {accepted || saved
                  ? "Intent recorded"
                  : "Request identity retained; outcome not confirmed"}
              </h2>
            </CardTitle>
            <CardDescription>
              {legacy &&
                "Kept by the previous console version under the installation's shared proposer; new requests from this browser wait until it is reconciled. "}
              No automatic retry or replacement is offered. Reload custody state
              to find this exact intent, including after a process restart.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-5">
            <p className="font-mono text-sm break-all">
              {pending.intent.intent_id}
            </p>
            <p className="text-sm">{pending.intent.external_reference}</p>
            {shownAsset && (
              <Amount
                units={
                  pending.intent.operation.asset_transfer.amount_base_units
                }
                asset={shownAsset}
              />
            )}
            <div className="flex flex-wrap gap-3">
              <Button asChild>
                <Link
                  href={`/transfers/${encodeURIComponent(pending.intent.intent_id)}`}
                >
                  Inspect retained intent
                </Link>
              </Button>
              <Button
                variant="outline"
                disabled={!saved && !accepted}
                onClick={() => void clearAccepted()}
              >
                Prepare another request
              </Button>
            </div>
            <p className="text-xs text-muted-foreground">
              The retained request contains public test payment details, not
              keys. It remains in this browser until the API acknowledges it and
              you explicitly start another request. Do not clear browser storage
              to bypass an unknown outcome.
            </p>
          </CardContent>
        </Card>
      ) : !shown ? (
        <Card>
          <CardHeader>
            <CardTitle>
              <h2>New local transfer</h2>
            </CardTitle>
            <CardDescription>
              Use test funds only. The backend builds the candidate; a separate
              approver verifies it before submission.
            </CardDescription>
          </CardHeader>
          <CardContent>
            <form
              className="space-y-6"
              onSubmit={(event) => {
                event.preventDefault();
                setError("");
                try {
                  setReview(
                    prepareIntent(
                      catalog,
                      holdings,
                      {
                        walletId,
                        destination: destination
                          ? `${destination.destination_id}:${destination.version}`
                          : "",
                        amount,
                        fee,
                        reference,
                        assetId: asset?.asset_id,
                      },
                      records.map((r) => r.intent.external_reference),
                      `console-${crypto.randomUUID()}`,
                      Math.floor(Date.now() / 1000),
                      proposer,
                    ),
                  );
                  requestAnimationFrame(() => heading.current?.focus());
                } catch (e) {
                  setError((e as Error).message);
                }
              }}
            >
              <div className="grid gap-6 sm:grid-cols-2">
                <div className="space-y-2">
                  <Label htmlFor="local-wallet">Source wallet</Label>
                  <Select
                    value={walletId}
                    disabled={disabled}
                    onValueChange={(value) => {
                      setWalletId(value);
                      setAssetId("");
                      setDestinationId("");
                      setAmount("");
                      setFee("");
                    }}
                  >
                    <SelectTrigger id="local-wallet" className="w-full">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {catalog.wallets
                        .filter((w) => w.active)
                        .map((w) => (
                          <SelectItem
                            key={w.chain_wallet_id}
                            value={w.chain_wallet_id}
                          >
                            {w.chain_wallet_id} · {w.network_id}
                          </SelectItem>
                        ))}
                    </SelectContent>
                  </Select>
                  <code className="block text-xs break-all">
                    {wallet?.address_display}
                  </code>
                </div>
                <div className="space-y-2">
                  <Label htmlFor="local-destination">
                    Versioned beneficiary
                  </Label>
                  <Select
                    value={
                      destination
                        ? `${destination.destination_id}:${destination.version}`
                        : ""
                    }
                    disabled={disabled}
                    onValueChange={setDestinationId}
                  >
                    <SelectTrigger id="local-destination" className="w-full">
                      <SelectValue placeholder="No enrolled destination" />
                    </SelectTrigger>
                    <SelectContent>
                      {destinations.map((d) => (
                        <SelectItem
                          key={`${d.destination_id}:${d.version}`}
                          value={`${d.destination_id}:${d.version}`}
                        >
                          {d.display_name} · v{d.version}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                  <code className="block text-xs break-all">
                    {destination?.address_display}
                  </code>
                </div>
              </div>
              <div className="space-y-2">
                <Label htmlFor="local-asset">Token</Label>
                <Select
                  value={asset?.asset_id ?? ""}
                  disabled={disabled}
                  onValueChange={(value) => {
                    setAssetId(value);
                    setDestinationId("");
                    setAmount("");
                  }}
                >
                  <SelectTrigger id="local-asset" className="w-full sm:w-1/2">
                    <SelectValue placeholder="No enrolled asset" />
                  </SelectTrigger>
                  <SelectContent>
                    {assets.map((a) => (
                      <SelectItem key={a.asset_id} value={a.asset_id}>
                        {a.symbol} · {assetIdentity(a.asset).standard} ·{" "}
                        {a.decimals} decimals
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
                {asset && (
                  <p className="text-xs text-muted-foreground">
                    {availableOf(asset.asset_id) !== undefined ? (
                      <>
                        <Amount
                          units={availableOf(asset.asset_id)!}
                          asset={asset}
                        />{" "}
                        available.
                      </>
                    ) : (
                      "No reconciled holding yet."
                    )}
                    {asset.asset !== "native" &&
                      ` Fees are paid in ${native?.symbol ?? "the native coin"}.`}
                  </p>
                )}
              </div>
              <div className="space-y-2">
                <Label htmlFor="local-reference">Business reference</Label>
                <Input
                  id="local-reference"
                  className="h-11"
                  value={reference}
                  onChange={(e) => setReference(e.target.value)}
                  maxLength={80}
                  required
                  placeholder="LOCAL-TRIAL-001"
                />
              </div>
              <div className="grid gap-6 sm:grid-cols-2">
                <div className="space-y-2">
                  <Label htmlFor="local-amount">Amount ({asset?.symbol})</Label>
                  <Input
                    id="local-amount"
                    className="h-11"
                    inputMode="decimal"
                    value={amount}
                    onChange={(e) => setAmount(e.target.value)}
                    maxLength={100}
                    required
                  />
                  <p className="text-xs text-muted-foreground">
                    At most {asset?.decimals} decimals. Never rounded.
                  </p>
                </div>
                <div className="space-y-2">
                  <Label htmlFor="local-fee">
                    Maximum network fee ({native?.symbol})
                  </Label>
                  <Input
                    id="local-fee"
                    className="h-11"
                    inputMode="decimal"
                    value={fee}
                    onChange={(e) => setFee(e.target.value)}
                    maxLength={100}
                    required
                  />
                  <p className="text-xs text-muted-foreground">
                    A ceiling, not an estimate, in {native?.symbol} with at most{" "}
                    {native?.decimals} decimals. Fees come from the native
                    balance.
                  </p>
                </div>
              </div>
              <p className="text-sm text-muted-foreground">
                Purpose: settlement · exact-candidate approval · at most one
                successful payment. Catalog policy {catalog.policy.policy_id},
                epoch {catalog.policy.policy_epoch}. Policy allowance and
                evidence freshness are evaluated by the backend.
              </p>
              <Button
                type="submit"
                disabled={disabled || !loaded || storageFailed || !destination}
              >
                Review local request
              </Button>
            </form>
          </CardContent>
        </Card>
      ) : (
        <Card>
          <CardHeader>
            <CardTitle>
              <h2 ref={heading} tabIndex={-1} className="outline-none">
                Review immutable request
              </h2>
            </CardTitle>
            <CardDescription>
              Creating a request does not sign, approve or submit the payment.
              Review the backend package independently afterwards.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-6">
            <dl className="grid gap-6 text-sm sm:grid-cols-2">
              {[
                [
                  "Institution / environment",
                  `${shown.intent.institution_id} / ${shown.intent.environment_id}`,
                ],
                [
                  "Wallet / chain profile",
                  `${shown.intent.chain_wallet_id} / ${shown.intent.chain_profile_id}`,
                ],
                ["Full source address", wallet?.address_display],
                ["Full beneficiary address", destination?.address_display],
                [
                  "Beneficiary / version",
                  `${shown.intent.operation.asset_transfer.destination_id} / v${shown.intent.operation.asset_transfer.destination_version}`,
                ],
                [
                  "Token",
                  shownAsset &&
                    [
                      shownAsset.symbol,
                      assetIdentity(shownAsset.asset).standard,
                      assetIdentity(shownAsset.asset).address,
                    ]
                      .filter(Boolean)
                      .join(" · "),
                ],
                ["Reference", shown.intent.external_reference],
                [
                  "Amount in base units",
                  shown.intent.operation.asset_transfer.amount_base_units,
                ],
                [
                  "Fee ceiling in base units",
                  shown.intent.constraints.max_network_fee_base_units,
                ],
                [
                  "Stable intent and idempotency identity",
                  shown.intent.intent_id,
                ],
              ].map(([label, value]) => (
                <div key={label} className="min-w-0">
                  <dt className="text-muted-foreground">{label}</dt>
                  <dd className="mt-2 break-all">{value}</dd>
                </div>
              ))}
            </dl>
            {shownAsset && (
              <Amount
                units={shown.intent.operation.asset_transfer.amount_base_units}
                asset={shownAsset}
              />
            )}
            <div className="flex flex-wrap gap-3">
              <Button
                variant="outline"
                disabled={busy}
                onClick={() => setReview(null)}
              >
                Edit before creation
              </Button>
              <Button
                disabled={disabled || busy || storageFailed}
                onClick={() => void create()}
              >
                Create local intent
              </Button>
            </div>
          </CardContent>
        </Card>
      )}
    </div>
  );
}
