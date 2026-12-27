"use client";

import { useEffect, useRef, useState } from "react";
import Link from "next/link";
import { ArrowDown, ArrowRight } from "lucide-react";
import { Button } from "@/components/ui/button";
import { TokenIcon } from "@/components/network-mark";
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
import { cn } from "@/lib/utils";
import { custodyRequest } from "@/lib/custody-client";
import { publicNetworks } from "@/lib/networks";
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
      catalog.wallets.find(
        (w) => w.active && publicNetworks[w.network_id]?.name === "Singularity",
      )?.chain_wallet_id ??
      catalog.wallets.find((w) => w.active)?.chain_wallet_id ??
      "",
  );
  const wallet = catalog.wallets.find((w) => w.chain_wallet_id === walletId);
  // Sendable assets on a wallet's network, native coin first; watch-only
  // tokens, and tokens the running signers have not loaded yet, are never
  // offered.
  const sendable = (networkId: string | undefined) =>
    catalog.assets
      .filter(
        (a) =>
          a.network_id === networkId &&
          a.behavior === "standard" &&
          signerReady(catalog, a.asset_id),
      )
      .sort((a, b) => Number(b.asset === "native") - Number(a.asset === "native"));
  const assets = sendable(wallet?.network_id);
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
  const networkName = (id: string) => publicNetworks[id]?.name ?? id;
  const fieldClass =
    "w-full min-w-0 bg-transparent text-base outline-none placeholder:text-muted-foreground disabled:opacity-50";
  const panel =
    "block bg-muted p-4 outline-ring focus-within:outline-2";
  return (
    <div className="mx-auto w-full max-w-[30rem] space-y-4">
      {!shown && <h2 className="text-3xl font-medium">Send</h2>}
      {error && (
        <Alert variant="destructive" role="alert">
          <AlertTitle>Request paused</AlertTitle>
          <AlertDescription>{error}</AlertDescription>
        </Alert>
      )}
      {pending ? (
        <Card className="border [--card-inset:--spacing(5)]">
          <CardHeader>
            <CardTitle>
              <h2>
                {accepted || saved
                  ? "Transfer created"
                  : "Request identity retained; outcome not confirmed"}
              </h2>
            </CardTitle>
            <CardDescription>
              {legacy &&
                "Kept by the previous console version under the installation's shared proposer; new requests from this browser wait until it is reconciled. "}
              {accepted || saved
                ? pending.intent.constraints.approval_mode === "bounded_direct_transfer"
                  ? "It can be approved for 24 hours, and sends itself once it has every approval."
                  : "It needs an approval next, within a couple of minutes. Open it to continue."
                : "No automatic retry or replacement is offered. Reload custody state to find this exact intent, including after a process restart."}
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
            <div className="flex flex-wrap gap-3 pt-2">
              <Button asChild>
                <Link
                  href={`/transfers/${encodeURIComponent(pending.intent.intent_id)}`}
                >
                  {accepted || saved ? "Open transfer" : "Inspect retained intent"}
                  <ArrowRight aria-hidden="true" />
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
        <form
          className="space-y-1"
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
          <div className="border outline-ring focus-within:outline-2">
            <label htmlFor="local-amount" className="block px-5 pt-5 text-muted-foreground">
              You&apos;re sending
            </label>
            <input
              id="local-amount"
              className={cn(
                "block w-full bg-transparent px-5 pt-8 pb-2 text-center leading-tight font-medium outline-none placeholder:text-muted-foreground/60",
                amount.length > 16 ? "text-2xl" : amount.length > 9 ? "text-4xl" : "text-6xl",
              )}
              inputMode="decimal"
              autoComplete="off"
              placeholder="0"
              aria-describedby="local-available"
              value={amount}
              onChange={(e) => setAmount(e.target.value)}
              disabled={disabled}
              maxLength={100}
              required
            />
            <p id="local-available" className="px-5 pb-8 text-center text-sm text-muted-foreground">
              {asset && availableOf(asset.asset_id) !== undefined ? (
                <>
                  <Amount units={availableOf(asset.asset_id)!} asset={asset} /> available
                </>
              ) : (
                "No reconciled holding yet"
              )}
              <span className="block">At most {asset?.decimals} decimals. Never rounded.</span>
            </p>
            <Select
              value={asset && wallet ? `${wallet.chain_wallet_id}|${asset.asset_id}` : ""}
              disabled={disabled}
              onValueChange={(value) => {
                const [nextWallet, nextAsset] = value.split("|");
                if (nextWallet !== walletId) setFee("");
                setWalletId(nextWallet);
                setAssetId(nextAsset);
                setDestinationId("");
                setAmount("");
              }}
            >
              <SelectTrigger
                id="local-asset"
                aria-label="Token and network"
                className="h-auto! w-full border-0 border-t border-t-border bg-transparent px-4 py-3.5 text-left text-base hover:bg-muted"
              >
                <SelectValue placeholder="No enrolled asset" />
              </SelectTrigger>
              <SelectContent position="popper" className="max-h-96 p-1">
                {catalog.wallets
                  .filter((w) => w.active)
                  .flatMap((w) =>
                    sendable(w.network_id).map((a) => (
                      <SelectItem
                        key={`${w.chain_wallet_id}|${a.asset_id}`}
                        value={`${w.chain_wallet_id}|${a.asset_id}`}
                        className="py-2"
                      >
                        <span className="flex items-center gap-3">
                          <TokenIcon asset={a} />
                          <span>
                            <span className="block text-base font-medium">{a.symbol}</span>
                            <span className="block text-xs text-muted-foreground">
                              {networkName(w.network_id)} · {assetIdentity(a.asset).standard} · {w.chain_wallet_id}
                            </span>
                          </span>
                        </span>
                      </SelectItem>
                    )),
                  )}
              </SelectContent>
            </Select>
          </div>
          <div className={panel}>
            <span id="local-destination-label" className="text-sm text-muted-foreground">
              To
            </span>
            <Select
              value={destination ? `${destination.destination_id}:${destination.version}` : ""}
              disabled={disabled}
              onValueChange={setDestinationId}
            >
              <SelectTrigger
                id="local-destination"
                aria-labelledby="local-destination-label local-destination"
                className="mt-1 h-auto! w-full rounded-lg border-0 bg-transparent p-0 text-left text-lg leading-snug font-medium whitespace-normal *:data-[slot=select-value]:line-clamp-none"
              >
                <SelectValue placeholder="No allowed address on this network" />
              </SelectTrigger>
              <SelectContent position="popper" className="p-1">
                {destinations.map((d) => (
                  <SelectItem
                    key={`${d.destination_id}:${d.version}`}
                    value={`${d.destination_id}:${d.version}`}
                    className="py-2"
                  >
                    {d.display_name} · v{d.version}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            <code className="mt-1 block font-mono text-xs break-all text-muted-foreground">
              {destination?.address_display}
            </code>
          </div>
          <label className={panel}>
            <span className="text-sm text-muted-foreground">Reference</span>
            <input
              className={cn(fieldClass, "mt-1")}
              value={reference}
              onChange={(e) => setReference(e.target.value)}
              disabled={disabled}
              maxLength={80}
              required
              placeholder="Invoice or reason, used once"
            />
          </label>
          <label className={panel}>
            <span className="text-sm text-muted-foreground">Most you will pay in network fees</span>
            <span className="mt-1 flex items-center gap-3">
              <input
                className={fieldClass}
                inputMode="decimal"
                autoComplete="off"
                placeholder="0"
                aria-describedby="local-fee-help"
                value={fee}
                onChange={(e) => setFee(e.target.value)}
                disabled={disabled}
                maxLength={100}
                required
              />
              <span className="font-medium">{native?.symbol}</span>
            </span>
            <span id="local-fee-help" className="mt-1 block text-xs text-muted-foreground">
              A ceiling, not an estimate, with at most {native?.decimals} decimals. Paid from the {native?.symbol} balance.
            </span>
          </label>
          <Button
            type="submit"
            size="lg"
            className="w-full"
            disabled={disabled || !loaded || storageFailed || !destination}
          >
            Review
            <ArrowRight aria-hidden="true" />
          </Button>
          <details className="px-2 pt-3 text-sm text-muted-foreground">
            <summary className="cursor-pointer hover:text-foreground">What the wallet checks</summary>
            <p className="mt-2">
              The wallet builds the transaction, and a separate Approver checks
              it before it can be submitted. Purpose: settlement ·
              exact-candidate approval · at most one successful payment. Catalog
              policy {catalog.policy.policy_id}, epoch{" "}
              {catalog.policy.policy_epoch}. Policy allowance and evidence
              freshness are evaluated by the backend.
            </p>
            <p className="mt-2 break-all">
              Sending from {wallet?.chain_wallet_id}: {wallet?.address_display}
            </p>
          </details>
        </form>
      ) : (
        <div className="space-y-1">
          <h2 ref={heading} tabIndex={-1} className="pb-3 text-3xl font-medium outline-none">
            Review transfer
          </h2>
          <div className="space-y-6 border p-5">
            {shownAsset && (
              <div className="flex items-center justify-between gap-4">
                <span className="min-w-0">
                  <span className="block text-sm text-muted-foreground">You&apos;re sending</span>
                  <Amount
                    units={shown.intent.operation.asset_transfer.amount_base_units}
                    asset={shownAsset}
                    className="text-3xl font-medium"
                  />
                </span>
                <TokenIcon asset={shownAsset} className="size-11" />
              </div>
            )}
            <ArrowDown className="size-5 text-muted-foreground" aria-hidden="true" />
            <div>
              <p className="text-sm text-muted-foreground">To</p>
              <p className="text-xl font-medium">{destination?.display_name}</p>
              <p className="mt-1 font-mono text-xs break-all">{destination?.address_display}</p>
            </div>
          </div>
          <dl className="space-y-3 bg-muted p-5 text-sm">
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
                <div key={label} className="grid gap-x-4 gap-y-0.5 sm:grid-cols-[11rem_1fr]">
                  <dt className="text-muted-foreground">{label}</dt>
                  <dd className="break-all">{value}</dd>
                </div>
              ))}
          </dl>
          <Button
            size="lg"
            className="w-full"
            disabled={disabled || busy || storageFailed}
            onClick={() => void create()}
          >
            Create transfer
            <ArrowRight aria-hidden="true" />
          </Button>
          <Button variant="outline" className="h-12 w-full" disabled={busy} onClick={() => setReview(null)}>
            Edit before creation
          </Button>
          <p className="px-2 pt-3 text-sm text-muted-foreground">
            Creating a request does not sign, approve or submit the payment.
            Review the backend package independently afterwards.
          </p>
        </div>
      )}
    </div>
  );
}
