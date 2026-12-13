"use client";

import { useEffect, useRef, useState } from "react";
import Link from "next/link";
import { ArrowRight, Copy, LockKeyhole } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Amount } from "@/components/amount";
import { QrImage } from "@/components/operations-panels";
import { ExternalLink } from "@/components/wallet-holdings";
import { custodyRequest } from "@/lib/custody-client";
import {
  balanceFor,
  catalogNetwork,
  readStatus,
  type LocalCatalog,
  type LocalStatus,
} from "@/lib/custody-model";
import {
  explorerAddressUrl,
  fundingAddress,
  publicNetworks,
} from "@/lib/networks";

/** Seconds between balance checks. The stack scans chains every 15 s in
 * the background and answers status without calling RPC, so this is cheap. */
const POLL_SECONDS = 5;

/** Re-read `/status` every few seconds while the page is open. */
function usePolledStatus(initial: LocalStatus) {
  const [status, setStatus] = useState(initial);
  const [error, setError] = useState("");
  const [checkedAt, setCheckedAt] = useState(() => Date.now());
  useEffect(() => {
    let live = true;
    const timer = setInterval(() => {
      custodyRequest("status")
        .then((value) => {
          if (!live) return;
          setStatus(readStatus(value));
          setCheckedAt(Date.now());
          setError("");
        })
        .catch((e) => live && setError(e instanceof Error ? e.message : "Balance check failed."));
    }, POLL_SECONDS * 1000);
    return () => {
      live = false;
      clearInterval(timer);
    };
  }, []);
  return { status, error, checkedAt };
}

/** Seconds since `at` (milliseconds), re-rendered every second. */
function useAge(at: number) {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(timer);
  }, []);
  return Math.max(0, Math.round((now - at) / 1000));
}

/**
 * `/funding`: where to send test funds for each wallet, with a QR code,
 * faucet links and balances that update on their own. When money arrives,
 * the page says so and points to the transfer composer.
 */
export function FundingView({
  catalog,
  status: initial,
  mayPropose,
}: {
  catalog: LocalCatalog;
  status: LocalStatus;
  mayPropose: boolean;
}) {
  const { status, error, checkedAt } = usePolledStatus(initial);
  const age = useAge(checkedAt);
  const first = useRef(initial);
  const simulator = catalogNetwork(catalog) === "simulator";
  const funded = status.balances.some((b) => b.holdings && BigInt(b.holdings.settled) > 0n);
  return (
    <div className="space-y-6">
      <p className="flex flex-wrap items-center gap-x-3 gap-y-1 text-sm text-muted-foreground" aria-live="polite">
        <span>
          Balances checked {age}s ago. They refresh every {POLL_SECONDS}s while this page is open.
        </span>
        {error && <span className="text-destructive">{error}</span>}
      </p>
      {simulator && (
        <p className="text-sm text-muted-foreground">
          This install runs local simulators. Their wallets are funded at
          bootstrap and need no faucet.
        </p>
      )}
      {catalog.wallets.map((wallet) => {
        const network = publicNetworks[wallet.network_id];
        const address = fundingAddress(wallet);
        const assets = catalog.assets.filter((a) => a.network_id === wallet.network_id);
        const explorer = address ? explorerAddressUrl(wallet.network_id, address) : null;
        return (
          <Card key={wallet.chain_wallet_id}>
            <CardHeader>
              <CardTitle>
                <h2>{network?.name ?? wallet.network_id}</h2>
              </CardTitle>
              <CardDescription>
                Accepts {assets.map((a) => a.symbol).join(" and ")} · {wallet.chain_wallet_id}
              </CardDescription>
            </CardHeader>
            <CardContent className="flex flex-wrap items-start gap-6">
              {address && <QrImage value={address} />}
              <div className="min-w-0 flex-1 space-y-4">
                <div className="space-y-2">
                  <p className="text-xs text-muted-foreground">Deposit address</p>
                  <code className="block font-mono text-sm break-all">
                    {address ?? "This wallet's descriptor has no single receive address."}
                  </code>
                  <div className="flex flex-wrap items-center gap-x-4 gap-y-2 text-sm">
                    {address && (
                      <Button
                        variant="outline"
                        size="sm"
                        className="h-9 gap-2"
                        onClick={() => void navigator.clipboard?.writeText(address)}
                      >
                        <Copy aria-hidden="true" />
                        Copy address
                      </Button>
                    )}
                    {network?.faucets.map((f) => (
                      <ExternalLink key={f.url} href={f.url}>
                        {f.label}
                      </ExternalLink>
                    ))}
                    {explorer && <ExternalLink href={explorer}>Explorer</ExternalLink>}
                  </div>
                </div>
                <dl className="grid gap-4 sm:grid-cols-2">
                  {assets.map((asset) => {
                    const row = balanceFor(status, wallet, asset.asset_id);
                    const before = balanceFor(first.current, wallet, asset.asset_id)?.holdings?.settled;
                    const arrived =
                      row?.holdings && before !== undefined && BigInt(row.holdings.settled) > BigInt(before);
                    return (
                      <div key={asset.asset_id} className="min-w-0">
                        <dt className="text-xs text-muted-foreground">{asset.symbol} settled</dt>
                        <dd className="mt-1 flex flex-wrap items-center gap-2">
                          {row?.holdings ? <Amount units={row.holdings.settled} asset={asset} /> : "—"}
                          {arrived && (
                            <Badge variant="outline" className="border-success-border text-success">
                              Received
                            </Badge>
                          )}
                        </dd>
                        {row?.caught_up === false && (
                          <p className="mt-1 text-xs text-muted-foreground">Scanning the chain…</p>
                        )}
                        {row?.error && <p className="mt-1 text-xs text-destructive">{row.error}</p>}
                        {row?.holdings_error && (
                          <p className="mt-1 text-xs text-destructive">{row.holdings_error}</p>
                        )}
                      </div>
                    );
                  })}
                </dl>
              </div>
            </CardContent>
          </Card>
        );
      })}
      <div className="flex flex-wrap items-center gap-4">
        {mayPropose ? (
          funded ? (
            <Button asChild>
              <Link href="/transfers/new">
                Propose a test transfer
                <ArrowRight aria-hidden="true" />
              </Link>
            </Button>
          ) : (
            <Button disabled aria-describedby="funding-next">
              Propose a test transfer
              <ArrowRight aria-hidden="true" />
            </Button>
          )
        ) : (
          <p className="text-sm text-muted-foreground">
            Proposing a transfer needs the treasury operator role.
          </p>
        )}
        {mayPropose && !funded && (
          <p id="funding-next" className="text-sm text-muted-foreground">
            Send test funds to any address above first.
          </p>
        )}
      </div>
    </div>
  );
}

const rpcVariables: Record<string, string> = {
  "evm-11155111": "OIC_SEPOLIA_RPC_URL",
  "solana-EtWTRABZ": "OIC_SOLANA_DEVNET_RPC_URL",
  "bitcoin-signet": "OIC_BITCOIN_SIGNET_ESPLORA_URL",
  "xrpl-testnet": "OIC_XRPL_TESTNET_RPC_URL",
};

/**
 * `/setup/networks`: each network the install reads, whether its scan is
 * caught up, the last signed checkpoint, and the locked mainnet switch.
 * Networks are chosen when the stack is bootstrapped, so this page reports
 * and explains; it does not change them.
 */
export function NetworksView({
  catalog,
  status: initial,
}: {
  catalog: LocalCatalog;
  status: LocalStatus;
}) {
  const { status, checkedAt } = usePolledStatus(initial);
  const age = useAge(checkedAt);
  const kind = catalogNetwork(catalog);
  return (
    <div className="space-y-6">
      <p className="text-sm text-muted-foreground">
        {kind === "simulator"
          ? "This install runs local simulators. Bootstrap with --network testnet to use Sepolia, Solana devnet, Bitcoin signet and the XRPL testnet."
          : `Chosen at bootstrap. Checked ${age}s ago.`}
      </p>
      <div className="grid gap-4 lg:grid-cols-3">
        {catalog.profiles.map((profile) => {
          const network = publicNetworks[profile.network_id];
          const rows = status.balances.filter(
            (b) => (b.network_id ?? catalog.wallets.find((w) => w.chain_wallet_id === b.holdings?.chain_wallet_id)?.network_id) === profile.network_id,
          );
          const row = rows[0];
          const failure = rows.find((r) => r.error)?.error;
          const checkpoint = status.checkpoints
            .filter((c) => c.body.chain_profile_id === profile.chain_profile_id)
            .at(-1);
          return (
            <Card key={profile.chain_profile_id} className="min-w-0">
              <CardHeader>
                <CardTitle className="flex flex-wrap items-center justify-between gap-2">
                  <h2>{network?.name ?? profile.display_name}</h2>
                  <Badge
                    variant="outline"
                    className={failure ? "text-destructive" : row?.caught_up === false ? "" : "border-success-border text-success"}
                  >
                    {failure ? "Unreachable" : row?.caught_up === false ? "Catching up" : "Connected"}
                  </Badge>
                </CardTitle>
                <CardDescription>{profile.network_id}</CardDescription>
              </CardHeader>
              <CardContent>
                <dl className="space-y-3 text-sm">
                  <div>
                    <dt className="text-muted-foreground">Latest block read</dt>
                    <dd className="font-mono">{row ? row.head.height.toLocaleString() : "—"}</dd>
                  </div>
                  <div>
                    <dt className="text-muted-foreground">Last signed checkpoint</dt>
                    <dd>
                      {checkpoint
                        ? `${checkpoint.body.checkpoint_id} at height ${checkpoint.body.state.height.toLocaleString()}`
                        : "None yet"}
                    </dd>
                  </div>
                  {rpcVariables[profile.network_id] && (
                    <div>
                      <dt className="text-muted-foreground">Endpoint setting</dt>
                      <dd className="font-mono text-xs">{rpcVariables[profile.network_id]}</dd>
                    </div>
                  )}
                  {failure && <p className="text-destructive">{failure}</p>}
                </dl>
              </CardContent>
            </Card>
          );
        })}
      </div>
      <Card>
        <CardHeader>
          <CardTitle className="flex flex-wrap items-center justify-between gap-3">
            <h2>Mainnet</h2>
            {kind === "mainnet" ? (
              <Badge variant="destructive">On · real funds</Badge>
            ) : (
              <Badge variant="outline" className="gap-1.5">
                <LockKeyhole className="size-3.5" aria-hidden="true" />
                Locked
              </Badge>
            )}
          </CardTitle>
          <CardDescription>Ethereum, Solana and Bitcoin with real funds.</CardDescription>
        </CardHeader>
        <CardContent className="space-y-4 text-sm">
          <label className="flex items-center gap-3 text-muted-foreground">
            <button
              type="button"
              role="switch"
              aria-checked={kind === "mainnet"}
              aria-describedby="mainnet-lock"
              disabled
              className="relative h-6 w-11 cursor-not-allowed rounded-full bg-muted opacity-70"
            >
              <span className="absolute top-1 left-1 size-4 rounded-full bg-muted-foreground" />
            </button>
            Use mainnet
          </label>
          <p id="mainnet-lock" className="max-w-2xl text-muted-foreground">
            No console setting can turn this on. The stack refuses mainnet
            until <code className="font-mono text-xs">services/local-stack/config/mainnet-gate.json</code>{" "}
            records a specialist reviewer, a review date and the reviewed
            commit, in a reviewed change. OIC is not audited.
          </p>
        </CardContent>
      </Card>
    </div>
  );
}
