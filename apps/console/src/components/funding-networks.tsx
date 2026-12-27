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
import { NetworkMark, TokenIcon } from "@/components/network-mark";
import { QrImage } from "@/components/operations-panels";
import { ExternalLink } from "@/components/wallet-holdings";
import { custodyRequest } from "@/lib/custody-client";
import {
  balanceFor,
  catalogNetwork,
  readStatus,
  type LocalAsset,
  type LocalCatalog,
  type LocalStatus,
  type LocalWallet,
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
  // Singularity first: it is the network this wallet mainly runs on.
  const [chosen, setChosen] = useState(
    () => (catalog.wallets.find((w) => publicNetworks[w.network_id]?.name === "Singularity") ?? catalog.wallets[0])?.chain_wallet_id,
  );
  const wallet = catalog.wallets.find((w) => w.chain_wallet_id === chosen);
  const network = wallet && publicNetworks[wallet.network_id];
  const address = wallet ? fundingAddress(wallet) : null;
  const assets = catalog.assets.filter((a) => a.network_id === wallet?.network_id);
  const explorer = wallet && address ? explorerAddressUrl(wallet.network_id, address) : null;
  const arrived = (w: LocalWallet, asset: LocalAsset) => {
    const before = balanceFor(first.current, w, asset.asset_id)?.holdings?.settled;
    const after = balanceFor(status, w, asset.asset_id)?.holdings?.settled;
    return before !== undefined && after !== undefined && BigInt(after) > BigInt(before);
  };
  return (
    <div className="mx-auto w-full max-w-[30rem] space-y-4">
      <h2 className="text-3xl font-medium">Receive</h2>
      {simulator && (
        <p className="text-sm text-muted-foreground">
          This install runs local simulators. Their wallets are funded at
          bootstrap and need no faucet.
        </p>
      )}
      <div role="group" aria-label="Choose a network" className="flex flex-wrap gap-2">
        {catalog.wallets.map((w) => (
          <button
            key={w.chain_wallet_id}
            type="button"
            title={w.chain_wallet_id}
            aria-pressed={w === wallet}
            onClick={() => setChosen(w.chain_wallet_id)}
            className="flex h-11 cursor-pointer items-center gap-2 border pr-4 pl-1.5 text-sm font-medium transition-colors hover:bg-muted aria-pressed:border-transparent aria-pressed:bg-secondary"
          >
            <NetworkMark networkId={w.network_id} className="size-8" />
            {publicNetworks[w.network_id]?.name ?? w.network_id}
            {catalog.assets.some((a) => a.network_id === w.network_id && arrived(w, a)) && (
              <span className="text-success">Received</span>
            )}
          </button>
        ))}
      </div>
      {wallet && (
        <section className="space-y-1">
          <div className="space-y-5 border p-6 text-center">
            <p className="text-muted-foreground">
              Send {assets.map((a) => a.symbol).join(" or ")} on {network?.name ?? wallet.network_id} to
            </p>
            {address && (
              <div className="flex justify-center">
                <QrImage value={address} size={224} />
              </div>
            )}
            <code className="mx-auto block max-w-[26ch] text-lg leading-snug font-medium break-all">
              {address ?? "This wallet's descriptor has no single receive address."}
            </code>
            <p className="text-sm text-muted-foreground">{wallet.chain_wallet_id}</p>
          </div>
          <dl className="space-y-3 bg-muted p-5">
            {assets.map((asset) => {
              const row = balanceFor(status, wallet, asset.asset_id);
              return (
                <div key={asset.asset_id} className="flex flex-wrap items-center justify-between gap-x-6 gap-y-1">
                  <dt className="flex items-center gap-3">
                    <TokenIcon asset={asset} className="size-7" />
                    {asset.symbol} settled
                  </dt>
                  <dd className="text-right">
                    <span className="flex flex-wrap items-center justify-end gap-3 font-medium">
                      {arrived(wallet, asset) && (
                        <Badge variant="outline" className="border-success-border text-success">
                          Received
                        </Badge>
                      )}
                      {row?.holdings ? <Amount units={row.holdings.settled} asset={asset} className="[&>span]:hidden" /> : "—"}
                    </span>
                    {row?.caught_up === false && (
                      <span className="block text-xs text-muted-foreground">Scanning the chain…</span>
                    )}
                    {row?.error && <span className="block text-xs text-destructive">{row.error}</span>}
                    {row?.holdings_error && (
                      <span className="block text-xs text-destructive">{row.holdings_error}</span>
                    )}
                  </dd>
                </div>
              );
            })}
          </dl>
          {address && (
            <Button size="lg" className="w-full" onClick={() => void navigator.clipboard?.writeText(address)}>
              <Copy aria-hidden="true" />
              Copy address
            </Button>
          )}
          <div className="flex flex-wrap justify-center gap-x-5 gap-y-2 pt-3 text-sm">
            {network?.faucets.map((f) => (
              <ExternalLink key={f.url} href={f.url}>
                {f.label}
              </ExternalLink>
            ))}
            {explorer && <ExternalLink href={explorer}>Explorer</ExternalLink>}
          </div>
        </section>
      )}
      <p className="text-center text-sm text-muted-foreground">
        Checked {age}s ago. Refreshes every {POLL_SECONDS}s while this page is open.
        {error && <span className="block text-destructive">{error}</span>}
      </p>
      <div className="flex flex-wrap items-center justify-center gap-4">
        {mayPropose ? (
          funded ? (
            <Button asChild variant="outline">
              <Link href="/transfers/new">
                Send a transfer
                <ArrowRight aria-hidden="true" />
              </Link>
            </Button>
          ) : (
            <Button disabled aria-describedby="funding-next">
              Send a transfer
              <ArrowRight aria-hidden="true" />
            </Button>
          )
        ) : (
          <p className="text-sm text-muted-foreground">
            Proposing a transfer needs the Proposer role.
          </p>
        )}
        {mayPropose && !funded && (
          <p id="funding-next" className="text-sm text-muted-foreground">
            Add funds to any address above first.
          </p>
        )}
      </div>
    </div>
  );
}

const rpcVariables: Record<string, string> = {
  "evm-11155111": "OIC_SEPOLIA_RPC_URL",
  "solana-EtWTRABZ": "OIC_SOLANA_DEVNET_RPC_URL",
  "solana-48e8a6FH": "OIC_SINGULARITY_RPC_URL",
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
              className="relative h-6 w-11 cursor-not-allowed bg-muted opacity-70"
            >
              <span className="absolute top-1 left-1 size-4 bg-muted-foreground" />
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
