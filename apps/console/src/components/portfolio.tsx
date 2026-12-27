import type { ReactNode } from "react";
import Link from "next/link";
import { ArrowDown, ArrowUpRight, ClipboardCheck, ContactRound, type LucideIcon } from "lucide-react";
import { Amount } from "@/components/amount";
import { TokenIcon } from "@/components/network-mark";
import { indexFreshness, type PanelData } from "@/components/operations-panels";
import { waitingFor } from "@/components/transfer-ledger";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { balanceFor, type CustodyIntentRecord, type LocalStatus } from "@/lib/custody-model";
import { publicNetworks } from "@/lib/networks";
import { cn } from "@/lib/utils";

function Tile({ href, icon: Icon, label, count }: { href: string; icon: LucideIcon; label: string; count?: number }) {
  return (
    <Link
      href={href}
      className="flex h-24 flex-col justify-between bg-deep p-4 font-medium transition-[filter] hover:brightness-95 dark:hover:brightness-125"
    >
      <span className="flex items-center justify-between">
        <Icon className="size-5 text-brand" strokeWidth={2.5} aria-hidden="true" />
        {!!count && (
          <span className="grid h-6 min-w-6 place-items-center bg-primary px-1.5 text-xs text-primary-foreground">
            {count}
          </span>
        )}
      </span>
      {label}
    </Link>
  );
}

/** The home screen: the main balance, what to do, and every coin held. */
export function Portfolio({
  panel,
  status,
  open,
  waiting,
  evidence,
}: {
  panel: PanelData;
  status: LocalStatus;
  /** Transfers that are not finished, newest first. */
  open: CustodyIntentRecord[];
  /** How many of them still need an approval. */
  waiting: number;
  evidence: ReactNode;
}) {
  const { catalog, operations, now } = panel;
  const holdings = catalog.wallets.flatMap((wallet) =>
    catalog.assets
      .filter((asset) => asset.network_id === wallet.network_id)
      .map((asset) => ({
        wallet,
        asset,
        row: balanceFor(status, wallet, asset.asset_id),
        network: publicNetworks[wallet.network_id]?.name ?? wallet.network_id,
        fresh: indexFreshness(panel, wallet.chain_profile_id),
      })),
  );
  // No price feed, so there is no total: lead with the coin this wallet is for.
  const main = holdings.find((h) => h.network === "Singularity") ?? holdings[0];
  holdings.sort((a, b) => Number(b === main) - Number(a === main));
  return (
    <div className="grid grid-cols-[minmax(0,1fr)] gap-x-16 gap-y-10 lg:grid-cols-[minmax(0,1fr)_22.5rem] lg:grid-rows-[auto_1fr] lg:gap-y-14">
      <section className="min-w-0" aria-label="Main balance">
        {main && (
          <>
            <p className="flex items-center gap-2 text-muted-foreground">
              <TokenIcon asset={main.asset} className="size-6" />
              {main.network} available
            </p>
            <p className="mt-2">
              {main.row?.holdings ? (
                <Amount
                  units={main.row.holdings.available}
                  asset={main.asset}
                  className="text-5xl leading-none tracking-[-0.03em] sm:text-6xl [&>span]:text-3xl"
                />
              ) : (
                <span className="text-5xl text-muted-foreground">Not read yet</span>
              )}
            </p>
          </>
        )}
        <div className="ridge mt-8 border-b" aria-hidden="true" />
      </section>
      <section className="order-last min-w-0 lg:order-none lg:col-start-1">
        <h2 className="mb-4 text-2xl font-medium">Tokens</h2>
        <Table aria-label="Tokens">
          <TableHeader>
            <TableRow>
              <TableHead>Token</TableHead>
              <TableHead className="text-right">Available</TableHead>
              <TableHead className="text-right">Settled</TableHead>
              <TableHead className="text-right">Reserved</TableHead>
              <TableHead className="text-right">Incoming</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {holdings.map(({ wallet, asset, row, network, fresh }) => (
              <TableRow key={`${wallet.chain_wallet_id}:${asset.asset_id}`}>
                <TableCell className="min-w-44">
                  <span className="flex items-center gap-3">
                    <TokenIcon asset={asset} />
                    <span>
                      <span className="block text-base font-medium">{asset.symbol}</span>
                      <span className={cn("block text-xs", fresh?.stale ? "text-warning" : "text-muted-foreground")}>
                        {network}
                        {!wallet.active && " · inactive"}
                        {asset.behavior === "nonstandard" && " · watch only"}
                        {fresh?.stale && ` · last read ${fresh.age_seconds}s ago`}
                        {!fresh && " · not read yet"}
                      </span>
                    </span>
                  </span>
                  {(row?.holdings_error || row?.error) && (
                    <span className="mt-1 block max-w-64 text-xs whitespace-normal text-destructive">
                      {row.holdings_error ?? `Chain scan failed: ${row.error}`}
                    </span>
                  )}
                </TableCell>
                {(["available", "settled", "reserved", "pending_inbound"] as const).map((key) => (
                  <TableCell key={key} className="text-right">
                    {row?.holdings ? (
                      <Amount
                        units={row.holdings[key]}
                        asset={asset}
                        className={cn(
                          "[&>span]:hidden",
                          key === "available" ? "text-base font-medium" : "text-muted-foreground",
                        )}
                      />
                    ) : (
                      "—"
                    )}
                  </TableCell>
                ))}
              </TableRow>
            ))}
          </TableBody>
        </Table>
        {evidence}
      </section>
      <aside className="space-y-10 lg:col-start-2 lg:row-span-2 lg:row-start-1">
        <nav aria-label="Actions" className="grid grid-cols-2 gap-3">
          <Tile href="/transfers/new" icon={ArrowUpRight} label="Send" />
          <Tile href="/funding" icon={ArrowDown} label="Receive" />
          <Tile href="/approvals" icon={ClipboardCheck} label="Approve" count={waiting} />
          <Tile href="/destinations" icon={ContactRound} label="Addresses" />
        </nav>
        <section>
          <div className="flex items-baseline justify-between">
            <h2 className="text-lg font-medium">In progress</h2>
            <Link href="/transfers" className="text-sm text-muted-foreground hover:text-foreground">
              See all
            </Link>
          </div>
          {open.length ? (
            <ul className="-mx-3 mt-2">
              {open.slice(0, 5).map((item) => (
                <li key={item.intent.intent_id}>
                  <Link
                    href={`/transfers/${encodeURIComponent(item.intent.intent_id)}`}
                    className="flex items-center gap-3 rounded-2xl px-3 py-3 transition-colors hover:bg-muted"
                  >
                    <TokenIcon asset={item.built.package.asset} />
                    <span className="min-w-0 flex-1">
                      <span className="block font-medium">
                        <Amount
                          units={item.intent.operation.asset_transfer.amount_base_units}
                          asset={item.built.package.asset}
                          className="text-base [&>span]:text-base [&>span]:text-current"
                        />
                      </span>
                      <span className="block text-sm text-muted-foreground">
                        {waitingFor(item, operations, now)} · {item.intent.external_reference}
                      </span>
                    </span>
                  </Link>
                </li>
              ))}
            </ul>
          ) : (
            <p className="mt-3 text-muted-foreground">Nothing is waiting.</p>
          )}
        </section>
      </aside>
    </div>
  );
}
