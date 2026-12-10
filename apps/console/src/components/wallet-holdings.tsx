"use client";

import { ArrowUpRight, Copy } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { Amount } from "@/components/amount";
import {
  FreshnessBadge,
  indexFreshness,
  type PanelData,
} from "@/components/operations-panels";
import {
  balanceFor,
  type LocalStatus,
  type LocalWallet,
} from "@/lib/custody-model";
import {
  assetIdentity,
  explorerAddressUrl,
  explorerAssetUrl,
  fundingAddress,
  publicNetworks,
} from "@/lib/networks";

const columns = ["settled", "reserved", "available", "pending_inbound"] as const;
const columnLabels = {
  settled: "Settled",
  reserved: "Reserved",
  available: "Available",
  pending_inbound: "Incoming",
};

/** An external link that says where it goes; opens in a new tab. */
export function ExternalLink({ href, children }: { href: string; children: React.ReactNode }) {
  return (
    <a
      href={href}
      target="_blank"
      rel="noreferrer noopener"
      className="inline-flex items-center gap-1 underline-offset-4 hover:underline"
    >
      {children}
      <ArrowUpRight className="size-3.5" aria-hidden="true" />
    </a>
  );
}

/**
 * One card per wallet: its network, the address to fund, index freshness,
 * and one row per enrolled asset (native coin and tokens). Errors from the
 * chain scan and from the reconciler are shown on the row they affect.
 */
export function WalletHoldings({
  panel,
  status,
  wallets,
}: {
  panel: PanelData;
  status: LocalStatus;
  wallets: LocalWallet[];
}) {
  const { catalog } = panel;
  return (
    <div className="space-y-4" aria-label="Holdings by wallet">
      {wallets.map((wallet) => {
        const network = publicNetworks[wallet.network_id];
        const profile = catalog.profiles.find(
          (p) => p.chain_profile_id === wallet.chain_profile_id,
        );
        const address = fundingAddress(wallet);
        const explorer = address ? explorerAddressUrl(wallet.network_id, address) : null;
        const fresh = indexFreshness(panel, wallet.chain_profile_id);
        const assets = catalog.assets.filter((a) => a.network_id === wallet.network_id);
        const rows = assets.map((asset) => ({ asset, row: balanceFor(status, wallet, asset.asset_id) }));
        const scanError = rows.find((r) => r.row?.error)?.row?.error;
        return (
          <Card key={wallet.chain_wallet_id} className="min-w-0">
            <CardHeader>
              <CardTitle className="flex flex-wrap items-center justify-between gap-3">
                <h3>{network?.name ?? profile?.display_name ?? wallet.network_id}</h3>
                {fresh ? (
                  <FreshnessBadge
                    stale={fresh.stale}
                    age={fresh.age_seconds}
                    threshold={fresh.threshold_seconds}
                  />
                ) : (
                  <Badge variant="outline">Not observed yet</Badge>
                )}
              </CardTitle>
              <CardDescription>
                {catalog.vaults.find((v) => v.vault_id === wallet.vault_id)?.display_name}
                {" · "}
                {wallet.chain_wallet_id}
                {!wallet.active && " · inactive"}
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-5">
              <div className="flex flex-wrap items-center gap-x-4 gap-y-2 text-sm">
                <code className="min-w-0 font-mono text-xs break-all">
                  {address ?? wallet.address_display}
                </code>
                {address && (
                  <Button
                    variant="ghost"
                    size="sm"
                    className="h-8 gap-2"
                    onClick={() => void navigator.clipboard?.writeText(address)}
                  >
                    <Copy aria-hidden="true" />
                    Copy
                  </Button>
                )}
                {explorer && <ExternalLink href={explorer}>Explorer</ExternalLink>}
              </div>
              {scanError && (
                <p className="text-sm text-destructive">Chain scan failed: {scanError}</p>
              )}
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Asset</TableHead>
                    {columns.map((key) => (
                      <TableHead key={key} className="text-right">
                        {columnLabels[key]}
                        {key === "available" && fresh?.stale ? " (last known)" : ""}
                      </TableHead>
                    ))}
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {rows.map(({ asset, row }) => {
                    const token = assetIdentity(asset.asset);
                    const tokenUrl = explorerAssetUrl(asset.network_id, asset.asset);
                    return (
                      <TableRow key={asset.asset_id}>
                        <TableCell className="align-top">
                          <span className="font-medium">{asset.symbol}</span>
                          {token && (
                            <span className="block max-w-56 truncate text-xs text-muted-foreground" title={token}>
                              {tokenUrl ? <ExternalLink href={tokenUrl}>{"erc20" in Object(asset.asset) ? "ERC-20" : "SPL token"}</ExternalLink> : token}
                            </span>
                          )}
                          {asset.behavior === "nonstandard" && (
                            <span className="block text-xs text-muted-foreground">Watch only</span>
                          )}
                          {row?.holdings_error && (
                            <span className="block text-xs text-destructive">{row.holdings_error}</span>
                          )}
                        </TableCell>
                        {columns.map((key) => (
                          <TableCell key={key} className="text-right align-top">
                            {row?.holdings ? (
                              <Amount units={row.holdings[key]} asset={asset} />
                            ) : (
                              <span className="text-muted-foreground">—</span>
                            )}
                          </TableCell>
                        ))}
                      </TableRow>
                    );
                  })}
                </TableBody>
              </Table>
            </CardContent>
          </Card>
        );
      })}
    </div>
  );
}
