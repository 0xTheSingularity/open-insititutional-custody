"use client";

import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { Search } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import {
  Card,
  CardHeader,
  CardTitle,
  CardDescription,
  CardContent,
} from "@/components/ui/card";
import type { SampleTreasury } from "@/lib/sample-treasury";

/** `/search?q=` in the hosted sample: matches the sample's transfers and
 * holdings and links to their sample pages. */
export function SampleSearchView({ treasury }: { treasury: SampleTreasury }) {
  const query = useSearchParams().get("q") ?? "";
  const q = query.trim().toLowerCase();
  const results: { href: string; kind: string; label: string; detail: string }[] = [];
  if (q) {
    for (const t of treasury.transfers)
      if (
        [t.id, t.reference, t.purpose, t.vault, t.destination.name, t.destination.address]
          .some((field) => field.toLowerCase().includes(q))
      )
        results.push({
          href: `/transfers/${encodeURIComponent(t.id)}`,
          kind: "Transfer",
          label: t.reference,
          detail: `${t.purpose} · ${t.destination.name}`,
        });
    for (const h of treasury.holdings)
      if ([h.id, h.vault, h.asset.symbol, h.asset.network].some((field) => field.toLowerCase().includes(q)))
        results.push({
          href: `/vaults/${encodeURIComponent(h.id)}`,
          kind: "Vault",
          label: h.vault,
          detail: `${h.asset.symbol} · ${h.asset.network}`,
        });
  }
  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <Search className="size-4" aria-hidden="true" />
          <h2>{q ? `Results for “${query}”` : "Search the sample"}</h2>
        </CardTitle>
        <CardDescription>
          Sample transfers and vaults only. Search a reference, purpose, vault,
          destination or asset, such as “SOL” or “invoice”.
        </CardDescription>
      </CardHeader>
      <CardContent className="divide-y">
        {q && !results.length && (
          <p className="py-3 text-sm text-muted-foreground">
            Nothing in the sample matches “{query}”.
          </p>
        )}
        {results.map((r) => (
          <Link key={r.href} href={r.href} className="flex flex-wrap items-baseline gap-3 py-3 hover:underline">
            <Badge variant="outline">{r.kind}</Badge>
            <span className="font-medium">{r.label}</span>
            <span className="min-w-0 text-xs break-all text-muted-foreground">{r.detail}</span>
          </Link>
        ))}
      </CardContent>
    </Card>
  );
}
