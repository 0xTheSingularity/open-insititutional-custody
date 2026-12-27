import { Bitcoin, Box, X } from "lucide-react";
import type { LocalAsset } from "@/lib/custody-model";
import { publicNetworks } from "@/lib/networks";
import { cn } from "@/lib/utils";

const isSingularity = (networkId: string) => publicNetworks[networkId]?.name === "Singularity";

/** The network's logo. Decorative: its name is always printed beside it. */
export function NetworkMark({ networkId, className }: { networkId: string; className?: string }) {
  const size = cn("size-9 shrink-0 rounded-full", className);
  if (isSingularity(networkId))
    return (
      <span aria-hidden="true" className={cn("grid place-items-center bg-primary text-primary-foreground", size)}>
        <span className="console-mark size-3/5!" />
      </span>
    );
  const logo = networkId.startsWith("evm") ? "ethereum" : networkId.startsWith("solana") ? "solana" : null;
  // eslint-disable-next-line @next/next/no-img-element
  if (logo) return <img src={`/chains/${logo}.svg`} alt="" className={size} />;
  const bitcoin = networkId.startsWith("bitcoin");
  const Icon = bitcoin ? Bitcoin : networkId.startsWith("xrpl") ? X : Box;
  return (
    <span
      aria-hidden="true"
      className={cn("grid place-items-center", bitcoin ? "bg-[#f7931a] text-white" : "bg-foreground text-background", size)}
    >
      <Icon className="size-3/5" />
    </span>
  );
}

/** A coin's logo. A token also carries the mark of the network it is on. */
export function TokenIcon({ asset, className }: { asset: LocalAsset; className?: string }) {
  const size = cn("size-9", className);
  if (asset.asset === "native") return <NetworkMark networkId={asset.network_id} className={size} />;
  const known = ["USDC", "USDT"].includes(asset.symbol);
  return (
    <span aria-hidden="true" className={cn("relative inline-block shrink-0", size)}>
      {known ? (
        // eslint-disable-next-line @next/next/no-img-element
        <img src={`/chains/${asset.symbol.toLowerCase()}.svg`} alt="" className="size-full rounded-full" />
      ) : (
        <span className="grid size-full place-items-center rounded-full bg-secondary text-[10px] font-medium">
          {asset.symbol.slice(0, 3)}
        </span>
      )}
      <NetworkMark
        networkId={asset.network_id}
        className="absolute -right-1 -bottom-1 size-1/2 ring-2 ring-background"
      />
    </span>
  );
}
