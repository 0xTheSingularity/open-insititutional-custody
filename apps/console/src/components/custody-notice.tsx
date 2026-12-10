/**
 * Shared custody labels: which network a screen acts on, and the audit
 * notice every custody flow carries.
 *
 * How to use them: put `<NetworkBadge network={…} />` in every header or
 * card that shows balances, addresses or a transfer, passing the network of
 * the data shown (`catalog.network` from the custody API). Put
 * `<AuditNotice />` once on every screen that proposes, approves or submits
 * a transfer. A `mainnet` badge is deliberately loud; never render one for a
 * testnet or simulator install.
 *
 * Verify: open `/overview` against a testnet stack; the header shows
 * "Testnet" and the footer shows "Not audited; never use with real funds."
 */
import { Alert02Icon } from "@hugeicons/core-free-icons";
import { HugeiconsIcon } from "@hugeicons/react";
import { Badge } from "@/components/ui/badge";
import { cn } from "@/lib/utils";

/** The networks a custody install can run against, plus the hosted sample. */
export type CustodyNetwork = "simulator" | "testnet" | "mainnet" | "sample";

/** Exact text of the audit notice; tests and other surfaces reuse it. */
export const AUDIT_NOTICE = "Not audited; never use with real funds.";

const LABELS: Record<CustodyNetwork, string> = {
  simulator: "Local simulators",
  testnet: "Testnet",
  mainnet: "Mainnet · real funds",
  sample: "Read-only sample",
};

/** Header badge naming the network; `detail` adds chain names, such as
 * "Sepolia · Solana devnet · Bitcoin signet". */
export function NetworkBadge({
  network,
  detail,
  className,
}: {
  network: CustodyNetwork;
  detail?: string;
  className?: string;
}) {
  const mainnet = network === "mainnet";
  return (
    <Badge
      variant={mainnet ? "destructive" : "outline"}
      className={cn("h-6 gap-2 px-3", mainnet && "font-semibold", className)}
      data-network={network}
      title={detail}
    >
      <span
        className={cn(
          "size-1.5 rounded-full",
          mainnet ? "bg-current" : "border border-current",
        )}
        aria-hidden="true"
      />
      {LABELS[network]}
      {detail && (
        <span className="hidden text-muted-foreground 2xl:inline">
          · {detail}
        </span>
      )}
    </Badge>
  );
}

/** One-line audit notice for custody flows and the shell footer. */
export function AuditNotice({ className }: { className?: string }) {
  return (
    <span
      className={cn("inline-flex items-center gap-2 text-warning", className)}
      role="note"
    >
      <HugeiconsIcon icon={Alert02Icon} className="size-4" aria-hidden="true" />
      {AUDIT_NOTICE}
    </span>
  );
}
