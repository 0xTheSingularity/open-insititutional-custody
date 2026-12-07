import type { SampleAsset } from "@/lib/sample-treasury";

/** Render a base-unit string as a decimal amount with its symbol, without
 * converting through `Number`; the title shows the raw base units. */
export function Amount({
  units,
  asset,
}: {
  units: string;
  asset: Pick<SampleAsset, "decimals" | "symbol">;
}) {
  // Base units never pass through Number, including values beyond 2^53.
  const digits = BigInt(units)
    .toString()
    .padStart(asset.decimals + 1, "0");
  const integer = asset.decimals ? digits.slice(0, -asset.decimals) : digits;
  const whole = integer.replace(/\B(?=(\d{3})+(?!\d))/g, ",");
  const fraction = asset.decimals
    ? digits.slice(-asset.decimals).replace(/0+$/, "")
    : "";
  return (
    <span
      className="font-mono text-sm break-all tabular-nums"
      title={`${units} base units`}
    >
      {whole}
      {fraction ? `.${fraction}` : ""}{" "}
      <span className="text-xs text-muted-foreground">{asset.symbol}</span>
    </span>
  );
}
