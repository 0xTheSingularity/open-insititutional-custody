import { Check, X } from "lucide-react";
import { transferSteps } from "@/lib/journey";
import { cn } from "@/lib/utils";

/** The four steps of a transfer. `at` is the current step (4: all done);
 * `stopped` marks it as ended there. `who` adds who does each step. */
export function TransferSteps({
  at,
  stopped = false,
  who,
}: {
  at: number;
  stopped?: boolean;
  who?: readonly string[];
}) {
  return (
    <ol className="grid grid-cols-2 gap-2 sm:grid-cols-4" aria-label="Transfer steps">
      {transferSteps.map((step, index) => {
        const done = index < at;
        const current = index === at;
        const active = current && !who && !stopped;
        return (
          <li
            key={step}
            aria-current={current && !who ? "step" : undefined}
            className={cn(
              "flex items-start gap-2.5 rounded-2xl bg-muted px-4 py-3",
              active && "bg-deep",
            )}
          >
            <span
              className={cn(
                "flex h-5 w-4 shrink-0 items-center text-sm text-muted-foreground",
                done && "text-brand",
                active && "text-brand",
                current && stopped && "text-destructive",
              )}
            >
              {done ? (
                <Check className="size-4" aria-label="Done" />
              ) : current && stopped ? (
                <X className="size-4" aria-label="Stopped here" />
              ) : (
                index + 1
              )}
            </span>
            <span className="text-sm">
              <span className={cn("block", current || who ? "font-medium" : "text-muted-foreground")}>
                {step}
              </span>
              {who && <span className="block text-xs text-muted-foreground">{who[index]}</span>}
            </span>
          </li>
        );
      })}
    </ol>
  );
}
