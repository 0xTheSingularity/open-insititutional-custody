import Link from "next/link";
import { ArrowUpRight } from "lucide-react";
import { Amount } from "@/components/amount";
import { TokenIcon } from "@/components/network-mark";
import { Button } from "@/components/ui/button";
import {
  Table,
  TableBody,
  TableCaption,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import {
  awaitingDispatch,
  cancelledUnsigned,
  lifecycleDisplay,
  liveApprovals,
  requiredApprovals,
  sendsItself,
  type CustodyIntentRecord,
  type CustodyOperation,
} from "@/lib/custody-model";
import { transferProgress, transferSteps } from "@/lib/journey";
import { cn } from "@/lib/utils";

type Operations = Record<string, CustodyOperation>;

const finished = ["FINALIZED_SUCCESS", "FINALIZED_FAILURE", "ABORTED_BEFORE_ISSUANCE"];

/** A transfer nobody has to act on or watch any more. */
export function isFinished(item: CustodyIntentRecord, operations: Operations) {
  return cancelledUnsigned(item) || finished.includes(operations[item.intent.intent_id].lifecycle);
}

function progressOf(item: CustodyIntentRecord, operations: Operations, now: number) {
  const { lifecycle } = operations[item.intent.intent_id];
  return transferProgress({
    lifecycle,
    cancelled: cancelledUnsigned(item),
    canDispatch: awaitingDispatch(item, lifecycle),
    approvals: liveApprovals(item, now),
    required: requiredApprovals(item),
    sendsItself: sendsItself(item),
  });
}

/** What the transfer waits for, in a few words. */
export function waitingFor(item: CustodyIntentRecord, operations: Operations, now: number) {
  const { lifecycle } = operations[item.intent.intent_id];
  const required = requiredApprovals(item);
  if (awaitingDispatch(item, lifecycle) && required !== null) {
    const missing = required - liveApprovals(item, now);
    return missing > 0 ? `Needs ${missing} approval${missing === 1 ? "" : "s"}` : "Ready to submit";
  }
  return lifecycleDisplay[lifecycle].label;
}

const tones = {
  success: "text-success",
  attention: "text-warning",
  danger: "text-destructive",
  neutral: "text-muted-foreground",
} as const;

/** Four ticks, one per step; the words beside it say the same. */
function Meter({ at, stopped }: { at: number; stopped: boolean }) {
  return (
    <span aria-hidden="true" className="flex gap-1">
      {transferSteps.map((step, i) => (
        <span
          key={step}
          className={cn(
            "h-1 w-6 bg-border",
            i < at && "bg-brand",
            i === at && (stopped ? "bg-destructive" : "bg-warning"),
          )}
        />
      ))}
    </span>
  );
}

const amountOf = (item: CustodyIntentRecord, className?: string) => (
  <Amount
    units={item.intent.operation.asset_transfer.amount_base_units}
    asset={item.built.package.asset}
    className={className}
  />
);
const hrefOf = (item: CustodyIntentRecord) => `/transfers/${encodeURIComponent(item.intent.intent_id)}`;

/** Every transfer, open ones first. */
export function TransferLedger({
  records,
  operations,
  now,
}: {
  records: CustodyIntentRecord[];
  operations: Operations;
  now: number;
}) {
  const groups = [
    ["Open", records.filter((r) => !isFinished(r, operations))],
    ["Finished", records.filter((r) => isFinished(r, operations))],
  ] as const;
  return (
    <Table aria-label="Transfers">
      <TableHeader>
        <TableRow>
          <TableHead>Amount</TableHead>
          <TableHead>Transfer</TableHead>
          <TableHead>Status</TableHead>
          <TableHead>Approvals</TableHead>
          <TableHead>Dispatch</TableHead>
        </TableRow>
      </TableHeader>
      {groups.map(([label, items]) =>
        items.length ? (
          <TableBody key={label} className="border-0">
            <TableRow className="border-0">
              <th scope="rowgroup" colSpan={5} className="px-3 pt-8 pb-2 text-left text-lg font-medium">
                {label} <span className="ml-1 font-mono text-sm text-muted-foreground">{items.length}</span>
              </th>
            </TableRow>
            {items.map((item) => {
              const progress = progressOf(item, operations, now);
              const display = lifecycleDisplay[operations[item.intent.intent_id].lifecycle];
              const required = requiredApprovals(item);
              return (
                <TableRow key={item.intent.intent_id}>
                  <TableCell className="min-w-44 py-4">
                    <span className="flex items-center gap-3">
                      <TokenIcon asset={item.built.package.asset} />
                      {amountOf(item, "text-base font-medium")}
                    </span>
                  </TableCell>
                  <TableCell className="min-w-60 py-4 whitespace-normal">
                    <Link className="font-medium underline-offset-4 hover:underline" href={hrefOf(item)}>
                      {item.intent.external_reference}
                    </Link>
                    <p className="mt-1 text-muted-foreground">to {item.built.package.destination.display_name}</p>
                    <p className="mt-1 font-mono text-xs break-all text-muted-foreground">{item.intent.intent_id}</p>
                  </TableCell>
                  <TableCell className="min-w-44 space-y-2 py-4 whitespace-normal">
                    <Meter at={progress.at} stopped={progress.stopped} />
                    <p className={tones[display.tone]} title={operations[item.intent.intent_id].lifecycle}>
                      {display.label}
                    </p>
                  </TableCell>
                  <TableCell className="py-4">
                    {required === null ? "No matching rule" : `${liveApprovals(item, now)} of ${required}`}
                  </TableCell>
                  <TableCell className="py-4 text-muted-foreground">{item.dispatch}</TableCell>
                </TableRow>
              );
            })}
          </TableBody>
        ) : null,
      )}
      <TableCaption className="px-3 text-left">
        A transfer cannot be edited once created. Recorded approvals can expire
        or stop applying; the wallet checks them again when the transfer is
        submitted.
      </TableCaption>
    </Table>
  );
}

/** The approver page for one transfer, showing `person`'s keys first. */
export const approveHref = (approverOrigin: string, person: string, intentId: string) =>
  `${approverOrigin}/#${new URLSearchParams({ intent: intentId, person })}`;

/** Transfers waiting for a person, one at a time, with the way to approve. */
export function ApprovalQueue({
  records,
  operations,
  now,
  approverOrigin,
  person,
}: {
  records: CustodyIntentRecord[];
  operations: Operations;
  now: number;
  approverOrigin: string;
  /** The signed-in person's user id. */
  person: string;
}) {
  return (
    <ol className="space-y-3">
      {records.map((item) => {
        const required = requiredApprovals(item) ?? 0;
        const own = item.intent.proposer_credential_id === person;
        return (
          <li key={item.intent.intent_id} className="border p-5">
            <div className="flex items-start gap-4">
              <TokenIcon asset={item.built.package.asset} className="size-11" />
              <div className="min-w-0 flex-1">
                <p className="text-2xl font-medium">{amountOf(item)}</p>
                <p className="mt-1">to {item.built.package.destination.display_name}</p>
                <p className="mt-0.5 font-mono text-xs break-all text-muted-foreground">
                  {item.built.package.destination.address_display}
                </p>
              </div>
            </div>
            <p className="mt-4 text-sm text-muted-foreground">
              {item.intent.external_reference} · {liveApprovals(item, now)} of {required} approvals recorded
              {own && ". You created this transfer, so other people have to approve it."}
            </p>
            <div className="mt-4 grid gap-2 sm:grid-flow-col sm:auto-cols-fr">
              <Button asChild variant="outline" className="h-12">
                <Link href={hrefOf(item)}>Details</Link>
              </Button>
              {!own && item.approvals.length < required && (
                <Button asChild className="h-12">
                  <a
                    href={approveHref(approverOrigin, person, item.intent.intent_id)}
                    target="_blank"
                    rel="noopener"
                  >
                    Approve
                    <ArrowUpRight aria-hidden="true" />
                  </a>
                </Button>
              )}
            </div>
          </li>
        );
      })}
    </ol>
  );
}
