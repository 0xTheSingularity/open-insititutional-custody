"use client";

/**
 * Operator panels built from the custody export and event feed (RFC 004 S08
 * Receive, S14 Operations, S15 Case detail, S16 Activity, §5 search, §9
 * freshness).
 *
 * `CustodyWorkspace` renders these after it has read the catalog, status,
 * intents and operations; it passes the export (`readExport`), the saved
 * freshness thresholds and the signed-in person. Each panel renders only
 * backend facts: when the export is unavailable (for example to a
 * vault-scoped person) it says so instead of showing anything invented.
 */
import { useEffect, useMemo, useState } from "react";
import Link from "next/link";
import QRCode from "qrcode";
import { AlertTriangle, Copy, Search } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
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
  TableCaption,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { Amount } from "@/components/amount";
import { custodyRequest } from "@/lib/custody-client";
import { consoleApi, can, type Principal } from "@/lib/console-client";
import {
  lifecycleDisplay,
  matchesQuery,
  type CustodyIntentRecord,
  type CustodyOperation,
  type LocalCatalog,
} from "@/lib/custody-model";
import {
  collectCases,
  operationTimeline,
  receiveTargets,
  workflowView,
  type CaseView,
  type LifecycleEvent,
  type OperationsExport,
} from "@/lib/operations-model";
import {
  eventSubject,
  filterEvents,
  replayEvents,
  sequenceGaps,
} from "@/lib/events";
import { freshnessOf, type FreshnessPolicy } from "@/lib/freshness";
import { roleLabels, type Role } from "@/lib/roles";

const tone = {
  success: "border-success-border bg-success-surface text-success",
  attention: "border-warning-border bg-warning-surface text-warning",
  danger: "border-destructive/40 bg-destructive/10 text-destructive",
  neutral: "",
} as const;

const time = (seconds: number) => new Date(seconds * 1000).toLocaleString();

/** Shared inputs every panel reads. */
export type PanelData = {
  catalog: LocalCatalog;
  records: CustodyIntentRecord[];
  operations: Record<string, CustodyOperation>;
  /** null when the export could not be read; `exportError` says why. */
  exported: OperationsExport | null;
  exportError: string;
  freshness: FreshnessPolicy;
  now: number;
  principal: Principal | null;
};

function ExportUnavailable({ reason }: { reason: string }) {
  return (
    <Alert>
      <AlertTriangle aria-hidden="true" />
      <AlertTitle>Operational records unavailable</AlertTitle>
      <AlertDescription>{reason}</AlertDescription>
    </Alert>
  );
}

/** Freshness label for a value, per RFC 004 §9: stale values stay visible but marked. */
export function FreshnessBadge({
  stale,
  age,
  threshold,
}: {
  stale: boolean;
  age: number;
  threshold: number;
}) {
  return (
    <Badge variant="outline" className={stale ? tone.attention : ""}>
      {stale
        ? `Stale: ${age}s old (limit ${threshold}s)`
        : `Observed ${age}s ago (limit ${threshold}s)`}
    </Badge>
  );
}

/** Index freshness per chain profile, for balances and deposit monitoring. */
export function indexFreshness(data: PanelData, profile: string) {
  const cursor = data.exported?.cursors.find(
    (c) => c.chain_profile_id === profile,
  );
  if (!cursor) return null;
  return freshnessOf(data.freshness, "index", profile, cursor.updated_at, data.now);
}

export function QrImage({ value }: { value: string }) {
  const [src, setSrc] = useState("");
  useEffect(() => {
    let live = true;
    QRCode.toDataURL(value, { margin: 1, width: 176, errorCorrectionLevel: "M" })
      .then((url) => live && setSrc(url))
      .catch(() => live && setSrc(""));
    return () => {
      live = false;
    };
  }, [value]);
  return src ? (
    // eslint-disable-next-line @next/next/no-img-element
    <img
      src={src}
      width={176}
      height={176}
      alt={`QR code encoding the address ${value}`}
      className="rounded-md border bg-white p-1"
    />
  ) : null;
}

/** S08/F5 Receive panel: full address and QR only for a ready controlled address. */
export function ReceivePanel({ data, vault }: { data: PanelData; vault?: string }) {
  if (!data.exported) return <ExportUnavailable reason={data.exportError} />;
  const targets = receiveTargets(data.exported, data.catalog, data.freshness, data.now).filter(
    (t) => !vault || t.deposit.vault_id === vault,
  );
  return (
    <Card>
      <CardHeader>
        <CardTitle>
          <h2>Receive</h2>
        </CardTitle>
        <CardDescription>
          Share an address only when it shows Ready. Watch-only, inactive or
          unmonitored addresses never get a QR code.
        </CardDescription>
      </CardHeader>
      <CardContent className="grid gap-6 xl:grid-cols-2">
        {!targets.length && (
          <p className="text-sm text-muted-foreground">
            No enrolled deposit addresses in this scope.
          </p>
        )}
        {targets.map((t) => (
          <section
            key={t.deposit.deposit_address_id}
            aria-label={`Receive on ${t.deposit.network_id}`}
            className="space-y-3 rounded-lg border p-4"
          >
            <div className="flex flex-wrap items-center gap-2">
              <h3 className="font-medium">{t.deposit.network_id}</h3>
              <Badge variant="outline" className={t.ready ? tone.success : tone.attention}>
                {t.ready ? "Ready to receive" : "Not ready"}
              </Badge>
              <Badge variant="outline">
                {t.deposit.custody === "controlled" ? "Signing-controlled" : "Watch-only"}
              </Badge>
            </div>
            <p className="text-xs text-muted-foreground">
              Accepts {t.assets.map((a) => a.symbol).join(", ")} only · vault{" "}
              {t.deposit.vault_id} · deposits below {t.deposit.dust_threshold} base
              units are quarantined
            </p>
            {t.ready ? (
              <div className="flex flex-wrap items-start gap-4">
                <QrImage value={t.deposit.address_display} />
                <div className="min-w-0 flex-1 space-y-2">
                  <p className="text-xs text-muted-foreground">Full address</p>
                  <code className="block font-mono text-sm break-all">
                    {t.deposit.address_display}
                  </code>
                  <Button
                    variant="outline"
                    size="sm"
                    className="h-9 gap-2"
                    onClick={() =>
                      void navigator.clipboard?.writeText(t.deposit.address_display)
                    }
                  >
                    <Copy aria-hidden="true" />
                    Copy address
                  </Button>
                </div>
              </div>
            ) : (
              <ul className="list-disc space-y-1 pl-5 text-sm">
                {t.blockers.map((b) => (
                  <li key={b}>{b}</li>
                ))}
              </ul>
            )}
            <div className="space-y-1 border-t pt-3 text-xs text-muted-foreground">
              <p>
                Monitoring:{" "}
                {t.monitoring.cursor
                  ? `scanned to height ${t.monitoring.cursor.last_scanned_height ?? "none"}, finalized ${t.monitoring.cursor.finalized_height}, ${t.monitoring.age_seconds}s before this read`
                  : "no index cursor"}
              </p>
              <p>
                Activation evidence:{" "}
                {t.deposit.activation.length
                  ? t.deposit.activation
                      .map((a) => `${a.item.replaceAll("_", " ")} (${a.actor}, ${time(a.committed_at)})`)
                      .join("; ")
                  : "none"}
              </p>
            </div>
          </section>
        ))}
      </CardContent>
    </Card>
  );
}

/** Incoming and outgoing movements with acceptance under the finality profile. */
export function MovementsTable({ data }: { data: PanelData }) {
  if (!data.exported) return null;
  const movements = [...data.exported.movements].sort((a, b) => b.observed_at - a.observed_at);
  const symbol = (asset: string | null) =>
    data.catalog.assets.find((a) => a.asset_id === asset);
  return (
    <Card>
      <CardHeader>
        <CardTitle>
          <h2>Deposits and chain movements</h2>
        </CardTitle>
        <CardDescription>
          Observed → accepted follows the chain profile&apos;s finality. Quarantined
          movements never count as available funds.
        </CardDescription>
      </CardHeader>
      <CardContent>
        <Table aria-label="Observed chain movements">
          <TableHeader>
            <TableRow>
              <TableHead>Direction / network</TableHead>
              <TableHead>Amount</TableHead>
              <TableHead>Acceptance</TableHead>
              <TableHead>Transaction</TableHead>
              <TableHead>Observed</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {movements.map((m) => {
              const asset = symbol(m.asset_id);
              return (
                <TableRow key={m.movement_id}>
                  <TableCell>
                    {m.direction} · {m.network_id}
                    <p className="text-xs text-muted-foreground">
                      {m.operation_family_id ? `operation ${m.operation_family_id}` : "external"}
                    </p>
                  </TableCell>
                  <TableCell>
                    {asset ? <Amount units={m.amount_base_units} asset={asset} /> : `${m.amount_base_units} base units (unknown asset)`}
                  </TableCell>
                  <TableCell>
                    <Badge
                      variant="outline"
                      className={
                        m.acceptance === "accepted"
                          ? tone.success
                          : m.acceptance === "observed"
                            ? tone.attention
                            : tone.danger
                      }
                    >
                      {m.acceptance}
                    </Badge>
                  </TableCell>
                  <TableCell className="max-w-56 font-mono text-xs whitespace-normal break-all">{m.tx_id}</TableCell>
                  <TableCell className="text-xs">
                    {time(m.observed_at)} · height {m.observed_height}
                  </TableCell>
                </TableRow>
              );
            })}
          </TableBody>
          {!movements.length && <TableCaption>No movements observed yet.</TableCaption>}
        </Table>
      </CardContent>
    </Card>
  );
}

/** S14 workflows: trigger, child steps, dependencies, spend cap and pause reason. */
export function WorkflowsPanel({ data }: { data: PanelData }) {
  if (!data.exported) return null;
  const workflows = data.exported.workflows;
  return (
    <Card>
      <CardHeader>
        <CardTitle>
          <h2>Fee funding and sweep workflows</h2>
        </CardTitle>
        <CardDescription>
          Each workflow creates ordinary intents under normal approvals and
          reservations. Resuming cannot raise its native spend ceiling.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-6">
        {!workflows.length && (
          <p className="text-sm text-muted-foreground">
            The workflow controller has recorded no fee-funding or sweep
            workflows in this installation. Workflows start from configured
            gas-funding and sweep rules when a deposit is accepted.
          </p>
        )}
        {workflows.map((w) => {
          const view = workflowView(w);
          const native = data.catalog.assets.find((a) => a.asset_id === w.steps[0]?.asset_id);
          return (
            <section key={w.workflow_id} className="space-y-3 border-l-2 pl-4" aria-label={`Workflow ${w.workflow_id}`}>
              <div className="flex flex-wrap items-center gap-2">
                <h3 className="font-medium">{w.kind.replaceAll("_", " ")}</h3>
                <Badge variant="outline" className={tone[view.tone]}>{view.label}</Badge>
                <span className="font-mono text-xs text-muted-foreground">{w.workflow_id}</span>
              </div>
              {view.reason && <p className="text-sm">{view.reason}</p>}
              <p className="text-xs text-muted-foreground">
                Trigger {view.trigger} · dedup identity {w.trigger_id} · attempts {w.attempts}/{w.max_attempts} ·
                native spent {w.total_native_spent} of {w.max_native_spend} (remaining {view.remaining_native})
                {native ? ` base units of ${native.symbol}` : ""}
              </p>
              <ol className="space-y-1 text-sm">
                {w.steps.map((s) => (
                  <li key={s.step_index}>
                    Step {s.step_index} · {s.purpose} · {s.amount_base_units} base units {s.asset_id} → {s.destination_id} v{s.destination_version} ·{" "}
                    <strong>{s.state.replaceAll("_", " ")}</strong>
                    {s.depends_on.length ? ` · after step ${s.depends_on.join(", ")}` : ""}
                    {s.intent_id && (
                      <>
                        {" · "}
                        <Link className="underline" href={`/transfers/${encodeURIComponent(s.intent_id)}`}>
                          {s.intent_id}
                        </Link>
                      </>
                    )}
                    {s.last_error && <span className="text-destructive"> · {s.last_error}</span>}
                  </li>
                ))}
              </ol>
              {view.status === "paused" && (
                <p className="text-xs text-muted-foreground">
                  Fix the underlying cause (fund the fee source, wait for the
                  uncertain operation, refresh evidence) or propose a
                  configuration change. The console has no Resume control: the
                  controller rechecks policy and evidence itself.
                </p>
              )}
            </section>
          );
        })}
      </CardContent>
    </Card>
  );
}

type Assignment = { ref: string; owner_user_id: string; note: string; assigned_by: string; assigned_at: number; revision: number };
type Person = { user_id: string; display_name: string; roles: Role[] };

function useCaseOwners() {
  const [assignments, setAssignments] = useState<Assignment[]>([]);
  const [people, setPeople] = useState<Person[]>([]);
  const [version, setVersion] = useState(0);
  useEffect(() => {
    void Promise.all([
      consoleApi<Assignment[]>("cases"),
      consoleApi<Person[]>("people/directory"),
    ]).then(([a, p]) => {
      setAssignments(a);
      setPeople(p);
    });
  }, [version]);
  return { assignments, people, reload: () => setVersion((v) => v + 1) };
}

/** S15 case list: every open and resolved case with its owner. */
export function CasesList({ data }: { data: PanelData }) {
  const owners = useCaseOwners();
  if (!data.exported) return null;
  const cases = collectCases(data.exported, data.records, data.operations, data.freshness, data.now);
  return (
    <Card>
      <CardHeader>
        <CardTitle>
          <h2>Cases</h2>
        </CardTitle>
        <CardDescription>
          Derived from custody facts on every read; the console never closes a
          case. Assign an owner on the case page.
        </CardDescription>
      </CardHeader>
      <CardContent>
        <Table aria-label="Operational cases">
          <TableHeader>
            <TableRow>
              <TableHead>Case</TableHead>
              <TableHead>Scope</TableHead>
              <TableHead>Signature may exist</TableHead>
              <TableHead>Owner</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {cases.map((c) => {
              const owner = owners.assignments.find((a) => a.ref === c.ref);
              return (
                <TableRow key={c.ref}>
                  <TableCell>
                    <Link className="font-medium underline" href={`/cases/${encodeURIComponent(c.ref)}`}>
                      {c.title}
                    </Link>
                    <p className="text-xs">
                      <Badge variant="outline" className={c.severity === "critical" ? tone.danger : tone.attention}>
                        {c.open ? `Open · ${c.severity}` : "Resolved"}
                      </Badge>
                    </p>
                  </TableCell>
                  <TableCell className="max-w-80 text-xs break-words">{c.scope}</TableCell>
                  <TableCell>{c.signature_may_exist ? "Yes: keep exposure reserved" : "No"}</TableCell>
                  <TableCell>
                    {owner
                      ? owners.people.find((p) => p.user_id === owner.owner_user_id)?.display_name ?? owner.owner_user_id
                      : c.backend_owner
                        ? `${c.backend_owner} (custody service)`
                        : "Unassigned"}
                  </TableCell>
                </TableRow>
              );
            })}
          </TableBody>
          {!cases.length && <TableCaption>No cases: no uncertain operations, reconciler exceptions or stale indexes.</TableCaption>}
        </Table>
      </CardContent>
    </Card>
  );
}

/** S15 case detail: the four facts and the owner assignment. */
export function CaseDetail({ data, caseRef }: { data: PanelData; caseRef: string }) {
  const owners = useCaseOwners();
  const [owner, setOwner] = useState("");
  const [note, setNote] = useState("");
  const [status, setStatus] = useState("");
  if (!data.exported) return <ExportUnavailable reason={data.exportError} />;
  const found: CaseView | undefined = collectCases(
    data.exported,
    data.records,
    data.operations,
    data.freshness,
    data.now,
  ).find((c) => c.ref === caseRef);
  if (!found)
    return (
      <Alert>
        <AlertTitle>No current case matches this reference</AlertTitle>
        <AlertDescription>
          The underlying condition is no longer reported by the custody
          service, or the reference is wrong. Inspect the operation or
          checkpoint directly before acting.
        </AlertDescription>
      </Alert>
    );
  const c = found;
  const assignment = owners.assignments.find((a) => a.ref === c.ref);
  const eligible = owners.people.filter((p) =>
    p.roles.some((r) => ["treasury_operator", "security_admin", "domain_operator"].includes(r)),
  );
  async function assign() {
    setStatus("");
    try {
      await consoleApi(`cases/${encodeURIComponent(c.ref)}`, "PUT", {
        owner_user_id: owner || assignment?.owner_user_id,
        note,
        base_revision: assignment?.revision ?? 0,
      });
      setStatus("Owner recorded.");
      owners.reload();
    } catch (e) {
      setStatus((e as Error).message);
    }
  }
  return (
    <div className="space-y-6">
      <Button asChild variant="outline">
        <Link href="/operations">Back to operations</Link>
      </Button>
      <Card>
        <CardHeader>
          <CardTitle className="flex flex-wrap items-center gap-3">
            <h2>{c.title}</h2>
            <Badge variant="outline" className={c.severity === "critical" ? tone.danger : tone.attention}>
              {c.open ? `Open · ${c.severity}` : "Resolved"}
            </Badge>
          </CardTitle>
          <CardDescription className="font-mono break-all">{c.ref}</CardDescription>
        </CardHeader>
        <CardContent className="space-y-6">
          <dl className="grid gap-6 text-sm md:grid-cols-2">
            <div>
              <dt className="text-muted-foreground">Affected funds and scope</dt>
              <dd className="mt-2 break-words">{c.scope}</dd>
            </div>
            <div>
              <dt className="text-muted-foreground">Whether a signature may exist</dt>
              <dd className="mt-2">
                {c.signature_may_exist
                  ? "Yes. Principal and maximum fee stay reserved; never re-sign or replace."
                  : "No signature is involved in this case."}
              </dd>
            </div>
            <div>
              <dt className="text-muted-foreground">Evidence and age</dt>
              <dd className="mt-2">
                <ul className="space-y-1">
                  {c.evidence.map((e) => (
                    <li key={e.label}>
                      {e.label}
                      {e.at !== null && ` · ${Math.max(0, data.now - e.at)}s before this read`}
                    </li>
                  ))}
                </ul>
              </dd>
            </div>
            <div>
              <dt className="text-muted-foreground">Safe actions</dt>
              <dd className="mt-2">
                <ul className="list-disc space-y-1 pl-5">
                  {c.safe_actions.map((a) => (
                    <li key={a}>{a}</li>
                  ))}
                </ul>
              </dd>
            </div>
          </dl>
          <p className="text-sm">{c.detail}</p>
          {c.intent_id && (
            <Button asChild variant="outline">
              <Link href={`/transfers/${encodeURIComponent(c.intent_id)}`}>Inspect the transfer and its attempts</Link>
            </Button>
          )}
          <section className="space-y-3 border-t pt-5" aria-label="Case owner">
            <h3 className="font-medium">Responsible owner</h3>
            <p className="text-sm">
              {assignment
                ? `${owners.people.find((p) => p.user_id === assignment.owner_user_id)?.display_name ?? assignment.owner_user_id}, assigned ${time(assignment.assigned_at)}${assignment.note ? ` · ${assignment.note}` : ""}`
                : c.backend_owner
                  ? `Custody service records owner: ${c.backend_owner}. No console owner assigned.`
                  : "Unassigned."}
            </p>
            {can(data.principal, "case.assign") ? (
              <div className="flex flex-wrap items-end gap-3">
                <div className="space-y-2">
                  <Label htmlFor="case-owner">Owner</Label>
                  <select
                    id="case-owner"
                    className="h-11 rounded-md border bg-background px-3 text-sm"
                    value={owner || assignment?.owner_user_id || ""}
                    onChange={(e) => setOwner(e.target.value)}
                  >
                    <option value="">Choose a person</option>
                    {eligible.map((p) => (
                      <option key={p.user_id} value={p.user_id}>
                        {p.display_name} ({p.roles.map((r) => roleLabels[r]).join(", ")})
                      </option>
                    ))}
                  </select>
                </div>
                <div className="min-w-64 flex-1 space-y-2">
                  <Label htmlFor="case-note">Handover note</Label>
                  <Input id="case-note" maxLength={500} value={note} onChange={(e) => setNote(e.target.value)} />
                </div>
                <Button className="h-11" disabled={!(owner || assignment)} onClick={() => void assign()}>
                  {assignment ? "Reassign owner" : "Assign owner"}
                </Button>
              </div>
            ) : (
              <p className="text-xs text-muted-foreground">
                Assigning an owner needs the treasury operator, security
                administrator or domain operator role.
              </p>
            )}
            {status && <p role="status" className="text-sm">{status}</p>}
          </section>
        </CardContent>
      </Card>
    </div>
  );
}

/** Transfer timeline with time and source for each stage (RFC 004 §7, F3 step 6). */
export function OperationTimeline({
  data,
  record,
}: {
  data: PanelData;
  record: CustodyIntentRecord;
}) {
  const operation = data.operations[record.intent.intent_id];
  const stages = operationTimeline(record, operation, data.exported?.events ?? []);
  return (
    <section className="space-y-3 border-t pt-5" aria-label="Operation timeline">
      <h3 className="font-medium">Timeline</h3>
      {!data.exported && (
        <p className="text-xs text-muted-foreground">
          Reconciler events are not shown: {data.exportError}
        </p>
      )}
      <ol className="space-y-3">
        {stages.map((s, i) => (
          <li key={`${s.state}-${s.source}-${i}`} className="grid gap-1 border-l-2 pl-4 sm:grid-cols-[12rem_1fr]">
            <time className="text-xs text-muted-foreground" dateTime={new Date(s.at * 1000).toISOString()}>
              {time(s.at)}
            </time>
            <div>
              <p className="text-sm font-medium">
                {s.label} <span className="font-mono text-xs text-muted-foreground">{s.state}</span>
              </p>
              <p className="text-xs text-muted-foreground">{s.source}</p>
            </div>
          </li>
        ))}
      </ol>
    </section>
  );
}

/** S16 Activity: full replay of the signed event feed with filters and gap detection. */
export function ActivityPanel({ data }: { data: PanelData }) {
  const [events, setEvents] = useState<LifecycleEvent[] | null>(null);
  const [complete, setComplete] = useState(true);
  const [error, setError] = useState("");
  const [text, setText] = useState("");
  const [kind, setKind] = useState("");
  useEffect(() => {
    if (!can(data.principal, "evidence.export")) return;
    replayEvents((after, limit) => custodyRequest(`events?after=${after}&limit=${limit}`))
      .then((r) => {
        setEvents(r.events);
        setComplete(r.complete);
      })
      .catch((e: Error) => setError(e.message));
  }, [data.principal]);
  const shown = useMemo(
    () => (events ? filterEvents(events, { text, kinds: kind ? [kind] : undefined }) : []),
    [events, text, kind],
  );
  if (error)
    return (
      <Alert>
        <AlertTitle>Event feed unavailable</AlertTitle>
        <AlertDescription>{error}</AlertDescription>
      </Alert>
    );
  if (!events) return <p className="text-sm text-muted-foreground" role="status">Replaying the event feed…</p>;
  const { gaps, duplicates } = sequenceGaps(events);
  const last = events[events.length - 1];
  const age = last ? freshnessOf(data.freshness, "events", null, last.at, data.now) : null;
  const kinds = [...new Set(events.map((e) => e.kind))].sort();
  return (
    <Card>
      <CardHeader>
        <CardTitle>
          <h2>Lifecycle events</h2>
        </CardTitle>
        <CardDescription>
          {events.length} events replayed from sequence 1
          {last ? ` to ${last.sequence}` : ""}. Signatures are carried, not
          verified in this browser; verify exports with the pinned event key.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        {gaps.length || duplicates.length || !complete ? (
          <Alert className="border-destructive/40 bg-destructive/10">
            <AlertTriangle aria-hidden="true" />
            <AlertTitle>Event sequence is incomplete</AlertTitle>
            <AlertDescription>
              {gaps.map((g) => (g.from === g.to ? `missing #${g.from}` : `missing #${g.from}–#${g.to}`)).join("; ")}
              {duplicates.length ? ` · repeated #${duplicates.join(", #")}` : ""}
              {!complete ? " · replay stopped at its page limit" : ""}. Do not treat this
              history as complete audit evidence.
            </AlertDescription>
          </Alert>
        ) : (
          <p className="text-sm">
            <Badge variant="outline" className={tone.success}>No sequence gaps</Badge>{" "}
            {age && <FreshnessBadge stale={age.stale} age={age.age_seconds} threshold={age.threshold_seconds} />}
          </p>
        )}
        <div className="flex flex-wrap items-end gap-3">
          <div className="min-w-64 flex-1 space-y-2">
            <Label htmlFor="event-text">Search events</Label>
            <Input id="event-text" placeholder="Intent, movement, case, checkpoint…" value={text} maxLength={160} onChange={(e) => setText(e.target.value)} />
          </div>
          <div className="space-y-2">
            <Label htmlFor="event-kind">Kind</Label>
            <select id="event-kind" className="h-9 rounded-md border bg-background px-3 text-sm" value={kind} onChange={(e) => setKind(e.target.value)}>
              <option value="">All kinds</option>
              {kinds.map((k) => (
                <option key={k} value={k}>{k.replaceAll("_", " ")}</option>
              ))}
            </select>
          </div>
        </div>
        <Table aria-label="Lifecycle events">
          <TableHeader>
            <TableRow>
              <TableHead>#</TableHead>
              <TableHead>Time</TableHead>
              <TableHead>Kind</TableHead>
              <TableHead>Subject</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {[...shown].reverse().slice(0, 300).map((e) => (
              <TableRow key={e.sequence}>
                <TableCell className="font-mono">{e.sequence}</TableCell>
                <TableCell className="text-xs">{time(e.at)}</TableCell>
                <TableCell>{e.kind.replaceAll("_", " ")}</TableCell>
                <TableCell className="max-w-md text-xs whitespace-normal break-all">{eventSubject(e)}</TableCell>
              </TableRow>
            ))}
          </TableBody>
          <TableCaption>
            {shown.length} of {events.length} events match{shown.length > 300 ? "; newest 300 shown" : ""}.
          </TableCaption>
        </Table>
      </CardContent>
    </Card>
  );
}

/** Global search across everything the person may read; results never cross their vault scope. */
export function SearchResults({ data, query }: { data: PanelData; query: string }) {
  const q = query.trim().toLowerCase();
  const results: { href: string; kind: string; label: string; detail: string }[] = [];
  if (q) {
    for (const r of data.records)
      if (matchesQuery(r, q))
        results.push({
          href: `/transfers/${encodeURIComponent(r.intent.intent_id)}`,
          kind: "Transfer",
          label: r.intent.external_reference,
          detail: `${r.intent.intent_id} · ${lifecycleDisplay[data.operations[r.intent.intent_id]?.lifecycle]?.label ?? ""}`,
        });
    for (const v of data.catalog.vaults)
      if ([v.vault_id, v.display_name].some((f) => f.toLowerCase().includes(q)))
        results.push({ href: `/vaults/${encodeURIComponent(v.vault_id)}`, kind: "Vault", label: v.display_name, detail: v.vault_id });
    for (const d of data.catalog.destinations)
      if ([d.destination_id, d.display_name, d.address_display].some((f) => f.toLowerCase().includes(q)))
        results.push({ href: "/destinations", kind: "Destination", label: `${d.display_name} v${d.version}`, detail: d.address_display });
    if (data.exported) {
      for (const c of collectCases(data.exported, data.records, data.operations, data.freshness, data.now))
        if ([c.ref, c.title, c.scope, c.detail].some((f) => f.toLowerCase().includes(q)))
          results.push({ href: `/cases/${encodeURIComponent(c.ref)}`, kind: "Case", label: c.title, detail: c.ref });
      for (const m of data.exported.movements)
        if ([m.movement_id, m.tx_id].some((f) => f.toLowerCase().includes(q)))
          results.push({ href: "/operations", kind: "Movement", label: `${m.direction} ${m.amount_base_units} base units`, detail: m.tx_id });
      for (const e of filterEvents(data.exported.events, { text: q }).slice(0, 50))
        results.push({ href: "/activity", kind: "Event", label: `#${e.sequence} ${e.kind.replaceAll("_", " ")}`, detail: eventSubject(e) });
    }
  }
  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <Search className="size-4" aria-hidden="true" />
          <h2>Results for “{query}”</h2>
        </CardTitle>
        <CardDescription>
          Business references, intents, transactions, vaults, destinations,
          cases, movements and events within your scope.
          {!data.exported && ` Cases, movements and events are not searched: ${data.exportError}`}
        </CardDescription>
      </CardHeader>
      <CardContent className="divide-y">
        {!results.length && <p className="py-3 text-sm text-muted-foreground">Nothing matches.</p>}
        {results.map((r, i) => (
          <Link key={`${r.href}-${i}`} href={r.href} className="flex flex-wrap items-baseline gap-3 py-3">
            <Badge variant="outline">{r.kind}</Badge>
            <span className="font-medium">{r.label}</span>
            <span className="min-w-0 font-mono text-xs break-all text-muted-foreground">{r.detail}</span>
          </Link>
        ))}
      </CardContent>
    </Card>
  );
}
