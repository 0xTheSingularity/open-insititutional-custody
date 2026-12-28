"use client";

/**
 * Administration (RFC 004 S17–S24): people and access, policy drafts with
 * before/after diff and simulation, signer and authority facts, recovery
 * evidence, integrations (event feed health), staged migration, per-scope
 * freshness thresholds and the console audit log.
 *
 * Use: `console.tsx` renders `<AdministrationView principal snapshot section />`
 * for `/administration/<section>`. The navigation entry appears for anyone
 * holding a capability {@link sectionsFor} lists (security administrators
 * and auditors see every section; treasury operators see Migration). Each section
 * loads its own data from `/console-api/v1/*` (`console-client.ts`) and, for
 * custody facts, from `/custody-api/v1/*` (`custody-client.ts`); every write
 * sends the record's `base_revision` and shows the server's refusal text
 * (403 missing capability or scope, 409 a newer revision or a blocked step,
 * 422 invalid input, 503 no custody connection) instead of a local guess.
 * Signers show the roster and domain-local halts as status only; recovery
 * drills are recorded from evidence the custody API checks; API credentials
 * are generated in the browser, and only their hash goes through the admin
 * quorum.
 * Route behavior is tested in `tests/console-routes.test.ts`; the pure
 * models behind diff, simulation, gaps and freshness in `tests/models.test.ts`.
 */
import { useCallback, useEffect, useMemo, useState, type ReactNode } from "react";
import Link from "next/link";
import { AlertTriangle, Copy, LockKeyhole, RotateCw } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import {
  Card,
  CardAction,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import {
  AlertDialog,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import {
  Table,
  TableBody,
  TableCaption,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import type { Snapshot } from "@/lib/contracts";
import { consoleApi, can, type Capability, type Principal } from "@/lib/console-client";
import { CustodyRequestError, custodyRequest } from "@/lib/custody-client";
import {
  readCatalog,
  readIntentIds,
  readIntentRecord,
  type CustodyIntentRecord,
  type LocalCatalog,
} from "@/lib/custody-model";
import { readExport, receiveTargets, signatureMayExist, type OperationsExport } from "@/lib/operations-model";
import { sequenceGaps } from "@/lib/events";
import {
  contentOf,
  diffPolicies,
  simulate,
  validateDraft,
  type ActivePolicy,
  type PolicyContent,
  type SimulatedIntent,
} from "@/lib/policy";
import {
  gapReport,
  manifestGaps,
  receiptProblems,
  rowStateLabels,
  type Manifest,
} from "@/lib/migration";
import {
  defaultFreshness,
  freshnessKinds,
  freshnessLabels,
  freshnessOf,
  validateFreshness,
  type FreshnessPolicy,
} from "@/lib/freshness";
import { roleLabels, roles, type Role } from "@/lib/roles";
import type { PersonView } from "@/lib/auth";
import type { AdminChange } from "@/lib/admin-changes";
import { AdminKeys, startTakeOver } from "@/components/admin-keys";
import { ApprovalKeys } from "@/components/approval-keys";
import { CustodyProposalDetails, activeReceipt, rejectedReason, scheduledAt, type CustodyProposal } from "@/components/custody-proposal";
import { createPasskey, getPasskey, type CreateOptions, type GetOptions } from "@/lib/passkey-client";
import type { PolicyDraft } from "@/lib/console-routes";

/** The administration sections, in navigation order. */
export const adminSections = [
  { id: "people", needs: ["admin.read"], title: "Team & access", screen: "S17", description: "Invitations, roles, vault scope, passkeys, admin-quorum changes and offboarding." },
  { id: "policies", needs: ["admin.read"], title: "Policies", screen: "S18–S19", description: "Draft, validate, compare and simulate a policy change." },
  { id: "signers", needs: ["admin.read"], title: "Signers & authority", screen: "S20–S21", description: "Authority state, chain profiles, backend limits, emergency freeze and halt." },
  { id: "recovery", needs: ["admin.read"], title: "Recovery", screen: "S22", description: "Recovery evidence on enrolled addresses and what is not yet supported." },
  { id: "integrations", needs: ["admin.read"], title: "Integrations", screen: "S23", description: "Lifecycle event feed health, sequence completeness and webhook delivery." },
  { id: "migration", needs: ["admin.read", "migration.manage"], title: "Migration", screen: "S24", description: "Manifest, semantic gaps, canary, batch approval and receipts." },
  { id: "freshness", needs: ["admin.read", "freshness.configure"], title: "Freshness", screen: "§9", description: "Per-scope age thresholds for checkpoints, index and events." },
  { id: "audit", needs: ["admin.read"], title: "Audit log", screen: "S16", description: "Append-only, hash-chained record of every member, role, policy and console action; JSON and CSV export." },
] as const satisfies readonly { id: string; needs: readonly Capability[]; title: string; screen: string; description: string }[];

/** Sections `principal` may open: any one of a section's `needs` capabilities. */
export function sectionsFor(principal: Principal | null) {
  return adminSections.filter((item) => item.needs.some((c) => can(principal, c)));
}

const tone = {
  success: "border-success-border bg-success-surface text-success",
  attention: "border-warning-border bg-warning-surface text-warning",
  danger: "border-destructive/40 bg-destructive/10 text-destructive",
} as const;
const time = (seconds: number) => new Date(seconds * 1000).toLocaleString();
const nowSeconds = () => Math.floor(Date.now() / 1000);
const message = (e: unknown) =>
  e instanceof Error ? e.message : "The request was not completed.";

/** GET a console route; `reload()` refetches. `data` stays null while loading or on error. */
export function useConsole<T>(path: string, enabled = true) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState("");
  const [version, setVersion] = useState(0);
  useEffect(() => {
    if (!enabled) return;
    let live = true;
    consoleApi<T>(path)
      .then((value) => live && (setData(value), setError("")))
      .catch((e) => live && setError(message(e)));
    return () => {
      live = false;
    };
  }, [path, enabled, version]);
  return { data, error, reload: useCallback(() => setVersion((v) => v + 1), []) };
}

type CustodyFacts = {
  catalog: LocalCatalog | null;
  records: CustodyIntentRecord[];
  exported: OperationsExport | null;
  error: string;
  exportError: string;
  loading: boolean;
  reload: () => void;
};

/**
 * Read custody facts an admin section needs: the catalog always, persisted
 * intents when `intents`, and the operational export when `exported`. The
 * export spans every vault, so it is requested only for unrestricted scope.
 */
function useCustody(
  principal: Principal | null,
  { intents = false, exported = false }: { intents?: boolean; exported?: boolean },
): CustodyFacts {
  const [state, setState] = useState<Omit<CustodyFacts, "reload">>({
    catalog: null,
    records: [],
    exported: null,
    error: "",
    exportError: "",
    loading: true,
  });
  const [version, setVersion] = useState(0);
  useEffect(() => {
    let live = true;
    (async () => {
      try {
        const catalog = readCatalog(await custodyRequest("catalog"));
        const records: CustodyIntentRecord[] = [];
        if (intents)
          for (const id of readIntentIds(await custodyRequest("intents")))
            records.push(
              readIntentRecord(await custodyRequest(`intents/${encodeURIComponent(id)}`)),
            );
        let exp: OperationsExport | null = null;
        let exportError = "";
        if (exported) {
          if (!can(principal, "evidence.export"))
            exportError = "Your roles do not include evidence export, which these records come from.";
          else if (!principal?.vaults.includes("*"))
            exportError =
              "Your access is limited to specific vaults and the custody API has no vault-filtered export yet.";
          else exp = readExport(await custodyRequest("export"));
        }
        if (live)
          setState({ catalog, records, exported: exp, error: "", exportError, loading: false });
      } catch (e) {
        if (live)
          setState((s) => ({ ...s, error: message(e), loading: false }));
      }
    })();
    return () => {
      live = false;
    };
  }, [principal, intents, exported, version]);
  return { ...state, reload: () => setVersion((v) => v + 1) };
}

function Problem({ title, children }: { title: string; children: ReactNode }) {
  return (
    <Alert variant="destructive">
      <AlertTriangle aria-hidden="true" />
      <AlertTitle>{title}</AlertTitle>
      <AlertDescription>{children}</AlertDescription>
    </Alert>
  );
}

function Notice({ title, children }: { title: string; children: ReactNode }) {
  return (
    <Alert>
      <LockKeyhole aria-hidden="true" />
      <AlertTitle>{title}</AlertTitle>
      <AlertDescription>{children}</AlertDescription>
    </Alert>
  );
}

/** Run one write: clears and sets the result text, and reports the server's refusal. */
export function useAction() {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [done, setDone] = useState("");
  const run = useCallback(async (fn: () => Promise<string>) => {
    setBusy(true);
    setError("");
    setDone("");
    try {
      setDone(await fn());
      return true;
    } catch (e) {
      setError(message(e));
      return false;
    } finally {
      setBusy(false);
    }
  }, []);
  const status = (
    <>
      {error && <Problem title="Not completed">{error}</Problem>}
      {done && (
        <p role="status" className="text-sm text-success">
          {done}
        </p>
      )}
    </>
  );
  return { busy, run, status };
}

/**
 * The Administration screen. Pass the signed-in `principal` (null in the
 * read-only sample), the setup `snapshot` (migration reads its watch-only
 * inventory) and the `section` id from the URL; no section shows the index.
 */
export function AdministrationView({
  principal,
  snapshot,
  section,
}: {
  principal: Principal | null;
  snapshot: Snapshot;
  section?: string;
}) {
  const allowed = sectionsFor(principal);
  const current = allowed.find((item) => item.id === section);
  if (snapshot.mode === "demo" || !principal)
    return (
      <Notice title="Administration needs a signed-in local console">
        This sample has no console accounts and no custody connection, so it
        shows no people, policies or migration records. Run the console
        locally with a state directory and sign in as a security
        administrator.
      </Notice>
    );
  return (
    <div className="space-y-6">
      <nav aria-label="Administration sections" className="flex flex-wrap gap-2">
        {allowed.map((item) => (
          <Button
            key={item.id}
            asChild
            size="sm"
            variant={item.id === section ? "default" : "outline"}
          >
            <Link href={`/administration/${item.id}`} aria-current={item.id === section ? "page" : undefined}>
              {item.title}
            </Link>
          </Button>
        ))}
      </nav>
      {!current && (
        <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-4">
          {allowed.map((item) => (
            <Link key={item.id} href={`/administration/${item.id}`} className="focus-visible:outline-2">
              <Card className="h-full transition-colors hover:bg-muted/50">
                <CardHeader>
                  <CardDescription>{item.screen}</CardDescription>
                  <CardTitle className="text-base">{item.title}</CardTitle>
                  <CardDescription>{item.description}</CardDescription>
                </CardHeader>
              </Card>
            </Link>
          ))}
        </div>
      )}
      {section && !current && (
        <Notice title="Not available to your roles">
          This section needs a role you do not hold. Ask a security
          administrator; the server refuses these requests regardless.
        </Notice>
      )}
      {current?.id === "people" && <TeamView principal={principal} pending={false} />}
      {current?.id === "policies" && <PoliciesSection principal={principal} />}
      {current?.id === "signers" && <SignersSection principal={principal} />}
      {current?.id === "recovery" && <RecoverySection principal={principal} />}
      {current?.id === "integrations" && <IntegrationsSection principal={principal} />}
      {current?.id === "migration" && <MigrationSection principal={principal} snapshot={snapshot} />}
      {current?.id === "freshness" && <FreshnessSection principal={principal} />}
      {current?.id === "audit" && <AuditSection />}
    </div>
  );
}

type Authority = { row: string; state: string; tone: keyof typeof tone | null; detail: string };

/**
 * The six RFC 004 F7 offboarding rows for one person. Only console sessions
 * are held by this console; every other authority lives in the custody
 * service or a signer domain, which expose no inventory yet, so those rows
 * say manual review is required rather than claiming removal.
 */
function authorities(person: PersonView): Authority[] {
  const manual = (row: string, detail: string): Authority => ({
    row,
    state: "Manual review required",
    tone: "attention",
    detail,
  });
  return [
    {
      row: "Console sessions",
      state:
        person.active_sessions > 0
          ? `${person.active_sessions} active`
          : person.status === "disabled"
            ? "Revoked; offboarded"
            : "None active",
      tone: person.active_sessions > 0 ? "attention" : "success",
      detail: "Held by this console. Revoke sessions or offboard below.",
    },
    {
      row: "Console passkeys",
      state: person.passkeys > 0 ? `${person.passkeys} active` : person.status === "disabled" ? "Revoked" : "None registered",
      tone: person.passkeys > 0 && person.status === "disabled" ? "danger" : "success",
      detail: "Held by this console. Offboarding revokes every one of them.",
    },
    manual("Proposer / API credentials", "The console proposes as this person through its own gateway credential; nothing extra to revoke here."),
    manual(
      "Approval passkey (custody)",
      `Enrolled with the custody authority as person ${person.user_id}. Retire it with an admin-quorum credential change; until then the authority still accepts it.`,
    ),
    manual("Administrative credentials", "Administrative keys sign policy and destinations outside this console."),
    manual("Automation delegations", "Workflow controllers run under the custody service's own credential."),
    manual("MPC / recovery authority", "Removing signer or recovery control needs the domain's replacement or rotation procedure."),
  ];
}

function RoleChoices({
  value,
  onChange,
  idPrefix,
}: {
  value: Role[];
  onChange: (next: Role[]) => void;
  idPrefix: string;
}) {
  return (
    <fieldset className="space-y-2">
      <legend className="text-sm font-medium">Roles</legend>
      <div className="flex flex-wrap gap-x-4 gap-y-2">
        {roles.map((role) => (
          <label key={role} htmlFor={`${idPrefix}-${role}`} className="flex items-center gap-2 text-sm">
            <input
              id={`${idPrefix}-${role}`}
              type="checkbox"
              checked={value.includes(role)}
              onChange={(e) =>
                onChange(e.target.checked ? [...value, role] : value.filter((r) => r !== role))
              }
            />
            {roleLabels[role]}
          </label>
        ))}
      </div>
    </fieldset>
  );
}

const vaultList = (text: string) =>
  text
    .split(",")
    .map((v) => v.trim())
    .filter(Boolean);

/**
 * Pending admin-quorum changes (granting or removing Admin, turning mainnet
 * on) with Approve with passkey and Reject, plus the mainnet switch. The
 * server refuses the proposer, the person being changed and anyone without
 * a fresh passkey assertion; this card only shows those rules.
 */
function AdminChanges({
  principal,
  changes,
  names,
  offboarded,
  onApplied,
}: {
  principal: Principal;
  changes: ReturnType<typeof useConsole<AdminChange[]>>;
  names: Map<string, string>;
  offboarded: Set<string>;
  onApplied: () => void;
}) {
  const settings = useConsole<{ mainnet_enabled: boolean }>("settings");
  const action = useAction();
  const manage = can(principal, "people.manage");
  const pending = changes.data?.filter((c) => c.status === "pending") ?? [];
  const recent = changes.data?.filter((c) => c.status !== "pending").slice(0, 3) ?? [];
  // Every custody change the console quorum approved, however old: until
  // its custody proposal is in force or rejected, it needs signing or
  // activation from here, so it never drops off with the recent history.
  const followUp = changes.data?.filter((c) => c.status === "applied" && c.action.kind === "custody") ?? [];
  // Approved lifts whose freeze (same commit point) is still in force.
  const freezes = useFreezes();
  const liftsDue =
    changes.data?.filter(
      (c) =>
        c.status === "applied" &&
        c.action.kind === "unfreeze" &&
        (freezes.data ?? []).some((f) => c.action.kind === "unfreeze" && freezeKey(f) === c.action.scope && f.at_commit_sequence === c.action.at_commit_sequence),
    ) ?? [];
  // Approved approval keys the custody service does not list yet.
  const activeKeys = useCustodyGet<{ credential_id: string }[]>("approval-credentials");
  const keysDue =
    changes.data?.filter(
      (c) =>
        c.status === "applied" &&
        c.action.kind === "approval_key" &&
        !offboarded.has(c.action.enrollment.credential.person_id) &&
        activeKeys.data?.every((k) => c.action.kind === "approval_key" && k.credential_id !== c.action.enrollment.credential.credential_id),
    ) ?? [];
  const enrollKey = async (change: AdminChange) => {
    try {
      const r = (await custodyRequest(`approval-keys/${change.change_id}/enroll`, { method: "POST" })) as { state: string; activates_at?: number };
      if (r.state === "signatures") return " It waits for Admin keys: sign it above, then finish it here.";
      return r.state === "active" ? " The key can approve transfers now." : ` Finish it here after ${time(r.activates_at ?? 0)}, when its waiting time has passed.`;
    } finally {
      activeKeys.reload();
    }
  };
  const lift = async (change: AdminChange) => {
    if (change.action.kind !== "unfreeze") return "";
    try {
      const r = (await custodyRequest(`${freezePath(change.action.scope)}/lift`, { method: "POST" })) as { commit_sequence: number | null };
      if (r.commit_sequence === null) return " It waits for Admin keys: sign it above.";
      return ` Lifted at authority commit ${r.commit_sequence}.`;
    } finally {
      freezes.reload();
    }
  };
  const finished = (state: unknown) =>
    state === "active" || (!!state && typeof state === "object" && ("active" in state || "rejected" in state));
  const name = (id: string) => names.get(id) ?? id;
  // Custody proposals read so far, by proposal id; approving needs one.
  const [proposals, setProposals] = useState<Record<string, CustodyProposal | null>>({});
  const [proposalRefresh, setProposalRefresh] = useState(0);
  const loaded = (id: string) => (p: CustodyProposal | null) => setProposals((all) => ({ ...all, [id]: p }));
  // A custody token or policy change: once the console quorum applied it,
  // the custody admin signatures go on. Repeating a signature is harmless.
  const signCustody = async (change: AdminChange) => {
    if (change.action.kind !== "custody") return "";
    const signed = (await custodyRequest(`configuration-proposals/${encodeURIComponent(change.action.proposal_id)}/sign`, {
      method: "POST",
    })) as { state?: unknown };
    const state = signed.state;
    return state === "active" || (state && typeof state === "object" && "active" in state)
      ? " The custody service signed it and it is in force."
      : state && typeof state === "object" && "scheduled" in state
        ? ` The custody service signed it; activate it here after ${new Date((scheduledAt(state) ?? 0) * 1000).toLocaleString()}, when its widening delay has passed.`
        : state && typeof state === "object" && "rejected" in state
          ? ` The custody service rejected it: ${String((state as { rejected: { reason?: unknown } }).rejected.reason ?? "propose it again")}.`
          : ` It still waits for signatures. If an Admin keys box shows above, sign it there. Otherwise the signer administrators in force, and those of any scheduled signer trust change, must also reach their quorum through POST /v1/configuration-proposals/${change.action.proposal_id}/approvals.`;
  };
  const activateCustody = (change: AdminChange) =>
    void action.run(async () => {
      if (change.action.kind !== "custody") return "";
      // The bridge answers 409 with the reason when the custody service
      // rejected the change (for example a newer policy went first), so only
      // a reported `active` state reaches this line.
      try {
        const result = (await custodyRequest(`configuration-proposals/${encodeURIComponent(change.action.proposal_id)}/activate`, {
          method: "POST",
        })) as { state?: unknown };
        if (!(result.state && typeof result.state === "object" && "active" in result.state))
          throw new Error("The custody service did not report the change in force. Activate again.");
      } finally {
        setProposalRefresh((n) => n + 1);
      }
      return `${change.summary}: in force.`;
    });
  const approve = (change: AdminChange) =>
    void action.run(async () => {
      const options = await consoleApi<GetOptions>(`admin-changes/${change.change_id}/challenge`, "POST");
      const credential = await getPasskey(options);
      const result = await consoleApi<AdminChange>(`admin-changes/${change.change_id}/approve`, "POST", { credential });
      changes.reload();
      settings.reload();
      onApplied();
      if (result.status !== "applied") return `Approved (${result.approvals.length} of ${result.required}).`;
      if (result.action.kind === "unfreeze") return `${result.summary}: approved.${await lift(result)}`;
      if (result.action.kind === "approval_key") return `${result.summary}: approved.${await enrollKey(result)}`;
      if (result.action.kind === "admin_people") return `${result.summary}: approved.${await startTakeOver(result.change_id)}`;
      const signed = await signCustody(result);
      setProposalRefresh((n) => n + 1);
      return `${result.summary}: approved and recorded in the audit log.${signed}`;
    });
  const reject = (change: AdminChange) =>
    void action.run(async () => {
      const reason = window.prompt(`Why reject "${change.summary}"? (optional)`);
      // Cancel or Escape returns null: keep the change pending.
      if (reason === null) return "Rejection cancelled; the change is still pending.";
      await consoleApi(`admin-changes/${change.change_id}/reject`, "POST", { reason });
      changes.reload();
      return `Rejected: ${change.summary}.`;
    });
  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base">Admin changes waiting for a quorum</CardTitle>
        <CardDescription>
          Granting or removing Admin, turning mainnet on, allowing an address, adding a token,
          changing a policy, adding an approval key, handing over Admin signing and lifting a freeze take effect only after 2 admins approve,
          each with a fresh passkey prompt. The
          proposer counts as the first approval; the person being changed
          cannot approve. Unapproved changes expire after 48 hours.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        {changes.error && <Problem title="Admin changes unavailable">{changes.error}</Problem>}
        {pending.length === 0 && <p className="text-sm text-muted-foreground">No pending changes.</p>}
        {pending.map((change) => {
          const voted = change.approvals.some((a) => a.user_id === principal.user_id);
          const subject = change.action.kind === "role" && change.action.user_id === principal.user_id;
          return (
            <div key={change.change_id} className="space-y-3 border p-4">
              <div className="flex flex-wrap items-start justify-between gap-2">
                <div>
                  <p className="font-medium">{change.summary}</p>
                  <p className="text-xs text-muted-foreground">
                    Proposed by {name(change.proposed_by)} · {time(change.created_at)} · expires {time(change.expires_at)}
                  </p>
                </div>
                <Badge variant="outline" className={tone.attention}>
                  {change.approvals.length} of {change.required}
                </Badge>
              </div>
              {change.action.kind === "approval_key" && (
                <p className="text-sm text-muted-foreground">
                  Check with {name(change.action.enrollment.credential.person_id)} that they added this key.{" "}
                  {change.action.enrollment.credential.verifying_key.web_authn.backup_eligible
                    ? "It is a synced passkey: anyone in control of their Apple, Google or password manager account could use it."
                    : "It stays on one device and cannot be copied."}{" "}
                  Key ID <span className="font-mono text-xs break-all">{change.action.enrollment.credential.credential_id}</span>
                </p>
              )}
              {change.action.kind === "custody" && (
                <CustodyProposalDetails
                  proposalId={change.action.proposal_id}
                  refreshKey={proposalRefresh}
                  onLoaded={loaded(change.action.proposal_id)}
                />
              )}
              <ul className="text-sm">
                {change.approvals.map((a) => (
                  <li key={a.user_id}>
                    ✓ {name(a.user_id)} approved{a.user_id === change.proposed_by ? " (proposer)" : ""}
                  </li>
                ))}
              </ul>
              {manage && (
                <div className="flex flex-wrap items-center gap-3">
                  <Button
                    size="sm"
                    disabled={
                      action.busy || voted || subject || (change.action.kind === "custody" && !proposals[change.action.proposal_id])
                    }
                    onClick={() => approve(change)}
                  >
                    Approve with passkey
                  </Button>
                  <Button size="sm" variant="outline" disabled={action.busy} onClick={() => reject(change)}>
                    Reject
                  </Button>
                  {(voted || subject) && (
                    <span className="text-xs text-muted-foreground">
                      {subject
                        ? "This change is about you; other admins decide it."
                        : change.proposed_by === principal.user_id
                          ? "You proposed this change. Another admin must approve it."
                          : "You already approved this change."}
                    </span>
                  )}
                </div>
              )}
            </div>
          );
        })}
        {followUp.length > 0 && (
          <div className="space-y-3">
            <p className="text-sm font-medium">Custody changes to finish</p>
            {followUp.map((c) => {
              if (c.action.kind !== "custody") return null;
              const id = c.action.proposal_id;
              // Mounted until read, so the state is known; hidden once done.
              const done = finished(proposals[id]?.state);
              return (
                <div key={c.change_id} hidden={done} className="space-y-3 border p-4">
                  <p className="text-sm">
                    {c.summary}: approved by the console quorum {c.decided_at ? time(c.decided_at) : ""}
                  </p>
                  <CustodyProposalDetails proposalId={id} refreshKey={proposalRefresh} onLoaded={loaded(id)} />
                  {manage && (
                    <div className="flex flex-wrap gap-3">
                      <Button
                        size="sm"
                        variant="outline"
                        disabled={action.busy}
                        onClick={() =>
                          void action.run(async () => {
                            const signed = await signCustody(c);
                            setProposalRefresh((n) => n + 1);
                            return `${c.summary}:${signed}`;
                          })
                        }
                      >
                        Sign custody proposal again
                      </Button>
                      {scheduledAt(proposals[id]?.state) !== null && (
                        <Button size="sm" disabled={action.busy} onClick={() => activateCustody(c)}>
                          Activate custody change
                        </Button>
                      )}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
        {keysDue.length > 0 && (
          <div className="space-y-3">
            <p className="text-sm font-medium">Approval keys to finish</p>
            {keysDue.map((c) => (
              <div key={c.change_id} className="flex flex-wrap items-center justify-between gap-3 border p-4">
                <p className="text-sm">{c.summary}</p>
                {manage && (
                  <Button size="sm" disabled={action.busy} onClick={() => void action.run(async () => `${c.summary}:${await enrollKey(c)}`)}>
                    Finish adding key
                  </Button>
                )}
              </div>
            ))}
          </div>
        )}
        {liftsDue.length > 0 && (
          <div className="space-y-3">
            <p className="text-sm font-medium">Approved lifts still to apply</p>
            {liftsDue.map((c) => (
              <div key={c.change_id} className="flex flex-wrap items-center justify-between gap-3 border p-4">
                <p className="text-sm">{c.summary}: approved by the console quorum {c.decided_at ? time(c.decided_at) : ""}</p>
                {manage && (
                  <Button size="sm" disabled={action.busy} onClick={() => void action.run(async () => `${c.summary}:${await lift(c)}`)}>
                    Lift freeze
                  </Button>
                )}
              </div>
            ))}
          </div>
        )}
        {recent.some((c) => !liftsDue.includes(c) && !keysDue.includes(c)) && (
          <ul className="space-y-1 text-sm text-muted-foreground">
            {recent.filter((c) => !liftsDue.includes(c) && !keysDue.includes(c)).map((c) => (
              <li key={c.change_id} className="flex flex-wrap items-center gap-x-3 gap-y-1">
                <span>
                  {c.summary}: {c.status === "applied" ? "approved by the console admins" : c.status}
                  {c.decided_at ? ` ${time(c.decided_at)}` : ""}
                  {c.reason ? ` (${c.reason})` : ""}
                </span>
              </li>
            ))}
          </ul>
        )}
        <div className="flex flex-wrap items-center justify-between gap-3 border p-4">
          <div>
            <p className="font-medium">Mainnet: {settings.data ? (settings.data.mainnet_enabled ? "on" : "off") : "…"}</p>
            <p className="text-xs text-muted-foreground">
              Off by default. Turning it on needs the admin quorum; turning it off applies at once.
            </p>
          </div>
          {manage && settings.data && (
            <Button
              size="sm"
              variant={settings.data.mainnet_enabled ? "destructive" : "outline"}
              disabled={action.busy}
              onClick={() =>
                void action.run(async () => {
                  const change = await consoleApi<AdminChange>("admin-changes", "POST", {
                    kind: "setting",
                    key: "mainnet_enabled",
                    value: !settings.data!.mainnet_enabled,
                  });
                  changes.reload();
                  settings.reload();
                  return change.status === "applied" ? `${change.summary}: applied.` : `${change.summary}: proposed; waiting for another admin.`;
                })
              }
            >
              {settings.data.mainnet_enabled ? "Turn mainnet off" : "Propose turning mainnet on"}
            </Button>
          )}
        </div>
        {action.status}
      </CardContent>
    </Card>
  );
}

/** The signed-in person's sign-in passkeys, with Add a passkey. */
function YourPasskeys() {
  const mine = useConsole<{ count: number }>("passkeys");
  const sso = useConsole<{ sso: { domain: string } | null }>("session").data?.sso;
  const count = mine.data?.count ?? 0;
  const onAdded = mine.reload;
  const action = useAction();
  const [password, setPassword] = useState("");
  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base">Your passkeys: {count}</CardTitle>
        <CardDescription>
          {sso ? "Confirm admin changes with a passkey, YubiKey or Ledger." : "Sign in and approve admin changes with a passkey."} Add one on each device you use.
          {count > 0
            ? " Adding another asks for one you already have."
            : sso ? "" : " Your first passkey needs your password."}
        </CardDescription>
        <CardAction>
          <Button
            size="sm"
            variant="outline"
            disabled={action.busy || (count === 0 && !password && !sso)}
            onClick={() =>
              void action.run(async () => {
                const options = await consoleApi<CreateOptions & { proof: { kind: "passkey"; options: GetOptions } | { kind: "password" | "sso" } }>(
                  "passkeys/options",
                  "POST",
                );
                // Prove it is you before the new key: an existing passkey, or
                // your password when this is your first passkey.
                const proof =
                  options.proof.kind === "passkey"
                    ? { assertion: await getPasskey(options.proof.options) }
                    : options.proof.kind === "sso" ? {} : { password };
                const credential = await createPasskey(options);
                await consoleApi("passkeys", "POST", { credential, label: "Passkey", ...proof });
                setPassword("");
                onAdded();
                return sso ? "Passkey added." : "Passkey added. Use it next time you sign in.";
              })
            }
          >
            Add a passkey
          </Button>
        </CardAction>
      </CardHeader>
      <CardContent className="empty:hidden space-y-3">
        {count === 0 && !sso && (
          <div className="grid max-w-sm gap-2">
            <Label htmlFor="passkey-password">Your password</Label>
            <Input
              id="passkey-password"
              type="password"
              autoComplete="current-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
            />
          </div>
        )}
        {action.status}
      </CardContent>
    </Card>
  );
}

/**
 * Per-vault access picker: "All vaults" or any subset of the custody
 * catalog's vaults. Falls back to a comma-separated field when the catalog
 * cannot be read, so an admin is never stuck.
 */
function VaultPicker({ value, onChange, idPrefix }: { value: string[]; onChange: (next: string[]) => void; idPrefix: string }) {
  const custody = useCustody(null, {});
  const all = value.includes("*");
  if (!custody.catalog)
    return (
      <div className="grid max-w-md gap-2">
        <Label htmlFor={`${idPrefix}-text`}>Vault access (* for all, or comma-separated vault IDs)</Label>
        <Input id={`${idPrefix}-text`} value={value.join(", ")} onChange={(e) => onChange(vaultList(e.target.value))} />
      </div>
    );
  return (
    <fieldset className="space-y-2">
      <legend className="text-sm font-medium">Vault access</legend>
      <div className="flex flex-wrap gap-x-4 gap-y-2">
        <label htmlFor={`${idPrefix}-all`} className="flex items-center gap-2 text-sm">
          <input id={`${idPrefix}-all`} type="checkbox" checked={all} onChange={(e) => onChange(e.target.checked ? ["*"] : [])} />
          All vaults
        </label>
        {custody.catalog.vaults.map((v) => (
          <label key={v.vault_id} htmlFor={`${idPrefix}-${v.vault_id}`} className="flex items-center gap-2 text-sm">
            <input
              id={`${idPrefix}-${v.vault_id}`}
              type="checkbox"
              disabled={all}
              checked={all || value.includes(v.vault_id)}
              onChange={(e) =>
                onChange(e.target.checked ? [...value, v.vault_id] : value.filter((id) => id !== v.vault_id))
              }
            />
            {v.display_name || v.vault_id}
          </label>
        ))}
      </div>
    </fieldset>
  );
}

const statusLabel = (p: PersonView) =>
  p.status === "invited"
    ? p.invite_expires_at && p.invite_expires_at < nowSeconds()
      ? "Invitation expired"
      : "Invited"
    : p.status === "active"
      ? p.locked_until > nowSeconds()
        ? "Locked"
        : "Active"
      : "Offboarded";

/**
 * Offboard one person: end sessions and revoke console passkeys (disable),
 * then propose retiring their custody approval key, which applies only when
 * the administrative quorum signs it. Typing the username confirms.
 */
function OffboardDialog({ person, open, onOpenChange, onDone }: { person: PersonView; open: boolean; onOpenChange: (open: boolean) => void; onDone: () => void }) {
  const action = useAction();
  const [typed, setTyped] = useState("");
  return (
    <AlertDialog open={open} onOpenChange={(o) => (setTyped(""), onOpenChange(o))}>
      <AlertDialogContent>
        <AlertDialogHeader>
          <AlertDialogTitle>Offboard {person.display_name}?</AlertDialogTitle>
          <AlertDialogDescription asChild>
            <div className="space-y-2 text-sm">
              <p>{person.roles.map((r) => roleLabels[r]).join(" + ")}, {person.vaults.includes("*") ? "all vaults" : person.vaults.join(", ")}. This will:</p>
              <ul className="list-disc space-y-1 pl-5">
                <li>End {person.active_sessions} console session{person.active_sessions === 1 ? "" : "s"} and revoke {person.passkeys} sign-in passkey{person.passkeys === 1 ? "" : "s"}.</li>
                <li>Propose retiring their custody approval key. It keeps working until 2 admins sign the retirement.</li>
                <li>Keep their audit history.</li>
              </ul>
            </div>
          </AlertDialogDescription>
        </AlertDialogHeader>
        <div className="grid gap-2">
          <Label htmlFor="offboard-confirm">Type {person.username} to confirm</Label>
          <Input id="offboard-confirm" autoComplete="off" value={typed} onChange={(e) => setTyped(e.target.value)} />
        </div>
        {action.status}
        <AlertDialogFooter>
          <AlertDialogCancel>Cancel</AlertDialogCancel>
          <Button
            variant="destructive"
            disabled={typed !== person.username || action.busy}
            onClick={() =>
              void action.run(async () => {
                const r = await consoleApi<{ sessions_revoked: number; passkeys_revoked: number }>(`people/${person.user_id}/disable`, "POST");
                onDone();
                const done = `Offboarded: ${r.sessions_revoked} sessions ended, ${r.passkeys_revoked} passkeys revoked.`;
                try {
                  const proposals = (await custodyRequest("approval-credentials/retirements", {
                    method: "POST",
                    body: { person_id: person.user_id, reason: `offboarded ${person.username}` },
                  })) as { proposal_id: string }[];
                  for (const p of proposals) await custodyRequest(`configuration-proposals/${encodeURIComponent(p.proposal_id)}/reopen`, { method: "POST" });
                  return `${done} Their approval keys stop working once another admin approves it under Pending changes.`;
                } catch (e) {
                  // A custody service older than POST /v1/approval-credentials/retirements answers 404.
                  if (e instanceof CustodyRequestError && e.status === 404)
                    return `${done} Approval key NOT retired: this custody service has no retirement route. It keeps working until an admin quorum retires it by a configuration change.`;
                  return `${done} Approval key not retired: ${message(e)}`;
                }
              })
            }
          >
            Offboard {person.display_name}
          </Button>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}

/** Invite one person with roles and a per-vault access picker. */
function InviteSheet({ open, onOpenChange, onInvited }: { open: boolean; onOpenChange: (open: boolean) => void; onInvited: () => void }) {
  const action = useAction();
  const sso = useConsole<{ sso: { domain: string } | null }>("session").data?.sso;
  const [username, setUsername] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [inviteRoles, setInviteRoles] = useState<Role[]>(["viewer"]);
  const [vaults, setVaults] = useState<string[]>(["*"]);
  const [code, setCode] = useState<{ username: string; code: string; expires: number } | null>(null);
  return (
    <Sheet open={open} onOpenChange={(o) => (o || setCode(null), onOpenChange(o))}>
      <SheetContent className="overflow-y-auto sm:max-w-lg">
        <SheetHeader>
          <SheetTitle>Invite a person</SheetTitle>
          <SheetDescription>
            {sso
              ? `They sign in with their @${sso.domain} account. There is no code to send.`
              : "They create their own passkey when they accept. The code is shown once and expires in 24 hours."}{" "}
            Admin is never granted by invitation: invite them, then propose Admin for the quorum.
          </SheetDescription>
        </SheetHeader>
        <form
          className="space-y-4 px-4 pb-6"
          onSubmit={(e) => {
            e.preventDefault();
            void action.run(async () => {
              const r = await consoleApi<{ invite_code?: string; expires_at?: number }>("people", "POST", {
                username,
                display_name: displayName,
                roles: inviteRoles,
                vaults,
              });
              if (r.invite_code && r.expires_at) setCode({ username, code: r.invite_code, expires: r.expires_at });
              setUsername("");
              setDisplayName("");
              onInvited();
              return sso ? `Added ${username}. They can sign in now as ${username}@${sso.domain}.` : `Invited ${username}.`;
            });
          }}
        >
          <div className="grid gap-2">
            <Label htmlFor="invite-username">{sso ? "Company email" : "Username"}</Label>
            <div className="flex items-center gap-2">
              <Input id="invite-username" required value={username} onChange={(e) => setUsername(e.target.value)} />
              {sso && <span className="text-sm text-muted-foreground">@{sso.domain}</span>}
            </div>
          </div>
          <div className="grid gap-2">
            <Label htmlFor="invite-name">Display name</Label>
            <Input id="invite-name" required value={displayName} onChange={(e) => setDisplayName(e.target.value)} />
          </div>
          <RoleChoices value={inviteRoles} onChange={setInviteRoles} idPrefix="invite-role" />
          <VaultPicker value={vaults} onChange={setVaults} idPrefix="invite-vault" />
          <Button type="submit" disabled={action.busy || !vaults.length || !inviteRoles.length}>
            Create invitation
          </Button>
          {action.status}
          {code && (
            <Alert>
              <AlertTitle>One-time invitation code for {code.username}</AlertTitle>
              <AlertDescription className="space-y-2">
                <code className="block break-all bg-muted p-2 font-mono text-sm">{code.code}</code>
                <span>Expires {time(code.expires)}. It will not be shown again.</span>
                <Button type="button" size="sm" variant="outline" onClick={() => void navigator.clipboard.writeText(code.code)}>
                  <Copy aria-hidden="true" /> Copy code
                </Button>
              </AlertDescription>
            </Alert>
          )}
        </form>
      </SheetContent>
    </Sheet>
  );
}

/** Edit one person's roles and vault access; granting or removing Admin becomes a quorum proposal. */
function EditSheet({ person, principal, onOpenChange, onSaved }: { person: PersonView | null; principal: Principal; onOpenChange: (open: boolean) => void; onSaved: () => void }) {
  const action = useAction();
  const [editRoles, setEditRoles] = useState<Role[]>([]);
  const [vaults, setVaults] = useState<string[]>([]);
  useEffect(() => {
    if (person) {
      setEditRoles(person.roles);
      setVaults(person.vaults);
    }
  }, [person]);
  const adminChange = person ? person.roles.includes("security_admin") !== editRoles.includes("security_admin") : false;
  return (
    <Sheet open={person !== null} onOpenChange={onOpenChange}>
      <SheetContent className="overflow-y-auto sm:max-w-lg">
        {person && (
          <>
            <SheetHeader>
              <SheetTitle>{person.display_name}</SheetTitle>
              <SheetDescription>
                Every authority this person holds, reviewed separately. Disabling sign-in cannot revoke signatures already issued.
              </SheetDescription>
            </SheetHeader>
            <div className="space-y-6 px-4 pb-6">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Authority</TableHead>
                    <TableHead>State</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {authorities(person).map((a) => (
                    <TableRow key={a.row}>
                      <TableCell className="whitespace-normal font-medium" title={a.detail}>{a.row}</TableCell>
                      <TableCell className="whitespace-normal">
                        <Badge variant="outline" className={a.tone ? tone[a.tone] : ""}>{a.state}</Badge>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
              {person.user_id === principal.user_id ? (
                <p className="text-sm text-muted-foreground">Another admin must change your own roles or offboard you.</p>
              ) : person.status !== "disabled" && can(principal, "people.manage") ? (
                <form
                  className="space-y-4"
                  onSubmit={(e) => {
                    e.preventDefault();
                    void action.run(async () => {
                      if (adminChange) {
                        const change = await consoleApi<AdminChange>("admin-changes", "POST", { kind: "role", user_id: person.user_id, roles: editRoles, vaults });
                        onSaved();
                        return change.status === "applied"
                          ? `${change.summary}: applied; you were the whole quorum.`
                          : `${change.summary}: proposed. It applies after ${change.required} admins approve (yours counts as one).`;
                      }
                      await consoleApi(`people/${person.user_id}`, "PUT", { roles: editRoles, vaults });
                      onSaved();
                      return `Saved roles and vault access for ${person.display_name}.`;
                    });
                  }}
                >
                  <RoleChoices value={editRoles} onChange={setEditRoles} idPrefix="edit-role" />
                  <VaultPicker value={vaults} onChange={setVaults} idPrefix="edit-vault" />
                  {adminChange && (
                    <Alert>
                      <AlertTitle>Admin needs a quorum</AlertTitle>
                      <AlertDescription>This becomes a pending change. A second admin approves it with a passkey.</AlertDescription>
                    </Alert>
                  )}
                  <div className="flex flex-wrap gap-3">
                    <Button type="submit" disabled={action.busy || !vaults.length}>{adminChange ? "Propose admin change" : "Save"}</Button>
                    <Button
                      type="button"
                      variant="outline"
                      disabled={action.busy}
                      onClick={() =>
                        void action.run(async () => {
                          const r = await consoleApi<{ sessions_revoked: number }>(`people/${person.user_id}/revoke-sessions`, "POST");
                          onSaved();
                          return `Revoked ${r.sessions_revoked} console sessions. Other authorities are unchanged.`;
                        })
                      }
                    >
                      Revoke sessions
                    </Button>
                  </div>
                  {action.status}
                </form>
              ) : null}
            </div>
          </>
        )}
      </SheetContent>
    </Sheet>
  );
}

/**
 * Team & access (`/team`, `/team/pending`). Every signed-in member sees
 * their own passkeys; people with `admin.read` also see the team, and those
 * with `people.manage` invite, edit and offboard. `/team/pending` lists the
 * admin changes waiting for a quorum. The server enforces each rule.
 */
export function TeamView({ principal, pending }: { principal: Principal; pending: boolean }) {
  const readTeam = can(principal, "admin.read");
  const manage = can(principal, "people.manage");
  const people = useConsole<PersonView[]>("people", readTeam);
  const changes = useConsole<AdminChange[]>("admin-changes", readTeam);
  const [inviting, setInviting] = useState(false);
  const [editing, setEditing] = useState("");
  const [offboarding, setOffboarding] = useState("");
  const waiting = changes.data?.filter((c) => c.status === "pending") ?? [];
  const names = new Map((people.data ?? []).map((p) => [p.user_id, p.display_name]));
  const offboarded = new Set((people.data ?? []).filter((p) => p.status === "disabled").map((p) => p.user_id));
  const reload = () => (people.reload(), changes.reload());
  const header = (
    <div className="flex flex-wrap items-start justify-between gap-3">
      <div className="space-y-1">
        {pending && <h2 className="font-heading text-2xl">Pending admin changes</h2>}
        <p className="max-w-2xl text-muted-foreground">
          {pending
            ? "Changes take effect after 2 admins approve, each with a passkey. The person being changed cannot approve."
            : `${people.data ? `${people.data.length} ${people.data.length === 1 ? "person" : "people"}. ` : ""}Console roles decide what each person can do here; approving on chain still needs the approver's own key.`}
        </p>
      </div>
      {readTeam && (
        <div className="flex flex-wrap gap-2">
          {pending ? (
            <Button asChild variant="outline"><Link href="/team">Back to team</Link></Button>
          ) : (
            <Button asChild variant="outline"><Link href="/team/pending">Pending changes ({waiting.length})</Link></Button>
          )}
          {manage && !pending && <Button onClick={() => setInviting(true)}>Invite person</Button>}
        </div>
      )}
    </div>
  );
  if (pending)
    return (
      <div className="space-y-6">
        {header}
        <AdminKeys principal={principal} changes={changes.data} waitingOnly />
        {readTeam ? <AdminChanges principal={principal} changes={changes} names={names} offboarded={offboarded} onApplied={people.reload} /> : <Notice title="Read-only">Pending admin changes are visible to admins and auditors.</Notice>}
      </div>
    );
  const editPerson = people.data?.find((p) => p.user_id === editing) ?? null;
  const offPerson = people.data?.find((p) => p.user_id === offboarding) ?? null;
  return (
    <div className="space-y-6">
      {header}
      {waiting.length > 0 && (
        <Alert>
          <AlertTitle>{waiting.length} admin change{waiting.length === 1 ? " is" : "s are"} waiting</AlertTitle>
          <AlertDescription>
            {waiting.map((c) => `${c.summary} (${c.approvals.length} of ${c.required})`).join(". ")}.{" "}
            <Link className="underline underline-offset-4" href="/team/pending">Review</Link>
          </AlertDescription>
        </Alert>
      )}
      {readTeam && people.error && <Problem title="People unavailable">{people.error}</Problem>}
      {readTeam && people.data && (
        <Card>
          <CardContent>
            <Table>
              <TableCaption>{people.data.length} console {people.data.length === 1 ? "account" : "accounts"}</TableCaption>
              <TableHeader>
                <TableRow>
                  <TableHead>Person</TableHead>
                  <TableHead>Role</TableHead>
                  <TableHead>Vaults</TableHead>
                  <TableHead>Status</TableHead>
                  <TableHead>Passkeys</TableHead>
                  <TableHead><span className="sr-only">Actions</span></TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {people.data.map((p) => (
                  <TableRow key={p.user_id}>
                    <TableCell className="whitespace-normal">
                      <div className="font-medium">{p.display_name}</div>
                      <div className="text-xs text-muted-foreground">{p.username}</div>
                    </TableCell>
                    <TableCell className="whitespace-normal">{p.roles.map((r) => roleLabels[r]).join(" + ")}</TableCell>
                    <TableCell className="whitespace-normal">{p.vaults.includes("*") ? "All vaults" : p.vaults.join(", ")}</TableCell>
                    <TableCell>
                      <Badge variant="outline" className={p.status === "active" ? tone.success : p.status === "invited" ? tone.attention : ""}>
                        {statusLabel(p)}
                      </Badge>
                    </TableCell>
                    <TableCell>{p.passkeys}</TableCell>
                    <TableCell className="text-right">
                      {p.status === "disabled" ? (
                        <span className="text-sm text-muted-foreground">Record kept</span>
                      ) : (
                        <div className="flex justify-end gap-2">
                          <Button size="sm" variant="ghost" aria-label={`Edit ${p.display_name}`} onClick={() => setEditing(p.user_id)}>Edit</Button>
                          {manage && p.user_id !== principal.user_id && (
                            <Button size="sm" variant="ghost" aria-label={`${p.status === "invited" ? "Revoke" : "Offboard"} ${p.display_name}`} onClick={() => setOffboarding(p.user_id)}>
                              {p.status === "invited" ? "Revoke" : "Offboard"}
                            </Button>
                          )}
                        </div>
                      )}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </CardContent>
        </Card>
      )}
      {readTeam && !people.data && !people.error && <p className="text-sm text-muted-foreground">Loading people…</p>}
      <YourPasskeys />
      <ApprovalKeys principal={principal} />
      <AdminKeys principal={principal} changes={changes.data} onProposed={changes.reload} />
      {!readTeam && (
        <Notice title="Your access">
          You are {principal.roles.map((r) => roleLabels[r]).join(" + ")} on{" "}
          {principal.vaults.includes("*") ? "all vaults" : principal.vaults.join(", ")}. Admins and auditors see the team.
        </Notice>
      )}
      {manage && <InviteSheet open={inviting} onOpenChange={setInviting} onInvited={people.reload} />}
      <EditSheet person={editPerson} principal={principal} onOpenChange={(o) => o || setEditing("")} onSaved={reload} />
      {offPerson && (
        <OffboardDialog person={offPerson} open onOpenChange={(o) => o || setOffboarding("")} onDone={people.reload} />
      )}
    </div>
  );
}

const simulated = (r: CustodyIntentRecord): SimulatedIntent => ({
  intent_id: r.intent.intent_id,
  external_reference: r.intent.external_reference,
  vault_id: r.intent.vault_id,
  asset_id: r.intent.operation.asset_transfer.asset_id,
  destination_id: r.intent.operation.asset_transfer.destination_id,
  purpose: r.intent.purpose,
  amount_base_units: r.intent.operation.asset_transfer.amount_base_units,
  max_network_fee_base_units: r.intent.constraints.max_network_fee_base_units,
  created_at: r.intent.created_at,
});

const outcome = (o: ReturnType<typeof simulate>[number]["active"]) =>
  o.decision === "deny"
    ? `Denied: ${o.reasons.join(", ")}`
    : `Rule ${o.rule_id}: ${o.required_approvals} approval${o.required_approvals === 1 ? "" : "s"}`;

type DraftRecord = PolicyDraft & { revision: number };

function PoliciesSection({ principal }: { principal: Principal }) {
  const drafts = useConsole<DraftRecord[]>("policy-drafts");
  // The custody state of every proposed draft, so the list says what happened to it.
  const [outcomes, setOutcomes] = useState<Record<string, unknown>>({});
  useEffect(() => {
    let live = true;
    for (const d of drafts.data ?? [])
      if (d.status === "proposed" && d.proposal_id)
        custodyRequest(`configuration-proposals/${encodeURIComponent(d.proposal_id)}`)
          .then((p) => live && setOutcomes((all) => ({ ...all, [d.draft_id]: (p as CustodyProposal).state })))
          .catch(() => undefined);
    return () => {
      live = false;
    };
  }, [drafts.data]);
  const draftStatus = (d: DraftRecord): [string, string] => {
    if (d.status === "draft") return ["Draft, not active", tone.attention];
    if (d.status === "withdrawn") return ["Withdrawn", ""];
    const state = outcomes[d.draft_id];
    if (activeReceipt(state)) return ["In force", tone.success];
    if (rejectedReason(state) !== null) return ["Rejected by the custody service", tone.danger];
    if (scheduledAt(state) !== null) return ["Signed, scheduled", tone.attention];
    return ["Proposed, awaiting signatures", ""];
  };
  const custody = useCustody(principal, { intents: true });
  const action = useAction();
  const author = can(principal, "config.request");
  const [title, setTitle] = useState("");
  const [openId, setOpenId] = useState("");
  const open = drafts.data?.find((d) => d.draft_id === openId) ?? null;
  const [text, setText] = useState("");
  useEffect(() => {
    if (open) setText(JSON.stringify(open.content, null, 2));
  }, [open]);
  const active = custody.catalog ? (custody.catalog.policy as unknown as ActivePolicy) : null;
  const context = useMemo(
    () =>
      custody.catalog && {
        vaults: custody.catalog.vaults.map((v) => v.vault_id),
        assets: custody.catalog.assets.map((a) => a.asset_id),
        destinations: [...new Set(custody.catalog.destinations.map((d) => d.destination_id))],
      },
    [custody.catalog],
  );
  const parsed = useMemo(() => {
    if (!open || !context) return null;
    try {
      const value: unknown = JSON.parse(text);
      const errors = validateDraft(value, context);
      return { value: value as PolicyContent, errors };
    } catch {
      return { value: null, errors: ["The draft is not valid JSON."] };
    }
  }, [text, open, context]);
  const review = useMemo(() => {
    if (!active || !parsed?.value || parsed.errors.length) return null;
    const base = contentOf(active);
    return {
      changes: diffPolicies(base, parsed.value),
      simulation: simulate(base, parsed.value, custody.records.map(simulated)),
    };
  }, [active, parsed, custody.records]);

  const proposeBlocked = !open || !active
    ? "The active policy is unavailable."
    : active.policy_epoch !== open.base_policy_epoch
      ? `Stale base: this draft started from epoch ${open.base_policy_epoch} and epoch ${active.policy_epoch} is active. Start a new draft.`
      : !parsed?.value || parsed.errors.length > 0
        ? "Fix the validation errors first."
        : JSON.stringify(parsed.value) !== JSON.stringify(open.content)
          ? "Save the draft first; the saved version is what gets proposed."
          : review && review.changes.length === 0
            ? "The draft does not change the active policy."
            : null;
  if (drafts.error) return <Problem title="Policy drafts unavailable">{drafts.error}</Problem>;
  return (
    <div className="space-y-6">
      {custody.error && <Problem title="Active policy unavailable">{custody.error}</Problem>}
      {active && (
        <Card>
          <CardHeader>
            <CardDescription>Active policy · signed by the administrative quorum</CardDescription>
            <CardTitle>{active.policy_id}</CardTitle>
            <CardDescription>
              Epoch {active.policy_epoch} · activation epoch {active.activation_epoch} ·
              allowlist version {active.allowlist_version} ·{" "}
              {active.administrative_signatures.length} administrative signatures ·
              hard denials dominate, then the first matching rule applies.
            </CardDescription>
          </CardHeader>
          <CardContent>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Rule</TableHead>
                  <TableHead>Scope</TableHead>
                  <TableHead>Per operation</TableHead>
                  <TableHead>Approvals</TableHead>
                  <TableHead>Rolling limits</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {active.rules.map((rule) => (
                  <TableRow key={rule.rule_id}>
                    <TableCell className="whitespace-normal font-mono text-xs">{rule.rule_id}</TableCell>
                    <TableCell className="whitespace-normal text-xs">
                      vaults {rule.vaults.join(", ") || "any"} · assets {rule.assets.join(", ") || "any"} ·
                      destinations {rule.destinations.join(", ") || "any"} · purposes {rule.purposes.join(", ") || "any"}
                    </TableCell>
                    <TableCell className="whitespace-normal font-mono text-xs">
                      ≤ {rule.max_amount_per_operation}; fee ≤ {rule.max_native_fee_per_operation}
                    </TableCell>
                    <TableCell className="whitespace-normal">
                      {rule.required_approvals} ({rule.approval_roles.join(", ") || "no role"})
                      {rule.exclude_proposer ? ", proposer excluded" : ""}
                    </TableCell>
                    <TableCell className="whitespace-normal font-mono text-xs">
                      {rule.rolling_limits.map((l) => `${l.max_outflow_base_units}/${l.window_seconds}s`).join("; ") || "none"}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </CardContent>
        </Card>
      )}

      {action.status}

      <Card>
        <CardHeader>
          <CardTitle className="text-base">Drafts</CardTitle>
          <CardDescription>
            A draft copies the active policy and is checked, compared and
            simulated here. Proposing it sends it to the custody service as
            the next epoch; it becomes active only after two admins approve
            it and the custody administrators sign it.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          {!drafts.data ? (
            <p className="text-sm text-muted-foreground">Loading drafts…</p>
          ) : drafts.data.length === 0 ? (
            <p className="text-sm text-muted-foreground">No drafts yet.</p>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Draft</TableHead>
                  <TableHead>Base</TableHead>
                  <TableHead>Status</TableHead>
                  <TableHead>Updated</TableHead>
                  <TableHead><span className="sr-only">Open</span></TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {drafts.data.map((d) => (
                  <TableRow key={d.draft_id}>
                    <TableCell className="whitespace-normal">
                      <div className="font-medium">{d.title}</div>
                      <div className="font-mono text-xs text-muted-foreground">{d.draft_id}</div>
                    </TableCell>
                    <TableCell className="whitespace-normal text-sm">
                      {d.base_policy_id} epoch {d.base_policy_epoch}
                      {d.status === "draft" && active && active.policy_epoch !== d.base_policy_epoch && (
                        <Badge variant="outline" className={`ml-2 ${tone.danger}`}>Stale base</Badge>
                      )}
                    </TableCell>
                    <TableCell className="whitespace-normal">
                      <Badge variant="outline" className={draftStatus(d)[1]}>
                        {draftStatus(d)[0]}
                      </Badge>
                    </TableCell>
                    <TableCell className="whitespace-normal text-sm">{time(d.updated_at)}</TableCell>
                    <TableCell className="whitespace-normal">
                      <Button size="sm" variant="outline" aria-label={`Review draft ${d.title}`} onClick={() => setOpenId(d.draft_id)}>
                        Review
                      </Button>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
          {author && (
            <form
              className="flex flex-wrap items-end gap-3"
              onSubmit={(e) => {
                e.preventDefault();
                void action.run(async () => {
                  const d = await consoleApi<DraftRecord>("policy-drafts", "POST", { title });
                  setTitle("");
                  drafts.reload();
                  setOpenId(d.draft_id);
                  return `Draft ${d.draft_id} created from epoch ${d.base_policy_epoch}.`;
                });
              }}
            >
              <div className="space-y-2">
                <Label htmlFor="draft-title">New draft title</Label>
                <Input id="draft-title" required value={title} onChange={(e) => setTitle(e.target.value)} className="w-72" />
              </div>
              <Button type="submit" disabled={action.busy || !active}>Start draft from active policy</Button>
            </form>
          )}
        </CardContent>
      </Card>

      {open && (
        <Card>
          <CardHeader>
            <CardTitle className="text-base">{open.title}</CardTitle>
            <CardDescription>
              {open.status === "draft" && author
                ? "Edit the restricted policy content. Validation runs here and again on the server. "
                : "Read-only. "}
              The diff and simulation compare against the active epoch{" "}
              {active?.policy_epoch ?? "(unavailable)"}.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-6">
            {open.status !== "draft" && (
              <Alert>
                <LockKeyhole aria-hidden="true" />
                <AlertTitle>{open.status === "proposed" ? "Locked: proposed to the administrative quorum" : "Locked: withdrawn"}</AlertTitle>
                <AlertDescription>
                  {open.status === "proposed"
                    ? `This content was sent as custody proposal ${open.proposal_id} and can no longer be edited, withdrawn or proposed again. To change it, start a new draft from the active policy.`
                    : "A withdrawn draft can no longer be edited or proposed. Start a new draft from the active policy."}
                </AlertDescription>
              </Alert>
            )}
            <div className="space-y-2">
              <Label htmlFor="draft-content">Draft content (JSON{open.status !== "draft" ? ", read-only" : ""})</Label>
              <Textarea
                id="draft-content"
                className="min-h-64 font-mono text-xs"
                value={text}
                readOnly={!author || open.status !== "draft"}
                onChange={(e) => setText(e.target.value)}
              />
            </div>
            {parsed && parsed.errors.length > 0 && (
              <Problem title={`${parsed.errors.length} validation error${parsed.errors.length === 1 ? "" : "s"}`}>
                <ul className="list-disc pl-5">
                  {parsed.errors.map((e) => (
                    <li key={e}>{e}</li>
                  ))}
                </ul>
              </Problem>
            )}
            {review && (
              <>
                <div className="space-y-2">
                  <h3 className="font-medium">Before and after</h3>
                  {review.changes.some((c) => c.expands) && (
                    <Alert className={tone.attention}>
                      <AlertTriangle aria-hidden="true" />
                      <AlertTitle>Privilege expansion</AlertTitle>
                      <AlertDescription>
                        {review.changes.filter((c) => c.expands).length} change(s)
                        widen what can be sent or reduce the approvals needed.
                      </AlertDescription>
                    </Alert>
                  )}
                  {review.changes.length === 0 ? (
                    <p className="text-sm text-muted-foreground">No difference from the active policy.</p>
                  ) : (
                    <Table>
                      <TableHeader>
                        <TableRow>
                          <TableHead>Scope</TableHead>
                          <TableHead>Field</TableHead>
                          <TableHead>Current</TableHead>
                          <TableHead>Proposed</TableHead>
                          <TableHead>Effect</TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {review.changes.map((c) => (
                          <TableRow key={`${c.scope}-${c.field}`}>
                            <TableCell className="whitespace-normal">{c.scope}</TableCell>
                            <TableCell className="whitespace-normal font-mono text-xs">{c.field}</TableCell>
                            <TableCell className="whitespace-normal font-mono text-xs">{c.before}</TableCell>
                            <TableCell className="whitespace-normal font-mono text-xs">{c.after}</TableCell>
                            <TableCell className="whitespace-normal">
                              {c.expands ? (
                                <Badge variant="outline" className={tone.attention}>Expands</Badge>
                              ) : (
                                <Badge variant="outline">Narrows or neutral</Badge>
                              )}
                            </TableCell>
                          </TableRow>
                        ))}
                      </TableBody>
                    </Table>
                  )}
                </div>
                <div className="space-y-2">
                  <h3 className="font-medium">Simulation against persisted intents</h3>
                  <p className="text-sm text-muted-foreground">
                    Explanation, not proof of safety: rolling limits need live
                    exposure and are not checked; the kernel decides.
                  </p>
                  {custody.records.length === 0 ? (
                    <p className="text-sm text-muted-foreground">No persisted intents to simulate.</p>
                  ) : (
                    <Table>
                      <TableHeader>
                        <TableRow>
                          <TableHead>Intent</TableHead>
                          <TableHead>Active policy</TableHead>
                          <TableHead>Draft</TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {review.simulation.map((row) => (
                          <TableRow key={row.intent.intent_id}>
                            <TableCell className="whitespace-normal">
                              <div>{row.intent.external_reference}</div>
                              <div className="font-mono text-xs text-muted-foreground">
                                {row.intent.amount_base_units} {row.intent.asset_id} → {row.intent.destination_id}
                              </div>
                            </TableCell>
                            <TableCell className="whitespace-normal text-sm">{outcome(row.active)}</TableCell>
                            <TableCell className="whitespace-normal text-sm">
                              {outcome(row.draft)}
                              {row.loosens && (
                                <Badge variant="outline" className={`ml-2 ${tone.attention}`}>Loosens</Badge>
                              )}
                            </TableCell>
                          </TableRow>
                        ))}
                      </TableBody>
                    </Table>
                  )}
                </div>
              </>
            )}
            {open.status === "proposed" && open.proposal_id && (
              <div className="space-y-2">
                <h3 className="font-medium">Custody proposal {open.proposal_id}</h3>
                <p className="text-sm text-muted-foreground">
                  Approve or reject it at{" "}
                  <Link className="underline" href="/team/pending">
                    Team &amp; access → Pending changes
                  </Link>
                  . The active policy changes only when the custody service reports it in force.
                </p>
                <CustodyProposalDetails proposalId={open.proposal_id} />
              </div>
            )}
            {author && open.status === "draft" && (
              <div className="flex flex-wrap gap-3">
                <Button
                  disabled={action.busy || !parsed?.value || parsed.errors.length > 0}
                  onClick={() =>
                    void action.run(async () => {
                      await consoleApi(`policy-drafts/${open.draft_id}`, "PUT", {
                        content: parsed!.value,
                        base_revision: open.revision,
                      });
                      drafts.reload();
                      return "Draft saved. The active policy is unchanged.";
                    })
                  }
                >
                  Save draft
                </Button>
                <Button
                  variant="outline"
                  disabled={action.busy}
                  onClick={() =>
                    void action.run(async () => {
                      await consoleApi(`policy-drafts/${open.draft_id}/withdraw`, "POST", {
                        base_revision: open.revision,
                      });
                      drafts.reload();
                      return "Draft withdrawn.";
                    })
                  }
                >
                  Withdraw draft
                </Button>
                <Button
                  variant="secondary"
                  aria-describedby="propose-reason"
                  disabled={action.busy || !!proposeBlocked}
                  onClick={() =>
                    void action.run(async () => {
                      const reply = (await custodyRequest(`policy-drafts/${open.draft_id}/propose`, { method: "POST" })) as {
                        proposal: { proposal_id: string; policy_epoch?: number };
                        change: AdminChange | null;
                      };
                      drafts.reload();
                      return `Proposed as ${reply.proposal.proposal_id}. ${
                        !reply.change ? "It waits for Admin keys: sign it at Team & access → Pending changes." : reply.change.status === "applied" ? "The admin quorum is met." : "Another admin approves it at Team & access → Pending changes."
                      } The active policy is unchanged until then.`;
                    })
                  }
                >
                  Propose to administrative quorum
                </Button>
                <p id="propose-reason" className="w-full text-xs text-muted-foreground">
                  {proposeBlocked ??
                    "Sends this draft as the next policy epoch. Two admins approve it with passkeys, the custody administrators sign it, and a widening change then waits for the policy's delay before it activates."}
                </p>
              </div>
            )}
          </CardContent>
        </Card>
      )}
    </div>
  );
}

function CustodyState({ custody }: { custody: CustodyFacts }) {
  if (custody.loading) return <p className="text-sm text-muted-foreground">Loading custody facts…</p>;
  if (custody.error) return <Problem title="Custody facts unavailable">{custody.error}</Problem>;
  if (custody.exportError) return <Notice title="Operational records unavailable">{custody.exportError}</Notice>;
  return null;
}

function SignersSection({ principal }: { principal: Principal }) {
  const custody = useCustody(principal, { exported: true });
  const { catalog, exported } = custody;
  return (
    <div className="space-y-6">
      <CustodyState custody={custody} />
      {exported && (
        <Card>
          <CardHeader>
            <CardDescription>D1 authorization authority</CardDescription>
            <CardTitle>Epoch {exported.authority.authority_epoch} · commit {exported.authority.commit_sequence}</CardTitle>
            <CardDescription className="break-all font-mono text-xs">
              state hash {exported.authority.state_hash}
            </CardDescription>
          </CardHeader>
        </Card>
      )}
      {catalog && (
        <Card>
          <CardHeader>
            <CardTitle className="text-base">Chain profiles and signing wallets</CardTitle>
            <CardDescription>
              From the enrolled catalog. Development stack: EVM uses a 1-of-1
              development key and Solana 2-of-3 FROST under one OS account;
              neither is a production domain separation.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Profile</TableHead>
                  <TableHead>Adapter</TableHead>
                  <TableHead>Network</TableHead>
                  <TableHead>Wallets</TableHead>
                  <TableHead>Index cursor</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {catalog.profiles.map((p) => {
                  const cursor = exported?.cursors.find((c) => c.chain_profile_id === p.chain_profile_id);
                  return (
                    <TableRow key={p.chain_profile_id}>
                      <TableCell className="whitespace-normal">
                        <div className="font-medium">{p.display_name}</div>
                        <div className="font-mono text-xs text-muted-foreground">{p.chain_profile_id}</div>
                      </TableCell>
                      <TableCell className="whitespace-normal">{p.adapter_id}</TableCell>
                      <TableCell className="whitespace-normal font-mono text-xs">{p.network_id}</TableCell>
                      <TableCell className="whitespace-normal font-mono text-xs">
                        {catalog.wallets
                          .filter((w) => w.chain_profile_id === p.chain_profile_id)
                          .map((w) => w.chain_wallet_id)
                          .join(", ") || "none"}
                      </TableCell>
                      <TableCell className="whitespace-normal text-sm">
                        {cursor
                          ? `scanned ${cursor.last_scanned_height ?? "none"} · finalized ${cursor.finalized_height} · ${cursor.monitored_addresses} addresses · ${time(cursor.updated_at)}`
                          : "No cursor"}
                      </TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
            <div>
              <h3 className="mb-2 text-sm font-medium">Backend limits</h3>
              <dl className="grid gap-2 text-sm md:grid-cols-2">
                {Object.entries(catalog.backend_limits).map(([k, v]) => (
                  <div key={k} className="flex justify-between gap-4 border px-3 py-2">
                    <dt className="text-muted-foreground">{k}</dt>
                    <dd className="font-mono">{v}</dd>
                  </div>
                ))}
              </dl>
            </div>
          </CardContent>
        </Card>
      )}
      <SignerRosterCard />
      <SignerTrustCard principal={principal} />
      <FreezeSection principal={principal} />
    </div>
  );
}

/** A freeze in force, as `custody-api/v1/freezes` lists it. */
type FreezeView = { scope: "global" | { vault: { vault_id: string } }; at_commit_sequence: number; by: string; reason: string; unfreeze_hash: string };
const freezeKey = (f: FreezeView) => (f.scope === "global" ? "global" : f.scope.vault.vault_id);
/** The custody bridge path of a freeze scope: `freezes/global` or `freezes/vaults/{id}`. */
const freezePath = (key: string) => (key === "global" ? "freezes/global" : `freezes/vaults/${encodeURIComponent(key)}`);
const finalStates = new Set(["FINALIZED_SUCCESS", "FINALIZED_FAILURE", "REJECTED", "APPROVAL_EXPIRED", "ABORTED_BEFORE_ISSUANCE", "DEFINITIVELY_INVALIDATED"]);

/** Freezes in force; `reload()` reads them again. */
function useFreezes() {
  const [data, setData] = useState<FreezeView[] | null>(null);
  const [error, setError] = useState("");
  const [version, setVersion] = useState(0);
  useEffect(() => {
    let live = true;
    custodyRequest("freezes")
      .then((v) => live && (setData(v as FreezeView[]), setError("")))
      .catch((e) => live && setError(message(e)));
    return () => {
      live = false;
    };
  }, [version]);
  return { data, error, reload: useCallback(() => setVersion((v) => v + 1), []) };
}

/**
 * RFC 004 F8 emergency freeze: what is frozen now and since which ordered
 * commit point, a freeze or global halt with its reason and consequences,
 * the operations whose signature may already exist (a freeze does not stop
 * them), and a lift request that needs the admin quorum.
 */
function FreezeSection({ principal }: { principal: Principal }) {
  const freezes = useFreezes();
  const custody = useCustody(principal, { intents: true });
  const action = useAction();
  const responder = can(principal, "freeze.respond") && principal.vaults.includes("*");
  const manage = can(principal, "people.manage");
  const changes = useConsole<AdminChange[]>("admin-changes", can(principal, "admin.read"));
  /** The pending or approved lift request for exactly this freeze, if any. */
  const liftChange = (f: FreezeView) =>
    changes.data?.find(
      (c) =>
        (c.status === "pending" || c.status === "applied") &&
        c.action.kind === "unfreeze" &&
        c.action.scope === freezeKey(f) &&
        c.action.at_commit_sequence === f.at_commit_sequence,
    );
  const [target, setTarget] = useState("");
  const [reason, setReason] = useState("");
  const [understood, setUnderstood] = useState(false);
  const [outstanding, setOutstanding] = useState<{ intent_id: string; vault_id: string; lifecycle: string }[] | null>(null);
  /** Why the exposure is unknown; an unread inventory is never shown as empty. */
  const [exposureError, setExposureError] = useState("");
  // Operations whose signature may exist and that are not final: a freeze
  // stops new releases only. In-flight or lost dispatches count too.
  useEffect(() => {
    let live = true;
    setOutstanding(null);
    setExposureError("");
    if (custody.loading) return;
    if (custody.error) {
      setExposureError(custody.error);
      return;
    }
    (async () => {
      const out: { intent_id: string; vault_id: string; lifecycle: string }[] = [];
      for (const r of custody.records.filter(signatureMayExist)) {
        const op = (await custodyRequest(`operations/${encodeURIComponent(r.built.candidate.operation_family_id)}`)) as { lifecycle: string };
        if (finalStates.has(op.lifecycle)) continue;
        const lifecycle = r.issuance ? op.lifecycle : `dispatch ${r.last_error?.code === "ISSUANCE_UNCERTAIN" ? "outcome unknown" : "in flight"}, no issuance recorded`;
        out.push({ intent_id: r.intent.intent_id, vault_id: r.intent.vault_id, lifecycle });
      }
      if (live) setOutstanding(out);
    })().catch((e) => live && setExposureError(message(e)));
    return () => {
      live = false;
    };
  }, [custody.records, custody.loading, custody.error]);
  const vaults = custody.catalog?.vaults ?? [];
  const frozen = new Set((freezes.data ?? []).map(freezeKey));
  const scopeLabel = (key: string) => (key === "global" ? "every vault (global halt)" : `vault ${vaults.find((v) => v.vault_id === key)?.display_name ?? key}`);
  const affected = (outstanding ?? []).filter((o) => target === "global" || o.vault_id === target);
  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base">Emergency freeze and halt</CardTitle>
        <CardDescription>
          A freeze stops new reservations and signature releases after its
          commit point. It is not a chain cancellation: operations whose
          signature may already exist can still settle. Lifting a freeze
          needs two admins.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-5">
        {freezes.error && <Problem title="Freezes unavailable">{freezes.error}</Problem>}
        {freezes.data && freezes.data.length === 0 && (
          <p className="text-sm text-muted-foreground">Nothing is frozen. New issuance runs under the active policy.</p>
        )}
        {freezes.data?.map((f) => (
          <div key={freezeKey(f)} className="space-y-2 border border-destructive/40 p-4">
            <div className="flex flex-wrap items-center gap-2">
              <Badge variant="outline" className={tone.danger}>Frozen</Badge>
              <span className="font-medium">{scopeLabel(freezeKey(f))}</span>
            </div>
            <dl className="grid gap-x-4 gap-y-1 text-sm md:grid-cols-[max-content_minmax(0,1fr)]">
              <dt className="text-muted-foreground">Commit point</dt>
              <dd>Authority commit {f.at_commit_sequence}: releases committed before it stand</dd>
              <dt className="text-muted-foreground">Responder</dt>
              <dd className="font-mono text-xs">{f.by}</dd>
              <dt className="text-muted-foreground">Reason</dt>
              <dd className="break-words">{f.reason}</dd>
              <dt className="text-muted-foreground">Lift hash</dt>
              <dd className="break-all font-mono text-xs">{f.unfreeze_hash}</dd>
            </dl>
            {liftChange(f)?.status === "pending" && (
              <p className="text-sm">
                Lift requested: {liftChange(f)!.approvals.length} of {liftChange(f)!.required} admin approvals. Another
                admin approves it at Team &amp; access → Pending changes; the freeze stays until then.
              </p>
            )}
            {liftChange(f)?.status === "applied" && (
              <div className="flex flex-wrap items-center gap-3">
                <p className="text-sm">The admin quorum approved lifting exactly this freeze. It stays in force until it is lifted.</p>
                {manage && (
                  <Button
                    size="sm"
                    disabled={action.busy}
                    onClick={() =>
                      void action.run(async () => {
                        try {
                          const r = (await custodyRequest(`${freezePath(freezeKey(f))}/lift`, { method: "POST" })) as { commit_sequence: number };
                          return `Lifted ${scopeLabel(freezeKey(f))} at authority commit ${r.commit_sequence}.`;
                        } finally {
                          freezes.reload();
                          changes.reload();
                        }
                      })
                    }
                  >
                    Lift freeze
                  </Button>
                )}
              </div>
            )}
            {manage && !liftChange(f) && (
              <Button
                size="sm"
                variant="outline"
                disabled={action.busy}
                onClick={() =>
                  void action.run(async () => {
                    const reply = (await custodyRequest(`${freezePath(freezeKey(f))}/lift-request`, { method: "POST" })) as { change: AdminChange | null };
                    changes.reload();
                    if (!reply.change) return "It waits for Admin keys: sign it at Team & access → Pending changes.";
                    return reply.change.status === "applied"
                      ? "The admin quorum already approved this lift. Lift it from Team & access → Pending changes."
                      : `Lift requested (${reply.change.approvals.length} of ${reply.change.required}). Another admin approves it at Team & access → Pending changes; the freeze stays until then.`;
                  })
                }
              >
                Request lift
              </Button>
            )}
          </div>
        ))}
        {responder ? (
          <form
            className="space-y-3 border p-4"
            onSubmit={(e) => {
              e.preventDefault();
              void action.run(async () => {
                const r = (await custodyRequest(freezePath(target), { method: "POST", body: { reason } })) as { commit_sequence: number; scope: unknown };
                setTarget("");
                setReason("");
                setUnderstood(false);
                freezes.reload();
                return `${target === "global" ? "Halted every vault" : `Froze ${scopeLabel(target)}`} at authority commit ${r.commit_sequence}. New releases after it are refused.`;
              });
            }}
          >
            <div className="grid gap-3 md:grid-cols-2">
              <div className="space-y-2">
                <Label htmlFor="freeze-scope">Scope</Label>
                <select
                  id="freeze-scope"
                  className="h-11 w-full border border-input bg-background px-3 text-sm"
                  value={target}
                  onChange={(e) => setTarget(e.target.value)}
                >
                  <option value="">Choose what to freeze</option>
                  {vaults.map((v) => (
                    <option key={v.vault_id} value={v.vault_id} disabled={frozen.has(v.vault_id)}>
                      Vault {v.display_name ?? v.vault_id}
                      {frozen.has(v.vault_id) ? " (frozen)" : ""}
                    </option>
                  ))}
                  <option value="global" disabled={frozen.has("global")}>
                    Every vault: global halt{frozen.has("global") ? " (in force)" : ""}
                  </option>
                </select>
              </div>
              <div className="space-y-2">
                <Label htmlFor="freeze-reason">Reason (signed into the freeze record)</Label>
                <Input id="freeze-reason" maxLength={300} value={reason} onChange={(e) => setReason(e.target.value)} />
              </div>
            </div>
            {target && (
              <div className="space-y-2 text-sm">
                <p>
                  {exposureError
                    ? `Unknown: the operations could not be read (${exposureError}). Assume operations in ${scopeLabel(target)} may already be signed and can still settle; the freeze can still be placed.`
                    : outstanding === null
                    ? "Reading operations whose signature may already exist…"
                    : affected.length === 0
                      ? `No operation in ${scopeLabel(target)} has a signature that may already exist.`
                      : `${affected.length === 1 ? "1 operation" : `${affected.length} operations`} in ${scopeLabel(target)} may already be signed and can still settle on chain after the freeze:`}
                </p>
                {affected.length > 0 && (
                  <ul className="list-disc pl-5">
                    {affected.map((o) => (
                      <li key={o.intent_id}>
                        <Link className="underline" href={`/transfers/${encodeURIComponent(o.intent_id)}`}>{o.intent_id}</Link> ·{" "}
                        {o.vault_id} · <span className="font-mono text-xs">{o.lifecycle}</span>
                      </li>
                    ))}
                  </ul>
                )}
                <label className="flex items-start gap-2">
                  <input type="checkbox" className="mt-1" checked={understood} onChange={(e) => setUnderstood(e.target.checked)} />
                  <span>
                    I understand: new transfers in {scopeLabel(target)} stop after the commit point, signed
                    operations above may still settle, and lifting the freeze needs two admins.
                  </span>
                </label>
              </div>
            )}
            <Button type="submit" variant="destructive" disabled={action.busy || !target || !reason.trim() || !understood}>
              {target === "global" ? "Halt every vault" : "Freeze vault"}
            </Button>
          </form>
        ) : (
          <p className="text-xs text-muted-foreground">
            Freezing needs the Admin role with access to every vault; the custody service also requires its designated freeze responder's signature.
          </p>
        )}
        {action.status}
      </CardContent>
    </Card>
  );
}

const recoveryItem = "recovery_metadata";

function RecoverySection({ principal }: { principal: Principal }) {
  const custody = useCustody(principal, { exported: true });
  const { exported } = custody;
  return (
    <div className="space-y-6">
      <CustodyState custody={custody} />
      {exported && (
        <Card>
          <CardHeader>
            <CardTitle className="text-base">Declared recovery readiness per receiving address</CardTitle>
            <CardDescription>
              Activation evidence the authority committed. Declared recovery
              metadata is not a completed recovery drill.
            </CardDescription>
          </CardHeader>
          <CardContent>
            {exported.deposits.length === 0 ? (
              <p className="text-sm text-muted-foreground">No receiving addresses are enrolled.</p>
            ) : (
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Address</TableHead>
                    <TableHead>Vault</TableHead>
                    <TableHead>Recovery metadata</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {exported.deposits.map((d) => {
                    const item = d.activation.find((a) => a.item === recoveryItem);
                    return (
                      <TableRow key={d.deposit_address_id}>
                        <TableCell className="whitespace-normal">
                          <div className="font-mono text-xs">{d.address_display}</div>
                          <div className="text-xs text-muted-foreground">{d.chain_profile_id} · {d.custody === "controlled" ? "controlled" : "watch-only"}</div>
                        </TableCell>
                        <TableCell className="whitespace-normal">{d.vault_id}</TableCell>
                        <TableCell className="whitespace-normal">
                          {item ? (
                            <Badge variant="outline" className={tone.success}>
                              Committed by {item.actor}, {time(item.committed_at)}
                            </Badge>
                          ) : (
                            <Badge variant="outline" className={tone.danger}>Missing</Badge>
                          )}
                        </TableCell>
                      </TableRow>
                    );
                  })}
                </TableBody>
              </Table>
            )}
          </CardContent>
        </Card>
      )}
      <RecoveryDrillsCard principal={principal} />
    </div>
  );
}

function IntegrationsSection({ principal }: { principal: Principal }) {
  const custody = useCustody(principal, { exported: true });
  const { catalog, exported } = custody;
  const report = exported ? sequenceGaps([...exported.events].sort((a, b) => a.sequence - b.sequence)) : null;
  const last = exported?.events.reduce((m, e) => (e.sequence > m.sequence ? e : m), exported.events[0]);
  return (
    <div className="space-y-6">
      <CustodyState custody={custody} />
      {exported && report && (
        <Card>
          <CardHeader>
            <CardTitle className="text-base">Lifecycle event feed</CardTitle>
            <CardDescription>
              Signed events consumers deduplicate by sequence. Replay
              redelivers events, never payments.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3 text-sm">
            <p>
              {exported.events.length} events in the export
              {last ? `, latest sequence ${last.sequence} at ${time(last.at)}` : ""}.
            </p>
            {catalog && (
              <p className="break-all">
                Event verifying key: <code className="font-mono text-xs">{catalog.event_verifying_key}</code>
              </p>
            )}
            <div className="flex flex-wrap items-center gap-3">
            {report.gaps.length === 0 && report.duplicates.length === 0 ? (
              <Badge variant="outline" className={tone.success}>Sequence complete from 1</Badge>
            ) : (
              <Problem title="Sequence incomplete">
                {report.gaps.map((g) => `missing ${g.from}–${g.to}`).join("; ")}
                {report.duplicates.length ? ` · repeated ${report.duplicates.join(", ")}` : ""}. Open
                Activity to replay the feed.
              </Problem>
            )}
            <Button asChild variant="outline" size="sm">
              <Link href="/activity">Search and filter events</Link>
            </Button>
            </div>
          </CardContent>
        </Card>
      )}
      <WebhooksCard principal={principal} latest={last?.sequence ?? null} signingKey={last?.signing_key_id ?? null} />
      <ApiCredentialsCard principal={principal} />
    </div>
  );
}

type WebhookView = {
  subscription: { subscription_id: string; url: string; kinds: string[]; acknowledged_sequence: number; active: boolean; created_at: number };
  delivery: null | {
    last_attempt_at: number;
    last_success_at: number | null;
    delivered_total: number;
    consecutive_failures: number;
    last_failure: string | null;
  };
};

/** Event kinds a subscription may select, as the custody API names them. */
const webhookKinds = [
  "operation_state_changed",
  "movement_observed",
  "case_opened",
  "case_resolved",
  "workflow_state_changed",
  "checkpoint_published",
  "policy_activated",
  "destination_activated",
];

/**
 * RFC 004 F9 webhook endpoints: subscribed kinds, the signing key of the
 * latest event, last acknowledged sequence, the replay range still owed,
 * and delivery health from the custody service's delivery passes. Reads and
 * creates through `custody-api/v1/webhooks` (audit credential, server-side).
 */
function WebhooksCard({ principal, latest, signingKey }: { principal: Principal; latest: number | null; signingKey: string | null }) {
  const [rows, setRows] = useState<WebhookView[] | null>(null);
  const [error, setError] = useState("");
  const [version, setVersion] = useState(0);
  const action = useAction();
  const author = can(principal, "config.request") && principal.vaults.includes("*");
  const [id, setId] = useState("");
  const [url, setUrl] = useState("");
  const [kinds, setKinds] = useState<string[]>([]);
  const [from, setFrom] = useState("latest");
  useEffect(() => {
    let live = true;
    custodyRequest("webhooks")
      .then((v) => live && (setRows(v as WebhookView[]), setError("")))
      .catch((e) => live && setError(message(e)));
    return () => {
      live = false;
    };
  }, [version]);
  const health = (w: WebhookView) => {
    const behind = latest !== null && w.subscription.acknowledged_sequence < latest;
    if (!w.subscription.active) return { label: "Suspended", tone: tone.danger };
    if (w.delivery?.consecutive_failures) return { label: `Retrying: ${w.delivery.consecutive_failures} failed pass(es)`, tone: tone.danger };
    if (behind) return { label: w.delivery ? "Behind; next pass delivers" : "Not delivered yet", tone: tone.attention };
    return { label: "Up to date", tone: tone.success };
  };
  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base">Webhook subscriptions</CardTitle>
        <CardDescription>
          Signed lifecycle events are posted in sequence order, at least once.
          Consumers verify each signature against the pinned event key,
          deduplicate by sequence and fill gaps from the event feed. Replay
          redelivers events, never payments.
          {signingKey ? ` Latest events are signed with key ${signingKey}.` : ""}
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        {error && <Problem title="Webhook subscriptions unavailable">{error}</Problem>}
        {rows && rows.length === 0 && <p className="text-sm text-muted-foreground">No subscriptions.</p>}
        {rows && rows.length > 0 && (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Endpoint</TableHead>
                <TableHead>Kinds</TableHead>
                <TableHead>Acknowledged</TableHead>
                <TableHead>Delivery</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {rows.map((w) => {
                const h = health(w);
                return (
                  <TableRow key={w.subscription.subscription_id}>
                    <TableCell className="whitespace-normal">
                      <div className="font-medium">{w.subscription.subscription_id}</div>
                      <div className="break-all font-mono text-xs text-muted-foreground">{w.subscription.url}</div>
                    </TableCell>
                    <TableCell className="whitespace-normal text-xs">{w.subscription.kinds.join(", ") || "every kind"}</TableCell>
                    <TableCell className="whitespace-normal text-sm">
                      sequence {w.subscription.acknowledged_sequence}
                      {latest !== null && latest > w.subscription.acknowledged_sequence && (
                        <div className="text-xs text-muted-foreground">
                          Replay range {w.subscription.acknowledged_sequence + 1}–{latest}
                        </div>
                      )}
                    </TableCell>
                    <TableCell className="whitespace-normal text-sm">
                      <Badge variant="outline" className={h.tone}>{h.label}</Badge>
                      {w.delivery ? (
                        <div className="mt-1 text-xs text-muted-foreground">
                          {w.delivery.delivered_total} delivered · last attempt {time(w.delivery.last_attempt_at)}
                          {w.delivery.last_success_at ? ` · last success ${time(w.delivery.last_success_at)}` : " · no success yet"}
                          {w.delivery.last_failure ? ` · ${w.delivery.last_failure}` : ""}
                        </div>
                      ) : (
                        <div className="mt-1 text-xs text-muted-foreground">No delivery attempted yet.</div>
                      )}
                    </TableCell>
                  </TableRow>
                );
              })}
            </TableBody>
          </Table>
        )}
        {author && (
          <form
            className="space-y-3 border p-4"
            onSubmit={(e) => {
              e.preventDefault();
              void action.run(async () => {
                const after = from === "start" ? 0 : (latest ?? 0);
                await custodyRequest("webhooks", { method: "POST", body: { subscription_id: id, url, kinds, after_sequence: after } });
                setId("");
                setUrl("");
                setKinds([]);
                setVersion((v) => v + 1);
                return `Subscribed ${id}; delivery starts after sequence ${after}.`;
              });
            }}
          >
            <div className="grid gap-3 md:grid-cols-2">
              <div className="space-y-2">
                <Label htmlFor="hook-id">Subscription id</Label>
                <Input id="hook-id" required maxLength={128} value={id} onChange={(e) => setId(e.target.value)} />
              </div>
              <div className="space-y-2">
                <Label htmlFor="hook-url">Endpoint URL (https; http only on this machine)</Label>
                <Input id="hook-url" required type="url" value={url} onChange={(e) => setUrl(e.target.value)} />
              </div>
            </div>
            <fieldset className="space-y-2">
              <legend className="text-sm font-medium">Event kinds (none selected delivers every kind)</legend>
              <div className="flex flex-wrap gap-x-4 gap-y-2">
                {webhookKinds.map((k) => (
                  <label key={k} className="flex items-center gap-2 text-sm">
                    <input
                      type="checkbox"
                      checked={kinds.includes(k)}
                      onChange={(e) => setKinds((all) => (e.target.checked ? [...all, k] : all.filter((x) => x !== k)))}
                    />
                    <span className="font-mono text-xs">{k}</span>
                  </label>
                ))}
              </div>
            </fieldset>
            <div className="space-y-2">
              <Label htmlFor="hook-from">Start</Label>
              <select id="hook-from" className="h-11 border border-input bg-background px-3 text-sm" value={from} onChange={(e) => setFrom(e.target.value)}>
                <option value="latest">After the latest event{latest !== null ? ` (sequence ${latest})` : ""}</option>
                <option value="start">From the first event (replay history)</option>
              </select>
            </div>
            <Button type="submit" disabled={action.busy || !id.trim() || !url.trim()}>Subscribe</Button>
          </form>
        )}
        {action.status}
      </CardContent>
    </Card>
  );
}

type ManifestRecord = Manifest & { revision: number };
type DraftRow = { key: string; include: boolean; amount: string; reference: string };

function MigrationSection({ principal, snapshot }: { principal: Principal; snapshot: Snapshot }) {
  const manifests = useConsole<ManifestRecord[]>("migrations");
  const custody = useCustody(principal, { exported: true });
  const freshness = useConsole<{ policy: FreshnessPolicy }>("freshness");
  const action = useAction();
  const manage = can(principal, "migration.manage");
  const approver = can(principal, "migration.approve");
  const targets = useMemo(
    () =>
      custody.exported && custody.catalog
        ? receiveTargets(custody.exported, custody.catalog, freshness.data?.policy ?? defaultFreshness, nowSeconds())
        : [],
    [custody.exported, custody.catalog, freshness.data],
  );
  const inventory = snapshot.setup.inventory;
  const [name, setName] = useState("");
  const [purpose, setPurpose] = useState("");
  const [targetId, setTargetId] = useState("");
  const [asset, setAsset] = useState("");
  const [canary, setCanary] = useState("");
  const [rows, setRows] = useState<Record<string, DraftRow>>({});
  const target = targets.find((t) => t.deposit.deposit_address_id === targetId);
  const [ack, setAck] = useState<Record<string, string>>({});
  const [receipt, setReceipt] = useState<Record<string, string>>({});

  const rowFor = (key: string): DraftRow => rows[key] ?? { key, include: false, amount: "", reference: "" };
  const setRow = (key: string, patch: Partial<DraftRow>) =>
    setRows((all) => ({ ...all, [key]: { ...rowFor(key), ...patch } }));

  if (manifests.error) return <Problem title="Migration manifests unavailable">{manifests.error}</Problem>;
  return (
    <div className="space-y-6">
      <Card>
        <CardHeader>
          <CardTitle>Staged migration</CardTitle>
          <CardDescription>
            Watch-only inventory ({inventory.length} saved addresses) →
            manifest → canary instructed in the source system → chain receipt
            linked → a different Admin approves the rest.
            The source custodian signs every outbound transfer; this console
            cannot.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-2">
          {manifestGaps.map((g) => (
            <p key={g.message} className="text-sm text-muted-foreground">{g.message}</p>
          ))}
          <Button asChild size="sm" variant="outline">
            <Link href="/inventory">Import watch-only addresses (CSV)</Link>
          </Button>
        </CardContent>
      </Card>
      <CustodyState custody={custody} />
      {action.status}

      {!manifests.data ? (
        <p className="text-sm text-muted-foreground">Loading manifests…</p>
      ) : (
        manifests.data.map((m) => {
          const t = targets.find((x) => x.deposit.deposit_address_id === m.target_deposit_address_id);
          const canaryRow = m.rows.find((r) => r.canary)!;
          const inbound = (custody.exported?.movements ?? []).filter(
            (mv) => mv.direction === "inbound" && mv.deposit_address_id === m.target_deposit_address_id,
          );
          const post = (path: string, body: Record<string, unknown>, done: string) =>
            void action.run(async () => {
              await consoleApi(`migrations/${m.manifest_id}/${path}`, "POST", {
                ...body,
                base_revision: m.revision,
              });
              manifests.reload();
              custody.reload();
              return done;
            });
          return (
            <Card key={m.manifest_id}>
              <CardHeader>
                <CardDescription className="font-mono text-xs">{m.manifest_id}</CardDescription>
                <CardTitle className="text-base">
                  {m.name}{" "}
                  <Badge variant="outline" className={m.status === "approved" ? tone.success : tone.attention}>
                    {m.status === "approved" ? "Batch approved" : "Canary stage"}
                  </Badge>
                </CardTitle>
                <CardDescription>
                  {m.purpose} · {m.asset_id} on {m.network_id} → <span className="font-mono">{m.target_address}</span>
                  {m.approved_by && ` · approved ${time(m.approved_at!)}`}
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Row</TableHead>
                      <TableHead>Source</TableHead>
                      <TableHead>Amount</TableHead>
                      <TableHead>State</TableHead>
                      <TableHead>Gaps</TableHead>
                      <TableHead>Next step</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {m.rows.map((r) => {
                      const gaps = gapReport(m, r, t, m.rows).filter((g) => g.severity !== "info");
                      const blocked = gaps.some((g) => g.severity === "blocking");
                      const key = `${m.manifest_id}/${r.row_id}`;
                      const chosen = inbound.find((mv) => mv.movement_id === receipt[key]);
                      const problems = chosen
                        ? receiptProblems(m, r, chosen, false)
                        : [];
                      return (
                        <TableRow key={r.row_id}>
                          <TableCell className="whitespace-normal">
                            {r.row_id}
                            {r.canary && <Badge variant="outline" className="ml-2">Canary</Badge>}
                          </TableCell>
                          <TableCell className="whitespace-normal">
                            <div>{r.source_label}</div>
                            <div className="font-mono text-xs text-muted-foreground">{r.source_address}</div>
                            <div className="text-xs text-muted-foreground">ref {r.external_reference}</div>
                          </TableCell>
                          <TableCell className="whitespace-normal font-mono text-xs">{r.amount_base_units}</TableCell>
                          <TableCell className="whitespace-normal">
                            <Badge variant="outline" className={r.status === "received" ? tone.success : r.status === "excluded" ? "" : tone.attention}>
                              {rowStateLabels[r.status]}
                            </Badge>
                            {r.source_ack_reference && <div className="text-xs text-muted-foreground">source ref {r.source_ack_reference}</div>}
                            {r.movement_id && <div className="font-mono text-xs text-muted-foreground">{r.movement_id}</div>}
                          </TableCell>
                          <TableCell className="whitespace-normal text-xs">
                            {gaps.length === 0 ? "None" : gaps.map((g) => (
                              <div key={g.message} className={g.severity === "blocking" ? "text-destructive" : "text-warning"}>
                                {g.message}
                              </div>
                            ))}
                          </TableCell>
                          <TableCell className="whitespace-normal space-y-2">
                            {manage && r.status === "planned" && (r.canary || m.status === "approved") && (
                              <Button size="sm" disabled={action.busy || blocked} title={blocked ? "Resolve the blocking gaps first." : undefined} onClick={() => post(`rows/${r.row_id}/instruct`, {}, `Row ${r.row_id} marked instructed. Approve it in the source system now.`)}>
                                Mark instructed in source
                              </Button>
                            )}
                            {manage && r.status === "planned" && !r.canary && m.status !== "approved" && (
                              <span className="text-xs text-muted-foreground">Waits for the canary receipt and batch approval.</span>
                            )}
                            {manage && r.status === "instructed" && (
                              <form className="flex gap-2" onSubmit={(e) => { e.preventDefault(); post(`rows/${r.row_id}/source-ack`, { reference: ack[key] ?? "" }, "Source acknowledgement recorded. This is not chain receipt."); }}>
                                <Input aria-label={`Source acknowledgement reference for row ${r.row_id}`} placeholder="Source reference" value={ack[key] ?? ""} onChange={(e) => setAck({ ...ack, [key]: e.target.value })} className="h-8 w-40" />
                                <Button size="sm" type="submit" variant="outline" disabled={action.busy}>Record</Button>
                              </form>
                            )}
                            {manage && (r.status === "instructed" || r.status === "source_acknowledged") && (
                              <div className="space-y-1">
                                <select
                                  aria-label={`Observed inbound movement for row ${r.row_id}`}
                                  className="h-8 w-56 border border-input bg-background px-2 text-xs"
                                  value={receipt[key] ?? ""}
                                  onChange={(e) => setReceipt({ ...receipt, [key]: e.target.value })}
                                >
                                  <option value="">Choose an observed inbound movement</option>
                                  {inbound.map((mv) => (
                                    <option key={mv.movement_id} value={mv.movement_id}>
                                      {mv.amount_base_units} {mv.asset_id} · {mv.acceptance} · {mv.tx_id.slice(0, 12)}…
                                    </option>
                                  ))}
                                </select>
                                {problems.map((p) => (
                                  <div key={p} className="text-xs text-destructive">{p}</div>
                                ))}
                                <Button size="sm" variant="outline" disabled={action.busy || !chosen || problems.length > 0} onClick={() => post(`rows/${r.row_id}/receipt`, { movement_id: chosen!.movement_id }, `Chain receipt linked to row ${r.row_id}.`)}>
                                  Link chain receipt
                                </Button>
                              </div>
                            )}
                          </TableCell>
                        </TableRow>
                      );
                    })}
                  </TableBody>
                </Table>
                {m.status === "draft" && (
                  <div className="flex flex-wrap items-center gap-3">
                    <Button
                      disabled={action.busy || !approver || m.owner_user_id === principal.user_id || canaryRow.status !== "received"}
                      onClick={() => post("approve", {}, "Remaining batch approved. Instruct each row in the source system.")}
                    >
                      Approve remaining batch
                    </Button>
                    <span className="text-xs text-muted-foreground">
                      {canaryRow.status !== "received"
                        ? "Needs the canary's chain receipt first."
                        : m.owner_user_id === principal.user_id
                          ? "The manifest owner cannot approve; another Admin must."
                          : !approver
                            ? "Needs the Admin role."
                            : "Canary received; review the rows, then approve."}
                    </span>
                  </div>
                )}
              </CardContent>
            </Card>
          );
        })
      )}

      {manage && custody.exported && (
        <Card>
          <CardHeader>
            <CardTitle className="text-base">New manifest</CardTitle>
            <CardDescription>
              Choose a target the Receive panel shows as ready, then the
              watch-only source rows. Mark exactly one row as the canary.
            </CardDescription>
          </CardHeader>
          <CardContent>
            <form
              className="space-y-4"
              onSubmit={(e) => {
                e.preventDefault();
                const chosen = inventory
                  .map((a) => ({ a, r: rowFor(`${a.network}|${a.address}`) }))
                  .filter(({ r }) => r.include);
                void action.run(async () => {
                  const created = await consoleApi<ManifestRecord>("migrations", "POST", {
                    name,
                    purpose,
                    target_deposit_address_id: targetId,
                    asset_id: asset,
                    rows: chosen.map(({ a, r }) => ({
                      source_network: a.network,
                      source_address: a.address,
                      amount_base_units: r.amount,
                      external_reference: r.reference,
                      canary: r.key === canary,
                    })),
                  });
                  setRows({});
                  setCanary("");
                  setName("");
                  setPurpose("");
                  manifests.reload();
                  return `Manifest ${created.manifest_id} created with ${created.rows.length} rows.`;
                });
              }}
            >
              <div className="grid gap-4 md:grid-cols-2">
                <div className="space-y-2">
                  <Label htmlFor="mig-name">Name</Label>
                  <Input id="mig-name" required value={name} onChange={(e) => setName(e.target.value)} />
                </div>
                <div className="space-y-2">
                  <Label htmlFor="mig-purpose">Purpose</Label>
                  <Input id="mig-purpose" required value={purpose} onChange={(e) => setPurpose(e.target.value)} />
                </div>
                <div className="space-y-2">
                  <Label htmlFor="mig-target">Target receiving address</Label>
                  <select id="mig-target" required className="h-9 w-full border border-input bg-background px-2 text-sm" value={targetId} onChange={(e) => { setTargetId(e.target.value); setAsset(""); }}>
                    <option value="">Choose a target</option>
                    {targets.map((t) => (
                      <option key={t.deposit.deposit_address_id} value={t.deposit.deposit_address_id}>
                        {t.deposit.vault_id} · {t.deposit.network_id} · {t.deposit.address_display.slice(0, 14)}…{t.ready ? "" : " (not ready)"}
                      </option>
                    ))}
                  </select>
                  {target && !target.ready && (
                    <p className="text-xs text-destructive">{target.blockers.join(" ")}</p>
                  )}
                </div>
                <div className="space-y-2">
                  <Label htmlFor="mig-asset">Asset</Label>
                  <select id="mig-asset" required className="h-9 w-full border border-input bg-background px-2 text-sm" value={asset} onChange={(e) => setAsset(e.target.value)}>
                    <option value="">Choose an asset</option>
                    {target?.assets.map((a) => (
                      <option key={a.asset_id} value={a.asset_id}>{a.symbol} ({a.asset_id})</option>
                    ))}
                  </select>
                </div>
              </div>
              {inventory.length === 0 ? (
                <p className="text-sm text-muted-foreground">No watch-only addresses saved yet. Import them first.</p>
              ) : (
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Include</TableHead>
                      <TableHead>Source</TableHead>
                      <TableHead>Amount (base units)</TableHead>
                      <TableHead>External reference</TableHead>
                      <TableHead>Canary</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {inventory.map((a) => {
                      const key = `${a.network}|${a.address}`;
                      const r = rowFor(key);
                      return (
                        <TableRow key={key}>
                          <TableCell className="whitespace-normal">
                            <input type="checkbox" aria-label={`Include ${a.label}`} checked={r.include} onChange={(e) => setRow(key, { include: e.target.checked })} />
                          </TableCell>
                          <TableCell className="whitespace-normal">
                            <div>{a.label}</div>
                            <div className="font-mono text-xs text-muted-foreground">{a.network} · {a.address}</div>
                          </TableCell>
                          <TableCell className="whitespace-normal">
                            <Input aria-label={`Amount for ${a.label}`} inputMode="numeric" value={r.amount} disabled={!r.include} onChange={(e) => setRow(key, { amount: e.target.value })} className="h-8 w-40" />
                          </TableCell>
                          <TableCell className="whitespace-normal">
                            <Input aria-label={`Reference for ${a.label}`} value={r.reference} disabled={!r.include} onChange={(e) => setRow(key, { reference: e.target.value })} className="h-8 w-40" />
                          </TableCell>
                          <TableCell className="whitespace-normal">
                            <input type="radio" name="canary" aria-label={`Canary ${a.label}`} disabled={!r.include} checked={canary === key} onChange={() => setCanary(key)} />
                          </TableCell>
                        </TableRow>
                      );
                    })}
                  </TableBody>
                </Table>
              )}
              <Button type="submit" disabled={action.busy}>Create manifest</Button>
            </form>
          </CardContent>
        </Card>
      )}
    </div>
  );
}

function FreshnessSection({ principal }: { principal: Principal }) {
  const saved = useConsole<{ policy: FreshnessPolicy; revision: number }>("freshness");
  const custody = useCustody(principal, {});
  const action = useAction();
  const configure = can(principal, "freshness.configure");
  const [policy, setPolicy] = useState<FreshnessPolicy | null>(null);
  useEffect(() => {
    if (saved.data) setPolicy(structuredClone(saved.data.policy));
  }, [saved.data]);
  if (saved.error) return <Problem title="Thresholds unavailable">{saved.error}</Problem>;
  if (!policy || !saved.data) return <p className="text-sm text-muted-foreground">Loading thresholds…</p>;
  const errors = validateFreshness(policy);
  const profiles = custody.catalog?.profiles.map((p) => p.chain_profile_id) ?? Object.keys(policy.profiles);
  const set = (profile: string | null, kind: (typeof freshnessKinds)[number], raw: string) =>
    setPolicy((p) => {
      const next = structuredClone(p!);
      if (profile === null) next.defaults[kind] = Number(raw);
      else {
        const o = { ...(next.profiles[profile] ?? {}) };
        if (raw === "") delete o[kind];
        else o[kind] = Number(raw);
        if (Object.keys(o).length) next.profiles[profile] = o;
        else delete next.profiles[profile];
      }
      return next;
    });
  return (
    <Card>
      <CardHeader>
        <CardTitle>Freshness thresholds</CardTitle>
        <CardDescription>
          How old evidence may be before the console marks it stale (RFC 004
          §9). Stale values stay visible but marked, and the Receive panel
          refuses to show an address as ready over a stale index. A
          per-profile value overrides the default; blank inherits it.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Scope</TableHead>
              {freshnessKinds.map((k) => (
                <TableHead key={k}>{freshnessLabels[k]} (s)</TableHead>
              ))}
            </TableRow>
          </TableHeader>
          <TableBody>
            {[null, ...profiles].map((profile) => (
              <TableRow key={profile ?? "default"}>
                <TableCell className="whitespace-normal font-medium">{profile ?? "Default"}</TableCell>
                {freshnessKinds.map((k) => {
                  const value = profile === null ? policy.defaults[k] : policy.profiles[profile]?.[k];
                  const effective = freshnessOf(policy, k, profile ?? "", 0, 0).threshold_seconds;
                  return (
                    <TableCell key={k}>
                      <Input
                        aria-label={`${freshnessLabels[k]} threshold for ${profile ?? "default"}`}
                        inputMode="numeric"
                        className="h-8 w-28"
                        readOnly={!configure}
                        placeholder={profile === null ? undefined : `inherits ${policy.defaults[k]}`}
                        value={value === undefined ? "" : String(value)}
                        onChange={(e) => set(profile, k, e.target.value)}
                      />
                      {profile !== null && value !== undefined && value !== policy.defaults[k] && (
                        <span className="text-xs text-muted-foreground">effective {effective}s</span>
                      )}
                    </TableCell>
                  );
                })}
              </TableRow>
            ))}
          </TableBody>
        </Table>
        {errors.length > 0 && (
          <Problem title="Not valid">
            {errors.join(" ")}
          </Problem>
        )}
        {action.status}
        {configure ? (
          <Button
            disabled={action.busy || errors.length > 0}
            onClick={() =>
              void action.run(async () => {
                await consoleApi("freshness", "PUT", { policy, base_revision: saved.data!.revision });
                saved.reload();
                return "Thresholds saved. Every screen applies them on its next read.";
              })
            }
          >
            Save thresholds
          </Button>
        ) : (
          <p className="text-sm text-muted-foreground">Changing thresholds needs the Admin role.</p>
        )}
      </CardContent>
    </Card>
  );
}

type AuditRow = {
  sequence: number;
  at: number;
  actor: string;
  action: string;
  subject: string;
  detail: string;
  prev_hash: string;
  hash: string;
};
type AuditView = {
  records: AuditRow[];
  chain: { ok: boolean; records: number; head: string; broken_at: number | null };
};

/**
 * The append-only console audit log: chain check banner, actor and action
 * filters, hash column, and JSON or CSV export of the filtered records.
 * Custody proposals, approvals and signing are in the custody event log
 * (Activity); console-side proposals and approvals are recorded here too.
 */
export function AuditSection() {
  const [actor, setActor] = useState("");
  const [kind, setKind] = useState("");
  const query = new URLSearchParams({ ...(actor ? { actor } : {}), ...(kind ? { action: kind } : {}) }).toString();
  const log = useConsole<AuditView>(`audit${query ? `?${query}` : ""}`);
  const exportHref = (format: "json" | "csv") =>
    `/console-api/v1/audit/export?${new URLSearchParams({ format, ...(actor ? { actor } : {}), ...(kind ? { action: kind } : {}) })}`;
  if (log.error) return <Problem title="Audit log unavailable">{log.error}</Problem>;
  if (!log.data) return <p className="text-sm text-muted-foreground">Loading audit log…</p>;
  const { chain, records } = log.data;
  return (
    <Card>
      <CardHeader>
        <CardTitle>Records</CardTitle>
        <CardDescription>
          Every member, role, passkey, admin change, policy draft, custody
          request, case and migration action in this console, newest first.
          Records cannot be edited or deleted, and each one&apos;s hash covers
          the record before it. The custody service&apos;s own signed events
          (approvals recorded, signing, broadcast) are in Activity.
        </CardDescription>
        <CardAction className="flex gap-2">
          <Button asChild size="sm" variant="outline">
            <a href={exportHref("json")} download>Export JSON</a>
          </Button>
          <Button asChild size="sm" variant="outline">
            <a href={exportHref("csv")} download>Export CSV</a>
          </Button>
        </CardAction>
      </CardHeader>
      <CardContent className="space-y-4">
        <p
          role="status"
          className={`border px-3 py-2 text-sm ${chain.ok ? tone.success : tone.danger}`}
        >
          {chain.ok
            ? `Hash chain checked: ${chain.records} records link to head ${chain.head.slice(0, 16)}…`
            : `Hash chain broken at record ${chain.broken_at}: a record was changed outside the console. Preserve the state directory and investigate.`}
        </p>
        <div className="flex flex-wrap items-end gap-4">
          <div className="grid gap-2">
            <Label htmlFor="audit-actor">Actor (username)</Label>
            <Input id="audit-actor" className="w-48" value={actor} onChange={(e) => setActor(e.target.value.trim())} placeholder="any" />
          </div>
          <div className="grid gap-2">
            <Label htmlFor="audit-action">Action</Label>
            <Select value={kind || "any"} onValueChange={(v) => setKind(v === "any" ? "" : v)}>
              <SelectTrigger id="audit-action" size="sm" className="w-48">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="any">Any action</SelectItem>
                {["identity", "people", "admin_change", "setting", "policy", "custody", "case", "migration", "freshness", "audit"].map((k) => (
                  <SelectItem key={k} value={k}>{k}.*</SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
        </div>
        <Table>
          <TableCaption>{records.length} records shown (latest 500 matching)</TableCaption>
          <TableHeader>
            <TableRow>
              <TableHead>#</TableHead>
              <TableHead>Time</TableHead>
              <TableHead>Actor</TableHead>
              <TableHead>Action and subject</TableHead>
              <TableHead>Detail</TableHead>
              <TableHead>Hash</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {records.map((row) => (
              <TableRow key={row.sequence}>
                <TableCell>{row.sequence}</TableCell>
                <TableCell className="text-xs">{new Date(row.at * 1000).toLocaleString(undefined, { dateStyle: "short", timeStyle: "medium" })}</TableCell>
                <TableCell>{row.actor}</TableCell>
                <TableCell className="font-mono text-xs">
                  {row.action}
                  <div className="max-w-48 truncate text-muted-foreground" title={row.subject}>{row.subject}</div>
                </TableCell>
                <TableCell className="max-w-56 truncate text-xs" title={row.detail}>{row.detail}</TableCell>
                <TableCell className="font-mono text-xs" title={row.hash}>{row.hash.slice(0, 10)}…</TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </CardContent>
    </Card>
  );
}

/** GET a custody bridge resource; `reload()` refetches. */
export function useCustodyGet<T>(path: string, enabled = true) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState("");
  const [version, setVersion] = useState(0);
  useEffect(() => {
    if (!enabled) return;
    let live = true;
    custodyRequest(path)
      .then((v) => live && (setData(v as T), setError("")))
      .catch((e) => live && setError(message(e)));
    return () => {
      live = false;
    };
  }, [path, enabled, version]);
  return { data, error, reload: useCallback(() => setVersion((v) => v + 1), []) };
}

type DomainHalt = { state: "running"; sequence: number } | { state: "halted"; sequence: number; at: number; by: string; reason: string };
type SignerStatus = {
  participant_id: string;
  key_id: string;
  key_epoch: number;
  key_threshold: number;
  key_participants: number;
  generation: number;
  backend: { backend_id: string; pinned_version: string; supports_refresh: boolean; supports_recover_or_replace: boolean; security_note: string };
  verifier_builds: [string, string][];
  ledger_id: string | null;
  ledger_mark: number | null;
  domain_id: string | null;
  halt: DomainHalt;
};
type SignerRoster = { deployment: string; signers: SignerStatus[] };

/** Signers of one key: how many run against its threshold. */
function keyAvailability(signers: SignerStatus[]) {
  const byKey = new Map<string, SignerStatus[]>();
  for (const s of signers) byKey.set(s.key_id, [...(byKey.get(s.key_id) ?? []), s]);
  return [...byKey.entries()].map(([key_id, list]) => {
    const running = list.filter((s) => s.halt.state === "running").length;
    const threshold = list[0].key_threshold;
    return { key_id, running, threshold, total: list[0].key_participants, signs: running >= threshold };
  });
}

/**
 * RFC 004 S20/S21: each signer as its domain reports it, with its domain-local
 * halt. The console shows status only: a halt is issued on the signer's own
 * domain with that domain's credential, never from here.
 */
/** `GET /v1/signer-trust`'s config: what every signer accepts (gap 0001-05). */
type SignerTrustConfig = {
  config_epoch: number;
  previous_config_hash: string | null;
  governance: {
    authority_key_id: string;
    approvers: { credential_id: string; person_id: string; role: string }[];
  };
  accepted_verifier_builds: Record<string, string[]>;
  chain_profiles: { chain_profile_id?: string }[];
  privilege_expansion_delay_seconds: number;
};
/** The admin roster in force (`catalog.admin_roster`), whose quorum signs trust changes. */
type AdminRoster = { admin_keys: [string, number[]][]; admin_quorum: number };
type SignerTrustStatus = { current: SignerTrustConfig; pending: (CustodyProposal & { diff: { direction?: string } })[] };

/** A whole-second span as "2 d 3 h", "1 h 59 min 30 s" or "45 s". */
function span(seconds: number): string {
  const s = Math.max(0, Math.floor(seconds));
  const parts = [
    [Math.floor(s / 86400), "d"],
    [Math.floor((s % 86400) / 3600), "h"],
    [Math.floor((s % 3600) / 60), "min"],
    [s % 60, "s"],
  ] as const;
  const shown = parts.filter(([n]) => n > 0).slice(0, 3);
  return shown.length ? shown.map(([n, u]) => `${n} ${u}`).join(" ") : "0 s";
}

/** Seconds since the epoch, ticking every second while mounted. */
function useNow() {
  const [now, setNow] = useState(() => Math.floor(Date.now() / 1000));
  useEffect(() => {
    const id = setInterval(() => setNow(Math.floor(Date.now() / 1000)), 1000);
    return () => clearInterval(id);
  }, []);
  return now;
}

/**
 * The signer trust configuration in force and every change waiting on it
 * (RFC 004 S20/S21, gap 0001-05): admin keys and quorum, approvers,
 * accepted verifier builds, chain profiles and the widening delay; for
 * each pending change its field diff, signatures against the quorum, and
 * the countdown to when a scheduled widening may be activated. Reads
 * `GET custody-api/v1/signer-trust`. Approval goes through the console
 * admin quorum (Open for approval, then Team & access → Pending changes),
 * which signs with the custody admin keys; Activate puts a due change in
 * force. Proposals themselves come from the custody API
 * (`POST /v1/signer-trust/proposals`).
 */
function SignerTrustCard({ principal }: { principal: Principal }) {
  const trust = useCustodyGet<SignerTrustStatus>("signer-trust");
  const catalog = useCustodyGet<{ admin_roster: AdminRoster }>("catalog");
  const roster = catalog.data?.admin_roster;
  const action = useAction();
  const now = useNow();
  const [refresh, setRefresh] = useState(0);
  const mayRequest = can(principal, "config.request");
  const mayActivate = can(principal, "people.manage");
  // The console forwards activation only for a proposal its own admin
  // quorum approved; one signed through the custody API is activated there.
  const changes = useConsole<AdminChange[]>("admin-changes", can(principal, "admin.read"));
  const consoleApproved = (id: string) =>
    !!changes.data?.some((c) => c.action.kind === "custody" && c.action.proposal_id === id && c.status === "applied");
  const reload = () => {
    trust.reload();
    catalog.reload();
    changes.reload();
    setRefresh((n) => n + 1);
  };
  const current = trust.data?.current;
  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base">Signer trust and pending changes</CardTitle>
        <CardDescription>
          What every signer accepts: the admin keys and quorum that sign trust changes, the approvers, accepted
          verifier builds and chain profiles. A change goes in force once the signer admin quorum signs it; one that
          widens access first waits out the delay below. Trust changes are proposed through the custody API; here
          admins review, approve and activate them.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        {trust.error && <Problem title="Signer trust unavailable">{trust.error}</Problem>}
        {catalog.error && <Problem title="Admin roster unavailable">{catalog.error}</Problem>}
        {current && (
          <dl className="grid gap-x-6 gap-y-2 text-sm md:grid-cols-[max-content_minmax(0,1fr)]">
            <dt className="text-muted-foreground">In force</dt>
            <dd>
              Epoch {current.config_epoch}
              {current.previous_config_hash && (
                <span className="text-xs text-muted-foreground"> · follows <span className="font-mono">{current.previous_config_hash.slice(0, 16)}…</span></span>
              )}
            </dd>
            <dt className="text-muted-foreground">Admin quorum</dt>
            <dd>
              {roster ? (
                <>
                  {roster.admin_quorum} of {roster.admin_keys.length}:{" "}
                  <span className="font-mono text-xs">{roster.admin_keys.map(([id]) => id).join(", ")}</span>
                </>
              ) : (
                "Not loaded"
              )}
            </dd>
            <dt className="text-muted-foreground">Authority key</dt>
            <dd className="font-mono text-xs">{current.governance.authority_key_id}</dd>
            <dt className="text-muted-foreground">Approvers</dt>
            <dd className="text-xs">
              {current.governance.approvers.length
                ? current.governance.approvers.map((a) => (
                    <div key={a.credential_id}>
                      <span className="font-mono">{a.credential_id}</span> · {a.role.replaceAll("_", " ")} · {a.person_id}
                    </div>
                  ))
                : "None"}
            </dd>
            <dt className="text-muted-foreground">Verifier builds</dt>
            <dd className="text-xs">
              {Object.entries(current.accepted_verifier_builds).map(([adapter, builds]) => (
                <div key={adapter}>
                  {adapter}: <span className="font-mono">{builds.map((b) => `${b.slice(0, 12)}…`).join(", ")}</span>
                </div>
              ))}
            </dd>
            <dt className="text-muted-foreground">Chain profiles</dt>
            <dd className="font-mono text-xs">{current.chain_profiles.map((c) => c.chain_profile_id ?? "unnamed").join(", ")}</dd>
            <dt className="text-muted-foreground">Widening delay</dt>
            <dd>{current.privilege_expansion_delay_seconds ? span(current.privilege_expansion_delay_seconds) : "None: widening changes apply at quorum"}</dd>
          </dl>
        )}
        {trust.data && (
          <div className="space-y-3">
            <h3 className="text-sm font-medium">Pending changes</h3>
            {trust.data.pending.length === 0 && <p className="text-sm text-muted-foreground">No signer trust change is waiting.</p>}
            {trust.data.pending.map((p) => {
              const proposed = (p.change as { signer_trust?: { config?: Partial<SignerTrustConfig> } }).signer_trust?.config;
              const epoch = proposed?.config_epoch;
              const due = scheduledAt(p.state);
              // Signatures count when they verify under the roster in force.
              const admins = new Set(roster?.admin_keys.map(([id]) => id));
              const signed = (p.signatures ?? []).filter((sig) => admins.has(sig.credential_id)).length;
              return (
                <div key={p.proposal_id} className="space-y-2 border p-4">
                  <div className="flex flex-wrap items-center gap-2 text-sm">
                    <span className="font-medium">Epoch {epoch ?? "?"}</span>
                    <span className="font-mono text-xs text-muted-foreground">{p.proposal_id}</span>
                    <Badge variant="outline" className={p.diff.direction === "widening" ? tone.attention : tone.success}>
                      {p.diff.direction === "widening" ? "Widens" : "Narrows"}
                    </Badge>
                    {p.state === "pending_approvals" && roster && (
                      <Badge variant="outline" className={signed >= roster.admin_quorum ? tone.success : tone.attention}>
                        {signed} of {roster.admin_quorum} admin signatures
                      </Badge>
                    )}
                    {due !== null && (
                      <Badge variant="outline" className={due > now ? tone.attention : tone.success}>
                        {due > now ? `Activates in ${span(due - now)}` : "Due: ready to activate"}
                      </Badge>
                    )}
                  </div>
                  {due !== null && (
                    <p className="text-xs text-muted-foreground">
                      Quorum signed; the widening delay ends {time(due)}. Until an admin activates it, the signers keep
                      epoch {current?.config_epoch}.
                      {changes.data && !consoleApproved(p.proposal_id) && (
                        <>
                          {" "}It was signed through the custody API, not approved in this console, so activate it there
                          after the delay: <span className="font-mono">POST /v1/configuration-proposals/{p.proposal_id}/activate</span>.
                        </>
                      )}
                    </p>
                  )}
                  <CustodyProposalDetails proposalId={p.proposal_id} refreshKey={refresh} />
                  <div className="flex flex-wrap gap-2">
                    {p.state === "pending_approvals" && mayRequest && (
                      <Button
                        size="sm"
                        variant="outline"
                        disabled={action.busy}
                        onClick={() =>
                          void action.run(async () => {
                            await custodyRequest(`configuration-proposals/${encodeURIComponent(p.proposal_id)}/reopen`, { method: "POST" });
                            return `Signer trust epoch ${epoch} is waiting for a second admin at Team & access → Pending changes.`;
                          })
                        }
                      >
                        Open for approval
                      </Button>
                    )}
                    {due !== null && mayActivate && consoleApproved(p.proposal_id) && (
                      <Button
                        size="sm"
                        disabled={action.busy || due > now}
                        onClick={() =>
                          void action.run(async () => {
                            try {
                              await custodyRequest(`configuration-proposals/${encodeURIComponent(p.proposal_id)}/activate`, { method: "POST" });
                            } finally {
                              reload();
                            }
                            return `Signer trust epoch ${epoch} is in force.`;
                          })
                        }
                      >
                        Activate
                      </Button>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        )}
        {action.status}
      </CardContent>
    </Card>
  );
}

function SignerRosterCard() {
  const roster = useCustodyGet<SignerRoster>("signers");
  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base">Signer roster and domain-local halt</CardTitle>
        <CardDescription>
          Each signer as its domain reports it. A domain halt stops that signer
          only: transfers keep signing with the other signers while the key&apos;s
          threshold is met. It is separate from the freeze below, and the
          console cannot halt or resume a signer.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        {roster.error && <Problem title="Signer roster unavailable">{roster.error}</Problem>}
        {/* A failed refresh keeps the last roster; its halts may be stale, so none is shown. */}
        {roster.data && !roster.error && (
          <>
            <Notice title="Deployment">{roster.data.deployment}</Notice>
            <div className="flex flex-wrap gap-2">
              {keyAvailability(roster.data.signers).map((k) => (
                <Badge key={k.key_id} variant="outline" className={k.signs ? (k.running < k.total ? tone.attention : tone.success) : tone.danger}>
                  {k.key_id}: {k.running} of {k.total} running, needs {k.threshold}
                  {k.signs ? (k.running < k.total ? " · signing with reduced availability" : "") : " · cannot sign"}
                </Badge>
              ))}
            </div>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Signer</TableHead>
                  <TableHead>Generation</TableHead>
                  <TableHead>Backend</TableHead>
                  <TableHead>One-time-state ledger</TableHead>
                  <TableHead>Domain halt</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {roster.data.signers.map((s) => (
                  <TableRow key={s.participant_id}>
                    <TableCell className="whitespace-normal">
                      <div className="font-mono text-xs">{s.participant_id}</div>
                      <div className="text-xs text-muted-foreground">
                        key {s.key_id} epoch {s.key_epoch} · {s.domain_id ? `domain ${s.domain_id}` : "no independent domain"}
                      </div>
                    </TableCell>
                    <TableCell>{s.generation}</TableCell>
                    <TableCell className="whitespace-normal text-xs">
                      <div className="font-mono">{s.backend.backend_id} {s.backend.pinned_version}</div>
                      <div className="text-muted-foreground">
                        refresh {s.backend.supports_refresh ? "declared" : "not supported"} · recover or replace{" "}
                        {s.backend.supports_recover_or_replace ? "declared" : "not supported"}
                      </div>
                      {s.verifier_builds.map(([adapter, hash]) => (
                        <div key={adapter} className="break-all font-mono text-muted-foreground">
                          {adapter} verifier {hash.slice(0, 16)}…
                        </div>
                      ))}
                    </TableCell>
                    <TableCell className="whitespace-normal text-xs">
                      {s.ledger_id ? `${s.ledger_id} at ${s.ledger_mark}` : "Not reported"}
                    </TableCell>
                    <TableCell className="whitespace-normal text-sm">
                      {s.halt.state === "running" ? (
                        <Badge variant="outline" className={tone.success}>Running</Badge>
                      ) : (
                        <>
                          <Badge variant="outline" className={tone.danger}>Halted by its domain</Badge>
                          <div className="mt-1 text-xs text-muted-foreground">
                            {time(s.halt.at)} by {s.halt.by}: {s.halt.reason}
                          </div>
                        </>
                      )}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
            <p className="text-sm text-muted-foreground">
              To halt or resume a signer, its domain operator acts on that domain. On
              this development stack that is the install&apos;s operator credential:{" "}
              <code className="font-mono text-xs">POST /local/v1/signers/&#123;participant&#125;/halt</code> or{" "}
              <code className="font-mono text-xs">/resume</code> with a reason. The console never holds it.
            </p>
          </>
        )}
      </CardContent>
    </Card>
  );
}

type RecoveryDrill = {
  drill_id: string;
  failure_class: string;
  key_id: string;
  key_epoch: number;
  lost_participant: string;
  halted_at: number;
  intent_id: string;
  operation_family_id: string;
  released_at: number;
  participant_set: string[];
  recorded_by: string;
  recorded_at: number;
  note: string;
  stale_reason: string | null;
};

const lossClasses = [
  { id: "one_permitted_signer_loss", label: "One permitted signer loss" },
  { id: "authority_restore", label: "Authority restore" },
  { id: "lost_approver_device", label: "Lost approver device" },
  { id: "beyond_profile_loss", label: "Beyond-profile loss" },
] as const;

/**
 * RFC 004 S22 and F8: recovery readiness by failure class. A drill is
 * recorded only from evidence the custody API checks: a finalized transfer
 * signed while one participant was halted by its domain. Classes it cannot
 * check are shown as unsupported, never as a checkbox.
 */
function RecoveryDrillsCard({ principal }: { principal: Principal }) {
  const roster = useCustodyGet<SignerRoster>("signers");
  const drills = useCustodyGet<RecoveryDrill[]>("recovery-drills");
  const recorder = can(principal, "recovery.record") && principal.vaults.includes("*");
  const custody = useCustody(principal, { intents: recorder });
  const action = useAction();
  const [lost, setLost] = useState("");
  const [intent, setIntent] = useState("");
  const [note, setNote] = useState("");
  const halted = (roster.data?.signers ?? []).filter((s) => s.halt.state === "halted");
  const lostSigner = halted.find((s) => s.participant_id === lost);
  const keyOfWallet = (walletId: string) => custody.catalog?.wallets.find((w) => w.chain_wallet_id === walletId)?.key_id;
  const candidates = custody.records.filter((r) => r.issuance && lostSigner && keyOfWallet(r.intent.chain_wallet_id) === lostSigner.key_id);
  const keys = roster.data ? keyAvailability(roster.data.signers) : [];
  const permitting = keys.filter((k) => k.total > k.threshold);
  const statusOf = (key: string) => {
    const latest = drills.data?.find((d) => d.key_id === key && d.failure_class === "one_permitted_signer_loss");
    if (!latest) return { label: "No drill recorded", tone: tone.attention, detail: "" };
    if (latest.stale_reason) return { label: "Stale drill", tone: tone.attention, detail: latest.stale_reason };
    return { label: "Drilled", tone: tone.success, detail: `${time(latest.recorded_at)}, without ${latest.lost_participant}` };
  };
  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base">Recovery readiness and drills</CardTitle>
        <CardDescription>
          Readiness per failure class. A drill counts only when the custody service
          checked its evidence: a transfer finalized on chain while one signer was
          halted by its domain and left out of the signing set. A downloaded kit or
          a checkbox is not a drill.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        {(roster.error || drills.error) && <Problem title="Recovery status unavailable">{roster.error || drills.error}</Problem>}
        {/* After a failed read the hook keeps the last records; they no
            longer show readiness, so nothing is labelled current. */}
        {roster.data && drills.data && !roster.error && !drills.error && (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Failure class</TableHead>
                <TableHead>Status</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {lossClasses.map((c) => (
                <TableRow key={c.id}>
                  <TableCell className="whitespace-normal font-medium">{c.label}</TableCell>
                  <TableCell className="whitespace-normal text-sm">
                    {c.id === "one_permitted_signer_loss" ? (
                      <div className="space-y-1">
                        {keys.map((k) => {
                          if (k.total <= k.threshold)
                            return (
                              <div key={k.key_id}>
                                <Badge variant="outline" className={tone.danger}>Not survivable</Badge>{" "}
                                key {k.key_id} is {k.threshold}-of-{k.total}: losing its signer stops it
                              </div>
                            );
                          const st = statusOf(k.key_id);
                          return (
                            <div key={k.key_id}>
                              <Badge variant="outline" className={st.tone}>{st.label}</Badge> key {k.key_id} ({k.threshold}-of-{k.total})
                              {st.detail ? ` · ${st.detail}` : ""}
                            </div>
                          );
                        })}
                      </div>
                    ) : (
                      <span>
                        <Badge variant="outline" className={tone.danger}>Unsupported</Badge> The custody service has no
                        evidence it can check for this class, so no drill can be recorded and readiness is not claimed.
                      </span>
                    )}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )}
        {drills.data && drills.data.length > 0 && !roster.error && !drills.error && (
          <div className="space-y-2">
            <h3 className="text-sm font-medium">Recorded drills</h3>
            {drills.data.map((d) => (
              <div key={d.drill_id} className="space-y-1 border p-3 text-sm">
                <div className="flex flex-wrap items-center gap-2">
                  <Badge variant="outline" className={d.stale_reason ? tone.attention : tone.success}>{d.stale_reason ? "Stale" : "Current"}</Badge>
                  <span className="font-mono text-xs">{d.drill_id}</span>
                </div>
                <p>
                  Key {d.key_id} epoch {d.key_epoch} signed{" "}
                  <Link className="underline" href={`/transfers/${encodeURIComponent(d.intent_id)}`}>{d.intent_id}</Link> with{" "}
                  {d.participant_set.join(", ")} while {d.lost_participant} was halted (since {time(d.halted_at)}, released{" "}
                  {time(d.released_at)}).
                </p>
                <p className="text-muted-foreground">
                  {d.note} · recorded by {d.recorded_by}, {time(d.recorded_at)}
                  {d.stale_reason ? ` · stale: ${d.stale_reason}` : ""}
                </p>
              </div>
            ))}
          </div>
        )}
        {recorder && roster.data && (
          <form
            className="space-y-3 border p-4"
            onSubmit={(e) => {
              e.preventDefault();
              void action.run(async () => {
                const d = (await custodyRequest("recovery-drills", { method: "POST", body: { intent_id: intent, lost_participant: lost, note } })) as RecoveryDrill;
                drills.reload();
                setNote("");
                return `Recorded ${d.drill_id}. The signer's domain can resume it now.`;
              });
            }}
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 className="text-sm font-medium">Record a one-signer-loss drill</h3>
              {/* Halts and test transfers happen outside this card; read them again without reloading the page. */}
              <Button
                type="button"
                size="sm"
                variant="outline"
                onClick={() => {
                  roster.reload();
                  custody.reload();
                  drills.reload();
                }}
              >
                <RotateCw aria-hidden="true" /> Refresh evidence
              </Button>
            </div>
            {permitting.length === 0 ? (
              <p className="text-sm text-muted-foreground">No key here permits losing a signer.</p>
            ) : halted.length === 0 ? (
              <p className="text-sm text-muted-foreground">
                No signer is halted. Have one signer&apos;s domain halt it, then sign and finalize a small test transfer
                from a wallet on that key, and record the drill here before resuming the signer.
              </p>
            ) : (
              <>
                <div className="grid gap-3 md:grid-cols-2">
                  <div className="space-y-2">
                    <Label htmlFor="drill-lost">Halted signer</Label>
                    <select id="drill-lost" className="h-11 w-full border border-input bg-background px-3 text-sm" value={lost} onChange={(e) => (setLost(e.target.value), setIntent(""))}>
                      <option value="">Choose a signer</option>
                      {halted.map((s) => (
                        <option key={s.participant_id} value={s.participant_id}>{s.participant_id} (key {s.key_id})</option>
                      ))}
                    </select>
                  </div>
                  <div className="space-y-2">
                    <Label htmlFor="drill-intent">Signed test transfer</Label>
                    <select id="drill-intent" className="h-11 w-full border border-input bg-background px-3 text-sm" value={intent} onChange={(e) => setIntent(e.target.value)} disabled={!lost}>
                      <option value="">{lost && candidates.length === 0 ? "No signed transfer on this key" : "Choose a transfer"}</option>
                      {candidates.map((r) => (
                        <option key={r.intent.intent_id} value={r.intent.intent_id}>{r.intent.intent_id}</option>
                      ))}
                    </select>
                  </div>
                </div>
                <div className="space-y-2">
                  <Label htmlFor="drill-note">What the drill tested</Label>
                  <Input id="drill-note" maxLength={300} value={note} onChange={(e) => setNote(e.target.value)} />
                </div>
                <p className="text-xs text-muted-foreground">
                  The custody service checks that the transfer finalized on chain, that this signer did not sign it, and
                  that its domain halted it before the transfer was released.
                </p>
                <Button type="submit" disabled={action.busy || !lost || !intent || !note.trim()}>Record drill</Button>
              </>
            )}
          </form>
        )}
        {action.status}
      </CardContent>
    </Card>
  );
}

type CredentialView = {
  credential_id: string;
  source: "roster" | "governed";
  vaults: string[];
  scopes: string[];
  expires_at: number | null;
  state: "pending_approval" | "scheduled" | "active" | "expired" | "revoked" | "rejected";
  reason: string | null;
  proposal_id: string | null;
  revocation_proposal_id: string | null;
  active_at: number | null;
  revoked: { at: number; reason: string } | null;
};
const credentialStates: Record<CredentialView["state"], { label: string; tone: string }> = {
  pending_approval: { label: "Pending admin approval", tone: tone.attention },
  scheduled: { label: "Approved, waiting for the delay", tone: tone.attention },
  active: { label: "Active", tone: tone.success },
  expired: { label: "Expired", tone: tone.danger },
  revoked: { label: "Revoked", tone: tone.danger },
  rejected: { label: "Rejected", tone: tone.danger },
};
/** The custody proposal still waiting for admin signatures on this row: its revocation, or its own enrollment. */
const reopenable = (c: CredentialView) =>
  c.state === "active" ? c.revocation_proposal_id : c.state === "pending_approval" && c.source === "governed" ? c.proposal_id : null;
const serviceScopes = ["read", "propose", "submit", "broadcast", "approve", "audit", "reconcile"] as const;

const hex = (bytes: Uint8Array) => [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");

/**
 * RFC 004 S23 and F11: scoped, expiring API credentials through governed
 * enrollment. The token is generated in this browser and shown once; only
 * its SHA-256 leaves it. Enrollment and revocation need two admins.
 */
function ApiCredentialsCard({ principal }: { principal: Principal }) {
  const rows = useCustodyGet<CredentialView[]>("api-credentials");
  // A custody proposal whose console approval is still open needs no reopen.
  const changes = useConsole<AdminChange[]>("admin-changes", can(principal, "admin.read"));
  const stalled = (id: string | null) =>
    id !== null && !!changes.data && !changes.data.some((c) => c.action.kind === "custody" && c.action.proposal_id === id && c.status === "pending");
  const custody = useCustody(principal, {});
  const action = useAction();
  const author = can(principal, "config.request") && principal.vaults.includes("*");
  const [id, setId] = useState("");
  const [scopes, setScopes] = useState<string[]>(["read"]);
  const [vaults, setVaults] = useState<string[]>([]);
  const [days, setDays] = useState("30");
  const [reason, setReason] = useState("");
  // The token exists only here, so it is kept and shown before its proposal
  // is sent, with the exact request: a retry after an unknown outcome sends
  // the same hash and expiry, which returns the same proposal.
  const [issued, setIssued] = useState<{ id: string; token: string; body: Record<string, unknown>; status: "sending" | "uncertain" | "refused" | "proposed" } | null>(null);
  const [revokeReason, setRevokeReason] = useState<Record<string, string>>({});
  const propose = (pending: NonNullable<typeof issued>) =>
    action.run(async () => {
      setIssued({ ...pending, status: "sending" });
      try {
        await custodyRequest("api-credentials/proposals", { method: "POST", body: pending.body });
      } catch (e) {
        // No reply, a server failure or an unreadable success leaves the
        // outcome unknown, so the token stays; only a 4xx reply says no.
        // (`outcomeUnknown` is set on every failed POST, so it cannot tell
        // a refusal from a lost reply here.)
        const refused = e instanceof CustodyRequestError && e.status !== null && e.status >= 400 && e.status < 500;
        // A refused retry says nothing about the first attempt, which may
        // have created the proposal: the token stays until that is known.
        setIssued({ ...pending, status: refused && pending.status !== "uncertain" ? "refused" : "uncertain" });
        if (refused) throw e;
        throw new Error(`The proposal for ${pending.id} was not confirmed. Retry proposal sends the same request and cannot create a second credential.`);
      }
      setIssued({ ...pending, status: "proposed" });
      rows.reload();
      return `Proposed ${pending.id}. Another admin approves it at Team & access → Pending changes.`;
    });
  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base">API credentials</CardTitle>
        <CardDescription>
          Service credentials hold scopes on vaults until they expire or two admins
          revoke them. A scope only opens routes; it never counts as an admin or
          approver signature. New credentials wait for two admins and the
          policy&apos;s widening delay; revocation applies once two admins approve.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        {rows.error && <Problem title="Credentials unavailable">{rows.error}</Problem>}
        {rows.data && (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Credential</TableHead>
                <TableHead>Scopes and vaults</TableHead>
                <TableHead>Expiry</TableHead>
                <TableHead>State</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {rows.data.map((c) => (
                <TableRow key={`${c.source}-${c.credential_id}-${c.proposal_id ?? ""}`}>
                  <TableCell className="whitespace-normal">
                    <div className="font-mono text-xs">{c.credential_id}</div>
                    <div className="text-xs text-muted-foreground">
                      {c.source === "roster" ? "Deployment roster: changes only by redeploying" : c.reason}
                    </div>
                  </TableCell>
                  <TableCell className="whitespace-normal text-xs">
                    {c.scopes.join(", ")} · {c.vaults.join(", ")}
                  </TableCell>
                  <TableCell className="whitespace-normal text-sm">{c.expires_at ? time(c.expires_at) : "No expiry"}</TableCell>
                  <TableCell className="whitespace-normal text-sm">
                    <Badge variant="outline" className={credentialStates[c.state].tone}>{credentialStates[c.state].label}</Badge>
                    {c.revoked && <div className="mt-1 text-xs text-muted-foreground">{time(c.revoked.at)}: {c.revoked.reason}</div>}
                    {c.revocation_proposal_id && (
                      <div className="mt-1 text-xs text-muted-foreground">Revocation awaiting admin approval at Team &amp; access → Pending changes.</div>
                    )}
                    {/* The custody proposal stays pending after its console
                        change expired or was rejected; this opens a new
                        console quorum for it (an open one is reused). */}
                    {author && stalled(reopenable(c)) && (
                      <div className="mt-2 flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
                        Not on Pending changes because its approval expired or was rejected?
                        <Button
                          size="sm"
                          variant="outline"
                          disabled={action.busy}
                          onClick={() =>
                            void action.run(async () => {
                              await custodyRequest(`configuration-proposals/${encodeURIComponent(reopenable(c)!)}/reopen`, { method: "POST" });
                              rows.reload();
                              changes.reload();
                              return `${c.state === "active" ? "Revocation" : "Enrollment"} of ${c.credential_id} is waiting for a second admin at Team & access → Pending changes.`;
                            })
                          }
                        >
                          Ask admins again
                        </Button>
                      </div>
                    )}
                    {author && c.source === "governed" && c.state === "active" && !c.revocation_proposal_id && (
                      <div className="mt-2 flex flex-wrap items-center gap-2">
                        <Input
                          aria-label={`Reason to revoke ${c.credential_id}`}
                          placeholder="Reason to revoke"
                          className="h-9 w-48"
                          maxLength={300}
                          value={revokeReason[c.credential_id] ?? ""}
                          onChange={(e) => setRevokeReason((r) => ({ ...r, [c.credential_id]: e.target.value }))}
                        />
                        <Button
                          size="sm"
                          variant="outline"
                          disabled={action.busy || !(revokeReason[c.credential_id] ?? "").trim()}
                          onClick={() =>
                            void action.run(async () => {
                              await custodyRequest(`api-credentials/${encodeURIComponent(c.credential_id)}/revocations`, { method: "POST", body: { reason: revokeReason[c.credential_id] } });
                              rows.reload();
                              return `Revocation of ${c.credential_id} proposed. It applies once another admin approves it at Team & access → Pending changes.`;
                            })
                          }
                        >
                          Revoke
                        </Button>
                      </div>
                    )}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )}
        {issued && (
          <Alert>
            <LockKeyhole aria-hidden="true" />
            <AlertTitle>Token for {issued.id}: shown once</AlertTitle>
            <AlertDescription className="space-y-2">
              <p>
                Store it in the service&apos;s secret store now. Only its hash is sent; the console and the custody
                service cannot show it again. It authenticates only after two admins approve and the delay passes.
              </p>
              {issued.status === "sending" && <p>Sending the proposal…</p>}
              {issued.status === "refused" && <p>This proposal was refused, so the token will never authenticate. Discard it.</p>}
              {issued.status === "uncertain" && (
                <p>
                  The custody service did not confirm this proposal, so it may or may not exist. Retry sends this same
                  token hash and expiry and returns the existing proposal if the first one arrived. A new credential
                  waits until this one is proposed or discarded.
                </p>
              )}
              <div className="flex flex-wrap items-center gap-2">
                <code className="break-all border px-2 py-1 font-mono text-xs">{issued.token}</code>
                <Button size="sm" variant="outline" onClick={() => void navigator.clipboard.writeText(issued.token)}>
                  <Copy aria-hidden="true" /> Copy
                </Button>
                {issued.status === "uncertain" && (
                  <Button size="sm" disabled={action.busy} onClick={() => void propose(issued)}>Retry proposal</Button>
                )}
                <Button size="sm" variant="ghost" disabled={issued.status === "sending"} onClick={() => setIssued(null)}>
                  {issued.status === "proposed" ? "I stored it" : "Discard"}
                </Button>
              </div>
            </AlertDescription>
          </Alert>
        )}
        {author && (
          <form
            className="space-y-3 border p-4"
            onSubmit={(e) => {
              e.preventDefault();
              void (async () => {
                const bytes = crypto.getRandomValues(new Uint8Array(32));
                const token = `oic_${hex(bytes)}`;
                const token_hash = hex(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(token))));
                const expires_at = nowSeconds() + Number(days) * 86400;
                const pending = { id, token, body: { credential_id: id, token_hash, scopes, vaults, expires_at, reason }, status: "sending" as const };
                setId("");
                setReason("");
                await propose(pending);
              })();
            }}
          >
            <h3 className="text-sm font-medium">New API credential</h3>
            <div className="grid gap-3 md:grid-cols-2">
              <div className="space-y-2">
                <Label htmlFor="cred-id">Credential id</Label>
                <Input id="cred-id" required maxLength={64} value={id} onChange={(e) => setId(e.target.value)} />
              </div>
              <div className="space-y-2">
                <Label htmlFor="cred-expiry">Expires after</Label>
                <select id="cred-expiry" className="h-11 w-full border border-input bg-background px-3 text-sm" value={days} onChange={(e) => setDays(e.target.value)}>
                  {["1", "7", "30", "90", "365"].map((d) => (
                    <option key={d} value={d}>{d === "1" ? "1 day" : `${d} days`}</option>
                  ))}
                </select>
              </div>
            </div>
            <fieldset className="space-y-2">
              <legend className="text-sm font-medium">Scopes</legend>
              <div className="flex flex-wrap gap-x-4 gap-y-2">
                {serviceScopes.map((sc) => (
                  <label key={sc} className="flex items-center gap-2 text-sm">
                    <input type="checkbox" checked={scopes.includes(sc)} onChange={(e) => setScopes((all) => (e.target.checked ? [...all, sc] : all.filter((x) => x !== sc)))} />
                    <span className="font-mono text-xs">{sc}</span>
                  </label>
                ))}
              </div>
              <p className="text-xs text-muted-foreground">Administer and recover stay with deployment credentials and the admin quorum.</p>
            </fieldset>
            <fieldset className="space-y-2">
              <legend className="text-sm font-medium">Vaults</legend>
              <div className="flex flex-wrap gap-x-4 gap-y-2">
                {(custody.catalog?.vaults ?? []).map((v) => (
                  <label key={v.vault_id} className="flex items-center gap-2 text-sm">
                    <input type="checkbox" checked={vaults.includes(v.vault_id)} onChange={(e) => setVaults((all) => (e.target.checked ? [...all, v.vault_id] : all.filter((x) => x !== v.vault_id)))} />
                    {v.display_name}
                  </label>
                ))}
              </div>
            </fieldset>
            <div className="space-y-2">
              <Label htmlFor="cred-reason">Why it is needed</Label>
              <Input id="cred-reason" required maxLength={300} value={reason} onChange={(e) => setReason(e.target.value)} />
            </div>
            <Button type="submit" disabled={action.busy || !!issued || !id.trim() || !reason.trim() || !scopes.length || !vaults.length}>
              Generate token and propose
            </Button>
          </form>
        )}
        {action.status}
      </CardContent>
    </Card>
  );
}
