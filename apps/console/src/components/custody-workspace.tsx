"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import {
  ArrowLeft,
  ArrowRight,
  ArrowDown,
  ArrowUpRight,
  ChevronDown,
  Download,
  LockKeyhole,
  RotateCw,
  Search,
} from "lucide-react";
import { AddAddress } from "@/components/add-address";
import { ApprovalKeys } from "@/components/approval-keys";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Badge } from "@/components/ui/badge";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogTrigger,
} from "@/components/ui/alert-dialog";
import { Amount } from "@/components/amount";
import { LocalTransferComposer } from "@/components/local-transfer-composer";
import { TokenIcon } from "@/components/network-mark";
import { Portfolio } from "@/components/portfolio";
import { TransferSteps } from "@/components/transfer-steps";
import {
  ApprovalQueue,
  approveHref,
  TransferLedger,
  isFinished,
} from "@/components/transfer-ledger";
import { transferProgress } from "@/lib/journey";
import { ExternalLink, WalletHoldings } from "@/components/wallet-holdings";
import { FundingView, NetworksView } from "@/components/funding-networks";
import { TokensView } from "@/components/tokens";
import { VaultPolicy } from "@/components/vault-policy";
import { displayTxId, explorerTxUrl, publicNetworks } from "@/lib/networks";
import { custodyRequest, wasRefused } from "@/lib/custody-client";
import {
  awaitingDispatch,
  cancelledUnsigned,
  catalogNetwork,
  readAssetEntries,
  readCatalog,
  type CustodyConnection,
  readIntentIds,
  readIntentRecord,
  readOperation,
  readStatus,
  type AssetEntry,
  type CustodyIntentRecord,
  type CustodyOperation,
  type LocalCatalog,
  type LocalStatus,
  checkpointView,
  lifecycleDisplay,
  liveApprovals,
  matchesQuery,
  needsApproval,
  payableUntil,
  requiredApprovals,
  sendsItself,
} from "@/lib/custody-model";
import { can, consoleApi, type Principal } from "@/lib/console-client";
import { readExport, type OperationsExport } from "@/lib/operations-model";
import { defaultFreshness, type FreshnessPolicy } from "@/lib/freshness";
import {
  ActivityPanel,
  CaseDetail,
  CasesList,
  MovementsTable,
  OperationTimeline,
  ReceivePanel,
  SearchResults,
  WorkflowsPanel,
  type PanelData,
} from "@/components/operations-panels";

type Data = {
  catalog: LocalCatalog;
  /** The asset registry (`GET assets`): provisioned, enrolled and pending. */
  assets: AssetEntry[];
  /** Why the registry could not be read; empty when it was. */
  assetsError: string;
  status: LocalStatus;
  records: CustodyIntentRecord[];
  operations: Record<string, CustodyOperation>;
  readAt: string;
  exported: OperationsExport | null;
  exportError: string;
  freshness: FreshnessPolicy;
};
const toneClass = {
  success: "border-success-border bg-success-surface text-success",
  attention: "border-warning-border bg-warning-surface text-warning",
  danger: "border-destructive/40 bg-destructive/10 text-destructive",
  neutral: "",
} as const;
/** Text colour for a checkpoint state; plain text, not a pill. */
const toneText = {
  success: "text-success",
  attention: "text-warning",
  danger: "text-destructive",
  neutral: "text-muted-foreground",
} as const;
function StateBadge({ state }: { state: string }) {
  const display = lifecycleDisplay[state as keyof typeof lifecycleDisplay];
  return (
    <Badge
      variant="outline"
      title={state}
      className={display ? toneClass[display.tone] : toneClass.attention}
    >
      {display ? display.label : state}
    </Badge>
  );
}
function DownloadLink({
  path,
  children,
  filename,
}: {
  path: string;
  children: React.ReactNode;
  filename: string;
}) {
  return (
    <Button asChild variant="outline" className="h-11">
      <a href={`/custody-api/v1/${path}`} download={filename}>
        <Download aria-hidden="true" />
        {children}
      </a>
    </Button>
  );
}

/**
 * Live operator sections against the local custody API (local mode only).
 * Loads the catalog, status, intents, and operations through the custody
 * bridge, validates each with `custody-model.ts`, reports whether the bridge
 * answered through `onConnection`, and renders the section for `pathname`.
 * Bump `refreshKey` to reload. Actions follow `principal`'s capabilities;
 * the server enforces them again.
 */
export function CustodyWorkspace({
  approverOrigin,
  principal,
  pathname,
  refreshKey,
  onConnection,
}: {
  /** Where "Approve" points; see `approverOrigin` in lib/server.ts. */
  approverOrigin: string;
  principal: Principal | null;
  pathname: string;
  refreshKey: number;
  /** Called with the catalog's networks once custody state loads, and with
   * `null` when it cannot be read. */
  onConnection: (connection: CustodyConnection | null) => void;
}) {
  const searchParams = useSearchParams();
  const [data, setData] = useState<Data | null>(null);
  const [busy, setBusy] = useState(false);
  const [blocked, setBlocked] = useState(false);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");
  // The last action's failure. Unlike a load error it does not pause
  // actions: the state is re-read right away and the buttons follow it.
  const [failure, setFailure] = useState<{ reason: string; refused: boolean } | null>(null);
  const [query, setQuery] = useState("");
  useEffect(() => setFailure(null), [pathname]);
  const flight = useRef(false);
  const reload = useCallback(async () => {
    if (flight.current) return;
    flight.current = true;
    setBusy(true);
    try {
      const catalog = readCatalog(await custodyRequest("catalog"));
      const status = readStatus(await custodyRequest("status"));
      // The token registry is optional for the other screens: a stack
      // without it (or a failed read) leaves only the provisioned assets,
      // and Tokens says why.
      let assets: AssetEntry[] = [];
      let assetsError = "";
      try {
        assets = readAssetEntries(await custodyRequest("assets"));
      } catch (e) {
        assetsError = e instanceof Error ? e.message : "The token registry could not be read.";
      }
      const ids = readIntentIds(await custodyRequest("intents"));
      const records: CustodyIntentRecord[] = [];
      const operations: Record<string, CustodyOperation> = Object.create(null);
      // Bound concurrency while retaining every persisted intent. No requests
      // are dropped because an operation disappeared from a first-page list.
      for (let start = 0; start < ids.length; start += 8) {
        const page = await Promise.all(
          ids.slice(start, start + 8).map(async (id) => {
            const record = readIntentRecord(
              await custodyRequest(`intents/${encodeURIComponent(id)}`),
            );
            if (
              record.intent.intent_id !== id ||
              record.intent.institution_id !== catalog.institution_id
            )
              throw new Error(
                "Intent scope differs from the local catalog. Actions are paused.",
              );
            const family = record.built.candidate.operation_family_id;
            const operation = readOperation(
              await custodyRequest(`operations/${encodeURIComponent(family)}`),
            );
            if (operation.operation_family_id !== family)
              throw new Error(
                "Operation identity differs from its intent. Actions are paused.",
              );
            return { record, operation };
          }),
        );
        for (const item of page) {
          records.push(item.record);
          operations[item.record.intent.intent_id] = item.operation;
        }
      }
      // The operational export spans every vault, so the API serves it only
      // to people with unrestricted scope and the export capability.
      let exported: OperationsExport | null = null;
      let exportError = "";
      if (!can(principal, "evidence.export"))
        exportError =
          "Your roles do not include evidence export, which these records come from.";
      else if (!principal?.vaults.includes("*"))
        exportError =
          "Your access is limited to specific vaults and the custody API has no vault-filtered export of deposits, workflows, cases and events yet.";
      else exported = readExport(await custodyRequest("export"));
      const freshness = await consoleApi<{ policy: FreshnessPolicy }>(
        "freshness",
      )
        .then((r) => r.policy)
        .catch(() => defaultFreshness);
      setData({
        exported,
        exportError,
        freshness,
        // Enrolled tokens join the provisioned catalog assets, so the
        // composer and holdings name them; pending ones stay out until the
        // admin quorum activates them.
        catalog: {
          ...catalog,
          assets: [
            ...catalog.assets,
            ...assets
              .filter(
                (e) =>
                  e.state === "active" &&
                  !catalog.assets.some((a) => a.asset_id === e.asset.asset_id),
              )
              .map((e) => e.asset),
          ],
        },
        assets,
        assetsError,
        status,
        records: records.sort(
          (a, b) => b.intent.created_at - a.intent.created_at,
        ),
        operations,
        readAt: new Date().toISOString(),
      });
      setBlocked(false);
      setError("");
      onConnection({
        network: catalogNetwork(catalog),
        names: catalog.profiles.map(
          (p) => publicNetworks[p.network_id]?.name ?? p.network_id,
        ),
      });
    } catch (e) {
      setBlocked(true);
      setError(
        e instanceof Error ? e.message : "Custody state could not be loaded.",
      );
      onConnection(null);
    } finally {
      flight.current = false;
      setBusy(false);
    }
  }, [onConnection, principal]);
  useEffect(() => {
    void reload();
  }, [reload, refreshKey]);
  // The open transfer follows its approvals and the network by itself. Only
  // that record is read again; a failed read keeps what is shown.
  const openId = pathname.startsWith("/transfers/") ? pathname.split("/")[2] : "";
  const opened = data?.records.find((r) => r.intent.intent_id === openId);
  const following = Boolean(data && opened && !blocked && !isFinished(opened, data.operations));
  useEffect(() => {
    if (!following) return;
    const timer = setInterval(async () => {
      if (flight.current || document.hidden) return;
      try {
        const record = readIntentRecord(await custodyRequest(`intents/${encodeURIComponent(openId)}`));
        const operation = readOperation(
          await custodyRequest(`operations/${encodeURIComponent(record.built.candidate.operation_family_id)}`),
        );
        if (record.intent.intent_id !== openId || flight.current) return;
        setData((d) =>
          d && {
            ...d,
            records: d.records.map((r) => (r.intent.intent_id === openId ? record : r)),
            operations: { ...d.operations, [openId]: operation },
            readAt: new Date().toISOString(),
          },
        );
      } catch {
        // The next pass tries again; Reload reports a lasting problem.
      }
    }, 5000);
    return () => clearInterval(timer);
  }, [following, openId]);

  async function act(
    record: CustodyIntentRecord,
    action: "submit" | "cancel" | "refresh",
  ) {
    if (flight.current || blocked) return;
    flight.current = true;
    setBusy(true);
    setError("");
    setFailure(null);
    setMessage("");
    try {
      const path =
        action === "refresh"
          ? `operations/${encodeURIComponent(record.built.candidate.operation_family_id)}/refresh`
          : `intents/${encodeURIComponent(record.intent.intent_id)}/${action}`;
      await custodyRequest(path, { method: "POST" });
      setMessage(
        action === "submit"
          ? "Submission request recorded. This is not chain finality; inspect the operation state below."
          : action === "cancel"
            ? "Pre-dispatch cancellation recorded."
            : "Chain observation refreshed.",
      );
      flight.current = false;
      await reload();
    } catch (e) {
      // The outcome may be unknown, so re-read every record before anything
      // is enabled again; each action is then gated on the state just read.
      const reason =
        e instanceof Error
          ? e.message
          : "Outcome unknown. Inspect existing records before acting.";
      flight.current = false;
      await reload();
      setFailure({ reason, refused: wasRefused(e) });
    } finally {
      flight.current = false;
      setBusy(false);
    }
  }

  if (!data)
    return (
      <Card role="status">
        <CardHeader>
          <LockKeyhole
            className="size-5 text-muted-foreground"
            aria-hidden="true"
          />
          <CardTitle>
            <h2>
              {error
                ? "Local custody connection unavailable"
                : "Loading local custody records…"}
            </h2>
          </CardTitle>
          <CardDescription>
            {error ||
              "Reading the enrolled catalog, reconciled holdings and persisted intents. No sample balances are used."}
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          <p className="text-sm text-muted-foreground">
            Use the local stack's private console.env handoff on the Next
            server. This is a scoped development operator, not institution
            login.
          </p>
          <Button
            variant="outline"
            disabled={busy}
            onClick={() => void reload()}
          >
            <RotateCw aria-hidden="true" />
            Reload custody state
          </Button>
        </CardContent>
      </Card>
    );
  const { catalog, status, records, operations } = data;
  // Grant expiry is judged at the time this state was read, not render time.
  const nowSeconds = Math.floor(Date.parse(data.readAt) / 1000);
  const id = pathname.split("/")[2];
  const record = records.find((item) => item.intent.intent_id === id);
  const detail = pathname.startsWith("/transfers/") && id !== "new";
  const attention = records.filter((item) => !isFinished(item, operations));
  const queue = records.filter((item) =>
    needsApproval(item, operations[item.intent.intent_id].lifecycle),
  );
  const unapproved = queue.filter(
    (item) => liveApprovals(item, nowSeconds) < (requiredApprovals(item) ?? 0),
  ).length;
  const isOverview = pathname === "/overview";
  const policyVault = /^\/vaults\/[^/]+\/policy$/.test(pathname)
    ? id
    : undefined;
  const isVaults = pathname.startsWith("/vaults") && !policyVault;
  const knownVault = catalog.vaults.some((v) => v.vault_id === id);
  const mayPropose = can(principal, "transfer.propose");
  const panel: PanelData = {
    catalog,
    records,
    operations,
    exported: data.exported,
    exportError: data.exportError,
    freshness: data.freshness,
    now: nowSeconds,
    principal,
  };

  const evidence = (
    <div className="space-y-6">
      <p className="text-sm text-muted-foreground">
        Chain balance against journal balance, per network. Checkpoint
        signatures are not verified in the browser.
      </p>
      <div className="grid gap-4 lg:grid-cols-2">
        {status.checkpoints.map((checkpoint) => {
          const body = checkpoint.body;
          const view = checkpointView(body, nowSeconds, data.freshness);
          return (
            <div className="min-w-0 space-y-1.5" key={body.checkpoint_id}>
              <p className="flex flex-wrap items-baseline justify-between gap-x-3 text-sm">
                <span className="font-medium">
                  {publicNetworks[body.network_id ?? ""]?.name ??
                    body.chain_profile_id}
                </span>
                <span className={toneText[view.tone]}>{view.label}</span>
              </p>
              <p className="text-xs text-muted-foreground">
                Taken {view.ageSeconds}s before this read · checkpoint{" "}
                {body.checkpoint_id} · journal sequence{" "}
                {body.journal_sequence} · {body.state.commitment} height{" "}
                {body.state.height}
              </p>
              <code className="block text-xs break-all">
                {body.state.hash}
              </code>
            </div>
          );
        })}
      </div>
      <div className="flex flex-wrap gap-3">
        <DownloadLink
          path="export"
          filename="oic-local-custody-export.json"
        >
          Download custody export
        </DownloadLink>
        <DownloadLink
          path="events?after=0&limit=1000"
          filename="oic-local-first-1000-events.json"
        >
          Download first 1,000 events
        </DownloadLink>
      </div>
      <p className="text-xs leading-relaxed text-muted-foreground">
        The export is the operational journal and authority checkpoint,
        not a full backup. Verify event signatures with pinned keys
        outside the browser.
      </p>
    </div>
  );
  const settledViews = status.checkpoints.map((c) => checkpointView(c.body, nowSeconds, data.freshness));
  const matching = settledViews.filter((v) => v.tone === "success").length;

  return (
    <div className="flex flex-col gap-10" aria-busy={busy}>
      <p className="order-last flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted-foreground">
        <span className="flex items-center gap-2 text-foreground">
          <span className="size-2 bg-success" aria-hidden="true" />
          Connected
        </span>
        <span>
          {catalog.institution_id} · {catalog.environment_id}
        </span>
        <span>
          Read{" "}
          <time dateTime={data.readAt}>
            {new Date(data.readAt).toLocaleTimeString()}
          </time>
        </span>
      </p>
      {error && (
        <Alert variant="destructive">
          <AlertTitle>Actions paused; last-known records below</AlertTitle>
          <AlertDescription>{error}</AlertDescription>
        </Alert>
      )}
      {failure && (
        <Alert variant="destructive">
          <AlertTitle>
            {failure.refused
              ? "The wallet refused that request"
              : "Outcome unknown. Check this transfer's record before you act again."}
          </AlertTitle>
          <AlertDescription>{failure.reason}</AlertDescription>
        </Alert>
      )}
      {message && (
        <Alert role="status">
          <AlertTitle>Request recorded</AlertTitle>
          <AlertDescription>{message}</AlertDescription>
        </Alert>
      )}

      {pathname === "/funding" && (
        <FundingView catalog={catalog} status={status} mayPropose={mayPropose} />
      )}
      {pathname === "/setup/networks" && (
        <NetworksView catalog={catalog} status={status} />
      )}
      {pathname === "/transfers/new" && !mayPropose && (
        <Alert>
          <LockKeyhole aria-hidden="true" />
          <AlertTitle>Only a Proposer can start a transfer</AlertTitle>
          <AlertDescription className="space-y-4">
            <p>
              {can(principal, "people.manage")
                ? "Your account is an Admin. Admins run the wallet but cannot send from it, and cannot change their own roles. Invite someone as a Proposer, or use a separate Proposer login."
                : "Your account cannot propose. Ask an Admin to give you the Proposer role."}
            </p>
            <div className="flex flex-wrap gap-3">
              <Button asChild className="no-underline!">
                <Link href="/team">Open Team &amp; access</Link>
              </Button>
              <Button asChild variant="outline" className="no-underline!">
                <Link href="/guide#roles">See what each role does</Link>
              </Button>
            </div>
          </AlertDescription>
        </Alert>
      )}
      {policyVault && (
        <VaultPolicy
          key={`${policyVault}:${catalog.policy.policy_epoch}`}
          vaultId={policyVault}
          catalog={catalog}
          principal={principal}
          disabled={busy || blocked}
        />
      )}
      {pathname.startsWith("/tokens") && data.assetsError && (
        <Alert variant="destructive">
          <AlertTitle>The token registry is unavailable</AlertTitle>
          <AlertDescription>
            {data.assetsError} Only the provisioned native coins are listed;
            adding tokens needs a custody stack with the asset routes.
          </AlertDescription>
        </Alert>
      )}
      {pathname.startsWith("/tokens") && (
        <TokensView
          add={pathname === "/tokens/add"}
          catalog={catalog}
          status={status}
          entries={
            data.assetsError
              ? catalog.assets.map((asset) => ({ asset, state: "active" as const, proposal_id: null }))
              : data.assets
          }
          principal={principal}
          disabled={busy || blocked}
          onProposed={() => void reload()}
        />
      )}
      {pathname === "/transfers/new" && mayPropose && (
        <LocalTransferComposer
          proposer={principal!.user_id}
          initialWallet={searchParams.get("wallet") ?? undefined}
          initialAsset={searchParams.get("asset") ?? undefined}
          catalog={catalog}
          status={status}
          records={records}
          disabled={busy || blocked}
        />
      )}

      {isVaults && id && !knownVault && (
        <Card>
          <CardHeader>
            <CardTitle>
              <h2>No vault with this ID</h2>
            </CardTitle>
            <CardDescription className="break-all">
              “{decodeURIComponent(id)}” is not in the enrolled catalog of{" "}
              {catalog.institution_id}.
            </CardDescription>
          </CardHeader>
          <CardContent>
            <Button asChild variant="outline">
              <Link href="/vaults">
                <ArrowLeft aria-hidden="true" />
                All vaults
              </Link>
            </Button>
          </CardContent>
        </Card>
      )}
      {isOverview && (
        <Portfolio
          panel={panel}
          status={status}
          open={attention}
          waiting={unapproved}
          evidence={
            <details className="group mt-10 border">
              <summary className="flex cursor-pointer list-none items-center justify-between gap-4 p-5 [&::-webkit-details-marker]:hidden">
                <span>
                  <span className="block font-medium">Reconciliation and audit evidence</span>
                  <span
                    className={
                      matching === settledViews.length && matching > 0
                        ? "text-sm text-success"
                        : "text-sm text-warning"
                    }
                  >
                    {settledViews.length
                      ? `Balances match the chain on ${matching} of ${settledViews.length} networks`
                      : "No checkpoint yet"}
                  </span>
                </span>
                <ChevronDown
                  aria-hidden="true"
                  className="size-5 text-muted-foreground transition-transform group-open:rotate-180"
                />
              </summary>
              <div className="p-5 pt-0">{evidence}</div>
            </details>
          }
        />
      )}
      {isVaults && (!id || knownVault) && (
        <>
          <div className="flex flex-wrap gap-3">
            {mayPropose && (
              <Button asChild>
                <Link href="/transfers/new">
                  New transfer
                  <ArrowRight aria-hidden="true" />
                </Link>
              </Button>
            )}
            {id && (
              <Button asChild variant="outline">
                <Link href={`/vaults/${encodeURIComponent(id)}/policy`}>
                  Vault policy
                </Link>
              </Button>
            )}
          </div>
          <WalletHoldings
            panel={panel}
            status={status}
            wallets={catalog.wallets.filter((w) => !id || w.vault_id === id)}
          />
          <ReceivePanel data={panel} vault={id} />
        </>
      )}

      {pathname === "/transfers" && (
        <div>
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div className="relative w-full max-w-md">
              <Search
                aria-hidden="true"
                className="absolute top-1/2 left-3 size-4 -translate-y-1/2 text-muted-foreground"
              />
              <Input
                aria-label="Search transfers by reference, intent, vault, destination, asset, or transaction"
                placeholder="Search reference, intent, vault, destination, tx"
                className="pl-10"
                value={query}
                maxLength={160}
                onChange={(event) => setQuery(event.target.value)}
              />
            </div>
            {mayPropose && (
              <Button asChild>
                <Link href="/transfers/new">
                  New transfer
                  <ArrowRight aria-hidden="true" />
                </Link>
              </Button>
            )}
          </div>
          <div className="mt-6">
            <TransferLedger
              records={records.filter((item) => matchesQuery(item, query))}
              operations={operations}
              now={nowSeconds}
            />
          </div>
          {!records.length && (
            <p className="py-6 text-base">
              No transfers yet.{" "}
              {mayPropose
                ? "Choose New transfer to start one."
                : "A Proposer starts one, and it appears here."}
            </p>
          )}
        </div>
      )}

      {pathname === "/approvals" && (
        <div className="grid gap-10 lg:grid-cols-[minmax(0,1fr)_20rem] lg:gap-16">
          <div className="min-w-0 space-y-6">
            {principal && <ApprovalKeys principal={principal} prompt />}
            <div className="relative">
              <Search
                aria-hidden="true"
                className="absolute top-1/2 left-3 size-4 -translate-y-1/2 text-muted-foreground"
              />
              <Input
                aria-label="Search transfers by reference, intent, vault, destination, asset, or transaction"
                placeholder="Search reference, intent, vault, destination, tx"
                className="pl-10"
                value={query}
                maxLength={160}
                onChange={(event) => setQuery(event.target.value)}
              />
            </div>
            {queue.length ? (
              <ApprovalQueue
                records={queue.filter((item) => matchesQuery(item, query))}
                operations={operations}
                now={nowSeconds}
                approverOrigin={approverOrigin}
                person={principal?.user_id ?? ""}
              />
            ) : (
              <p className="bg-muted px-5 py-12 text-center text-lg">Nothing is waiting for approval.</p>
            )}
          </div>
          <aside className="h-fit space-y-4 bg-deep p-6 text-sm leading-relaxed lg:sticky lg:top-24">
            <h2 className="text-xl font-medium tracking-tight">Approving happens on a separate page</h2>
            <p>
              Approve takes you there. Check the amount and
              recipient, then confirm with your approval key.
            </p>
            <p>
              This console cannot approve anything itself: a stolen session
              here moves no money. You can also download the approval package
              and use oic-approve.
            </p>
            <Link className="inline-block underline underline-offset-4" href="/guide#approve">
              How to approve a transfer
            </Link>
          </aside>
        </div>
      )}

      {detail &&
        (record ? (
          <TransferDetail
            approverOrigin={approverOrigin}
            person={principal?.user_id ?? ""}
            panel={panel}
            mayPropose={mayPropose}
            mayRefresh={can(principal, "operation.refresh")}
            record={record}
            operation={operations[record.intent.intent_id]}
            disabled={busy || blocked}
            paused={blocked}
            onAction={(action) => void act(record, action)}
          />
        ) : (
          <Alert>
            <AlertTitle>Transfer record unavailable</AlertTitle>
            <AlertDescription>
              No readable persisted record matches this ID. A missing record is
              not proof that an earlier submission had no effect. Inspect the
              local API and operation evidence before creating a replacement.
            </AlertDescription>
          </Alert>
        ))}

      {pathname === "/destinations" && can(principal, "config.request") && <AddAddress catalog={catalog} />}
      {pathname === "/destinations" && (
        <Card>
          <CardHeader>
            <CardTitle>
              <h2>Allowed destinations</h2>
            </CardTitle>
            <CardDescription>
              Transfers can only go to these addresses. The approver page checks
              the version, address and Admin signatures again.
            </CardDescription>
          </CardHeader>
          <CardContent className="divide-y">
            {catalog.destinations.map((destination) => (
              <div
                className="space-y-2 py-5"
                key={`${destination.destination_id}:${destination.version}`}
              >
                <p className="font-medium">
                  {destination.display_name}{" "}
                  <Badge variant="outline">v{destination.version}</Badge>
                </p>
                <p className="text-xs text-muted-foreground">
                  {destination.network_id} · {destination.destination_id}
                </p>
                <code className="block text-sm break-all">
                  {destination.address_display}
                </code>
                <p className="text-xs text-muted-foreground">
                  Allowed assets:{" "}
                  {destination.allowed_assets.join(", ") ||
                    "All enrolled assets on this network"}
                </p>
              </div>
            ))}
          </CardContent>
        </Card>
      )}

      {pathname === "/operations" && (
        <>
          {!data.exported && (
            <Alert>
              <AlertTitle>Operational records unavailable</AlertTitle>
              <AlertDescription>{data.exportError}</AlertDescription>
            </Alert>
          )}
          <CasesList data={panel} />
          <WorkflowsPanel data={panel} />
          <MovementsTable data={panel} />
        </>
      )}
      {pathname.startsWith("/cases/") && (
        <CaseDetail data={panel} caseRef={decodeURIComponent(id ?? "")} />
      )}
      {pathname === "/search" && (
        <SearchResults data={panel} query={searchParams.get("q") ?? ""} />
      )}
      {pathname === "/activity" && <ActivityPanel data={panel} />}
      {pathname === "/activity" && (
        <Card>
          <CardHeader>
            <CardTitle>
              <h2>Reconciliation and audit evidence</h2>
            </CardTitle>
          </CardHeader>
          <CardContent>{evidence}</CardContent>
        </Card>
      )}
    </div>
  );
}

/** Time left to approve an unsent transfer before the wallet refuses it. */
function PayableWindow({ until }: { until: number }) {
  const [now, setNow] = useState(() => Math.floor(Date.now() / 1000));
  useEffect(() => {
    const timer = setInterval(() => setNow(Math.floor(Date.now() / 1000)), 1000);
    return () => clearInterval(timer);
  }, []);
  const left = until - now;
  const pad = (n: number) => String(n).padStart(2, "0");
  return (
    <p className={left > 0 ? "text-sm" : "text-sm text-warning"} role="timer" aria-live="off">
      {left > 0 ? (
        <>
          <span className="font-mono tabular-nums">
            {left >= 3600 && `${Math.floor(left / 3600)}:`}
            {pad(Math.floor((left % 3600) / 60))}:{pad(left % 60)}
          </span>{" "}
          <span className="text-muted-foreground">left to approve this transfer.</span>
        </>
      ) : (
        "This transfer ran out of time. Propose it again if you still need it."
      )}
    </p>
  );
}

/** The broadcast transaction id, linked to the network's explorer. */
function TransactionLink({ networkId, txId }: { networkId: string; txId: string }) {
  const url = explorerTxUrl(networkId, txId);
  const chain = publicNetworks[networkId]?.chain;
  const shown = chain ? displayTxId(chain, txId) : txId;
  return (
    <p className="flex flex-wrap items-center gap-x-3 gap-y-1 text-sm">
      <span className="text-muted-foreground">Transaction</span>
      <code className="min-w-0 font-mono text-xs break-all">{shown}</code>
      {url && <ExternalLink href={url}>View on {publicNetworks[networkId].name} explorer</ExternalLink>}
    </p>
  );
}

function TransferDetail({
  approverOrigin,
  person,
  panel,
  mayPropose,
  mayRefresh,
  record,
  operation,
  disabled,
  paused,
  onAction,
}: {
  approverOrigin: string;
  person: string;
  panel: PanelData;
  mayPropose: boolean;
  mayRefresh: boolean;
  record: CustodyIntentRecord;
  operation: CustodyOperation;
  disabled: boolean;
  /** Custody state could not be read; every action waits for a reload. */
  paused: boolean;
  onAction: (action: "submit" | "cancel" | "refresh") => void;
}) {
  const { intent, built } = record;
  // Network fees are paid in the native coin, also for a token transfer.
  const native = panel.catalog.assets.find(
    (a) => a.network_id === built.package.asset.network_id && a.asset === "native",
  );
  const required = requiredApprovals(record);
  const canDispatch = awaitingDispatch(record, operation.lifecycle);
  const uncertain =
    [
      "ISSUANCE_UNKNOWN",
      "SUBMISSION_UNKNOWN",
      "ISSUANCE_COMMITTED",
      "SIGNING",
      "SIGNATURE_OBSERVED",
    ].includes(operation.lifecycle) || record.dispatch === "dispatching";
  const progress = transferProgress({
    lifecycle: operation.lifecycle,
    cancelled: cancelledUnsigned(record),
    canDispatch,
    approvals: liveApprovals(record, panel.now),
    required,
    sendsItself: sendsItself(record),
  });
  const until = payableUntil(record);
  const family = built.candidate.operation_family_id;
  // Why each action is unavailable. Hiding a control is never enforcement;
  // the API checks all of this again.
  const notDispatchable = record.issuance
    ? "It was already submitted."
    : record.dispatch !== "ready"
      ? `Dispatch is ${record.dispatch.replaceAll("_", " ")}.`
      : `It is ${lifecycleDisplay[operation.lifecycle].label.toLowerCase()}, so it can no longer change before dispatch.`;
  const pausedReason =
    "Custody state could not be read. Reload the page state first.";
  const submitReason = paused
    ? pausedReason
    : !mayPropose
      ? "Submitting needs the Proposer role."
      : !canDispatch
        ? notDispatchable
        : record.approvals.length === 0
          ? "Waiting for an approval from the approver page."
          : null;
  const refreshReason = paused
    ? pausedReason
    : !mayRefresh
      ? "Refreshing needs the Proposer or Admin role."
      : !record.issuance && !uncertain
        ? "Nothing is on chain to observe until the transfer is submitted."
        : null;
  const cancelReason = paused
    ? pausedReason
    : !mayPropose
      ? "Cancelling needs the Proposer role."
      : !canDispatch
        ? notDispatchable
        : null;
  const needsVote = required !== null && record.approvals.length < required && canDispatch;
  const reasons: [string, string][] = [];
  if (submitReason) reasons.push(["Submit", submitReason]);
  if (refreshReason) reasons.push(["Check", refreshReason]);
  if (cancelReason) reasons.push(["Cancel", cancelReason]);
  return (
    <div className="space-y-6">
      <Link
        href="/transfers"
        className="inline-flex items-center gap-2 text-muted-foreground hover:text-foreground"
      >
        <ArrowLeft className="size-4" aria-hidden="true" />
        Back to transfers
      </Link>
      <div className="grid gap-x-16 gap-y-12 lg:grid-cols-[minmax(0,30rem)_minmax(0,1fr)]">
        <div className="h-fit min-w-0 space-y-1 lg:sticky lg:top-24">
          <div className="border p-5">
            <p className="text-muted-foreground">Sending</p>
            <div className="mt-2 flex items-center justify-between gap-4">
              <Amount
                units={intent.operation.asset_transfer.amount_base_units}
                asset={built.package.asset}
                className="min-w-0 text-4xl [&>span]:hidden"
              />
              <span className="flex shrink-0 items-center gap-2 border py-1 pr-3 pl-1 font-medium shadow-xs">
                <TokenIcon asset={built.package.asset} className="size-7" />
                {built.package.asset.symbol}
              </span>
            </div>
            <p className="mt-3 text-sm text-muted-foreground">
              from {intent.chain_wallet_id} on{" "}
              {publicNetworks[built.package.wallet.network_id]?.name ?? built.package.wallet.network_id}
            </p>
          </div>
          <span className="relative z-10 mx-auto -my-5 grid size-12 place-items-center rounded-2xl border-4 border-background bg-muted">
            <ArrowDown className="size-5" aria-hidden="true" />
          </span>
          <div className="bg-muted p-5">
            <p className="text-muted-foreground">To</p>
            <p className="mt-2 text-xl font-medium">{built.package.destination.display_name}</p>
            <p className="mt-1 font-mono text-sm break-all text-muted-foreground">
              {built.package.destination.address_display}
            </p>
          </div>
          <div className="space-y-2 pt-2">
            {needsVote && (
              <Button asChild size="lg" className="w-full">
                <a
                  href={approveHref(approverOrigin, person, intent.intent_id)}
                  target="_blank"
                  rel="noopener"
                >
                  Approve
                  <ArrowUpRight aria-hidden="true" />
                </a>
              </Button>
            )}
            <Button
              size={needsVote ? "default" : "lg"}
              variant={needsVote ? "outline" : "default"}
              className={needsVote ? "h-12 w-full" : "w-full"}
              disabled={disabled || submitReason !== null}
              aria-describedby={submitReason ? "transfer-action-reasons" : undefined}
              onClick={() => onAction("submit")}
            >
              Submit transfer
            </Button>
            <div className="grid grid-cols-2 gap-2">
              <Button
                variant="outline"
                className="h-12"
                disabled={disabled || refreshReason !== null}
                aria-describedby={refreshReason ? "transfer-action-reasons" : undefined}
                onClick={() => onAction("refresh")}
              >
                Check the network
              </Button>
            <AlertDialog>
            <AlertDialogTrigger asChild>
              <Button
                variant="outline"
                className="h-12"
                disabled={disabled || cancelReason !== null}
                aria-describedby={cancelReason ? "transfer-action-reasons" : undefined}
              >
                Cancel transfer
              </Button>
            </AlertDialogTrigger>
            <AlertDialogContent>
              <AlertDialogHeader>
                <AlertDialogTitle>
                  Cancel this transfer?
                </AlertDialogTitle>
                <AlertDialogDescription>
                  You can cancel only before it is submitted. Cancelling cannot
                  revoke a signature or stop a payment already sent, and the
                  wallet refuses it once dispatch has started.
                </AlertDialogDescription>
              </AlertDialogHeader>
              <AlertDialogFooter>
                <AlertDialogCancel>Keep transfer</AlertDialogCancel>
                <AlertDialogAction onClick={() => onAction("cancel")}>
                  Cancel transfer
                </AlertDialogAction>
              </AlertDialogFooter>
            </AlertDialogContent>
          </AlertDialog>
            </div>
            {reasons.length > 0 && (
              <ul id="transfer-action-reasons" className="space-y-1 px-2 pt-3 text-sm text-muted-foreground">
                {reasons.map(([action, reason]) => (
                  <li key={action} className="flex gap-3">
                    <span className="w-14 shrink-0 text-foreground">{action}</span>
                    {reason}
                  </li>
                ))}
              </ul>
            )}
          </div>
        </div>
        <div className="min-w-0 space-y-12">
          <section className="space-y-6">
            <h2 className="text-lg text-muted-foreground break-words">{intent.external_reference}</h2>
            <p className="max-w-[26ch] text-3xl leading-tight font-medium text-balance">{progress.next}</p>
            <TransferSteps at={progress.at} stopped={progress.stopped} />
            {uncertain && (
              <Alert className="border border-warning-border bg-warning-surface">
                <AlertTitle>A signature or chain effect may exist</AlertTitle>
                <AlertDescription>
                  Keep principal and maximum fee exposure reserved. Do not
                  cancel, issue again, or create a replacement payment. Inspect
                  this operation's evidence and chain observations.
                </AlertDescription>
              </Alert>
            )}
            {canDispatch && until !== null && <PayableWindow until={until} />}
            <p className="flex max-w-prose gap-3 text-sm text-muted-foreground">
              <LockKeyhole className="mt-0.5 size-4 shrink-0" aria-hidden="true" />
              Approval happens on the separate approver page, or with
              oic-approve. This page follows along.
            </p>
            {record.issuance && (
              <TransactionLink
                networkId={built.package.wallet.network_id}
                txId={record.issuance.signed.signed.chain_tx_id}
              />
            )}
          </section>
        <section>
          <h3 className="text-2xl font-medium">Details</h3>
          <div className="mt-4 flex flex-wrap items-center gap-3">
            <StateBadge state={operation.lifecycle} />
            <Badge variant="outline">Dispatch: {record.dispatch}</Badge>
            {operation.issuance && (
              <Badge variant="outline">
                Coordinator: {lifecycleDisplay[operation.issuance.lifecycle].label}
              </Badge>
            )}
            {record.last_error && <Badge variant="outline">{record.last_error.code}</Badge>}
          </div>
          <p className="mt-3 text-xs text-muted-foreground">
            <span className="font-mono">{operation.lifecycle}</span>
            {" · "}
            {lifecycleDisplay[operation.lifecycle].action}
          </p>
          <dl className="mt-4 text-sm [&>div]:grid [&>div]:gap-x-6 [&>div]:gap-y-1 [&>div]:py-2 sm:[&>div]:grid-cols-[13rem_1fr]">
            <div>
              <dt className="text-muted-foreground">Transfer ID</dt>
              <dd className="font-mono text-xs break-all">{intent.intent_id}</dd>
            </div>
            {[
              [
                "Institution / environment",
                `${intent.institution_id} / ${intent.environment_id}`,
              ],
              [
                "Source wallet / network",
                `${intent.chain_wallet_id} / ${built.package.wallet.network_id}`,
              ],
              ["Full source address", built.package.wallet.address_display],
              [
                "Full beneficiary address",
                built.package.destination.address_display,
              ],
              [
                "Destination / registry version",
                `${intent.operation.asset_transfer.destination_id} / v${intent.operation.asset_transfer.destination_version}`,
              ],
              [
                "Policy binding",
                `${built.package.policy.policy_id} / epoch ${built.package.policy.policy_epoch}`,
              ],
              [
                "Approval mode / purpose",
                `${intent.constraints.approval_mode} / ${intent.purpose}`,
              ],
              ["Operation family", family],
            ].map(([label, value]) => (
              <div key={label}>
                <dt className="text-muted-foreground">{label}</dt>
                <dd className="break-all">{value}</dd>
              </div>
            ))}
            <div>
              <dt className="text-muted-foreground">Exact native amount</dt>
              <dd>
                <Amount
                  units={intent.operation.asset_transfer.amount_base_units}
                  asset={built.package.asset}
                />
                <span className="block font-mono text-xs break-all text-muted-foreground">
                  {intent.operation.asset_transfer.amount_base_units} base units
                </span>
              </dd>
            </div>
            <div>
              <dt className="text-muted-foreground">Maximum network fee</dt>
              <dd>
                {native ? (
                  <Amount
                    units={intent.constraints.max_network_fee_base_units}
                    asset={native}
                  />
                ) : (
                  <span className="font-mono text-sm">
                    {intent.constraints.max_network_fee_base_units} native base
                    units
                  </span>
                )}
                <span className="block text-xs text-muted-foreground">
                  Ceiling, not actual fee or a guarantee of feasibility.
                </span>
              </dd>
            </div>
          </dl>
          <div className="mt-6 flex flex-wrap gap-3">
            <DownloadLink
              path={`intents/${encodeURIComponent(intent.intent_id)}/preview`}
              filename={`${intent.intent_id}.package.json`}
            >
              Download approval package
            </DownloadLink>
            <DownloadLink
              path={`operations/${encodeURIComponent(family)}/evidence`}
              filename={`${intent.intent_id}.evidence.json`}
            >
              Download operation evidence
            </DownloadLink>
          </div>
        </section>
        <div className="grid gap-10 sm:grid-cols-2">
          <section className="space-y-3">
            <h3 className="text-lg font-medium">Approvals</h3>
            <p className="text-sm">
              {required === null
                ? "No policy rule matches this transfer; the custody service will deny it."
                : `Policy requires ${required} independent approval${required === 1 ? "" : "s"}; ${record.approvals.length} recorded.`}
            </p>
            {record.approvals.length ? (
              record.approvals.map((grant, index) => (
                <p
                  className="text-sm break-all"
                  key={`${grant.body.approver_credential_id}:${index}`}
                >
                  {grant.body.approver_credential_id} · expires{" "}
                  {new Date(grant.body.expires_at * 1000).toLocaleString()}
                </p>
              ))
            ) : (
              <p className="text-sm text-muted-foreground">
                None recorded yet.
              </p>
            )}
          </section>
          <OperationTimeline data={panel} record={record} />
        </div>
        </div>
      </div>
    </div>
  );
}
