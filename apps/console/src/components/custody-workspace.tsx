"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import {
  ArrowLeft,
  ArrowUpRight,
  Download,
  LockKeyhole,
  RotateCw,
  Search,
} from "lucide-react";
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
  Table,
  TableBody,
  TableCaption,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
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
import { ExternalLink, WalletHoldings } from "@/components/wallet-holdings";
import { FundingView, NetworksView } from "@/components/funding-networks";
import { TokensView } from "@/components/tokens";
import { VaultPolicy } from "@/components/vault-policy";
import { displayTxId, explorerTxUrl, publicNetworks } from "@/lib/networks";
import { custodyRequest } from "@/lib/custody-client";
import {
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
  requiredApprovals,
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
const preDispatch = new Set([
  "DRAFT",
  "BUILT",
  "VERIFIED",
  "POLICY_EVALUATED",
  "AWAITING_APPROVAL",
]);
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
  /** Where "Open in approver client" points; see `approverOrigin` in lib/server.ts. */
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
  const [failure, setFailure] = useState("");
  const [query, setQuery] = useState("");
  useEffect(() => setFailure(""), [pathname]);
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

  async function act(
    record: CustodyIntentRecord,
    action: "submit" | "cancel" | "refresh",
  ) {
    if (flight.current || blocked) return;
    flight.current = true;
    setBusy(true);
    setError("");
    setFailure("");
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
      setFailure(reason);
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
  const attention = records.filter(
    (item) =>
      !cancelledUnsigned(item) &&
      ![
        "FINALIZED_SUCCESS",
        "FINALIZED_FAILURE",
        "ABORTED_BEFORE_ISSUANCE",
      ].includes(operations[item.intent.intent_id].lifecycle),
  );
  const isOverview = pathname === "/overview";
  const policyVault = /^\/vaults\/[^/]+\/policy$/.test(pathname)
    ? id
    : undefined;
  const isVaults = pathname.startsWith("/vaults") && !policyVault;
  const knownVault = catalog.vaults.some((v) => v.vault_id === id);
  const isTransfers = pathname === "/transfers" || pathname === "/approvals";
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

  return (
    <div className="space-y-6" aria-busy={busy}>
      <p className="flex flex-wrap items-center gap-x-3 gap-y-1 text-sm text-muted-foreground">
        <span className="flex items-center gap-2 text-foreground">
          <span className="size-2 rounded-full bg-success" aria-hidden="true" />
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
          <AlertTitle>That request failed. Records were read again.</AlertTitle>
          <AlertDescription>{failure}</AlertDescription>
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
          <AlertTitle>
            Proposing transfers needs the treasury operator role
          </AlertTitle>
          <AlertDescription>
            Ask a security administrator to add the role to your account.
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
      {(isOverview || (isVaults && (!id || knownVault))) && (
        <>
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div>
              <h2 className="font-heading text-2xl">
                {isVaults ? "Enrolled vault wallets" : "Reconciled holdings"}
              </h2>
            </div>
            <div className="flex flex-wrap gap-2">
              {isVaults && id && (
                <Button asChild variant="outline">
                  <Link href={`/vaults/${encodeURIComponent(id)}/policy`}>
                    Vault policy
                  </Link>
                </Button>
              )}
              {mayPropose && (
                <Button asChild>
                  <Link href="/transfers/new">
                    New local transfer
                    <ArrowUpRight aria-hidden="true" />
                  </Link>
                </Button>
              )}
            </div>
          </div>
          <WalletHoldings
            panel={panel}
            status={status}
            wallets={catalog.wallets.filter(
              (w) => !isVaults || !id || w.vault_id === id,
            )}
          />
          {isVaults && <ReceivePanel data={panel} vault={id} />}
          {isOverview && (
            <Card>
              <CardHeader>
                <CardTitle>
                  <h2>Needs attention</h2>
                </CardTitle>
                <CardDescription>
                  {attention.length === 1
                    ? "1 transfer is not finished."
                    : `${attention.length} transfers are not finished.`}{" "}
                  Never replace a payment whose outcome is uncertain.
                </CardDescription>
              </CardHeader>
              <CardContent>
                <div className="divide-y">
                  {attention.length ? (
                    attention.map((item) => (
                      <Link
                        key={item.intent.intent_id}
                        href={`/transfers/${encodeURIComponent(item.intent.intent_id)}`}
                        className="flex flex-wrap items-center justify-between gap-3 py-4"
                      >
                        <span className="min-w-0 break-all">
                          {item.intent.external_reference}
                        </span>
                        <StateBadge
                          state={operations[item.intent.intent_id].lifecycle}
                        />
                      </Link>
                    ))
                  ) : (
                    <p className="text-sm text-muted-foreground">
                      No pending operations in the current records.
                    </p>
                  )}
                </div>
              </CardContent>
            </Card>
          )}
          <Card>
            <CardHeader>
              <CardTitle>
                <h2>Development boundaries</h2>
              </CardTitle>
            </CardHeader>
            <CardContent>
              <dl className="space-y-3 text-sm">
                {Object.entries(catalog.backend_limits).map(([key, value]) => (
                  <div key={key}>
                    <dt className="font-medium capitalize">{key}</dt>
                    <dd className="mt-1 text-muted-foreground">{value}</dd>
                  </div>
                ))}
              </dl>
            </CardContent>
          </Card>
        </>
      )}

      {isTransfers && (
        <>
          {pathname === "/approvals" && (
            <Alert>
              <LockKeyhole aria-hidden="true" />
              <AlertTitle>
                Approval happens in the independent verifier
              </AlertTitle>
              <AlertDescription>
                Open a transfer and download its approval package. Review with
                your separately trusted oic-approve client and submit its signed
                grant using the separate approval capability. No approval key,
                grant upload or approval vote is accepted here.
              </AlertDescription>
            </Alert>
          )}
          <Card>
            <CardHeader className="flex flex-wrap items-start justify-between gap-4">
              <div>
                <CardTitle>
                  <h2>
                    {pathname === "/approvals"
                      ? "Independent approval queue"
                      : "Persisted local transfers"}
                  </h2>
                </CardTitle>
                <CardDescription className="mt-2">
                  One immutable intent per request. Submission, finality and
                  reconciliation remain separate.
                </CardDescription>
              </div>
              {mayPropose && (
                <Button asChild variant="outline">
                  <Link href="/transfers/new">New local transfer</Link>
                </Button>
              )}
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="flex max-w-md items-center gap-2">
                <Search
                  aria-hidden="true"
                  className="size-4 text-muted-foreground"
                />
                <Input
                  aria-label="Search transfers by reference, intent, vault, destination, asset, or transaction"
                  placeholder="Search reference, intent, vault, destination, tx"
                  value={query}
                  maxLength={160}
                  onChange={(event) => setQuery(event.target.value)}
                />
              </div>
              <Table aria-label="Persisted local transfers">
                <TableHeader>
                  <TableRow>
                    <TableHead>Reference / intent</TableHead>
                    <TableHead>Amount</TableHead>
                    <TableHead>Recorded grants</TableHead>
                    <TableHead>Chain lifecycle</TableHead>
                    <TableHead>Dispatch</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {records
                    .filter((item) => matchesQuery(item, query))
                    .filter(
                      (item) =>
                        pathname !== "/approvals" ||
                        needsApproval(
                          item,
                          operations[item.intent.intent_id].lifecycle,
                        ),
                    )
                    .map((item) => (
                      <TableRow key={item.intent.intent_id}>
                        <TableCell className="min-w-52">
                          <Link
                            className="font-medium underline underline-offset-4"
                            href={`/transfers/${encodeURIComponent(item.intent.intent_id)}`}
                          >
                            {item.intent.external_reference}
                          </Link>
                          <p className="mt-1 max-w-72 font-mono text-xs break-all text-muted-foreground">
                            {item.intent.intent_id}
                          </p>
                        </TableCell>
                        <TableCell className="min-w-40">
                          <Amount
                            units={
                              item.intent.operation.asset_transfer
                                .amount_base_units
                            }
                            asset={item.built.package.asset}
                          />
                        </TableCell>
                        <TableCell>
                          {liveApprovals(item, nowSeconds)} unexpired of{" "}
                          {requiredApprovals(item) ?? "no matching rule"} · not
                          a quorum assertion
                        </TableCell>
                        <TableCell>
                          <StateBadge
                            state={operations[item.intent.intent_id].lifecycle}
                          />
                        </TableCell>
                        <TableCell>{item.dispatch}</TableCell>
                      </TableRow>
                    ))}
                </TableBody>
                <TableCaption>
                  Records are backend observations. Recorded grants can be
                  expired or inapplicable; the backend re-evaluates
                  authorization on submit.
                </TableCaption>
              </Table>
              {!records.length && (
                <p className="py-4 text-sm text-muted-foreground">
                  No transfers have been created in this installation.
                </p>
              )}
            </CardContent>
          </Card>
        </>
      )}

      {detail &&
        (record ? (
          <TransferDetail
            approverOrigin={approverOrigin}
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

      {pathname === "/destinations" && (
        <Card>
          <CardHeader>
            <CardTitle>
              <h2>Enrolled local destinations</h2>
            </CardTitle>
            <CardDescription>
              Backend registry data. Approval independently verifies the
              version, address and administrative signatures.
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
      {(pathname === "/activity" || isOverview) && (
        <Card>
          <CardHeader>
            <CardTitle>
              <h2>Reconciliation and audit evidence</h2>
            </CardTitle>
            <CardDescription>
              Chain balance against journal balance, per network. Checkpoint
              signatures are not verified in the browser.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-6">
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
          </CardContent>
        </Card>
      )}
    </div>
  );
}

/**
 * Time left to approve and submit before the candidate's chain evidence is
 * older than the policy allows. After that the signers refuse it and a new
 * candidate is needed.
 */
function EvidenceWindow({ deadline, seconds }: { deadline: number; seconds: number }) {
  const [now, setNow] = useState(() => Math.floor(Date.now() / 1000));
  useEffect(() => {
    const timer = setInterval(() => setNow(Math.floor(Date.now() / 1000)), 1000);
    return () => clearInterval(timer);
  }, []);
  const left = deadline - now;
  return (
    <p className={left > 0 ? "text-sm" : "text-sm text-warning"} role="timer" aria-live="off">
      {left > 0 ? (
        <>
          <span className="font-mono tabular-nums">
            {Math.floor(left / 60)}:{String(left % 60).padStart(2, "0")}
          </span>{" "}
          <span className="text-muted-foreground">
            left to approve and submit, counted from when this transfer was proposed. Policy accepts chain evidence up to {seconds}s old.
          </span>
        </>
      ) : (
        "The evidence window has passed. The signers may refuse this candidate; if submitting fails, propose the transfer again."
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
  const canDispatch =
    record.dispatch === "ready" &&
    record.issuance === null &&
    preDispatch.has(operation.lifecycle);
  const uncertain =
    [
      "ISSUANCE_UNKNOWN",
      "SUBMISSION_UNKNOWN",
      "ISSUANCE_COMMITTED",
      "SIGNING",
      "SIGNATURE_OBSERVED",
    ].includes(operation.lifecycle) || record.dispatch === "dispatching";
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
      ? "Submitting needs the treasury operator role."
      : !canDispatch
        ? notDispatchable
        : record.approvals.length === 0
          ? "Waiting for an approval from the approver client."
          : null;
  const refreshReason = paused
    ? pausedReason
    : !mayRefresh
      ? "Refreshing needs the treasury operator or security administrator role."
      : !record.issuance && !uncertain
        ? "Nothing is on chain to observe until the transfer is submitted."
        : null;
  const cancelReason = paused
    ? pausedReason
    : !mayPropose
      ? "Cancelling needs the treasury operator role."
      : !canDispatch
        ? notDispatchable
        : null;
  const reasons: [string, string][] = [];
  if (submitReason) reasons.push(["Submit", submitReason]);
  if (refreshReason) reasons.push(["Refresh", refreshReason]);
  if (cancelReason) reasons.push(["Cancel", cancelReason]);
  return (
    <div className="space-y-6">
      <Button asChild variant="outline">
        <Link href="/transfers">
          <ArrowLeft aria-hidden="true" />
          Back to transfers
        </Link>
      </Button>
      <Card>
        <CardHeader>
          <CardTitle>
            <h2 className="break-words">{intent.external_reference}</h2>
          </CardTitle>
          <CardDescription className="break-all">
            {intent.intent_id}
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-6">
          <div className="flex flex-wrap items-center gap-3">
            <StateBadge state={operation.lifecycle} />
            <p className="mt-1 text-xs text-muted-foreground">
              <span className="font-mono">{operation.lifecycle}</span>
              {" · "}
              {lifecycleDisplay[operation.lifecycle].action}
            </p>
            <Badge variant="outline">Dispatch: {record.dispatch}</Badge>
            {operation.issuance && (
              <Badge variant="outline">
                Coordinator:{" "}
                {lifecycleDisplay[operation.issuance.lifecycle].label}
              </Badge>
            )}
            {record.last_error && (
              <Badge variant="outline">{record.last_error.code}</Badge>
            )}
          </div>
          {uncertain && (
            <Alert className="border-warning-border bg-warning-surface">
              <AlertTitle>A signature or chain effect may exist</AlertTitle>
              <AlertDescription>
                Keep principal and maximum fee exposure reserved. Do not cancel,
                issue again, or create a replacement payment. Inspect this
                operation's evidence and chain observations.
              </AlertDescription>
            </Alert>
          )}
          <dl className="grid gap-6 text-sm sm:grid-cols-2">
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
              <div className="min-w-0" key={label}>
                <dt className="text-muted-foreground">{label}</dt>
                <dd className="mt-2 break-all">{value}</dd>
              </div>
            ))}
            <div>
              <dt className="text-muted-foreground">Exact native amount</dt>
              <dd className="mt-2">
                <Amount
                  units={intent.operation.asset_transfer.amount_base_units}
                  asset={built.package.asset}
                />
              </dd>
              <p className="mt-1 font-mono text-xs break-all">
                {intent.operation.asset_transfer.amount_base_units} base units
              </p>
            </div>
            <div>
              <dt className="text-muted-foreground">Maximum network fee</dt>
              <dd className="mt-2">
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
              </dd>
              <p className="mt-1 text-xs text-muted-foreground">
                Ceiling, not actual fee or a guarantee of feasibility.
              </p>
            </div>
          </dl>
          <div className="space-y-3 border-t pt-5">
            <h3 className="font-medium">Independent approval records</h3>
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
          </div>
          <OperationTimeline data={panel} record={record} />
          <div className="flex flex-wrap gap-3">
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
          <Alert>
            <LockKeyhole aria-hidden="true" />
            <AlertTitle>Approval happens outside the console</AlertTitle>
            <AlertDescription>
              Approve in the approver client or with oic-approve, then reload.
              Never enter an approval passphrase or key here.
            </AlertDescription>
          </Alert>
          {canDispatch && built.package.policy.max_evidence_age_seconds && (
            <EvidenceWindow
              deadline={intent.created_at + built.package.policy.max_evidence_age_seconds}
              seconds={built.package.policy.max_evidence_age_seconds}
            />
          )}
          {required !== null && record.approvals.length < required && canDispatch && (
            <Button asChild>
              <a
                href={`${approverOrigin}/#intent=${encodeURIComponent(intent.intent_id)}`}
                target="_blank"
                rel="noopener"
              >
                Open in approver client
                <ArrowUpRight aria-hidden="true" />
              </a>
            </Button>
          )}
          <div className="flex flex-wrap gap-3">
            <Button
              disabled={disabled || submitReason !== null}
              aria-describedby={submitReason ? "transfer-action-reasons" : undefined}
              onClick={() => onAction("submit")}
            >
              Request local submission
            </Button>
            <Button
              variant="outline"
              disabled={disabled || refreshReason !== null}
              aria-describedby={refreshReason ? "transfer-action-reasons" : undefined}
              onClick={() => onAction("refresh")}
            >
              Refresh chain observation
            </Button>
            <AlertDialog>
              <AlertDialogTrigger asChild>
                <Button
                  variant="outline"
                  disabled={disabled || cancelReason !== null}
                  aria-describedby={cancelReason ? "transfer-action-reasons" : undefined}
                >
                  Cancel before dispatch
                </Button>
              </AlertDialogTrigger>
              <AlertDialogContent>
                <AlertDialogHeader>
                  <AlertDialogTitle>
                    Cancel this unsubmitted intent?
                  </AlertDialogTitle>
                  <AlertDialogDescription>
                    This requests pre-dispatch cancellation only. It cannot
                    revoke a signature or stop a payment already released. The
                    backend rejects cancellation if dispatch has started.
                  </AlertDialogDescription>
                </AlertDialogHeader>
                <AlertDialogFooter>
                  <AlertDialogCancel>Keep intent</AlertDialogCancel>
                  <AlertDialogAction onClick={() => onAction("cancel")}>
                    Confirm cancellation
                  </AlertDialogAction>
                </AlertDialogFooter>
              </AlertDialogContent>
            </AlertDialog>
          </div>
          {reasons.length > 0 && (
            <ul
              id="transfer-action-reasons"
              className="space-y-1 text-sm text-muted-foreground"
            >
              {reasons.map(([action, reason]) => (
                <li key={action} className="flex gap-3">
                  <span className="w-14 shrink-0 text-foreground">{action}</span>
                  {reason}
                </li>
              ))}
            </ul>
          )}
          {record.issuance && (
            <TransactionLink
              networkId={built.package.wallet.network_id}
              txId={record.issuance.signed.signed.chain_tx_id}
            />
          )}
        </CardContent>
      </Card>
    </div>
  );
}
