"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { ArrowRight, Check, LockKeyhole } from "lucide-react";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardHeader,
  CardTitle,
  CardDescription,
  CardContent,
} from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Label } from "@/components/ui/label";
import { Input } from "@/components/ui/input";
import { Alert, AlertTitle, AlertDescription } from "@/components/ui/alert";
import { cn } from "@/lib/utils";
import type { Snapshot } from "@/lib/contracts";
import { custodyRequest } from "@/lib/custody-client";
import {
  readIntentIds,
  readIntentRecord,
  readOperation,
  readStatus,
} from "@/lib/custody-model";

/**
 * Whether the connected custody stack holds test funds and has finished a
 * transfer. Reads status and the 20 newest intents; `null` until read or
 * when no custody API is connected.
 */
function useCustodyProgress(enabled: boolean) {
  const [progress, setProgress] = useState<{ funded: boolean; settled: boolean } | null>(null);
  useEffect(() => {
    if (!enabled) return;
    let live = true;
    (async () => {
      const status = readStatus(await custodyRequest("status"));
      const funded = status.balances.some((b) => b.holdings && BigInt(b.holdings.settled) > 0n);
      let settled = false;
      for (const id of readIntentIds(await custodyRequest("intents")).slice(-20)) {
        const record = readIntentRecord(await custodyRequest(`intents/${encodeURIComponent(id)}`));
        const family = record.built.candidate.operation_family_id;
        const operation = readOperation(await custodyRequest(`operations/${encodeURIComponent(family)}`));
        if (operation.lifecycle === "FINALIZED_SUCCESS") {
          settled = true;
          break;
        }
      }
      if (live) setProgress({ funded, settled });
    })().catch(() => live && setProgress(null));
    return () => {
      live = false;
    };
  }, [enabled]);
  return progress;
}

/** The one thing to do next, as a card with a single action. */
function NextStep({ title, detail, href, action }: { title: string; detail: string; href: string; action: string }) {
  return (
    <Card>
      <CardHeader>
        <CardDescription>Next step</CardDescription>
        <CardTitle>
          <h2 className="max-w-md text-2xl leading-tight tracking-tight">{title}</h2>
        </CardTitle>
        <CardDescription>{detail}</CardDescription>
      </CardHeader>
      <CardContent>
        <Button asChild className="h-11">
          <Link href={href}>
            {action}
            <ArrowRight aria-hidden="true" />
          </Link>
        </Button>
      </CardContent>
    </Card>
  );
}

/** First-run setup checklist: name the workspace with `onCreate`, then
 * follow the step links, such as the address inventory. `disabled` blocks
 * saving. */
export function SetupView({
  snapshot,
  disabled,
  onCreate,
}: {
  snapshot: Snapshot;
  disabled: boolean;
  onCreate: (name: string) => Promise<Snapshot | undefined>;
}) {
  const [name, setName] = useState("");
  const { setup, preflight } = snapshot;
  const demo = snapshot.mode === "demo";
  const connected = preflight.custody_bridge === "configured";
  const progress = useCustodyProgress(connected && !demo);
  const steps = [
    {
      title: demo ? "Console service" : "Local preflight",
      detail: demo
        ? "Read-only sample data"
        : preflight.durable_state
          ? "Service answered; state database writable"
          : "State database not verified",
      complete: demo || preflight.durable_state,
      href: "/setup",
    },
    {
      title: "Test workspace",
      detail: setup.workspace_name ?? "Name your local environment",
      complete: Boolean(setup.workspace_name),
      href: "/setup",
    },
    {
      title: "Fund a test wallet",
      detail: !connected
        ? demo
          ? "Unavailable in hosted samples"
          : "Connect the custody stack: set OIC_CONSOLE_CUSTODY_TOKEN on the console server"
        : progress?.funded
          ? "Test funds settled"
          : "Send faucet funds to a vault address",
      complete: Boolean(progress?.funded),
      href: connected ? "/funding" : null,
    },
    {
      title: "Send a test transfer",
      detail: progress?.settled
        ? "A transfer finalized and reconciled"
        : "Propose, approve in the approver client, sign and reconcile one",
      complete: Boolean(progress?.settled),
      href: connected ? "/transfers/new" : null,
    },
    {
      title: "Import watch-only addresses (optional)",
      detail: setup.inventory.length
        ? `${setup.inventory.length} ${demo ? "sample public identifiers" : "public addresses saved"}`
        : "Observe addresses your current custodian holds",
      complete: setup.inventory.length > 0,
      href: "/inventory",
      optional: true,
    },
  ];
  const required = steps.filter((step) => !("optional" in step));
  return (
    <div className="grid items-start gap-6 lg:grid-cols-[minmax(260px,.85fr)_minmax(0,1.5fr)]">
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center justify-between">
            <h2>Your setup</h2>
            <span className="text-sm font-normal text-muted-foreground">
              {required.filter((step) => step.complete).length} of {required.length}
            </span>
          </CardTitle>
          <CardDescription>
            {demo
              ? "Example setup. No progress is saved."
              : "Progress is saved on this machine."}
          </CardDescription>
        </CardHeader>
        <CardContent>
          <ol className="space-y-6 py-3">
            {steps.map((step, index) => (
              <li key={step.title} className="flex items-start gap-3">
                <span
                  className={cn(
                    "flex size-8 shrink-0 items-center justify-center rounded-full border text-xs text-muted-foreground",
                    step.complete &&
                      "border-success-border bg-success-surface text-success",
                  )}
                >
                  {step.complete ? (
                    <Check className="size-4" aria-label="Complete" />
                  ) : (
                    index + 1
                  )}
                </span>
                <div className="min-w-0 flex-1">
                  <span className="text-sm font-medium">
                    {step.href ? (
                      <Link href={step.href} className="hover:underline">
                        {step.title}
                      </Link>
                    ) : (
                      step.title
                    )}
                  </span>
                  <span className="mt-1 block text-xs text-muted-foreground break-words">
                    {step.detail}
                  </span>
                </div>
                {!step.href && !step.complete && <Badge variant="outline">Blocked</Badge>}
              </li>
            ))}
          </ol>
          <p className="mt-5 border-t pt-4 text-xs leading-relaxed text-muted-foreground">
            Finishing setup is not production readiness.{" "}
            <Link href="/readiness" className="underline underline-offset-4">
              See what is still unverified
            </Link>
          </p>
        </CardContent>
      </Card>
      <div className="space-y-6">
        {!setup.workspace_name ? (
          <Card>
            <CardHeader>
              <CardDescription>Test workspace</CardDescription>
              <CardTitle>
                <h2 className="text-xl">Give your test environment a name.</h2>
              </CardTitle>
              <CardDescription>
                Keep this trial separate from your institution’s production
                authority. No account, seed phrase or approval key is needed.
              </CardDescription>
            </CardHeader>
            <CardContent>
              <form
                className="space-y-4"
                onSubmit={(event) => {
                  event.preventDefault();
                  void onCreate(name);
                }}
              >
                <div className="space-y-2">
                  <Label htmlFor="workspace-name">Workspace name</Label>
                  <Input
                    id="workspace-name"
                    autoComplete="off"
                    required
                    maxLength={80}
                    value={name}
                    onChange={(event) => setName(event.target.value)}
                    placeholder="e.g. Treasury evaluation"
                    disabled={disabled}
                    className="h-11"
                    aria-describedby="workspace-help"
                  />
                  <p
                    id="workspace-help"
                    className="text-xs text-muted-foreground"
                  >
                    A local label, not an institution login or administrative
                    role.
                  </p>
                </div>
                <Button type="submit" disabled={disabled} className="h-11">
                  Create test workspace
                  <ArrowRight aria-hidden="true" />
                </Button>
              </form>
            </CardContent>
          </Card>
        ) : (
          <NextStep
            {...(connected && !demo
              ? !progress?.funded
                ? {
                    title: "Fund a test wallet.",
                    detail: "Copy a vault address, use the faucet, and watch the balance arrive.",
                    href: "/funding",
                    action: "Open funding",
                  }
                : !progress.settled
                  ? {
                      title: "Send your first test transfer.",
                      detail: "Propose it here, approve it in the approver client, then watch it sign, broadcast and reconcile.",
                      href: "/transfers/new",
                      action: "New transfer",
                    }
                  : {
                      title: "Your first transfer reconciled.",
                      detail: "Invite your team and set who can propose and approve.",
                      href: "/overview",
                      action: "Open overview",
                    }
              : {
                  title: demo ? "Explore a watch-only treasury." : "Bring your public addresses. Nothing else.",
                  detail: "Preview a CSV of existing addresses before you save it. Your current custodian keeps control.",
                  href: "/inventory",
                  action: demo ? "Open sample inventory" : "Preview address inventory",
                })}
          />
        )}
        <Card>
          <CardHeader>
            <CardTitle className="flex flex-wrap items-center justify-between gap-3">
              <h2>{demo ? "Demo environment" : "Local preflight"}</h2>
              <Badge variant="outline" className="text-success">
                Service reached
              </Badge>
            </CardTitle>
          </CardHeader>
          <CardContent>
            <dl className="divide-y text-sm">
              {[
                ["Platform", `${preflight.os} / ${preflight.architecture}`],
                ["Console version", preflight.version],
                [
                  "State storage",
                  preflight.durable_state
                    ? "Durable write completed"
                    : "Sample fixtures; no durable store",
                ],
                [
                  "Distribution",
                  "Source build; release signature not verified",
                ],
              ].map(([label, value]) => (
                <div
                  key={label}
                  className="flex flex-wrap justify-between gap-2 py-3"
                >
                  <dt className="text-muted-foreground">{label}</dt>
                  <dd className="max-w-64 sm:text-right">{value}</dd>
                </div>
              ))}
            </dl>
            <p className="mt-3 text-xs leading-relaxed text-muted-foreground">
              This checks the console service, not the signer topology, chain
              connections or recovery readiness.
            </p>
          </CardContent>
        </Card>
        <Alert className="border-warning-border bg-warning-surface">
          <LockKeyhole aria-hidden="true" />
          <AlertTitle>Production funding is blocked.</AlertTitle>
          <AlertDescription>
            Independent domains, separate approvals and a supported recovery
            drill still need evidence.
            <Link href="/readiness" className="mt-2 block underline">
              Inspect readiness requirements
            </Link>
          </AlertDescription>
        </Alert>
      </div>
    </div>
  );
}
