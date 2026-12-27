"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { ArrowRight, Check } from "lucide-react";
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
import { cn } from "@/lib/utils";
import type { Snapshot } from "@/lib/contracts";
import type { PersonView } from "@/lib/auth";
import { can, consoleApi, type Principal } from "@/lib/console-client";
import { custodyRequest } from "@/lib/custody-client";
import { nextSetupJob, proposerState, type ProposerState } from "@/lib/journey";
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

/** Whether anyone can start a transfer. The team list needs `admin.read`. */
function useProposer(principal: Principal | null): ProposerState {
  const mayPropose = can(principal, "transfer.propose");
  const mayRead = can(principal, "admin.read");
  const [state, setState] = useState<ProposerState>("unknown");
  useEffect(() => {
    if (mayPropose || !mayRead) return;
    let live = true;
    consoleApi<PersonView[]>("people")
      .then((people) => live && setState(proposerState(people)))
      .catch(() => live && setState("unknown"));
    return () => {
      live = false;
    };
  }, [mayPropose, mayRead]);
  return mayPropose ? "active" : state;
}

const jobs = {
  fund: {
    title: "add funds",
    detail: "Copy a vault address, send to it, and watch the balance arrive.",
    href: "/funding",
    action: "Open Receive",
  },
  invite: {
    title: "invite a Proposer",
    detail: "Your account is an Admin, and Admins cannot start transfers. Invite someone with the Proposer role.",
    href: "/team",
    action: "Open Team & access",
  },
  accept: {
    title: "get your Proposer signed in",
    detail: "They were invited but have not signed in yet. They need their username and one-time code, which expires after 24 hours.",
    href: "/guide#sign-in",
    action: "Show how they sign in",
  },
  ask: {
    title: "ask a Proposer to send the first transfer",
    detail: "Your account cannot start one. You can follow it from Transfers.",
    href: "/transfers",
    action: "Open transfers",
  },
  send: {
    title: "send your first transfer",
    detail: "Have your Approver ready first: a transfer must be approved and submitted soon after it is created.",
    href: "/transfers/new",
    action: "New transfer",
  },
  done: {
    title: "invite the rest of your team",
    detail: "Your first transfer went through. Now set who can propose and who can approve.",
    href: "/team",
    action: "Open Team & access",
  },
} as const;

/** The one thing to do next, as a card with a single action. */
function NextStep({ title, detail, href, action }: { title: string; detail: string; href: string; action: string }) {
  return (
    <Card className="bg-deep [--card-inset:--spacing(6)]">
      <CardHeader>
        <CardTitle>
          <h2 className="max-w-md text-2xl leading-tight tracking-tight">Next: {title}</h2>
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
  principal,
  disabled,
  onCreate,
}: {
  snapshot: Snapshot;
  principal: Principal | null;
  disabled: boolean;
  onCreate: (name: string) => Promise<Snapshot | undefined>;
}) {
  const [name, setName] = useState("");
  const { setup, preflight } = snapshot;
  const demo = snapshot.mode === "demo";
  const connected = preflight.custody_bridge === "configured";
  const progress = useCustodyProgress(connected && !demo);
  const proposer = useProposer(demo ? null : principal);
  const mayPropose = can(principal, "transfer.propose");
  const job = nextSetupJob({
    funded: Boolean(progress?.funded),
    settled: Boolean(progress?.settled),
    mayPropose,
    proposer,
  });
  const steps = [
    {
      title: demo ? "Console service" : "Start the console",
      detail: demo
        ? "Read-only sample data"
        : preflight.durable_state
          ? "Service answered; state database writable"
          : "State database not verified",
      complete: demo || preflight.durable_state,
      href: "/setup",
    },
    {
      title: "Name the workspace",
      detail: setup.workspace_name ?? "A label for this install",
      complete: Boolean(setup.workspace_name),
      href: "/setup",
    },
    {
      title: "Add funds",
      detail: !connected
        ? demo
          ? "Unavailable in hosted samples"
          : "Connect the custody stack: set OIC_CONSOLE_CUSTODY_TOKEN on the console server"
        : progress?.funded
          ? "Funds arrived"
          : "Send to a vault address",
      complete: Boolean(progress?.funded),
      href: connected ? "/funding" : null,
    },
    {
      title: "Have a Proposer",
      detail: demo
        ? "Unavailable in hosted samples"
        : {
            active: "Someone can start transfers",
            invited: "Invited, not signed in yet",
            none: "Admins cannot start transfers, so invite someone who can",
            unknown: "Only an Admin or Auditor can see the team",
          }[proposer],
      complete: !demo && proposer === "active",
      href: demo ? null : "/team",
    },
    {
      title: "Send a transfer",
      detail: progress?.settled
        ? "A transfer was finalized"
        : "Propose it, approve it on the approver page, then submit it",
      complete: Boolean(progress?.settled),
      href: connected ? (mayPropose ? "/transfers/new" : "/transfers") : null,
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
          <ol className="divide-y border-t">
            {steps.map((step, index) => (
              <li key={step.title} className="flex items-start gap-3 py-3.5">
                <span
                  className={cn(
                    "flex h-5 w-5 shrink-0 items-center font-mono text-xs text-muted-foreground",
                    step.complete && "text-brand",
                  )}
                >
                  {step.complete ? (
                    <Check className="size-4" aria-label="Complete" />
                  ) : (
                    String(index + 1).padStart(2, "0")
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
        </CardContent>
      </Card>
      <div className="space-y-6">
        {!setup.workspace_name ? (
          <Card className="bg-deep [--card-inset:--spacing(6)]">
            <CardHeader>
              <CardTitle>
                <h2 className="text-xl">Next: name your workspace</h2>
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
                  Save workspace name
                  <ArrowRight aria-hidden="true" />
                </Button>
              </form>
            </CardContent>
          </Card>
        ) : (
          <NextStep
            {...(connected && !demo
              ? jobs[job]
              : {
                  title: demo ? "explore a watch-only treasury" : "bring your public addresses, nothing else",
                  detail: "Preview a CSV of existing addresses before you save it. Your current custodian keeps control.",
                  href: "/inventory",
                  action: demo ? "Open sample inventory" : "Preview address inventory",
                })}
          />
        )}
        <Card>
          <CardHeader>
            <CardTitle className="flex flex-wrap items-center justify-between gap-3">
              <h2>{demo ? "Demo environment" : "Console service"}</h2>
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
      </div>
    </div>
  );
}
