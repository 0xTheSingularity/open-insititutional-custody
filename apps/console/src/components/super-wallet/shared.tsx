"use client";

/**
 * Pieces every super wallet tab shares: the context the shell hands each
 * tab, the one-second clock behind every countdown, the state cards for
 * loading, no access, no custody connection and no user desk, and the
 * "Your wallet" card. Not audited; never use with real funds.
 */
import { useEffect, useState, type ReactNode } from "react";
import Link from "next/link";
import { CircleAlert, KeyRound, LockKeyhole, Plug, RotateCw, Unplug } from "lucide-react";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardAction, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import type { Principal } from "@/lib/auth";
import {
  formatCountdown,
  formatDelay,
  secondsUntil,
  type EnrolledUser,
  type RunningDelays,
  type Unavailable,
} from "@/lib/super-wallet";
import { factorKnown, type DeviceModule, type LocalWallet } from "./device";

/** The Solana network the user's wallet lives on, from the catalog. */
export type WalletNetwork = { keyId: string; networkId: string; label: string };

/** What the shell gives every tab. */
export type WalletContext = {
  principal: Principal | null;
  /** {@link canManageSuperWallet}: user writes. */
  canManage: boolean;
  /** `transfer.propose`: session relay and the user's own approval. */
  canRelay: boolean;
  local: LocalWallet | null;
  setLocal: (value: LocalWallet | null) => void;
  user: EnrolledUser | null;
  network: WalletNetwork | null;
  delays: RunningDelays;
  busy: boolean;
  /** Run one write at a time; shows its error, or `message` on success,
   * and reloads the wallet afterwards. */
  run: (action: (device: DeviceModule) => Promise<string | void>) => Promise<boolean>;
  reload: () => Promise<void>;
};

/** Why user writes are disabled, or null when they are allowed. */
export function manageReason(ctx: WalletContext): string | null {
  if (!ctx.canManage)
    return "Your roles do not include super wallet management (superwallet.manage).";
  return null;
}

/** Unix milliseconds, updated every second. */
export function useNow(): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(timer);
  }, []);
  return now;
}

/** "completes in 23h 59m", live from `readyAt` (Unix seconds). */
export function Countdown({ readyAt, done = "ready now" }: { readyAt: number; done?: string }) {
  const now = useNow();
  const left = secondsUntil(readyAt, now);
  return (
    <time
      dateTime={new Date(readyAt * 1000).toISOString()}
      title={new Date(readyAt * 1000).toLocaleString()}
      className="tabular-nums"
    >
      {left ? formatCountdown(left) : done}
    </time>
  );
}

/** Whether `readyAt` has passed, re-evaluated every second. */
export function useReady(readyAt: number | null | undefined): boolean {
  const now = useNow();
  return readyAt != null && secondsUntil(readyAt, now) === 0;
}

/** A visible reason beside a disabled control. */
export function Reason({ children }: { children: ReactNode }) {
  return (
    <p className="flex items-start gap-2 text-xs leading-relaxed text-muted-foreground">
      <LockKeyhole className="mt-0.5 size-3.5 shrink-0" aria-hidden="true" />
      <span>{children}</span>
    </p>
  );
}

/** Label/value rows. */
export function Facts({ rows }: { rows: [string, ReactNode][] }) {
  return (
    <dl className="grid gap-x-6 gap-y-3 text-sm sm:grid-cols-[minmax(8rem,auto)_1fr]">
      {rows.map(([label, value]) => (
        <div key={label} className="contents">
          <dt className="text-muted-foreground">{label}</dt>
          <dd className="min-w-0 break-words">{value}</dd>
        </div>
      ))}
    </dl>
  );
}

export function LoadingCard({ label }: { label: string }) {
  return (
    <Card role="status">
      <CardContent className="space-y-4">
        <span className="text-sm text-muted-foreground">{label}</span>
        <Skeleton className="h-6 w-2/3" />
        <Skeleton className="h-28 w-full" />
      </CardContent>
    </Card>
  );
}

const STATES: Record<Unavailable | "sample" | "empty", { icon: typeof Plug; title: string; body: string }> = {
  empty: {
    icon: KeyRound,
    title: "No wallet share on this browser",
    body: "Create one, or open an existing wallet by its root id to approve, rotate or recover it.",
  },
  forbidden: {
    icon: LockKeyhole,
    title: "No access to super wallets",
    body: "The console refused this request for your account. Ask a security administrator for the role it names.",
  },
  disconnected: {
    icon: Unplug,
    title: "Local custody connection unavailable",
    body: "Use the local stack's private console.env handoff on the Next server, then reload. Nothing was changed.",
  },
  "no-desk": {
    icon: Plug,
    title: "This custody service has no user desk",
    body: "It answers super wallet routes with UNSUPPORTED_CAPABILITY: it runs without a super wallet user desk. Start a local stack that serves super wallet users on its FROST Solana key.",
  },
  "not-found": {
    icon: CircleAlert,
    title: "The custody service does not know this wallet",
    body: "No user with this root id is enrolled on the connected stack. Forget it on this browser, or open another one.",
  },
  other: {
    icon: CircleAlert,
    title: "The wallet could not be read",
    body: "Reload to try again. Nothing was changed.",
  },
  sample: {
    icon: LockKeyhole,
    title: "Custody integration is disabled in hosted samples",
    body: "Super wallets need the local custody stack. This public sample has none.",
  },
};

/** The card for a screen that cannot show its data. */
export function StateCard({
  kind,
  detail,
  onReload,
  children,
}: {
  kind: Unavailable | "sample" | "empty";
  detail?: string;
  onReload?: () => void;
  children?: ReactNode;
}) {
  const state = STATES[kind];
  return (
    <Card role="status" data-state={kind}>
      <CardHeader>
        <state.icon className="size-5 text-muted-foreground" aria-hidden="true" />
        <CardTitle>
          <h2>{state.title}</h2>
        </CardTitle>
        <CardDescription>{detail || state.body}</CardDescription>
      </CardHeader>
      {(onReload || children) && (
        <CardContent className="flex flex-wrap gap-3">
          {onReload && (
            <Button variant="outline" onClick={onReload}>
              <RotateCw aria-hidden="true" />
              Reload wallet
            </Button>
          )}
          {children}
        </CardContent>
      )}
    </Card>
  );
}

/** Factor names as people read them. */
export function factorLabel(factor: string | undefined | null): string {
  if (factor === "passkey_prf" || factor === "passkey") return "Passkey";
  if (factor === "second_wallet" || factor === "wallet") return "Second wallet";
  return factor ?? "None";
}

/** The "Your wallet" card: address, network, committee, backup, escrow. */
export function WalletCard({ ctx, user }: { ctx: WalletContext; user: EnrolledUser }) {
  const view = user.view;
  const local = ctx.local?.root === user.root_id ? ctx.local : null;
  return (
    <Card data-testid="your-wallet">
      <CardHeader>
        <KeyRound className="size-5 text-muted-foreground" aria-hidden="true" />
        <CardTitle>
          <h2>Your wallet</h2>
        </CardTitle>
        <CardDescription>
          Your share on this device plus the validators&apos; threshold share. Neither signs alone.
        </CardDescription>
        <CardAction>
          <Badge variant={view.network_delegated ? "destructive" : "outline"}>
            {view.network_delegated ? "Delegated to the network" : "Co-signed"}
          </Badge>
        </CardAction>
      </CardHeader>
      <CardContent>
        <Facts
          rows={[
            [
              "Address",
              local?.address ? (
                <span className="font-mono text-xs break-all">{local.address}</span>
              ) : (
                <span className="text-muted-foreground">Not enrolled as a custody wallet yet</span>
              ),
            ],
            ["Network", ctx.network ? `${ctx.network.label} (${ctx.network.networkId})` : view.network_key_id],
            ["Committee", `${view.threshold} of ${view.committee.length} validators`],
            [
              "Your factor",
              !local
                ? "Not on this browser"
                : !factorKnown(local)
                  ? "Not on this browser (opened for recovery)"
                  : local.factor.kind === "passkey"
                    ? "Passkey on this device"
                    : `Wallet ${short(local.factor.wallet)}`,
            ],
            [
              "Backup",
              view.backup
                ? `${factorLabel(view.backup.factor)} · recovery after ${formatDelay(view.backup.exit.backup_delay_seconds)}`
                : "None",
            ],
            [
              "Company recovery",
              view.escrow ? `${view.escrow.holder} · after ${formatDelay(view.escrow.delay_seconds)}` : "Not allowed",
            ],
            ["Approval passkey", user.passkey ? `Registered for ${user.passkey.rp_id}` : "Not registered"],
            ["Root id", <span key="root" className="font-mono text-xs break-all">{user.root_id}</span>],
          ]}
        />
      </CardContent>
    </Card>
  );
}

/** First and last characters of a long identifier. */
export function short(value: string): string {
  return value.length > 14 ? `${value.slice(0, 6)}…${value.slice(-6)}` : value;
}

/** An error or result line under a form. */
export function Outcome({ error, message }: { error?: string; message?: string }) {
  if (!error && !message) return null;
  return error ? (
    <Alert variant="destructive">
      <CircleAlert aria-hidden="true" />
      <AlertTitle>Not completed</AlertTitle>
      <AlertDescription>{error}</AlertDescription>
    </Alert>
  ) : (
    <Alert role="status" className="border-success-border bg-success-surface text-success">
      <AlertDescription className="text-inherit">{message}</AlertDescription>
    </Alert>
  );
}

/** Link to the Enroll tab. */
export function EnrollLink() {
  return (
    <Button asChild>
      <Link href="/wallet">Create your wallet share</Link>
    </Button>
  );
}

/** Whether nothing is running in `delays`. */
export function idle(delays: RunningDelays): boolean {
  return !delays.rotation && !delays.backup && !delays.escrow;
}
