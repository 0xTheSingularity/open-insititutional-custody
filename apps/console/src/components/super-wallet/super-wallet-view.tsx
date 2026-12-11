"use client";

/**
 * The `/wallet` screens: a FROST Ed25519 super wallet whose user share
 * `a_u` stays in this browser (inside the WASM device) and whose other
 * half is the validators' threshold share. Tabs: Enroll, Approve, Rotate,
 * Backup, Escrow, Agent. Not audited; never use with real funds.
 *
 * The shell reads the catalog for the Solana network key, the user
 * (`GET users/{root}`) every 5 s, and the `user.*` delay events from
 * `GET events` every 5 s, and shows an alert with a one-tap cancel while a
 * rotation or recovery delay runs. Writes go through {@link WalletContext.run},
 * one at a time, and are gated by `canManageSuperWallet`.
 */
import { useCallback, useEffect, useRef, useState } from "react";
import Link from "next/link";
import { CircleAlert, Info, KeyRound, Wallet } from "lucide-react";
import { AuditNotice, NetworkBadge } from "@/components/custody-notice";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import type { Principal } from "@/lib/auth";
import { readEvent, type LifecycleEvent } from "@/lib/operations-model";
import {
  WALLET_TABS,
  canManageSuperWallet,
  isRootId,
  readEnrolled,
  runningDelays,
  unavailable,
  viewDelays,
  walletRequest,
  WalletRequestError,
  type EnrolledUser,
  type RunningDelays,
  type Unavailable,
  walletTab,
} from "@/lib/super-wallet";
import { cn } from "@/lib/utils";
import {
  deviceError,
  loadDevice,
  loadLocalWallet,
  saveLocalWallet,
  secretFromPasskey,
  secretFromWallet,
  settleApproval,
  settleRegistration,
  settleRotation,
  STORAGE,
  using,
  type LocalWallet,
} from "./device";
import { EnrollTab } from "./enroll";
import { ApproveTab } from "./approve";
import { useReleaseRelay } from "./session-relay";
import { BackupTab, DelayAlerts, EscrowTab, RotateTab } from "./lifecycle";
import { AgentTab } from "./agent";
import { EnrollLink, LoadingCard, StateCard, type WalletContext, type WalletNetwork } from "./shared";

const POLL_MS = 5000;

function pickNetwork(catalog: unknown): WalletNetwork | null {
  const c = catalog as {
    profiles?: { chain_profile_id: string; adapter_id: string; network_id: string; display_name: string }[];
    wallets?: { chain_profile_id: string; key_id: string }[];
  };
  const profile = c.profiles?.find((p) => p.adapter_id === "solana");
  const wallet = c.wallets?.find(
    (w) => w.chain_profile_id === profile?.chain_profile_id && !w.key_id.startsWith("sw-user-key/"),
  );
  return profile && wallet
    ? { keyId: wallet.key_id, networkId: profile.network_id, label: profile.display_name }
    : null;
}

/** The super wallet screens for `pathname` (`/wallet[/<tab>]`). */
export function SuperWalletView({
  principal,
  pathname,
  demo,
}: {
  principal: Principal | null;
  pathname: string;
  demo: boolean;
}) {
  const tab = walletTab(pathname) ?? "";
  const [local, setLocalState] = useState<LocalWallet | null>(null);
  const [localRead, setLocalRead] = useState(false);
  const [network, setNetwork] = useState<WalletNetwork | null>(null);
  const [user, setUser] = useState<EnrolledUser | null>(null);
  const [state, setState] = useState<"loading" | "ready" | Unavailable>("loading");
  const [detail, setDetail] = useState("");
  const [eventDelays, setEventDelays] = useState<RunningDelays>({ rotation: null, backup: null, escrow: null });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");
  const flight = useRef(false);
  const events = useRef<{ after: number; list: LifecycleEvent[]; failed: boolean }>({ after: 0, list: [], failed: false });

  const setLocal = useCallback((value: LocalWallet | null) => {
    saveLocalWallet(value);
    setLocalState(value);
  }, []);
  useEffect(() => {
    setLocalState(loadLocalWallet());
    setLocalRead(true);
    // Another tab rotated, recovered or replaced the approval passkey:
    // use the factor and credentials it saved.
    const onStorage = (event: StorageEvent) => {
      if (event.key === STORAGE || event.key === null) setLocalState(loadLocalWallet());
    };
    window.addEventListener("storage", onStorage);
    return () => window.removeEventListener("storage", onStorage);
  }, []);
  const root = local?.root ?? null;

  const reload = useCallback(async () => {
    if (demo) return;
    try {
      const catalog = await walletRequest("catalog");
      setNetwork(pickNetwork(catalog));
      if (root) {
        try {
          const enrolled = readEnrolled(await walletRequest(`users/${root}`));
          setUser(enrolled);
          const stored = loadLocalWallet();
          if (stored?.root === root) {
            const settled = settleApproval(
              settleRotation(settleRegistration(stored, true), enrolled.view),
              enrolled.passkey?.public_key_sec1,
            );
            if (settled !== stored) setLocal(settled);
            // Also take what another tab saved, when it differs from this tab's copy.
            else setLocalState((current) => (JSON.stringify(current) === JSON.stringify(stored) ? current : stored));
          }
        } catch (e) {
          if (unavailable(e) === "not-found") setUser(null);
          throw e;
        }
      } else {
        setUser(null);
        if (pickNetwork(catalog)) await walletRequest(`user-networks/${encodeURIComponent(pickNetwork(catalog)!.keyId)}`);
      }
      setState("ready");
      setDetail("");
    } catch (e) {
      setState(unavailable(e));
      setDetail(e instanceof Error ? e.message : "");
    }
  }, [demo, root, setLocal]);

  // Delay events: replay once, then follow from the last sequence.
  const pollEvents = useCallback(async () => {
    if (demo || !root || events.current.failed) return;
    try {
      for (let page = 0; page < 100; page++) {
        const value = await walletRequest(`events?after=${events.current.after}&limit=1000`);
        if (!Array.isArray(value)) throw new Error("unreadable events");
        const read = value.map(readEvent);
        events.current.list.push(...read.filter((e) => e.kind.startsWith("user.")));
        if (read.length) events.current.after = Math.max(events.current.after, ...read.map((e) => e.sequence));
        if (read.length < 1000) break;
      }
      setEventDelays(runningDelays(events.current.list, root));
    } catch (e) {
      // Without the event log (for example a vault-scoped person), the
      // view's own pending fields still drive the alerts.
      if (e instanceof WalletRequestError && e.status === 403) events.current.failed = true;
    }
  }, [demo, root]);

  useEffect(() => {
    if (!localRead) return;
    events.current = { after: 0, list: [], failed: false };
    void reload();
    void pollEvents();
    const timer = setInterval(() => {
      if (!flight.current) {
        void reload();
        void pollEvents();
      }
    }, POLL_MS);
    return () => clearInterval(timer);
  }, [localRead, reload, pollEvents]);

  const run = useCallback<WalletContext["run"]>(
    async (action) => {
      if (flight.current) return false;
      flight.current = true;
      setBusy(true);
      setError("");
      setMessage("");
      try {
        const device = await loadDevice();
        const done = await action(device);
        if (done) setMessage(done);
        return true;
      } catch (e) {
        // Device errors are JSON strings and WebAuthn errors DOMExceptions.
        setError(
          e instanceof DOMException || typeof e === "string"
            ? deviceError(e).message
            : e instanceof Error
              ? e.message
              : String(e),
        );
        return false;
      } finally {
        flight.current = false;
        setBusy(false);
        await reload();
        await pollEvents();
      }
    },
    [reload, pollEvents],
  );

  const viewed = user ? viewDelays(user.view) : { rotation: null, backup: null, escrow: null };
  // The view is authoritative once read; events fill in between polls.
  const delays: RunningDelays = {
    rotation: viewed.rotation ?? (user ? null : eventDelays.rotation),
    backup: viewed.backup ?? (user?.view.backup ? null : eventDelays.backup),
    escrow: viewed.escrow ?? (user?.view.escrow ? null : eventDelays.escrow),
  };
  const ctx: WalletContext = {
    principal,
    canManage: canManageSuperWallet(principal),
    canRelay: Boolean(principal?.capabilities.includes("transfer.propose")),
    local,
    setLocal,
    user,
    network,
    delays,
    busy,
    run,
    reload,
  };

  // Sessions this page opened still need their release answered after the
  // user leaves the Approve tab (which runs its own poll).
  useReleaseRelay(user?.root_id ?? null, ctx.canRelay && !demo && tab !== "approve");

  let body: React.ReactNode;
  if (demo) body = <StateCard kind="sample" />;
  else if (!localRead || (state === "loading" && (root || tab === "")))
    body = <LoadingCard label="Reading the wallet from the custody service…" />;
  else if (state !== "ready" && state !== "loading" && !(state === "not-found" && tab === ""))
    body = (
      <StateCard kind={state} detail={state === "forbidden" || state === "other" ? detail : undefined} onReload={() => void reload()}>
        {state === "not-found" && (
          <Button variant="outline" onClick={() => setLocal(null)}>
            Forget this wallet on this browser
          </Button>
        )}
      </StateCard>
    );
  else if (tab === "") body = <EnrollTab ctx={ctx} />;
  else if (!root || !user) body = <NoWallet ctx={ctx} />;
  else if (tab === "approve") body = <ApproveTab ctx={ctx} user={user} />;
  else if (tab === "rotate") body = <RotateTab ctx={ctx} user={user} />;
  else if (tab === "backup") body = <BackupTab ctx={ctx} user={user} />;
  else if (tab === "escrow") body = <EscrowTab ctx={ctx} user={user} />;
  else body = <AgentTab ctx={ctx} user={user} />;

  return (
    <section className="space-y-6" aria-labelledby="super-wallet-heading" aria-busy={busy}>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h2 id="super-wallet-heading" className="sr-only">
          Super wallet
        </h2>
        <div className="flex flex-wrap items-center gap-3 text-xs">
          <NetworkBadge network={demo ? "sample" : "simulator"} detail={network?.label} />
          <AuditNotice />
        </div>
      </div>
      <nav aria-label="Super wallet" className="-mx-1 flex gap-1 overflow-x-auto px-1 pb-1">
        {WALLET_TABS.map((item) => (
          <Button
            key={item.slug}
            asChild
            size="sm"
            variant={item.slug === tab ? "secondary" : "ghost"}
            className={cn("h-9 shrink-0", item.slug === tab && "font-semibold")}
          >
            <Link href={item.slug ? `/wallet/${item.slug}` : "/wallet"} aria-current={item.slug === tab ? "page" : undefined}>
              {item.label}
            </Link>
          </Button>
        ))}
      </nav>
      {!ctx.canManage && !demo && (
        <Alert>
          <Info aria-hidden="true" />
          <AlertTitle>Read and approve only</AlertTitle>
          <AlertDescription>
            Your roles do not include super wallet management (superwallet.manage), so enrolling,
            rotating, recovery and agent changes are off for your account.
          </AlertDescription>
        </Alert>
      )}
      {user && <DelayAlerts ctx={ctx} user={user} />}
      {error && (
        <Alert variant="destructive">
          <CircleAlert aria-hidden="true" />
          <AlertTitle>Request not completed</AlertTitle>
          <AlertDescription>{error}</AlertDescription>
        </Alert>
      )}
      <Alert
        role="status"
        aria-live="polite"
        className={message ? "border-success-border bg-success-surface text-success" : "sr-only"}
      >
        <AlertDescription className="text-inherit">{message || (busy ? "Request in progress." : "")}</AlertDescription>
      </Alert>
      {body}
    </section>
  );
}

/**
 * No wallet share on this browser: enroll one, or open one by root id. To
 * open, the user picks a factor (a passkey or a Solana wallet); it derives
 * a share once. When its point is the custody record's user point, the
 * browser records it as the current factor, so later screens prompt the
 * identity that actually answered. When it is the enrolled backup's point
 * (the primary was lost), the wallet opens for recovery only: the factor
 * is recorded as the backup and the Backup tab can request and complete
 * the recovery.
 */
function NoWallet({ ctx }: { ctx: WalletContext }) {
  const [value, setValue] = useState("");
  const root = value.trim();
  const valid = isRootId(root);
  const open = (kind: "passkey" | "wallet") =>
    void ctx.run(async (device) => {
      const enrolled = readEnrolled(await walletRequest(`users/${root}`));
      const derived =
        kind === "passkey"
          ? await secretFromPasskey(device, root, null).then((p) => ({
              secret: p.secret,
              factor: { kind: "passkey", credentialId: p.credentialId } as LocalWallet["factor"],
            }))
          : await secretFromWallet(device, root, ctx.network?.networkId ?? "solana").then((w) => ({
              secret: w.secret,
              factor: { kind: "wallet", wallet: w.wallet } as LocalWallet["factor"],
            }));
      const point = await using([derived.secret], () => derived.secret.user_point());
      if (point === enrolled.view.user_point) {
        ctx.setLocal({ root, factor: derived.factor, approvalCredentialId: null, address: null });
        return "Wallet opened on this browser.";
      }
      if (point === enrolled.view.backup?.backup_point) {
        ctx.setLocal({ root, factor: { kind: "passkey", credentialId: "" }, backup: derived.factor, approvalCredentialId: null, address: null });
        return "Opened for recovery with your backup factor. Use the Backup tab to recover the wallet.";
      }
      throw new Error(
        kind === "passkey"
          ? "This passkey holds neither this wallet's share nor its backup. Pick the passkey that holds one of them."
          : "This wallet holds neither this wallet's share nor its backup. Connect the wallet that holds one of them.",
      );
    });
  return (
    <StateCard kind="empty">
      <div className="flex w-full flex-col gap-4">
        <div>
          <EnrollLink />
        </div>
        <form
          className="flex flex-wrap items-end gap-3"
          onSubmit={(event) => {
            event.preventDefault();
            if (valid) open("passkey");
          }}
        >
          <div className="grid min-w-0 flex-1 gap-2">
            <Label htmlFor="open-root">Root id</Label>
            <Input
              id="open-root"
              placeholder="64 lowercase hex characters"
              className="font-mono"
              value={value}
              maxLength={64}
              onChange={(e) => setValue(e.target.value)}
              aria-invalid={value !== "" && !valid}
            />
          </div>
          <Button type="submit" variant="outline" disabled={!valid || ctx.busy}>
            <KeyRound aria-hidden="true" />
            Open with passkey
          </Button>
          <Button type="button" variant="outline" disabled={!valid || ctx.busy} onClick={() => open("wallet")}>
            <Wallet aria-hidden="true" />
            Open with wallet
          </Button>
        </form>
        <p className="text-xs text-muted-foreground">
          Use the passkey or wallet that holds your share now, or your backup factor to recover the wallet. It
          derives a share once to check it.
        </p>
      </div>
    </StateCard>
  );
}
