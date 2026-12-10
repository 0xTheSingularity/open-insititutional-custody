"use client";

/**
 * Rotate, Backup and Escrow tabs, and the delay alerts every tab shows
 * while a rotation or recovery delay runs (from the view's pending fields
 * or the `user.*` events), each with a one-tap cancel. Every countdown is
 * computed from `ready_at` and updates each second. Not audited; never use
 * with real funds.
 */
import { useEffect, useState } from "react";
import { History, KeyRound, LifeBuoy, RefreshCw, ShieldAlert, TriangleAlert, Wallet } from "lucide-react";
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
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardAction, CardContent, CardDescription, CardFooter, CardHeader, CardTitle } from "@/components/ui/card";
import {
  BACKUP_DELAY_SECONDS,
  PRIMARY_DELAY_SECONDS,
  formatDelay,
  readView,
  walletRequest,
  type EnrolledUser,
} from "@/lib/super-wallet";
import {
  createPasskey,
  currentSecret,
  probeRotationCancel,
  secretFromPasskey,
  secretFromWallet,
  using,
  type DeviceModule,
  type LocalWallet,
  type UserSecret,
} from "./device";
import { consoleApi } from "@/lib/console-client";
import { getPasskey, type GetOptions } from "@/lib/passkey-client";
import { factorKnown } from "./device";
import { Countdown, Facts, Reason, factorLabel, manageReason, useReady, type WalletContext } from "./shared";

/** Why the screen cannot use the share on this browser, or null. */
function shareReason(ctx: WalletContext, user: EnrolledUser): string | null {
  return manageReason(ctx) ?? (ctx.local?.root === user.root_id && !factorKnown(ctx.local)
    ? "This browser opened the wallet for recovery and does not hold the current share."
    : ctx.local?.root !== user.root_id
      ? "This browser does not hold the share for this wallet."
      : null);
}

const chain = (ctx: WalletContext) => ctx.network?.networkId ?? "solana";

/** Sign one statement with the current share and post `{signature}`. */
async function signWithShare(
  ctx: WalletContext,
  device: DeviceModule,
  user: EnrolledUser,
  sign: (secret: UserSecret, view: string) => string,
  path: string,
) {
  const { secret } = await currentSecret(device, ctx.local!, chain(ctx));
  const signature = await using([secret], () => sign(secret, JSON.stringify(user.view)));
  return readView(await walletRequest(`users/${user.root_id}/${path}`, { method: "POST", body: { signature } }));
}

/** A new factor's secret under `root`: a new passkey or another wallet. */
async function newFactor(
  device: DeviceModule,
  root: string,
  kind: "passkey" | "wallet",
  networkId: string,
): Promise<{ secret: UserSecret; factor: LocalWallet["factor"] }> {
  if (kind === "wallet") {
    const w = await secretFromWallet(device, root, networkId);
    return { secret: w.secret, factor: { kind: "wallet", wallet: w.wallet } };
  }
  const pk = await createPasskey(`Super wallet ${root.slice(0, 8)}`);
  const { secret } = await secretFromPasskey(device, root, pk.credentialId);
  return { secret, factor: { kind: "passkey", credentialId: pk.credentialId } };
}

const dismissKey = (root: string, attempt: number | null) => `oic-sw-dismissed:${root}:${attempt ?? "r"}`;

/** The alerts for every running delay, shown on every tab. */
export function DelayAlerts({ ctx, user }: { ctx: WalletContext; user: EnrolledUser }) {
  const { rotation, backup, escrow } = ctx.delays;
  const [dismissed, setDismissed] = useState<string | null>(null);
  const [cancelRotation, setCancelRotation] = useState(false);
  useEffect(() => {
    if (backup) setDismissed(sessionStorage.getItem(dismissKey(user.root_id, backup.attempt)));
    void probeRotationCancel().then(setCancelRotation).catch(() => setCancelRotation(false));
  }, [backup, user.root_id]);
  const reason = shareReason(ctx, user);
  const cancel = (what: "backup" | "escrow") =>
    void ctx.run(async (device) => {
      if (what === "backup") {
        await signWithShare(ctx, device, user, (s, v) => s.sign_backup_cancel(v), "recoveries/cancel");
        return "Recovery cancelled. Your factor keeps the wallet.";
      }
      await signWithShare(ctx, device, user, (s, v) => s.sign_escrow_cancel(v), "escrow/requests/cancel");
      return "Company recovery request cancelled.";
    });
  return (
    <>
      {backup && dismissed !== "1" && (
        <Alert variant="destructive" data-testid="backup-recovery-alert">
          <ShieldAlert aria-hidden="true" />
          <AlertTitle>Recovery requested with your backup</AlertTitle>
          <AlertDescription className="space-y-3">
            <p>
              Attempt {backup.attempt}. If it was not you, cancel now. Otherwise the backup takes over
              in <Countdown readyAt={backup.ready_at} done="now: it can complete" />.
            </p>
            <div className="flex flex-wrap gap-2">
              <Button variant="destructive" size="sm" disabled={ctx.busy || Boolean(reason)} onClick={() => cancel("backup")}>
                Cancel recovery
              </Button>
              <Button
                variant="outline"
                size="sm"
                onClick={() => {
                  sessionStorage.setItem(dismissKey(user.root_id, backup.attempt), "1");
                  setDismissed("1");
                }}
              >
                It was me
              </Button>
            </div>
            {reason && <Reason>{reason}</Reason>}
          </AlertDescription>
        </Alert>
      )}
      {escrow && (
        <Alert className="border-warning-border bg-warning-surface" data-testid="escrow-request-alert">
          <TriangleAlert aria-hidden="true" />
          <AlertTitle>Company recovery requested</AlertTitle>
          <AlertDescription className="space-y-3">
            <p>
              {user.view.escrow?.holder ?? "The escrow holder"} asked to recover your share. It completes on{" "}
              {new Date(escrow.ready_at * 1000).toLocaleString()} (in <Countdown readyAt={escrow.ready_at} />)
              unless you cancel.
            </p>
            <Button variant="outline" size="sm" disabled={ctx.busy || Boolean(reason)} onClick={() => cancel("escrow")}>
              Cancel request
            </Button>
            {reason && <Reason>{reason}</Reason>}
          </AlertDescription>
        </Alert>
      )}
      {rotation && (
        <Alert data-testid="rotation-alert">
          <History aria-hidden="true" />
          <AlertTitle>Rotation pending</AlertTitle>
          <AlertDescription className="space-y-3">
            <p>
              Your share moves to a new factor. It completes in <Countdown readyAt={rotation.ready_at} />{" "}
              unless your current factor cancels it.
            </p>
            <RotationButtons ctx={ctx} user={user} canCancel={cancelRotation} readyAt={rotation.ready_at} />
          </AlertDescription>
        </Alert>
      )}
    </>
  );
}

function RotationButtons({
  ctx,
  user,
  canCancel,
  readyAt,
}: {
  ctx: WalletContext;
  user: EnrolledUser;
  canCancel: boolean;
  readyAt: number;
}) {
  const ready = useReady(readyAt);
  const reason = shareReason(ctx, user);
  const complete = () =>
    void ctx.run(async () => {
      await walletRequest(`users/${user.root_id}/rotations/complete`, { method: "POST", body: {} });
      if (ctx.local?.pendingFactor) ctx.setLocal({ ...ctx.local, factor: ctx.local.pendingFactor, pendingFactor: null, pendingPoint: null, pendingAt: null });
      return "Rotation completed. The new factor now holds your share; the address is unchanged.";
    });
  const cancel = () =>
    void ctx.run(async (device) => {
      await signWithShare(ctx, device, user, (s, v) => s.sign_rotation_cancel!(v), "rotations/cancel");
      if (ctx.local) ctx.setLocal({ ...ctx.local, pendingFactor: null, pendingPoint: null, pendingAt: null });
      return "Rotation cancelled. Your current factor keeps the share.";
    });
  return (
    <>
      <div className="flex flex-wrap gap-2">
        <Button variant="outline" size="sm" disabled={ctx.busy || Boolean(reason) || !canCancel} onClick={cancel}>
          Cancel rotation
        </Button>
        <Button size="sm" variant={ready ? "default" : "outline"} disabled={ctx.busy || !ready || Boolean(manageReason(ctx))} onClick={complete}>
          Complete
        </Button>
      </div>
      {reason ? (
        <Reason>{reason}</Reason>
      ) : !canCancel ? (
        <Reason>This device build has no rotation cancellation signature (sign_rotation_cancel is not exported yet).</Reason>
      ) : null}
      {!ready && <Reason>Complete is available once the delay has run.</Reason>}
    </>
  );
}

/** The Rotate tab. */
export function RotateTab({ ctx, user }: { ctx: WalletContext; user: EnrolledUser }) {
  const [kind, setKind] = useState<"passkey" | "wallet">("passkey");
  const view = user.view;
  const reason =
    shareReason(ctx, user) ??
    (view.network_delegated ? "Delegated to the network: rotation is refused." : null) ??
    (view.pending_rotation ? "A rotation is already pending." : null);
  const rotate = () =>
    void ctx.run(async (device) => {
      const { secret } = await currentSecret(device, ctx.local!, chain(ctx));
      const next = await newFactor(device, user.root_id, kind, chain(ctx)).catch((e) => {
        secret.free();
        throw e;
      });
      const { deal, point } = await using([secret, next.secret], () => ({
        deal: JSON.parse(secret.rotation(next.secret, JSON.stringify(view), JSON.stringify(user.validator_identities))),
        point: next.secret.user_point(),
      }));
      // Save the new factor before sending: if the reply is lost after the
      // validators rotated, the next load finds it by its user point.
      const saved = { ...ctx.local!, pendingFactor: next.factor, pendingPoint: point, pendingAt: Date.now() };
      ctx.setLocal(saved);
      const after = readView(await walletRequest(`users/${user.root_id}/rotations`, { method: "POST", body: { deal } }));
      if (after.pending_rotation) {
        // Saved again in case a read in another tab dropped it meanwhile;
        // from here the held rotation in the view keeps it.
        ctx.setLocal({ ...saved, pendingAt: null });
        return "Rotation held for the primary delay. Your current factor keeps the share until it completes.";
      }
      ctx.setLocal({ ...saved, factor: next.factor, pendingFactor: null, pendingPoint: null, pendingAt: null });
      return "Rotated. The new factor holds your share; the address is unchanged.";
    });
  return (
    <Card>
      <CardHeader>
        <RefreshCw className="size-5 text-muted-foreground" aria-hidden="true" />
        <CardTitle>
          <h2>Rotate your share</h2>
        </CardTitle>
        <CardDescription>
          Move your share to a new passkey or wallet. The address stays the same, and the old factor
          stops working.
        </CardDescription>
        <CardAction>
          <Badge variant="outline">{view.pending_rotation ? "Pending" : "No rotation pending"}</Badge>
        </CardAction>
      </CardHeader>
      <CardContent className="space-y-4">
        {view.pending_rotation && (
          <div className="rounded-2xl border p-4 text-sm" data-testid="rotation-pending">
            <p className="font-medium">
              Rotation pending · completes in <Countdown readyAt={view.pending_rotation.ready_at} />
            </p>
            <p className="mt-1 text-muted-foreground">
              Held because a backup is enrolled: {formatDelay(view.backup?.exit.primary_delay_seconds ?? PRIMARY_DELAY_SECONDS)}.
              Use the buttons in the alert above to cancel or complete it.
            </p>
          </div>
        )}
        <Facts
          rows={[
            ["Current factor", ctx.local?.root === user.root_id ? (ctx.local.factor.kind === "passkey" ? "Passkey" : "Wallet") : "Not on this browser"],
            [
              "Delay",
              view.backup
                ? `${formatDelay(view.backup.exit.primary_delay_seconds)}, because a backup is enrolled`
                : "None: a rotation applies at once",
            ],
          ]}
        />
        <div role="radiogroup" aria-label="New factor" className="flex flex-wrap gap-2">
          {(["passkey", "wallet"] as const).map((k) => (
            <Button key={k} role="radio" aria-checked={kind === k} size="sm" variant={kind === k ? "secondary" : "outline"} onClick={() => setKind(k)}>
              {k === "passkey" ? <KeyRound aria-hidden="true" /> : <Wallet aria-hidden="true" />}
              {k === "passkey" ? "New passkey" : "Another wallet"}
            </Button>
          ))}
        </div>
      </CardContent>
      <CardFooter className="flex flex-col items-start gap-3">
        <Button disabled={ctx.busy || Boolean(reason)} onClick={rotate}>
          Start rotation
        </Button>
        {reason && <Reason>{reason}</Reason>}
      </CardFooter>
    </Card>
  );
}

/** The Backup tab: your side and the backup holder's side. */
export function BackupTab({ ctx, user }: { ctx: WalletContext; user: EnrolledUser }) {
  const backup = user.view.backup;
  const pending = ctx.delays.backup;
  const ready = useReady(pending?.ready_at);
  const [kind, setKind] = useState<"passkey" | "wallet">(
    ctx.local?.backup?.kind ?? (backup?.factor === "second_wallet" ? "wallet" : "passkey"),
  );
  if (!backup)
    return (
      <Card role="status">
        <CardHeader>
          <LifeBuoy className="size-5 text-muted-foreground" aria-hidden="true" />
          <CardTitle>
            <h2>No backup factor</h2>
          </CardTitle>
          <CardDescription>
            A backup can only be added when the wallet is created. If you lose your factor, you lose
            the share{user.view.escrow ? ", unless company recovery runs" : ""}.
          </CardDescription>
        </CardHeader>
      </Card>
    );
  const blocked = manageReason(ctx) ?? (user.view.network_delegated ? "Delegated to the network: recovery is refused." : null);
  // The backup factor's secret and identity: the one enrolled here, or the
  // passkey or wallet that answers now.
  const backupSecret = async (device: DeviceModule): Promise<{ secret: UserSecret; factor: LocalWallet["factor"] }> => {
    const known = ctx.local?.root === user.root_id ? ctx.local.backup : null;
    if (known?.kind === "passkey" || (!known && kind === "passkey")) {
      const p = await secretFromPasskey(device, user.root_id, known?.kind === "passkey" ? known.credentialId : null);
      return { secret: p.secret, factor: { kind: "passkey", credentialId: p.credentialId } };
    }
    const w = await secretFromWallet(device, user.root_id, chain(ctx));
    return { secret: w.secret, factor: { kind: "wallet", wallet: w.wallet } };
  };
  const request = () =>
    void ctx.run(async (device) => {
      const { secret } = await backupSecret(device);
      const proof = await using([secret], () => secret.sign_backup_request(JSON.stringify(user.view)));
      await walletRequest(`users/${user.root_id}/recoveries`, { method: "POST", body: { proof } });
      return `Recovery requested. It can complete after ${formatDelay(backup.exit.backup_delay_seconds)} unless the primary factor cancels it.`;
    });
  const complete = () =>
    void ctx.run(async (device) => {
      const { secret, factor } = await backupSecret(device);
      const { mask, point } = await using([secret], () => ({
        mask: secret.backup_unseal_mask(JSON.stringify(user.view)),
        point: secret.user_point(),
      }));
      // Save the factor that unsealed the share before sending, as a
      // pending factor: the next load promotes it once the validators show
      // its user point, even if this reply is lost.
      const mine = ctx.local?.root === user.root_id ? ctx.local : null;
      const base: LocalWallet = mine ?? { root: user.root_id, factor, approvalCredentialId: null, address: null };
      ctx.setLocal({ ...base, pendingFactor: factor, pendingPoint: point, pendingAt: Date.now() });
      await walletRequest(`users/${user.root_id}/recoveries/complete`, { method: "POST", body: { mask } });
      ctx.setLocal({ ...base, factor, backup: null, pendingFactor: null, pendingPoint: null, pendingAt: null });
      return "Recovery completed. The backup factor now holds your share; the address is unchanged.";
    });
  return (
    <div className="space-y-6">
      <Card>
        <CardHeader>
          <LifeBuoy className="size-5 text-muted-foreground" aria-hidden="true" />
          <CardTitle>
            <h2>Backup factor</h2>
          </CardTitle>
          <CardDescription>Recovers your share if you lose your primary factor.</CardDescription>
          <CardAction>
            <Badge variant={pending ? "destructive" : "outline"}>{pending ? "Recovery pending" : "Enrolled"}</Badge>
          </CardAction>
        </CardHeader>
        <CardContent>
          <Facts
            rows={[
              ["Factor", factorLabel(backup.factor)],
              ["Recovery delay", formatDelay(backup.exit.backup_delay_seconds ?? BACKUP_DELAY_SECONDS)],
              ["Primary delay", formatDelay(backup.exit.primary_delay_seconds ?? PRIMARY_DELAY_SECONDS)],
              ["Can cancel a recovery", "Only your primary factor"],
              ["Next attempt", String(backup.next_attempt)],
            ]}
          />
        </CardContent>
      </Card>
      <Card>
        <CardHeader>
          <KeyRound className="size-5 text-muted-foreground" aria-hidden="true" />
          <CardTitle>
            <h2>Recover with your backup</h2>
          </CardTitle>
          <CardDescription>
            For the backup holder, after losing the primary factor. The primary factor can cancel until
            the delay has run.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          {pending && (
            <p className="text-sm">
              Attempt {pending.attempt} can complete in <Countdown readyAt={pending.ready_at} done="now" />.
            </p>
          )}
          {!ctx.local?.backup && (
            <div role="radiogroup" aria-label="Backup factor" className="flex flex-wrap gap-2">
              {(["passkey", "wallet"] as const).map((k) => (
                <Button key={k} role="radio" aria-checked={kind === k} size="sm" variant={kind === k ? "secondary" : "outline"} onClick={() => setKind(k)}>
                  {k === "passkey" ? "Backup passkey" : "Backup wallet"}
                </Button>
              ))}
            </div>
          )}
        </CardContent>
        <CardFooter className="flex flex-col items-start gap-3">
          <div className="flex flex-wrap gap-3">
            <Button variant="outline" disabled={ctx.busy || Boolean(blocked) || Boolean(pending)} onClick={request}>
              Request recovery
            </Button>
            <Button variant={pending && ready ? "default" : "outline"} disabled={ctx.busy || Boolean(blocked) || !pending || !ready} onClick={complete}>
              Complete recovery
            </Button>
          </div>
          {blocked ? (
            <Reason>{blocked}</Reason>
          ) : pending && !ready ? (
            <Reason>Complete is available once the recovery delay has run.</Reason>
          ) : null}
        </CardFooter>
      </Card>
    </div>
  );
}

/**
 * Escrow withdrawal and network delegation are permanent, so the custody
 * bridge forwards them only with a fresh passkey step-up from the signed-in
 * person (`super-wallet-server.ts`). This asks the console for the
 * challenge bound to `root` and `name` and returns the assertion to send as
 * `step_up` in the write's body.
 * Verify: `npm test` in `apps/console` ("super wallet step-up").
 */
export async function stepUpFor(root: string, name: "escrow-withdraw" | "network-delegation") {
  const options = await consoleApi<GetOptions>(`super-wallet/${root}/step-up/${name}`, "POST");
  return getPasskey(options);
}

export const STEP_UP_NOTE =
  "Permanent: your console passkey confirms it before anything is sent.";

/** The Escrow tab. */
export function EscrowTab({ ctx, user }: { ctx: WalletContext; user: EnrolledUser }) {
  const escrow = user.view.escrow;
  if (!escrow)
    return (
      <Card role="status">
        <CardHeader>
          <ShieldAlert className="size-5 text-muted-foreground" aria-hidden="true" />
          <CardTitle>
            <h2>Company recovery is off</h2>
          </CardTitle>
          <CardDescription>
            Company recovery was not allowed when the wallet was created, or it was withdrawn. It
            cannot be turned on again. No holder can request your share.
          </CardDescription>
        </CardHeader>
      </Card>
    );
  const pending = ctx.delays.escrow;
  const reason = shareReason(ctx, user);
  const withdraw = () =>
    void ctx.run(async (device) => {
      const step_up = await stepUpFor(user.root_id, "escrow-withdraw");
      const { secret } = await currentSecret(device, ctx.local!, chain(ctx));
      const signature = await using([secret], () => secret.sign_escrow_withdrawal(JSON.stringify(user.view)));
      await walletRequest(`users/${user.root_id}/escrow/withdraw`, { method: "POST", body: { signature, step_up } });
      return "Company recovery withdrawn. No holder can request your share.";
    });
  return (
    <Card>
      <CardHeader>
        <ShieldAlert className="size-5 text-muted-foreground" aria-hidden="true" />
        <CardTitle>
          <h2>Company recovery</h2>
        </CardTitle>
        <CardDescription>
          The holder can request your share. It completes only after the delay, and you can cancel
          until then.
        </CardDescription>
        <CardAction>
          <Badge variant={pending ? "destructive" : "outline"}>{pending ? "Request pending" : "Allowed"}</Badge>
        </CardAction>
      </CardHeader>
      <CardContent>
        <Facts
          rows={[
            ["Holder", escrow.holder],
            ["Delay", formatDelay(escrow.delay_seconds)],
            [
              "Request",
              pending ? (
                <span key="p">
                  Attempt {pending.attempt}, completes in <Countdown readyAt={pending.ready_at} />
                </span>
              ) : (
                "None"
              ),
            ],
          ]}
        />
      </CardContent>
      <CardFooter className="flex flex-col items-start gap-3">
        <AlertDialog>
          <AlertDialogTrigger asChild>
            <Button variant="destructive" disabled={ctx.busy || Boolean(reason)}>
              Withdraw escrow permanently
            </Button>
          </AlertDialogTrigger>
          <AlertDialogContent>
            <AlertDialogHeader>
              <AlertDialogTitle>Withdraw company recovery for good?</AlertDialogTitle>
              <AlertDialogDescription>
                {escrow.holder} can no longer request your share, and you cannot allow it again.
              </AlertDialogDescription>
            </AlertDialogHeader>
            <AlertDialogFooter>
              <AlertDialogCancel>Keep company recovery</AlertDialogCancel>
              <AlertDialogAction variant="destructive" onClick={withdraw}>
                Withdraw permanently
              </AlertDialogAction>
            </AlertDialogFooter>
          </AlertDialogContent>
        </AlertDialog>
        {reason ? <Reason>{reason}</Reason> : <Reason>{STEP_UP_NOTE}</Reason>}
        {user.view.agent && !user.view.agent.revoked && (
          <Reason>Withdrawal is also refused while an agent capability is in force.</Reason>
        )}
      </CardFooter>
    </Card>
  );
}
