"use client";

/**
 * Enroll tab ("Create your wallet share"): derive the user share in the
 * WASM device from a deterministic wallet signature or a passkey PRF
 * output, optionally deal a backup factor and company escrow (sealed to
 * the validators of `GET user-networks/{key}`; enrollment is their only
 * chance), then `POST users`, register the approval passkey and enroll the
 * user's Solana wallet. Not audited; never use with real funds.
 */
import { useState } from "react";
import { KeyRound, TriangleAlert, Wallet } from "lucide-react";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  BACKUP_DELAY_SECONDS,
  MIN_ESCROW_DELAY_SECONDS,
  PRIMARY_DELAY_SECONDS,
  canReplaceApprovalPasskey,
  formatDelay,
  readEnrolled,
  readNetwork,
  walletRequest,
  type EnrolledUser,
} from "@/lib/super-wallet";
import { cn } from "@/lib/utils";
import {
  createPasskey,
  currentSecret,
  factorKnown,
  secretFromPasskey,
  secretFromWallet,
  using,
  type LocalWallet,
  type UserSecret,
} from "./device";
import { Reason, WalletCard, manageReason, type WalletContext } from "./shared";

type Method = "wallet" | "passkey";

/**
 * Finish or repair the user's setup on an enrolled wallet: register the
 * approval passkey or enroll the Solana wallet when an earlier enrollment
 * stopped after `POST users`, and replace the approval passkey once a
 * rotation or recovery changed the share (the current share signs the new
 * passkey; the custody API refuses a replacement before the share changes).
 * Each step is idempotent, so a lost reply can be repeated after a reload.
 */
function SetupCard({ ctx, user }: { ctx: WalletContext; user: EnrolledUser }) {
  const local = ctx.local?.root === user.root_id ? ctx.local : null;
  const missingPasskey = !user.passkey;
  const missingWallet = Boolean(local && !local.address);
  const replace = canReplaceApprovalPasskey(user);
  if (!missingPasskey && !missingWallet && !replace) return null;
  const blocked =
    manageReason(ctx) ?? (!local || !factorKnown(local) ? "This browser does not hold the share for this wallet." : null);
  const chain = ctx.network?.networkId ?? "solana";

  const registerPasskey = (sign: boolean) =>
    void ctx.run(async (device) => {
      // A stored key from the interrupted enrollment is registered as is;
      // otherwise (or to replace) a new passkey is created here.
      const reuse = !sign && local!.approvalPublicKeySec1 && local!.approvalCredentialId;
      const approval = reuse
        ? { credentialId: local!.approvalCredentialId!, publicKeySec1: local!.approvalPublicKeySec1! }
        : await createPasskey(`Super wallet approvals ${user.root_id.slice(0, 8)}`);
      let signature: string | undefined;
      if (sign) {
        const { secret } = await currentSecret(device, local!, chain);
        signature = await using([secret], () => secret.sign_approval_passkey(JSON.stringify(user.view), approval.publicKeySec1));
      }
      // Save it before sending: if the reply is lost after the custody
      // service registered it, the next load finds it by its public key.
      const pendingApproval = { credentialId: approval.credentialId, publicKeySec1: approval.publicKeySec1, at: Date.now() };
      ctx.setLocal({ ...local!, pendingApproval });
      await walletRequest(`users/${user.root_id}/passkeys`, {
        method: "POST",
        body: { public_key_sec1: approval.publicKeySec1, rp_id: location.hostname, allowed_origins: [location.origin], signature },
      });
      ctx.setLocal({ ...local!, approvalCredentialId: approval.credentialId, approvalPublicKeySec1: approval.publicKeySec1, pendingApproval: null });
      return sign ? "Approval passkey replaced. Approve signatures with the new passkey." : "Approval passkey registered.";
    });
  const enrollWallet = () =>
    void ctx.run(async () => {
      const reply = (await walletRequest(`users/${user.root_id}/wallet`, { method: "POST" })) as {
        wallet?: { address_display?: string };
      };
      ctx.setLocal({ ...local!, address: reply.wallet?.address_display ?? null });
      return "Your Solana wallet is enrolled.";
    });

  return (
    <Card>
      <CardHeader>
        <KeyRound className="size-5 text-muted-foreground" aria-hidden="true" />
        <CardTitle>
          <h2>{replace ? "Replace your approval passkey" : "Finish setting up"}</h2>
        </CardTitle>
        <CardDescription>
          {replace
            ? "Your share changed since the approval passkey was registered. If that passkey was lost, create a new one; your current share signs it."
            : "Enrollment stopped before every step finished. Each step below is safe to repeat."}
        </CardDescription>
      </CardHeader>
      <CardFooter className="flex flex-col items-start gap-3">
        <div className="flex flex-wrap gap-3">
          {missingPasskey && (
            <Button disabled={ctx.busy || Boolean(blocked)} onClick={() => registerPasskey(false)}>
              Register approval passkey
            </Button>
          )}
          {missingWallet && (
            <Button variant="outline" disabled={ctx.busy || Boolean(blocked)} onClick={enrollWallet}>
              Enroll Solana wallet
            </Button>
          )}
          {replace && (
            <Button disabled={ctx.busy || Boolean(blocked)} onClick={() => registerPasskey(true)}>
              Create and register a new approval passkey
            </Button>
          )}
        </div>
        {blocked && <Reason>{blocked}</Reason>}
      </CardFooter>
    </Card>
  );
}

function Choice({
  selected,
  onSelect,
  icon: Icon,
  title,
  children,
  disabled,
}: {
  selected: boolean;
  onSelect: () => void;
  icon: typeof Wallet;
  title: string;
  children: React.ReactNode;
  disabled?: boolean;
}) {
  return (
    <button
      type="button"
      role="radio"
      aria-checked={selected}
      disabled={disabled}
      onClick={onSelect}
      className={cn(
        "flex flex-col gap-2 rounded-2xl border p-4 text-left text-sm transition-colors outline-none focus-visible:ring-3 focus-visible:ring-ring/30 disabled:opacity-50",
        selected ? "border-primary bg-primary/5" : "border-border hover:bg-muted/50",
      )}
    >
      <span className="flex items-center gap-2 font-medium">
        <Icon className="size-4" aria-hidden="true" />
        {title}
      </span>
      <span className="text-muted-foreground">{children}</span>
    </button>
  );
}

function Toggle({
  id,
  checked,
  onChange,
  label,
  disabled,
}: {
  id: string;
  checked: boolean;
  onChange: (value: boolean) => void;
  label: string;
  disabled?: boolean;
}) {
  return (
    <label htmlFor={id} className="flex items-center gap-3 text-sm font-medium">
      <input
        id={id}
        type="checkbox"
        className="size-4 accent-primary"
        checked={checked}
        disabled={disabled}
        onChange={(e) => onChange(e.target.checked)}
      />
      {label}
    </label>
  );
}

/**
 * Send `local`'s saved `POST users` body, then register the approval
 * passkey and enroll the Solana wallet. Every request is idempotent, so a
 * run whose reply was lost can be repeated with the same `local`.
 */
async function finishEnrollment(ctx: WalletContext, local: LocalWallet, setStep: (step: string) => void) {
  setStep("Registering your share with the validators");
  const existing = readEnrolled(await walletRequest("users", { method: "POST", body: local.pendingRegistration }));
  // A wallet-derived share enrolled before (another browser) returns its
  // existing record. When that record already has another approval passkey,
  // this browser's new one is never registered: forget it, so Approve asks
  // for the registered passkey and checks it (`assertionMatches`).
  const theirs = existing.passkey?.public_key_sec1;
  const foreign = Boolean(theirs && theirs !== local.approvalPublicKeySec1);
  const registered: LocalWallet = foreign
    ? { ...local, pendingRegistration: null, approvalCredentialId: null, approvalPublicKeySec1: null }
    : { ...local, pendingRegistration: null };
  ctx.setLocal(registered);
  if (!foreign && (!registered.approvalCredentialId || !registered.approvalPublicKeySec1))
    return "Your share is registered. Register an approval passkey next.";
  if (!foreign) {
    setStep("Registering your approval passkey");
    await walletRequest(`users/${local.root}/passkeys`, {
      method: "POST",
      body: { public_key_sec1: registered.approvalPublicKeySec1, rp_id: location.hostname, allowed_origins: [location.origin] },
    });
  }
  setStep("Enrolling your Solana wallet");
  const reply = (await walletRequest(`users/${local.root}/wallet`, { method: "POST" })) as {
    wallet?: { address_display?: string };
  };
  ctx.setLocal({ ...registered, address: reply.wallet?.address_display ?? null });
  return foreign
    ? "This wallet was already enrolled with another approval passkey. Approve signatures with that passkey; this browser asks for it the first time."
    : "Your wallet share is ready. It stays on this device; the validators hold the other half.";
}

const randomLabel = () =>
  `passkey-${Array.from(crypto.getRandomValues(new Uint8Array(16)), (b) => b.toString(16).padStart(2, "0")).join("")}`;

/** The Enroll tab. */
export function EnrollTab({ ctx }: { ctx: WalletContext }) {
  const [method, setMethod] = useState<Method>("passkey");
  const [backupOn, setBackupOn] = useState(false);
  const [backupKind, setBackupKind] = useState<Method>("passkey");
  const [escrowOn, setEscrowOn] = useState(false);
  const [holder, setHolder] = useState("");
  const [hours, setHours] = useState("24");
  const [step, setStep] = useState("");

  if (ctx.user)
    return (
      <div className="space-y-6">
        <WalletCard ctx={ctx} user={ctx.user} />
        <SetupCard ctx={ctx} user={ctx.user} />
      </div>
    );

  const delaySeconds = Number(hours) * 3600;
  const escrowError = !escrowOn
    ? null
    : !/^[ -~]{1,128}$/.test(holder.trim())
      ? "Name the holder (1 to 128 printable characters)."
      : !Number.isSafeInteger(delaySeconds) || delaySeconds < MIN_ESCROW_DELAY_SECONDS
        ? "The delay must be at least 24 hours."
        : null;
  const blocked = manageReason(ctx) ?? (!ctx.network ? "The custody catalog has no FROST Solana network key." : null);

  async function enroll() {
    const network = ctx.network!;
    await ctx.run(async (device) => {
      setStep("Reading the network's validators");
      const net = readNetwork(await walletRequest(`user-networks/${encodeURIComponent(network.keyId)}`));
      const netJson = JSON.stringify(net);
      const held: UserSecret[] = [];
      let root: string;
      let factor: LocalWallet["factor"];
      let approval: { credentialId: string; publicKeySec1: string };
      let backupFactor: LocalWallet["factor"] | null = null;
      const body: Record<string, unknown> = { network_key_id: net.network_key_id };
      await using(held, async () => {
        let primary: UserSecret;
        if (method === "wallet") {
          setStep("Sign the enrollment message twice in your wallet");
          const w = await secretFromWallet(device, null, network.networkId);
          held.push(w.secret);
          primary = w.secret;
          root = device.root_from_solana_wallet(w.wallet);
          factor = { kind: "wallet", wallet: w.wallet };
          setStep("Create the passkey that approves each signature");
          approval = await createPasskey(`Super wallet ${root.slice(0, 8)}`);
        } else {
          root = device.root_from_address(randomLabel());
          setStep("Create your passkey");
          approval = await createPasskey(`Super wallet ${root.slice(0, 8)}`);
          setStep("Use your passkey once more to derive your share");
          const p = await secretFromPasskey(device, root, approval.credentialId);
          held.push(p.secret);
          primary = p.secret;
          factor = { kind: "passkey", credentialId: approval.credentialId };
        }
        if (backupOn) {
          setStep(backupKind === "wallet" ? "Sign twice with your backup wallet" : "Create your backup passkey");
          let backup: UserSecret;
          if (backupKind === "wallet") {
            const w = await secretFromWallet(device, root, network.networkId);
            backup = w.secret;
            backupFactor = { kind: "wallet", wallet: w.wallet };
          } else {
            const pk = await createPasskey(`Super wallet backup ${root.slice(0, 8)}`);
            backup = (await secretFromPasskey(device, root, pk.credentialId)).secret;
            backupFactor = { kind: "passkey", credentialId: pk.credentialId };
          }
          held.push(backup);
          body.backup = JSON.parse(
            primary.backup_deal(
              backup,
              backupKind === "wallet" ? "second_wallet" : "passkey_prf",
              JSON.stringify({ primary_delay_seconds: PRIMARY_DELAY_SECONDS, backup_delay_seconds: BACKUP_DELAY_SECONDS }),
              netJson,
            ),
          );
        }
        if (escrowOn) {
          setStep(`${holder.trim()} presents the escrow holder's passkey`);
          const pk = await createPasskey(`Escrow holder ${holder.trim()}`);
          const escrow = (await secretFromPasskey(device, root, pk.credentialId)).secret;
          held.push(escrow);
          body.escrow = JSON.parse(
            primary.escrow_deal(escrow, JSON.stringify({ holder: holder.trim(), delay_seconds: delaySeconds }), netJson),
          );
        }
        body.registration = JSON.parse(primary.register());
      });
      // Save the request before sending it: if the reply is lost, the
      // next load still knows this share and resends the same body.
      const local: LocalWallet = {
        root: root!,
        pendingRegistration: body,
        factor: factor!,
        approvalCredentialId: approval!.credentialId,
        approvalPublicKeySec1: approval!.publicKeySec1,
        address: null,
        backup: backupFactor,
      };
      ctx.setLocal(local);
      return finishEnrollment(ctx, local, setStep);
    }).finally(() => setStep(""));
  }

  const pending = ctx.local?.pendingRegistration ? ctx.local : null;
  if (pending)
    return (
      <Card>
        <CardHeader>
          <KeyRound className="size-5 text-muted-foreground" aria-hidden="true" />
          <CardTitle>
            <h2>Finish enrolling</h2>
          </CardTitle>
          <CardDescription>
            This browser created a share for root {pending.root.slice(0, 8)}… but did not hear back from the
            custody service. Sending the same registration again is safe.
          </CardDescription>
        </CardHeader>
        <CardFooter className="flex flex-col items-start gap-3">
          <Button
            disabled={ctx.busy || Boolean(manageReason(ctx))}
            onClick={() => void ctx.run(() => finishEnrollment(ctx, pending, setStep)).finally(() => setStep(""))}
          >
            Send the registration again
          </Button>
          {step && (
            <p role="status" className="text-sm text-muted-foreground">
              {step}…
            </p>
          )}
          {manageReason(ctx) && <Reason>{manageReason(ctx)}</Reason>}
        </CardFooter>
      </Card>
    );

  const disabled = ctx.busy || Boolean(blocked) || Boolean(escrowError);
  return (
    <div className="space-y-6">
      <Card>
        <CardHeader>
          <KeyRound className="size-5 text-muted-foreground" aria-hidden="true" />
          <CardTitle>
            <h2>Create your wallet share</h2>
          </CardTitle>
          <CardDescription>
            Your wallet is your share plus the network&apos;s threshold share. Neither signs alone.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-6">
          <div role="radiogroup" aria-label="Where your share comes from" className="grid gap-3 md:grid-cols-2">
            <Choice selected={method === "wallet"} onSelect={() => setMethod("wallet")} icon={Wallet} title="Sign with a wallet" disabled={ctx.busy}>
              Your Solana wallet signs the enrollment message twice. Only wallets that sign
              deterministically work: both signatures must match.
            </Choice>
            <Choice selected={method === "passkey"} onSelect={() => setMethod("passkey")} icon={KeyRound} title="Use a passkey" disabled={ctx.busy}>
              A new passkey derives your share with its PRF extension. The passkey must support PRF.
            </Choice>
          </div>

          <fieldset className="space-y-3 rounded-2xl border p-4">
            <legend className="px-1 text-sm font-medium">Backup factor (optional, only now)</legend>
            <Toggle id="backup-on" checked={backupOn} onChange={setBackupOn} label="Add a backup factor" disabled={ctx.busy} />
            {backupOn && (
              <div role="radiogroup" aria-label="Backup factor" className="flex flex-wrap gap-2">
                {(["passkey", "wallet"] as const).map((kind) => (
                  <Button
                    key={kind}
                    type="button"
                    role="radio"
                    aria-checked={backupKind === kind}
                    size="sm"
                    variant={backupKind === kind ? "secondary" : "outline"}
                    onClick={() => setBackupKind(kind)}
                  >
                    {kind === "passkey" ? "Second passkey" : "Second wallet"}
                  </Button>
                ))}
              </div>
            )}
            <p className="text-xs leading-relaxed text-muted-foreground">
              The backup can take over after {formatDelay(BACKUP_DELAY_SECONDS)}, strictly longer than
              your own {formatDelay(PRIMARY_DELAY_SECONDS)}; your primary factor can cancel it until then.
            </p>
          </fieldset>

          <fieldset className="space-y-3 rounded-2xl border p-4">
            <legend className="px-1 text-sm font-medium">Company recovery (optional, only now)</legend>
            <Toggle id="escrow-on" checked={escrowOn} onChange={setEscrowOn} label="Allow company recovery" disabled={ctx.busy} />
            {escrowOn && (
              <div className="grid gap-4 sm:grid-cols-2">
                <div className="grid gap-2">
                  <Label htmlFor="escrow-holder">Holder</Label>
                  <Input id="escrow-holder" value={holder} maxLength={128} onChange={(e) => setHolder(e.target.value)} placeholder="Recovery desk" />
                </div>
                <div className="grid gap-2">
                  <Label htmlFor="escrow-delay">Delay (hours, at least 24)</Label>
                  <Input id="escrow-delay" inputMode="numeric" value={hours} onChange={(e) => setHours(e.target.value)} aria-invalid={Boolean(escrowError)} />
                </div>
              </div>
            )}
            <p className="text-xs leading-relaxed text-muted-foreground">
              The holder can request your share after the delay. You see the request and can cancel it
              until then. The holder presents their own passkey now.
            </p>
            {escrowError && <p className="text-xs text-destructive">{escrowError}</p>}
          </fieldset>

          {!backupOn && !escrowOn && (
            <Alert className="border-warning-border bg-warning-surface">
              <TriangleAlert aria-hidden="true" />
              <AlertTitle>If you lose this factor you lose the share</AlertTitle>
              <AlertDescription>
                Without a backup factor or company recovery, nobody can rebuild your share: not the
                validators and not the company. Backup and recovery can only be added now.
              </AlertDescription>
            </Alert>
          )}
        </CardContent>
        <CardFooter className="flex flex-col items-start gap-3">
          <Button disabled={disabled} onClick={() => void enroll()}>
            {method === "wallet" ? <Wallet aria-hidden="true" /> : <KeyRound aria-hidden="true" />}
            {method === "wallet" ? "Sign with a wallet" : "Use a passkey"}
          </Button>
          {step && (
            <p role="status" className="text-sm text-muted-foreground">
              {step}…
            </p>
          )}
          {blocked && <Reason>{blocked}</Reason>}
        </CardFooter>
      </Card>
    </div>
  );
}
