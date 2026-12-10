"use client";

/**
 * Agent tab: grant an agent capability (networks and a session cap) signed
 * by the current share; lower or revoke it with the backup factor, which
 * the agent does not hold; delegate the share to the network (permanent,
 * waits for the passkey step-up). Not audited; never use with real funds.
 */
import { useState } from "react";
import { Bot, Network, TriangleAlert } from "lucide-react";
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
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { readView, walletRequest, type EnrolledUser } from "@/lib/super-wallet";
import { currentSecret, secretFromPasskey, secretFromWallet, using, type DeviceModule } from "./device";
import { STEP_UP_NOTE, stepUpFor } from "./lifecycle";
import { Facts, Reason, manageReason, type WalletContext } from "./shared";

const NO_BACKUP = "No backup factor is enrolled: no factor the agent does not hold can change its capability.";
const DELEGATION_WARNING =
  "The validators will hold your share and sign without you. Rotation and recovery are refused afterwards. This cannot be undone.";

/** The Agent tab. */
// The custody API refuses network delegation until validators can sign a
// delegated user's sessions without the user party (`users.rs`,
// `delegate_user_to_network`); delegating now would leave the wallet unable
// to spend through the API.
const DELEGATION_REFUSED =
  "Not available yet: the custody service refuses network delegation until the validators can sign without you. Nothing can be sent.";

export function AgentTab({ ctx, user }: { ctx: WalletContext; user: EnrolledUser }) {
  const view = user.view;
  const agent = view.agent;
  const [name, setName] = useState(ctx.local?.agentName ?? "");
  const [networks, setNetworks] = useState(ctx.network?.networkId ?? "");
  const [max, setMax] = useState("10");
  const [lower, setLower] = useState("");
  const chain = ctx.network?.networkId ?? "solana";
  const mine = ctx.local?.root === user.root_id;
  const manage = manageReason(ctx);
  const delegated = view.network_delegated ? "Delegated to the network already." : null;
  const list = networks.split(",").map((n) => n.trim()).filter(Boolean);
  const maxN = Number(max);
  const grantError =
    !/^[ -~]{1,64}$/.test(name.trim())
      ? "Name the agent."
      : !list.length || list.some((n) => !/^[\x21-\x7e]{1,128}$/.test(n))
        ? "List one or more network ids, separated by commas."
        : !Number.isSafeInteger(maxN) || maxN < 1 || maxN > 4294967295
          ? "Allow at least one session."
          : null;
  const grantReason = manage ?? delegated ?? (!mine ? "This browser does not hold the share for this wallet." : null);
  const changeReason = manage ?? (view.backup ? null : NO_BACKUP);
  const delegateReason = manage ?? delegated ?? DELEGATION_REFUSED;

  const backupSecret = async (device: DeviceModule) => {
    const known = mine ? ctx.local!.backup : null;
    if (known?.kind === "wallet" || view.backup?.factor === "second_wallet")
      return (await secretFromWallet(device, user.root_id, chain)).secret;
    return (await secretFromPasskey(device, user.root_id, known?.kind === "passkey" ? known.credentialId : null)).secret;
  };
  const grant = () =>
    void ctx.run(async (device) => {
      const capability = { networks: list, max_sessions: maxN };
      const { secret } = await currentSecret(device, ctx.local!, chain);
      const signature = await using([secret], () =>
        secret.sign_agent_capability(JSON.stringify(view), JSON.stringify(capability)),
      );
      readView(await walletRequest(`users/${user.root_id}/agent`, { method: "POST", body: { capability, signature } }));
      ctx.setLocal({ ...ctx.local!, agentName: name.trim() });
      return `Agent ${name.trim()} can co-sign up to ${maxN} sessions.`;
    });
  const change = (revoke: boolean) =>
    void ctx.run(async (device) => {
      const change = revoke ? "revoke" : { lower: { networks: agent!.capability.networks, max_sessions: Number(lower) } };
      const secret = await backupSecret(device);
      const signature = await using([secret], () => secret.sign_agent_change(JSON.stringify(view), JSON.stringify(change)));
      await walletRequest(`users/${user.root_id}/agent/change`, { method: "POST", body: { change, signature } });
      return revoke ? "Agent revoked. Validators refuse its sessions from now on." : "Agent limit lowered.";
    });
  const lowerN = Number(lower);
  const lowerError =
    agent && (!Number.isSafeInteger(lowerN) || lowerN < 0 || lowerN >= agent.capability.max_sessions)
      ? `Enter fewer than ${agent.capability.max_sessions} sessions.`
      : null;

  return (
    <div className="space-y-6">
      <Alert className="border-warning-border bg-warning-surface">
        <TriangleAlert aria-hidden="true" />
        <AlertTitle>An agent holding your share can block recovery</AlertTitle>
        <AlertDescription>
          The agent holds the same share as you, so it can cancel every recovery and freeze the wallet.
          It cannot sign beyond its cap. Delegate only to an agent you would trust with that veto.
        </AlertDescription>
      </Alert>
      {agent ? (
        <Card data-testid="agent-card">
          <CardHeader>
            <Bot className="size-5 text-muted-foreground" aria-hidden="true" />
            <CardTitle>
              <h2>Agent {ctx.local?.agentName ?? ""}</h2>
            </CardTitle>
            <CardDescription>
              {agent.revoked
                ? "Revoked. Validators refuse its sessions, also after a rotation."
                : `Active, up to ${agent.capability.max_sessions} sessions`}
            </CardDescription>
            <CardAction>
              <Badge variant={agent.revoked ? "destructive" : "secondary"}>{agent.revoked ? "Revoked" : "Active"}</Badge>
            </CardAction>
          </CardHeader>
          <CardContent className="space-y-4">
            <Facts
              rows={[
                ["Networks", agent.capability.networks.join(", ")],
                ["Session cap", String(agent.capability.max_sessions)],
                ["Changed by", "Your backup factor only"],
              ]}
            />
            {!agent.revoked && (
              <div className="grid max-w-xs gap-2">
                <Label htmlFor="agent-lower">New session cap</Label>
                <Input id="agent-lower" inputMode="numeric" value={lower} onChange={(e) => setLower(e.target.value)} aria-invalid={lower !== "" && Boolean(lowerError)} />
              </div>
            )}
          </CardContent>
          {!agent.revoked && (
            <CardFooter className="flex flex-col items-start gap-3">
              <div className="flex flex-wrap gap-3">
                <Button variant="outline" disabled={ctx.busy || Boolean(changeReason) || Boolean(lowerError)} onClick={() => change(false)}>
                  Lower limit
                </Button>
                <Button variant="destructive" disabled={ctx.busy || Boolean(changeReason)} onClick={() => change(true)}>
                  Revoke with backup
                </Button>
              </div>
              {changeReason && <Reason>{changeReason}</Reason>}
            </CardFooter>
          )}
        </Card>
      ) : (
        <Card>
          <CardHeader>
            <Bot className="size-5 text-muted-foreground" aria-hidden="true" />
            <CardTitle>
              <h2>Grant an agent</h2>
            </CardTitle>
            <CardDescription>
              Your server or a TEE holds your share and co-signs with the validators, only on these
              networks and at most this many times. Your share cannot widen it later.
            </CardDescription>
          </CardHeader>
          <CardContent className="grid gap-4 sm:grid-cols-3">
            <div className="grid gap-2">
              <Label htmlFor="agent-name">Agent name</Label>
              <Input id="agent-name" value={name} maxLength={64} onChange={(e) => setName(e.target.value)} placeholder="payments-bot" />
            </div>
            <div className="grid gap-2">
              <Label htmlFor="agent-networks">Networks</Label>
              <Input id="agent-networks" value={networks} onChange={(e) => setNetworks(e.target.value)} />
            </div>
            <div className="grid gap-2">
              <Label htmlFor="agent-max">Max sessions</Label>
              <Input id="agent-max" inputMode="numeric" value={max} onChange={(e) => setMax(e.target.value)} />
            </div>
          </CardContent>
          <CardFooter className="flex flex-col items-start gap-3">
            <Button disabled={ctx.busy || Boolean(grantReason) || Boolean(grantError)} onClick={grant}>
              Grant agent
            </Button>
            {grantReason ? <Reason>{grantReason}</Reason> : grantError ? <Reason>{grantError}</Reason> : null}
            {!view.backup && <Reason>{NO_BACKUP}</Reason>}
          </CardFooter>
        </Card>
      )}
      <Card>
        <CardHeader>
          <Network className="size-5 text-muted-foreground" aria-hidden="true" />
          <CardTitle>
            <h2>Delegate to the network</h2>
          </CardTitle>
          <CardDescription>{DELEGATION_WARNING}</CardDescription>
          <CardAction>
            <Badge variant={view.network_delegated ? "destructive" : "outline"}>
              {view.network_delegated ? "Delegated" : "Permanent"}
            </Badge>
          </CardAction>
        </CardHeader>
        <CardFooter className="flex flex-col items-start gap-3">
          <AlertDialog>
            <AlertDialogTrigger asChild>
              <Button variant="destructive" disabled={ctx.busy || Boolean(delegateReason)}>
                Delegate to the network
              </Button>
            </AlertDialogTrigger>
            <AlertDialogContent>
              <AlertDialogHeader>
                <AlertDialogTitle>Delegate your share to the network?</AlertDialogTitle>
                <AlertDialogDescription>{DELEGATION_WARNING}</AlertDialogDescription>
              </AlertDialogHeader>
              <AlertDialogFooter>
                <AlertDialogCancel>Keep my share</AlertDialogCancel>
                <AlertDialogAction
                  variant="destructive"
                  onClick={() =>
                    void ctx.run(async (device) => {
                      const step_up = await stepUpFor(user.root_id, "network-delegation");
                      const { secret } = await currentSecret(device, ctx.local!, chain);
                      const deal = await using([secret], () =>
                        JSON.parse(secret.network_delegation(JSON.stringify(view), JSON.stringify(user.validator_identities))),
                      );
                      await walletRequest(`users/${user.root_id}/network-delegation`, { method: "POST", body: { deal, step_up } });
                      return "Delegated. The validators now sign without you.";
                    })
                  }
                >
                  Delegate permanently
                </AlertDialogAction>
              </AlertDialogFooter>
            </AlertDialogContent>
          </AlertDialog>
          <Reason>{delegateReason ?? STEP_UP_NOTE}</Reason>
        </CardFooter>
      </Card>
    </div>
  );
}
