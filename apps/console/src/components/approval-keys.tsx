"use client";

/**
 * "Your approval keys": the passkeys, YubiKeys and Ledgers the signed-in
 * Approver approves transfers with, and the way to add one.
 *
 * Use: `<ApprovalKeys principal={principal} />` on Team & access. With
 * `prompt` (the Approvals page) it renders only while the person has fewer
 * than two keys, so first-time setup sits where the first approval happens.
 * Renders nothing for people without the Approver role. The server side is
 * `src/lib/approval-keys.ts`.
 */
import { useState } from "react";
import Link from "next/link";
import { KeyRound } from "lucide-react";
import { useAction, useConsole, useCustodyGet } from "@/components/administration";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { can, consoleApi, type Principal } from "@/lib/console-client";
import { createPasskey, type CreateOptions } from "@/lib/passkey-client";

const WANTED = 2;

export function ApprovalKeys({ principal, prompt = false }: { principal: Principal; prompt?: boolean }) {
  const approver = principal.roles.includes("business_approver");
  const mine = useConsole<{ change_id: string; credential_id: string; label: string; status: "pending" | "applied" }[]>("approval-keys", approver);
  const active = useCustodyGet<{ credential_id: string }[]>("approval-credentials", approver);
  const action = useAction();
  const [label, setLabel] = useState("");
  // Keep the confirmation on screen after the key that completes the pair.
  const [added, setAdded] = useState(false);
  if (!approver || !mine.data || (prompt && mine.data.length >= WANTED && !added)) return null;
  const keys = mine.data;
  const state = (key: (typeof keys)[number]) =>
    active.data?.some((k) => k.credential_id === key.credential_id)
      ? "Ready"
      : key.status === "pending"
        ? "Waiting for 2 admins"
        : active.data
          ? "Approved, an admin still has to finish it"
          : "Approved";
  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base">Your approval keys</CardTitle>
        <CardDescription>
          You approve transfers with a passkey, YubiKey or Ledger. Add two on different devices, so losing one does not lock you out.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-5">
        {keys.length > 0 && (
          <ul className="divide-y border-y">
            {keys.map((key) => (
              <li key={key.change_id} className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1 py-3">
                <span className="flex min-w-0 items-center gap-3">
                  <KeyRound className="size-4 shrink-0 text-muted-foreground" aria-hidden="true" />
                  <span className="truncate font-medium">{key.label}</span>
                </span>
                {key.status === "pending" && can(principal, "people.manage") ? (
                  <Link href="/team/pending" className="text-sm underline underline-offset-4">{state(key)}</Link>
                ) : (
                  <span className="text-sm text-muted-foreground">{state(key)}</span>
                )}
              </li>
            ))}
          </ul>
        )}
        <form
          className="flex flex-wrap items-end gap-3"
          onSubmit={(event) => {
            event.preventDefault();
            void action.run(async () => {
              const options = await consoleApi<CreateOptions>("approval-keys/options", "POST");
              const credential = await createPasskey(options, "discouraged");
              await consoleApi("approval-keys", "POST", { credential, label });
              setLabel("");
              setAdded(true);
              mine.reload();
              return "Key added. It can approve transfers once 2 admins confirm it.";
            });
          }}
        >
          <div className="grid min-w-56 flex-1 gap-2">
            <Label htmlFor="approval-key-label">Name this key</Label>
            <Input
              id="approval-key-label"
              value={label}
              maxLength={60}
              required
              autoComplete="off"
              placeholder={keys.length ? "Backup YubiKey" : "MacBook, YubiKey or Ledger"}
              onChange={(event) => setLabel(event.target.value)}
            />
          </div>
          <Button type="submit" disabled={action.busy || !label.trim()}>
            {action.busy ? "Waiting for your key…" : keys.length ? "Add another key" : "Add approval key"}
          </Button>
        </form>
        {action.status}
      </CardContent>
    </Card>
  );
}
