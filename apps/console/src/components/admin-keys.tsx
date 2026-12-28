"use client";

/**
 * "Admin keys": the key each admin signs changes to the wallet itself with
 * (addresses, limits, tokens, people's approval keys, freezes), and the
 * hand-over from the wallet server's own keys to them.
 *
 * Use: `<AdminKeys principal={principal} changes={changes} />` on Team &
 * access. With `waitingOnly` (Pending changes) it renders only what waits
 * for a signature. Renders nothing without `admin.read`. The server side is
 * `src/lib/approval-keys.ts`, `src/lib/admin-changes.ts` and
 * `services/local-stack/src/admin_people.rs`.
 */
import { useState } from "react";
import Link from "next/link";
import { KeyRound } from "lucide-react";
import { useAction, useConsole, useCustodyGet } from "@/components/administration";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import type { AdminChange } from "@/lib/admin-changes";
import { can, consoleApi, type Principal } from "@/lib/console-client";
import { custodyRequest } from "@/lib/custody-client";
import { createPasskey, type CreateOptions } from "@/lib/passkey-client";

/** The smallest group in which two others can replace a lost key. */
const NEEDED = 3;

type Keys = {
  people: { user_id: string; display_name: string; credential_id: string | null; label: string | null }[];
  mine: string | null;
  sign_url: string | null;
};
type Signing = { server_signs: boolean; admin_quorum: number; admins: string[]; waiting: { proposal_id: string; signed_by: string[] }[] };

/** Start or continue an approved hand-over; repeating it is harmless. */
export async function startTakeOver(changeId: string): Promise<string> {
  await custodyRequest(`admin-people/${changeId}/apply`, { method: "POST" });
  return " Now the admins sign it in with their keys, under Admin keys.";
}

export function AdminKeys({
  principal,
  changes,
  onProposed,
  waitingOnly = false,
}: {
  principal: Principal;
  changes: AdminChange[] | null;
  onProposed?: () => void;
  waitingOnly?: boolean;
}) {
  const readable = can(principal, "admin.read");
  const manage = can(principal, "people.manage");
  const keys = useConsole<Keys>("admin-keys", readable);
  const signing = useCustodyGet<Signing>("admin-people", readable);
  const action = useAction();
  const [label, setLabel] = useState("");
  const [replacing, setReplacing] = useState(false);
  if (!readable || !keys.data || !signing.data) return null;
  const { people, mine, sign_url } = keys.data;
  const { server_signs, admins, admin_quorum, waiting } = signing.data;
  const inForce = (id: string | null) => !!id && admins.includes(id);
  const settled = !server_signs && admins.length === people.length && people.every((p) => inForce(p.credential_id));
  const wanted = people.map((p) => p.credential_id).join();
  const vote = changes?.find((c) => c.action.kind === "admin_people" && c.action.people.map((p) => p.credential_id).join() === wanted && (c.status === "pending" || c.status === "applied"));
  const ready = people.filter((p) => p.credential_id).length;
  const mineLeft = waiting.filter((w) => !mine || !w.signed_by.includes(mine)).length;
  // Before the hand-over the server signs, so nothing waits for a person.
  const queue = !server_signs && waiting.length > 0 && (
    <div className="flex flex-wrap items-center justify-between gap-3 border p-4">
      <p className="text-sm">
        {waiting.length === 1 ? "1 change waits" : `${waiting.length} changes wait`} for {admin_quorum} Admin keys.{" "}
        {mineLeft === 0 ? "You signed; another admin has to." : inForce(mine) || mine ? `${mineLeft} without your signature.` : "Your key is not one of them yet."}
      </p>
      {mineLeft > 0 && sign_url && (
        <Button asChild size="sm">
          <a href={sign_url} target="_blank" rel="noopener noreferrer">Review and sign</a>
        </Button>
      )}
    </div>
  );
  if (waitingOnly) return queue || null;
  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base">Admin keys</CardTitle>
        <CardDescription>
          {server_signs
            ? "The wallet server still signs changes to addresses, limits and people by itself, once 2 admins approve here. Give each admin their own key and it no longer can."
            : `Changes to addresses, limits and people need ${admin_quorum} of these keys. The wallet server cannot sign them.`}
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-5">
        {queue}
        <ul className="divide-y border-y">
          {people.map((p) => (
            <li key={p.user_id} className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1 py-3">
              <span className="flex min-w-0 items-center gap-3">
                <KeyRound className="size-4 shrink-0 text-muted-foreground" aria-hidden="true" />
                <span className="truncate font-medium">{p.display_name}</span>
                {p.label && <span className="truncate text-sm text-muted-foreground">{p.label}</span>}
              </span>
              <span className="text-sm text-muted-foreground">
                {inForce(p.credential_id) ? "In use" : p.credential_id ? "Added, not in use yet" : "No key yet"}
              </span>
            </li>
          ))}
        </ul>
        {manage && (!mine || replacing) && (
          <form
            className="flex flex-wrap items-end gap-3"
            onSubmit={(event) => {
              event.preventDefault();
              void action.run(async () => {
                const options = await consoleApi<CreateOptions>("admin-keys/options", "POST");
                const credential = await createPasskey(options, "discouraged");
                await consoleApi("admin-keys", "POST", { credential, label });
                setLabel("");
                setReplacing(false);
                keys.reload();
                return "Admin key added.";
              });
            }}
          >
            <div className="grid min-w-56 flex-1 gap-2">
              <Label htmlFor="admin-key-label">Name your Admin key</Label>
              <Input id="admin-key-label" value={label} maxLength={60} required autoComplete="off" placeholder="YubiKey or Ledger" onChange={(event) => setLabel(event.target.value)} />
            </div>
            <Button type="submit" disabled={action.busy || !label.trim()}>{action.busy ? "Waiting for your key…" : "Add my Admin key"}</Button>
          </form>
        )}
        {manage && mine && !replacing && (
          <Button size="sm" variant="ghost" onClick={() => setReplacing(true)}>Replace my key</Button>
        )}
        {manage && !settled && !vote && (
          <div className="flex flex-wrap items-center gap-3">
            <Button
              disabled={action.busy || people.length < NEEDED || ready < people.length}
              aria-describedby="take-over-reason"
              onClick={() =>
                void action.run(async () => {
                  await consoleApi("admin-people", "POST");
                  onProposed?.();
                  return "Proposed. Another admin approves it under Pending changes.";
                })
              }
            >
              {server_signs ? "Hand signing to these keys" : "Update who signs"}
            </Button>
            <p id="take-over-reason" className="text-sm text-muted-foreground">
              {people.length < NEEDED
                ? `Needs ${NEEDED} admins, so the others can replace a lost key. You have ${people.length}.`
                : ready < people.length
                  ? `${ready} of ${people.length} admins added a key.`
                  : "Add everyone's approval keys first if you can: it takes fewer signatures before this."}
            </p>
          </div>
        )}
        {!settled && vote?.status === "pending" && (
          <p className="text-sm">
            Waiting for another admin to approve. <Link href="/team/pending" className="underline underline-offset-4">Pending changes</Link>
          </p>
        )}
        {manage && !settled && vote?.status === "applied" && !queue && (
          <Button
            disabled={action.busy}
            onClick={() =>
              void action.run(async () => {
                const next = await startTakeOver(vote.change_id);
                signing.reload();
                return `Started.${next}`;
              })
            }
          >
            Start the approved hand-over
          </Button>
        )}
        {action.status}
      </CardContent>
    </Card>
  );
}
