"use client";

/**
 * "Add an address": propose a new recipient for the wallet to pay. Shown on
 * Destinations to Admins. A second Admin approves it under Pending changes;
 * the server side is `destinations/proposals` in `src/lib/custody-admin.ts`.
 */
import { useState } from "react";
import Link from "next/link";
import { useAction } from "@/components/administration";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { custodyRequest } from "@/lib/custody-client";
import type { LocalCatalog } from "@/lib/custody-model";

const empty = { display_name: "", address: "", verification_evidence: "" };

export function AddAddress({ catalog }: { catalog: LocalCatalog }) {
  const networks = catalog.profiles.filter(
    (p, i, all) => (p.adapter_id === "solana" || p.adapter_id === "evm") && all.findIndex((q) => q.network_id === p.network_id) === i,
  );
  const [network, setNetwork] = useState((networks.find((p) => p.adapter_id === "solana") ?? networks[0])?.network_id ?? "");
  const [fields, setFields] = useState(empty);
  const [proposed, setProposed] = useState(false);
  const action = useAction();
  const field = (key: keyof typeof empty, label: string, placeholder: string, max: number) => (
    <div className="grid gap-2">
      <Label htmlFor={`address-${key}`}>{label}</Label>
      <Input
        id={`address-${key}`}
        className={key === "address" ? "font-mono text-sm" : undefined}
        value={fields[key]}
        onChange={(event) => setFields((all) => ({ ...all, [key]: event.target.value }))}
        placeholder={placeholder}
        maxLength={max}
        required
        autoComplete="off"
        spellCheck={false}
      />
    </div>
  );
  return (
    <Card>
      <CardHeader>
        <CardTitle>
          <h2>Add an address</h2>
        </CardTitle>
        <CardDescription>
          The wallet can pay it once a second Admin approves. Compare every character with the recipient: a typo can still be a valid address.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        <form
          className="grid max-w-2xl gap-4"
          onSubmit={(event) => {
            event.preventDefault();
            void action.run(async () => {
              setProposed(false);
              const { change } = (await custodyRequest("destinations/proposals", { method: "POST", body: { network_id: network, ...fields } })) as { change: unknown };
              setFields(empty);
              setProposed(true);
              return change ? "Address proposed. Another Admin approves it under Pending changes." : "Address proposed. Two Admins sign it under Pending changes.";
            });
          }}
        >
          <div className="grid gap-2">
            <Label htmlFor="address-network">Network</Label>
            <Select value={network} onValueChange={setNetwork}>
              <SelectTrigger id="address-network" className="w-full">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {networks.map((p) => (
                  <SelectItem key={p.network_id} value={p.network_id}>
                    {p.display_name}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
          {field("display_name", "Name", "Treasury Ledger", 64)}
          {field("address", "Address", "Paste the full address", 128)}
          {field("verification_evidence", "How you checked it", "Read it on the Ledger screen", 300)}
          <div>
            <Button type="submit" disabled={action.busy || !network || Object.values(fields).some((v) => !v.trim())}>
              {action.busy ? "Proposing…" : "Propose address"}
            </Button>
          </div>
        </form>
        {action.status}
        {proposed && (
          <Link href="/team/pending" className="text-sm underline underline-offset-4">
            Open Pending changes
          </Link>
        )}
      </CardContent>
    </Card>
  );
}
