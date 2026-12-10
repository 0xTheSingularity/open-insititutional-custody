"use client";

import { useMemo, useState } from "react";
import Link from "next/link";
import { Plus, Trash2 } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Badge } from "@/components/ui/badge";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { custodyRequest } from "@/lib/custody-client";
import { parseDecimalUnits } from "@/lib/amount";
import type { LocalAsset, LocalCatalog } from "@/lib/custody-model";
import { can, type Principal } from "@/lib/console-client";
import {
  contentOf,
  diffPolicies,
  validateDraft,
  type ActivePolicy,
  type PolicyRule,
} from "@/lib/policy";

const DAY = 86400;

/** Base units as a decimal string for `asset`, without rounding. */
function units(value: string, asset: Pick<LocalAsset, "decimals"> | undefined) {
  if (!asset) return value;
  const digits = BigInt(value).toString().padStart(asset.decimals + 1, "0");
  const whole = asset.decimals ? digits.slice(0, -asset.decimals) : digits;
  const fraction = asset.decimals
    ? digits.slice(-asset.decimals).replace(/0+$/, "")
    : "";
  return fraction ? `${whole}.${fraction}` : whole;
}

type TierRow = { above: string; approvals: string };
type RuleEdit = {
  rule_id: string;
  approvals: string;
  tiers: TierRow[];
  perTransfer: string;
  daily: string;
};

/**
 * Vault policy (`/vaults/{id}/policy`): for every rule that covers the
 * vault, who must approve at each amount (approval tiers), how much one
 * transfer and one rolling day may move (per-token limits), and the
 * destination allowlist on the vault's networks.
 *
 * How to use: admins with every vault edit the tiers and limits, then
 * "Propose change" posts the whole active policy with these rules at the
 * next epoch to `custody-api/v1/policies/proposals`. Two admins approve it
 * at Team & access → Pending changes; a widening change then waits for the
 * policy's widening delay. Amounts are typed in token units when a rule
 * names exactly one token, else in base units. Everyone else reads it.
 *
 * Verify: open `/vaults/<id>/policy` as an admin, add a tier "above 100,
 * 2 approvers", and propose; Team & access → Pending changes lists
 * "Activate policy epoch N+1".
 */
export function VaultPolicy({
  vaultId,
  catalog,
  principal,
  disabled,
}: {
  vaultId: string;
  catalog: LocalCatalog;
  principal: Principal | null;
  disabled: boolean;
}) {
  const active = catalog.policy as unknown as ActivePolicy;
  const vault = catalog.vaults.find((v) => v.vault_id === vaultId);
  const rules = active.rules.filter(
    (r) => !r.vaults.length || r.vaults.includes(vaultId),
  );
  const mayEdit =
    can(principal, "config.request") && Boolean(principal?.vaults.includes("*"));
  const assetOf = (rule: PolicyRule) =>
    rule.assets.length === 1
      ? catalog.assets.find((a) => a.asset_id === rule.assets[0])
      : undefined;
  const initial = (rule: PolicyRule): RuleEdit => {
    const asset = assetOf(rule);
    const daily = rule.rolling_limits.find((l) => l.window_seconds === DAY);
    return {
      rule_id: rule.rule_id,
      approvals: String(rule.required_approvals),
      tiers: (rule.approval_tiers ?? []).map((t) => ({
        above: units(t.above_base_units, asset),
        approvals: String(t.required_approvals),
      })),
      perTransfer: units(rule.max_amount_per_operation, asset),
      daily: daily ? units(daily.max_outflow_base_units, asset) : "",
    };
  };
  const [edits, setEdits] = useState<RuleEdit[]>(() => rules.map(initial));
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [proposed, setProposed] = useState<string | null>(null);
  const update = (index: number, change: Partial<RuleEdit>) =>
    setEdits((all) => all.map((e, i) => (i === index ? { ...e, ...change } : e)));

  // The whole next bundle, or the reason it cannot be built.
  const next = useMemo(() => {
    const problems: string[] = [];
    const amount = (text: string, asset: LocalAsset | undefined, label: string) => {
      const parsed = asset
        ? parseDecimalUnits(text, asset.decimals)
        : /^(0|[1-9][0-9]{0,38})$/.test(text.trim())
          ? text.trim()
          : null;
      if (parsed === null) problems.push(`${label}: enter an exact amount${asset ? ` with at most ${asset.decimals} decimals` : " in base units"}.`);
      return parsed ?? "0";
    };
    const changed = active.rules.map((rule) => {
      const edit = edits.find((e) => e.rule_id === rule.rule_id);
      if (!edit) return rule;
      const asset = assetOf(rule);
      const base = Number(edit.approvals);
      if (!Number.isInteger(base) || base < 0 || base > 255)
        problems.push(`${rule.rule_id}: approvers must be 0 to 255.`);
      const tiers = edit.tiers.map((t, i) => {
        const n = Number(t.approvals);
        if (!Number.isInteger(n) || n < 1 || n > 255)
          problems.push(`${rule.rule_id} tier ${i + 1}: approvers must be 1 to 255.`);
        return {
          above_base_units: amount(t.above, asset, `${rule.rule_id} tier ${i + 1}`),
          required_approvals: n,
        };
      });
      const rolling = rule.rolling_limits.filter((l) => l.window_seconds !== DAY);
      if (edit.daily.trim())
        rolling.push({
          window_seconds: DAY,
          max_outflow_base_units: amount(edit.daily, asset, `${rule.rule_id} rolling 24 h`),
        });
      const out: PolicyRule = {
        ...rule,
        required_approvals: base,
        max_amount_per_operation: amount(edit.perTransfer, asset, `${rule.rule_id} per transfer`),
        rolling_limits: rolling.sort((a, b) => a.window_seconds - b.window_seconds),
      };
      if (tiers.length) out.approval_tiers = tiers;
      else delete out.approval_tiers;
      return out;
    });
    const content = { ...contentOf(active), rules: changed };
    problems.push(
      ...validateDraft(content, {
        vaults: catalog.vaults.map((v) => v.vault_id),
        assets: catalog.assets.map((a) => a.asset_id),
        destinations: [...new Set(catalog.destinations.map((d) => d.destination_id))],
      }),
    );
    return {
      problems,
      changes: problems.length ? [] : diffPolicies(contentOf(active), content),
      bundle: {
        ...active,
        ...content,
        policy_epoch: active.policy_epoch + 1,
        administrative_signatures: [],
      },
    };
    // assetOf reads catalog, which is in the dependency list.
  }, [edits, active, catalog]);

  async function propose() {
    setBusy(true);
    setError("");
    try {
      const reply = (await custodyRequest("policies/proposals", {
        method: "POST",
        body: next.bundle,
      })) as { proposal?: { proposal_id?: unknown } };
      setProposed(String(reply.proposal?.proposal_id ?? ""));
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  // A change in words and token units, such as "3 approvers above 5,000,000".
  const readable = (scope: string, field: string, side: "before" | "after") => {
    const id = scope.replace(/^Rule /, "");
    const rule = (side === "before" ? active.rules : next.bundle.rules).find((r) => r.rule_id === id);
    if (!rule) return null;
    const asset = assetOf(rule);
    const unit = asset ? ` ${asset.symbol}` : " base units";
    const shown = (v: string) => {
      const [whole, fraction] = units(v, asset).split(".");
      const grouped = whole.replace(/\B(?=(\d{3})+(?!\d))/g, ",");
      return fraction ? `${grouped}.${fraction}` : grouped;
    };
    if (field === "approval_tiers")
      return (rule.approval_tiers ?? []).map((t) => `${t.required_approvals} above ${shown(t.above_base_units)}${unit}`).join("; ") || "no tiers";
    if (field === "required_approvals") return `${rule.required_approvals} for any amount`;
    if (field === "max_amount_per_operation") return `${shown(rule.max_amount_per_operation)}${unit} per transfer`;
    if (field === "rolling_limits")
      return rule.rolling_limits.map((l) => `${shown(l.max_outflow_base_units)}${unit} per ${l.window_seconds / 3600} h`).join("; ") || "no rolling limit";
    return null;
  };
  const label: Record<string, string> = {
    approval_tiers: "approvers by amount",
    required_approvals: "approvers",
    max_amount_per_operation: "per-transfer limit",
    rolling_limits: "rolling limits",
  };

  const networks = new Set(
    catalog.wallets.filter((w) => w.vault_id === vaultId).map((w) => w.network_id),
  );
  const destinations = catalog.destinations.filter((d) => networks.has(d.network_id));
  const symbol = (id: string) => catalog.assets.find((a) => a.asset_id === id)?.symbol ?? id;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h2 className="font-heading text-2xl">{vault?.display_name ?? vaultId}</h2>
          <p className="mt-1 text-sm text-muted-foreground">
            Policy {active.policy_id}, epoch {active.policy_epoch}. Each change
            is a proposal two admins approve; the first matching rule applies.
          </p>
        </div>
        <Button asChild variant="outline">
          <Link href={`/vaults/${encodeURIComponent(vaultId)}`}>Back to vault</Link>
        </Button>
      </div>
      {error && (
        <Alert variant="destructive" role="alert">
          <AlertTitle>Not proposed</AlertTitle>
          <AlertDescription>{error}</AlertDescription>
        </Alert>
      )}
      {proposed !== null && (
        <Alert role="status">
          <AlertTitle>Policy epoch {next.bundle.policy_epoch} proposed; 1 of 2 admin approvals recorded</AlertTitle>
          <AlertDescription>
            <span>
              Another admin approves it at{" "}
              <Link className="underline underline-offset-4" href="/team/pending">
                Team & access → Pending changes
              </Link>
              . Proposal <code className="text-xs">{proposed}</code>.
            </span>
          </AlertDescription>
        </Alert>
      )}
      {rules.length === 0 && (
        <Alert>
          <AlertTitle>No rule covers this vault</AlertTitle>
          <AlertDescription>Every transfer from it is denied.</AlertDescription>
        </Alert>
      )}
      {rules.map((rule) => {
        const index = edits.findIndex((e) => e.rule_id === rule.rule_id);
        const edit = edits[index];
        const asset = assetOf(rule);
        const unit = asset ? asset.symbol : "base units";
        const locked = !mayEdit || disabled || busy || proposed !== null;
        return (
          <Card key={rule.rule_id}>
            <CardHeader>
              <CardTitle>
                <h3 className="font-mono text-sm">{rule.rule_id}</h3>
              </CardTitle>
              <CardDescription>
                Tokens {rule.assets.map(symbol).join(", ") || "any"} ·
                destinations {rule.destinations.join(", ") || "any enrolled"}
                {rule.exclude_proposer ? " · the proposer never counts as an approver" : ""}
              </CardDescription>
            </CardHeader>
            <CardContent className="grid gap-6 lg:grid-cols-2">
              <section className="space-y-3" aria-labelledby={`${rule.rule_id}-tiers`}>
                <h4 id={`${rule.rule_id}-tiers`} className="text-sm font-medium">
                  Approvals by amount
                </h4>
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Amount ({unit})</TableHead>
                      <TableHead>Approvers</TableHead>
                      <TableHead>
                        <span className="sr-only">Remove</span>
                      </TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    <TableRow>
                      <TableCell className="text-muted-foreground">Any amount</TableCell>
                      <TableCell>
                        <Input
                          aria-label={`${rule.rule_id} approvers for any amount`}
                          className="h-9 w-20"
                          inputMode="numeric"
                          value={edit.approvals}
                          readOnly={locked}
                          onChange={(e) => update(index, { approvals: e.target.value })}
                        />
                      </TableCell>
                      <TableCell />
                    </TableRow>
                    {edit.tiers.map((tier, t) => (
                      <TableRow key={t}>
                        <TableCell>
                          <div className="flex items-center gap-2">
                            <span className="text-muted-foreground">above</span>
                            <Input
                              aria-label={`${rule.rule_id} tier ${t + 1} amount`}
                              className="h-9 min-w-24 font-mono"
                              inputMode="decimal"
                              value={tier.above}
                              readOnly={locked}
                              onChange={(e) =>
                                update(index, {
                                  tiers: edit.tiers.map((x, i) => (i === t ? { ...x, above: e.target.value } : x)),
                                })
                              }
                            />
                          </div>
                        </TableCell>
                        <TableCell>
                          <Input
                            aria-label={`${rule.rule_id} tier ${t + 1} approvers`}
                            className="h-9 w-20"
                            inputMode="numeric"
                            value={tier.approvals}
                            readOnly={locked}
                            onChange={(e) =>
                              update(index, {
                                tiers: edit.tiers.map((x, i) => (i === t ? { ...x, approvals: e.target.value } : x)),
                              })
                            }
                          />
                        </TableCell>
                        <TableCell>
                          {!locked && (
                            <Button
                              variant="ghost"
                              size="icon"
                              aria-label={`Remove tier ${t + 1}`}
                              onClick={() => update(index, { tiers: edit.tiers.filter((_, i) => i !== t) })}
                            >
                              <Trash2 aria-hidden="true" />
                            </Button>
                          )}
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
                {!locked && edit.tiers.length < 8 && (
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={() =>
                      update(index, {
                        tiers: [...edit.tiers, { above: "", approvals: String(Number(edit.approvals) + 1) }],
                      })
                    }
                  >
                    <Plus aria-hidden="true" />
                    Add tier
                  </Button>
                )}
                <p className="text-xs text-muted-foreground">
                  The highest tier an amount is above applies.
                </p>
              </section>
              <section className="space-y-3" aria-labelledby={`${rule.rule_id}-limits`}>
                <h4 id={`${rule.rule_id}-limits`} className="text-sm font-medium">
                  Limits ({unit})
                </h4>
                <div className="grid gap-4 sm:grid-cols-2">
                  <div className="space-y-2">
                    <Label htmlFor={`${rule.rule_id}-per`}>Per transfer</Label>
                    <Input
                      id={`${rule.rule_id}-per`}
                      className="h-9 font-mono"
                      inputMode="decimal"
                      value={edit.perTransfer}
                      readOnly={locked}
                      onChange={(e) => update(index, { perTransfer: e.target.value })}
                    />
                  </div>
                  <div className="space-y-2">
                    <Label htmlFor={`${rule.rule_id}-day`}>Rolling 24 h</Label>
                    <Input
                      id={`${rule.rule_id}-day`}
                      className="h-9 font-mono"
                      inputMode="decimal"
                      placeholder="No daily limit"
                      value={edit.daily}
                      readOnly={locked}
                      onChange={(e) => update(index, { daily: e.target.value })}
                    />
                  </div>
                </div>
                {rule.rolling_limits.some((l) => l.window_seconds !== DAY) && (
                  <p className="text-xs text-muted-foreground">
                    Other windows stay as they are:{" "}
                    {rule.rolling_limits
                      .filter((l) => l.window_seconds !== DAY)
                      .map((l) => `${units(l.max_outflow_base_units, asset)} per ${l.window_seconds / 3600} h`)
                      .join(", ")}
                    .
                  </p>
                )}
              </section>
            </CardContent>
          </Card>
        );
      })}
      <Card>
        <CardHeader>
          <CardTitle>
            <h3>Destination allowlist</h3>
          </CardTitle>
          <CardDescription>
            Transfers go only to enrolled destinations, and only in the tokens
            each one allows. Adding one is its own admin proposal.
          </CardDescription>
        </CardHeader>
        <CardContent>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Destination</TableHead>
                <TableHead>Network</TableHead>
                <TableHead>Tokens</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {destinations.map((d) => (
                <TableRow key={`${d.destination_id}:${d.version}`}>
                  <TableCell>
                    <div>{d.display_name} · v{d.version}</div>
                    <code className="block max-w-72 truncate text-xs text-muted-foreground" title={d.address_display}>
                      {d.address_display}
                    </code>
                  </TableCell>
                  <TableCell>
                    <Badge variant="outline">
                      {catalog.profiles.find((p) => p.network_id === d.network_id)?.display_name ?? d.network_id}
                    </Badge>
                  </TableCell>
                  <TableCell>{d.allowed_assets.length ? d.allowed_assets.map(symbol).join(", ") : "Any enrolled token"}</TableCell>
                </TableRow>
              ))}
              {destinations.length === 0 && (
                <TableRow>
                  <TableCell colSpan={3} className="text-muted-foreground">
                    No destination on this vault&apos;s networks yet.
                  </TableCell>
                </TableRow>
              )}
            </TableBody>
          </Table>
        </CardContent>
      </Card>
      {mayEdit && proposed === null && (
        <Card>
          <CardHeader>
            <CardTitle>
              <h3>Review the change</h3>
            </CardTitle>
            <CardDescription>
              Widening changes take effect after the policy&apos;s widening
              delay; narrowing ones apply as soon as two admins approve.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            {next.problems.length > 0 ? (
              <ul className="list-disc space-y-1 pl-5 text-sm text-destructive">
                {next.problems.map((p) => (
                  <li key={p}>{p}</li>
                ))}
              </ul>
            ) : next.changes.length === 0 ? (
              <p className="text-sm text-muted-foreground">No change yet.</p>
            ) : (
              <ul className="space-y-1 text-sm">
                {next.changes.map((c) => (
                  <li key={`${c.scope}.${c.field}`}>
                    <span className="font-mono text-xs">{c.scope.replace(/^Rule /, "")}</span>{" "}
                    {label[c.field] ?? c.field}: {readable(c.scope, c.field, "before") ?? c.before} →{" "}
                    {readable(c.scope, c.field, "after") ?? c.after}{" "}
                    <Badge variant="outline">{c.expands ? "Widens" : "Narrows"}</Badge>
                  </li>
                ))}
              </ul>
            )}
            <Button
              disabled={disabled || busy || next.problems.length > 0 || next.changes.length === 0}
              onClick={() => void propose()}
            >
              Propose change (needs 2 admins)
            </Button>
          </CardContent>
        </Card>
      )}
    </div>
  );
}
