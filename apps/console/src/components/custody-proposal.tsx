"use client";

import { useEffect, useState } from "react";
import { Badge } from "@/components/ui/badge";
import { custodyRequest } from "@/lib/custody-client";
import { assetIdentity, type LocalAsset } from "@/lib/custody-model";

/** The parts of a custody `ConfigurationProposal` an approver reads. */
export type CustodyProposal = {
  proposal_id: string;
  change: { asset?: { asset: LocalAsset } } & Record<string, unknown>;
  diff: { entries: { path: string; before: string | null; after: string | null; widens: boolean }[] };
  /** The 32 bytes (hex) each administrator's own key signs. */
  signed_hash?: string;
  signatures?: { credential_id: string }[];
  state: unknown;
};

/** The activation receipt of an active proposal: when, and the authority commit for a policy. */
export function activeReceipt(state: unknown): { at: number; commit_sequence: number | null } | null {
  if (!state || typeof state !== "object" || !("active" in state)) return null;
  const active = (state as { active: { at?: unknown; commit_sequence?: unknown } }).active;
  if (typeof active.at !== "number") return null;
  return { at: active.at, commit_sequence: typeof active.commit_sequence === "number" ? active.commit_sequence : null };
}

/** Why a rejected proposal can no longer apply, or null. */
export function rejectedReason(state: unknown): string | null {
  if (!state || typeof state !== "object" || !("rejected" in state)) return null;
  return String((state as { rejected: { reason?: unknown } }).rejected.reason ?? "no reason given");
}

/** Unix seconds a scheduled proposal becomes due, or null. */
export function scheduledAt(state: unknown): number | null {
  if (!state || typeof state !== "object" || !("scheduled" in state)) return null;
  const at = (state as { scheduled: { activates_at?: unknown } }).scheduled.activates_at;
  return typeof at === "number" ? at : null;
}

function read(value: unknown): CustodyProposal {
  const v = value as CustodyProposal;
  if (
    !v ||
    typeof v.proposal_id !== "string" ||
    !v.change ||
    typeof v.change !== "object" ||
    !v.diff ||
    !Array.isArray(v.diff.entries) ||
    !v.diff.entries.every((e) => e && typeof e.path === "string" && typeof e.widens === "boolean")
  )
    throw new Error("The custody proposal is not readable.");
  return v;
}

/**
 * The exact custody change an admin approves: for a token, its network,
 * standard, mint or contract, decimals and symbol; for a policy, every
 * before/after line marked Widens or Narrows; and, once signed, when a
 * scheduled change becomes due. Reads `GET custody-api/v1/configuration-
 * proposals/{id}` (admin.read).
 *
 * How to use: render it inside each pending custody change and keep the
 * Approve button disabled until `onLoaded` reports the proposal, so nobody
 * approves a change they could not read.
 *
 * Verify: open Team & access → Pending changes with a token proposal open;
 * the card shows the mint and decimals before "Approve with passkey"
 * enables.
 */
export function CustodyProposalDetails({
  proposalId,
  refreshKey = 0,
  onLoaded,
}: {
  proposalId: string;
  refreshKey?: number;
  onLoaded?: (proposal: CustodyProposal | null) => void;
}) {
  const [proposal, setProposal] = useState<CustodyProposal | null>(null);
  const [error, setError] = useState("");
  useEffect(() => {
    let live = true;
    custodyRequest(`configuration-proposals/${encodeURIComponent(proposalId)}`)
      .then((value) => {
        const p = read(value);
        if (!live) return;
        setProposal(p);
        setError("");
        onLoaded?.(p);
      })
      .catch((e: Error) => {
        if (!live) return;
        setError(e.message);
        onLoaded?.(null);
      });
    return () => {
      live = false;
    };
    // onLoaded is a callback from the parent; reload only on id or refresh.
  }, [proposalId, refreshKey]);

  if (error)
    return (
      <p role="alert" className="text-sm text-destructive">
        The custody proposal could not be read, so it cannot be approved here: {error}
      </p>
    );
  if (!proposal) return <p className="text-sm text-muted-foreground">Reading the custody proposal…</p>;
  const asset = proposal.change.asset?.asset;
  const identity = asset && assetIdentity(asset.asset);
  const due = scheduledAt(proposal.state);
  const receipt = activeReceipt(proposal.state);
  const rejected = rejectedReason(proposal.state);
  return (
    <div className="space-y-3 rounded-md bg-muted/40 p-3 text-sm">
      {asset && identity && (
        <dl className="grid grid-cols-[max-content_minmax(0,1fr)] gap-x-4 gap-y-1">
          <dt className="text-muted-foreground">Token</dt>
          <dd>
            {asset.symbol} · {identity.standard} · {asset.decimals} decimals · id{" "}
            <code className="text-xs">{asset.asset_id}</code>
          </dd>
          <dt className="text-muted-foreground">Network</dt>
          <dd>{asset.network_id}</dd>
          {identity.address && (
            <>
              <dt className="text-muted-foreground">{"spl_token" in (asset.asset as object) ? "Mint" : "Contract"}</dt>
              <dd className="font-mono text-xs break-all">{identity.address}</dd>
            </>
          )}
        </dl>
      )}
      <ul className="space-y-1">
        {proposal.diff.entries.map((e) => (
          <li key={e.path} className="break-words">
            <span className="font-mono text-xs">{e.path}</span>: {e.before ?? "none"} → {e.after ?? "removed"}{" "}
            <Badge variant="outline">{e.widens ? "Widens" : "Narrows"}</Badge>
          </li>
        ))}
        {proposal.diff.entries.length === 0 && <li className="text-muted-foreground">No field changes.</li>}
      </ul>
      {proposal.state === "pending_approvals" && (
        <p className="text-muted-foreground">
          Waiting for custody administrator signatures: {proposal.signatures?.length ?? 0} recorded.
        </p>
      )}
      {due !== null && (
        <p className="text-muted-foreground">
          Signed; takes effect once an admin activates it after {new Date(due * 1000).toLocaleString()}.
        </p>
      )}
      {receipt && (
        <p className="text-success">
          In force since {new Date(receipt.at * 1000).toLocaleString()}
          {receipt.commit_sequence !== null ? ` · authority commit ${receipt.commit_sequence} (activation receipt)` : ""}
.
        </p>
      )}
      {!!proposal.signatures?.length && (
        <div>
          <p className="text-muted-foreground">Administrator signatures over the hash below, as the custody service verified them:</p>
          <ul className="list-disc pl-5">
            {proposal.signatures.map((s) => (
              <li key={s.credential_id} className="font-mono text-xs">
                {s.credential_id}
              </li>
            ))}
          </ul>
        </div>
      )}
      {rejected && <p className="text-destructive">Rejected by the custody service: {rejected}. The active configuration did not change.</p>}
      {proposal.signed_hash && (
        <p className="break-all text-xs text-muted-foreground">
          Administrators sign <span className="font-mono">{proposal.signed_hash}</span> with their own keys; check it
          against the change above before signing.
        </p>
      )}
    </div>
  );
}
