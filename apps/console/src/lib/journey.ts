import type { Role } from "./roles";

/** Whether anyone can start a transfer: signed in, invited only, or nobody.
 * `unknown` when this account may not read the team list. */
export type ProposerState = "active" | "invited" | "none" | "unknown";

export function proposerState(
  people: { roles: Role[]; status: "invited" | "active" | "disabled" }[],
): ProposerState {
  const proposers = people.filter((p) => p.roles.includes("treasury_operator"));
  if (proposers.some((p) => p.status === "active")) return "active";
  return proposers.some((p) => p.status === "invited") ? "invited" : "none";
}

/** The next setup job for this account. The first account is an Admin and
 * cannot propose, so it is never sent to the transfer form. */
export function nextSetupJob(s: {
  funded: boolean;
  settled: boolean;
  mayPropose: boolean;
  proposer: ProposerState;
}): "fund" | "invite" | "accept" | "ask" | "send" | "done" {
  if (s.settled) return "done";
  if (!s.funded) return "fund";
  if (s.mayPropose) return "send";
  if (s.proposer === "none") return "invite";
  return s.proposer === "invited" ? "accept" : "ask";
}

export const transferSteps = ["Propose", "Approve", "Submit", "Final"] as const;

/** Where a transfer is among {@link transferSteps} (0-based; 4 is finished),
 * who acts next, and whether it stopped. Explanation only: the custody
 * service decides what is allowed. */
export function transferProgress(t: {
  lifecycle: string;
  cancelled: boolean;
  canDispatch: boolean;
  approvals: number;
  required: number | null;
  /** The console sends it once approved (`transfer-worker.ts`). */
  sendsItself?: boolean;
}): { at: number; next: string; stopped: boolean } {
  const stop = (at: number, next: string) => ({ at, next, stopped: true });
  const go = (at: number, next: string) => ({ at, next, stopped: false });
  if (t.cancelled || t.lifecycle === "ABORTED_BEFORE_ISSUANCE")
    return stop(1, "Cancelled before anything was signed. Propose a new transfer if you still need it.");
  if (t.canDispatch) {
    if (t.required === null) return stop(1, "No policy rule allows this transfer, so the wallet will refuse it.");
    return t.approvals < t.required
      ? go(1, `An Approver needs to approve this on the approver page. ${t.approvals} of ${t.required} recorded.`)
      : go(2, t.sendsItself ? "Approved. It sends by itself in a few seconds." : "Approvals are recorded. A Proposer can submit it now.");
  }
  switch (t.lifecycle) {
    case "FINALIZED_SUCCESS":
      return go(4, "The network finalized this transfer. Reconciliation is shown separately below.");
    case "FINALIZED_FAILURE":
      return stop(3, "The network finalized this transfer as failed. Check the fee, then propose a new one if you still need it.");
    case "REJECTED":
      return stop(1, "The wallet rejected this transfer. The reason is below.");
    case "APPROVAL_EXPIRED":
      return stop(1, "The approval ran out before it was submitted. Propose the transfer again.");
    case "DEFINITIVELY_INVALIDATED":
      return stop(3, "This transfer is proven unable to execute. Check the evidence below.");
    case "ISSUANCE_UNKNOWN":
    case "SUBMISSION_UNKNOWN":
      return go(2, "The outcome is not known yet, and a payment may exist. Do not send a replacement.");
    case "SUBMITTED":
    case "INCLUDED":
      return go(3, "Sent to the network. Wait for it to become final; do not send it again.");
    case "REORGED":
    case "REPLACEMENT_PENDING":
      return go(3, "The network has not settled on one outcome. Do not send a replacement.");
    default:
      return go(2, "The signers are working on it. Do not cancel it or send a replacement.");
  }
}
