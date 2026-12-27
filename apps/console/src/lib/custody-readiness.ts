/**
 * The readiness blockers that depend on the custody service: each is cleared
 * only by what the service reports now. Missing, unreadable or malformed
 * evidence leaves it in place. Tests: `tests/console.test.ts`.
 */
import { custodyConfig, readCustody } from "./custody-server";

export type Blocker = { title: string; reason: string };

/** Administrators that must sign, and people that must be able to approve. */
const MIN_ADMIN_QUORUM = 2;
const MIN_APPROVERS = 2;
const MIN_THRESHOLD = 2;

/** The raw replies; `null` when one could not be read. */
export type Evidence = {
  signers: unknown;
  drills: unknown;
  adminRoster: unknown;
  signerTrust: unknown;
};

type Signer = { participant_id: string; key_id: string; key_epoch: number; key_threshold: number; key_participants: number; domain_id: string | null };

const object = (v: unknown): Record<string, unknown> => (v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : {});
const list = (v: unknown): unknown[] => (Array.isArray(v) ? v : []);

/** The roster, or null unless every entry is complete. */
function roster(value: unknown): Signer[] | null {
  const signers = list(object(value).signers).map(object);
  const complete = signers.every(
    (s) =>
      typeof s.participant_id === "string" &&
      typeof s.key_id === "string" &&
      (s.domain_id === null || typeof s.domain_id === "string") &&
      [s.key_epoch, s.key_threshold, s.key_participants].every(Number.isSafeInteger),
  );
  return signers.length && complete ? (signers as Signer[]) : null;
}

function byKey(signers: Signer[]) {
  const keys = new Map<string, Signer[]>();
  for (const s of signers) keys.set(s.key_id, [...(keys.get(s.key_id) ?? []), s]);
  return [...keys];
}

/** Why the signers are not shown to be independent, or null when they are. */
function domainGap(value: unknown): string | null {
  const signers = roster(value);
  if (!signers) return "The custody service's signer roster could not be read.";
  const unnamed = signers.filter((s) => !s.domain_id).length;
  if (unnamed) return `${unnamed} of ${signers.length} signers report no trust domain of their own.`;
  for (const [key, members] of byKey(signers)) {
    const { key_threshold, key_participants } = members[0];
    if (key_threshold < MIN_THRESHOLD) return `Key ${key} can be signed by one signer alone.`;
    if (new Set(members.map((s) => s.participant_id)).size !== key_participants) return `Key ${key} has signers the roster does not report.`;
    if (new Set(members.map((s) => s.domain_id)).size !== key_participants) return `Signers of key ${key} share a trust domain.`;
  }
  return null;
}

/** Why approval is not shown to be a separate authority, or null when it is. */
function approvalGap(evidence: Evidence, domains: string | null): string | null {
  const admins = object(object(evidence.adminRoster).current);
  const governance = object(object(object(evidence.signerTrust).current).governance);
  const adminKeys = list(admins.admin_keys).map((k) => JSON.stringify(list(k)[1]));
  const quorum = admins.admin_quorum;
  const approvers = list(governance.approvers).map(object);
  if (!adminKeys.length || typeof quorum !== "number" || !Array.isArray(governance.approvers))
    return "The administrator roster or the signers' approver list could not be read.";
  if (quorum < MIN_ADMIN_QUORUM || new Set(adminKeys).size < quorum)
    return `Administrator changes need ${quorum} of ${adminKeys.length} keys; at least ${MIN_ADMIN_QUORUM} distinct keys must be required.`;
  const people = new Set(approvers.map((a) => a.person_id).filter((p) => typeof p === "string")).size;
  if (people < MIN_APPROVERS) return `${people} person can approve transfers; at least ${MIN_APPROVERS} are needed.`;
  if (approvers.some((a) => adminKeys.includes(JSON.stringify(a.verifying_key)))) return "An approver key is also an administrator key.";
  if (domains) return "Keys are enrolled, but while the signers are not independent the service cannot show that different people hold them.";
  return null;
}

/** Why signing without one signer is not shown to work, or null when it is. */
function recoveryGap(evidence: Evidence, domains: string | null): string | null {
  const signers = roster(evidence.signers);
  if (!signers || !Array.isArray(evidence.drills)) return "Recovery drill records could not be read.";
  const drills = evidence.drills.map(object);
  const undrilled = byKey(signers).filter(
    ([key, members]) =>
      !drills.some((d) => d.failure_class === "one_permitted_signer_loss" && d.key_id === key && d.key_epoch === members[0].key_epoch && d.stale_reason === null),
  );
  if (undrilled.length) return `No current lost-signer drill for: ${undrilled.map(([key]) => key).join(", ")}.`;
  if (domains) return "Drills are recorded, but signers that are not independent do not show the loss of a signer machine can be survived.";
  return null;
}

/** The custody blockers that `evidence` does not clear. */
export function custodyBlockers(evidence: Evidence): Blocker[] {
  const domains = domainGap(evidence.signers);
  return [
    { title: "Independent signer domains", reason: domains },
    { title: "Separate approval authority", reason: approvalGap(evidence, domains) },
    { title: "Supported recovery", reason: recoveryGap(evidence, domains) },
    {
      // The service reports nothing about these, so nothing can clear it.
      title: "Production controls",
      reason: "The custody service reports no evidence of authority fencing, monitoring, backups or policy review. Check them by hand with docs/production-deployment.md.",
    },
  ].filter((b): b is Blocker => b.reason !== null);
}

/** Read the evidence with the console's read bearer; any failure is `null`. */
export async function custodyEvidence(env: Readonly<Record<string, string | undefined>>): Promise<Evidence> {
  const config = custodyConfig(env);
  const read = (path: string) => (config ? readCustody(config, path).catch(() => null) : Promise.resolve(null));
  const [signers, drills, adminRoster, signerTrust] = await Promise.all(
    ["/v1/signers", "/v1/recovery-drills", "/v1/admin-roster", "/v1/signer-trust"].map(read),
  );
  return { signers, drills, adminRoster, signerTrust };
}
