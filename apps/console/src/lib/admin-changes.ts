/**
 * Admin-quorum changes: granting or removing the Admin (security_admin)
 * role, turning on `mainnet_enabled`, signing a custody token or policy
 * proposal, and lifting a vault freeze or the global halt wait for approval
 * by other admins before they apply.
 *
 * How to use: {@link proposeAdminChange} records the change with the
 * proposer's approval. Every other active admin can then call
 * {@link approveAdminChange} with a fresh passkey assertion (step-up,
 * challenge from `stepUpOptions(db, actor, "admin-change:<id>")`), or
 * {@link rejectAdminChange}. The change applies when approvals reach
 * `required`, which is the smaller of {@link ADMIN_QUORUM} and the number of
 * active admins who may vote. The person a role change is about cannot
 * vote on it, and nobody approves twice. Changes expire after 48 hours.
 * Turning mainnet off narrows and applies at once. Every step is written
 * to the hash-chained console audit log.
 *
 * Verify: `npm test -- --test-name-pattern "admin change needs quorum"` in `apps/console`.
 */
import { randomBytes } from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import {
  AuthError,
  audit,
  checkRoles,
  checkVaults,
  requireCapability,
  stepUp,
  updatePerson,
  type Principal,
  type Role,
} from "./auth";
import { getRecord, listRecords, putRecord } from "./store";

/** Approvals an admin change needs, counting the proposer, when enough admins can vote. */
export const ADMIN_QUORUM = 2;
const EXPIRY_SECONDS = 48 * 60 * 60;
const now = () => Math.floor(Date.now() / 1000);

/** Body of the custody API's `POST /v1/approval-credentials/enrollments`; byte strings are hex. */
export type ApproverEnrollment = {
  credential: {
    credential_id: string;
    person_id: string;
    role: "treasury_approver";
    verifying_key: {
      web_authn: { public_key_sec1: string; rp_id: string; allowed_origins: string[]; backup_eligible: boolean; aaguid: string | null };
    };
  };
  raw_credential_id: string;
  label: string;
};

/** The one key an admin signs changes to the wallet itself with. */
export type AdminKey = {
  user_id: string;
  credential_id: string;
  raw_credential_id: string;
  label: string;
  verifying_key: ApproverEnrollment["credential"]["verifying_key"];
};

/** What an admin change does once approved. */
export type AdminChangeAction =
  | { kind: "role"; user_id: string; roles: Role[]; vaults: string[] }
  | { kind: "setting"; key: "mainnet_enabled"; value: boolean }
  | { kind: "custody"; proposal_id: string }
  | { kind: "approval_key"; enrollment: ApproverEnrollment }
  /** Let exactly these people's keys sign changes to the wallet. */
  | { kind: "admin_people"; people: AdminKey[] }
  /** Lift exactly the freeze committed at `at_commit_sequence` (a vault, or `global` for the halt). */
  | { kind: "unfreeze"; scope: string; at_commit_sequence: number };

/** One admin change and its votes, as the pending-changes screen shows it. */
export type AdminChange = {
  change_id: string;
  action: AdminChangeAction;
  summary: string;
  status: "pending" | "applied" | "rejected" | "expired";
  required: number;
  approvals: { user_id: string; at: number }[];
  proposed_by: string;
  created_at: number;
  expires_at: number;
  decided_at: number | null;
  reason: string | null;
};

function save(db: DatabaseSync, change: AdminChange) {
  putRecord(db, "admin-change", change.change_id, change, getRecord(db, "admin-change", change.change_id)?.revision ?? 0);
}

function load(db: DatabaseSync, id: string): AdminChange {
  const saved = getRecord<AdminChange>(db, "admin-change", id);
  if (!saved) throw new AuthError(422, "No such admin change.");
  return expire(db, saved.value);
}

function expire(db: DatabaseSync, change: AdminChange): AdminChange {
  if (change.status === "pending" && change.expires_at <= now()) {
    const expired = { ...change, status: "expired" as const, decided_at: now() };
    save(db, expired);
    audit(db, "console", "admin_change.expire", change.change_id, change.summary);
    return expired;
  }
  return change;
}

/** Active admins other than the person a role change is about. */
function voters(db: DatabaseSync, action: AdminChangeAction): string[] {
  return (db.prepare("SELECT user_id, roles FROM users WHERE status = 'active'").all() as { user_id: string; roles: string }[])
    .filter((u) => (JSON.parse(u.roles) as Role[]).includes("security_admin"))
    .map((u) => u.user_id)
    .filter((id) => action.kind !== "role" || id !== action.user_id);
}

/**
 * Approvals that still count: only from people who are eligible voters now.
 * An admin who was offboarded or lost Admin after voting no longer counts
 * toward the quorum.
 */
function liveApprovals(db: DatabaseSync, change: AdminChange): number {
  const eligible = new Set(voters(db, change.action));
  return change.approvals.filter((a) => eligible.has(a.user_id)).length;
}

/** The `mainnet_enabled` setting; off until an admin quorum turns it on. */
export function mainnetEnabled(db: DatabaseSync): boolean {
  return getRecord<boolean>(db, "setting", "mainnet_enabled")?.value === true;
}

/** List admin changes, newest first. Requires `admin.read`. */
export function listAdminChanges(db: DatabaseSync, actor: Principal): AdminChange[] {
  requireCapability(actor, "admin.read");
  return listRecords<AdminChange>(db, "admin-change")
    .map((record) => expire(db, record.value))
    .sort((a, b) => b.created_at - a.created_at);
}

function apply(db: DatabaseSync, actor: Principal, change: AdminChange): AdminChange {
  const action = change.action;
  if (action.kind === "role") {
    // Re-run every person rule (last admin, own account) at apply time.
    updatePerson(db, actor, action.user_id, { roles: action.roles, vaults: action.vaults }, change.change_id);
  } else if (action.kind === "custody") {
    // The console quorum is met; `POST custody-api/v1/configuration-proposals/{id}/sign`
    // now adds the custody admin signatures (custody-admin.ts).
    audit(db, actor.username, "custody.quorum", action.proposal_id, `quorum=${change.change_id}`);
  } else if (action.kind === "approval_key") {
    // The console quorum is met; `POST custody-api/v1/approval-keys/{change}/enroll`
    // now has the custody admins sign the key in (custody-admin.ts).
    audit(db, actor.username, "approval_key.quorum", action.enrollment.credential.credential_id, `quorum=${change.change_id}`);
  } else if (action.kind === "admin_people") {
    // `POST custody-api/v1/admin-people/{change}/apply` now starts it.
    audit(db, actor.username, "admin_people.quorum", action.people.map((p) => p.credential_id).join(","), `quorum=${change.change_id}`);
  } else if (action.kind === "unfreeze") {
    // The console quorum is met; `POST custody-api/v1/freezes/.../lift` now
    // has the custody admin quorum sign this freeze's UnfreezeProposal.
    audit(db, actor.username, "freeze.lift_quorum", action.scope, `commit ${action.at_commit_sequence} quorum=${change.change_id}`);
  } else {
    const saved = getRecord<boolean>(db, "setting", action.key);
    putRecord(db, "setting", action.key, action.value, saved?.revision ?? 0);
    audit(db, actor.username, "setting.update", action.key, `${action.value} quorum=${change.change_id}`);
  }
  const applied = { ...change, status: "applied" as const, decided_at: now() };
  save(db, applied);
  audit(db, actor.username, "admin_change.apply", change.change_id, change.summary);
  return applied;
}

/**
 * Propose an admin change. Requires `people.manage`. `body` is
 * `{ kind: "role", user_id, roles, vaults }` for a change that grants or
 * removes Admin (other role changes use `PUT people/{id}` directly), or
 * `{ kind: "setting", key: "mainnet_enabled", value }`. The proposer's
 * approval counts. When the quorum is already met (a sole admin), or the
 * change turns mainnet off, it applies at once.
 */
export function proposeAdminChange(db: DatabaseSync, actor: Principal, body: Record<string, unknown>): AdminChange {
  requireCapability(actor, "people.manage");
  let action: AdminChangeAction;
  let summary: string;
  if (body.kind === "role") {
    const userId = typeof body.user_id === "string" ? body.user_id : "";
    const person = db.prepare("SELECT display_name, roles, status FROM users WHERE user_id = ?").get(userId) as
      | { display_name: string; roles: string; status: string }
      | undefined;
    if (!person || person.status === "disabled") throw new AuthError(422, "Choose an invited or active person.");
    if (userId === actor.user_id)
      throw new AuthError(403, "You cannot change your own roles. Another admin must propose it.");
    action = { kind: "role", user_id: userId, roles: checkRoles(body.roles), vaults: checkVaults(body.vaults) };
    const before = (JSON.parse(person.roles) as Role[]).includes("security_admin");
    const after = action.roles.includes("security_admin");
    if (before === after) throw new AuthError(422, "This change neither grants nor removes Admin; save it on the person instead.");
    summary = `${after ? "Grant Admin to" : "Remove Admin from"} ${person.display_name}`;
  } else if (body.kind === "setting" && body.key === "mainnet_enabled" && typeof body.value === "boolean") {
    action = { kind: "setting", key: "mainnet_enabled", value: body.value };
    summary = `${body.value ? "Turn on" : "Turn off"} mainnet`;
  } else throw new AuthError(422, 'Propose { kind: "role", user_id, roles, vaults } or { kind: "setting", key: "mainnet_enabled", value }.');
  const eligible = voters(db, action);
  const change: AdminChange = {
    change_id: `chg-${randomBytes(6).toString("hex")}`,
    action,
    summary,
    status: "pending",
    required: Math.max(1, Math.min(ADMIN_QUORUM, eligible.length)),
    approvals: [{ user_id: actor.user_id, at: now() }],
    proposed_by: actor.user_id,
    created_at: now(),
    expires_at: now() + EXPIRY_SECONDS,
    decided_at: null,
    reason: null,
  };
  save(db, change);
  audit(db, actor.username, "admin_change.propose", change.change_id, `${summary}; needs ${change.required} of ${eligible.length} admins`);
  const narrowing = action.kind === "setting" && !action.value;
  return liveApprovals(db, change) >= change.required || narrowing ? apply(db, actor, change) : change;
}

/**
 * Open the console admin quorum for a custody configuration proposal (a
 * token or policy change), with the proposer's approval. Requires
 * `config.request`. Every active admin may vote; the proposer cannot
 * approve again. Unlike a role change it never shrinks to the number of
 * admins: it always needs {@link ADMIN_QUORUM} distinct admins, so one
 * account alone can never sign custody configuration (callers check
 * {@link custodyVoters} before proposing upstream). When the quorum is met, {@link custodyQuorumMet} lets the
 * custody bridge sign the proposal. Repeating it for the same proposal
 * returns the open change.
 */
export function proposeCustodyChange(db: DatabaseSync, actor: Principal, proposalId: string, summary: string): AdminChange {
  requireCapability(actor, "config.request");
  const open = listRecords<AdminChange>(db, "admin-change")
    .map((r) => expire(db, r.value))
    .find((c) => c.action.kind === "custody" && c.action.proposal_id === proposalId && c.status !== "rejected" && c.status !== "expired");
  if (open) return open;
  const action: AdminChangeAction = { kind: "custody", proposal_id: proposalId };
  const eligible = voters(db, action);
  const change: AdminChange = {
    change_id: `chg-${randomBytes(6).toString("hex")}`,
    action,
    summary: summary.slice(0, 160),
    status: "pending",
    required: ADMIN_QUORUM,
    approvals: [{ user_id: actor.user_id, at: now() }],
    proposed_by: actor.user_id,
    created_at: now(),
    expires_at: now() + EXPIRY_SECONDS,
    decided_at: null,
    reason: null,
  };
  save(db, change);
  audit(db, actor.username, "admin_change.propose", change.change_id, `${change.summary}; custody ${proposalId}; needs ${change.required} of ${eligible.length} admins`);
  return liveApprovals(db, change) >= change.required ? apply(db, actor, change) : change;
}

/**
 * Open the console admin quorum to lift one freeze: `scope` is `global` or
 * a vault id and `atCommitSequence` the freeze's commit point, so approvals
 * for an earlier freeze never lift a later one. Requires `people.manage`.
 * Like {@link proposeCustodyChange} it always needs {@link ADMIN_QUORUM}
 * distinct admins. Repeating it for the same freeze returns the open change.
 */
export function proposeUnfreezeChange(db: DatabaseSync, actor: Principal, scope: string, atCommitSequence: number, summary: string): AdminChange {
  requireCapability(actor, "people.manage");
  const open = listRecords<AdminChange>(db, "admin-change")
    .map((r) => expire(db, r.value))
    .find(
      (c) =>
        c.action.kind === "unfreeze" &&
        c.action.scope === scope &&
        c.action.at_commit_sequence === atCommitSequence &&
        (c.status === "pending" || c.status === "applied"),
    );
  if (open) return open;
  const action: AdminChangeAction = { kind: "unfreeze", scope, at_commit_sequence: atCommitSequence };
  const change: AdminChange = {
    change_id: `chg-${randomBytes(6).toString("hex")}`,
    action,
    summary: summary.slice(0, 160),
    status: "pending",
    required: ADMIN_QUORUM,
    approvals: [{ user_id: actor.user_id, at: now() }],
    proposed_by: actor.user_id,
    created_at: now(),
    expires_at: now() + EXPIRY_SECONDS,
    decided_at: null,
    reason: null,
  };
  save(db, change);
  audit(db, actor.username, "admin_change.propose", change.change_id, `${change.summary}; needs ${change.required} admins`);
  return liveApprovals(db, change) >= change.required ? apply(db, actor, change) : change;
}

const approvalKeys = (db: DatabaseSync) =>
  listRecords<AdminChange>(db, "admin-change")
    .map((r) => expire(db, r.value))
    .flatMap((c) => (c.action.kind === "approval_key" ? [{ change: c, enrollment: c.action.enrollment }] : []));

/** The approval keys `actor` asked for that were not rejected or expired, oldest first. */
export function listOwnApprovalKeys(db: DatabaseSync, actor: Principal) {
  return approvalKeys(db)
    .filter(({ change, enrollment }) => enrollment.credential.person_id === actor.user_id && (change.status === "pending" || change.status === "applied"))
    .sort((a, b) => a.change.created_at - b.change.created_at)
    .map(({ change, enrollment }) => ({
      change_id: change.change_id,
      credential_id: enrollment.credential.credential_id,
      raw_credential_id: enrollment.raw_credential_id,
      label: enrollment.label,
      status: change.status,
    }));
}

/**
 * Open the console admin quorum to enroll `actor`'s approval key. Like
 * {@link proposeCustodyChange} it always needs {@link ADMIN_QUORUM} distinct
 * admins; the person's own request counts as one only if they are an admin.
 */
export function proposeApprovalKeyChange(db: DatabaseSync, actor: Principal, enrollment: ApproverEnrollment): AdminChange {
  const action: AdminChangeAction = { kind: "approval_key", enrollment };
  const eligible = voters(db, action);
  if (eligible.length < ADMIN_QUORUM) throw new AuthError(409, `Adding an approval key needs ${ADMIN_QUORUM} active admins. Invite a second admin first.`);
  if (approvalKeys(db).some((k) => k.enrollment.credential.credential_id === enrollment.credential.credential_id))
    throw new AuthError(409, "This key was already requested.");
  const change: AdminChange = {
    change_id: `chg-${randomBytes(6).toString("hex")}`,
    action,
    summary: `Let ${actor.display_name} approve transfers with "${enrollment.label}"`.slice(0, 160),
    status: "pending",
    required: ADMIN_QUORUM,
    approvals: eligible.includes(actor.user_id) ? [{ user_id: actor.user_id, at: now() }] : [],
    proposed_by: actor.user_id,
    created_at: now(),
    expires_at: now() + EXPIRY_SECONDS,
    decided_at: null,
    reason: null,
  };
  save(db, change);
  audit(db, actor.username, "admin_change.propose", change.change_id, `${change.summary}; ${enrollment.credential.credential_id}; needs ${change.required} of ${eligible.length} admins`);
  return change;
}

/** Active admins, with the Admin key each added. */
export function adminsWithKeys(db: DatabaseSync): { user_id: string; display_name: string; key: AdminKey | null }[] {
  const names = new Map((db.prepare("SELECT user_id, display_name FROM users").all() as { user_id: string; display_name: string }[]).map((u) => [u.user_id, u.display_name]));
  return voters(db, { kind: "custody", proposal_id: "" }).map((user_id) => ({
    user_id,
    display_name: names.get(user_id) ?? user_id,
    key: getRecord<AdminKey>(db, "admin-key", user_id)?.value ?? null,
  }));
}

/**
 * Open the console admin quorum to have every active admin's own key sign
 * changes to the wallet, in place of whoever signs them now. Needs one key
 * more than {@link ADMIN_QUORUM}, so the others can replace a lost one.
 */
export function proposeAdminPeople(db: DatabaseSync, actor: Principal): AdminChange {
  requireCapability(actor, "people.manage");
  const admins = adminsWithKeys(db);
  const missing = admins.filter((a) => !a.key).map((a) => a.display_name);
  if (admins.length <= ADMIN_QUORUM) throw new AuthError(409, `This needs ${ADMIN_QUORUM + 1} admins, so that the others can replace a lost key.`);
  if (missing.length) throw new AuthError(409, `Every admin adds an Admin key first. Still missing: ${missing.join(", ")}.`);
  const people = admins.map((a) => a.key!);
  const same = JSON.stringify(people);
  const open = listRecords<AdminChange>(db, "admin-change")
    .map((r) => expire(db, r.value))
    .find((c) => c.action.kind === "admin_people" && c.status === "pending" && JSON.stringify(c.action.people) === same);
  if (open) return open;
  const change: AdminChange = {
    change_id: `chg-${randomBytes(6).toString("hex")}`,
    action: { kind: "admin_people", people },
    summary: `Let ${admins.map((a) => a.display_name).join(", ")} sign wallet changes with their own keys`.slice(0, 160),
    status: "pending",
    required: ADMIN_QUORUM,
    approvals: [{ user_id: actor.user_id, at: now() }],
    proposed_by: actor.user_id,
    created_at: now(),
    expires_at: now() + EXPIRY_SECONDS,
    decided_at: null,
    reason: null,
  };
  save(db, change);
  audit(db, actor.username, "admin_change.propose", change.change_id, `${change.summary}; ${people.map((p) => p.credential_id).join(",")}`);
  return change;
}

/** The people the console quorum approved as `changeId`, or null. */
export function approvedAdminPeople(db: DatabaseSync, changeId: string): AdminKey[] | null {
  const change = getRecord<AdminChange>(db, "admin-change", changeId)?.value;
  return change?.status === "applied" && change.action.kind === "admin_people" ? change.action.people : null;
}

/** The enrollment the console quorum approved as `changeId`, or null. */
export function approvedApprovalKey(db: DatabaseSync, changeId: string): ApproverEnrollment | null {
  return approvalKeys(db).find(({ change }) => change.change_id === changeId && change.status === "applied")?.enrollment ?? null;
}

/** Whether the console admin quorum approved lifting the freeze of `scope` committed at `atCommitSequence`. */
export function unfreezeQuorumMet(db: DatabaseSync, scope: string, atCommitSequence: number): boolean {
  return listRecords<AdminChange>(db, "admin-change").some(
    (r) =>
      r.value.action.kind === "unfreeze" &&
      r.value.action.scope === scope &&
      r.value.action.at_commit_sequence === atCommitSequence &&
      r.value.status === "applied",
  );
}

/** How many active admins may vote on a custody change. */
export function custodyVoters(db: DatabaseSync): number {
  return voters(db, { kind: "custody", proposal_id: "" }).length;
}

/** Whether the console admin quorum approved custody proposal `proposalId`. */
export function custodyQuorumMet(db: DatabaseSync, proposalId: string): boolean {
  return listRecords<AdminChange>(db, "admin-change").some(
    (r) => r.value.action.kind === "custody" && r.value.action.proposal_id === proposalId && r.value.status === "applied",
  );
}

/**
 * Approve a pending admin change with a fresh passkey assertion. Requires
 * `people.manage`. Refuses (403) the proposer approving again, anyone
 * approving twice, the person a role change is about, and a wrong or reused
 * assertion; (409) a change that is no longer pending.
 */
export function approveAdminChange(
  db: DatabaseSync,
  actor: Principal,
  id: string,
  credential: unknown,
  env: Readonly<Record<string, string | undefined>> = process.env,
): AdminChange {
  requireCapability(actor, "people.manage");
  const change = load(db, id);
  if (change.status !== "pending") throw new AuthError(409, `This change is ${change.status}.`);
  if (change.approvals.some((a) => a.user_id === actor.user_id))
    throw new AuthError(
      403,
      change.proposed_by === actor.user_id
        ? "You proposed this change. Another admin must approve it."
        : "You already approved this change.",
    );
  if (!voters(db, change.action).includes(actor.user_id))
    throw new AuthError(403, "You cannot approve a change to your own roles.");
  stepUp(db, actor, `admin-change:${id}`, credential, env);
  const approved = { ...change, approvals: [...change.approvals, { user_id: actor.user_id, at: now() }] };
  save(db, approved);
  const counted = liveApprovals(db, approved);
  audit(db, actor.username, "admin_change.approve", id, `${counted} of ${approved.required}`);
  return counted >= approved.required ? apply(db, actor, approved) : approved;
}

/** Reject a pending admin change. Requires `people.manage`; any admin may reject. */
export function rejectAdminChange(db: DatabaseSync, actor: Principal, id: string, body: Record<string, unknown>): AdminChange {
  requireCapability(actor, "people.manage");
  const change = load(db, id);
  if (change.status !== "pending") throw new AuthError(409, `This change is ${change.status}.`);
  const reason = typeof body.reason === "string" ? body.reason.trim().slice(0, 200) : "";
  const rejected = { ...change, status: "rejected" as const, decided_at: now(), reason: reason || null };
  save(db, rejected);
  audit(db, actor.username, "admin_change.reject", id, reason);
  return rejected;
}

/** Whether a `PUT people/{id}` body grants or removes Admin, so it needs {@link proposeAdminChange}. */
export function changesAdmin(db: DatabaseSync, userId: string, body: Record<string, unknown>): boolean {
  const row = db.prepare("SELECT roles FROM users WHERE user_id = ?").get(userId) as { roles: string } | undefined;
  if (!row || !Array.isArray(body.roles)) return false;
  return (JSON.parse(row.roles) as Role[]).includes("security_admin") !== body.roles.includes("security_admin");
}

