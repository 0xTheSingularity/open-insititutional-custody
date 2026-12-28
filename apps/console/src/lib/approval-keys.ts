/**
 * Approval keys: the passkey, YubiKey or Ledger a person approves transfers
 * with. They are not the sign-in passkeys: a console session or sign-in
 * passkey never approves a transfer.
 *
 * How to use: an Approver posts `approval-keys/options`, creates the passkey
 * in the browser and posts it to `approval-keys` with a label. That opens an
 * admin change; once two admins approve it, `POST
 * custody-api/v1/approval-keys/{change_id}/enroll` (custody-admin.ts) has the
 * custody admins sign it into the signers' trust and the authority.
 *
 * The key is created here, where the person is signed in, for the console's
 * host, but the custody service accepts its signatures only from the approver
 * page's origin. So the approver must be served on the console's host or a
 * subdomain of it (`approve.wallet.example` beside `wallet.example`).
 *
 * An Admin key is a third kind: one per admin, made and checked the same way,
 * for signing changes to the wallet itself on the approver page.
 *
 * Verify: `npm test -- --test-name-pattern "approval key|Admin key"` in `apps/console`.
 */
import { createHash, randomBytes } from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import { adminsWithKeys, listOwnApprovalKeys, proposeApprovalKeyChange, type AdminKey, type ApproverEnrollment } from "./admin-changes";
import { audit, AuthError, checkDisplayName, requireCapability, type Principal } from "./auth";
import { checkRegistration, PasskeyError, passkeyOptions, relyingParty } from "./passkeys";
import { getRecord, putRecord } from "./store";

type Env = Readonly<Record<string, string | undefined>>;

/** The site approval keys belong to and the one origin that may use them. */
function approvalSite(env: Env) {
  const rp = relyingParty(env);
  const url = new URL(env.OIC_CONSOLE_APPROVER_ORIGIN || "http://localhost:8788");
  // Browsers refuse passkeys on a bare IP address.
  if (url.hostname === "127.0.0.1") url.hostname = "localhost";
  const inside = url.hostname === rp.id || url.hostname.endsWith(`.${rp.id}`);
  if (!inside || (url.protocol !== "https:" && rp.id !== "localhost"))
    throw new AuthError(409, `The approver page must be served over https on ${rp.id} or a subdomain of it before anyone can add an approval key.`);
  return { rp, origin: url.origin };
}

function requireApprover(actor: Principal) {
  if (!actor.roles.includes("business_approver")) throw new AuthError(403, "Only an Approver can add an approval key. Ask an admin for the Approver role.");
}

/** `create` options for a new approval key of `actor`. */
export function approvalKeyOptions(db: DatabaseSync, actor: Principal, env: Env = process.env) {
  requireApprover(actor);
  const { rp } = approvalSite(env);
  return {
    ...passkeyOptions(db, `approval-key:${actor.user_id}`, null),
    // One key per device: a backup has to be a second device.
    allow_credentials: listOwnApprovalKeys(db, actor).map((k) => Buffer.from(k.raw_credential_id, "hex").toString("base64url")),
    rp: { id: rp.id, name: "OIC approvals" },
    // A fresh handle: reusing the sign-in passkey's would replace that passkey.
    user: { id: randomBytes(16).toString("base64url"), name: `${actor.username} (approvals)`, display_name: `${actor.display_name} (approvals)` },
  };
}

/** Check a key made for `purpose` and describe it as the custody service takes it. */
function newKey(db: DatabaseSync, purpose: string, body: Record<string, unknown>, env: Env) {
  const label = checkDisplayName(body.label);
  if (Buffer.byteLength(label) > 64) throw new AuthError(422, "Use a shorter name for the key.");
  const { rp, origin } = approvalSite(env);
  let made;
  try {
    made = checkRegistration(db, purpose, (body.credential ?? {}) as Record<string, unknown>, env);
  } catch (error) {
    if (error instanceof PasskeyError) throw new AuthError(error.status, error.message);
    throw error;
  }
  const { x, y } = made.key.export({ format: "jwk" });
  const odd = Buffer.from(y!, "base64url").at(-1)! & 1;
  const sec1 = Buffer.concat([Buffer.from([2 + odd]), Buffer.from(x!, "base64url")]).toString("hex");
  return {
    label,
    raw_credential_id: made.id.toString("hex"),
    name: createHash("sha256").update(made.id).digest("hex").slice(0, 32),
    verifying_key: {
      web_authn: {
        public_key_sec1: sec1,
        rp_id: rp.id,
        allowed_origins: [origin],
        backup_eligible: made.backupEligible,
        aaguid: made.aaguid.every((b) => b === 0) ? null : made.aaguid.toString("hex"),
      },
    },
  };
}

/** Check the new key and open the admin change that enrolls it. */
export function requestApprovalKey(db: DatabaseSync, actor: Principal, body: Record<string, unknown>, env: Env = process.env) {
  requireApprover(actor);
  const key = newKey(db, `approval-key:${actor.user_id}`, body, env);
  const enrollment: ApproverEnrollment = {
    credential: {
      credential_id: `key-${key.name}`,
      // The proposer of an intent is a user id too, so the authority refuses
      // a person's approval of their own transfer.
      person_id: actor.user_id,
      role: "treasury_approver",
      verifying_key: key.verifying_key,
    },
    raw_credential_id: key.raw_credential_id,
    label: key.label,
  };
  return proposeApprovalKeyChange(db, actor, enrollment);
}

/** `create` options for `actor`'s Admin key, the one that signs changes to the wallet itself. */
export function adminKeyOptions(db: DatabaseSync, actor: Principal, env: Env = process.env) {
  requireCapability(actor, "people.manage");
  const { rp } = approvalSite(env);
  return {
    ...passkeyOptions(db, `admin-key:${actor.user_id}`, null),
    rp: { id: rp.id, name: "OIC admin" },
    user: { id: randomBytes(16).toString("base64url"), name: `${actor.username} (admin)`, display_name: `${actor.display_name} (admin)` },
  };
}

/**
 * Keep `actor`'s Admin key, replacing an earlier one: a quorum counts keys,
 * so one person has exactly one. It signs nothing until two admins approve
 * handing the wallet's Admin signing to it ({@link proposeAdminPeople}).
 */
export function saveAdminKey(db: DatabaseSync, actor: Principal, body: Record<string, unknown>, env: Env = process.env): AdminKey {
  requireCapability(actor, "people.manage");
  const made = newKey(db, `admin-key:${actor.user_id}`, body, env);
  // The approver page works this name out from the key that was tapped.
  const key = { user_id: actor.user_id, credential_id: `admin-${made.name}`, raw_credential_id: made.raw_credential_id, label: made.label, verifying_key: made.verifying_key };
  putRecord(db, "admin-key", actor.user_id, key, getRecord(db, "admin-key", actor.user_id)?.revision ?? 0);
  audit(db, actor.username, "admin_key.add", key.credential_id, key.label);
  return key;
}

/** Every active admin with the Admin key they added, and where `actor` signs. */
export function adminKeys(db: DatabaseSync, actor: Principal, env: Env = process.env) {
  requireCapability(actor, "admin.read");
  const people = adminsWithKeys(db);
  const mine = people.find((p) => p.user_id === actor.user_id)?.key;
  let origin: string | null = null;
  try {
    origin = approvalSite(env).origin;
  } catch {
    // Adding a key reports why the approver page cannot be used.
  }
  return {
    people: people.map(({ user_id, display_name, key }) => ({ user_id, display_name, credential_id: key?.credential_id ?? null, label: key?.label ?? null })),
    mine: mine?.credential_id ?? null,
    sign_url: origin && mine ? `${origin}/#change=next&keys=${mine.raw_credential_id}` : null,
  };
}
