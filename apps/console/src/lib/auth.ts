/**
 * Console identity: local accounts, sessions and RFC 004 §3 role presets.
 *
 * Use it from a route handler after the origin check: open the console store,
 * call {@link authenticate} with the request, then {@link requireCapability}
 * for the action. Login is console identity only. It grants no business
 * approval, administrative quorum vote or MPC authority; those stay with the
 * independent verifier and the custody API.
 *
 * First run: the store writes a one-time `bootstrap-code` file (mode 0600) in
 * `OIC_CONSOLE_STATE_DIR`. Whoever can read that directory creates the first
 * security administrator with {@link bootstrapAdministrator}; the file is then
 * deleted. Later accounts arrive by invitation ({@link invite} then
 * {@link enroll}). Tests: `tests/auth.test.ts`.
 */
import { ssoUsername } from "./sso";
import {
  createHash,
  randomBytes,
  scryptSync,
  timingSafeEqual,
} from "node:crypto";
import { existsSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import type { DatabaseSync } from "node:sqlite";

import { capabilities, roles, type Capability, type Role } from "./roles";
import {
  migratePasskeys,
  passkeyCounts,
  passkeyOptions,
  PasskeyError,
  registerPasskey,
  relyingParty,
  revokePasskeys,
  verifyPasskey,
} from "./passkeys";
export { capabilities, roleLabels, roles, type Capability, type Role } from "./roles";

/** The signed-in person as every route handler sees them. */
export type Principal = {
  user_id: string;
  username: string;
  display_name: string;
  roles: Role[];
  /** Vault IDs this person may see or act on; `["*"]` means every vault. */
  vaults: string[];
  capabilities: Capability[];
  session_expires_at: number;
};

/** Thrown for every authentication or authorization refusal; `status` is the HTTP code. */
export class AuthError extends Error {
  constructor(
    readonly status: 401 | 403 | 409 | 422 | 429,
    message: string,
  ) {
    super(message);
  }
}

/** Name of the HttpOnly session cookie. */
export const SESSION_COOKIE = "oic_session";
/** Session lifetime: eight hours. */
export const SESSION_SECONDS = 8 * 60 * 60;
const INVITE_SECONDS = 24 * 60 * 60;
const MAX_FAILURES = 5;
const LOCK_SECONDS = 15 * 60;
const now = () => Math.floor(Date.now() / 1000);
const digest = (value: string) =>
  createHash("sha256").update(value).digest("hex");
const token = () => randomBytes(32).toString("base64url");

/** Create the identity tables. Called by the console store on every open. */
export function migrateAuth(db: DatabaseSync, directory: string) {
  db.exec(`CREATE TABLE IF NOT EXISTS users (
    user_id TEXT PRIMARY KEY, username TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL, roles TEXT NOT NULL, vaults TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('invited','active','disabled')),
    password_hash TEXT, invite_hash TEXT, invite_expires_at INTEGER,
    failed_logins INTEGER NOT NULL DEFAULT 0, locked_until INTEGER NOT NULL DEFAULT 0,
    created_by TEXT, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
  CREATE TABLE IF NOT EXISTS sessions (
    session_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(user_id),
    created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, revoked_at INTEGER);
  CREATE TABLE IF NOT EXISTS console_audit (
    sequence INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL,
    actor TEXT NOT NULL, action TEXT NOT NULL, subject TEXT NOT NULL, detail TEXT NOT NULL);`);
  migratePasskeys(db);
  migrateAuditChain(db);
  const users = db.prepare("SELECT COUNT(*) AS n FROM users").get() as {
    n: number;
  };
  const file = join(directory, "bootstrap-code");
  if (users.n === 0 && !existsSync(file))
    writeFileSync(file, `${token()}\n`, { mode: 0o600, flag: "wx" });
}

/** One console audit record as stored, with its place in the hash chain. */
export type AuditRecord = {
  sequence: number;
  at: number;
  actor: string;
  action: string;
  subject: string;
  detail: string;
  prev_hash: string;
  hash: string;
};

const GENESIS = "0".repeat(64);

/** `sha256(prev_hash || "\n" || JSON [sequence, at, actor, action, subject, detail])` in hex. */
export function auditHash(record: Omit<AuditRecord, "hash">): string {
  return digest(
    `${record.prev_hash}\n${JSON.stringify([record.sequence, record.at, record.actor, record.action, record.subject, record.detail])}`,
  );
}

/**
 * Make `console_audit` an append-only hash chain: add the `prev_hash` and
 * `hash` columns, chain any records written before they existed, then add
 * triggers that abort every UPDATE and DELETE. Runs on every store open.
 */
function migrateAuditChain(db: DatabaseSync) {
  // One transaction: an upgrade interrupted mid-backfill rolls back whole,
  // so the next open retries it instead of locking null hashes in place.
  db.exec("BEGIN IMMEDIATE");
  try {
    const columns = (db.prepare("PRAGMA table_info(console_audit)").all() as { name: string }[]).map((c) => c.name);
    if (!columns.includes("hash")) {
      db.exec("ALTER TABLE console_audit ADD COLUMN prev_hash TEXT; ALTER TABLE console_audit ADD COLUMN hash TEXT;");
      let prev = GENESIS;
      for (const row of db.prepare("SELECT sequence, at, actor, action, subject, detail FROM console_audit ORDER BY sequence").all() as Omit<AuditRecord, "prev_hash" | "hash">[]) {
        const hash = auditHash({ ...row, prev_hash: prev });
        db.prepare("UPDATE console_audit SET prev_hash = ?, hash = ? WHERE sequence = ?").run(prev, hash, row.sequence);
        prev = hash;
      }
    }
    db.exec(`CREATE TRIGGER IF NOT EXISTS console_audit_append_only_update BEFORE UPDATE ON console_audit
        BEGIN SELECT RAISE(ABORT, 'console audit log is append-only'); END;
      CREATE TRIGGER IF NOT EXISTS console_audit_append_only_delete BEFORE DELETE ON console_audit
        BEGIN SELECT RAISE(ABORT, 'console audit log is append-only'); END;`);
    db.exec("COMMIT");
  } catch (error) {
    db.exec("ROLLBACK");
    throw error;
  }
}

/**
 * Append one console audit record to the hash chain. Never pass secrets or
 * passwords in `detail`. Records cannot be changed or deleted afterwards;
 * {@link verifyAuditChain} detects any edit made outside SQLite's triggers.
 */
export function audit(
  db: DatabaseSync,
  actor: string,
  action: string,
  subject: string,
  detail = "",
) {
  const last = db.prepare("SELECT sequence, hash FROM console_audit ORDER BY sequence DESC LIMIT 1").get() as
    | { sequence: number; hash: string }
    | undefined;
  const record = { sequence: (last?.sequence ?? 0) + 1, at: now(), actor, action, subject, detail, prev_hash: last?.hash ?? GENESIS };
  db.prepare(
    "INSERT INTO console_audit (sequence, at, actor, action, subject, detail, prev_hash, hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
  ).run(record.sequence, record.at, actor, action, subject, detail, record.prev_hash, auditHash(record));
}

/**
 * Recompute the whole chain. Returns `{ ok: true, records, head }` or the
 * first sequence whose link or hash does not match.
 */
export function verifyAuditChain(db: DatabaseSync): { ok: boolean; records: number; head: string; broken_at: number | null } {
  let prev = GENESIS;
  let records = 0;
  for (const row of db.prepare("SELECT * FROM console_audit ORDER BY sequence").all() as AuditRecord[]) {
    if (row.prev_hash !== prev || row.hash !== auditHash(row))
      return { ok: false, records, head: prev, broken_at: row.sequence };
    prev = row.hash;
    records += 1;
  }
  return { ok: true, records, head: prev, broken_at: null };
}

function hashPassword(password: string): string {
  const salt = randomBytes(16);
  const key = scryptSync(password, salt, 32, {
    N: 1 << 15,
    r: 8,
    p: 1,
    maxmem: 64 * 1024 * 1024,
  });
  return `scrypt$15$${salt.toString("base64url")}$${key.toString("base64url")}`;
}

function passwordMatches(password: string, stored: string | null): boolean {
  const [scheme, cost, salt, key] = (stored ?? "").split("$");
  if (scheme !== "scrypt" || cost !== "15" || !salt || !key) return false;
  const expected = Buffer.from(key, "base64url");
  const actual = scryptSync(password, Buffer.from(salt, "base64url"), 32, {
    N: 1 << 15,
    r: 8,
    p: 1,
    maxmem: 64 * 1024 * 1024,
  });
  return timingSafeEqual(expected, actual);
}

function checkPassword(password: unknown): string {
  if (
    typeof password !== "string" ||
    password.length < 12 ||
    Buffer.byteLength(password) > 256
  )
    throw new AuthError(422, "Use a password of 12 to 256 bytes.");
  return password;
}

function checkUsername(username: unknown): string {
  if (typeof username !== "string" || !/^[a-z0-9._-]{3,64}$/.test(username))
    throw new AuthError(
      422,
      "Use a username of 3 to 64 lowercase letters, digits, dot, underscore or hyphen.",
    );
  return username;
}

export function checkDisplayName(name: unknown): string {
  if (
    typeof name !== "string" ||
    !name.trim() ||
    Buffer.byteLength(name.trim()) > 80 ||
    /[\u0000-\u001f\u007f-\u009f]/u.test(name)
  )
    throw new AuthError(
      422,
      "Use a display name of 1 to 80 bytes without control characters.",
    );
  return name.trim();
}

/** Validate a role list: at least one known preset, no duplicates. */
export function checkRoles(value: unknown): Role[] {
  if (
    !Array.isArray(value) ||
    !value.length ||
    new Set(value).size !== value.length ||
    !value.every((role) => roles.includes(role as Role))
  )
    throw new AuthError(422, `Choose one or more roles: ${roles.join(", ")}.`);
  return value as Role[];
}

/** Validate a vault scope: `["*"]` or 1 to 32 distinct vault IDs. */
export function checkVaults(value: unknown): string[] {
  if (
    !Array.isArray(value) ||
    !value.length ||
    value.length > 32 ||
    new Set(value).size !== value.length ||
    !value.every(
      (vault) =>
        typeof vault === "string" && /^(\*|[A-Za-z0-9_-]{1,128})$/.test(vault),
    ) ||
    (value.includes("*") && value.length !== 1)
  )
    throw new AuthError(
      422,
      'Scope vaults as ["*"] or a list of up to 32 vault IDs.',
    );
  return value as string[];
}

/** Capabilities held by any of `held` roles, sorted for stable display. */
export function capabilitiesFor(held: Role[]): Capability[] {
  return (Object.keys(capabilities) as Capability[]).filter((capability) =>
    (capabilities[capability] as readonly Role[]).some((role) =>
      held.includes(role),
    ),
  );
}

/** Whether `principal` may see or act on `vault`. */
export function vaultAllowed(principal: Principal, vault: string): boolean {
  return principal.vaults.includes("*") || principal.vaults.includes(vault);
}

/** Throw 403 unless the principal holds `capability`. */
export function requireCapability(
  principal: Principal,
  capability: Capability,
) {
  if (!principal.capabilities.includes(capability))
    throw new AuthError(
      403,
      `Your roles do not include this permission (${capability}).`,
    );
}

function cookieValue(request: Request): string | null {
  for (const part of (request.headers.get("cookie") ?? "").split(";")) {
    const [name, ...rest] = part.trim().split("=");
    if (name === SESSION_COOKIE) return rest.join("=") || null;
  }
  return null;
}

/** `Set-Cookie` value for a new session token. HttpOnly, SameSite=Strict, path `/`. */
export function sessionCookie(value: string, maxAge = SESSION_SECONDS, env: Readonly<Record<string, string | undefined>> = process.env) {
  const secure = relyingParty(env).origin.startsWith("https:") ? "; Secure" : "";
  return `${SESSION_COOKIE}=${value}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${maxAge}${secure}`;
}

/**
 * Resolve the request's session cookie to an active person.
 * Throws 401 when the cookie is absent, unknown, expired or revoked, or the
 * account is disabled. Role and scope changes apply on the next request.
 */
export function authenticate(db: DatabaseSync, request: Request): Principal {
  const value = cookieValue(request);
  if (!value || !/^[A-Za-z0-9_-]{43}$/.test(value))
    throw new AuthError(401, "Sign in to use the console.");
  const row = db
    .prepare(
      `SELECT u.user_id, u.username, u.display_name, u.roles, u.vaults, u.status, s.expires_at, s.revoked_at
       FROM sessions s JOIN users u ON u.user_id = s.user_id WHERE s.session_hash = ?`,
    )
    .get(digest(value)) as
    | {
        user_id: string;
        username: string;
        display_name: string;
        roles: string;
        vaults: string;
        status: string;
        expires_at: number;
        revoked_at: number | null;
      }
    | undefined;
  if (
    !row ||
    row.revoked_at !== null ||
    row.expires_at <= now() ||
    row.status !== "active"
  )
    throw new AuthError(401, "Your session ended. Sign in again.");
  const held = JSON.parse(row.roles) as Role[];
  return {
    user_id: row.user_id,
    username: row.username,
    display_name: row.display_name,
    roles: held,
    vaults: JSON.parse(row.vaults) as string[],
    capabilities: capabilitiesFor(held),
    session_expires_at: row.expires_at,
  };
}

function startSession(db: DatabaseSync, userId: string): string {
  const value = token();
  db.prepare(
    "INSERT INTO sessions (session_hash, user_id, created_at, expires_at, revoked_at) VALUES (?, ?, ?, ?, NULL)",
  ).run(digest(value), userId, now(), now() + SESSION_SECONDS);
  return value;
}

/** Whether no account exists yet, so the bootstrap form applies. */
export function needsBootstrap(db: DatabaseSync): boolean {
  return (
    (db.prepare("SELECT COUNT(*) AS n FROM users").get() as { n: number })
      .n === 0
  );
}

/**
 * Create the first security administrator from the one-time bootstrap code.
 * Refuses (409) once any account exists and (403) on a wrong code. Deletes the
 * code file on success and returns a session token for the new account.
 */
export function bootstrapAdministrator(
  db: DatabaseSync,
  directory: string,
  body: Record<string, unknown>,
): { session: string; user_id: string } {
  if (!needsBootstrap(db))
    throw new AuthError(409, "Console identity is already initialized.");
  const file = join(directory, "bootstrap-code");
  const expected = existsSync(file) ? readFileSync(file, "utf8").trim() : "";
  const code = typeof body.bootstrap_code === "string" ? body.bootstrap_code.trim() : "";
  if (
    !expected ||
    code.length !== expected.length ||
    !timingSafeEqual(Buffer.from(code), Buffer.from(expected))
  )
    throw new AuthError(
      403,
      "The bootstrap code does not match the bootstrap-code file in the console state directory.",
    );
  const username = checkUsername(body.username);
  const user_id = `user-${randomBytes(8).toString("hex")}`;
  db.prepare(
    `INSERT INTO users (user_id, username, display_name, roles, vaults, status, password_hash, created_by, created_at, updated_at)
     VALUES (?, ?, ?, ?, '["*"]', 'active', ?, 'bootstrap-code', ?, ?)`,
  ).run(
    user_id,
    username,
    checkDisplayName(body.display_name),
    JSON.stringify(["security_admin"]),
    hashPassword(checkPassword(body.password)),
    now(),
    now(),
  );
  audit(db, username, "identity.bootstrap", user_id, "security_admin via bootstrap code");
  rmSync(file);
  return { session: startSession(db, user_id), user_id };
}

/**
 * Check a username and password and open an 8-hour session.
 * After 5 consecutive failures the account locks for 15 minutes (429).
 * Unknown users, wrong passwords and invited or disabled accounts all return
 * the same 401 message.
 */
export function login(
  db: DatabaseSync,
  body: Record<string, unknown>,
): { session: string } {
  const username = typeof body.username === "string" ? body.username : "";
  const password = typeof body.password === "string" ? body.password : "";
  const row = db
    .prepare(
      "SELECT user_id, status, password_hash, failed_logins, locked_until FROM users WHERE username = ?",
    )
    .get(username) as
    | {
        user_id: string;
        status: string;
        password_hash: string | null;
        failed_logins: number;
        locked_until: number;
      }
    | undefined;
  if (row && row.locked_until > now())
    throw new AuthError(
      429,
      "Too many failed sign-ins. Wait 15 minutes or ask an Admin.",
    );
  if (
    !row ||
    row.status !== "active" ||
    Buffer.byteLength(password) > 256 ||
    !passwordMatches(password, row.password_hash)
  ) {
    if (row) {
      const failures = row.failed_logins + 1;
      db.prepare(
        "UPDATE users SET failed_logins = ?, locked_until = ? WHERE user_id = ?",
      ).run(
        failures >= MAX_FAILURES ? 0 : failures,
        failures >= MAX_FAILURES ? now() + LOCK_SECONDS : 0,
        row.user_id,
      );
      audit(db, username, "identity.login_failed", row.user_id);
    }
    throw new AuthError(401, "Username or password is incorrect.");
  }
  db.prepare(
    "UPDATE users SET failed_logins = 0, locked_until = 0 WHERE user_id = ?",
  ).run(row.user_id);
  audit(db, username, "identity.login", row.user_id);
  return { session: startSession(db, row.user_id) };
}

/**
 * Passkey sign-in, step 1: a one-time challenge for `username` plus that
 * person's active passkey IDs. Unknown or inactive usernames get a challenge
 * with no IDs, so the reply does not reveal who exists.
 */
export function passkeyLoginOptions(db: DatabaseSync, body: Record<string, unknown>, env: Readonly<Record<string, string | undefined>> = process.env) {
  const username = typeof body.username === "string" ? body.username : "";
  const row = db.prepare("SELECT user_id FROM users WHERE username = ? AND status = 'active'").get(username) as
    | { user_id: string }
    | undefined;
  return {
    ...passkeyOptions(db, `login:${username}`, row?.user_id ?? null),
    rp_id: relyingParty(env).id,
  };
}

/**
 * Passkey sign-in, step 2: verify the assertion for `username` and open an
 * 8-hour session. Shares the password lockout: five failures lock the
 * account for 15 minutes. Offboarded (disabled) members' passkeys are
 * revoked, so they are refused. Runs in autocommit, like {@link login}, so
 * a refused attempt still counts and still uses up its challenge.
 */
export function passkeyLogin(db: DatabaseSync, body: Record<string, unknown>, env: Readonly<Record<string, string | undefined>> = process.env): { session: string } {
  const username = typeof body.username === "string" ? body.username : "";
  const row = db
    .prepare("SELECT user_id, status, failed_logins, locked_until FROM users WHERE username = ?")
    .get(username) as { user_id: string; status: string; failed_logins: number; locked_until: number } | undefined;
  if (row && row.locked_until > now())
    throw new AuthError(429, "Too many failed sign-ins. Wait 15 minutes or ask an Admin.");
  try {
    if (!row || row.status !== "active") throw new PasskeyError(401, "That passkey is not registered to this account.");
    verifyPasskey(db, `login:${username}`, row.user_id, (body.credential ?? {}) as Record<string, unknown>, env);
  } catch (error) {
    if (!(error instanceof PasskeyError)) throw error;
    if (row) {
      const failures = row.failed_logins + 1;
      db.prepare("UPDATE users SET failed_logins = ?, locked_until = ? WHERE user_id = ?").run(
        failures >= MAX_FAILURES ? 0 : failures,
        failures >= MAX_FAILURES ? now() + LOCK_SECONDS : 0,
        row.user_id,
      );
      audit(db, username, "identity.passkey_login_failed", row.user_id, error.message);
    }
    throw new AuthError(error.status === 422 ? 422 : 401, error.message);
  }
  db.prepare("UPDATE users SET failed_logins = 0, locked_until = 0 WHERE user_id = ?").run(row.user_id);
  audit(db, username, "identity.passkey_login", row.user_id);
  return { session: startSession(db, row.user_id) };
}

/** Every console capability. The custody authority still refuses a person's approval of their own transfer. */
const FOUNDER_ROLES: Role[] = ["security_admin", "treasury_operator", "business_approver"];

/**
 * Sign in a person whose company email {@link ssoIdentity} verified. The
 * first Admin named in the settings is created on an empty console; everyone
 * else needs an Admin to have added them, and becomes active on their first
 * sign-in. Call it inside a transaction.
 */
export function ssoLogin(db: DatabaseSync, directory: string, email: string, admin: string): { session: string } {
  const username = checkUsername(ssoUsername(email));
  if (needsBootstrap(db)) {
    if (email !== admin) throw new AuthError(403, "The first Admin has to sign in before anyone else.");
    const user_id = `user-${randomBytes(8).toString("hex")}`;
    db.prepare(
      `INSERT INTO users (user_id, username, display_name, roles, vaults, status, created_by, created_at, updated_at)
       VALUES (?, ?, ?, ?, '["*"]', 'active', 'sso', ?, ?)`,
    ).run(user_id, username, username, JSON.stringify(FOUNDER_ROLES), now(), now());
    audit(db, username, "identity.bootstrap", user_id, `${FOUNDER_ROLES.join(",")} via company sign-in`);
    rmSync(join(directory, "bootstrap-code"), { force: true });
    return { session: startSession(db, user_id) };
  }
  const row = db.prepare("SELECT user_id, status FROM users WHERE username = ?").get(username) as
    | { user_id: string; status: string }
    | undefined;
  if (!row) throw new AuthError(403, `${email} has not been added to this wallet. Ask an Admin to add you.`);
  if (row.status === "disabled") throw new AuthError(403, "Your access to this wallet was turned off. Ask an Admin.");
  if (row.status === "invited") {
    db.prepare(
      "UPDATE users SET status = 'active', invite_hash = NULL, invite_expires_at = NULL, updated_at = ? WHERE user_id = ?",
    ).run(now(), row.user_id);
    audit(db, username, "people.enroll_sso", row.user_id);
  }
  // A wallet whose first Admin was created with Admin only. While nobody else
  // has signed in this is the same as the bootstrap above, and nobody else
  // could grant the roles.
  const alone = !db.prepare("SELECT 1 FROM users WHERE status = 'active' AND user_id != ?").get(row.user_id);
  if (email === admin && alone) {
    const granted = db
      .prepare("UPDATE users SET roles = ?, updated_at = ? WHERE user_id = ? AND roles = ?")
      .run(JSON.stringify(FOUNDER_ROLES), now(), row.user_id, JSON.stringify(["security_admin"]));
    if (granted.changes) audit(db, username, "people.update", row.user_id, `roles=${FOUNDER_ROLES.join(",")} first Admin`);
  }
  audit(db, username, "identity.sso_login", row.user_id);
  return { session: startSession(db, row.user_id) };
}

function invitation(db: DatabaseSync, body: Record<string, unknown>) {
  const username = checkUsername(body.username);
  const code = typeof body.invite_code === "string" ? body.invite_code : "";
  const row = db
    .prepare(
      "SELECT user_id, display_name, invite_hash, invite_expires_at FROM users WHERE username = ? AND status = 'invited'",
    )
    .get(username) as
    | { user_id: string; display_name: string; invite_hash: string; invite_expires_at: number }
    | undefined;
  if (
    !row ||
    row.invite_expires_at <= now() ||
    !timingSafeEqual(Buffer.from(row.invite_hash), Buffer.from(digest(code)))
  )
    throw new AuthError(403, "This invitation is not valid. Ask an Admin for a new one.");
  return { ...row, username };
}

/** WebAuthn `create` options for registering a passkey to `user_id`. */
function registrationOptions(db: DatabaseSync, purpose: string, user: { user_id: string; username: string; display_name: string }, env: Readonly<Record<string, string | undefined>> = process.env) {
  const rp = relyingParty(env);
  return {
    ...passkeyOptions(db, purpose, user.user_id),
    rp: { id: rp.id, name: rp.name },
    user: { id: Buffer.from(user.user_id).toString("base64url"), name: user.username, display_name: user.display_name },
  };
}

/**
 * Accept an invitation with a passkey, step 1: check the username and code
 * (without using it up) and return `create` options.
 */
export function passkeyEnrollOptions(db: DatabaseSync, body: Record<string, unknown>, env: Readonly<Record<string, string | undefined>> = process.env) {
  const invited = invitation(db, body);
  return registrationOptions(db, `enroll:${invited.user_id}`, invited, env);
}

/**
 * Accept an invitation with a passkey, step 2: register the passkey,
 * activate the account without a password and open a session. The
 * invitation code is used up.
 */
export function passkeyEnroll(db: DatabaseSync, body: Record<string, unknown>, env: Readonly<Record<string, string | undefined>> = process.env): { session: string } {
  const invited = invitation(db, body);
  try {
    registerPasskey(db, invited.user_id, `enroll:${invited.user_id}`, (body.credential ?? {}) as Record<string, unknown>, "Enrollment passkey", env);
  } catch (error) {
    if (error instanceof PasskeyError) throw new AuthError(error.status, error.message);
    throw error;
  }
  db.prepare(
    "UPDATE users SET status = 'active', invite_hash = NULL, invite_expires_at = NULL, updated_at = ? WHERE user_id = ?",
  ).run(now(), invited.user_id);
  audit(db, invited.username, "people.enroll_passkey", invited.user_id);
  return { session: startSession(db, invited.user_id) };
}

/**
 * Add a passkey to your own account, step 1: `create` options plus the proof
 * step 2 needs. A person who already has a passkey must sign `proof.options`
 * with one of them; a person without one (the bootstrap admin) must type
 * their password, or with company sign-in (`sso`) send a request Access
 * signed for them. A stolen session alone cannot add a key.
 */
export function addPasskeyOptions(db: DatabaseSync, actor: Principal, env: Readonly<Record<string, string | undefined>> = process.env, sso = false) {
  const proof = (passkeyCounts(db).get(actor.user_id) ?? 0) > 0
    ? { kind: "passkey" as const, options: stepUpOptions(db, actor, "passkey-add", env) }
    : { kind: sso ? ("sso" as const) : ("password" as const) };
  return { ...registrationOptions(db, `register:${actor.user_id}`, actor, env), proof };
}

/**
 * Add a passkey to your own account, step 2: check the proof (`assertion`
 * from an existing passkey, or `password` when there is none), then
 * register `credential`. Refuses (403) a missing or wrong proof; wrong
 * passwords count toward the sign-in lockout (429 while locked). Call it
 * outside a transaction.
 */
export function addPasskey(db: DatabaseSync, actor: Principal, body: Record<string, unknown>, env: Readonly<Record<string, string | undefined>> = process.env, ssoEmail: string | null = null) {
  const label = typeof body.label === "string" && body.label.trim() ? checkDisplayName(body.label) : "Passkey";
  if ((passkeyCounts(db).get(actor.user_id) ?? 0) > 0) {
    if (!body.assertion) throw new AuthError(403, "Confirm with one of your passkeys before adding another.");
    stepUp(db, actor, "passkey-add", body.assertion, env);
  } else if (ssoEmail !== null) {
    if (ssoUsername(ssoEmail) !== actor.username) throw new AuthError(403, "You are signed in to your company account as someone else.");
  } else {
    // The same lockout as sign-in: a stolen session cannot guess the
    // password here without limit.
    const row = db.prepare("SELECT password_hash, failed_logins, locked_until FROM users WHERE user_id = ?").get(actor.user_id) as
      | { password_hash: string | null; failed_logins: number; locked_until: number }
      | undefined;
    if (!row) throw new AuthError(403, "Confirm with your password before adding your first passkey.");
    if (row.locked_until > now()) throw new AuthError(429, "Too many attempts. Try again later.");
    if (typeof body.password !== "string" || !passwordMatches(body.password, row.password_hash)) {
      const failures = row.failed_logins + 1;
      db.prepare("UPDATE users SET failed_logins = ?, locked_until = ? WHERE user_id = ?").run(
        failures >= MAX_FAILURES ? 0 : failures,
        failures >= MAX_FAILURES ? now() + LOCK_SECONDS : 0,
        actor.user_id,
      );
      throw new AuthError(403, "Confirm with your password before adding your first passkey.");
    }
    db.prepare("UPDATE users SET failed_logins = 0, locked_until = 0 WHERE user_id = ?").run(actor.user_id);
  }
  // The proof above runs in autocommit so a refused guess still counts;
  // the registration and its audit record commit together.
  db.exec("BEGIN IMMEDIATE");
  try {
    const result = registerPasskey(db, actor.user_id, `register:${actor.user_id}`, (body.credential ?? {}) as Record<string, unknown>, label, env);
    audit(db, actor.username, "identity.passkey_add", actor.user_id, label);
    db.exec("COMMIT");
    return result;
  } catch (error) {
    db.exec("ROLLBACK");
    if (error instanceof PasskeyError) throw new AuthError(error.status, error.message);
    throw error;
  }
}

/**
 * Step-up: verify a fresh passkey assertion from `actor` for one action,
 * such as approving an admin-role change. The challenge must come from
 * {@link stepUpOptions} with the same `action`.
 */
export function stepUp(db: DatabaseSync, actor: Principal, action: string, credential: unknown, env: Readonly<Record<string, string | undefined>> = process.env) {
  try {
    verifyPasskey(db, `step-up:${action}:${actor.user_id}`, actor.user_id, (credential ?? {}) as Record<string, unknown>, env);
  } catch (error) {
    if (error instanceof PasskeyError) throw new AuthError(error.status === 422 ? 422 : 403, error.message);
    throw error;
  }
}

/** Step-up, step 1: a challenge for `action` and the actor's passkey IDs. */
export function stepUpOptions(db: DatabaseSync, actor: Principal, action: string, env: Readonly<Record<string, string | undefined>> = process.env) {
  return { ...passkeyOptions(db, `step-up:${action}:${actor.user_id}`, actor.user_id), rp_id: relyingParty(env).id };
}

/** Revoke the request's own session. A missing session is not an error. */
export function logout(db: DatabaseSync, request: Request) {
  const value = cookieValue(request);
  if (value)
    db.prepare(
      "UPDATE sessions SET revoked_at = ? WHERE session_hash = ? AND revoked_at IS NULL",
    ).run(now(), digest(value));
}

/**
 * Invite a person with roles and vault scope. Requires `people.manage`.
 * Returns the one-time invitation code; only its digest is stored and it
 * expires after 24 hours. Deliver it to the invitee out of band.
 */
export function invite(
  db: DatabaseSync,
  actor: Principal,
  body: Record<string, unknown>,
): { user_id: string; invite_code: string; expires_at: number } {
  requireCapability(actor, "people.manage");
  const username = checkUsername(body.username);
  if (db.prepare("SELECT 1 FROM users WHERE username = ?").get(username))
    throw new AuthError(409, "That username already exists.");
  const user_id = `user-${randomBytes(8).toString("hex")}`;
  const code = token();
  const expires_at = now() + INVITE_SECONDS;
  const held = checkRoles(body.roles);
  if (held.includes("security_admin") && activeAdministrators(db) > 1)
    throw new AuthError(
      422,
      "Invite the person with another role, then propose Admin for them; granting Admin needs an admin quorum.",
    );
  db.prepare(
    `INSERT INTO users (user_id, username, display_name, roles, vaults, status, invite_hash, invite_expires_at, created_by, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, 'invited', ?, ?, ?, ?, ?)`,
  ).run(
    user_id,
    username,
    checkDisplayName(body.display_name),
    JSON.stringify(held),
    JSON.stringify(checkVaults(body.vaults)),
    digest(code),
    expires_at,
    actor.user_id,
    now(),
    now(),
  );
  audit(db, actor.username, "people.invite", user_id, held.join(","));
  return { user_id, invite_code: code, expires_at };
}

/**
 * Accept an invitation: set a password and activate the account.
 * Refuses (403) a wrong, used or expired code. Returns a session token.
 */
export function enroll(
  db: DatabaseSync,
  body: Record<string, unknown>,
): { session: string } {
  const username = checkUsername(body.username);
  const code = typeof body.invite_code === "string" ? body.invite_code : "";
  const row = db
    .prepare(
      "SELECT user_id, invite_hash, invite_expires_at FROM users WHERE username = ? AND status = 'invited'",
    )
    .get(username) as
    | { user_id: string; invite_hash: string; invite_expires_at: number }
    | undefined;
  if (
    !row ||
    row.invite_expires_at <= now() ||
    !timingSafeEqual(Buffer.from(row.invite_hash), Buffer.from(digest(code)))
  )
    throw new AuthError(
      403,
      "This invitation is not valid. Ask an Admin for a new one.",
    );
  db.prepare(
    "UPDATE users SET status = 'active', password_hash = ?, invite_hash = NULL, invite_expires_at = NULL, updated_at = ? WHERE user_id = ?",
  ).run(hashPassword(checkPassword(body.password)), now(), row.user_id);
  audit(db, username, "people.enroll", row.user_id);
  return { session: startSession(db, row.user_id) };
}

/** A person as the People & access screen lists them. */
export type PersonView = {
  user_id: string;
  username: string;
  display_name: string;
  roles: Role[];
  vaults: string[];
  status: "invited" | "active" | "disabled";
  invite_expires_at: number | null;
  active_sessions: number;
  /** Active (not revoked) sign-in passkeys. */
  passkeys: number;
  locked_until: number;
  created_by: string | null;
  created_at: number;
  updated_at: number;
};

/** List every console account with its active session count. Requires `admin.read`. */
export function listPeople(db: DatabaseSync, actor: Principal): PersonView[] {
  requireCapability(actor, "admin.read");
  const rows = db
    .prepare(
      `SELECT u.user_id, u.username, u.display_name, u.roles, u.vaults, u.status, u.invite_expires_at,
              u.locked_until, u.created_by, u.created_at, u.updated_at,
              (SELECT COUNT(*) FROM sessions s WHERE s.user_id = u.user_id AND s.revoked_at IS NULL AND s.expires_at > ?) AS active_sessions
       FROM users u ORDER BY u.created_at, u.username`,
    )
    .all(now()) as (Omit<PersonView, "roles" | "vaults" | "passkeys"> & {
    roles: string;
    vaults: string;
  })[];
  const passkeys = passkeyCounts(db);
  return rows.map((row) => ({
    ...row,
    passkeys: passkeys.get(row.user_id) ?? 0,
    roles: JSON.parse(row.roles) as Role[],
    vaults: JSON.parse(row.vaults) as string[],
  }));
}

/**
 * Change another person's roles and vault scope. Requires `people.manage`.
 * Refuses (403) changes to your own account, and (409) removing the last
 * active security administrator. Takes effect on that person's next request.
 */
export function updatePerson(
  db: DatabaseSync,
  actor: Principal,
  userId: string,
  body: Record<string, unknown>,
  approvedChange?: string,
) {
  requireCapability(actor, "people.manage");
  if (userId === actor.user_id)
    throw new AuthError(
      403,
      "You cannot change your own roles or scope. Another Admin must do it.",
    );
  const held = checkRoles(body.roles);
  const vaults = checkVaults(body.vaults);
  const row = db
    .prepare("SELECT roles, status FROM users WHERE user_id = ?")
    .get(userId) as { roles: string; status: string } | undefined;
  if (!row) throw new AuthError(422, "No such person.");
  // Granting or removing Admin goes through an admin quorum
  // (`admin-changes.ts`); only an applied change may pass it here.
  if (
    !approvedChange &&
    (JSON.parse(row.roles) as Role[]).includes("security_admin") !== held.includes("security_admin")
  )
    throw new AuthError(
      409,
      "Granting or removing Admin needs an admin quorum. Propose the change instead.",
    );
  if (
    row.status === "active" &&
    (JSON.parse(row.roles) as Role[]).includes("security_admin") &&
    !held.includes("security_admin") &&
    activeAdministrators(db) <= 1
  )
    throw new AuthError(
      409,
      "This is the last active Admin. Add another before removing the role.",
    );
  db.prepare(
    "UPDATE users SET roles = ?, vaults = ?, updated_at = ? WHERE user_id = ?",
  ).run(JSON.stringify(held), JSON.stringify(vaults), now(), userId);
  audit(
    db,
    actor.username,
    "people.update",
    userId,
    `roles=${held.join(",")} vaults=${vaults.join(",")}${approvedChange ? ` quorum=${approvedChange}` : ""}`,
  );
}

/** Active people holding `security_admin`. */
export function activeAdministrators(db: DatabaseSync): number {
  return (
    db
      .prepare("SELECT roles FROM users WHERE status = 'active'")
      .all() as { roles: string }[]
  ).filter((row) =>
    (JSON.parse(row.roles) as Role[]).includes("security_admin"),
  ).length;
}

/**
 * Revoke every session of a person; with `disable` (offboarding), also
 * block future sign-in and revoke every console passkey, so the member's
 * passkey is refused from then on. Requires `people.manage`. Refuses (403)
 * disabling yourself and (409) disabling the last active security
 * administrator. The member's custody approval credential is retired
 * separately by the custody admin quorum (`CredentialChange` with no
 * credential), which makes the authority refuse their approval passkey.
 *
 * Verify: `npm test -- --test-name-pattern "offboarded member"` in `apps/console`.
 */
export function offboardLogin(
  db: DatabaseSync,
  actor: Principal,
  userId: string,
  disable: boolean,
): { sessions_revoked: number; passkeys_revoked: number } {
  requireCapability(actor, "people.manage");
  const row = db
    .prepare("SELECT roles, status FROM users WHERE user_id = ?")
    .get(userId) as { roles: string; status: string } | undefined;
  if (!row) throw new AuthError(422, "No such person.");
  if (disable && userId === actor.user_id)
    throw new AuthError(403, "You cannot disable your own account.");
  if (
    disable &&
    row.status === "active" &&
    (JSON.parse(row.roles) as Role[]).includes("security_admin") &&
    activeAdministrators(db) <= 1
  )
    throw new AuthError(
      409,
      "This is the last active Admin. Add another before disabling this account.",
    );
  const result = db
    .prepare(
      "UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL",
    )
    .run(now(), userId);
  let passkeys = 0;
  if (disable) {
    db.prepare(
      "UPDATE users SET status = 'disabled', invite_hash = NULL, updated_at = ? WHERE user_id = ?",
    ).run(now(), userId);
    passkeys = revokePasskeys(db, userId);
  }
  audit(
    db,
    actor.username,
    disable ? "people.disable" : "people.revoke_sessions",
    userId,
    `${Number(result.changes)} sessions${disable ? `, ${passkeys} passkeys revoked` : ""}`,
  );
  return { sessions_revoked: Number(result.changes), passkeys_revoked: passkeys };
}

/** Filters for {@link auditLog} and {@link exportAudit}; each is optional. */
export type AuditFilter = { actor?: string; action?: string; since?: number };

function auditRows(db: DatabaseSync, filter: AuditFilter, limit: number): AuditRecord[] {
  const since = Number.isSafeInteger(filter.since) ? (filter.since as number) : 0;
  return db
    .prepare(
      `SELECT sequence, at, actor, action, subject, detail, prev_hash, hash FROM console_audit
       WHERE (? = '' OR actor = ?) AND (? = '' OR action = ? OR action LIKE ? || '.%') AND at >= ?
       ORDER BY sequence DESC LIMIT ?`,
    )
    .all(filter.actor ?? "", filter.actor ?? "", filter.action ?? "", filter.action ?? "", filter.action ?? "", since, limit) as AuditRecord[];
}

/**
 * The latest console audit records, newest first, with the chain check.
 * Requires `admin.read`. `action` matches an exact action or a prefix such
 * as `people` (every `people.*` action).
 */
export function auditLog(db: DatabaseSync, actor: Principal, limit = 200, filter: AuditFilter = {}) {
  requireCapability(actor, "admin.read");
  return { records: auditRows(db, filter, limit), chain: verifyAuditChain(db) };
}

/**
 * Export matching audit records, oldest first, as JSON (records plus the
 * chain check and head hash) or CSV (one row per record with its hashes).
 * Requires `admin.read`. Anyone can re-check the export: each `hash` is
 * {@link auditHash} of the record and the previous record's `hash`.
 */
export function exportAudit(db: DatabaseSync, actor: Principal, format: "json" | "csv", filter: AuditFilter = {}) {
  requireCapability(actor, "admin.read");
  const records = auditRows(db, filter, 1_000_000).reverse();
  const chain = verifyAuditChain(db);
  const stamp = new Date().toISOString().replace(/[:.]/g, "-");
  if (format === "json")
    return {
      text: `${JSON.stringify({ kind: "oic-console-audit", exported_at: now(), exported_by: actor.username, filter, chain, records }, null, 2)}\n`,
      content_type: "application/json",
      filename: `console-audit-${stamp}.json`,
      records: records.length,
    };
  const cell = (value: string | number) => {
    const text = String(value);
    // Quote every field; prefix a quote to text a spreadsheet would run as a formula.
    return `"${(/^[=+\-@\t\r]/.test(text) ? `'${text}` : text).replace(/"/g, '""')}"`;
  };
  const lines = [
    ["sequence", "at_iso", "actor", "action", "subject", "detail", "prev_hash", "hash"].map(cell).join(","),
    ...records.map((r) =>
      [r.sequence, new Date(r.at * 1000).toISOString(), r.actor, r.action, r.subject, r.detail, r.prev_hash, r.hash].map(cell).join(","),
    ),
  ];
  return {
    text: `${lines.join("\r\n")}\r\n`,
    content_type: "text/csv; charset=utf-8",
    filename: `console-audit-${stamp}.csv`,
    records: records.length,
  };
}
