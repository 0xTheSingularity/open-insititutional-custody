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
  const users = db.prepare("SELECT COUNT(*) AS n FROM users").get() as {
    n: number;
  };
  const file = join(directory, "bootstrap-code");
  if (users.n === 0 && !existsSync(file))
    writeFileSync(file, `${token()}\n`, { mode: 0o600, flag: "wx" });
}

/** Append one console audit record. Never pass secrets or passwords in `detail`. */
export function audit(
  db: DatabaseSync,
  actor: string,
  action: string,
  subject: string,
  detail = "",
) {
  db.prepare(
    "INSERT INTO console_audit (at, actor, action, subject, detail) VALUES (?, ?, ?, ?, ?)",
  ).run(now(), actor, action, subject, detail);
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

function checkDisplayName(name: unknown): string {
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
export function sessionCookie(value: string, maxAge = SESSION_SECONDS) {
  return `${SESSION_COOKIE}=${value}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${maxAge}`;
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
      "Too many failed sign-ins. Wait 15 minutes or ask a security administrator.",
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
      "This invitation is not valid. Ask a security administrator for a new one.",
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
    .all(now()) as (Omit<PersonView, "roles" | "vaults"> & {
    roles: string;
    vaults: string;
  })[];
  return rows.map((row) => ({
    ...row,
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
) {
  requireCapability(actor, "people.manage");
  if (userId === actor.user_id)
    throw new AuthError(
      403,
      "You cannot change your own roles or scope. Another security administrator must do it.",
    );
  const held = checkRoles(body.roles);
  const vaults = checkVaults(body.vaults);
  const row = db
    .prepare("SELECT roles, status FROM users WHERE user_id = ?")
    .get(userId) as { roles: string; status: string } | undefined;
  if (!row) throw new AuthError(422, "No such person.");
  if (
    row.status === "active" &&
    (JSON.parse(row.roles) as Role[]).includes("security_admin") &&
    !held.includes("security_admin") &&
    activeAdministrators(db) <= 1
  )
    throw new AuthError(
      409,
      "This is the last active security administrator. Add another before removing the role.",
    );
  db.prepare(
    "UPDATE users SET roles = ?, vaults = ?, updated_at = ? WHERE user_id = ?",
  ).run(JSON.stringify(held), JSON.stringify(vaults), now(), userId);
  audit(
    db,
    actor.username,
    "people.update",
    userId,
    `roles=${held.join(",")} vaults=${vaults.join(",")}`,
  );
}

function activeAdministrators(db: DatabaseSync): number {
  return (
    db
      .prepare("SELECT roles FROM users WHERE status = 'active'")
      .all() as { roles: string }[]
  ).filter((row) =>
    (JSON.parse(row.roles) as Role[]).includes("security_admin"),
  ).length;
}

/**
 * Revoke every session of a person; with `disable`, also block future
 * sign-in. Requires `people.manage`. Refuses (403) disabling yourself and
 * (409) disabling the last active security administrator. Revoking console
 * sessions does not revoke approval, administrative, API or MPC authority.
 */
export function offboardLogin(
  db: DatabaseSync,
  actor: Principal,
  userId: string,
  disable: boolean,
): { sessions_revoked: number } {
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
      "This is the last active security administrator. Add another before disabling this account.",
    );
  const result = db
    .prepare(
      "UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL",
    )
    .run(now(), userId);
  if (disable)
    db.prepare(
      "UPDATE users SET status = 'disabled', invite_hash = NULL, updated_at = ? WHERE user_id = ?",
    ).run(now(), userId);
  audit(
    db,
    actor.username,
    disable ? "people.disable" : "people.revoke_sessions",
    userId,
    `${Number(result.changes)} sessions`,
  );
  return { sessions_revoked: Number(result.changes) };
}

/** The latest console audit records, newest first. Requires `admin.read`. */
export function auditLog(db: DatabaseSync, actor: Principal, limit = 200) {
  requireCapability(actor, "admin.read");
  return db
    .prepare(
      "SELECT sequence, at, actor, action, subject, detail FROM console_audit ORDER BY sequence DESC LIMIT ?",
    )
    .all(limit) as {
    sequence: number;
    at: number;
    actor: string;
    action: string;
    subject: string;
    detail: string;
  }[];
}
