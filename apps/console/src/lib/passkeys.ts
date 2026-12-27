/**
 * Passkey (WebAuthn ES256) sign-in and step-up for console members.
 *
 * How to use: call {@link passkeyOptions} for a one-time challenge bound to
 * a purpose (`register:<user>`, `login:<user>` or `step-up:<action>:<user>`),
 * hand the options to `navigator.credentials.create` or `.get` in the
 * browser, then pass the browser's response to {@link registerPasskey} or
 * {@link verifyPasskey} with the same purpose. Each challenge works once and
 * expires after five minutes.
 *
 * The checks mirror `crates/webauthn` (`oic-webauthn`), which verifies
 * approval passkeys inside the custody authority: exact challenge, exact
 * origin, SHA-256 of the RP ID, user presence and user verification both
 * set, and a signature counter that must rise when either side is nonzero.
 * Console sign-in passkeys are separate from custody approval passkeys by
 * design: signing in to the console never approves a transfer.
 *
 * The RP ID is `localhost` and the origin `http://localhost:<port>`, so open
 * the console at `http://localhost:4174`; browsers refuse passkeys on a bare
 * IP origin such as `127.0.0.1`. With an https `OIC_CONSOLE_PUBLIC_ORIGIN`
 * the RP is that host instead ({@link relyingParty}).
 *
 * Verify: `npm test -- --test-name-pattern passkey` in `apps/console`.
 */
import { createHash, createPublicKey, randomBytes, verify, type KeyObject } from "node:crypto";
import type { DatabaseSync } from "node:sqlite";

/** Raised for every refused passkey operation; `status` is the HTTP code. */
export class PasskeyError extends Error {
  constructor(
    readonly status: 401 | 403 | 422,
    message: string,
  ) {
    super(message);
  }
}

const CHALLENGE_SECONDS = 5 * 60;
const now = () => Math.floor(Date.now() / 1000);
const b64 = (bytes: Buffer) => bytes.toString("base64url");
const unb64 = (value: unknown, field: string, max = 4096): Buffer => {
  if (typeof value !== "string" || !/^[A-Za-z0-9_-]+$/.test(value) || value.length > max)
    throw new PasskeyError(422, `${field} must be base64url.`);
  return Buffer.from(value, "base64url");
};
const sha256 = (data: Buffer | string) => createHash("sha256").update(data).digest();

/**
 * How to know which site console passkeys belong to. A console served at a
 * public https origin (`OIC_CONSOLE_PUBLIC_ORIGIN`, such as an Amp portal)
 * runs as that host, so passkeys work there and only there; otherwise it
 * runs as `localhost` on the console port. A passkey is bound to one site:
 * moving an install to another public origin means enrolling passkeys
 * again (password sign-in still works).
 *
 * Verify: `npm test -- --test-name-pattern "relying party"` in `apps/console`.
 */
export function relyingParty(env: Readonly<Record<string, string | undefined>> = process.env) {
  const name = "OIC custody console";
  const configured = env.OIC_CONSOLE_PUBLIC_ORIGIN;
  if (configured) {
    // Browsers allow passkeys only on https (or localhost); a plain-http
    // public origin keeps the local relying party.
    const url = URL.canParse(configured) ? new URL(configured) : null;
    if (url?.protocol === "https:") return { id: url.hostname, name, origin: url.origin };
  }
  const port = new URL(env.OIC_CONSOLE_ORIGIN ?? "http://127.0.0.1:4174").port || "80";
  return { id: "localhost", name, origin: `http://localhost:${port}` };
}

/** Create the passkey and challenge tables. Called by `migrateAuth`. */
export function migratePasskeys(db: DatabaseSync) {
  db.exec(`CREATE TABLE IF NOT EXISTS passkeys (
    credential_id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(user_id),
    public_key_spki TEXT NOT NULL, sign_count INTEGER NOT NULL, backup_eligible INTEGER NOT NULL,
    label TEXT NOT NULL, created_at INTEGER NOT NULL, last_used_at INTEGER, revoked_at INTEGER);
  CREATE TABLE IF NOT EXISTS passkey_challenges (
    challenge TEXT PRIMARY KEY, purpose TEXT NOT NULL, expires_at INTEGER NOT NULL, used_at INTEGER);`);
}

/**
 * Issue a one-time challenge for `purpose` and return it with the user's
 * active credential IDs (for `allowCredentials`). Unknown users get a
 * challenge and an empty list, so the reply does not reveal who exists.
 */
export function passkeyOptions(db: DatabaseSync, purpose: string, userId: string | null) {
  db.prepare("DELETE FROM passkey_challenges WHERE expires_at < ?").run(now() - CHALLENGE_SECONDS);
  const challenge = b64(randomBytes(32));
  db.prepare("INSERT INTO passkey_challenges (challenge, purpose, expires_at, used_at) VALUES (?, ?, ?, NULL)").run(
    challenge,
    purpose,
    now() + CHALLENGE_SECONDS,
  );
  const allow = userId
    ? (db
        .prepare("SELECT credential_id FROM passkeys WHERE user_id = ? AND revoked_at IS NULL")
        .all(userId) as { credential_id: string }[]).map((row) => row.credential_id)
    : [];
  return { challenge, timeout: CHALLENGE_SECONDS * 1000, allow_credentials: allow };
}

/** Consume the challenge named in client data; refuses reuse, expiry and another purpose. */
function consumeChallenge(db: DatabaseSync, challenge: string, purpose: string) {
  const row = db
    .prepare("SELECT purpose, expires_at, used_at FROM passkey_challenges WHERE challenge = ?")
    .get(challenge) as { purpose: string; expires_at: number; used_at: number | null } | undefined;
  if (!row || row.purpose !== purpose || row.used_at !== null || row.expires_at <= now())
    throw new PasskeyError(401, "The passkey challenge is unknown, used or expired. Try again.");
  db.prepare("UPDATE passkey_challenges SET used_at = ? WHERE challenge = ?").run(now(), challenge);
}

/** Parse client data and check type, origin and the one-time challenge. */
function checkClientData(
  db: DatabaseSync,
  raw: Buffer,
  type: "webauthn.create" | "webauthn.get",
  purpose: string,
  env: Readonly<Record<string, string | undefined>>,
) {
  let data: { type?: unknown; challenge?: unknown; origin?: unknown; crossOrigin?: unknown };
  try {
    data = JSON.parse(raw.toString("utf8"));
  } catch {
    throw new PasskeyError(422, "clientDataJSON is not JSON.");
  }
  if (data.type !== type) throw new PasskeyError(401, "The passkey response is for another ceremony.");
  if (data.origin !== relyingParty(env).origin || data.crossOrigin === true)
    throw new PasskeyError(401, `The passkey response names another origin. Open the console at ${relyingParty(env).origin}.`);
  if (typeof data.challenge !== "string") throw new PasskeyError(422, "clientDataJSON has no challenge.");
  consumeChallenge(db, data.challenge, purpose);
}

const FLAG_UP = 0x01;
const FLAG_UV = 0x04;
const FLAG_BE = 0x08;
const FLAG_AT = 0x40;

/** Check the RP ID hash and the UP and UV flags; return flags and counter. */
function checkAuthenticatorData(auth: Buffer, env: Readonly<Record<string, string | undefined>>) {
  if (auth.length < 37) throw new PasskeyError(422, "authenticatorData is too short.");
  if (!auth.subarray(0, 32).equals(sha256(relyingParty(env).id)))
    throw new PasskeyError(401, "The passkey belongs to another site.");
  const flags = auth[32];
  if (!(flags & FLAG_UP) || !(flags & FLAG_UV))
    throw new PasskeyError(401, "The authenticator did not confirm presence and user verification.");
  return { flags, count: auth.readUInt32BE(33) };
}

/**
 * Check a `navigator.credentials.create` response: `{ id, client_data_json,
 * authenticator_data, public_key_spki, public_key_algorithm }`, all base64url
 * except the algorithm. Only ES256 (algorithm -7, P-256) is accepted. The
 * credential ID in the attested credential data must equal `id`. Uses up the
 * challenge and stores nothing.
 */
export function checkRegistration(
  db: DatabaseSync,
  purpose: string,
  response: Record<string, unknown>,
  env: Readonly<Record<string, string | undefined>> = process.env,
) {
  const id = unb64(response.id, "id", 1366);
  checkClientData(db, unb64(response.client_data_json, "client_data_json"), "webauthn.create", purpose, env);
  const auth = unb64(response.authenticator_data, "authenticator_data");
  const { flags, count } = checkAuthenticatorData(auth, env);
  if (!(flags & FLAG_AT) || auth.length < 55) throw new PasskeyError(422, "No attested credential data.");
  const idLength = auth.readUInt16BE(53);
  if (!auth.subarray(55, 55 + idLength).equals(id))
    throw new PasskeyError(422, "The attested credential ID differs from the response ID.");
  if (response.public_key_algorithm !== -7) throw new PasskeyError(422, "Use an ES256 (P-256) passkey.");
  const spki = unb64(response.public_key_spki, "public_key_spki");
  let key: KeyObject;
  try {
    key = createPublicKey({ key: spki, format: "der", type: "spki" });
  } catch {
    throw new PasskeyError(422, "public_key_spki is not a public key.");
  }
  if (key.asymmetricKeyDetails?.namedCurve !== "prime256v1") throw new PasskeyError(422, "Use an ES256 (P-256) passkey.");
  return { id, spki, key, count, backupEligible: Boolean(flags & FLAG_BE), aaguid: auth.subarray(37, 53) };
}

/** Store a new sign-in passkey for `userId` from a response {@link checkRegistration} accepts. */
export function registerPasskey(
  db: DatabaseSync,
  userId: string,
  purpose: string,
  response: Record<string, unknown>,
  label: string,
  env: Readonly<Record<string, string | undefined>> = process.env,
) {
  const { id, spki, count, backupEligible } = checkRegistration(db, purpose, response, env);
  if (db.prepare("SELECT 1 FROM passkeys WHERE credential_id = ?").get(b64(id)))
    throw new PasskeyError(422, "This passkey is already registered.");
  db.prepare(
    `INSERT INTO passkeys (credential_id, user_id, public_key_spki, sign_count, backup_eligible, label, created_at, last_used_at, revoked_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, NULL, NULL)`,
  ).run(b64(id), userId, b64(spki), count, backupEligible ? 1 : 0, label, now());
  return { credential_id: b64(id) };
}

/**
 * Verify a `navigator.credentials.get` response `{ id, client_data_json,
 * authenticator_data, signature }` for `purpose`. When `userId` is given the
 * passkey must belong to that person. Refuses revoked passkeys (offboarded
 * members), wrong signatures and a counter that did not rise. Returns the
 * passkey's owner. Run it inside a transaction so the counter update and
 * the challenge's use commit together.
 */
export function verifyPasskey(
  db: DatabaseSync,
  purpose: string,
  userId: string | null,
  response: Record<string, unknown>,
  env: Readonly<Record<string, string | undefined>> = process.env,
): { user_id: string; credential_id: string } {
  const id = b64(unb64(response.id, "id", 1366));
  const clientData = unb64(response.client_data_json, "client_data_json");
  const auth = unb64(response.authenticator_data, "authenticator_data");
  const signature = unb64(response.signature, "signature", 200);
  const row = db
    .prepare("SELECT user_id, public_key_spki, sign_count, revoked_at FROM passkeys WHERE credential_id = ?")
    .get(id) as { user_id: string; public_key_spki: string; sign_count: number; revoked_at: number | null } | undefined;
  if (!row || row.revoked_at !== null || (userId !== null && row.user_id !== userId))
    throw new PasskeyError(401, "That passkey is not registered to this account.");
  checkClientData(db, clientData, "webauthn.get", purpose, env);
  const { count } = checkAuthenticatorData(auth, env);
  const key = createPublicKey({ key: Buffer.from(row.public_key_spki, "base64url"), format: "der", type: "spki" });
  const signed = Buffer.concat([auth, sha256(clientData)]);
  if (!verify("sha256", signed, { key, dsaEncoding: "der" }, signature))
    throw new PasskeyError(401, "The passkey signature does not verify.");
  if ((count !== 0 || row.sign_count !== 0) && count <= row.sign_count)
    throw new PasskeyError(401, "The passkey's signature counter did not increase; the authenticator may be cloned.");
  db.prepare("UPDATE passkeys SET sign_count = ?, last_used_at = ? WHERE credential_id = ?").run(count, now(), id);
  return { user_id: row.user_id, credential_id: id };
}

/** Revoke every passkey of a person (offboarding). Returns how many were active. */
export function revokePasskeys(db: DatabaseSync, userId: string): number {
  return Number(
    db.prepare("UPDATE passkeys SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL").run(now(), userId).changes,
  );
}

/** Active passkey counts per person, for the Team & access table. */
export function passkeyCounts(db: DatabaseSync): Map<string, number> {
  const rows = db
    .prepare("SELECT user_id, COUNT(*) AS n FROM passkeys WHERE revoked_at IS NULL GROUP BY user_id")
    .all() as { user_id: string; n: number }[];
  return new Map(rows.map((row) => [row.user_id, row.n]));
}
