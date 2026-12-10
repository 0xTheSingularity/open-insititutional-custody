/**
 * Test helper: sign a person into a console state directory through the real
 * bootstrap, invitation and enrollment functions, and return the `Cookie`
 * header value to send with requests.
 *
 * `signIn(dir)` gives an unscoped treasury operator and security
 * administrator; pass `roles`/`vaults` for narrower people. The first call on
 * a directory bootstraps a separate administrator named `bootstrap-admin`.
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import {
  authenticate,
  bootstrapAdministrator,
  enroll,
  invite,
  needsBootstrap,
  SESSION_COOKIE,
  type Role,
} from "../src/lib/auth";
import { openStore } from "../src/lib/store";

let counter = 0;
export function signIn(
  directory: string,
  roles: Role[] = ["security_admin", "treasury_operator"],
  vaults: string[] = ["*"],
): string {
  const db = openStore(directory);
  try {
    let adminCookie: string;
    if (needsBootstrap(db)) {
      const code = readFileSync(join(directory, "bootstrap-code"), "utf8").trim();
      const { session } = bootstrapAdministrator(db, directory, {
        bootstrap_code: code,
        username: "bootstrap-admin",
        display_name: "Bootstrap admin",
        password: "bootstrap-password-1",
      });
      adminCookie = `${SESSION_COOKIE}=${session}`;
      (globalThis as Record<string, unknown>)[`admin:${directory}`] = adminCookie;
    } else adminCookie = (globalThis as Record<string, unknown>)[`admin:${directory}`] as string;
    const admin = authenticate(db, new Request("http://localhost/", { headers: { cookie: adminCookie } }));
    const username = `person-${++counter}`;
    // Granting Admin needs an admin quorum once two admins exist; tests that
    // are not about that rule seed the role directly after enrollment.
    const invited = roles.filter((role) => role !== "security_admin");
    const { user_id, invite_code } = invite(db, admin, {
      username,
      display_name: username,
      roles: invited.length ? invited : ["viewer"],
      vaults,
    });
    const { session } = enroll(db, { username, invite_code, password: "person-password-1" });
    if (invited.length !== roles.length)
      db.prepare("UPDATE users SET roles = ? WHERE user_id = ?").run(JSON.stringify(roles), user_id);
    return `${SESSION_COOKIE}=${session}`;
  } finally {
    db.close();
  }
}

/** The user ID behind a cookie from {@link signIn}, for intents that must name their proposer. */
export function userIdOf(directory: string, cookie: string): string {
  const db = openStore(directory);
  try {
    return authenticate(db, new Request("http://localhost/", { headers: { cookie } })).user_id;
  } finally {
    db.close();
  }
}
