/**
 * ETO SSO: company sign-in through Cloudflare Access.
 *
 * How it works: Access sits in front of the console, signs people in with
 * the company identity provider, and adds a signed token to every request
 * (`Cf-Access-Jwt-Assertion`). {@link ssoIdentity} verifies that token, so
 * a request that did not come through Access cannot sign in.
 *
 * How to use: set all four variables, or none for a console on this machine.
 *   OIC_CONSOLE_SSO_ISSUER    https://<team>.cloudflareaccess.com
 *   OIC_CONSOLE_SSO_AUDIENCE  the Access application's audience tag
 *   OIC_CONSOLE_SSO_DOMAIN    company email domain, e.g. example.com
 *   OIC_CONSOLE_SSO_ADMIN     email of the first Admin
 * While they are set, passwords, invitation codes and passkey sign-in are
 * refused. Signing in never approves a transfer.
 *
 * Verify: `npm test -- --test-name-pattern SSO` in `apps/console`.
 */
import { createRemoteJWKSet, errors, jwtVerify, type JWTVerifyGetKey } from "jose";
import { AuthError } from "./auth";

export type SsoConfig = { issuer: string; audience: string; domain: string; admin: string };
type Env = Readonly<Record<string, string | undefined>>;

/** The SSO settings, or null when none is set. A partial set throws, so a typo never falls back to passwords. */
export function ssoConfig(env: Env = process.env): SsoConfig | null {
  const values = [env.OIC_CONSOLE_SSO_ISSUER, env.OIC_CONSOLE_SSO_AUDIENCE, env.OIC_CONSOLE_SSO_DOMAIN, env.OIC_CONSOLE_SSO_ADMIN];
  if (values.every((v) => !v)) return null;
  const [issuer, audience, domain, admin] = values.map((v) => v?.trim() ?? "");
  const url = URL.canParse(issuer) ? new URL(issuer) : null;
  const local = url?.protocol === "http:" && url.hostname === "127.0.0.1";
  if (!url || (url.protocol !== "https:" && !local) || url.origin !== issuer || !audience || !domain || !admin.toLowerCase().endsWith(`@${domain.toLowerCase()}`))
    throw new AuthError(403, "Company sign-in is not set up correctly. Check the four OIC_CONSOLE_SSO_ settings.");
  return { issuer, audience, domain: domain.toLowerCase(), admin: admin.toLowerCase() };
}

// One key set per issuer: jose caches the keys and refetches on rotation.
const keySets = new Map<string, JWTVerifyGetKey>();
function keysOf(issuer: string): JWTVerifyGetKey {
  let keys = keySets.get(issuer);
  if (!keys) keySets.set(issuer, (keys = createRemoteJWKSet(new URL(`${issuer}/cdn-cgi/access/certs`))));
  return keys;
}

/** The verified company email behind `request`, lowercased. Throws 401 without a valid Access token and 403 for another domain. */
export async function ssoIdentity(request: Request, config: SsoConfig): Promise<string> {
  const token = request.headers.get("cf-access-jwt-assertion");
  if (!token) throw new AuthError(401, "Open the wallet through its company address to sign in.");
  let email: unknown;
  try {
    const { payload } = await jwtVerify(token, keysOf(config.issuer), {
      issuer: config.issuer,
      audience: config.audience,
      algorithms: ["RS256"],
      requiredClaims: ["exp", "email"],
    });
    email = payload.email;
  } catch (error) {
    if (!(error instanceof errors.JOSEError)) throw error;
    throw new AuthError(401, "Your company sign-in could not be verified. Reload the page to sign in again.");
  }
  if (typeof email !== "string" || !email.toLowerCase().endsWith(`@${config.domain}`))
    throw new AuthError(403, `Use your @${config.domain} account.`);
  return email.toLowerCase();
}

/** Usernames are the part before the @, unique within the one company domain. */
export const ssoUsername = (email: string) => email.slice(0, email.lastIndexOf("@"));
