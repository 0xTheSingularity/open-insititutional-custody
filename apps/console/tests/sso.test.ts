// ETO SSO (`src/lib/sso.ts`): only a token Cloudflare Access signed for this
// application and company domain signs anyone in, and it is the only way in.
// Run with `npm test -- --test-name-pattern SSO` from `apps/console`.
import assert from "node:assert/strict";
import { once } from "node:events";
import { mkdtempSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test, type TestContext } from "node:test";
import { exportJWK, generateKeyPair, SignJWT } from "jose";
import { handleConsoleRoute } from "../src/lib/console-routes";
import { ssoConfig } from "../src/lib/sso";
import { openStore } from "../src/lib/store";
import { SoftPasskey } from "./passkey";

async function access(t: TestContext) {
  const directory = mkdtempSync(join(tmpdir(), "oic-sso-"));
  const { publicKey, privateKey } = await generateKeyPair("RS256");
  const jwk = { ...(await exportJWK(publicKey)), kid: "k1", alg: "RS256" };
  const server = createServer((_, res) => res.setHeader("content-type", "application/json").end(JSON.stringify({ keys: [jwk] })));
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => {
    server.close();
    rmSync(directory, { recursive: true, force: true });
  });
  const issuer = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  const env = {
    OIC_CONSOLE_SSO_ISSUER: issuer,
    OIC_CONSOLE_SSO_AUDIENCE: "wallet-aud",
    OIC_CONSOLE_SSO_DOMAIN: "eto.test",
    OIC_CONSOLE_SSO_ADMIN: "naman@eto.test",
    OIC_CONSOLE_PUBLIC_ORIGIN: "https://wallet.eto.test",
  };
  const token = (email: string, over: { aud?: string; iss?: string; exp?: string; key?: CryptoKey } = {}) =>
    new SignJWT({ email })
      .setProtectedHeader({ alg: "RS256", kid: "k1" })
      .setIssuer(over.iss ?? issuer)
      .setAudience(over.aud ?? "wallet-aud")
      .setExpirationTime(over.exp ?? "5m")
      .sign(over.key ?? privateKey);
  const call = async (path: string, method = "GET", body: Record<string, unknown> = {}, jwt = "", cookie = "") => {
    const result = await handleConsoleRoute(
      new Request(`https://wallet.eto.test/console-api/v1/${path}`, {
        method,
        headers: { ...(jwt ? { "cf-access-jwt-assertion": jwt } : {}), ...(cookie ? { cookie } : {}) },
      }),
      path,
      body,
      directory,
      env,
    );
    // eslint-disable-next-line @typescript-eslint/no-explicit-any -- asserted field by field
    return { status: result.status, body: result.body as Record<string, any>, cookie: result.cookie ?? "" };
  };
  return { directory, env, token, call };
}

const everything = ["security_admin", "treasury_operator", "business_approver"];

test("SSO: a first Admin created with Admin only gets every role until somebody else has signed in", async (t) => {
  const { directory, token, call } = await access(t);
  const login = async (who: string) => (await call("session/sso", "POST", {}, await token(`${who}@eto.test`))).cookie.split(";")[0];
  const held = async (cookie: string) => (await call("session", "GET", {}, "", cookie)).body.principal.roles;
  const adminOnly = () => {
    const db = openStore(directory);
    db.prepare("UPDATE users SET roles = ? WHERE username = 'naman'").run('["security_admin"]');
    db.close();
  };
  const cookie = await login("naman");
  await call("people", "POST", { username: "priya", display_name: "Priya", roles: ["viewer"], vaults: ["*"] }, "", cookie);
  adminOnly();
  assert.deepEqual(await held(await login("naman")), everything, "an invitation nobody used does not count");
  await login("priya");
  adminOnly();
  assert.deepEqual(await held(await login("naman")), ["security_admin"], "from now on another Admin decides");
  assert.deepEqual(await held(await login("priya")), ["viewer"]);
});

test("SSO is the only way in: first Admin, added people, nobody else", async (t) => {
  const { token, call } = await access(t);
  const sso = async (jwt: string) => call("session/sso", "POST", {}, jwt);
  assert.deepEqual((await call("session")).body.sso, { domain: "eto.test" });
  assert.equal((await sso(await token("priya@eto.test"))).status, 403, "the named Admin comes first");
  const admin = await sso(await token("Naman@eto.test"));
  assert.equal(admin.status, 200);
  assert.match(admin.cookie, /; Secure$/);
  const cookie = admin.cookie.split(";")[0];
  assert.deepEqual((await call("session", "GET", {}, "", cookie)).body.principal.roles, everything);

  assert.match((await sso(await token("priya@eto.test"))).body.error, /Ask an Admin/);
  const added = await call("people", "POST", { username: "priya", display_name: "Priya", roles: ["treasury_operator"], vaults: ["*"] }, "", cookie);
  assert.equal(added.status, 201);
  assert.deepEqual(Object.keys(added.body), ["user_id"], "no invitation code to leak");
  assert.equal((await sso(await token("priya@eto.test"))).status, 200);
  assert.equal((await call(`people/${added.body.user_id}/disable`, "POST", {}, "", cookie)).status, 200);
  assert.equal((await sso(await token("priya@eto.test"))).status, 403, "turned off means out");

  for (const path of ["bootstrap", "login", "enroll", "passkey/options", "passkey/login", "passkey/enroll-options", "passkey/enroll"])
    assert.equal((await call(`session/${path}`, "POST", { username: "naman", password: "x" }, await token("naman@eto.test"))).status, 403, path);
});

test("SSO refuses forged, expired, foreign and missing tokens", async (t) => {
  const { token, call } = await access(t);
  const other = (await generateKeyPair("RS256")).privateKey;
  const good = await token("naman@eto.test");
  const unsigned = `${Buffer.from('{"alg":"none"}').toString("base64url")}.${good.split(".")[1]}.`;
  for (const [name, jwt] of Object.entries({
    missing: "",
    garbage: "not-a-token",
    unsigned,
    "another key": await token("naman@eto.test", { key: other }),
    "another application": await token("naman@eto.test", { aud: "other" }),
    "another team": await token("naman@eto.test", { iss: "https://evil.cloudflareaccess.com" }),
    expired: await token("naman@eto.test", { exp: "-1m" }),
  }))
    assert.equal((await call("session/sso", "POST", {}, jwt)).status, 401, name);
  for (const email of ["naman@evil.test", "naman@eto.test.evil.test", "naman@noteto.test"])
    assert.equal((await call("session/sso", "POST", {}, await token(email))).status, 403, email);
});

test("SSO: a stolen session cannot add a first passkey, and a half-set configuration fails closed", async (t) => {
  const { env, token, call } = await access(t);
  const jwt = await token("naman@eto.test");
  const cookie = (await call("session/sso", "POST", {}, jwt)).cookie.split(";")[0];
  const needsPasskey = async () => (await call("session", "GET", {}, "", cookie)).body.needs_passkey;
  assert.equal(await needsPasskey(), true, "asked for right after the first sign-in");
  const options = await call("passkeys/options", "POST", {}, "", cookie);
  assert.equal(options.body.proof.kind, "sso");
  const credential = new SoftPasskey("https://wallet.eto.test", "wallet.eto.test").create(options.body.challenge);
  assert.equal((await call("passkeys", "POST", { credential }, "", cookie)).status, 401);
  assert.equal((await call("passkeys", "POST", { credential }, await token("priya@eto.test"), cookie)).status, 403);
  assert.equal((await call("passkeys", "POST", { credential }, jwt, cookie)).status, 201);
  assert.equal(await needsPasskey(), false);

  assert.equal(ssoConfig({}), null);
  for (const drop of Object.keys(env).filter((k) => k.includes("SSO")))
    assert.throws(() => ssoConfig({ ...env, [drop]: "" }), /not set up correctly/, drop);
  assert.throws(() => ssoConfig({ ...env, OIC_CONSOLE_SSO_ISSUER: "http://team.cloudflareaccess.com" }));
});
