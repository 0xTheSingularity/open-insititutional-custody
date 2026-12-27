/**
 * The wallet's front door. It is the only way in: it answers on the wallet's
 * two host names, behind Cloudflare Access, and passes each request to the
 * server over private VPC services on the tunnel. When the server is off, it
 * starts it and shows a page that reloads itself.
 *
 * Settings (wrangler.jsonc): CONSOLE and APPROVER, the two VPC services;
 * APPROVER_HOST; GCP_INSTANCE, "projects/P/zones/Z/instances/I"; GCP_PROVIDER,
 * the provider that trusts this Access application (deploy/gcp/main.tf).
 *
 * It holds no key: the visitor's own Access sign-in is exchanged at Google for
 * a short-lived token that can only see and start that server.
 *
 * Verify: node --test deploy/cloudflare/waker/waker.test.mjs
 */
const RETRY_SECONDS = 10;
/** The tunnel has no server behind it, or the wallet is still starting. */
const ASLEEP = [502, 504, 530];

/** The wallet's own answer, or null while it is off or starting. */
async function forward(request, env) {
  const url = new URL(request.url);
  const service = url.hostname === env.APPROVER_HOST ? env.APPROVER : env.CONSOLE;
  url.protocol = "http:"; // inside the tunnel; the Host header stays the public name
  const inner = new Request(url, request);
  inner.headers.set("X-Forwarded-Proto", "https");
  try {
    const reply = await service.fetch(inner);
    return ASLEEP.includes(reply.status) ? null : reply;
  } catch (error) {
    console.error(`waker: the wallet did not answer: ${error.message}`);
    return null;
  }
}

/** Google checks the sign-in's signature, application and email domain. */
async function googleToken(env, signIn) {
  const reply = await fetch("https://sts.googleapis.com/v1/token", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      grantType: "urn:ietf:params:oauth:grant-type:token-exchange",
      audience: `//iam.googleapis.com/${env.GCP_PROVIDER}`,
      scope: "https://www.googleapis.com/auth/cloud-platform",
      requestedTokenType: "urn:ietf:params:oauth:token-type:access_token",
      subjectTokenType: "urn:ietf:params:oauth:token-type:jwt",
      subjectToken: signIn,
    }),
  });
  const body = await reply.json().catch(() => ({}));
  if (!reply.ok) throw new Error(`Google refused the sign-in: ${reply.status} ${body.error_description ?? ""}`);
  return body.access_token;
}

/** Starts the server if it is off. Throws when Google refuses. */
async function wake(env, signIn) {
  const url = `https://compute.googleapis.com/compute/v1/${env.GCP_INSTANCE}`;
  const headers = { Authorization: `Bearer ${await googleToken(env, signIn)}` };
  const seen = await fetch(url, { headers });
  if (!seen.ok) throw new Error(`reading the server answered ${seen.status}`);
  // While it is still stopping, the page's next reload starts it.
  if ((await seen.json()).status !== "TERMINATED") return;
  const started = await fetch(`${url}/start`, { method: "POST", headers });
  if (!started.ok) throw new Error(`starting the server answered ${started.status}`);
}

const page = (title, text) => `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<meta http-equiv="refresh" content="${RETRY_SECONDS}"><title>${title}</title>
<style>body{margin:0;min-height:100vh;display:grid;place-content:center;padding:24px;background:#111615;color:#f4f8f7;font:16px/1.5 system-ui,sans-serif}p{color:#aab4b2;max-width:44ch}</style>
<main role="status"><h1>${title}</h1><p>${text}</p></main></html>`;

export default {
  async fetch(request, env) {
    // Access puts this on every request it lets in. Without Access, stay shut.
    const signIn = request.headers.get("Cf-Access-Jwt-Assertion");
    if (!signIn) return new Response("Sign in first.", { status: 403 });
    const reply = await forward(request, env);
    if (reply) return reply;
    let title = "Waking the wallet";
    let text = "It switches off when nobody uses it. This page opens it as soon as it is ready.";
    try {
      await wake(env, signIn);
    } catch (error) {
      console.error(`waker: ${error.message}`);
      title = "The wallet did not start";
      text = "Trying again. If this stays, ask whoever runs the wallet server.";
    }
    const headers = { "Cache-Control": "no-store", "Retry-After": String(RETRY_SECONDS) };
    if (request.headers.get("Sec-Fetch-Mode") !== "navigate") return Response.json({ message: `${title}. ${text}` }, { status: 503, headers });
    return new Response(page(title, text), { status: 503, headers: { ...headers, "Content-Type": "text/html; charset=utf-8" } });
  },
};
