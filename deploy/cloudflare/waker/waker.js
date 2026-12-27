/**
 * Wakes the wallet server. It runs on the wallet's two host names, behind
 * Cloudflare Access: it passes every request through the tunnel and, when the
 * server is off, starts it and shows a page that reloads itself.
 *
 * Settings (wrangler.jsonc): GCP_INSTANCE, "projects/P/zones/Z/instances/I".
 * Secret: GCP_KEY, the JSON key of the oic-waker service account, which can
 * only see and start that server (deploy/gcp/main.tf).
 *
 * Verify: node --test deploy/cloudflare/waker/waker.test.mjs
 */
const RETRY_SECONDS = 10;
/** The tunnel has no server behind it, or the wallet is still starting. */
const ASLEEP = [502, 530];

const base64url = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const encode = (value) => base64url(new TextEncoder().encode(JSON.stringify(value)));

async function googleToken(key) {
  const now = Math.floor(Date.now() / 1000);
  const claims = { iss: key.client_email, scope: "https://www.googleapis.com/auth/compute", aud: key.token_uri, iat: now, exp: now + 600 };
  const unsigned = `${encode({ alg: "RS256", typ: "JWT" })}.${encode(claims)}`;
  const der = Uint8Array.from(atob(key.private_key.replace(/-----[^-]+-----|\s/g, "")), (c) => c.charCodeAt(0));
  const rsa = await crypto.subtle.importKey("pkcs8", der, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["sign"]);
  const signature = await crypto.subtle.sign("RSASSA-PKCS1-v1_5", rsa, new TextEncoder().encode(unsigned));
  const body = new URLSearchParams({ grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer", assertion: `${unsigned}.${base64url(signature)}` });
  const reply = await fetch(key.token_uri, { method: "POST", body });
  if (!reply.ok) throw new Error(`Google sign-in answered ${reply.status}`);
  return (await reply.json()).access_token;
}

/** Starts the server if it is off. Throws when Google refuses. */
async function wake(env) {
  const url = `https://compute.googleapis.com/compute/v1/${env.GCP_INSTANCE}`;
  const headers = { Authorization: `Bearer ${await googleToken(JSON.parse(env.GCP_KEY))}` };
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
    if (!request.headers.get("Cf-Access-Jwt-Assertion")) return new Response("Sign in first.", { status: 403 });
    const reply = await fetch(request);
    if (!ASLEEP.includes(reply.status)) return reply;
    let title = "Waking the wallet";
    let text = "It switches off when nobody uses it. This page opens it as soon as it is ready.";
    try {
      await wake(env);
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
