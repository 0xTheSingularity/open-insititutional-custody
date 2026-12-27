/**
 * The wallet's front door on Cloudflare: one Durable Object that owns the
 * container, its saved state and its only way out.
 *
 * Wake: the visitor's sign-in opens the state (vault.js), the container gets
 * it, and the wallet starts. Sleep: after IDLE_MINUTES without a request the
 * state is saved and the container stops. Old blocks come from the recorder,
 * which runs every minute whether or not the wallet is awake (blocks.js).
 *
 * Verify: node --test deploy/cloudflare/wallet/*.test.mjs (the parts).
 */
import { DurableObject, WorkerEntrypoint } from "cloudflare:workers";
import { BlockRecord } from "./blocks.js";
import { leave } from "./gate.js";
import { kms } from "./google.js";
import { Vault } from "./vault.js";

const IDLE_MINUTES = 30;
const RETRY_SECONDS = 5;
const CONSOLE_PORT = 8174, APPROVER_PORT = 8188;
const SIGN_IN = "sign-in";
const WALLET = "/opt/oic/deploy/cloudflare/wallet/wallet.sh";

const page = (title, text) => `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<meta http-equiv="refresh" content="${RETRY_SECONDS}"><title>${title}</title>
<style>body{margin:0;min-height:100vh;display:grid;place-content:center;padding:24px;background:#111615;color:#f4f8f7;font:16px/1.5 system-ui,sans-serif}p{color:#aab4b2;max-width:44ch}</style>
<main role="status"><h1>${title}</h1><p>${text}</p></main></html>`;

function notReady(request, title, text) {
  const headers = { "Cache-Control": "no-store", "Retry-After": String(RETRY_SECONDS) };
  if (request.headers.get("Sec-Fetch-Mode") !== "navigate") return Response.json({ message: `${title}. ${text}` }, { status: 503, headers });
  return new Response(page(title, text), { status: 503, headers: { ...headers, "Content-Type": "text/html; charset=utf-8" } });
}

export class Wallet extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.settings = JSON.parse(env.WALLET_ENV);
    // The console checks every sign-in against Access's public keys.
    this.routes = { ...JSON.parse(env.ROUTES), [SIGN_IN]: { url: this.settings.OIC_CONSOLE_SSO_ISSUER, readOnly: true } };
    this.vault = new Vault({ storage: ctx.storage, bucket: env.STATE, kms: kms({ provider: env.GCP_PROVIDER, name: env.KMS_KEY }) });
    this.blocks = new BlockRecord(ctx.storage.sql, (method, params) => this.#node(method, params));
    this.waking = null;
    // A new object over a running container (a deploy, a moved host) has no
    // data key, so it could not save: start again from the saved state.
    if (ctx.container.running) ctx.blockConcurrencyWhile(() => ctx.container.destroy());
  }

  async fetch(request) {
    const signIn = request.headers.get("Cf-Access-Jwt-Assertion");
    if (!signIn) return new Response("Sign in first.", { status: 403 });
    await this.ctx.storage.put("seen", Date.now());
    if (!this.ctx.container.running) {
      this.waking ??= this.#wake(signIn).catch((error) => {
        console.error(`wallet: did not wake: ${error.message}`);
        this.failed = true;
        return this.ctx.container.running ? this.ctx.container.destroy() : undefined;
      }).finally(() => { this.waking = null; });
    }
    if (!this.waking) {
      const url = new URL(request.url);
      const port = url.hostname === this.env.APPROVER_HOST ? APPROVER_PORT : CONSOLE_PORT;
      url.protocol = "http:";
      const inner = new Request(url, request);
      inner.headers.set("X-Forwarded-Proto", "https");
      let reply;
      try {
        reply = await this.ctx.container.getTcpPort(port).fetch(inner);
      } catch (error) {
        console.error(`wallet: no answer yet: ${error.message}`);
      }
      if (reply) {
        // What a person was told must survive a crash: what they did, and a new
        // wallet's address, whose keys would be gone with the container.
        if (this.unsaved || (request.method !== "GET" && request.method !== "HEAD")) await this.#save();
        this.failed = false;
        return reply;
      }
    }
    return this.failed
      ? notReady(request, "The wallet did not start", "Trying again. If this stays, ask whoever runs the wallet.")
      : this.unsaved
        ? notReady(request, "Creating the wallet", "Making its keys takes about 10 minutes and happens once. Leave this page open.")
        : notReady(request, "Waking the wallet", "It switches off when nobody uses it. This page opens it as soon as it is ready.");
  }

  async #wake(signIn) {
    const { container } = this.ctx;
    const state = await this.vault.open(signIn);
    this.unsaved = !state;
    container.start({ image: container.images.wallet, instance: this.env.INSTANCE, enableInternet: false });
    container.monitor().catch((error) => console.error(`wallet: the container stopped: ${error.message}`));
    const names = Object.keys(this.routes).filter((name) => name !== SIGN_IN);
    for (const name of names) await container.interceptOutboundHttp(`${name}.gate`, this.ctx.exports.WayOut({ props: { name } }));
    await container.interceptOutboundHttps(new URL(this.routes[SIGN_IN].url).hostname, this.ctx.exports.WayOut({ props: { name: SIGN_IN } }));
    if (state) await this.#run(["unpack"], new Blob([state]).stream());
    const env = { ...this.settings, OIC_GATE_HOSTS: names.map((name) => `${name}.gate`).join(" ") };
    if (this.env.OIC_APPROVAL_PASSPHRASE) env.OIC_APPROVAL_PASSPHRASE = this.env.OIC_APPROVAL_PASSPHRASE;
    const wallet = await container.exec([WALLET, "run"], { env, stderr: "combined" });
    this.ctx.waitUntil(this.#watch(wallet));
    await this.ctx.storage.setAlarm(Date.now() + 60_000);
  }

  /** Keeps the wallet's last output for the log, and stops the container with it. */
  async #watch(wallet) {
    let tail = "";
    const reading = (async () => { for await (const chunk of wallet.stdout.pipeThrough(new TextDecoderStream())) tail = (tail + chunk).slice(-2000); })();
    reading.catch((error) => console.error(`wallet: lost its output: ${error.message}`));
    // Not the end of the output: helpers it leaves behind hold that open.
    const code = await wallet.exitCode;
    console.error(`wallet: stopped with ${code}: ${tail}`);
    this.failed = true;
    if (this.ctx.container.running) await this.ctx.container.destroy();
  }

  async #run(args, stdin) {
    const process = await this.ctx.container.exec([WALLET, ...args], stdin ? { stdin } : {});
    const { exitCode, stdout, stderr } = await process.output();
    if (exitCode !== 0) throw new Error(`wallet.sh ${args[0]} gave ${exitCode}: ${new TextDecoder().decode(stderr).slice(-300)}`);
    return new Uint8Array(stdout);
  }

  async #save() {
    await this.vault.save(() => this.#run(["pack"]));
    this.unsaved = false;
  }

  /** One request out of the container; called by WayOut. */
  leave(name, request) {
    return leave(request, { route: this.routes[name], save: () => this.#save(), blocks: this.blocks });
  }

  async #node(method, params) {
    const route = Object.values(this.routes).find((r) => r.recorded);
    const reply = await fetch(route.url, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }), signal: AbortSignal.timeout(10_000) });
    if (!reply.ok) throw new Error(`the node answered ${reply.status}`);
    const body = await reply.json();
    if (body.error) throw new Error(`the node refused ${method}: ${body.error.message}`);
    return body.result;
  }

  /** Every minute, from the Worker's cron. */
  record() {
    return this.blocks.record();
  }

  /** Every minute while awake: save, and sleep once nobody needs the wallet. */
  async alarm() {
    if (!this.ctx.container.running) return;
    try {
      await this.#save();
      const seen = (await this.ctx.storage.get("seen")) ?? 0;
      if (Date.now() - seen > IDLE_MINUTES * 60_000) return void (await this.ctx.container.destroy());
    } catch (error) {
      console.error(`wallet: the minute save failed: ${error.message}`);
    }
    await this.ctx.storage.setAlarm(Date.now() + 60_000);
  }
}

/** Receives what the container sends out, and hands it to the one wallet. */
export class WayOut extends WorkerEntrypoint {
  fetch(request) {
    return this.env.WALLET.getByName("wallet").leave(this.ctx.props.name, request);
  }
}

export default {
  fetch: (request, env) => env.WALLET.getByName("wallet").fetch(request),
  scheduled: (_event, env) => env.WALLET.getByName("wallet").record(),
};
