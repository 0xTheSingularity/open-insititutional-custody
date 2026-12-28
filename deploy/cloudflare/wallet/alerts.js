/**
 * Alerts, sent from outside the container so that it never holds the Slack
 * address or a mail key. The console's own transfer alerts come through here
 * (`slack`, `email`), and `Incidents` tells people when the wallet or its
 * chain stops, and when that is over.
 *
 * Verify: node --test deploy/cloudflare/wallet/alerts.test.mjs
 */
const SEND_MS = 10_000;

/** Posts `text` to a Slack incoming webhook. Throws unless Slack took it. */
export async function slack(webhook, text, send = fetch) {
  const reply = await send(webhook, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ text }), redirect: "manual", signal: AbortSignal.timeout(SEND_MS) });
  if (!reply.ok) throw new Error(`Slack answered ${reply.status}`);
}

/** Sends the console's email to company addresses only. `binding` is a send_email binding. */
export async function email(binding, { from, domain }, { to, subject, text }) {
  if (!Array.isArray(to) || !to.length || !to.every((a) => typeof a === "string" && /^[^@\s,<>]+@[^@\s,<>]+$/.test(a) && a.toLowerCase().endsWith(`@${domain}`))) throw new Error("an alert goes to company addresses only");
  await binding.send({ from, to, subject: String(subject), text: String(text) });
}

/** One message when a problem has lasted `after` checks, and one when it ends. */
export class Incidents {
  /** `storage` is a Durable Object's storage; `tell(text)` delivers. */
  constructor(storage, tell) {
    this.storage = storage;
    this.tell = tell;
  }

  /** `problem` is what is wrong now, or null. A message that fails is tried again at the next check. */
  async check(name, problem, { after = 1, over }) {
    const key = `incident:${name}`;
    const { count = 0, told = false } = (await this.storage.get(key)) ?? {};
    if (!problem && !count) return;
    const now = problem ? { count: count + 1, told } : { count: 0, told };
    const text = problem ? !told && now.count >= after && problem : told && over;
    let delivered = !text;
    if (text) {
      try {
        await this.tell(text);
        delivered = true;
      } catch (error) {
        console.error(`alerts: ${name}: ${error.message}`);
      }
    }
    if (problem) await this.storage.put(key, { count: now.count, told: told || (Boolean(text) && delivered) });
    else if (delivered) await this.storage.delete(key);
  }
}
