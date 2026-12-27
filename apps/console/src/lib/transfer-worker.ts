/**
 * Follows transfers in the background: sends each one once its approvals are
 * in, and tells people by Slack and email what needs them or what happened.
 *
 * How it works: every {@link TICK_SECONDS} it reads the transfers the custody
 * service holds. For an approved bounded transfer it calls the same submit
 * route as the Submit button. The custody service checks approvals, policy
 * and funds again and never signs one transfer twice, so a repeat is safe. A
 * definite refusal is reported once and not retried; a person decides. Alerts
 * name the refusal in words written here: the service's own error text can
 * carry private connection details.
 *
 * How to use: `src/instrumentation.ts` starts it with the console. Sending
 * needs no settings. Alerts go out where these are set:
 *   OIC_NOTIFY_SLACK_WEBHOOK   https://hooks.slack.com/... (a secret)
 *   OIC_NOTIFY_EMAIL_ACCOUNT, OIC_NOTIFY_EMAIL_TOKEN, OIC_NOTIFY_EMAIL_FROM
 *                              Cloudflare Email Sending; addresses come from
 *                              usernames and OIC_CONSOLE_SSO_DOMAIN
 *
 * Verify: `npm test -- --test-name-pattern "transfer worker"`.
 */
import type { DatabaseSync } from "node:sqlite";
import { audit } from "./auth";
import { custodyConfig, readCustody } from "./custody-server";
import {
  awaitingDispatch,
  cancelledUnsigned,
  liveApprovals,
  payableUntil,
  readIntentIds,
  readIntentRecord,
  readOperation,
  requiredApprovals,
  type CustodyIntentRecord,
} from "./custody-model";
import { relyingParty } from "./passkeys";
import type { Role } from "./roles";
import { ssoConfig } from "./sso";
import { getRecord, openStore, putRecord } from "./store";

type Env = Readonly<Record<string, string | undefined>>;
type Stage = "waiting" | "refused" | "sent" | "unclear" | "final" | "failed" | "expired" | "cancelled";
type Channel = "slack" | "email";
/** What the worker remembers about one transfer; `code` is the last submit error, or "". */
type Watch = { stage: Stage; code: string; pending: Channel[]; tries: number };

const TICK_SECONDS = 5;
const TIMEOUT_MS = 30_000;
/** Alert attempts per stage, about five minutes, before giving up. */
const MAX_TRIES = 60;
const KIND = "transfer-watch";
/** Stages nothing follows, so the transfer is not read again. */
const ended: Stage[] = ["final", "failed", "expired", "cancelled"];
/** Submit errors that trying again cannot fix, and what a person reads. */
const refusals: Record<string, string> = {
  POLICY_DENIED: "the wallet's rules do not allow it",
  STALE_POLICY: "the wallet's rules changed after it was approved",
  BUDGET_EXCEEDED: "it goes over a spending limit",
  FROZEN: "the wallet is frozen",
  INVALID_REQUEST: "the wallet says it is not valid",
  INVALID_SIGNATURE: "an approval did not check out",
};
const now = () => Math.floor(Date.now() / 1000);

/** Exact decimal amount; never rounded. */
function amountText(record: CustodyIntentRecord): string {
  const { asset } = record.built.package;
  const digits = record.intent.operation.asset_transfer.amount_base_units.padStart(asset.decimals + 1, "0");
  const cut = digits.length - asset.decimals;
  const fraction = digits.slice(cut).replace(/0+$/, "");
  return `${digits.slice(0, cut)}${fraction && `.${fraction}`} ${asset.symbol}`;
}

function message(record: CustodyIntentRecord, watch: Watch, env: Env): { subject: string; text: string } {
  const what = `${amountText(record)} to ${record.built.package.destination.display_name}`;
  const subject = {
    waiting: `Approve ${what}`,
    refused: `Not sent: ${what}`,
    sent: `Sending ${what}`,
    unclear: `Check now: ${what}`,
    final: `Sent ${what}`,
    failed: `Failed: ${what}`,
    expired: `Expired: ${what}`,
    cancelled: `Cancelled: ${what}`,
  }[watch.stage];
  const detail = {
    waiting: `Needs ${requiredApprovals(record) ?? 0} approval(s). It sends by itself once approved.`,
    refused: `Nothing was sent: ${refusals[watch.code]}. Open it to try again or cancel.`,
    sent: "It is on its way. Waiting for the network to make it final.",
    unclear: "The wallet cannot tell yet whether this was paid. Do not send another payment.",
    final: "The network finalized it.",
    failed: "The payment did not go through. Check it before sending another.",
    expired: "Nobody finished approving it in time. Nothing was sent.",
    cancelled: "It was cancelled before anything was signed.",
  }[watch.stage];
  const link = `${relyingParty(env).origin}/transfers/${encodeURIComponent(record.intent.intent_id)}`;
  return { subject, text: `${detail}\nReference: ${record.intent.external_reference}\n${link}` };
}

/** Company addresses of the active people this stage concerns: Approvers
 * while it waits, then whoever proposed it. Every console transfer carries
 * the same custody credential, so the audit log says who proposed it. */
function recipients(db: DatabaseSync, record: CustodyIntentRecord, stage: Stage, domain: string): string[] {
  const proposer = (
    db.prepare("SELECT actor FROM console_audit WHERE action = 'custody.intent_propose' AND subject = ?").get(record.intent.intent_id) as
      | { actor: string }
      | undefined
  )?.actor;
  const people = db.prepare("SELECT username, roles, vaults FROM users WHERE status = 'active'").all() as {
    username: string;
    roles: string;
    vaults: string;
  }[];
  return people
    .filter((p) => {
      if (stage !== "waiting") return p.username === proposer;
      const vaults = JSON.parse(p.vaults) as string[];
      return (
        (JSON.parse(p.roles) as Role[]).includes("business_approver") &&
        p.username !== proposer &&
        (vaults.includes("*") || vaults.includes(record.intent.vault_id))
      );
    })
    .map((p) => `${p.username}@${domain}`);
}

/** Alert channels that are fully configured. */
function channels(env: Env): Channel[] {
  const slack = env.OIC_NOTIFY_SLACK_WEBHOOK?.startsWith("https://hooks.slack.com/");
  const email = env.OIC_NOTIFY_EMAIL_ACCOUNT && env.OIC_NOTIFY_EMAIL_TOKEN && env.OIC_NOTIFY_EMAIL_FROM && ssoConfig(env);
  return [...(slack ? (["slack"] as const) : []), ...(email ? (["email"] as const) : [])];
}

async function deliver(db: DatabaseSync, channel: Channel, record: CustodyIntentRecord, watch: Watch, env: Env, send: typeof fetch) {
  const { subject, text } = message(record, watch, env);
  const post = async (url: string, body: unknown, headers: Record<string, string> = {}) => {
    const response = await send(url, {
      method: "POST",
      headers: { "Content-Type": "application/json", ...headers },
      body: JSON.stringify(body),
      redirect: "error",
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
    await response.body?.cancel();
    if (!response.ok) throw new Error(`${channel} answered ${response.status}`);
  };
  if (channel === "slack") {
    // Slack reads &, < and > as markup; a reference must not become a link or mention.
    const plain = `${subject}\n${text}`.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
    return post(env.OIC_NOTIFY_SLACK_WEBHOOK!, { text: plain });
  }
  const to = recipients(db, record, watch.stage, ssoConfig(env)!.domain);
  if (to.length)
    await post(
      `https://api.cloudflare.com/client/v4/accounts/${encodeURIComponent(env.OIC_NOTIFY_EMAIL_ACCOUNT!)}/email/sending/send`,
      { to, from: env.OIC_NOTIFY_EMAIL_FROM, subject, text },
      { Authorization: `Bearer ${env.OIC_NOTIFY_EMAIL_TOKEN}` },
    );
}

/** Ask the custody service to send an approved transfer. Returns its error code, or "" when it accepted. */
async function submit(origin: string, bearer: string, id: string): Promise<string> {
  const response = await fetch(`${origin}/v1/intents/${encodeURIComponent(id)}/submit`, {
    method: "POST",
    headers: { Accept: "application/json", Authorization: `Bearer ${bearer}` },
    redirect: "manual",
    signal: AbortSignal.timeout(TIMEOUT_MS),
  });
  if (response.ok) {
    await response.body?.cancel();
    return "";
  }
  const { code } = (await response.json().catch(() => ({}))) as { code?: unknown };
  return typeof code === "string" && /^[A-Z_]{1,64}$/.test(code) ? code : "NO_CLEAR_ANSWER";
}

/** One pass over the transfers. `send` delivers alerts and is replaced in tests. */
export async function tick(directory: string, env: Env = process.env, send: typeof fetch = fetch): Promise<void> {
  const config = custodyConfig(env);
  if (!config) return;
  const db = openStore(directory);
  try {
    const active = channels(env);
    for (const id of readIntentIds(await readCustody(config, "/local/v1/intents"))) {
      const saved = getRecord<Watch>(db, KIND, id);
      if (saved && ended.includes(saved.value.stage) && !saved.value.pending.length) continue;
      try {
        await follow(db, config, id, saved, active, env, send);
      } catch (error) {
        // One unreadable transfer must not hold up the others.
        console.error(`transfer worker: ${id}: ${(error as Error).message}`);
      }
    }
  } finally {
    db.close();
  }
}

async function follow(
  db: DatabaseSync,
  config: NonNullable<ReturnType<typeof custodyConfig>>,
  id: string,
  saved: { value: Watch; revision: number } | null,
  active: Channel[],
  env: Env,
  send: typeof fetch,
) {
  const read = async () => readIntentRecord(await readCustody(config, `/v1/intents/${encodeURIComponent(id)}`));
  let record = await read();
  const family = record.built.candidate.operation_family_id;
  const lifecycle = async () => readOperation(await readCustody(config, `/v1/operations/${encodeURIComponent(family)}`)).lifecycle;
  let state = await lifecycle();
  const required = requiredApprovals(record);
  const until = payableUntil(record);
  const open = until === null || until > now();
  let code = saved?.value.code ?? "";
  if (
    !(code in refusals) &&
    open &&
    record.intent.constraints.approval_mode === "bounded_direct_transfer" &&
    // The first send only: a fee bump or a cancellation stays a person's decision.
    !record.superseded?.length &&
    awaitingDispatch(record, state) &&
    required !== null &&
    liveApprovals(record, now()) >= required
  ) {
    const before = code;
    code = await submit(config.origin, config.write, id);
    // A passing error is tried again every few seconds: record it once.
    if (!code || code !== before) audit(db, "transfer-worker", code ? "transfer.auto_submit_failed" : "transfer.auto_submit", id, code);
    record = await read();
    state = await lifecycle();
  }
  const stage: Stage = cancelledUnsigned(record)
    ? "cancelled"
    : state === "FINALIZED_SUCCESS"
      ? "final"
      : ["FINALIZED_FAILURE", "DEFINITIVELY_INVALIDATED", "REJECTED"].includes(state)
        ? "failed"
        : ["ISSUANCE_UNKNOWN", "SUBMISSION_UNKNOWN"].includes(state)
          ? "unclear"
          : record.issuance
            ? "sent"
            : awaitingDispatch(record, state) && !open
              ? "expired"
              : code in refusals
                ? "refused"
                : "waiting";
  let watch: Watch =
    saved?.value.stage === stage
      ? { ...saved.value, code }
      : // Transfers that ended before the worker first saw them are old news.
        { stage, code, pending: !saved && ended.includes(stage) ? [] : active, tries: 0 };
  if (watch.pending.length) {
    const failed: Channel[] = [];
    for (const channel of watch.pending) {
      try {
        await deliver(db, channel, record, watch, env, send);
      } catch (error) {
        console.error(`transfer worker: ${channel} alert for ${id}: ${(error as Error).message}`);
        failed.push(channel);
      }
    }
    watch = { ...watch, tries: watch.tries + 1, pending: watch.tries + 1 >= MAX_TRIES ? [] : failed };
  }
  if (JSON.stringify(watch) !== JSON.stringify(saved?.value)) putRecord(db, KIND, id, watch, saved?.revision ?? 0);
}

/** Run {@link tick} until the process ends, one pass at a time. */
export function startTransferWorker(directory: string): void {
  const loop = async () => {
    try {
      await tick(directory);
    } catch (error) {
      console.error(`transfer worker: ${(error as Error).message}`);
    }
    setTimeout(() => void loop(), TICK_SECONDS * 1000).unref();
  };
  void loop();
}
