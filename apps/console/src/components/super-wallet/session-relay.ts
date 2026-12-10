/**
 * The user side of signing sessions that outlives the Approve tab: the
 * page's device sessions, the sessions this page opened, their computed
 * release and abort replies, and the relay that answers those steps
 * ({@link relay}, {@link useReleaseRelay}). Not audited; never use with
 * real funds.
 *
 * Verify: `cd apps/console && npm test`
 */
import { useEffect } from "react";
import { parseSteps, walletRequest, type SessionStep } from "@/lib/super-wallet";
import { deviceError, type DeviceSession } from "./device";

export type Result = { session_id: string; outcome: "Signed" | "Refused" | "Aborted"; at: number; note?: string };

// The page's device session for the current signing view (`point`, its
// user point and key epoch): new sessions open in it. `owner` maps each session this page
// answered "open" for to the device session holding its nonces, so its
// release still works after a rotation or recovery replaced `session`.
// Release steps of any other session belong to another page and are left
// unanswered, so a second Approve tab cannot refuse (and end) a session it
// did not open. Every device session is freed once nothing uses it.
// `replies` keeps each computed open, release or abort reply until the
// custody service accepts it: the device opens a session once and
// `release` uses its nonces once, so a POST that fails is retried with the
// same reply. `answering` holds the
// sessions being answered and `results` the outcomes this page saw; both
// live here so the shell's relay ({@link useReleaseRelay}) shares them.
export const page: {
  root: string | null;
  session: DeviceSession | null;
  point: string | null;
  owner: Map<string, DeviceSession>;
  replies: Map<string, { kind: "open" | "release" | "abort"; reply: unknown }>;
  answering: Set<string>;
  results: Result[];
} = {
  root: null,
  session: null,
  point: null,
  owner: new Map(),
  replies: new Map(),
  answering: new Set(),
  results: [],
};
/** Free `session` unless it is current or an opened session still needs it. */
export function retire(session: DeviceSession) {
  if (session !== page.session && ![...page.owner.values()].includes(session)) session.free();
}
export function freeAll() {
  for (const session of new Set([page.session, ...page.owner.values()])) session?.free();
  page.session = null;
  page.point = null;
  page.owner = new Map();
  page.replies = new Map();
  page.results = [];
}
/** Forget session `id`: its cached reply, and its device session once unused. */
function settle(id: string) {
  const owner = page.owner.get(id);
  page.owner.delete(id);
  page.replies.delete(id);
  if (owner) retire(owner);
}
export function record(r: Omit<Result, "at">) {
  page.results = [{ ...r, at: Date.now() }, ...page.results.filter((x) => x.session_id !== r.session_id)].slice(0, 20);
}
export const post = (root: string, id: string, reply: unknown) =>
  walletRequest(`users/${root}/sessions/${encodeURIComponent(id)}`, { method: "POST", body: reply });

/**
 * Answer the steps in `list` (from `GET users/{root}/sessions`) that need
 * no prompt: `abort` steps, `release` steps of sessions this page opened,
 * and `open` steps this page approved whose reply did not arrive (resent
 * as cached). Returns the last error, or null.
 */
export async function relay(root: string, list: SessionStep[]): Promise<string | null> {
  if (page.root !== root) {
    freeAll();
    page.root = root;
  }
  // A cached reply whose session left the list was delivered (only its
  // answer was lost) or the session ended: nothing will ask for it again.
  // After an open reply the session can drop off the list until its
  // release step is published, so its owner (holding the nonces) stays.
  const listed = new Set(list.map((s) => s.session_id));
  for (const [id, cached] of [...page.replies]) {
    if (listed.has(id) || page.answering.has(id)) continue;
    if (cached.kind === "open") page.replies.delete(id);
    else settle(id);
  }
  let error: string | null = null;
  for (const step of list) {
    const id = step.session_id;
    if (page.answering.has(id)) continue;
    if (step.kind === "open") {
      // Approved here, but the reply did not arrive: send the same one.
      const opened = page.replies.get(id);
      if (opened?.kind !== "open") continue;
      page.answering.add(id);
      try {
        await post(root, id, opened.reply);
        page.replies.delete(id);
      } catch (e) {
        error = e instanceof Error ? e.message : String(e);
      } finally {
        page.answering.delete(id);
      }
      continue;
    }
    // Another page opened this session: its release is that page's to answer.
    const owner = page.owner.get(id);
    if (step.kind !== "abort" && !owner) continue;
    page.answering.add(id);
    try {
      const kind = step.kind === "abort" ? "abort" : "release";
      let cached = page.replies.get(id);
      if (cached?.kind !== kind) {
        let reply: unknown;
        if (kind === "abort") reply = owner ? JSON.parse(owner.abort(id)) : "aborted";
        else
          try {
            reply = JSON.parse(owner!.release(JSON.stringify(step.raw)));
          } catch (e) {
            const err = deviceError(e);
            reply = { refused: { error: { code: err.code, detail: err.message } } };
          }
        cached = { kind, reply };
        page.replies.set(id, cached);
      }
      await post(root, id, cached.reply);
      settle(id);
      record({
        session_id: id,
        outcome: kind === "abort" ? "Aborted" : (cached.reply as { released?: unknown }).released ? "Signed" : "Refused",
      });
    } catch (e) {
      error = e instanceof Error ? e.message : deviceError(e).message;
    } finally {
      page.answering.delete(id);
    }
  }
  return error;
}

/**
 * Keep answering the release and abort steps of sessions this page opened
 * for `root` every 2 s while `enabled`, so leaving the Approve tab does not
 * strand an approved transfer. Polls only while such sessions remain.
 */
export function useReleaseRelay(root: string | null, enabled: boolean) {
  useEffect(() => {
    if (!root || !enabled) return;
    const tick = async () => {
      if (page.root !== root || page.owner.size === 0) return;
      try {
        await relay(root, parseSteps(await walletRequest(`users/${root}/sessions`)));
      } catch {
        // Retried on the next tick; the Approve tab shows errors.
      }
    };
    const timer = setInterval(() => void tick(), 2000);
    return () => clearInterval(timer);
  }, [root, enabled]);
}
if (typeof window !== "undefined") window.addEventListener("pagehide", freeAll);

