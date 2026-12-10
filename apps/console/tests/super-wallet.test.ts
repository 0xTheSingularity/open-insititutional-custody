// Super wallet helpers (`src/lib/super-wallet.ts`): the authorization gate,
// root ids, tab paths, session step parsing, countdowns from `ready_at`
// and the `user.*` delay events. Run with `npm test` from `apps/console`.
import assert from "node:assert/strict";
import { test } from "node:test";
import { capabilitiesFor, roles } from "../src/lib/auth";
import { PENDING_GRACE_MS, assertionMatches, factorKnown, settleApproval, settleRegistration, settleRotation, type DeviceSession, type LocalWallet } from "../src/components/super-wallet/device";
import { page, relay } from "../src/components/super-wallet/session-relay";
import {
  canManageSuperWallet,
  canReplaceApprovalPasskey,
  cosigners,
  formatCountdown,
  formatDelay,
  isRootId,
  parseSteps,
  readView,
  runningDelays,
  secondsUntil,
  unavailable,
  viewDelays,
  walletTab,
  WalletRequestError,
} from "../src/lib/super-wallet";
import type { LifecycleEvent } from "../src/lib/operations-model";

const ROOT = "ab".repeat(32);

test("super wallet management needs superwallet.manage, which only security_admin holds", () => {
  for (const role of roles)
    assert.equal(canManageSuperWallet({ capabilities: capabilitiesFor([role]) }), role === "security_admin", role);
  assert.equal(canManageSuperWallet(null), false);
  assert.equal(canManageSuperWallet(undefined), false);
});

test("a saved rotation settles by user point: promoted, kept while held, or dropped", () => {
  const old = { kind: "passkey" as const, credentialId: "old" };
  const next = { kind: "passkey" as const, credentialId: "new" };
  const local: LocalWallet = { root: ROOT, factor: old, approvalCredentialId: "old", address: null, pendingFactor: next, pendingPoint: "0xnew" };
  // The validators rotated (the reply may have been lost): the new factor is current.
  const applied = settleRotation(local, { user_point: "0xnew", pending_rotation: null });
  assert.deepEqual([applied.factor, applied.pendingFactor, applied.pendingPoint], [next, null, null]);
  // Held for the delay: unchanged, the very same object.
  assert.equal(settleRotation(local, { user_point: "0xold", pending_rotation: { new_user_point: "0xnew" } }), local);
  // Refused, cancelled, or another rotation held: the saved factor is dropped, the old one stays.
  for (const pending of [null, { new_user_point: "0xother" }]) {
    const dropped = settleRotation(local, { user_point: "0xold", pending_rotation: pending });
    assert.deepEqual([dropped.factor, dropped.pendingFactor], [old, null]);
  }
  const plain: LocalWallet = { root: ROOT, factor: old, approvalCredentialId: "old", address: null };
  assert.equal(settleRotation(plain, { user_point: "0xnew", pending_rotation: null }), plain);
  // Saved moments ago: a read that raced the request (old point, nothing
  // held) keeps it; once the grace period passed, the same view drops it.
  const saved = 1_000_000;
  const inFlight: LocalWallet = { ...local, pendingAt: saved };
  const stale = { user_point: "0xold", pending_rotation: null };
  assert.equal(settleRotation(inFlight, stale, saved + 5_000), inFlight);
  assert.equal(settleRotation(inFlight, stale, saved + PENDING_GRACE_MS - 1), inFlight);
  const expired = settleRotation(inFlight, stale, saved + PENDING_GRACE_MS);
  assert.deepEqual([expired.factor, expired.pendingFactor, expired.pendingAt], [old, null, null]);
  // Applied while in flight: promoted at once, grace or not.
  assert.deepEqual(settleRotation(inFlight, { user_point: "0xnew", pending_rotation: null }, saved + 1).factor, next);
});

test("a pending approval passkey settles against the registered key", () => {
  const local: LocalWallet = {
    root: ROOT,
    factor: { kind: "passkey", credentialId: "share" },
    approvalCredentialId: "old",
    approvalPublicKeySec1: "0x04aa",
    address: null,
    pendingApproval: { credentialId: "new", publicKeySec1: "0x04BB" },
  };
  // Registered upstream though the reply was lost: the new passkey approves.
  const promoted = settleApproval(local, "0x04bb");
  assert.deepEqual([promoted.approvalCredentialId, promoted.approvalPublicKeySec1, promoted.pendingApproval], ["new", "0x04BB", null]);
  // Refused or never arrived: the old passkey stays and the step can be repeated.
  for (const registered of ["0x04aa", null]) {
    const dropped = settleApproval(local, registered);
    assert.deepEqual([dropped.approvalCredentialId, dropped.pendingApproval], ["old", null]);
  }
  const plain: LocalWallet = { ...local, pendingApproval: null };
  assert.equal(settleApproval(plain, "0x04bb"), plain);
  // Saved moments ago: a read that raced the request (old key) keeps it;
  // after the grace period the same read drops it; a match still promotes.
  const saved = 1_000_000;
  const inFlight: LocalWallet = { ...local, pendingApproval: { ...local.pendingApproval!, at: saved } };
  assert.equal(settleApproval(inFlight, "0x04aa", saved + 5_000), inFlight);
  assert.equal(settleApproval(inFlight, "0x04aa", saved + PENDING_GRACE_MS).pendingApproval, null);
  assert.equal(settleApproval(inFlight, "0x04bb", saved + 1).approvalCredentialId, "new");
});

test("a saved enrollment is kept until the root is enrolled, so a lost reply is resent", () => {
  const body = { network_key_id: "k", registration: { root_id: ROOT } };
  const local: LocalWallet = { root: ROOT, pendingRegistration: body, factor: { kind: "passkey", credentialId: "p" }, approvalCredentialId: "p", address: null };
  // Not enrolled yet (the POST failed or its reply was lost before it landed): kept as is.
  assert.equal(settleRegistration(local, false), local);
  // Enrolled: the body is dropped, everything else stays.
  const settled = settleRegistration(local, true);
  assert.deepEqual(settled, { ...local, pendingRegistration: null });
  const plain: LocalWallet = { ...local, pendingRegistration: null };
  assert.equal(settleRegistration(plain, true), plain);
});

test("a release reply whose POST failed is resent as computed, never released twice", async () => {
  const posts: { path: string; body: unknown }[] = [];
  let fail = true;
  const realFetch = globalThis.fetch;
  globalThis.fetch = (async (url: string, init: RequestInit) => {
    posts.push({ path: url, body: JSON.parse(String(init.body)) });
    if (fail) throw new TypeError("network down");
    return new Response("{}", { status: 200, headers: { "Content-Type": "application/json" } });
  }) as typeof fetch;
  let releases = 0;
  let freed = 0;
  const session = {
    open: () => "{}",
    release: () => JSON.stringify({ released: { n: ++releases } }),
    abort: () => '"aborted"',
    free: () => void freed++,
  } as DeviceSession;
  try {
    page.root = ROOT;
    page.owner.set("s1", session);
    const step = { session_id: "s1", kind: "release", raw: { session_id: "s1", step: { release: {} } } } as const;
    // Another page's session: its release is not this page's to answer.
    const foreign = { session_id: "s2", kind: "release", raw: { session_id: "s2" } } as const;
    assert.match((await relay(ROOT, [step, foreign])) ?? "", /did not acknowledge/);
    assert.equal(releases, 1);
    fail = false;
    assert.equal(await relay(ROOT, [step, foreign]), null);
    // The same reply both times, from one release; nothing sent for s2.
    assert.equal(releases, 1);
    assert.deepEqual(posts.map((p) => p.body), [{ released: { n: 1 } }, { released: { n: 1 } }]);
    assert.ok(posts.every((p) => p.path.endsWith("/sessions/s1")));
    assert.equal(page.owner.size, 0);
    assert.equal(page.replies.size, 0);
    assert.equal(freed, 1);
    assert.equal(page.results[0]?.outcome, "Signed");
  } finally {
    globalThis.fetch = realFetch;
  }
});

test("an approval whose reply was lost is resent from the cache without opening the session again", async () => {
  const bodies: unknown[] = [];
  let fail = true;
  const realFetch = globalThis.fetch;
  globalThis.fetch = (async (_url: string, init: RequestInit) => {
    bodies.push(JSON.parse(String(init.body)));
    if (fail) throw new TypeError("network down");
    return new Response("{}", { status: 200, headers: { "Content-Type": "application/json" } });
  }) as typeof fetch;
  let opens = 0;
  const session = { open: () => String(++opens), release: () => "{}", abort: () => '"aborted"', free: () => {} } as DeviceSession;
  try {
    page.root = ROOT;
    page.owner.set("o1", session);
    page.replies.set("o1", { kind: "open", reply: { opened: { n: 1 } } });
    const step = { session_id: "o1", kind: "open", raw: { session_id: "o1" } } as const;
    // An open step nobody approved on this page is left for the user.
    const other = { session_id: "o2", kind: "open", raw: { session_id: "o2" } } as const;
    assert.match((await relay(ROOT, [step, other])) ?? "", /did not acknowledge/);
    fail = false;
    assert.equal(await relay(ROOT, [step, other]), null);
    assert.deepEqual(bodies, [{ opened: { n: 1 } }, { opened: { n: 1 } }]);
    assert.equal(opens, 0);
    // Delivered: the reply is dropped but the session stays for its release.
    assert.equal(page.replies.has("o1"), false);
    assert.equal(page.owner.get("o1"), session);
  } finally {
    globalThis.fetch = realFetch;
    page.owner.clear();
  }
});

test("an approval assertion is matched to the registered passkey before it is sent", async () => {
  const pair = () => crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const hex = (b: ArrayBuffer) => `0x${Buffer.from(b).toString("hex")}`;
  // WebAuthn returns DER; WebCrypto signs raw r || s. Encode like an authenticator.
  const der = (raw: Uint8Array) => {
    const int = (n: Uint8Array) => {
      let i = 0;
      while (i < n.length - 1 && n[i] === 0) i++;
      const v = n.slice(i);
      return v[0] & 0x80 ? Uint8Array.from([0, ...v]) : v;
    };
    const r = int(raw.slice(0, 32));
    const s = int(raw.slice(32));
    return Uint8Array.from([0x30, r.length + s.length + 4, 0x02, r.length, ...r, 0x02, s.length, ...s]);
  };
  const assertionBy = async (key: CryptoKey) => {
    const authenticatorData = crypto.getRandomValues(new Uint8Array(37));
    const clientDataJSON = new TextEncoder().encode('{"type":"webauthn.get"}');
    const hash = new Uint8Array(await crypto.subtle.digest("SHA-256", clientDataJSON));
    const raw = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, Uint8Array.from([...authenticatorData, ...hash])));
    return { authenticatorData, clientDataJSON, signature: der(raw) };
  };
  const [approval, share] = [await pair(), await pair()];
  const registered = hex(await crypto.subtle.exportKey("raw", approval.publicKey));
  assert.equal(await assertionMatches(registered, await assertionBy(approval.privateKey)), true);
  // The share passkey (any other passkey) does not match: refused before sending.
  assert.equal(await assertionMatches(registered, await assertionBy(share.privateKey)), false);
  // A tampered client data no longer matches either.
  const tampered = await assertionBy(approval.privateKey);
  tampered.clientDataJSON = new TextEncoder().encode('{"type":"webauthn.create"}');
  assert.equal(await assertionMatches(registered, tampered), false);
  // A compressed key cannot be checked here: unknown, not a refusal.
  assert.equal(await assertionMatches(`0x02${registered.slice(4, 68)}`, await assertionBy(approval.privateKey)), null);
});

test("a wallet opened for recovery does not know its current factor", () => {
  const base = { root: ROOT, approvalCredentialId: null, address: null };
  assert.equal(factorKnown({ ...base, factor: { kind: "passkey", credentialId: "" } }), false);
  assert.equal(factorKnown({ ...base, factor: { kind: "passkey", credentialId: "p" } }), true);
  assert.equal(factorKnown({ ...base, factor: { kind: "wallet", wallet: "w" } }), true);
});

test("a cached reply is dropped once its session leaves the list", async () => {
  let freed = 0;
  const session = { release: () => "{}", abort: () => '"aborted"', open: () => "{}", free: () => void freed++ } as DeviceSession;
  page.root = ROOT;
  page.owner.set("gone", session);
  page.replies.set("gone", { kind: "release", reply: { released: {} } });
  assert.equal(await relay(ROOT, []), null);
  assert.deepEqual([page.owner.size, page.replies.size, freed], [0, 0, 1]);
  // An accepted open whose session is briefly unlisted keeps its owner for the release.
  page.owner.set("opened", session);
  page.replies.set("opened", { kind: "open", reply: { opened: {} } });
  assert.equal(await relay(ROOT, []), null);
  assert.deepEqual([page.owner.get("opened"), page.replies.size, freed], [session, 0, 1]);
  page.owner.clear();
});

test("the approval passkey is replaceable only after the share changed", () => {
  const user = (passkey_user_point: string | null | undefined, registered = true) =>
    ({
      passkey: registered ? { public_key_sec1: "0x02", rp_id: "localhost", allowed_origins: [] } : null,
      passkey_user_point,
      view: { user_point: "0xnow" },
    }) as unknown as Parameters<typeof canReplaceApprovalPasskey>[0];
  assert.equal(canReplaceApprovalPasskey(user("0xbefore")), true);
  assert.equal(canReplaceApprovalPasskey(user("0xnow")), false);
  assert.equal(canReplaceApprovalPasskey(user(undefined)), false, "unknown registration point: the API refuses too");
  assert.equal(canReplaceApprovalPasskey(user("0xbefore", false)), false, "nothing registered: register instead");
});

test("root ids are exactly 64 lowercase hex characters", () => {
  assert.equal(isRootId(ROOT), true);
  for (const bad of ["AB".repeat(32), "ab".repeat(31), `${ROOT}0`, `0x${ROOT.slice(2)}`, "g".repeat(64), "", 42, null])
    assert.equal(isRootId(bad), false, String(bad));
});

test("wallet tabs: /wallet is Enroll, known tabs only, no trailing or nested segments", () => {
  assert.equal(walletTab("/wallet"), "");
  for (const tab of ["approve", "rotate", "backup", "escrow", "agent"]) assert.equal(walletTab(`/wallet/${tab}`), tab);
  for (const bad of ["/wallet/", "/wallet/enroll", "/wallet/approve/x", "/wallets", "/overview"])
    assert.equal(walletTab(bad), null, bad);
});

test("countdowns come from ready_at and never go negative", () => {
  const now = 1_800_000_000_000;
  assert.equal(secondsUntil(1_800_000_000 + 90, now), 90);
  assert.equal(secondsUntil(1_800_000_000 + 90, now + 500), 90, "a partial second still counts");
  assert.equal(secondsUntil(1_800_000_000 - 5, now), 0);
  assert.equal(formatCountdown(0), "0s");
  assert.equal(formatCountdown(12), "12s");
  assert.equal(formatCountdown(245), "4m 05s");
  assert.equal(formatCountdown(86_399), "23h 59m");
  assert.equal(formatCountdown(7 * 86_400 - 1), "6d 23h");
  assert.equal(formatCountdown(-3), "0s");
  assert.equal(formatDelay(86_400), "24 hours");
  assert.equal(formatDelay(2 * 86_400), "2 days");
  assert.equal(formatDelay(7 * 86_400), "7 days");
  assert.equal(formatDelay(36 * 3600), "36 hours");
  assert.equal(cosigners(["val-1", "val-3"], 2, 3), "val-1, val-3 (2 of 3)");
});

test("session steps: open, release and abort parse; anything else is refused", () => {
  const open = { session_id: "s1", step: { open: { envelope: {}, materials: {}, now: 1, statement: "aa" } } };
  const release = { session_id: "s2", step: { release: { messages: [], release_receipt: {}, now: 2 } } };
  const abort = { session_id: "s3", step: "abort" };
  const steps = parseSteps([open, release, abort]);
  assert.deepEqual(steps.map((s) => [s.session_id, s.kind]), [["s1", "open"], ["s2", "release"], ["s3", "abort"]]);
  assert.equal(steps[0].raw, open, "the raw step is passed to the device unchanged");
  for (const bad of [
    {},
    [{ session_id: "s", step: "open" }],
    [{ session_id: "s", step: { open: { envelope: {}, materials: {} } } }],
    [{ session_id: "s", step: { open: {}, release: {} } }],
    [{ step: "abort" }],
    [abort, abort],
    [{ session_id: "s", step: { release: { now: 2 ** 60 } } }],
  ])
    assert.throws(() => parseSteps(bad), /unreadable/, JSON.stringify(bad));
});

const view = {
  root_id: ROOT,
  network_key_id: "solana-frost",
  key_epoch: 1,
  committee: ["val-1", "val-2", "val-3"],
  threshold: 2,
  network_public_package: "0x00",
  user_point: "0x01",
  address_key: "0x02",
  addend_commitment: "0x",
  network_delegated: false,
  escrow: { holder: "Recovery desk", delay_seconds: 86_400, escrow_point: "0x03", next_attempt: 2, pending: { attempt: 1, ready_at: 500 } },
  backup: null,
  agent: null,
  pending_rotation: { new_user_point: "0x04", ready_at: 700 },
  key_holders: [],
};

test("a view validates and exposes its pending delays", () => {
  const read = readView(view);
  assert.deepEqual(viewDelays(read), {
    rotation: { attempt: null, ready_at: 700, sequence: 0 },
    backup: null,
    escrow: { attempt: 1, ready_at: 500, sequence: 0 },
  });
  assert.throws(() => readView({ ...view, root_id: ROOT.toUpperCase() }));
  assert.throws(() => readView({ ...view, escrow: { ...view.escrow, pending: { attempt: 1 } } }));
  assert.throws(() => readView({ ...view, key_epoch: 2 ** 60 }));
});

const event = (sequence: number, kind: string, fields: Record<string, unknown>): LifecycleEvent => ({
  sequence,
  event_id: `e${sequence}`,
  at: sequence,
  kind,
  fields,
  signing_key_id: "k",
});

test("delay events: requested starts a delay, cancelled or completed for the same attempt ends it", () => {
  const other = "cd".repeat(32);
  const events = [
    event(5, "user.backup_recovery_cancelled", { root_id: ROOT, attempt: 1, ready_at: 100 }),
    event(1, "user.backup_recovery_requested", { root_id: ROOT, attempt: 1, ready_at: 100 }),
    event(6, "user.backup_recovery_requested", { root_id: ROOT, attempt: 2, ready_at: 200 }),
    event(7, "user.escrow_recovery_requested", { root_id: other, attempt: 1, ready_at: 300 }),
    event(8, "user.rotation_pending", { root_id: ROOT, attempt: null, ready_at: 400 }),
    event(9, "user.escrow_recovery_requested", { root_id: ROOT, attempt: 1, ready_at: 500 }),
    event(10, "user.escrow_recovery_completed", { root_id: ROOT, attempt: 1, ready_at: 500 }),
    event(11, "operation_state_changed", { root_id: ROOT }),
  ];
  assert.deepEqual(runningDelays(events, ROOT), {
    rotation: { attempt: null, ready_at: 400, sequence: 8 },
    backup: { attempt: 2, ready_at: 200, sequence: 6 },
    escrow: null,
  });
  assert.deepEqual(runningDelays(events, other).escrow, { attempt: 1, ready_at: 300, sequence: 7 });
  assert.throws(() => runningDelays([event(1, "user.rotation_pending", { root_id: ROOT, ready_at: "soon" })], ROOT));
});

test("request errors map to the screen states", () => {
  const e = (status: number | null, code: string | null = null) => new WalletRequestError("x", status, code, false);
  assert.equal(unavailable(e(403)), "forbidden");
  assert.equal(unavailable(e(503)), "disconnected");
  assert.equal(unavailable(e(502)), "disconnected");
  assert.equal(unavailable(e(null)), "disconnected");
  assert.equal(unavailable(e(400, "UNSUPPORTED_CAPABILITY")), "no-desk");
  assert.equal(unavailable(e(404)), "not-found");
  assert.equal(unavailable(new Error("x")), "other");
});
