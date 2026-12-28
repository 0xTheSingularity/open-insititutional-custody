// Browser approver page. Not audited; never use with real funds.
//
// How it works: the console links here with #intent=ID. This page fetches
// the trust roots and the approval package from its own origin, asks the
// wasm module to recompute the card from the package bytes, and shows only
// that card. The person approves with one tap of an enrolled passkey, YubiKey
// or Ledger, which signs a grant for exactly that card. Only an installation
// with no such key enrolled uses the approver key file: it is unlocked in
// wasm memory with the typed passphrase and freed after signing. Nothing is
// written to storage. #person=ID, set by the console, narrows the keys shown;
// it grants nothing.
//
// With #change=ID it shows one Admin change instead: the wasm module rebuilds
// its hash from the full record and an Admin's own key signs that hash.
// #keys=ID,ID (raw key ids, hex) only tells the browser which keys to offer.
//
// Verify: open http://127.0.0.1:8788/#intent=ID from the console's transfer
// page; the card matches oic-approve show for the same intent.
import init, { reviewPackage, passkeyRequest, passkeyGrant, adminRequest, adminSignature, ApproverSession } from "/pkg/oic_approval_web.js";

const $ = (id) => document.getElementById(id);
const NETWORKS = {
  "evm-31337": "Local EVM simulator",
  "solana-devsim": "Local Solana simulator",
  "evm-11155111": "Sepolia testnet",
  "evm-84532": "Base Sepolia testnet",
  "solana-EtWTRABZ": "Solana devnet",
  "solana-48e8a6FH": "Singularity (internal testnet)",
  "bitcoin-signet": "Bitcoin signet",
  "xrpl-testnet": "XRPL testnet",
  "evm-1": "Ethereum mainnet",
  "solana-5eykt4Us": "Solana mainnet",
  "bitcoin-mainnet": "Bitcoin mainnet",
};
let trust = null;
let pkg = null;
let intent = "";
let deadline = 0;
// A payment-level approval stays open for a day; the service rebuilds the
// transaction, so this page only has to fetch the package again.
let bounded = false;
let openUntil = 0;
let renewing = false;
let intentHash = "";
const DAY_SECONDS = 24 * 60 * 60; // BOUNDED_INTENT_SECONDS in services/api
let timer = 0;
// Bumped by every review, so a signature started for one review is
// abandoned if another intent is loaded before it is posted.
let reviewSeq = 0;
let person = "";

const hex = (buffer) => Array.from(new Uint8Array(buffer), (b) => b.toString(16).padStart(2, "0")).join("");
// The custody service writes byte strings with a 0x prefix.
const unhex = (text) => Uint8Array.from(text.replace(/^0x/, "").match(/../g) ?? [], (pair) => parseInt(pair, 16));
const setDisabled = (off) => {
  for (const button of [$("approve"), ...$("key-buttons").children]) button.disabled = off;
};

function status(text, kind = "") {
  $("status").textContent = text;
  $("status").className = kind;
}

async function bytes(path) {
  const r = await fetch(path, { cache: "no-store", credentials: "omit" });
  const body = new Uint8Array(await r.arrayBuffer());
  if (!r.ok) {
    let msg = new TextDecoder().decode(body);
    try { const e = JSON.parse(msg); msg = e.detail ?? e.message ?? msg; } catch {}
    throw new Error(`${path.split("?")[0]} answered ${r.status}: ${msg}`);
  }
  return body;
}

const now = () => Math.floor(Date.now() / 1000);

function row(label, value, mono = false) {
  const dt = document.createElement("dt");
  dt.textContent = label;
  const dd = document.createElement("dd");
  dd.textContent = value;
  if (mono) dd.className = "mono";
  $("card").append(dt, dd);
}

function tick() {
  const left = deadline - now();
  if (left <= 0 && bounded && now() < openUntil) {
    if (!renewing && !$("load").disabled) void renew();
    return;
  }
  if (left <= 0) {
    $("window").textContent = "Evidence expired";
    $("window").className = "badge bad";
    setDisabled(true);
    $("approve-reason").textContent =
      bounded
        ? "This transfer ran out of time: it could be approved for 24 hours. Create a new one in the console if you still need it."
        : "The chain evidence in this package is too old to approve. Create a new transfer in the console and approve it within its window.";
    clearInterval(timer);
    return;
  }
  $("window").textContent = bounded
    ? `Open until ${new Date(openUntil * 1000).toLocaleString([], { weekday: "short", hour: "numeric", minute: "2-digit" })}`
    : `${left}s left to approve`;
  $("window").className = !bounded && left <= 15 ? "badge warn" : "badge";
}

/** Swap in a freshly built package for the same payment, keeping what the
 * person has typed. Anything but the same intent hash starts a new review. */
async function renew() {
  const seq = reviewSeq;
  renewing = true;
  try {
    const fetched = await bytes(`/api/intents/${encodeURIComponent(intent)}/preview`);
    if (seq !== reviewSeq || $("load").disabled) return;
    const card = JSON.parse(reviewPackage(trust, fetched, BigInt(now())));
    if (String(card.intent_hash) !== intentHash) return void review(intent);
    pkg = fetched;
    deadline = evidenceDeadline(JSON.parse(new TextDecoder().decode(fetched)));
  } catch (e) {
    if (seq !== reviewSeq) return;
    clearInterval(timer);
    setDisabled(true);
    $("approve-reason").textContent = `${String(e.message ?? e)} Press Review to try again.`;
  } finally {
    renewing = false;
  }
}

const evidenceDeadline = (p) =>
  p.evidence.observed_at + Math.min(p.evidence.max_staleness_seconds, p.policy.max_evidence_age_seconds);

async function review(id) {
  // Only the newest review may change the page: a slower reply for an
  // earlier intent is dropped after each await.
  const seq = ++reviewSeq;
  const superseded = () => seq !== reviewSeq;
  intent = id;
  pkg = null;
  $("review").hidden = true;
  $("done").hidden = true;
  // A tick given for one transfer never carries over to the next.
  $("confirm").checked = false;
  clearInterval(timer);
  status("Fetching the approval package…");
  try {
    const roots = trust ?? (await bytes("/install/trust.json"));
    if (superseded()) return;
    trust = roots;
    const fetched = await bytes(`/api/intents/${encodeURIComponent(id)}/preview`);
    if (superseded()) return;
    const card = JSON.parse(reviewPackage(trust, fetched, BigInt(now())));
    if (String(card.intent_id) !== id) throw new Error(`The package is for intent ${card.intent_id}, not ${id}; nothing to approve.`);
    const enrolled = JSON.parse(new TextDecoder().decode(await bytes("/api/approval-credentials")));
    if (superseded()) return;
    showKeys(enrolled);
    pkg = fetched;
    const p = JSON.parse(new TextDecoder().decode(pkg));
    const network = NETWORKS[card.network_id] ?? card.network_id;
    $("network").textContent = network;
    $("network").className = /mainnet/i.test(network) ? "badge bad" : "badge";
    $("card").replaceChildren();
    $("amount").textContent = card.amount_display;
    $("symbol").textContent = card.asset_symbol_from_registry;
    $("on").textContent = network;
    $("to").textContent = card.destination_display_name;
    $("recipient").textContent = card.recipient_address_display;
    row("Asset", card.asset_identity, true);
    row("From wallet", card.wallet_address_display, true);
    row("Maximum network fee (base units)", card.max_native_fee_base_units, true);
    row("Purpose", String(card.purpose));
    row("Reference", card.external_reference || "None");
    row("Intent", String(card.intent_id), true);
    row("Intent hash", String(card.intent_hash), true);
    row("Evidence age", `${card.evidence_age_seconds}s`);
    deadline = evidenceDeadline(p);
    openUntil = p.intent.created_at + DAY_SECONDS;
    intentHash = String(card.intent_hash);
    bounded = p.intent.constraints.approval_mode === "bounded_direct_transfer";
    setDisabled(false);
    $("approve-reason").textContent = "";
    if (enrolled.length && !$("key-buttons").children.length)
      $("approve-reason").textContent = "You have no approval key here yet. Add one in the console under Team & access.";
    tick();
    timer = setInterval(tick, 1000);
    $("review").hidden = false;
    status("Recomputed in this page from the signed package bytes. Check it before you approve.");
    ($("key-buttons").firstElementChild ?? $("passphrase")).focus({ preventScroll: true });
  } catch (e) {
    if (!superseded()) status(String(e.message ?? e), "bad");
  }
}

/** One approve button per key, so approving is one tap. */
function showKeys(enrolled) {
  const mine = person ? enrolled.filter((key) => key.person_id === person) : enrolled;
  $("keys").hidden = !mine.length;
  $("sign").hidden = enrolled.length > 0;
  $("key-buttons").replaceChildren(
    ...mine.map((key) => {
      const button = document.createElement("button");
      button.type = "button";
      button.textContent = `Approve with ${key.label}`;
      button.addEventListener("click", () => void approveWith(() => tapKey(key), "Waiting for your key…"));
      return button;
    }),
  );
}

/** Ask one enrolled key to sign a grant for the confirmed package. */
async function tapKey(key) {
  const at = now();
  const request = JSON.parse(passkeyRequest(trust, pkg, BigInt(at), `grant-${intent}-${at}-${key.credential_id.slice(-6)}`, key.credential_id, key.role));
  let answer;
  try {
    answer = await navigator.credentials.get({
      publicKey: {
        challenge: unhex(request.challenge),
        rpId: key.rp_id,
        allowCredentials: [{ type: "public-key", id: unhex(key.raw_credential_id) }],
        userVerification: "required",
      },
    });
  } catch (e) {
    if (e.name === "NotAllowedError") throw new Error("The key was not used, so nothing was approved. Try again when you are ready.");
    throw e;
  }
  const grant = passkeyGrant(
    JSON.stringify(request.body),
    JSON.stringify(fold(answer)),
  );
  return { grant, name: key.label };
}

/** Sign with the installation's approver key file and the typed passphrase. */
async function unlockAndSign(passphrase, confirmed) {
  const key = await bytes("/install/key.json");
  const session = new ApproverSession(key, passphrase);
  try {
    const grant = session.sign(confirmed.trust, confirmed.pkg, BigInt(now()), `grant-${confirmed.intent}-${now()}`);
    return { grant, name: session.credentialId };
  } finally {
    session.free();
  }
}

async function approveWith(makeGrant, waiting) {
  // Sign exactly what the operator confirmed: capture it before any await.
  const confirmed = { seq: reviewSeq, intent, pkg, trust };
  const changed = () => {
    if (reviewSeq !== confirmed.seq) throw new Error("The review changed while signing; nothing was approved. Check the new card and approve again.");
  };
  setDisabled(true);
  $("load").disabled = true;
  status(waiting);
  $("approve-reason").textContent = "";
  try {
    const { grant, name } = await makeGrant(confirmed);
    changed();
    const r = await fetch(`/api/intents/${encodeURIComponent(confirmed.intent)}/approvals`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: grant,
      credentials: "omit",
    });
    const text = await r.text();
    if (!r.ok) {
      let msg = text;
      try { const e = JSON.parse(text); msg = e.detail ?? e.message ?? text; } catch {}
      throw new Error(`The wallet refused this approval: ${msg}.`);
    }
    clearInterval(timer);
    $("review").hidden = true;
    $("done-heading").textContent = "Approval recorded";
    $("done-text").textContent = `Approved with ${name}.`;
    $("done-next").textContent = bounded
      ? "You can close this page. The transfer sends itself once it has every approval it needs."
      : "Go back to the console to submit it. It has to be submitted within a couple of minutes.";
    $("done").hidden = false;
    status("Approval sent.", "ok");
  } catch (e) {
    status(String(e.message ?? e), "bad");
    const late = now() >= (bounded ? openUntil : deadline);
    setDisabled(late);
    // Repeat it beside the button: the status line is off screen on a phone.
    if (!$("review").hidden && !late) $("approve-reason").textContent = String(e.message ?? e);
  } finally {
    $("load").disabled = false;
  }
}

const fold = (credential) => ({
  authenticator_data: hex(credential.response.authenticatorData),
  client_data_json: hex(credential.response.clientDataJSON),
  signature: hex(credential.response.signature),
});

/** Show one Admin change, rebuilt from its record, ready to sign. */
async function reviewChange(id, keys) {
  if (id === "next") {
    clearInterval(timer);
    for (const section of ["review", "admin", "done"]) $(section).hidden = true;
    $("heading").textContent = "Sign an Admin change";
    try {
      id = await nextChange(keys);
    } catch (e) {
      return status(String(e.message ?? e), "bad");
    }
    if (!id) return status("Nothing is waiting for your signature.", "ok");
  }
  const seq = ++reviewSeq;
  const superseded = () => seq !== reviewSeq;
  clearInterval(timer);
  for (const section of ["review", "admin", "done"]) $(section).hidden = true;
  $("heading").textContent = "Sign an Admin change";
  status("Fetching the change…");
  try {
    const [record, roster] = await Promise.all([bytes(`/api/admin/changes/${encodeURIComponent(id)}`), bytes("/api/admin/roster")]);
    if (superseded()) return;
    // The wasm module gets the record as received: parsing it here first
    // would round large amounts.
    const text = new TextDecoder().decode(record);
    const card = JSON.parse(adminRequest(text));
    const proposal = JSON.parse(text);
    const current = JSON.parse(new TextDecoder().decode(roster));
    const passkeys = current.admin_keys.filter(([, key]) => key.web_authn);
    $("admin-title").textContent = card.title;
    $("admin-rows").replaceChildren(
      ...card.rows.flatMap(([label, value]) => {
        const dt = document.createElement("dt");
        dt.textContent = label;
        const dd = document.createElement("dd");
        dd.textContent = value;
        return [dt, dd];
      }),
    );
    $("admin-details").textContent = card.details;
    $("admin-count").textContent = `${proposal.signatures.length} of ${current.admin_quorum} signed`;
    $("admin-reason").textContent = "";
    const open = proposal.state === "pending_approvals";
    $("admin-sign").disabled = !open || !passkeys.length;
    if (open && !passkeys.length) $("admin-reason").textContent = "Nobody has an Admin key here yet. Add one in the console under Team & access.";
    $("admin-sign").onclick = () => void signChange({ seq, id, card, passkeys, keys });
    $("admin").hidden = false;
    status(open ? "Worked out in this page from the full record. Check it before you sign." : "This change no longer needs signatures.");
  } catch (e) {
    if (!superseded()) status(String(e.message ?? e), "bad");
  }
}

/** An Admin key is named after its own key id. */
const adminName = async (rawId) => `admin-${hex(await crypto.subtle.digest("SHA-256", rawId)).slice(0, 32)}`;

/** The oldest waiting change none of `keys` signed yet, if any. */
async function nextChange(keys) {
  const mine = await Promise.all(keys.map((key) => adminName(unhex(key))));
  const waiting = JSON.parse(new TextDecoder().decode(await bytes("/api/admin/changes")));
  return waiting.find((c) => !c.signatures.some((s) => mine.includes(s.credential_id)))?.proposal_id;
}

/** Sign the change on screen with whichever Admin key the person taps. */
async function signChange({ seq, id, card, passkeys, keys }) {
  $("admin-sign").disabled = true;
  $("admin-reason").textContent = "";
  status("Waiting for your key…");
  try {
    const credential = await navigator.credentials
      .get({
        publicKey: {
          challenge: unhex(card.signed_hash),
          rpId: passkeys[0][1].web_authn.rp_id,
          allowCredentials: keys.map((key) => ({ type: "public-key", id: unhex(key) })),
          userVerification: "required",
        },
      })
      .catch((e) => {
        throw e.name === "NotAllowedError" ? new Error("The key was not used, so nothing was signed. Try again when you are ready.") : e;
      });
    // The tap says whose key it is.
    const name = await adminName(credential.rawId);
    if (!passkeys.some(([admin]) => admin === name)) throw new Error("That is not an Admin key of this wallet, so nothing was signed.");
    if (seq !== reviewSeq) throw new Error("Another change was opened while signing; nothing was sent.");
    const r = await fetch(`/api/admin/changes/${encodeURIComponent(id)}/signatures`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: adminSignature(name, JSON.stringify(fold(credential))),
      credentials: "omit",
    });
    const reply = await r.text();
    if (!r.ok) {
      let msg = reply;
      try { const e = JSON.parse(reply); msg = e.detail ?? e.message ?? reply; } catch {}
      throw new Error(`The wallet refused this signature: ${msg}.`);
    }
    const { state } = JSON.parse(reply);
    $("admin").hidden = true;
    $("done-heading").textContent = "Signed";
    $("done-text").textContent = card.title;
    $("done-next").textContent =
      state === "pending_approvals"
        ? "It still needs another Admin's signature."
        : state.rejected
          ? `The wallet did not apply it: ${state.rejected.reason}`
          : state.scheduled
            ? "It has every signature it needs, and applies once its waiting time is over."
            : "It has every signature it needs and is in force.";
    $("done").hidden = false;
    status("Signature sent.", "ok");
    // The signature is in; not finding the next change must not look like a failure.
    $("admin-next").hidden = !(await nextChange(keys).catch(() => null));
    $("admin-next").onclick = () => void reviewChange("next", keys);
  } catch (e) {
    status(String(e.message ?? e), "bad");
    $("admin-reason").textContent = String(e.message ?? e);
    $("admin-sign").disabled = false;
  }
}

function sign(event) {
  event.preventDefault();
  const pass = $("passphrase");
  const passphrase = pass.value;
  pass.value = "";
  void approveWith((confirmed) => unlockAndSign(passphrase, confirmed), "Unlocking the key and signing…");
}

await init();
$("load").addEventListener("click", () => {
  const id = $("intent").value.trim();
  if (id) location.hash = String(new URLSearchParams(person ? { intent: id, person } : { intent: id }));
});
$("sign").addEventListener("submit", sign);
function fromHash() {
  const link = new URLSearchParams(location.hash.slice(1));
  const id = link.get("intent");
  person = link.get("person") ?? "";
  const change = link.get("change");
  if (change) return void reviewChange(change, (link.get("keys") ?? "").split(",").filter((key) => /^([0-9a-f]{2}){1,1023}$/.test(key)));
  $("admin").hidden = true;
  $("heading").textContent = "Approve a transfer";
  if (id) {
    $("intent").value = id;
    review(id);
  } else {
    status("Open this page from a transfer in the console, or enter an intent ID.");
  }
}
// Until an intent is open, the badge names the installation's networks.
async function installNetworks() {
  try {
    trust ??= await bytes("/install/trust.json");
    const names = JSON.parse(new TextDecoder().decode(trust)).chain_profiles.map((p) => NETWORKS[p.network_id] ?? p.network_id);
    $("network").textContent = names.join(" · ");
    $("network").className = names.some((n) => /mainnet/i.test(n)) ? "badge bad" : "badge";
  } catch {
    // Reviewing an intent reports a missing trust file with its reason.
  }
}
await installNetworks();
addEventListener("hashchange", fromHash);
fromHash();
