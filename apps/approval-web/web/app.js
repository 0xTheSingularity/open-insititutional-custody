// Browser approver page. Not audited; never use with real funds.
//
// How it works: the console links here with #intent=ID. This page fetches
// the trust roots and the approval package from its own origin, asks the
// wasm module to recompute the card from the package bytes, and shows only
// that card. On confirm it unlocks the approver key in wasm memory with the
// typed passphrase, signs a grant for exactly that card, posts it and frees
// the key. Nothing is written to storage.
//
// Verify: open http://127.0.0.1:8788/#intent=ID from the console's transfer
// page; the card matches oic-approve show for the same intent.
import init, { reviewPackage, ApproverSession } from "/pkg/oic_approval_web.js";

const $ = (id) => document.getElementById(id);
const NETWORKS = {
  "evm-31337": "Local EVM simulator",
  "solana-devsim": "Local Solana simulator",
  "evm-11155111": "Sepolia testnet",
  "evm-84532": "Base Sepolia testnet",
  "solana-EtWTRABZ": "Solana devnet",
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
let timer = 0;
// Bumped by every review, so a signature started for one review is
// abandoned if another intent is loaded before it is posted.
let reviewSeq = 0;

function status(text, kind = "") {
  $("status").textContent = text;
  $("status").className = kind;
}

async function bytes(path) {
  const r = await fetch(path, { cache: "no-store", credentials: "omit" });
  const body = new Uint8Array(await r.arrayBuffer());
  if (!r.ok) {
    let msg = new TextDecoder().decode(body);
    try { msg = JSON.parse(msg).message ?? msg; } catch {}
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
  const approve = $("approve");
  if (left <= 0) {
    $("window").textContent = "Evidence expired";
    $("window").className = "badge bad";
    approve.disabled = true;
    $("approve-reason").textContent =
      "The chain evidence in this package is too old to approve. Create a new transfer in the console and approve it within its window.";
    clearInterval(timer);
    return;
  }
  $("window").textContent = `${left}s left to approve`;
  $("window").className = left <= 15 ? "badge warn" : "badge";
}

async function review(id) {
  // Only the newest review may change the page: a slower reply for an
  // earlier intent is dropped after each await.
  const seq = ++reviewSeq;
  const superseded = () => seq !== reviewSeq;
  intent = id;
  pkg = null;
  $("review").hidden = true;
  $("done").hidden = true;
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
    pkg = fetched;
    const p = JSON.parse(new TextDecoder().decode(pkg));
    const network = NETWORKS[card.network_id] ?? card.network_id;
    $("network").textContent = network;
    $("network").className = /mainnet/i.test(network) ? "badge bad" : "badge";
    $("card").replaceChildren();
    row("Network", network);
    row("Amount", `${card.amount_display} ${card.asset_symbol_from_registry}`);
    row("Asset", card.asset_identity, true);
    row("To", card.destination_display_name);
    row("Recipient address", card.recipient_address_display, true);
    row("From wallet", card.wallet_address_display, true);
    row("Maximum network fee (base units)", card.max_native_fee_base_units, true);
    row("Purpose", String(card.purpose));
    row("Reference", card.external_reference || "None");
    row("Intent", String(card.intent_id), true);
    row("Intent hash", String(card.intent_hash), true);
    row("Evidence age", `${card.evidence_age_seconds}s`);
    const windowSeconds = Math.min(
      p.evidence.max_staleness_seconds,
      p.policy.max_evidence_age_seconds,
    );
    deadline = p.evidence.observed_at + windowSeconds;
    $("approve").disabled = false;
    $("approve-reason").textContent = "";
    tick();
    timer = setInterval(tick, 1000);
    $("review").hidden = false;
    status("Recomputed in this page from the signed package bytes. Check it before you approve.");
    $("passphrase").focus();
  } catch (e) {
    if (!superseded()) status(String(e.message ?? e), "bad");
  }
}

async function sign(event) {
  event.preventDefault();
  const pass = $("passphrase");
  // Sign exactly what the operator confirmed: capture it before any await.
  const confirmed = { seq: reviewSeq, intent, pkg, trust, passphrase: pass.value };
  pass.value = "";
  const changed = () => {
    if (reviewSeq !== confirmed.seq) throw new Error("The review changed while signing; nothing was approved. Check the new card and approve again.");
  };
  $("approve").disabled = true;
  $("load").disabled = true;
  status("Unlocking the key and signing…");
  let session = null;
  try {
    const key = await bytes("/install/key.json");
    changed();
    session = new ApproverSession(key, confirmed.passphrase);
    const grant = session.sign(confirmed.trust, confirmed.pkg, BigInt(now()), `grant-${confirmed.intent}-${now()}`);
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
      try { msg = JSON.parse(text).message ?? text; } catch {}
      throw new Error(`The stack refused the approval (${r.status}): ${msg}`);
    }
    clearInterval(timer);
    $("review").hidden = true;
    $("done-text").textContent = `Intent ${confirmed.intent} is approved by ${session.credentialId}.`;
    $("done").hidden = false;
    status("Approval sent.", "ok");
  } catch (e) {
    status(String(e.message ?? e), "bad");
    $("approve").disabled = deadline - now() <= 0;
  } finally {
    confirmed.passphrase = "";
    $("load").disabled = false;
    session?.free();
  }
}

await init();
$("load").addEventListener("click", () => {
  const id = $("intent").value.trim();
  if (id) location.hash = `intent=${encodeURIComponent(id)}`;
});
$("sign").addEventListener("submit", sign);
function fromHash() {
  const id = new URLSearchParams(location.hash.slice(1)).get("intent");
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
