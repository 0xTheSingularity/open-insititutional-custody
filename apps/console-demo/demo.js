// Public demo: answers every wallet request inside the visitor's own tab.
// There is no server API, no key and no chain behind it. build.sh puts the
// sample data in front of this file as `DATA`.
(() => {
  const STORE = "singularity-wallet-demo-v1";
  const now = () => Math.floor(Date.now() / 1000);
  const read = () => {
    try { return JSON.parse(localStorage.getItem(STORE)) ?? {}; } catch { return {}; }
  };
  // Tabs share this: the approver page approves what the wallet tab created.
  const update = (id, change) => {
    const all = read();
    all[id] = { ...all[id], ...change };
    localStorage.setItem(STORE, JSON.stringify(all));
  };
  // Sample times keep their distance from "now", so nothing looks stale.
  const fresh = (path) => {
    const delta = now() - DATA.recorded_at;
    const move = (v) =>
      Array.isArray(v) ? v.map(move)
      : v && typeof v === "object" ? Object.fromEntries(Object.entries(v).map(([k, x]) => [k, move(x)]))
      : Number.isInteger(v) && Math.abs(v - DATA.recorded_at) < 90 * 86400 ? v + delta
      : v;
    return path in DATA.replies ? move(DATA.replies[path]) : undefined;
  };
  const refused = (status, error) => ({ status, body: { error, message: error } });
  const LOCKED = "This is a demo, so this button doesn't change anything.";
  const FINAL_AFTER = 6;
  const SEND_AFTER = 3;
  const DAY = 24 * 60 * 60;
  const ME = DATA.replies["console/session"].principal.user_id;
  const KEYS = ["Demo passkey", "Backup YubiKey"].map((label, i) => ({ credential_id: `demo-key-${i}`, label, person_id: ME, role: "treasury_approver", rp_id: location.hostname, raw_credential_id: `0${i}` }));
  const LIVE = "AWAITING_APPROVAL";

  function transfer(id) {
    const mine = read()[id];
    let record = fresh(`custody/intents/${id}`);
    const sampleLife = record && fresh(`custody/operations/${record.built.candidate.operation_family_id}`)?.lifecycle;
    if (!record) {
      if (!mine?.intent) return null;
      const catalog = fresh("custody/catalog");
      const t = mine.intent.operation.asset_transfer;
      record = {
        intent: mine.intent,
        built: {
          candidate: { operation_family_id: `family-${id}`, candidate_id: `candidate-${id}`, candidate_revision: 1, intent_id: id },
          package: {
            wallet: catalog.wallets.find((w) => w.chain_wallet_id === mine.intent.chain_wallet_id),
            asset: catalog.assets.find((a) => a.asset_id === t.asset_id),
            destination: catalog.destinations.find((d) => d.destination_id === t.destination_id),
            policy: catalog.policy,
          },
        },
        approvals: [], dispatch: "ready", issuance: null, last_error: null,
      };
    } else if (sampleLife === LIVE) record.intent.created_at = now() - 5;
    let life = sampleLife ?? LIVE;
    // As in the real wallet: payable for a day, and it sends itself once
    // approved, except on Bitcoin and XRP.
    const sendsItself = !/bitcoin|xrpl/.test(record.built.package.asset.network_id);
    if (life === LIVE) {
      record.approvals = [];
      record.intent.constraints.approval_mode = sendsItself ? "bounded_direct_transfer" : "exact_candidate";
    }
    if (mine?.approvedAt)
      record.approvals = [{ body: { approver_credential_id: KEYS[0].credential_id, issued_at: mine.approvedAt, expires_at: mine.approvedAt + DAY } }];
    if (mine?.cancelledAt) { life = "ABORTED_BEFORE_ISSUANCE"; record.dispatch = "cancelled"; }
    if (mine?.submittedAt <= now()) {
      life = now() - mine.submittedAt >= FINAL_AFTER ? "FINALIZED_SUCCESS" : "SUBMITTED";
      record.dispatch = "signed";
      record.issuance = { signed: { signed: { chain_tx_id: `DEMO${id.replace(/\W/g, "")}` } } };
    }
    return { record, life, family: record.built.candidate.operation_family_id };
  }

  const ids = () => {
    const samples = fresh("custody/intents");
    const mine = read();
    return [...Object.keys(mine).filter((id) => mine[id].intent).sort((a, b) => mine[b].intent.created_at - mine[a].intent.created_at), ...samples];
  };

  // What the visitor sent leaves the sample balance once it is final.
  function status() {
    const s = fresh("custody/status");
    const mine = read();
    for (const id of Object.keys(mine)) {
      const x = mine[id].submittedAt && transfer(id);
      if (!x || x.life !== "FINALIZED_SUCCESS") continue;
      const { asset_id, amount_base_units } = x.record.intent.operation.asset_transfer;
      const row = s.balances.find((b) => b.holdings?.asset_id === asset_id && b.holdings.chain_wallet_id === x.record.intent.chain_wallet_id);
      if (!row) continue;
      const left = BigInt(row.holdings.settled) - BigInt(amount_base_units);
      row.wallet_balance = row.holdings.settled = row.holdings.available = String(left > 0n ? left : 0n);
    }
    return s;
  }

  function act(id, action) {
    const x = transfer(id);
    if (!x) return refused(404, "Unknown transfer.");
    if (action === "refresh") return { status: 200, body: { ...x.record, lifecycle: x.life } };
    if (x.life !== LIVE) return refused(409, "This transfer has already moved on. Reload to see where it is.");
    if (action === "approve") update(id, { approvedAt: now(), ...(x.record.intent.constraints.approval_mode === "exact_candidate" ? {} : { submittedAt: now() + SEND_AFTER }) });
    else if (action === "submit") {
      if (!x.record.approvals.length) return refused(422, "This transfer still needs an approval.");
      update(id, { submittedAt: now() });
    } else if (action === "cancel") update(id, { cancelledAt: now() });
    else return refused(403, LOCKED);
    return { status: 200, body: transfer(id).record };
  }

  function custody(path, method, body) {
    const [kind, id, action] = path.split("?")[0].split("/").map(decodeURIComponent);
    if (method === "POST") {
      if (kind === "intents" && !id) {
        const intent = JSON.parse(body);
        const t = intent.operation.asset_transfer;
        const row = status().balances.find((b) => b.holdings?.asset_id === t.asset_id && b.holdings.chain_wallet_id === intent.chain_wallet_id);
        if (row && BigInt(t.amount_base_units) > BigInt(row.holdings.available)) return refused(422, "The demo wallet doesn't hold that much.");
        if (!transfer(intent.intent_id)) update(intent.intent_id, { intent });
        return { status: 200, body: transfer(intent.intent_id).record };
      }
      if (kind === "intents" && action) return act(id, action);
      if (kind === "operations" && action === "refresh") return act(ids().find((i) => transfer(i).family === id), action);
      return refused(403, LOCKED);
    }
    if (kind === "status") return { status: 200, body: status() };
    if (kind === "intents" && !id) return { status: 200, body: ids() };
    if (kind === "intents") { const x = transfer(id); return x ? { status: 200, body: x.record } : refused(404, "Unknown transfer."); }
    if (kind === "operations" && !action) {
      const x = ids().map(transfer).find((y) => y.family === id);
      return x ? { status: 200, body: { operation_family_id: x.family, lifecycle: x.life, issuance: null, submission: null } } : refused(404, "Unknown transfer.");
    }
    if (kind === "wallets") {
      const rows = status().balances.filter((b) => b.holdings?.chain_wallet_id === id);
      return { status: 200, body: { chain_wallet_id: id, network_id: rows[0]?.network_id,
        balances: action === "chain-balances" ? rows.map((b) => ({ asset_id: b.asset_id, amount_base_units: b.wallet_balance })) : rows.map((b) => b.holdings) } };
    }
    if (kind === "events") {
      const after = Number(new URLSearchParams(path.split("?")[1]).get("after") ?? 0);
      return { status: 200, body: fresh("custody/export").operations.events.filter((e) => e.body.sequence > after) };
    }
    if (kind === "approval-credentials") return { status: 200, body: KEYS };
    if (kind === "webhooks") return { status: 200, body: [] };
    const reply = fresh(`custody/${path}`);
    return reply === undefined ? refused(404, "The demo has no sample for this.") : { status: 200, body: reply };
  }

  function consoleApi(path, method) {
    if (method !== "GET") return refused(403, LOCKED);
    if (path === "approval-keys") return { status: 200, body: KEYS.map((k) => ({ ...k, change_id: k.credential_id, status: "applied" })) };
    const reply = fresh(`console/${path.split("?")[0]}`);
    if (reply === undefined) return refused(404, "The demo has no sample for this.");
    if (path === "setup") reply.preflight.approver_origin = `${location.origin}/approver`;
    return { status: 200, body: reply };
  }

  const decimal = (units, places) => {
    const s = units.padStart(places + 1, "0");
    return places ? `${s.slice(0, -places)}.${s.slice(-places)}`.replace(/\.?0+$/, "") : s;
  };
  function approver(path, method) {
    if (path === "install/trust.json") return { status: 200, body: { chain_profiles: [{ network_id: "Demo" }] } };
    if (path === "install/key.json") return { status: 200, body: {} };
    if (path === "api/approval-credentials") return { status: 200, body: KEYS.slice(0, 1) };
    const [, , rawId, action] = path.split("/");
    const id = decodeURIComponent(rawId ?? "");
    if (method === "POST" && action === "approvals") return act(id, "approve");
    const x = transfer(id);
    if (!x) return refused(404, "No such transfer in this browser. Create one in the demo wallet first.");
    if (x.life !== LIVE || x.record.approvals.length) return refused(409, "This transfer doesn't need an approval.");
    const { intent, built: { package: k } } = x.record;
    return { status: 200, body: {
      intent,
      evidence: { observed_at: intent.created_at, max_staleness_seconds: 120 }, policy: { max_evidence_age_seconds: 120 },
      card: { intent_id: id, network_id: k.asset.network_id, amount_display: decimal(intent.operation.asset_transfer.amount_base_units, k.asset.decimals),
        asset_symbol_from_registry: k.asset.symbol, asset_identity: JSON.stringify(k.asset.asset).replaceAll('"', ""),
        destination_display_name: k.destination.display_name, recipient_address_display: k.destination.address_display,
        wallet_address_display: k.wallet.address_display, max_native_fee_base_units: intent.constraints.max_network_fee_base_units,
        purpose: intent.purpose, external_reference: intent.external_reference, intent_hash: "Not computed in the demo" } } };
  }

  function answer(url, method, body) {
    const path = url.pathname + url.search;
    if (path.startsWith("/custody-api/v1/")) return custody(path.slice(16), method, body);
    if (path.startsWith("/console-api/v1/")) return consoleApi(path.slice(16), method);
    if (/^\/approver\/(install|api)\//.test(path)) return approver(path.slice(10), method);
    return null;
  }

  const network = window.fetch.bind(window);
  window.fetch = async (input, options = {}) => {
    const url = new URL(typeof input === "string" ? input : input.url ?? String(input), location.href);
    const reply = url.origin === location.origin ? answer(url, options.method ?? "GET", options.body) : null;
    if (!reply) return network(input, options);
    return new Response(JSON.stringify(reply.body), { status: reply.status, headers: { "Content-Type": "application/json" } });
  };
  // "Export" links are plain downloads, which never pass through fetch.
  document.addEventListener("click", (event) => {
    const link = event.target.closest?.("a[download]");
    if (!link || link.protocol === "blob:") return;
    const url = new URL(link.href);
    const reply = answer(url.pathname.endsWith("/audit/export") ? new URL("/console-api/v1/audit", url) : url, "GET");
    if (!reply) return;
    event.preventDefault();
    const file = document.createElement("a");
    file.href = URL.createObjectURL(new Blob([JSON.stringify(reply.body, null, 2)], { type: "application/json" }));
    file.download = link.download || "demo-export.json";
    file.click();
    setTimeout(() => URL.revokeObjectURL(file.href), 1000);
  }, true);
})();
