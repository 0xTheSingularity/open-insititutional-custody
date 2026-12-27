/**
 * The wallet's only way out. The container has no internet access; each
 * request it makes comes here. A request that could move money leaves only
 * after the wallet's state is saved: if the container dies before that, the
 * payment was never sent, and the older copy it wakes from is still true.
 *
 * Verify: node --test deploy/cloudflare/wallet/gate.test.mjs
 */
/** Calls that only read. Anything not listed is treated as a payment. */
const READS = new Set([
  // Singularity and Solana
  "getAccountInfo", "getBalance", "getBlock", "getBlockHeight", "getGenesisHash", "getLatestBlockhash", "getMinimumBalanceForRentExemption",
  "getMultipleAccounts", "getSignatureStatuses", "getSignaturesForAddress", "getSlot", "getTokenAccountBalance", "getTokenAccountsByOwner", "getTransaction", "getVersion",
  // Ethereum and Base
  "debug_traceTransaction", "eth_blockNumber", "eth_call", "eth_chainId", "eth_estimateGas", "eth_feeHistory", "eth_gasPrice", "eth_getBalance", "eth_getBlockByHash",
  "eth_getBlockByNumber", "eth_getBlockReceipts", "eth_getCode", "eth_getLogs", "eth_getStorageAt", "eth_getTransactionByHash", "eth_getTransactionCount", "eth_getTransactionReceipt",
  "eth_maxPriorityFeePerGas",
  // XRP Ledger
  "account_info", "account_lines", "account_tx", "fee", "ledger", "server_info", "server_state", "tx",
]);

/** Whether a request can only read. `body` is its text. */
export function onlyReads(method, body) {
  if (method === "GET" || method === "HEAD") return true;
  try {
    const calls = [JSON.parse(body)].flat();
    return calls.length > 0 && calls.every((call) => READS.has(call?.method));
  } catch {
    return false;
  }
}

/**
 * Handles one request from the container. `route` is the chain it is for;
 * `save()` resolves once the state is durable; `blocks` answers old getBlock
 * calls when the route is marked `recorded`. A `readOnly` route takes only GET.
 */
export async function leave(request, { route, save, blocks, send = fetch }) {
  const url = new URL(request.url);
  if (!route) return new Response("This address is not allowed.", { status: 403 });
  if (route.readOnly && request.method !== "GET") return new Response("This address can only be read.", { status: 403 });
  const body = request.method === "GET" || request.method === "HEAD" ? undefined : await request.text();

  if (route.recorded && body !== undefined) {
    let call;
    try { call = JSON.parse(body); } catch { /* the node says what is wrong with it */ }
    if (call?.method === "getBlock") {
      const reply = (part) => Response.json({ jsonrpc: "2.0", id: call.id ?? null, ...part });
      try {
        const result = await blocks.block(call.params?.[0], call.params?.[1]);
        if (result) return reply({ result });
      } catch (error) {
        return reply({ error: { code: -32004, message: error.message } });
      }
    }
  }

  if (!onlyReads(request.method, body)) {
    try {
      await save();
    } catch (error) {
      console.error(`gate: held a payment, the state was not saved: ${error.message}`);
      return new Response("The wallet state could not be saved, so nothing was sent.", { status: 503 });
    }
  }
  const target = new URL(route.url);
  target.pathname = target.pathname.replace(/\/$/, "") + url.pathname;
  target.search ||= url.search;
  const headers = new Headers({ Accept: "application/json" });
  const type = request.headers.get("Content-Type");
  if (type) headers.set("Content-Type", type);
  return send(target.href, { method: request.method, headers, body, redirect: "manual" });
}
