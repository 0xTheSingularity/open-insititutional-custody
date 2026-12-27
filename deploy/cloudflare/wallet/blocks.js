/**
 * Remembers a Singularity chain's finalized blocks, and answers the wallet's
 * reads of old ones.
 *
 * The node keeps real blocks for about 150 slots. Past that it invents them:
 * the hashes look right, even link to each other, and the transaction lists
 * are empty. So a block is saved only while it is recent, and only when it
 * follows the last saved one. An old block that was not saved is refused:
 * the wallet must never read an invented one.
 *
 * Verify: node --test deploy/cloudflare/wallet/blocks.test.mjs
 */
/** Saved or passed through only this close to the tip; the node keeps ~150. */
export const FRESH_SLOTS = 100;
/** Blocks saved per run; a run is every minute, and a minute has about 11. */
const BATCH = 60;
/** SQLite rows in a Durable Object hold at most 2 MB. */
const MAX_BLOCK_BYTES = 1_900_000;

const FULL = { encoding: "json", transactionDetails: "full", rewards: false, commitment: "finalized", maxSupportedTransactionVersion: 1 };

export class BlockRecord {
  /** `sql` is a Durable Object's storage.sql; `rpc(method, params)` returns the node's result or throws. */
  constructor(sql, rpc) {
    this.sql = sql;
    this.rpc = rpc;
    sql.exec("CREATE TABLE IF NOT EXISTS blocks (slot INTEGER PRIMARY KEY, hash TEXT NOT NULL, body TEXT NOT NULL)");
    sql.exec("CREATE TABLE IF NOT EXISTS gaps (after_slot INTEGER PRIMARY KEY, resumed_at INTEGER NOT NULL)");
  }

  last() {
    return this.sql.exec("SELECT slot, hash FROM blocks ORDER BY slot DESC LIMIT 1").toArray()[0] ?? null;
  }

  /** Saves the finalized blocks since the last run. Returns how many. */
  async record() {
    const tip = await this.rpc("getSlot", [{ commitment: "finalized" }]);
    if (!Number.isSafeInteger(tip)) throw new Error("the node gave no slot");
    let last = this.last();
    if (last && tip < last.slot) throw new Error(`the chain went back from slot ${last.slot} to ${tip}`);
    const oldest = Math.max(0, tip - FRESH_SLOTS);
    if (last && last.slot + 1 < oldest) {
      // Too late for the blocks in between: start again, and remember the gap.
      this.sql.exec("INSERT OR IGNORE INTO gaps VALUES (?, ?)", last.slot, oldest);
      last = null;
    }
    let saved = 0;
    for (let slot = last ? last.slot + 1 : oldest; slot <= tip && saved < BATCH; slot++) {
      const block = await this.rpc("getBlock", [slot, FULL]);
      if (!block?.blockhash || !Array.isArray(block.transactions)) throw new Error(`the node gave no block ${slot}`);
      if (last && (block.previousBlockhash !== last.hash || block.parentSlot !== last.slot)) throw new Error(`block ${slot} does not follow the saved block ${last.slot}`);
      const body = JSON.stringify(block);
      if (new TextEncoder().encode(body).length > MAX_BLOCK_BYTES) throw new Error(`block ${slot} is too large to save`);
      this.sql.exec("INSERT INTO blocks VALUES (?, ?, ?)", slot, block.blockhash, body);
      last = { slot, hash: block.blockhash };
      saved++;
    }
    return saved;
  }

  /**
   * Answers one getBlock call, or returns null to let the node answer it.
   * Throws for an old block that was never saved.
   */
  async block(slot, options = {}) {
    const row = this.sql.exec("SELECT body FROM blocks WHERE slot = ?", slot).toArray()[0];
    if (row) {
      const block = JSON.parse(row.body);
      if (options.transactionDetails === "none") delete block.transactions;
      return block;
    }
    const tip = await this.rpc("getSlot", [{ commitment: "finalized" }]);
    if (slot < tip - FRESH_SLOTS) throw new Error(`block ${slot} is too old for the node and was not recorded`);
    return null;
  }
}
