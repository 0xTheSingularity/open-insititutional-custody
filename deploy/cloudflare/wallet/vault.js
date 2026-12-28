/**
 * The wallet's saved state: encrypted copies in R2, and one pointer to the
 * newest in the Durable Object's strongly consistent storage.
 *
 * The data key is stored only as wrapped by Google KMS. Opening it takes the
 * Access sign-in of somebody on the team, so what Cloudflare stores is not
 * enough to read the state. Each copy is kept in two buckets, and a missing or
 * damaged one is read from the other. When neither has the newest it is an
 * error: falling back to an older one could forget a payment and send it again.
 *
 * Verify: node --test deploy/cloudflare/wallet/vault.test.mjs
 */
const POINTER = "state";
/** Older copies kept for a person to examine; nothing here ever loads them. */
const KEEP = 20;

const label = (seq) => new TextEncoder().encode(`oic-wallet-state/${seq}`);
const objectName = (seq) => `state/${String(seq).padStart(12, "0")}`;

export class Vault {
  /** `kms` has wrap(bytes, signIn) and unwrap(string, signIn). */
  constructor({ storage, buckets, kms }) {
    Object.assign(this, { storage, buckets, kms, key: null, saving: Promise.resolve() });
  }

  /** Unlocks the state. Returns the newest copy, or null for a new wallet. */
  async open(signIn) {
    const pointer = await this.storage.get(POINTER);
    if (!pointer) {
      const raw = crypto.getRandomValues(new Uint8Array(32));
      this.wrapped = await this.kms.wrap(raw, signIn);
      this.key = await importKey(raw);
      return null;
    }
    const key = await importKey(await this.kms.unwrap(pointer.wrapped, signIn));
    let state;
    const wrong = [];
    for (const [i, bucket] of this.buckets.entries()) {
      try {
        const object = await bucket.get(objectName(pointer.seq));
        if (!object) throw new Error("missing");
        const sealed = new Uint8Array(await object.arrayBuffer());
        state = await crypto.subtle.decrypt({ name: "AES-GCM", iv: sealed.subarray(0, 12), additionalData: label(pointer.seq) }, key, sealed.subarray(12)).catch(() => { throw new Error("damaged"); });
        break;
      } catch (error) {
        wrong.push(`copy ${i + 1}: ${error.message}`);
      }
    }
    if (wrong.length) console.error(`vault: saved state ${pointer.seq}: ${wrong.join(", ")}`);
    if (!state) throw new Error(`no good copy of the newest saved state (${pointer.seq}): ${wrong.join(", ")}`);
    this.wrapped = pointer.wrapped;
    this.key = key;
    return new Uint8Array(state);
  }

  /**
   * Saves what `read()` returns and resolves once it is durable. Saves run one
   * after another, and each reads the state only when its turn comes.
   */
  save(read) {
    const saved = this.saving.then(() => this.#save(read));
    this.saving = saved.catch(() => {});
    return saved;
  }

  async #save(read) {
    if (!this.key) throw new Error("the wallet state is locked");
    const seq = ((await this.storage.get(POINTER))?.seq ?? 0) + 1;
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const sealed = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: label(seq) }, this.key, await read()));
    const body = new Uint8Array(12 + sealed.length);
    body.set(iv);
    body.set(sealed, 12);
    await Promise.all(this.buckets.map((bucket) => bucket.put(objectName(seq), body)));
    await this.storage.put(POINTER, { seq, wrapped: this.wrapped });
    await this.storage.sync();
    if (seq > KEEP) await Promise.all(this.buckets.map((bucket) => bucket.delete(objectName(seq - KEEP)))).catch((error) => console.error(`vault: an old copy stays: ${error.message}`));
    return seq;
  }
}

const importKey = (raw) => crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]);
