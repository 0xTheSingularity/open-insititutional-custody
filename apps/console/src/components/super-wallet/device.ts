/**
 * Browser-only access to the super wallet device: the WASM bundle in
 * `public/super-wallet/` (built from `apps/super-wallet-device` with
 * `build-web.sh`), WebAuthn passkeys with the PRF extension, and an
 * injected Solana wallet. Not audited; never use with real funds.
 *
 * The user share `a_u` exists only inside a `UserSecret` WASM object: it is
 * never returned, stored or sent. Build a secret right before it is needed
 * and call {@link using} (or `.free()`) right after, which zeroizes it.
 * PRF outputs and wallet signatures are wiped here once the device has
 * read them. The WASM module is loaded with a dynamic import so it never
 * runs on the server; the page CSP allows `wasm-unsafe-eval` on `/wallet`
 * only (`src/proxy.ts`).
 */
import bs58 from "bs58";

/** A `UserSecret` from the device; never exposes `a_u`. */
export interface UserSecret {
  free(): void;
  root_id(): string;
  user_point(): string;
  register(): string;
  sign_agent_capability(view: string, capability: string): string;
  sign_agent_change(view: string, change: string): string;
  sign_backup_cancel(view: string): string;
  sign_backup_request(view: string): string;
  sign_escrow_cancel(view: string): string;
  sign_escrow_withdrawal(view: string): string;
  sign_approval_passkey(view: string, passkeySec1: string): string;
  backup_unseal_mask(view: string): string;
  rotation(next: UserSecret, view: string, identities: string): string;
  network_delegation(view: string, identities: string): string;
  backup_deal(backup: UserSecret, factor: string, exit: string, network: string): string;
  escrow_deal(escrow: UserSecret, consent: string, network: string): string;
  /** Not exported by the current bundle; see {@link probeRotationCancel}. */
  sign_rotation_cancel?: (view: string) => string;
}
/** A `DeviceSession`: the user side of signing sessions for one page. */
export interface DeviceSession {
  free(): void;
  open(step: string): string;
  release(step: string): string;
  abort(sessionId: string): string;
}
/** The exports of `oic_super_wallet_device.js` this console uses. */
export interface DeviceModule {
  default(init: { module_or_path: string }): Promise<unknown>;
  prf_salt(root: string): Uint8Array;
  root_from_solana_wallet(publicKey: string): string;
  root_from_address(address: string): string;
  enrollment_message(domain: string, uri: string, kind: string, address: string, chain: string): string;
  inspect_open(view: string, step: string): string;
  opened_reply(round1: string, authenticatorData: Uint8Array, clientData: Uint8Array, signature: Uint8Array): string;
  UserSecret: {
    from_prf_output(root: string, output: Uint8Array): UserSecret;
    from_ed25519_wallet(root: string, wallet: string, message: Uint8Array, first: Uint8Array, second: Uint8Array): UserSecret;
  };
  DeviceSession: new (secret: UserSecret, view: string) => DeviceSession;
}

const BUNDLE = "/super-wallet/oic_super_wallet_device.js";
const WASM = "/super-wallet/oic_super_wallet_device_bg.wasm";
let loading: Promise<DeviceModule> | null = null;

/** Load and initialize the WASM device once per page. */
export function loadDevice(): Promise<DeviceModule> {
  loading ??= (async () => {
    const url = BUNDLE;
    const device = (await import(/* webpackIgnore: true */ url)) as DeviceModule;
    await device.default({ module_or_path: WASM });
    return device;
  })().catch((error) => {
    loading = null;
    throw error;
  });
  return loading;
}

/** Run `fn` with `secrets`, then free every one of them, also on error. */
export async function using<T>(
  secrets: (UserSecret | null | undefined)[],
  fn: () => T | Promise<T>,
): Promise<T> {
  try {
    return await fn();
  } finally {
    for (const s of secrets) s?.free();
  }
}

/** Whether the loaded bundle exports `UserSecret.sign_rotation_cancel`. */
export async function probeRotationCancel(): Promise<boolean> {
  const device = await loadDevice();
  const proto = (device.UserSecret as unknown as { prototype?: Record<string, unknown> }).prototype;
  return typeof proto?.sign_rotation_cancel === "function";
}

/** A device error (`{"code","detail"}` JSON string) as readable text. */
export function deviceError(error: unknown): { code: string; message: string } {
  if (typeof error === "string") {
    try {
      const parsed = JSON.parse(error) as { code?: string; detail?: string };
      return { code: parsed.code ?? "DEVICE", message: parsed.detail ?? error };
    } catch {
      return { code: "DEVICE", message: error };
    }
  }
  if (error instanceof DOMException)
    return {
      code: error.name,
      message:
        error.name === "NotAllowedError"
          ? "The passkey prompt was cancelled or timed out."
          : error.name === "SecurityError"
            ? "Passkeys need the console opened at localhost or a domain name, not an IP address."
            : error.message,
    };
  return { code: "DEVICE", message: error instanceof Error ? error.message : String(error) };
}

const hex = (bytes: Uint8Array) => Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
/** Decode hex with or without `0x`. */
export function fromHex(text: string): Uint8Array {
  const clean = text.replace(/^0x/, "");
  if (!/^([0-9a-f]{2})*$/i.test(clean)) throw new Error("Expected hex.");
  return Uint8Array.from(clean.match(/../g) ?? [], (b) => parseInt(b, 16));
}
const b64url = (bytes: Uint8Array) =>
  btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const fromB64url = (text: string) =>
  Uint8Array.from(atob(text.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));

/** Thrown when a passkey or browser returns no PRF output. */
export class PrfUnsupported extends Error {
  constructor() {
    super(
      "Passkey without PRF: this passkey or browser cannot derive a share. Use a wallet instead, or a passkey provider that supports the PRF extension.",
    );
  }
}

/** A new P-256 passkey: its credential id (base64url) and SEC1
 * public key (`0x` hex), and whether the authenticator enabled PRF. */
export async function createPasskey(label: string) {
  const credential = (await navigator.credentials.create({
    publicKey: {
      rp: { name: "The Singularity console", id: location.hostname },
      // A fresh user handle per passkey: an authenticator replaces a
      // discoverable credential that has the same RP and user handle, which
      // would silently drop the primary when the backup is created.
      user: { id: crypto.getRandomValues(new Uint8Array(32)), name: label, displayName: label },
      challenge: crypto.getRandomValues(new Uint8Array(32)),
      pubKeyCredParams: [{ type: "public-key", alg: -7 }],
      authenticatorSelection: { residentKey: "preferred", userVerification: "required" },
      extensions: { prf: {} } as AuthenticationExtensionsClientInputs,
      timeout: 120000,
    },
  })) as PublicKeyCredential | null;
  if (!credential) throw new Error("No passkey was created.");
  const response = credential.response as AuthenticatorAttestationResponse;
  const spki = response.getPublicKey?.();
  if (!spki || response.getPublicKeyAlgorithm?.() !== -7)
    throw new Error("The passkey is not a P-256 (ES256) key; the custody service needs one.");
  const point = new Uint8Array(spki).slice(-65);
  if (point[0] !== 4) throw new Error("The passkey public key could not be read.");
  const prf = (credential.getClientExtensionResults() as { prf?: { enabled?: boolean } }).prf;
  return {
    credentialId: b64url(new Uint8Array(credential.rawId)),
    publicKeySec1: `0x${hex(point)}`,
    prfEnabled: prf?.enabled === true,
  };
}

/** The assertion fields the device's `opened_reply` takes. */
export type Assertion = { authenticatorData: Uint8Array; clientDataJSON: Uint8Array; signature: Uint8Array };

/**
 * One `navigator.credentials.get` with `challenge`; with `salt`, also the
 * PRF output for it (throws {@link PrfUnsupported} when none is returned).
 * Wipe `prf` once the device has read it.
 */
export async function getPasskey(options: {
  challenge: Uint8Array;
  credentialId?: string | null;
  salt?: Uint8Array;
}): Promise<{ assertion: Assertion; prf: Uint8Array | null; credentialId: string }> {
  const credential = (await navigator.credentials.get({
    publicKey: {
      challenge: options.challenge as BufferSource,
      rpId: location.hostname,
      allowCredentials: options.credentialId
        ? [{ type: "public-key", id: fromB64url(options.credentialId) as BufferSource }]
        : [],
      userVerification: "required",
      timeout: 120000,
      ...(options.salt
        ? { extensions: { prf: { eval: { first: options.salt as BufferSource } } } as AuthenticationExtensionsClientInputs }
        : {}),
    },
  })) as PublicKeyCredential | null;
  if (!credential) throw new Error("No passkey answered.");
  const response = credential.response as AuthenticatorAssertionResponse;
  const results = (credential.getClientExtensionResults() as {
    prf?: { results?: { first?: BufferSource } };
  }).prf?.results?.first;
  if (options.salt && !results) throw new PrfUnsupported();
  return {
    assertion: {
      authenticatorData: new Uint8Array(response.authenticatorData),
      clientDataJSON: new Uint8Array(response.clientDataJSON),
      signature: new Uint8Array(response.signature),
    },
    prf: results ? new Uint8Array(results instanceof ArrayBuffer ? results : (results as ArrayBufferView).buffer).slice() : null,
    credentialId: b64url(new Uint8Array(credential.rawId)),
  };
}

/** A DER ECDSA signature (WebAuthn's ES256 format) as raw `r || s`. */
function derToRaw(der: Uint8Array): Uint8Array | null {
  if (der[0] !== 0x30 || der[2] !== 0x02) return null;
  const rLen = der[3];
  const sAt = 4 + rLen;
  if (der[sAt] !== 0x02) return null;
  const sLen = der[sAt + 1];
  const pad = (n: Uint8Array) => {
    const trimmed = n.slice(Math.max(0, n.length - 32));
    if (n.slice(0, n.length - trimmed.length).some((b) => b !== 0)) return null;
    const out = new Uint8Array(32);
    out.set(trimmed, 32 - trimmed.length);
    return out;
  };
  const r = pad(der.slice(4, sAt));
  const s = pad(der.slice(sAt + 2, sAt + 2 + sLen));
  if (!r || !s) return null;
  const raw = new Uint8Array(64);
  raw.set(r);
  raw.set(s, 32);
  return raw;
}

/**
 * Whether `assertion` was made by the passkey whose SEC1 public key is
 * `sec1` (`0x` hex): ES256 over `authenticatorData || SHA-256(clientDataJSON)`,
 * checked with WebCrypto. Null when the key is not an uncompressed P-256
 * point (WebCrypto cannot import it), so the caller cannot tell.
 */
export async function assertionMatches(sec1: string, assertion: Assertion): Promise<boolean | null> {
  const point = fromHex(sec1);
  if (point.length !== 65 || point[0] !== 4) return null;
  const key = await crypto.subtle.importKey("raw", point as BufferSource, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
  const raw = derToRaw(assertion.signature);
  if (!raw) return false;
  const hash = new Uint8Array(await crypto.subtle.digest("SHA-256", assertion.clientDataJSON as BufferSource));
  const signed = new Uint8Array(assertion.authenticatorData.length + hash.length);
  signed.set(assertion.authenticatorData);
  signed.set(hash, assertion.authenticatorData.length);
  return crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, raw as BufferSource, signed as BufferSource);
}

/** A share secret from a PRF passkey: one `get` with `challenge` (random
 * when absent). Returns the secret, the assertion and the id of the
 * passkey that answered (the one picked when `credentialId` is null). */
export async function secretFromPasskey(
  device: DeviceModule,
  root: string,
  credentialId: string | null,
  challenge?: Uint8Array,
): Promise<{ secret: UserSecret; assertion: Assertion; credentialId: string }> {
  const { assertion, prf, credentialId: answered } = await getPasskey({
    challenge: challenge ?? crypto.getRandomValues(new Uint8Array(32)),
    credentialId,
    salt: device.prf_salt(root),
  });
  try {
    return { secret: device.UserSecret.from_prf_output(root, prf!), assertion, credentialId: answered };
  } finally {
    prf?.fill(0);
  }
}

type SolanaProvider = {
  connect(): Promise<{ publicKey: { toString(): string } }>;
  signMessage(message: Uint8Array, display?: "utf8"): Promise<{ signature: Uint8Array } | Uint8Array>;
};
/** The injected Solana wallet (Phantom-style `window.solana`), if any. */
export function solanaWallet(): SolanaProvider | null {
  const w = window as unknown as { phantom?: { solana?: SolanaProvider }; solana?: SolanaProvider };
  return w.phantom?.solana ?? w.solana ?? null;
}

/** Thrown for a wallet whose two signatures differ (hedged or threshold). */
export class WalletSignsDifferently extends Error {
  constructor() {
    super(
      "This wallet signs differently each time, so it cannot hold your share. Use a passkey instead, or delegate to an agent.",
    );
  }
}

/**
 * A share secret from the injected Solana wallet: it signs the enrollment
 * message `M(W)` twice and both signatures must match. `root` is the super
 * wallet's root (null: this wallet's own root). Returns the wallet's
 * base58 key and the secret.
 */
export async function secretFromWallet(
  device: DeviceModule,
  root: string | null,
  chainId: string,
): Promise<{ wallet: string; secret: UserSecret }> {
  const provider = solanaWallet();
  if (!provider) throw new Error("No Solana wallet extension was found in this browser.");
  const wallet = (await provider.connect()).publicKey.toString();
  if (bs58.decode(wallet).length !== 32) throw new Error("The wallet did not return a Solana public key.");
  const message = new TextEncoder().encode(
    device.enrollment_message(location.host, location.origin, "Solana", wallet, chainId),
  );
  const sign = async () => {
    const signed = await provider.signMessage(message, "utf8");
    return new Uint8Array(signed instanceof Uint8Array ? signed : signed.signature);
  };
  const first = await sign();
  const second = await sign();
  try {
    if (first.length !== second.length || first.some((b, i) => b !== second[i]))
      throw new WalletSignsDifferently();
    const owner = root ?? device.root_from_solana_wallet(wallet);
    return { wallet, secret: device.UserSecret.from_ed25519_wallet(owner, wallet, message, first, second) };
  } finally {
    first.fill(0);
    second.fill(0);
  }
}

/** What this browser remembers about one wallet share: public facts only
 * (root id, which factor derives the share, credential ids) and, while
 * enrollment is unconfirmed, the `POST users` body it sends. Never the
 * share, a PRF output or a factor's signature. */
export type LocalWallet = {
  root: string;
  /** The `POST users` body (registration proof and sealed deals, all meant
   * for the custody service), saved before it is sent and kept until the
   * custody service has the root ({@link settleRegistration}), so a lost
   * reply is resent with the same body. */
  pendingRegistration?: Record<string, unknown> | null;
  factor: { kind: "passkey"; credentialId: string } | { kind: "wallet"; wallet: string };
  /** The passkey registered with the custody service for approvals. */
  approvalCredentialId: string | null;
  /** Its SEC1 public key, kept so an interrupted enrollment can register it. */
  approvalPublicKeySec1?: string | null;
  /** An approval passkey being registered: saved before the request and
   * settled against the custody record ({@link settleApproval}). */
  pendingApproval?: { credentialId: string; publicKeySec1: string; at?: number } | null;
  address: string | null;
  /** The backup factor enrolled with the share, if it was set up here. */
  backup?: LocalWallet["factor"] | null;
  /** A rotation dealt to this factor: saved before the rotation is sent,
   * kept while it is held, and reconciled against `pendingPoint`. */
  pendingFactor?: LocalWallet["factor"] | null;
  /** The user point of `pendingFactor`'s share (public). */
  pendingPoint?: string | null;
  /** When `pendingFactor` was saved (Unix ms): within {@link PENDING_GRACE_MS}
   * the request may still be in flight, so a view without it is not final. */
  pendingAt?: number | null;
  /** Display label for the agent; the custody API keeps only its cap. */
  agentName?: string;
};
/** The localStorage key of {@link LocalWallet}; other tabs of the same
 * console see changes to it as `storage` events. */
export const STORAGE = "oic-super-wallet";

/**
 * Whether this browser knows which factor holds the current share. A
 * wallet opened for recovery only (with its backup factor, after losing
 * the primary) records the primary as a passkey with an empty credential
 * id: the Backup tab works, and every screen that needs the current share
 * stays off until the recovery completes.
 */
export function factorKnown(local: LocalWallet): boolean {
  return local.factor.kind === "wallet" || local.factor.credentialId !== "";
}

/** How long a saved rotation or recovery factor, or a pending approval
 * passkey, outlives a view that does not show it: longer than a request's 35 s timeout, so a read that raced
 * the request (in this tab or another) cannot drop the factor. */
export const PENDING_GRACE_MS = 120_000;

/**
 * `local` with its saved rotation or recovery settled against the
 * validators' `view` at `now` (Unix ms): the new factor becomes current
 * once `view.user_point` is its point, stays pending while the held
 * rotation names it or while it was saved less than
 * {@link PENDING_GRACE_MS} ago (the request may still be in flight), and is
 * dropped otherwise (the request was refused or cancelled). Returns `local`
 * itself when nothing changes.
 */
export function settleRotation(
  local: LocalWallet,
  view: { user_point: string; pending_rotation: { new_user_point: string } | null },
  now: number = Date.now(),
): LocalWallet {
  if (!local.pendingFactor || !local.pendingPoint) return local;
  if (view.user_point === local.pendingPoint)
    return { ...local, factor: local.pendingFactor, pendingFactor: null, pendingPoint: null, pendingAt: null };
  if (view.pending_rotation?.new_user_point === local.pendingPoint) return local;
  if (local.pendingAt && now - local.pendingAt < PENDING_GRACE_MS) return local;
  return { ...local, pendingFactor: null, pendingPoint: null, pendingAt: null };
}

/**
 * `local` with its saved enrollment settled against the custody service:
 * kept while the root is not enrolled (`enrolled` false), so the same body
 * can be resent (`POST users` returns the stored record for a repeated
 * registration), and dropped once the root is enrolled. Returns `local`
 * itself when nothing changes.
 */
export function settleRegistration(local: LocalWallet, enrolled: boolean): LocalWallet {
  if (!local.pendingRegistration || !enrolled) return local;
  return { ...local, pendingRegistration: null };
}

/**
 * `local` with its pending approval passkey settled against the key the
 * custody service has registered (`registeredSec1`) at `now` (Unix ms): it
 * becomes the approval passkey when the keys match, stays pending while it
 * was saved less than {@link PENDING_GRACE_MS} ago (the request may still
 * be in flight, and a read that raced it shows the old key), and is
 * dropped otherwise (the request was refused or never arrived, so it can
 * be repeated). Returns `local` itself when nothing changes.
 */
export function settleApproval(local: LocalWallet, registeredSec1: string | null | undefined, now: number = Date.now()): LocalWallet {
  const pending = local.pendingApproval;
  if (!pending) return local;
  if (registeredSec1 && registeredSec1.toLowerCase() === pending.publicKeySec1.toLowerCase())
    return { ...local, approvalCredentialId: pending.credentialId, approvalPublicKeySec1: pending.publicKeySec1, pendingApproval: null };
  if (pending.at && now - pending.at < PENDING_GRACE_MS) return local;
  return { ...local, pendingApproval: null };
}

/** The wallet share this browser last used, if any. */
export function loadLocalWallet(): LocalWallet | null {
  try {
    const value = JSON.parse(localStorage.getItem(STORAGE) ?? "null") as LocalWallet | null;
    return value && /^[0-9a-f]{64}$/.test(value.root) ? value : null;
  } catch {
    return null;
  }
}
/** Remember (or forget, with null) the wallet share for this browser. */
export function saveLocalWallet(value: LocalWallet | null) {
  if (value) localStorage.setItem(STORAGE, JSON.stringify(value));
  else localStorage.removeItem(STORAGE);
}

/** Build the current share secret from `local`'s factor (with
 * `challenge` for a passkey factor; the assertion comes back too). */
export async function currentSecret(
  device: DeviceModule,
  local: LocalWallet,
  chainId: string,
  challenge?: Uint8Array,
): Promise<{ secret: UserSecret; assertion: Assertion | null }> {
  if (local.factor.kind === "passkey")
    return secretFromPasskey(device, local.root, local.factor.credentialId, challenge);
  const { secret } = await secretFromWallet(device, local.root, chainId);
  return { secret, assertion: null };
}
