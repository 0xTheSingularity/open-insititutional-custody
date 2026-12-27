/**
 * Browser side of console passkeys: turn the server's options into a
 * `navigator.credentials.create` or `.get` call and turn the authenticator's
 * answer into the base64url JSON that `src/lib/passkeys.ts` verifies.
 *
 * How to use: fetch options from a console route (for example
 * `session/passkey/options`), pass them to {@link getPasskey} or
 * {@link createPasskey}, and post the returned `credential` back. Both ask
 * for user verification. Open the console at `http://localhost:4174`;
 * browsers refuse passkeys on `127.0.0.1`.
 *
 * Verify: `npm run build` in `apps/console`, then sign in at
 * `http://localhost:4174` with a platform or virtual authenticator.
 */

const b64 = (buffer: ArrayBuffer) => {
  let text = "";
  for (const byte of new Uint8Array(buffer)) text += String.fromCharCode(byte);
  return btoa(text).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
};
const unb64 = (value: string) => {
  const text = atob(value.replace(/-/g, "+").replace(/_/g, "/"));
  return Uint8Array.from(text, (c) => c.charCodeAt(0));
};

/** Options from `session/passkey/options`, `passkeys/options` or a step-up challenge route. */
export type GetOptions = { challenge: string; timeout: number; allow_credentials: string[]; rp_id?: string };
/** Options from `session/passkey/enroll-options` or `passkeys/options`. */
export type CreateOptions = GetOptions & {
  rp: { id: string; name: string };
  user: { id: string; name: string; display_name: string };
};

function explain(error: unknown): Error {
  const name = (error as { name?: string })?.name;
  if (name === "NotAllowedError") return new Error("The passkey prompt was cancelled or timed out. Try again.");
  if (name === "SecurityError")
    return new Error("This browser refused passkeys for this address. Open the console at http://localhost:4174.");
  if (name === "InvalidStateError") return new Error("This device already holds one of your keys. Use a different device.");
  return new Error("The browser could not use a passkey here. Use a browser and device with passkey support.");
}

/** Sign the server's challenge with an existing passkey (sign-in or step-up). */
export async function getPasskey(options: GetOptions) {
  if (!window.PublicKeyCredential) throw new Error("This browser has no passkey support.");
  let credential: PublicKeyCredential;
  try {
    credential = (await navigator.credentials.get({
      publicKey: {
        challenge: unb64(options.challenge),
        rpId: options.rp_id ?? "localhost",
        timeout: options.timeout,
        userVerification: "required",
        allowCredentials: options.allow_credentials.map((id) => ({ type: "public-key", id: unb64(id) })),
      },
    })) as PublicKeyCredential;
  } catch (error) {
    throw explain(error);
  }
  const response = credential.response as AuthenticatorAssertionResponse;
  return {
    id: b64(credential.rawId),
    client_data_json: b64(response.clientDataJSON),
    authenticator_data: b64(response.authenticatorData),
    signature: b64(response.signature),
  };
}

/**
 * Create a new ES256 passkey for the server's challenge (enrollment or
 * adding one). `residentKey` "discouraged" fits keys that are always asked
 * for by id, and keys that store none, such as Ledger's.
 */
export async function createPasskey(options: CreateOptions, residentKey: ResidentKeyRequirement = "preferred") {
  if (!window.PublicKeyCredential) throw new Error("This browser has no passkey support.");
  let credential: PublicKeyCredential;
  try {
    credential = (await navigator.credentials.create({
      publicKey: {
        challenge: unb64(options.challenge),
        rp: options.rp,
        user: { id: unb64(options.user.id), name: options.user.name, displayName: options.user.display_name },
        pubKeyCredParams: [{ type: "public-key", alg: -7 }],
        timeout: options.timeout,
        attestation: "none",
        authenticatorSelection: { residentKey, userVerification: "required" },
        excludeCredentials: options.allow_credentials.map((id) => ({ type: "public-key", id: unb64(id) })),
      },
    })) as PublicKeyCredential;
  } catch (error) {
    throw explain(error);
  }
  const response = credential.response as AuthenticatorAttestationResponse;
  const publicKey = response.getPublicKey();
  if (!publicKey) throw new Error("This browser did not return the passkey's public key. Use a current browser.");
  return {
    id: b64(credential.rawId),
    client_data_json: b64(response.clientDataJSON),
    authenticator_data: b64(response.getAuthenticatorData()),
    public_key_spki: b64(publicKey),
    public_key_algorithm: response.getPublicKeyAlgorithm(),
  };
}
