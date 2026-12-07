/**
 * Test helper: a software ES256 passkey that answers the console's
 * WebAuthn options the way a browser and authenticator would, so route
 * tests exercise real signature, origin, RP ID, flag and counter checks.
 *
 * How to use: `const key = new SoftPasskey()`, then pass
 * `key.create(challenge)` as the registration `credential` and
 * `key.get(challenge)` as an assertion. `origin` and `rpId` default to the
 * console's `http://localhost:4174` and `localhost`.
 *
 * Verify: `npm test -- --test-name-pattern passkey` in `apps/console`.
 */
import { createHash, generateKeyPairSync, randomBytes, sign } from "node:crypto";

const sha256 = (data: Buffer | string) => createHash("sha256").update(data).digest();

export class SoftPasskey {
  readonly id = randomBytes(16);
  private readonly keys = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  counter = 0;
  constructor(
    readonly origin = "http://localhost:4174",
    readonly rpId = "localhost",
  ) {}

  private clientData(type: string, challenge: string) {
    return Buffer.from(JSON.stringify({ type, challenge, origin: this.origin, crossOrigin: false }));
  }

  /** A `navigator.credentials.create` response for `challenge`. */
  create(challenge: string, flags = 0x45) {
    const auth = Buffer.concat([
      sha256(this.rpId),
      Buffer.from([flags]),
      Buffer.alloc(4),
      Buffer.alloc(16),
      Buffer.from([0, this.id.length]),
      this.id,
    ]);
    return {
      id: this.id.toString("base64url"),
      client_data_json: this.clientData("webauthn.create", challenge).toString("base64url"),
      authenticator_data: auth.toString("base64url"),
      public_key_spki: this.keys.publicKey.export({ format: "der", type: "spki" }).toString("base64url"),
      public_key_algorithm: -7,
    };
  }

  /** A `navigator.credentials.get` response for `challenge`; the counter rises each call. */
  get(challenge: string, flags = 0x05) {
    this.counter += 1;
    const count = Buffer.alloc(4);
    count.writeUInt32BE(this.counter);
    const auth = Buffer.concat([sha256(this.rpId), Buffer.from([flags]), count]);
    const clientData = this.clientData("webauthn.get", challenge);
    const signature = sign("sha256", Buffer.concat([auth, sha256(clientData)]), { key: this.keys.privateKey, dsaEncoding: "der" });
    return {
      id: this.id.toString("base64url"),
      client_data_json: clientData.toString("base64url"),
      authenticator_data: auth.toString("base64url"),
      signature: signature.toString("base64url"),
    };
  }
}
