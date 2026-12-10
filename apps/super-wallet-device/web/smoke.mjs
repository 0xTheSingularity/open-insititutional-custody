// Smoke test of the built module in Node (not audited; never use with real
// funds). Loads pkg/ with initSync and the wasm bytes, then prints the PRF
// salt, a registration, and the refusal of a short PRF output.
//
// Usage: node apps/super-wallet-device/web/smoke.mjs /absolute/output-directory/pkg
// Verify: apps/super-wallet-device/build-web.sh /tmp/sw-web && node apps/super-wallet-device/web/smoke.mjs /tmp/sw-web/pkg
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';

const pkg = process.argv[2];
if (!pkg) {
  console.error('usage: node smoke.mjs /absolute/output-directory/pkg');
  process.exit(2);
}
const sw = await import(pathToFileURL(join(pkg, 'oic_super_wallet_device.js')).href);
sw.initSync({ module: readFileSync(join(pkg, 'oic_super_wallet_device_bg.wasm')) });

const root = sw.root_from_solana_wallet('7EcDhSYGxXyscszYEp35KHN8vvw3svAuLKTzXwCFLtV');
const salt = Buffer.from(sw.prf_salt(root)).toString('hex');
const secret = sw.UserSecret.from_prf_output(root, new Uint8Array(32).fill(9));
const registration = JSON.parse(secret.register());
const userPoint = secret.user_point();
let refused;
try {
  sw.UserSecret.from_prf_output(root, new Uint8Array(31));
} catch (e) {
  refused = JSON.parse(e);
}
console.log(JSON.stringify({ root, prf_salt: salt, user_point: userPoint, registration, short_prf_output: refused }, null, 2));
secret.free();
const ok = registration.root_id === root && registration.user_point === userPoint && /^0x[0-9a-f]{128}$/.test(registration.proof) && refused?.code === 'INVALID_REQUEST';
if (!ok) {
  console.error('smoke check failed');
  process.exit(1);
}
