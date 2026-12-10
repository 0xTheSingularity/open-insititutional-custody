#!/usr/bin/env bash
# Build the super wallet device module for the browser (not audited; never
# use with real funds): a release wasm32 build of oic-super-wallet-device,
# then `wasm-bindgen --target web` into <output-directory>/pkg:
#   oic_super_wallet_device.js, oic_super_wallet_device_bg.wasm (+ .d.ts files)
# and <output-directory>/SHA256SUMS over the .js and .wasm.
#
# Usage: apps/super-wallet-device/build-web.sh /absolute/output-directory
# Honors CARGO_TARGET_DIR (default: <repo>/target). Installs
# wasm-bindgen-cli 0.2.117 with cargo when it is missing.
#
# Verify: apps/super-wallet-device/build-web.sh /tmp/sw-web && node apps/super-wallet-device/web/smoke.mjs /tmp/sw-web/pkg
set -euo pipefail
if [[ $# != 1 ]]; then
  echo "usage: $0 /absolute/output-directory" >&2
  exit 2
fi
root=$(realpath "$(dirname "${BASH_SOURCE[0]}")/../..")
out=$(realpath -m "$1")
target=${CARGO_TARGET_DIR:-$root/target}
if [[ $(wasm-bindgen --version 2>/dev/null) != 'wasm-bindgen 0.2.117' ]]; then
  cargo install wasm-bindgen-cli --version 0.2.117 --locked
fi
[[ $(wasm-bindgen --version) == 'wasm-bindgen 0.2.117' ]] || { echo 'wasm-bindgen-cli 0.2.117 required (the crate pins wasm-bindgen =0.2.117)' >&2; exit 1; }
mkdir -p "$out/pkg"
RUSTFLAGS="--remap-path-prefix=$root=/workspace" \
  cargo build --manifest-path "$root/Cargo.toml" -p oic-super-wallet-device \
  --lib --release --target wasm32-unknown-unknown --target-dir "$target" --locked
wasm-bindgen "$target/wasm32-unknown-unknown/release/oic_super_wallet_device.wasm" \
  --target web --out-dir "$out/pkg" --out-name oic_super_wallet_device
(
  cd "$out"
  sha256sum pkg/oic_super_wallet_device.js pkg/oic_super_wallet_device_bg.wasm > SHA256SUMS
)
echo "Built $out/pkg. Not audited; never use with real funds."
