#!/usr/bin/env bash
# How to build the browser approver the local stack serves on its own origin.
# Not audited; never use with real funds.
#
# Usage: scripts/local-stack/build-approval-web.sh OUTPUT_DIRECTORY
# Needs the wasm32-unknown-unknown target and wasm-bindgen-cli 0.2.117
# (cargo install wasm-bindgen-cli --version 0.2.117 --locked).
# Then: oic-local-stack start ... --approver-listen 127.0.0.1:8788 --approver-web OUTPUT_DIRECTORY
#
# Verify: OUTPUT_DIRECTORY holds index.html, app.js, style.css,
# pkg/oic_approval_web.js, pkg/oic_approval_web_bg.wasm and SHA256SUMS.
set -euo pipefail
root=$(realpath "$(dirname "${BASH_SOURCE[0]}")/../..")
mkdir -p "${1:?Usage: build-approval-web.sh OUTPUT_DIRECTORY}"
out=$(realpath "$1")
[[ $(wasm-bindgen --version) == 'wasm-bindgen 0.2.117' ]] || { echo 'wasm-bindgen-cli 0.2.117 required: cargo install wasm-bindgen-cli --version 0.2.117 --locked' >&2; exit 1; }
export CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-2}
toolchain=${OIC_RUST_TOOLCHAIN:-+1.95.0}
# No mold flag: wasm-ld links wasm32.
env RUSTFLAGS="--remap-path-prefix=$root=/workspace" cargo $toolchain build --manifest-path "$root/Cargo.toml" \
  --target-dir "$root/target" --offline -p oic-approval-web --lib --release --target wasm32-unknown-unknown
mkdir -p "$out/pkg" "$out/fonts"
wasm-bindgen "$root/target/wasm32-unknown-unknown/release/oic_approval_web.wasm" --target web --no-typescript --out-dir "$out/pkg" --out-name oic_approval_web
cp "$root/apps/approval-web/web/"{index.html,app.js,style.css} "$out/"
fonts=$root/apps/console/src/app/fonts
cp "$fonts/geist-latin-wght-normal.woff2" "$out/fonts/geist.woff2"
cp "$fonts/geist-mono-latin-wght-normal.woff2" "$out/fonts/geist-mono.woff2"
(cd "$out" && sha256sum index.html app.js style.css fonts/geist.woff2 fonts/geist-mono.woff2 pkg/oic_approval_web.js pkg/oic_approval_web_bg.wasm > SHA256SUMS)
echo "Built the browser approver in $out"
