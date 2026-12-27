#!/usr/bin/env bash
# Gathers the prebuilt linux/amd64 files for the Dockerfile, where
# `scripts/oic-up.sh build` made them with OIC_RELEASE=1 and this OIC_HOME.
#   OIC_HOME=... deploy/cloudflare/wallet/image.sh OUTPUT
set -euo pipefail
root=$(realpath "$(dirname "${BASH_SOURCE[0]}")/../../..")
out=${1:?usage: image.sh OUTPUT}
web=${OIC_HOME:?}/approval-web
mkdir -p "$out/opt/oic/target/release" "$out/opt/oic/apps/console" "$out/opt/oic/deploy/cloudflare/wallet"
cp "$root/target/release/"{oic-local-stack,oic-approve} "$out/opt/oic/target/release/"
cp -R "$root/scripts" "$out/opt/oic/"
cp "$root/deploy/cloudflare/wallet/wallet.sh" "$out/opt/oic/deploy/cloudflare/wallet/"
tar -C "$root/apps/console" -cf - --exclude=.next/cache .next public package.json package-lock.json next.config.ts node_modules | tar -xf - -C "$out/opt/oic/apps/console"
cp -R "$web" "$out/approval-web"
cp "$root/deploy/cloudflare/wallet/Dockerfile" "$out/"
chmod -R a+rX "$out"
