#!/usr/bin/env bash
# Installs the wallet on a fresh Debian 12 server, as root, from a source tree
# at /opt/oic. Safe to rerun: it rebuilds and never touches wallet state. It
# does not create the wallet; see README.md for that step.
set -euo pipefail
[[ $EUID == 0 && -f /opt/oic/Cargo.toml ]] || { echo 'Run as root with the source tree at /opt/oic.' >&2; exit 1; }
export DEBIAN_FRONTEND=noninteractive
install -d -m 0755 /etc/apt/keyrings
apt-get update -q
apt-get install -yq curl gpg ca-certificates
curl -fsSL https://deb.nodesource.com/gpgkey/nodesource.gpg.key | gpg --dearmor --yes -o /etc/apt/keyrings/nodesource.gpg
echo 'deb [signed-by=/etc/apt/keyrings/nodesource.gpg] https://deb.nodesource.com/node_22.x nodistro main' > /etc/apt/sources.list.d/nodesource.list
curl -fsSL https://pkg.cloudflare.com/cloudflare-main.gpg -o /etc/apt/keyrings/cloudflare-main.gpg
echo 'deb [signed-by=/etc/apt/keyrings/cloudflare-main.gpg] https://pkg.cloudflare.com/cloudflared any main' > /etc/apt/sources.list.d/cloudflared.list
apt-get update -q
apt-get install -yq build-essential pkg-config cmake clang mold jq sqlite3 nodejs cloudflared unattended-upgrades

id oic >/dev/null 2>&1 || useradd --system --create-home --home-dir /home/oic --shell /usr/sbin/nologin oic
install -d -m 0700 -o oic -g oic /var/lib/oic
install -d -m 0700 /etc/oic
[[ -f /etc/oic/wallet.env ]] || install -m 0600 /opt/oic/deploy/gcp/wallet.env.example /etc/oic/wallet.env
chown -R oic:oic /opt/oic
as_oic() { runuser -u oic -- env HOME=/home/oic PATH="/home/oic/.cargo/bin:$PATH" OIC_HOME=/var/lib/oic OIC_RELEASE=1 CARGO_BUILD_JOBS="$(nproc)" "$@"; }
[[ -x /home/oic/.cargo/bin/rustup ]] || as_oic bash -c 'curl --proto "=https" --tlsv1.2 -fsSL https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain none'
as_oic /opt/oic/scripts/oic-up.sh build
# The service user runs this code but cannot change it.
chown -R root:root /opt/oic
chmod -R a+rX /opt/oic # oic-up.sh builds with umask 077; nothing here is secret
install -d -o oic -g oic /opt/oic/apps/console/.next/cache

install -m 0644 /opt/oic/deploy/gcp/units/* /etc/systemd/system/
systemctl daemon-reload
echo 'Installed. Next: fill in /etc/oic/wallet.env, then create the wallet (deploy/gcp/README.md).'
