#!/usr/bin/env bash
# How to go from a fresh checkout to a running local custody stack with the
# console open, in one command. Not audited; never use with real funds.
#
#   scripts/oic-up.sh           build, bootstrap once, start, open the console
#   scripts/oic-up.sh status    show what runs and where
#   scripts/oic-up.sh down      stop what `up` started
#   scripts/oic-up.sh stack     foreground stack + approver (for .amp/services.yaml)
#   scripts/oic-up.sh console   foreground console (for .amp/services.yaml)
#
# What `up` does, each step skipped when already done:
#   1. Installs the pinned Rust toolchain (1.95.0, with wasm32), wasm-bindgen
#      0.2.117 and the console's npm packages, then builds oic-local-stack,
#      oic-approve, the browser approver bundle and the console.
#   2. First run only: asks for a new approver passphrase at a hidden prompt
#      (or reads OIC_APPROVAL_PASSPHRASE), creates the encrypted approver key,
#      runs the key ceremony (testnet, about 4 minutes) and bootstraps.
#      The passphrase is never stored; you type it again only in the approver
#      page, which decrypts the key in the browser.
#   3. Starts the custody API on 127.0.0.1:8787, the approver on
#      127.0.0.1:8788 (its own origin) and the console on 127.0.0.1:4174,
#      then opens http://localhost:4174/setup (localhost, not the IP:
#      console passkeys are registered for localhost).
#
# Settings (environment):
#   OIC_NETWORK          testnet (default: Sepolia, Solana devnet, Bitcoin
#                        signet) or simulator (local chains; CI and offline).
#   OIC_HOME             install directory; default
#                        ~/.local/share/oic-$OIC_NETWORK.
#   OIC_APPROVAL_PASSPHRASE  first-run passphrase when there is no terminal.
#   OIC_CONSOLE_PUBLIC_ORIGIN, OIC_APPROVER_PUBLIC_ORIGIN  extra origins for
#                        a forwarding proxy (Amp portal, Codespaces).
#   OIC_NO_OPEN=1        do not open a browser.
# The console reads OIC_CONSOLE_APPROVER_ORIGIN (default
# http://127.0.0.1:8788) for its "Open in approver" links.
#
# Verify: scripts/oic-up.sh status prints "custody API: up", "approver: up"
# and "console: up", and http://localhost:4174/setup shows the console's
# setup checklist.
set -euo pipefail
umask 077
root=$(realpath "$(dirname "${BASH_SOURCE[0]}")/..")
network=${OIC_NETWORK:-testnet}
[[ $network == testnet || $network == simulator ]] || { echo "OIC_NETWORK must be testnet or simulator" >&2; exit 2; }
home=${OIC_HOME:-$HOME/.local/share/oic-$network}
mkdir -p "$home/run" && home=$(realpath "$home")
web=$home/approval-web
console_dir=$root/apps/console
toolchain=1.95.0

say() { printf '\033[1m==>\033[0m %s\n' "$*" >&2; }
need() { command -v "$1" >/dev/null || { echo "Missing $1. $2" >&2; exit 1; }; }

build() {
  need cargo 'Install Rust from https://rustup.rs, then run this again.'
  need node 'Install Node.js 22 (https://nodejs.org), then run this again.'
  need jq 'Install jq (apt install jq / brew install jq), then run this again.'
  need curl 'Install curl, then run this again.'
  if ! rustup run "$toolchain" rustc --version >/dev/null 2>&1 || ! rustup +"$toolchain" target list --installed | grep -q wasm32-unknown-unknown; then
    say "Installing Rust $toolchain with the wasm32 target"
    rustup toolchain install "$toolchain" --profile minimal --target wasm32-unknown-unknown
  fi
  if [[ $(wasm-bindgen --version 2>/dev/null) != 'wasm-bindgen 0.2.117' ]]; then
    say 'Installing wasm-bindgen-cli 0.2.117 (once, a few minutes)'
    cargo +"$toolchain" install wasm-bindgen-cli --version 0.2.117 --locked
  fi
  say 'Building the custody stack and approver tools'
  local flags=''
  command -v mold >/dev/null && flags='-C link-arg=-fuse-ld=mold'
  cargo +"$toolchain" fetch --locked --manifest-path "$root/Cargo.toml" >/dev/null 2>&1 || true
  RUSTFLAGS=$flags CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-2} cargo +"$toolchain" build --locked --offline \
    --manifest-path "$root/Cargo.toml" --target-dir "$root/target" -p oic-service-local-stack -p oic-approval-client
  say 'Building the browser approver (wasm)'
  OIC_RUST_TOOLCHAIN=+$toolchain bash "$root/scripts/local-stack/build-approval-web.sh" "$web" >/dev/null
  if [[ ! -d $console_dir/node_modules ]]; then
    say 'Installing console packages'
    (cd "$console_dir" && npm ci --no-audit --no-fund >/dev/null)
  fi
  if [[ ! -f $console_dir/.next/BUILD_ID ]] || [[ -n $(find "$console_dir/src" -newer "$console_dir/.next/BUILD_ID" -print -quit) ]]; then
    say 'Building the console'
    (cd "$console_dir" && npm run build >/dev/null)
  fi
}

bootstrap() {
  [[ -f $home/state/ready.json ]] && return
  local key=$home/independent/approver.json
  if [[ ! -f $key ]]; then
    if [[ -z ${OIC_APPROVAL_PASSPHRASE:-} ]]; then
      [[ -r /dev/tty ]] || { echo "First run needs an approver passphrase: set OIC_APPROVAL_PASSPHRASE (an Amp or Codespaces secret) or run scripts/oic-up.sh in a terminal." >&2; exit 1; }
      say 'Choose the approver passphrase (12+ characters). You type it again only in the approver page.'
      read -r -s -p 'New approver passphrase: ' OIC_APPROVAL_PASSPHRASE </dev/tty; echo >&2
      read -r -s -p 'Type it again: ' again </dev/tty; echo >&2
      [[ $OIC_APPROVAL_PASSPHRASE == "$again" ]] || { echo 'The two entries differ; run this again.' >&2; exit 1; }
      unset again
    fi
    (( $(printf %s "$OIC_APPROVAL_PASSPHRASE" | wc -c) >= 12 )) || { echo 'The passphrase needs at least 12 bytes.' >&2; exit 1; }
    mkdir -p "$home/independent"
    OIC_LOCAL_APPROVAL_PASSPHRASE=$OIC_APPROVAL_PASSPHRASE "$root/target/debug/oic-approve" keygen --out "$key" \
      --credential-id independent-approver --role treasury_approver --passphrase-env OIC_LOCAL_APPROVAL_PASSPHRASE >/dev/null
  fi
  unset OIC_APPROVAL_PASSPHRASE
  if [[ $network == testnet ]]; then
    say 'Running the testnet key ceremony (first run only, about 4 minutes)'
    "$root/target/debug/oic-local-stack" keys --state "$home/state" >/dev/null
  fi
  say "Bootstrapping the $network installation"
  "$root/target/debug/oic-local-stack" bootstrap --network "$network" --state "$home/state" --handoff "$home/handoff" \
    --approver-public-key "$(jq -er .public_key_hex "$key")" >/dev/null
}

run_stack() {
  local public=()
  [[ -n ${OIC_APPROVER_PUBLIC_ORIGIN:-} ]] && public=(--approver-public-origin "$OIC_APPROVER_PUBLIC_ORIGIN")
  rm -f "$home/run/server.json"
  exec "$root/target/debug/oic-local-stack" start --state "$home/state" --listen 127.0.0.1:8787 \
    --ready-file "$home/run/server.json" --approver-listen 127.0.0.1:8788 --approver-web "$web" "${public[@]}"
}

run_console() {
  for _ in $(seq 120); do [[ -f $home/handoff/console.env ]] && break; sleep 2; done
  set -a; . "$home/handoff/console.env"; set +a
  OIC_CONSOLE_CUSTODY_READ_TOKEN=$(jq -er .token "$home/handoff/reader.json")
  export OIC_CONSOLE_CUSTODY_READ_TOKEN OIC_CONSOLE_STATE_DIR=$home/console OIC_CONSOLE_ORIGIN=http://127.0.0.1:4174
  # Governance (freeze, halt, proposals) and webhook screens; installs from
  # before these handoff files existed leave the screens saying what is missing.
  [[ -f $home/handoff/administrator.json ]] && export OIC_CONSOLE_CUSTODY_ADMIN_TOKEN=$(jq -er .token "$home/handoff/administrator.json")
  [[ -f $home/handoff/auditor.json ]] && export OIC_CONSOLE_CUSTODY_AUDIT_TOKEN=$(jq -er .token "$home/handoff/auditor.json")
  export OIC_CONSOLE_APPROVER_ORIGIN=${OIC_CONSOLE_APPROVER_ORIGIN:-http://127.0.0.1:8788}
  mkdir -p "$home/console"
  cd "$console_dir" && exec node_modules/.bin/next start --hostname 127.0.0.1 --port 4174
}

# Any HTTP answer counts: custody routes answer 401 without a token.
up_now() { [[ $(curl -s -o /dev/null -w '%{http_code}' --max-time 2 "$1" 2>/dev/null) != 000 ]]; }

status() {
  local ok=0
  for s in 'custody API|http://127.0.0.1:8787/local/v1/catalog' 'approver|http://127.0.0.1:8788/' 'console|http://127.0.0.1:4174/setup'; do
    if up_now "${s#*|}"; then echo "${s%%|*}: up   ${s#*|}"; else echo "${s%%|*}: down"; ok=1; fi
  done
  echo "install: $home ($network)"
  return $ok
}

# Start `name` for this install unless its own process already runs. A
# listener on its ports that this install did not start (another
# OIC_NETWORK or OIC_HOME, or an orb service) is refused: the console would
# otherwise drive that other installation.
start_bg() {
  local name=$1 port ports
  if [[ -f $home/run/$name.pid ]] && kill -0 "$(cat "$home/run/$name.pid")" 2>/dev/null; then return; fi
  [[ $name == stack ]] && ports='8787 8788' || ports='4174'
  for port in $ports; do
    if up_now "http://127.0.0.1:$port/"; then
      echo "Port $port already answers, but not for $home ($network). Stop the other installation first (OIC_NETWORK=<its network> scripts/oic-up.sh down, or amp orb service stop), then run this again." >&2
      exit 1
    fi
  done
  setsid bash "$root/scripts/oic-up.sh" "$name" >"$home/run/$name.log" 2>&1 < /dev/null &
  echo $! >"$home/run/$name.pid"
}

# Wait until `url` answers while this install's `name` process still runs;
# a process that exited (a port taken after the check, a build error) fails.
wait_for() {
  local pid; pid=$(cat "$home/run/$1.pid")
  for _ in $(seq 90); do
    kill -0 "$pid" 2>/dev/null || break
    up_now "$2" && return
    sleep 1
  done
  echo "$1 did not start; see $home/run/$1.log" >&2; tail -20 "$home/run/$1.log" >&2; exit 1
}

case ${1:-up} in
  stack) build; bootstrap; run_stack ;;
  console) run_console ;;
  status) status ;;
  down)
    for name in console stack; do
      [[ -f $home/run/$name.pid ]] && kill -- -"$(cat "$home/run/$name.pid")" 2>/dev/null || true
      rm -f "$home/run/$name.pid"
    done
    say 'Stopped.' ;;
  up)
    build; bootstrap
    start_bg stack; wait_for stack http://127.0.0.1:8788/
    start_bg console; wait_for console http://127.0.0.1:4174/setup
    status
    # The console writes its one-time administrator code when its store
    # first opens; print it here, in the operator's own terminal.
    curl -s -o /dev/null --max-time 5 http://127.0.0.1:4174/console-api/v1/session || true
    if [[ -f $home/console/bootstrap-code ]]; then
      say "First console sign-in: bootstrap code $(cat "$home/console/bootstrap-code") (single use)"
    fi
    echo 'Not audited; never use with real funds.'
    # Passkeys are registered for localhost and browsers refuse them on
    # an IP origin, so open the console by name; it still listens on
    # 127.0.0.1 only.
    url=http://localhost:4174/setup
    say "Console: $url"
    if [[ -z ${OIC_NO_OPEN:-} ]]; then
      { command -v open || command -v xdg-open; } >/dev/null 2>&1 && { open "$url" 2>/dev/null || xdg-open "$url" 2>/dev/null || true; } >/dev/null &
    fi ;;
  *) sed -n '2,10p' "$0" >&2; exit 2 ;;
esac
