#!/usr/bin/env bash
# Checks sleep.sh against a fake tunnel counter and store; powers nothing off.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd); d=$(mktemp -d); trap 'rm -rf "$d"' EXIT
mkdir -p "$d/console" "$d/run"
export OIC_HOME=$d OIC_SLEEP_DIR=$d/run OIC_TUNNEL_METRICS=file://$d/metrics OIC_POWER_OFF='echo POWER_OFF'
sql() { sqlite3 "$d/console/console.sqlite" "$1"; }
stage() { sql "DELETE FROM records; INSERT INTO records VALUES ('transfer-watch', 'a', '{\"stage\":\"$1\"}')"; }
expect() { local got; got=$(bash "$here/sleep.sh"); [[ $got == *"$1"* ]] || { echo "FAILED: $2: $got" >&2; exit 1; }; }
old() { touch -t 202001010000 "$d/run/requests"; }

expect 'does not answer' 'no tunnel'
echo 'cloudflared_tunnel_total_requests 7' > "$d/metrics"
expect 'using it' 'first look'
expect 'short while ago' 'recent use'
old; expect 'unreadable' 'no store'
sql 'CREATE TABLE records (kind TEXT, id TEXT, value TEXT)'
for s in waiting refused sent unclear; do stage $s; expect 'unfinished' "$s"; done
sql "UPDATE records SET value = '{}'"; expect 'unfinished' 'unknown stage'
for s in final failed expired cancelled; do stage $s; expect 'POWER_OFF' "$s"; done
echo 'cloudflared_tunnel_total_requests 8' > "$d/metrics"
expect 'using it' 'a new request'
echo 'sleep.sh: ok'
