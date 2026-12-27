#!/usr/bin/env bash
# Powers the wallet server off when nobody needs it. oic-sleep.timer runs it
# every five minutes. The server stays on while any transfer is unfinished,
# and for OIC_IDLE_MINUTES (30) after the last request through the tunnel.
# Anything it cannot read counts as "in use". Test: deploy/gcp/test-sleep.sh
set -euo pipefail
store=${OIC_HOME:?}/console/console.sqlite
run=${OIC_SLEEP_DIR:-/run/oic-sleep}
metrics=${OIC_TUNNEL_METRICS:-http://127.0.0.1:20241/metrics}
power_off=${OIC_POWER_OFF:-systemctl poweroff}
idle=$(( ${OIC_IDLE_MINUTES:-30} * 60 ))
mkdir -p "$run"
stay() { echo "staying on: $1"; exit 0; }

requests=$(curl -sf --max-time 5 "$metrics" | awk '$1 == "cloudflared_tunnel_total_requests" { print $2 }') || stay 'the tunnel does not answer'
[[ -n $requests ]] || stay 'the tunnel reports no request count'
if [[ $requests != "$(cat "$run/requests" 2>/dev/null)" ]]; then
  echo "$requests" > "$run/requests"
  stay 'somebody is using it'
fi
(( $(date +%s) - $(date -r "$run/requests" +%s) >= idle )) || stay 'used a short while ago'

# Stages as in apps/console/src/lib/transfer-worker.ts.
open=$(sqlite3 -readonly "$store" "SELECT count(*) FROM records WHERE kind = 'transfer-watch'
  AND coalesce(json_extract(value, '$.stage'), '') NOT IN ('final', 'failed', 'expired', 'cancelled')") || stay 'the transfer list is unreadable'
[[ $open == 0 ]] || stay "$open unfinished transfer(s)"
echo 'idle: powering off'
$power_off
