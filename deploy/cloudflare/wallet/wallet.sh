#!/bin/bash
# Runs inside the container, called by the front door (wallet.js).
#   wallet.sh run            start the wallet; the state is already unpacked
#   wallet.sh pack           write the state to standard output
#   wallet.sh unpack         read the state from standard input
set -euo pipefail
export OIC_HOME=/var/lib/oic
case ${1:-} in
  unpack) tar -xzf - -C "$OIC_HOME" ;;
  pack)
    # A wallet that is still being created has nothing to keep: if it stops
    # now, the next start creates it afresh.
    [[ -f $OIC_HOME/state/ready.json ]] || { echo 'the wallet is still being created' >&2; exit 3; }
    # Stopped, the files stand still: a copy is then what a power cut would
    # leave, which every store here already recovers from.
    signal() {
      # One name at a time: pkill matches at most 15 characters. 1 means none runs.
      for name in oic-local-stack node 'next-server.*'; do pkill "-$1" -x "$name" || [[ $? == 1 ]]; done
    }
    trap 'signal CONT' EXIT
    signal STOP
    tar -czf - -C "$OIC_HOME" --exclude=./run --exclude=./approval-web . ;;
  run)
    export OIC_RELEASE=1 OIC_PREBUILT=1
    # HTTPS out of the container is answered with this authority (wallet.js).
    export NODE_EXTRA_CA_CERTS=/etc/cloudflare/certs/cloudflare-containers-ca.crt
    # Each chain gets a loopback port, from 9901 up, that leads to the front door.
    read -ra hosts <<<"${OIC_GATE_HOSTS:?}"
    node "$(dirname "$0")/forward.mjs" 9901 "${hosts[@]}" &
    # The wallet stops when a chain refuses its first call, so wait for the last port.
    for _ in $(seq 100); do
      (exec 3<>"/dev/tcp/127.0.0.1/$((9900 + ${#hosts[@]}))") 2>/dev/null && break
      sleep 0.1
    done
    # The services listen on loopback; these two let the front door in.
    socat TCP-LISTEN:8174,fork,reuseaddr TCP:127.0.0.1:4174 &
    socat TCP-LISTEN:8188,fork,reuseaddr TCP:127.0.0.1:8788 &
    ln -sfn /srv/approval-web "$OIC_HOME/approval-web"
    /opt/oic/scripts/oic-up.sh init
    /opt/oic/scripts/oic-up.sh stack &
    /opt/oic/scripts/oic-up.sh console &
    wait -n # any of them stopping stops the wallet
    exit 1 ;;
  *) echo 'usage: wallet.sh run|pack|unpack' >&2; exit 2 ;;
esac
