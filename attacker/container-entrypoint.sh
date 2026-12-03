#!/bin/sh
set -eu

if [ "$#" -ne 12 ]; then
  echo "usage: container-entrypoint.sh <private-target-ip> <target-port> <peer-id> <topic> <head-root> <head-slot> <finalized-root> <finalized-epoch> <data-root> <column-index> <fixture-slot> <hold-seconds>" >&2
  exit 2
fi

target_host="$1"
target_port="$2"
peer_id="$3"
shift 3

python3 /opt/fef071/loopback_proxy.py \
  --listen-ip 127.0.0.1 \
  --listen-port 19000 \
  --target-host "$target_host" \
  --target-port "$target_port" \
  > /tmp/fef071-proxy.stdout 2> /tmp/fef071-proxy.stderr &
proxy_pid=$!
attacker_pid=""

cleanup() {
  if [ -n "$attacker_pid" ]; then
    kill -TERM "$attacker_pid" 2>/dev/null || true
  fi
  kill -TERM "$proxy_pid" 2>/dev/null || true
  wait "$proxy_pid" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

attempt=0
while [ "$attempt" -lt 100 ]; do
  if grep -qx '19000' /tmp/fef071-proxy.stdout 2>/dev/null; then
    break
  fi
  if ! kill -0 "$proxy_pid" 2>/dev/null; then
    cat /tmp/fef071-proxy.stderr >&2 || true
    exit 3
  fi
  attempt=$((attempt + 1))
  sleep 0.05
done
if ! grep -qx '19000' /tmp/fef071-proxy.stdout 2>/dev/null; then
  echo "loopback relay did not become ready" >&2
  exit 3
fi

/usr/local/bin/fef071-reviewer-attacker \
  "/ip4/127.0.0.1/tcp/19000/p2p/${peer_id}" "$@" &
attacker_pid=$!
status=0
wait "$attacker_pid" || status=$?
attacker_pid=""
cat /tmp/fef071-proxy.stderr >&2 || true
exit "$status"
