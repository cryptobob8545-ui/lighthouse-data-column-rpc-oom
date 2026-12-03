#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ENCLAVE_NAME="${ENCLAVE_NAME:-vec012private}"
RECORD_DIR="$ROOT/runs/$ENCLAVE_NAME"
CGROUP_DIR=/sys/fs/cgroup/vec012-target

for command in kurtosis docker python3 sudo; do
  command -v "$command" >/dev/null || { echo "missing prerequisite: $command" >&2; exit 2; }
done
[[ -d /sys/fs/cgroup && -f /sys/fs/cgroup/cgroup.controllers ]] || {
  echo "Linux cgroup v2 is required" >&2; exit 2;
}
if kurtosis enclave inspect "$ENCLAVE_NAME" >/dev/null 2>&1; then
  echo "enclave already exists: $ENCLAVE_NAME" >&2
  exit 2
fi
if [[ -e "$CGROUP_DIR" ]]; then
  echo "cgroup already exists: $CGROUP_DIR" >&2
  exit 2
fi

mkdir -p "$RECORD_DIR"
sudo mkdir "$CGROUP_DIR"
printf '%s\n' 32000000000 | sudo tee "$CGROUP_DIR/memory.max" >/dev/null
printf '%s\n' 0 | sudo tee "$CGROUP_DIR/memory.swap.max" >/dev/null

kurtosis run github.com/ethpandaops/ethereum-package@6.0.0 \
  --enclave "$ENCLAVE_NAME" --args-file "$ROOT/network_params.yaml" \
  2>&1 | tee "$RECORD_DIR/devnet-launch.log"

ENCLAVE_NAME="$ENCLAVE_NAME" REHOME_OUT_DIR="$RECORD_DIR/rehome" \
  python3 "$ROOT/prepare-target-cgroup.py"

target_id="$(docker ps -a \
  --filter "label=com.kurtosistech.enclave-name=$ENCLAVE_NAME" \
  --filter 'label=com.kurtosistech.id=cl-2-lighthouse-geth' \
  --format '{{.ID}}')"
[[ -n "$target_id" && "$target_id" != *$'\n'* ]] || {
  echo "expected one target Lighthouse container" >&2; exit 3;
}
docker update --memory 16000000000 --memory-swap 16000000000 "$target_id" \
  > "$RECORD_DIR/target-limit.txt"

echo "private target ready: $ENCLAVE_NAME"
echo "launch log: $RECORD_DIR/devnet-launch.log"
