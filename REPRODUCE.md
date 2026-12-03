# Reproduce the six-peer private-network result

Use a Linux host with rootful Docker, cgroup v2, a running Kurtosis engine, Foundry `cast`, `jq`, Python 3, and enough RAM for a 32 GB target group plus the producer, control, and six sender containers. The fresh replay used a 64 GB class Codespace host, Kurtosis CLI 1.23.0, Foundry `cast` 1.10.1, and ethereum-package 6.0.0. This is an intentional OOM test of a container in a **private Kurtosis network**.

1. Start the pinned network and rehome the ordinary target EL+CL into a verified 32,000,000,000-byte, zero-swap cgroup. The script then sets a separate 16,000,000,000-byte Lighthouse container cap. The producer and control stay outside the target group.

   ```sh
   ENCLAVE_NAME=vec012private ./prepare-private.sh
   ```

2. Run the saved six-peer schedule. The harness generates and checks a retained 128-slot data-column fixture, restarts only the target to use its persisted column, verifies the memory caps, and records the outcome under `runs/`.

   ```sh
   FEF071_OOM_ACK=I_ACCEPT_LOCAL_OOM \
   ENCLAVE_NAME=vec012private \
   DEVNET_LAUNCH_LOG="$PWD/runs/vec012private/devnet-launch.log" \
   TARGET_MEMORY_GIB=32 CL_MEMORY_LIMIT_BYTES=16000000000 \
   PEER_COUNT=6 REQUEST_PROFILE=mixed4 RANGE_EXTRA_BLOCKS=127 \
   SECOND_PAIR_DELAY_MS=10500 PEER_START_SPACING_MS=2000 \
   SLOW_READ_INTERVAL_MS=6000 SLOW_READ_BYTES=262144 \
   HOLD_SECONDS=40 WATCH_SECONDS=65 \
   ./run-private.sh
   ```

The fixture generator fills a 128-slot window; it normally takes roughly 25 minutes at 12 seconds per slot. The runner refuses to send requests unless at least 126 blocks in that window contain 21 blobs. The six peers then start two seconds apart. Each attempts `ByRoot`, `ByRange`, then another `ByRoot` and `ByRange` after the 10.5-second delay. Each request declares a 16,384-response maximum. The recorded target died after 22 of 24 scheduled transmissions. The result is a **PASS** only if Docker reports target `OOMKilled=true`, exit 137, the target API stops responding, the independent control API still answers, and at least one request was transmitted. Check `summary.json`, `run.json`, cgroup readbacks, and timestamped per-peer logs in the new `runs/<timestamp>/` directory.

The wrapper removes the private enclave on exit unless `KEEP_ENCLAVE=1` is set. Use a fresh Linux host for a clean replay. The package retains the exact tested sender source; only the old absolute Codespace log path and target-rehome output path were made portable. A replay may differ if the fixture fails to generate dense blocks, Docker or Kurtosis versions change, or memory accounting differs.
