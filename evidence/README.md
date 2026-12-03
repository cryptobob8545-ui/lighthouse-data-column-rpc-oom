# Saved six-peer outcome

The included `six-peer-run.json`, `six-peer-summary.json`, six timestamped sender logs, and memory sample files are copied directly from the December 2, 2026 private run. The adjacent cgroup files show the read-back limits and the OOM event count change. `target-state.json` selects the relevant Docker fields from the full inspection to keep unrelated container metadata out of this repo. The full private evidence archive was SHA-256 `070596243fc00f62fe8e5aad0d8b5b1e411f2a8092943cbe0556f0206a27906f`; it also contains the complete Docker inspections and control logs. The archive is retained by the researcher and is not published here.

Stock target: `Lighthouse/v8.3.3-57c2abc`. Six distinct sender identities, 22 transmissions before kill; all six sent at least their first two requests. Docker reported target exit 137 and `OOMKilled=true`; the control API remained healthy. The first sender launch to kill was about 21.4 seconds. The last sampled combined cgroup use was 16.316 decimal GB. The test used a 16.000 decimal GB Lighthouse child cap and a 32.000 decimal GB combined EL+CL parent cap, with no swap.

A separate [fresh replay](verification-2026-12-03/README.md) from the public repository reproduced this result after the setup was made self-contained.
