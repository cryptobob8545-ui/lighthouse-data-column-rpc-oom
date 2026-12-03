# Lighthouse data-column RPC OOM (v8.3.3)

**Six ordinary peers OOM-killed an unmodified Lighthouse v8.3.3 beacon node in about 21 seconds.** The target had a 16,000,000,000-byte Lighthouse memory limit; Docker recorded `OOMKilled=true` and exit 137 while an independent control kept running. A separate private run OOM-killed Lighthouse with **12 peers under a 32,000,000,000-byte limit shared by Lighthouse and Geth**, with no Lighthouse-only cap. Lighthouse alone reached a sampled 29.72 GiB in that run.

This is a **credible mainnet availability risk** for a major Ethereum consensus client. The sender uses ordinary, unprivileged peers and standard data-column request protocols against a stock release and an ordinary custody node. It needs no validator key or target administrative access. Repeating the failure across many nodes could disrupt consensus participation. We deliberately measured the OOM only on private networks; the six- and twelve-peer results are measured outcomes, while mainnet-scale impact is an inference.

## What fails

The six-peer reproduction schedules alternating `DataColumnsByRoot` and `DataColumnsByRange` requests for retained data. Each peer attempts two of each; the later pair is delayed while response streams drain slowly. The target was killed after 22 of 24 scheduled transmissions. With the recorded dense fixture, responses from several peers overlap in memory until the target is killed. The fixture has 21 blobs in 127 of 128 slots, and the target is an ordinary non-supernode that serves a persisted custody column.

The v8.3.3 [ByRoot handler](https://github.com/sigp/lighthouse/blob/v8.3.3/beacon_node/network/src/network_beacon_processor/rpc_methods.rs#L826) iterates every requested root and column and emits each returned sidecar. The [request counter](https://github.com/sigp/lighthouse/blob/v8.3.3/beacon_node/lighthouse_network/src/rpc/methods.rs#L589) sums requested entries, and the [RPC connection handler](https://github.com/sigp/lighthouse/blob/v8.3.3/beacon_node/lighthouse_network/src/rpc/handler.rs#L339) appends outgoing responses to `pending_items`. The per-request and per-peer limits did not prevent the measured cross-peer OOM. The exact allocation owner in the post-patch OOM has not been isolated, so this report does not claim the old advisory queue survived its fix.

Source-level contrast: [Teku](https://github.com/Consensys/teku/blob/7fae7891ead9815b62feefc726fcc12942deaf55/networking/eth2/src/main/java/tech/pegasys/teku/networking/eth2/rpc/beaconchain/methods/DataColumnSidecarsByRootMessageHandler.java) chains retrieval to the response future, while [Nimbus](https://github.com/status-im/nimbus-eth2/blob/657beb3d6e13fcfddb1a7ca2dbd2d3d0516f8ca8/beacon_chain/sync/sync_protocol.nim) awaits quota and each sidecar write. Those are useful backpressure patterns, not a claim that either client is immune to a comparable workload; we did not run matched cross-client OOM tests.

## Reproduce and verify

The sender, pinned private-network configuration, and scripts are in this repository. [REPRODUCE.md](REPRODUCE.md) gives the exact six-peer schedule and setup. The sender accepts only a loopback target; its relay accepts only private IPv4 backends. The harness obtains the target from its own Kurtosis enclave.

The [six-peer evidence](evidence/README.md) includes the saved run parameters and OOM verdict. A [fresh end-to-end replay from this repository](evidence/verification-2026-12-03/README.md) reproduced the six-peer OOM with 128 dense blocks and 22 transmitted requests. The 32 GB result is a separate test using the same mixed-request family; its raw harness is not part of this six-peer package.

The tested target was `sigp/lighthouse@sha256:53f9063d98c3d3a2d290207873f019ea2298cfc02f8cd58d87c33b04aab856d1` (`Lighthouse/v8.3.3-57c2abc`). The 16 GB Lighthouse cap is an explicit test allocation, not a split mandated by [EIP-7870](https://eips.ethereum.org/EIPS/eip-7870#memory), which recommends 32 GB for a combined EL+CL full node.
