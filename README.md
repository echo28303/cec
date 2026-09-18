# CEC-v0 local reference implementation

Experimental local implementation of the original [specification](../CEC-v0-Specification-Pack/README.md) plus the owner-authorized [Ironwood revision](../cec-support/decisions/IRONWOOD-V3-PROFILE-REVISION.md), under the [full-build contract](../IMPLEMENTATION_PROMPT.md). The existing goal remains P0–P6 and all required A0–A5 evidence. No real funds or public deployment.

The active implementation uses **CEC-IRONWOOD-V3** with `BundleVersion::ironwood_v3()`, V3 notes, the derived PostNu6_3 circuit, ordinary flags7 and genesis flags6. Native artifacts and genuine vectors are regenerated. The locked release build, all12 native crypto tests,19 finite-model cases and an early fresh four-validator payment/re-spend/restart/signed-replay lifecycle have passed their recorded scopes. **Ironwood A0–A3 have passed, including live pending-wallet restoration and exact-byte retry. A4/A5 remain unfinished.** Required fuzz execution retains its service blocker. [Current evidence and exact remaining work](../cec-support/reports/IMPLEMENTATION_STATUS.md).

The native and durable microbenchmarks now have accepted Ironwood evidence. All eight bounded synchronization cases passed across CEC and BFT control: successful recovery, unavailable sources, withheld blocks, and rejection of an altered-anchor input with an invalid proof. The positive cases also exercised recipient re-spending; each case retains signed replay, process cleanup and zero-swap evidence. CEC peer-network adversarial coverage, required fuzzing, and repeated matched workload experiments remain unfinished; these component results do not complete A4 or A5.

The six negative synchronization cases now also have [stopped-state audits](../cec-support/reports/IRONWOOD-STOPPED-SYNC-AUDIT-01.md): all 24 complete writer histories passed, with unchanged reservation journals and no durable admission of the rejected payments. Where the stopped checkpoint height exceeds the earlier signed replay, that later height is not claimed as signed-replayed.

The first fresh independent-payment pilots passed for both CEC and BFT control: one warmup and three measured payments per mode, all independently verified, checkpointed and spendable. Both runs are stopped, and their eight-wallet export scans passed. These small loopback pilots retain incomplete network-byte accounting and are not a repeated performance comparison. [Exact pilot evidence and limits](../cec-support/reports/IRONWOOD-A5-INDEPENDENT-PILOT-01.md).

The fresh namespace pair05 passed for both modes after correcting a forwarding-port collision with libp2p port reuse. Each completed one warmup and three measured real-wallet payments, with independent recipient verification, checkpoint spendability, four signed H7 replays and complete network accounting. All native processes and services are closed; export scans using all 16 wallets passed with unchanged histories and zero swap. This is a small pilot, not the repeated A5 comparison; ancillary work overlapped the control interval. [Exact namespace evidence and limits](../cec-support/reports/IRONWOOD-A5-NAMESPACE-PILOT-05.md).

A subsequent configured-route recovery fix retains the current static peer address for each new application request after a transport failure. Ten transport tests and the canonical locked format/check/Clippy/workspace-test/release checks passed; the default workspace run has 164 passing tests and 27 explicitly ignored tests. Fresh [namespace pair06](../cec-support/reports/IRONWOOD-A5-NAMESPACE-PILOT-06.md) passed the same payment/replay/resource/export/privacy pilot on this build. It did not inject a failed dial. The original publication02 failure remains unresolved; the route fix alone does not establish its cause or disposition.

The namespace harness now has an explicit sequential adapter for the existing genuine end-to-end wallet driver and a separate sequential export schema. Dependent receive-to-re-spend checks retain the driver's private monetary and exact-input rules; concurrent arrival experiments continue to reject dependencies. Public component checks pass at their recorded source scope. Fresh native sequential qualification and the repeated matched A5 campaign remain pending.

Historical corrected-Orchard A0–A3 passes, unfinished A4/A5 work and old runs remain preserved. They do not count as Ironwood execution. New runs require fresh genesis, network identity, keys and state with matching frozen binaries/artifacts; never open or relabel an old database or wallet with the new build.

`cec-core` supplies canonical encoding, strict individual Ed25519 certificates and pure transitions. `cec-crypto` supplies the native Ironwood adapter using the upstream `orchard` library; `cec-ledger` supplies deterministic state and proof-checked genesis. `cec-store` provides durable signing history. `cec-abci` joins the pinned native engine and independently verifies signed replay. The network/node/API, [encrypted wallet](crates/cec-wallet/README.md) and [local lab](crates/cec-lab/README.md) retain their existing scope. A component test does not establish whole-network acceptance.

All builds, tests, models, proof generation and benchmarks require the verified RAM-only wrapper or an equivalent dedicated CEC service. For example, from this directory:

```sh
python3 -B scripts/cec-ram-only.py --label cec-format-check \
  --timeout 120 --memory-gib 4 --cpus 0-1 -- \
  cargo fmt --all -- --check
```

Use the [operator guide](../cec-support/reports/LOCAL_OPERATOR_GUIDE.md) and command evidence for bounded locked checks and fresh-run operation. Preserve whole-tree swap observations, exact exit statuses and source/build identities. A default workspace test skips required expensive tests; those need their separate genuine invocations. Do not blindly enable all features.

Private run data belongs in ignored `.local/`; reports and sanitized evidence belong in `../cec-support/`. Original specification files remain unchanged. Static membership, permanent contention stalls and checkpoint-based re-spending remain intentional limitations. Migration does not establish public-beta readiness or post-quantum recovery.
