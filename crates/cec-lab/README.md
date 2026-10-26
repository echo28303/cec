# Local CEC lab

`cec-lab` manages only generated CEC processes on literal loopback addresses.
The Rust binary supplies genuine genesis/wallet construction and independent
signed replay. Its Python driver supplies bounded local process orchestration.
No command deletes a run, signing history, key, database or wallet.

Build all workspace release binaries with the same locked graph. Their embedded
crypto provenance must match. The native engine and observer must already match
`artifacts/abci-engine-lock.json` and `artifacts/abci-observer-lock.json`. The
original schema checker uses the isolated `.local/schema-venv` created in P0.

```text
target/release/cec-lab doctor
target/release/cec-lab init --input crates/cec-lab/examples/local-plan.json --run-dir .local/runs/example
target/release/cec-lab start --run-dir .local/runs/example
target/release/cec-lab status --run-dir .local/runs/example
target/release/cec-lab verify --run-dir .local/runs/example
target/release/cec-lab scenario --run-dir .local/runs/example --name vertical
target/release/cec-lab scenario --run-dir .local/runs/example --name outage
target/release/cec-lab report --run-dir .local/runs/example
target/release/cec-lab stop --run-dir .local/runs/example
```

`scripts/cec-lab` provides the same commands. The compiled launcher authenticates
and holds the maintained driver for every command; it never dispatches a sibling
historical driver. A generated run pins immutable native engine, observer, node,
wallet, generator and Python driver artifacts under `bin/`. Current operation
requires the run's exact active profile, network identity, reviewed native guard
and resource envelope. Retired experiments remain historical evidence; this
checkout does not promise their executable compatibility.
Runtime paths are absolute. Each new run gets fresh separate CEC voting, native
CometBFT voting/P2P, libp2p transport and wallet keys. A new run directory must be
new or empty, owner-only, and inside this repository's ignored `.local` tree.
Initialization failures retain their complete partial state and an
`INIT-FAILED.json`; never retry initialization over that directory.
Generated node configurations require at least 1 GiB available on their database
filesystem before admitting new reservations. This is a local operational guard;
it does not change checkpoint validity or the signed descriptor.

New runs use `cec-node-config-v1`. Its required `anchor_sync` object binds the
fresh run ID, the absolute existing `validators/OPERATOR/native-guard` directory,
and every other validator's native P2P node ID and actual loopback RPC address.
A one-validator run has an empty source list. The driver derives this map from
the same complete roster used for native provisioning and configuration, rejects
duplicates, and rechecks the hashed map before a signing launch. This is a fixed
source configuration, not peer discovery. Current driver upgrades neither
migrate historical runs nor reconstruct private signing state.

The separate native synchronization experiment can generate a fresh four-validator
run with `init --native-peer-proxies`. This is a finite lab option; it does not
change the local plan schema or production node behavior. Initialization reserves
all 32 candidate ports together, then releases the temporary reservations. It
freezes 12 ordered source-to-target loopback P2P routes in
`native-peer-proxies.json` before native configuration binding and retains the
identical list and file hash in the final manifest. Each native node's three
`persistent_peers` entries use those proxy listeners; actual P2P binds and RPC
anchor sources stay unchanged. External advertisements, seeds and PEX stay off.
A later port collision causes the harness's listener binding to fail.

Initialization starts no proxy process. The separately reviewed sync harness
must own all listeners in its process and call
`run.attach_native_peer_proxies({(source_operator, target_operator): fd, ...})`
before `run.start()`. The driver checks all 12 socket types, listening states,
addresses, inode/device identities and the owning process/run/sentinel context,
then rechecks them before each launch. Ordinary CLI start of a proxied run fails
without that attachment. The harness owns forwarding, disconnects, process
recording and teardown; listeners remain open while it starts or restarts native
children. Socket attachment proves ownership and configuration, not successful
forwarding or synchronization. Use an ordinary fresh run for the standard CLI
start/scenario workflow.

`examples/local-plan.json` is an adjustable **local generation plan**, identified
as `cec-lab-plan-v0`. It selects validator count, wallet allocation requests,
consensus limits and local timers/resources. It is not the specification's
`cec-network-input-v0` schema. Initialization emits and strictly validates that
original resolved schema as `resolved-network-input.json`, using fresh generated
keys and native receivers. The unmodified copied schema and its original SHA-256
are retained under `schemas/`. Both the plan and resolved receiver/allocation
links remain private and are excluded from reports. The generator's read-only
`__plan INPUT` query validates and normalizes the plan before run creation,
resource-affinity changes or key provisioning; the retired output-path argument
is refused. Local timers and worker budgets remain operational settings.

Four- and nine-validator development configurations use this same checked plan
schema and derive exact rosters, quorum, genesis and endpoint bindings through
the common initializer. The explicitly selected `pndr-local-network-candidate`
feature admits four- and nine-validator PNDR local configurations through the
checked authorization path. This remains local experimental admission; a new
run requires its own scoped execution authority and matched source/artifacts.

The sample selects four validators, fee one atomic unit, two 100-unit genesis
notes each for Alice and Bob, and an initially unfunded recipient. Its fifteen-second
checkpoint timer gives the vertical/outage scenarios time to observe a verified
receipt before checkpoint inclusion; two- and six-second timers can miss that required
observation window. The timer is a local experiment setting. The sample selects
two wallet proof threads, one proof/verification/collector worker and one Go
worker per validator, with bounded queues. Change `validator_count` to one or
`mode` to `bft-control` in a new plan for the corresponding independent network.
These are experiment choices, not protocol constants. The generator has declared
operational caps of 16 validators, 2048 wallets, 2048 allocated outputs, 16 MiB
checkpoint data, 4096 replay heights and 1 GiB public history per observer.
All native/protocol size, amount, quorum, key, certificate and capacity rules
are independently enforced by the common libraries. A plan must also fit the
declared aggregate worker budget; not every combination of upper bounds fits.
The wallet bound supports 1000 funded sender wallets and 1000 initially
unfunded receiver wallets in one fresh development network. Names such as `S001`
and `R001` are accepted, must be unique, and do not share seeds or storage.

For opt-in Linux development timing, set `CEC_BENCH_TIMINGS_DIR` to an existing
canonical absolute private directory (mode `0700`) before initialization. The
generator creates a new mode-`0600` `generation-timings.json` there after successful
generation; it refuses an existing file. This private file contains aggregate
wallet/output counts and `CLOCK_MONOTONIC` nanosecond start/end/duration values
for purpose-tagged seed setup (including reserved distinct allocation receivers),
genesis funding (native proof construction and normal ledger validation), and
direct current wallet initialization. The generator records the last phase as
pending until the orchestrator assembles the native genesis and completes every
`runtime-initialize --offline-height 0` call; it then records their measured
monotonic interval. Explicit PNDR owner initialization is deferred and is never
reported as a completed scan by this generator. It contains no wallet names, receiver
mapping, keys or note data. These phase timings exclude build, profile checking,
validator provisioning, later file/config setup and network startup, and they
are development measurements rather than acceptance-campaign results.

Wallet seeds, notes and operation journals are persisted by the established age
wallet implementation, with separate owner-only plaintext wrapping identities
under `keyrings/`. No plaintext spending-key fixture format is used. The separate
keyrings do not protect against a compromised host, copying both locations, or
memory/swap access. The complete receiver range is reserved before allocation addresses are exposed.
For ordinary development configurations, direct Joint creation and its verified
genesis scan finish before initialization succeeds. PNDR owner setup explicitly
finalizes its current seed enrollment through the owner initialization path. `wallet-configs/NAME.json` is directly usable
with the wallet CLI, including an initially unfunded receiver wallet.

Use the maintained [indexed runtime procedures](../cec-wallet/README.md#indexed-runtime)
with the run's pinned wallet binary and configuration. The retired direct
`address` and `scan` commands refuse; PNDR contact payments use the separate
[enrolled owner API](../cec-wallet/PNDR-OWNER-API.md).

Wallet status and private payment request files belong under the private run and
must not be redirected into ordinary logs or public reports. Their balances,
receiver/amount links and contents are deliberately absent from lab reports.

Before starting, the driver verifies its sentinel, immutable manifest, artifact
hashes and frozen binaries. Applications start their verified durable stores and
local ABCI endpoints before native engines start. Readiness requires the node's
engine synchronization checks and at least one committed checkpoint. Keys and
durable histories are reused only for restarting this same retained run.

Every child process is recorded with executable path, exact argv, PID, boot ID
and kernel start ticks. Stop verifies identity and uses Linux pidfds, sends
SIGTERM to native engines before nodes, waits ten seconds, and uses SIGKILL only
for the same still-running recorded process. Detached processes' eventual exit
codes are not always observable; records explicitly say so. No name-based kill,
global service change, public bind, UPnP, discovery, DHT or cloud operation is
performed. Native gRPC, profiling and remote private-validator endpoints are
disabled; native P2P and application APIs bind only to `127.0.0.1`.

Before every native engine launch, the driver requires the original pinned
private-validator and P2P key files, owner-only regular files, matching public
identities, and a strictly shaped `priv_validator_state.json`. Nonzero native
height requires the expected signature and sign-bytes encodings. It records
height/round/step and state hashes before launch and after an observed stop.
A separate run-owned guard detects a changed stopped state or regression below
the last observed launch state. Missing state never triggers reconstruction.
The guard performs structural checks; it does not independently verify the
last-state signature. It also cannot detect rollback of unobserved partial native
votes after a crash merely from public checkpoints or polling. Those limitations
remain separate from successful normal/crash restart evidence and prevent a claim
of complete native signing-history recovery or backup safety.

`verify` downloads complete public block/commit history from every node to a
common committed height, checks every history through the pinned native verifier
and deterministic CEC ledger, compares it to each node's stored checkpoint result,
and compares all reconstructed states/native tips. A server's status string or
application hash alone does not establish validity. Histories remain available
under `evidence/verify-*`.

`doctor` is read-only. `report` exports an explicit allowlist of public genesis,
profile, configuration, node/engine logs, aggregate authenticated metrics and
verified public history to a new `cec-support` directory. Unavailable metrics
are `null`, never zero. It scans the export for actual generated signing,
transport, wrapping and metrics secrets in raw, hexadecimal and Base64 forms.
It never traverses wallet/keyring databases, private plans, private requests or
wallet status files. Files are scanned in a private run-owned staging directory
before an export becomes visible under `cec-support`; failed scans stay private.
Stopped or unready nodes yield unavailable metrics without sending an
authorization token to their former API port. Reports are local; this command
does not upload them.

`scenario --name vertical` and `scenario --name outage` dispatch the separately implemented and run-frozen
scenario driver. It owns its own exclusive run lock and is bounded to 900 seconds.
It currently requires a four-validator CEC run. Only its public result JSON is
eligible for a report; private request/status files stay in its private subtree.
`--run` and `--case` are aliases for `--run-dir` and `--name`. Benchmark workloads
remain outside this orchestration slice. A healthy empty network and a successful
replay do not constitute complete payment-flow, fault, recovery or benchmark
acceptance.

The standalone 100-intent development benchmark is:

```bash
python3 scripts/cec-bench-payment100.py
```

Run it from the repository root with the pinned native engine/observer and schema
environment available. It builds optimized locked binaries with existing caches,
creates 200 independent wallets in one fresh four-validator native network, and
offers all 100 intents before any payment proof begins. Each sender receives a
proof-checked 101-unit genesis note and pays 90 with fee 1 and change 10. The
default budgets are six sender workers with two proof threads each, four receiver
workers, four receipt-poll workers, 240-second operations, a 1,800-second batch
deadline and 180-second drain. The existing 15-second checkpoint/native commit
settings are retained. Preflight records current resource headroom and refuses
competing heavy processes; this is a finite local workload, not a capacity or WAN
benchmark or an A4/A5 campaign.

Append-only private state, mappings and failures remain under `.local/payment100/`.
Sanitized reports, all 100 outcome rows, integer timing events and resource/network
evidence go to a new explicitly named `cec-support/evidence/cec-payment100-local/`
directory after a scan against all 200 wallets. Resource JSONL chunks use the
shared process columns documented in `resource-counters.json`; no samples are
discarded. An exported benchmark can contain failed admission attempts and
unresolved payments. Submission, complete receipt and independently verified
spendability are separate outcomes; no replacement payments or automatic
submission retries are performed.
Post-run sender checks may use the CLI's supported offline status mode after a
failed online history read, with copies of the same independently verified
signed public history. This does not supply private notes or replay state to
receivers and does not reset wallet history or input locks. Export privacy is
checked again after metadata generation; that final proof stays outside its own
candidate byte set.
