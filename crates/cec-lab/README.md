# Local CEC lab

The maintained lab assembles current NAM genesis, isolated loopback validator
processes and authenticated native replay. Ordinary owner enrollment, finite PNDR
service funding, receiving readiness and the payment journey use the
[owner setup](../cec-wallet/PNDR-OWNER-SETUP.md) and
[owner API](../cec-wallet/PNDR-OWNER-API.md). Lab generation receives public owner
commitments; it never injects wallet balances or private spend witnesses.

Build matched current `cec-node`, `cec-wallet` and `cec-lab` binaries with the
`pndr-local-network-candidate` feature and one locked dependency graph. Reuse the
shared build outputs and [artifact store](ARTIFACTS.md). The native engine,
observer and reviewed native signing guard must match their maintained pins.
The launcher freezes the exact binaries, driver, configuration and public proof
material before starting services. No public activation is enabled by compiling
this feature.

The current development generator accepts an explicitly selected local NAM plan
(`pndr_local_authorization: true`) with four or nine validators. It preserves the
actual roster/quorum and uses the common S05 initializer. Other generation modes
refuse. A private plan supplies `nam_owners` with distinct canonical public NAM
owner commitments for `alice`, `bob`, `reserve`, and optionally `carol`, obtained
from already-created ordinary owner wallets. The `wallets` list contains names only, for example
`["alice", "bob", "carol"]`. Fixed-fee and allocation-request fields from
predecessor plans refuse instead of being ignored.

The default local NAM fixture has authenticated precision zero and the complete
S05 allocations: native1000 to Alice, native100 and the remainder of the exact
200-trillion native genesis to the reserve owner; token A700 to Alice and A300
plus A400 to reserve (lifetime cap2000, issued1400); token B900 each to Alice and
reserve (issuer-managed, issued1800). Bob and Carol have zero genesis token/CEC.
No runtime issuance or burn funds the journey. Token IDs are the full `[1;32]`
and `[2;32]` synthetic IDs, not display names. The plan does not select a
fixed fee; the ordinary confirmed command separately authorizes its offered fee.

The explicitly selected `nam_s12` fixture uses the existing fixed-four reward
and fee consumer with its distinct local profile and `nam_s12_binding`. Its
complete twelve-allocation manifest gives Alice CEC1000/A700/B900 and Carol
CEC100, gives Bob no liquid notes, and preserves the authenticated native liquid,
locked and pool partitions and A700/B900 token reserves. Its exact primary and
component roots are `.local/CEC-NAM/S12/{run-01,preflight-04}`. The binding also
fixes the healthy original pair, seven service workers, owner namespaces and
`restored/bob`; the original kit independently pins the history route. I5
service capacity grants neither S28 replacement nor DPoS claim authority.
`scripts/nam-payments.py prepare/preflight` now creates only these S12 fixtures;
earlier private runs and their failed outcomes are retained without conversion.

The finite consensus limits must select current NAM candidate bytes (67000),
at least131072 frame bytes, and fit the common receipt/checkpoint/native limits.
Local timers, queues and worker counts remain operational choices with checked
aggregate budgets. The pinned Rust generator validates the current plan before
run creation or key provisioning; the removed predecessor receiver schema and
indexed-wallet initialization are not used.

```text
target/release/cec-lab doctor
target/release/cec-lab init --input /absolute/private/nam-plan.json --run-dir .local/CEC-NAM/S06/run-01/native
target/release/cec-lab start --run-dir .local/CEC-NAM/S06/run-01/native
target/release/cec-lab status --run-dir .local/CEC-NAM/S06/run-01/native
target/release/cec-lab verify --run-dir .local/CEC-NAM/S06/run-01/native
target/release/cec-lab stop --run-dir .local/CEC-NAM/S06/run-01/native
```

`scripts/cec-lab` supplies the same orchestration. Run paths must be new, private,
canonical, inside `.local`, and retained after any failed initialization. Never
retry initialization over partial state. No command deletes a run, signing
history, key, database or wallet. Stop and restart act on the exact retained run;
replacing a binary does not upgrade an old store.

The generated `profile/initialization-trust.json` contains independently selected
complete genesis, compiled proof, resource-policy and descriptor pins. Current
startup reconstructs the trusted compiled proof material and compares the exact
retained `nam-parameters.bin`, `nam-verifier.bin` and `Cargo.lock`; app-state
cannot nominate its own trust anchor. Config's `profile_dir` selects this current
directory. The in-memory development admission permit additionally binds the
exact engine genesis, four/nine-member roster, run, loopback endpoints, transport
identities and actual guarded Comet configuration hashes. Absent that explicit
permit, native signing/release remains disabled.

Node configurations use `cec-node-config-v1` and its required `anchor_sync`
object: fresh run identity, absolute retained native-guard directory, and every
other validator's native node ID and concrete loopback RPC endpoint. The driver
freezes and rechecks these bindings. Native synchronization guards and existing
signing history remain authoritative on reopen. Generated nodes also retain the
1GiB free-disk reservation guard. No profile fallback, historical key import,
predecessor note conversion or private-history reconstruction is performed.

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

Legacy indexed-wallet scenario and payment100 campaign references do not
establish current NAM owner/PNDR behavior. The S06 two-payment fixture uses the
ordinary enrolled owner runtime and actual native transport/checkpoints. Empty
network health or public replay alone establishes no payment or spendability.
