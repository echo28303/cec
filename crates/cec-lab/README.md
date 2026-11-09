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

The current S06 ETH selection admits only fresh `CEC-SWAPS/S06/r3`, four
validators, 12-second blocks and five-block epochs. Its profile identity binds
the epoch cadence; the initialized ledger is checked before writer binding.
Superseded S06/r1 offline artifacts remain retained and are not current admission.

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
complete twelve-allocation manifest comprises four pools and eight note commitments. It gives Alice CEC1000/A700/B900 and Carol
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

## Fresh local timing

Ordinary new isolated chains default to **12,000 ms per block**. For new
epoch-capable journeys compatible with the existing authenticated `DposS06Local`
contract, select its **five-block epochs** through the maintained
[`scripts/dpos-s06.py`](../../scripts/dpos-s06.py) constructor or its existing
View/W03 wrappers, such as [`scripts/view-s03.py`](../../scripts/view-s03.py).
Reuse this selection instead of adding another profile or shortening retained
run timers. At this cadence, five blocks have a nominal duration of 60 seconds;
proofs, startup and recovery still need their own measured budgets.

The [`local-plan.json`](examples/local-plan.json) template supplies the 12,000 ms
operational interval only. It has no staking/profile selection and therefore
does not define an epoch length. Copying it or changing its interval does not
select five-block epochs. The S06 constructor also supplies `dpos_s06`, the
compiled `dpos_s06_local_profile_hex`, exact owner/worker bindings, resource
policy and optional-selection budget before initialization. The Rust generator
validates these together and emits `cec-network-dpos-s06-local-v3` with its
authenticated staking selection. View additionally checks the authenticated
genesis profile's five-block epoch result before starting native signing.

Existing exact fresh-root selectors and reviewed guard/artifact requirements
still apply. These constructors support their named compatible scopes; this
default does not make arbitrary new roots valid. A new scope must have its own
compatible binding before it can use the profile. Preserve signed historical
runs and their original clocks, genesis, keys and state. Intentional specialized
S07 one-second fixtures retain their selected cadence. `SwapsS04Local` retains
its distinct fixed-four profile and 240-block epochs, even though its block
interval is also 12,000 ms. Current S12 preparation explicitly selects its own
60,000 ms interval and remains separate from the ordinary fresh-chain default.

## Controller procedures

These are **source-checked forms for separately authorized development**, not
commands executed by the S13 documentation handoff. The maintained parser and
dispatch live in [`scripts/nam-payments.py`](../../scripts/nam-payments.py).
Every placeholder below needs a reviewed selection; it is not a new supported root.

| Controller form (after `python3 -B scripts/nam-payments.py`) | Prerequisites and effects |
| --- | --- |
| `prepare --roles ROLES_JSON --fee-policy POLICY_JSON --root SELECTED_S12_ROOT` | Requires an absent exact S12 root, seventeen-role map with `_build_metadata`, canonical artifact store, S12 profile/policy and a compatible completed cold preflight for the primary. Publishes role objects, provisions fresh identities and initializes private fixture/native state. |
| `preflight --roles ROLES_JSON --fee-policy POLICY_JSON --root SELECTED_S12_PREFLIGHT_ROOT` | Same preparation, restricted to `preflight-04`; starts native/services, performs nonempty archive/original-kit/FENCE/restore/reopen checks and stops owned children. It is not an observational preflight. |
| `run --root SELECTED_S12_ROOT` | Requires original prepared fixture, finite permissions, funded services and matching roles. Starts services/native signing and executes the primary K/I/T+C/R/O journey, genuine proofs, private publications and accounting. |
| `resume --root SELECTED_S12_ROOT` | Continues exact retained state and original commands; may start services/native signing, reconcile publications and run signed replay. A verified complete final cut can skip native restart but does not make this a read-only inspection command. |

`SELECTED_S12_ROOT` is currently only the canonical checkout's
`.local/CEC-NAM/S12/run-01` or `.local/CEC-NAM/S12/preflight-04`;
`SELECTED_S12_PREFLIGHT_ROOT` is only the latter. **Both are completed retained
roots; neither is an available fresh target.** Current constructors refuse any
other root and any existing target. A new independent run requires a separately
authorized fresh profile/root binding and role preparation; do not rename a path,
delete evidence or widen a selector to make this recipe run. The parser's default
is a retained S07 root, so select `--root` explicitly. Old S07–S10 consumers and
special repair flags serve exact retained contexts, not fresh setup. Restricted
`phase --phase NAME --height N` invokes owner phases, including financial work;
it is not a general status API.

Build prerequisites are pinned [Rust 1.98.1](../../rust-toolchain.toml), matched
`pndr-local-network-candidate` features and the root, private and mailbox
dependency locks. Source-included workers must match their executable pins.
The seventeen roles and honest reuse/provenance rules are in [ARTIFACTS.md](ARTIFACTS.md#current-nam-initialization-and-proof-material).
Setup/funding, saved original kit/card and restore dependencies are owned by the
[setup guide](../cec-wallet/PNDR-OWNER-SETUP.md); sending, exact approval and
unknown-result reconciliation by the [owner API](../cec-wallet/PNDR-OWNER-API.md).
An original-kit check, archive import, FENCE, completed reopen and usable financial
credit establish different facts. Missing history keeps the same destination
guarded; no reset, cancellation or automatic resend follows.

The accepted [S12 report](https://github.com/echo28303/cec-support/blob/e2eb4240cfac9eab8f03cfcf505fc2a1fadca927/reports/CEC-NAM/S12/SUMMARY.md)
owns actual commands, corrections, role identities and failures. Its final
`resume` is historical evidence and must not be rerun for this handoff.

## Lower-level lab interface

`target/release/cec-lab` delegates public verbs to the authenticated maintained
[`scripts/cec-lab`](../../scripts/cec-lab); it is not a second launcher.
Source-checked syntax follows. Use an approved public-owner plan and an absent,
private canonical path inside `.local` for initialization; lifecycle verbs target
that exact retained run. Low-level initialization alone does not enroll/fund PNDR.

| Form | Side effects |
| --- | --- |
| `doctor` or `doctor --run-dir RETAINED_NATIVE_RUN` | Reads prerequisites and bindings; no native startup. It can query compiled profile identity, so it is not a zero-execution source check. |
| `init --input PRIVATE_PLAN_JSON --run-dir NEW_NATIVE_RUN` | Generates keys/state and freezes roles; requires fresh target and compatible original-engine guard selection. |
| `start --run-dir RETAINED_NATIVE_RUN` | Starts nodes and native signing with original histories and explicit permit. |
| `status --run-dir RETAINED_NATIVE_RUN` | Locks/validates the run and queries live endpoints; do not use it as an offline documentation check. |
| `verify --run-dir RETAINED_NATIVE_RUN` | Fetches history, writes verification evidence and executes authenticated replay. |
| `stop --run-dir RETAINED_NATIVE_RUN` | Signals only authenticated owned processes and records stopped state. |
| `report --run-dir RETAINED_NATIVE_RUN --output NEW_SUPPORT_DIRECTORY` | Collects/scans/writes an allowlisted export; this is not a pure read. |

Retain partial initialization and diagnose before any continuation. No command
deletes signing history, keys, databases or wallets. Replacing a binary does not
upgrade an old store or grant permission to restart.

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

`report` exports an explicit allowlist of public genesis,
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

S12 establishes current-format native owner/PNDR behavior at its healthy-pair
local scope. Older indexed-wallet/payment100 and S06 records retain only their
historical evidence scope. Empty network health or public replay alone establishes
no payment or spendability. No S13 service, proof or replay is needed to read these guides.
