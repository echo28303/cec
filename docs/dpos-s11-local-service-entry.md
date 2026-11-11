# S11 closed operational-entry service contract

**P4-F2 result:** bounded closed-service P4 acceptance is **PASS across the original
P4 startup prefix, F1 replay repair/stopped evidence and F2 completion**. Three
ordinary services reopened, matched F2 before engines, resumed to fresh C3/signed
H4, stopped cleanly, and passed strict S2/S3 plus final private comparisons. See
[the F2 phase amendment/result](#p4-f2-readiness-live-and-stopped-verification)
and its [owning report](https://github.com/echo28303/cec-support/blob/b38e933f8e20c5c3fd6ba72faf3ab288806e38ad/reports/CEC-DPoS/S11-P4/FOLLOWUP-02.md).
The [S11 current map](dpos-s11-entry.md) links P1/P2/P3/P4/F1/F2/P5 evidence.
Earlier FAIL/BLOCKED/NOT_RUN statements below retain their historical scope;
they do not compete with the combined P4 result.

## Current interface and source map

The implemented candidate-feature `cec-abci-node --dpos-operational-entry` mode
requires all nine original valued options, once each:
`--genesis`, `--genesis-sha256`, `--config-hash`, `--native-helper`, `--profile`,
`--store`, `--identity`, `--listen`, and `--engine-rpc`. The five path options are
nonempty absolute paths; genesis is canonical `<home>/config/genesis.json`.
The two hashes are independently selected full 32-byte lowercase hex pins, and
both endpoints are numeric loopback with nonzero ports (RPC uses HTTP).

`--create` optionally selects pristine creation with a separately provisioned
original identity. Retained opening may instead select
`--reopen-native-history ABS_DIR`, a nonempty absolute existing directory;
create/history are mutually exclusive, and history cannot replace any of the
nine required values. Duplicate, unknown, missing, malformed or mixed-mode inputs
refuse. Opening without either create or history retains its existing behavior;
history is an explicit dependency, never a hidden RPC-failure fallback.

| Current source / boundary | Implemented responsibility |
| --- | --- |
| [cli.rs](../crates/cec-abci/src/cli.rs): `NodeOptions::{validate_operational_entry,load_genesis,load_writer,application,execute}`, `operational_entry_writer_limits` | Exact feature/mode/options/context checks, live operational loader, guarded create or retained open, operational application and ordinary transport. Fixed resources remain 2/64/4096/68,719,476,736. |
| [genesis.rs](../crates/cec-abci/src/genesis.rs): `load_operational_entry`; [lib.rs](../crates/cec-ledger/src/lib.rs): `Ledger::{replay_history_verifier,check_replay_history_verifier}` | Independent profile/native/config pins and live RPC verifier. An explicit history directory derives a checked per-opening replay dependency from that same authenticated verifier. |
| [writer.rs](../crates/cec-store/src/writer.rs): `open_nam_with_limits_and_replay_history` | Explicit history is used only for retained Stage verification. Live ledgers and prepared checkpoints retain RPC; no verifier replacement, fallback or persistent verification cache. |
| [application.rs](../crates/cec-abci/src/application.rs), [application_operational_entry.rs](../crates/cec-abci/src/application_operational_entry.rs) | Existing operational application, current context/helper/RPC checks and writer-owned projection publication. Query facts join complete construction facts; no new financial/resource-status API. |
| [exporter main](../tools/stopped-native-history/main.go), [reader.go](../tools/stopped-native-history/reader.go), [encoding.go](../tools/stopped-native-history/encoding.go), [build script](../scripts/stopped-native-history-build.py) | Implemented separate finite `cec-dpos-export-native-history` for one original, unrotated stopped home. Shared bounded reader/join/encoding; genuine F4 export and unchanged observer consumption passed at S12-P1's native-only scope. |
| [S11 stopped test wrapper](../tools/engine-guard/s11_stopped_history_capture_test.go), [dpos-s11-retained-reopen.py](../scripts/dpos-s11-retained-reopen.py) | Historical three-home capture/controller and P4/F1/F2 evidence retain their campaign bindings and outcomes; shared core does not renew those allowances. |

F2's live phase took **38.691187 seconds**; committed/signing maxima were [4,4,4].
Native exits were zero and all owned groups/helper descendants reaped. Expected
idle-app SIGTERM does not establish Rust graceful signal draining. Signed H3
authenticates S(2), signed H4 named S(3); final private S4 was retained-Stage-derived,
not independently authenticated by H4. F2 reused the F1 node with matching
production inputs and rebuilt its fixture/changed the controller. The existing
common-floor inspector sufficed; no unequal-floor adapter was demonstrated.

P5's documentation/source inventory and prospective S12-P1 construction are
dated history. The subsequent [S12-P1 exporter](dpos-s12-entry.md) and
[owning report](https://github.com/echo28303/cec-support/blob/1353100cb000c54b7365fd10280ddde3fc3c4590/reports/CEC-DPoS/S12-P1/SUMMARY.md)
establish bounded single-home implementation and genuine stopped F4 native-history
verification PASS. Its fourteen-file inventory/manifest is separate from observer
consumption; the unchanged-authority case needed none of five redundant validator
files. It establishes no changed-authority export, private S(F), signing recovery,
writer reopen or fresh consensus. S12-P2 constructs one [S13-P1 mode](dpos-s13-entry.md),
with S13 implementation/executable checks NOT_RUN pending a new session and
subsequent instruction. No service allowance is renewed.
OPEN-10/20/21 remain open, L01 observation-only, Z1/Z2 UNRESOLVED; jail/unjail and
Treasury payout disabled; OPEN-22 partial and OPEN-23 real distribution policy
separate. Whole S07–S12/testnet remain unqualified.

**Historical S11-P3 construction, 2026-11-11.** The following sections through
“Construction boundary” retain the original prospective interface/work order and
its executable NOT_RUN scope; P4/F1/F2 subsequently implemented/completed the
selected route as recorded above.
Baseline source `5114c87b9405c67e3dc50f20aca9665dfe9c797c`, support
`d430a22af10d108a7bf8f4c8d0451ea4cd5c2b8f`. P3 changes documentation only.
It selects one ordinary-node route for the already-defined closed service;
the implementation requires a subsequent S11-P4 instruction. S12 has no scope.

## Evidence and actual integration gap

**Historical P3 inventory (2026-11-11), before the ordinary CLI route existed.**

[S11 entry](dpos-s11-entry.md) retains separate accepted audits. P1's six library
checks include one genuine fixture; its node-process NOT_RUN is unchanged. P2's
six final focused checks include actual node success and eleven refusals using
one genuine fixture. Neither establishes ordinary service startup, a live network,
operational trust distribution or whole-slice qualification.

P2 consumer attempt 01 remains FAIL: success worked, but the altered-key test
expected Rust `Contract` when the fixed helper rejected the roster before emitting
a contract, yielding `Native(Incomplete)`. Corrected labels/comments passed with
the same fixture and unchanged production, candidate and proof bytes. Unsupported
P4 profile likewise stopped in the helper; altered power reached Rust `Contract`.
The missing-audit-switch process stopped at Original-helper `Native(BinaryPin)`;
the later generic staking refusal was established by unchanged source.

[S08 P6/F1/P7](dpos-s08-operational-entry.md#p6-implementation-and-native-result)
demonstrated the production operational application through a fixture service:
first E7 entry authenticated by signed H8, a separate orderly shutdown, then
used-successor restart at F=L=8 with fresh C9 and signed H10 authenticating S(9).
The P6 inclusion/shutdown failures remain recorded. P7 kept the same resident CEC
writer, four original financial slots and incomplete first cut with readiness
false; it did not demonstrate restarting the ordinary CEC service. Its F+1
private-decision case is component DATA, not its native L=F history. Reuse these
results without replaying rotation, handover or shutdown campaigns.

| Owning source / symbols at P3 | Historical behavior and then-required integration |
| --- | --- |
| [cli.rs](../crates/cec-abci/src/cli.rs): `NamProfileFiles::load_application`, `NodeOptions::{load_genesis,load_writer,application,execute}` | No-authorization load uses Original and refuses staking; permit dispatch has no operational route. Writer rejects `dpos_s07_core()`; ordinary staking selects `new_dpos_i5`. Add only the explicit branch below. |
| [genesis.rs](../crates/cec-abci/src/genesis.rs): `load_operational_entry`, `audit_operational_entry`, `load_operational_entry_component` | Live loader attaches `EvidenceVerifier::from_pinned_rpc`; audit attaches none; component attaches history. Only the live loader can supply this service. |
| [application.rs](../crates/cec-abci/src/application.rs): `new_dpos_operational_entry`, `new_dpos_native`, `configured_inner` | Exact profile, pinned operational helper, matching RPC and projection are required even with network admission false. Keep all checks. |
| [application_operational_entry.rs](../crates/cec-abci/src/application_operational_entry.rs): `ProjectionFile::{open,publish,replace}` | Writer-owned projection is published initially and after durable Commit; exact slot directory/inode/permissions constrain publication. |
| [writer.rs](../crates/cec-store/src/writer.rs): `create_nam_with_limits`, `open_nam_with_limits`, `State::new`, `check_initialization`, `recover` | Separate pristine creation and authenticated history recovery; no key reset or generic create-on-open. |
| [identity.rs](../crates/cec-store/src/identity.rs), [guard.rs](../crates/cec-store/src/guard.rs) | `ProvisionedIdentity::{provision,open_unbound}` and `Guard::{open_checked,require_pristine,prepare,commit}` own key/history and exclusive locking. |
| [financial_handover.rs](../crates/cec-store/src/financial_handover.rs): `financial_headroom`, `check_journal_headroom`, `account_financial_credit` | Retained journal plus derived outstanding completion credit must fit the selected local envelope. |
| [s08_operational_entry_tests.rs](../crates/cec-abci/src/s08_operational_entry_tests.rs): `serve`; [s07_native_tests.rs](../crates/cec-abci/src/s07_native_tests.rs): `limits` | Fixture directly calls operational loader/create/application with 64 GiB. Replace its service role in the future case, not the production verifier. |
| [provider.go](../tools/engine-guard/provider.go), [operational_entry.go](../tools/engine-guard/operational_entry.go), [sync_lifecycle.go](../tools/engine-guard/sync_lifecycle.go) | Guard binds custody/config, joins committed projection/native history, gates each signature and owns native quiesce/stop/wait/close. |

## Exact prospective interface

**Historical P3 proposal (2026-11-11); current amended interface is above.**

Select a single new boolean `--dpos-operational-entry`, available only in a build
with existing `pndr-local-network-candidate`. A build without that feature refuses
the selected mode before profile or private-state access. No new permit format,
authorization file, trust service or activation boolean is introduced. This is
explicit selection of an existing closed application, not permission for public
admission, signing outside its guard or owner operations. Existing loader,
descriptor, independent pins, identity and guarded history continue to own those
boundaries. No additional owner-policy decision is needed for this construction.

Planned creation example (not an existing command at the P3 baseline):

```sh
cec-abci-node --dpos-operational-entry --create \
  --genesis /absolute/run/v0/engine/config/genesis.json \
  --genesis-sha256 FULL_LOWERCASE_SHA256 \
  --config-hash FULL_LOWERCASE_CONFIG_HASH \
  --native-helper /absolute/verified/cec-engine-observer \
  --profile /absolute/public-profile \
  --store /absolute/run/v0/writer/db \
  --identity /absolute/run/v0/writer/identity \
  --listen 127.0.0.1:26658 --engine-rpc http://127.0.0.1:26657
```

Reopen uses the identical arguments **without `--create`**. No other open switch,
environment selector or missing-database fallback exists. Require each selected
switch/value once, in any order, with no positional/unknown arguments.

| Allowed option | Exact rule |
| --- | --- |
| `--dpos-operational-entry` | Required explicit mode; cannot mix with either audit, inspect, replay, S07 readers or client guard modes. |
| `--create` | Sole optional switch: pristine creation. Its absence means retained open. |
| `--genesis`, `--native-helper`, `--profile`, `--store`, `--identity` | Five required nonempty absolute paths. Existing input paths resolve to their retained canonical locations; missing final DB is considered only by the explicit create/open rules. No startup provisioning. |
| `--genesis-sha256`, `--config-hash` | Required independent exact 32-byte lowercase hex; never derived from the candidate to appoint its own expected pin. |
| `--listen` | Required numeric `SocketAddr`, loopback IP and nonzero port. No DNS, wildcard or implicit port. |
| `--engine-rpc` | Required `http://` plus numeric loopback `SocketAddr`, nonzero port, at most one optional trailing slash; no credentials, DNS, path/query/fragment, HTTPS or remote endpoint. Pass the same validated string to loader and application. |

That is the full nine-valued-option allowlist. In particular refuse
`--dpos-local-authorization`, `--nam-genesis`, `--blocks`, `--height`,
`--trusted-header`, identity/provisioning substitutes, resources/output selectors,
force/reset and mixed flags. Without the new switch, preserve all generic startup,
existing permit routing, S07 writer refusal and P1/P2 behavior. Direct callable
handlers must revalidate the mode and never fall back after failure.

Freeze existing descriptor `cec-network-dpos-s08-operational-entry-local-v1`,
profile `c2e56a2695836bb25757fbcefd557ee0b62bbad1f32b9e3348054736772a911c`, and
guard/observer capability `cec-dpos-s08-operational-entry-v1`.
[`abci-observer-s08-operational-entry-lock.json`](../artifacts/abci-observer-s08-operational-entry-lock.json)
pins helper SHA256 `2f94330386657511e1bf07ecbbce17726f3cbf947db7161cc6b42dc4e179d878`.
Use unchanged `NamProfileFiles::load` for its initialization-trust, material,
compiled proof and Cargo.lock checks. Audit JSON is neither a launch credential
nor a replacement for independent pins. No descriptor/profile or global timing
change is selected; `network_admission_allowed()` stays false.

## Validation order and effects

**Historical P3 work order (2026-11-11).** F1 later adds the explicit retained
Stage-only history source; the current source map states its trust boundary.

1. Parse and revalidate the exact mode, feature availability, hashes, required
   paths, create combination and both local endpoints. Refuse these cheap errors
   before deriving artifacts, opening private state, creating anything or binding
   a listener. Check the projection path shape: canonical absolute
   `<home>/config/genesis.json`. The existing projection owner checks the config
   directory's mode 0700, ownership and inode at step 4; this can be a late
   refusal after guarded writer effects. Do not create/chmod it to pass.
2. Load independent profile pins/material, then call existing
   `ApplicationGenesis::load_operational_entry` with exact helper/genesis/config/RPC.
   Retain its bounded native deadline/cancellation, executable pin, successful
   helper exit/EOF, authenticated initialization and complete native binding.
   Require the fixed operational descriptor/profile and closed admission before
   writer access. No blocks source, component loader, audit factory or Original
   fallback. RPC availability is not required before the engine starts; the
   verified live callbacks own fetched evidence, not a speculative liveness probe.
3. Perform the selected guarded create/open with the fixed local limits below.
   Path/private-key/history/ownership checks inherently belong to these owners.
   Cheap existence checks are advisory; preserve their atomic locking/refusals.
4. Construct only `CecApplication::new_dpos_operational_entry`. Preserve
   `configured_inner` context/genesis/helper/RPC/projection checks and initial
   projection publication. Then call existing `serve_loopback_with_limits`, using
   `genesis.transport_frame_bytes()` and the other transport defaults. No listener
   is bound before these validations. A port-bind failure or late projection
   refusal can occur after a writer has been created or recovered; retain it and
   report failure. Do not remove/reset the store or retry as fresh creation.

Projection checks must be repeated by their existing owner at publication;
preflight is not a filesystem-race guarantee. The native loader still reads
bounded helper bytes and later rereads the pathname in Rust, allocating before
its binding size check. This is not same-FD input handling, candidate O_NOFOLLOW,
an atomic snapshot, rollback protection or physical-fault qualification.

## Identity, creation and retained opening

**Historical P3 contract (2026-11-11).**

Provision separately with the existing `ProvisionedIdentity::provision`/managed
fixture mechanism before genesis roster construction. Service startup never calls
provisioning, generates/replaces keys or imports a raw secret. Supply the original
CEC financial identity for that descriptor slot; it is distinct from the guarded
native FilePV identity. `State::new` requires height-zero authenticated genesis
and finds the key in the original descriptor roster. The initialization binds
descriptor/genesis, signer and guard nonce. Native rotation never replaces those
four financial keys/slots.

For `--create`, use `open_unbound` then `create_nam_with_limits`. Require a
nonexistent DB, matching canonical identity directory, intact matching key/guard
and pristine header-only continuity history. Existing DB, used/bound custody,
pending initialization, wrong roster key or conflicting lock refuses creation.
The writer reserves resources before durable initialization; it then writes
guard PREPARE, creates/writes the database synchronously, and commits the guard.
An interrupted initialization belongs to **open**, not another create attempt.

For open, use `open_nam_with_limits` with the same original paths, genesis and
resource policy. `normalized_paths` retains identity/database separation and
private parent checks. `Guard::open_checked` holds an exclusive file lock, parses
complete history and validates exact initialization **before** torn-tail repair
or DB recovery. Missing/crossed key, guard/history, wrong context, nonprivate
layout and conflicting owner retain their existing failures.

Open is not universally mutation-free. After authorization, the guard may retain
an incomplete tail as evidence and truncate that tail. `recover` may finish the
exact pending batch in the synchronous DB and commit its guard record. A missing
DB may be created **only** for sequence-zero history with the exact pending
Initialize; a missing DB after committed history is `HistoryUnavailable`. It
reconstructs every event and compares records/database image. Later integrity or
resource failure may follow these allowed recovery effects; retain the result.

A journal's pending batch and an ABCI prepared `Stage` are different. Opening
replays retained Stage without inventing Activate or a different block.
`prepare_checkpoint_with_native_context`/`stage_checkpoint` reuse only the exact
height/time/entries/native input/block identity; conflicts retain replay-halt
behavior. `commit_checkpoint` activates the selected exact input hash. The guard's
same-tip startup may refuse a native/CEC mismatch requiring pre-RPC FinalizeBlock
replay; preserve that refusal, do not broaden startup recovery. No reset, force,
format conversion, released reservation or reconstructed private signing history
is allowed. Keep original intents/votes/outbox, obligations, uncertainty locks,
exact retries and failure poisoning. Public replay supplies authenticated public
facts and cannot replace private CEC or native signing history.

## Fixed local resources and prelaunch decision

**Historical P3 selection and preflight construction (2026-11-11).**

Select one maintained CLI-local policy function, prospectively
`operational_entry_writer_limits()`, shared by create and open:

| Field | Selected value |
| --- | ---: |
| `proof_workers` | 2 |
| `queued_verifications` | 64 |
| `max_pending_votes` | 4096 |
| `max_journal_bytes` | 68,719,476,736 (64 GiB) |

The ordinary `WriterResourceLimits::default()` remains 16 GiB. No resource flags
or protocol-capacity changes are added. These are local admission limits, not
persisted consensus configuration; this route must explicitly pass the same
policy on every reopen. Earlier stores are never converted or pruned to fit.
Proof workers are unrelated to the 16-job Cargo build budget.

This is supported by source arithmetic, not merely the fixture's existing 64 GiB
override. Operational entry uses `handover_capacity == Capacity::Legacy`, not
S06's 50-transition envelope: eight transitions, 256 candidates, 512 KiB local /
2 MiB global dependencies. `financial_headroom` reserves remaining control events,
candidate phase work, the entire remaining 4096-block native domain, eight
checkpoint envelopes and halt room. It includes full encoded staking, registry
and four canonical native-input copies per block. No financial quorum shortcut
or first-few-block exemption reduces this credit.

For the fixed four pools/four members/five-block epochs, the base terms in
[`staking/codec.rs`](../crates/cec-ledger/src/staking/codec.rs) give 6,360,704 bytes.
Registry bound is 819,456; canonical native input is 528,435 bytes. Thus even the
native term's **lower bound**, before operational monetary/evidence additions, is
`4096 × (6,360,704 + 819,456 + 4 × 528,435 + 65,536) = 38,336,249,856` bytes.
That alone exceeds 17,179,869,184 (16 GiB). Separate S06 reservation totals are
**not** this profile's total and must not be reused as one.

The operational bound also depends on authenticated monetary population/state;
P3 has not evaluated its genuine ledger. Keep 64 GiB as the bounded selected local
ceiling, with one required P4 check before any ABCI/native service: using the
future case's held original slot 3, create and reopen its writer once under these
limits through maintained primitives, with no signature or owner operation. It
remains offline. Read actual `financial_handover_status()` and guard-file length
while the writer owns the guard, reporting only sizes/status. Let `G` be retained
journal bytes and `C` the actual reserved credit. Require checked
`G + C + 67,109,054 <= 68,719,476,736` at create and reopen, unchanged credit and
state across clean reopen, and the exact selected resource fields. The additional
67,109,054 is the existing 64 MiB checked-batch ceiling plus 190 framing bytes,
one local headroom margin, not a new consensus reservation. Fail before service
launch if any inequality or binding fails. Preserve setup and diagnose; do not
raise the ceiling or regenerate a proof to pass. This reuses the same future
fixture, leaving its three live-slot identities pristine for actual node creation.

Production remains governed by existing `check_journal_headroom`: projected
journal plus remaining credit must fit at create, replay/open and admission.
Optional origins recalculate full obligations; completion/Stage/Activate work
consumes reserved credit through checked accounting. `check_new_intent` also
enforces pending-vote and journal limits. Exhaustion is `Busy`/the owning refusal,
never history deletion, reservation forgiveness, automatic limit escalation or
financial permission. Native terminal/horizon rules remain unchanged. The local
margin check is a bounded future preflight, not a benchmark or claim of physical
free-disk capacity; ordinary disk errors retain durable failure behavior.

## Service, guard and provenance lifecycle

**Historical P3 lifecycle/work order (2026-11-11).**

The application holds the writer and pinned live evidence source. RPC supplies
bytes under finalized native anchors; it cannot appoint authority or substitute
history. The existing application admits only its checked operational Rotate
frame and empty blocks, with current evaluator rules; no extra financial endpoint
or owner interface is introduced.

`ProjectionFile` retains the canonical config directory inode. It writes
`cec-native-authority.json` as owner-only mode 0600, regular/single-link, at most
32 KiB, using synced temporary bytes, rename and directory sync. The initial
projection and each post-Activate Commit projection come from
`native_authority_projection()` under the writer lock; the application lifecycle
lock orders Commit publications. The projection is not private signing history
or a caller-editable launch credential. Do not unlink it on normal shutdown;
reopen republishes authenticated retained state before guarded startup. Preserve
directory/file checks and late publication failures rather than chmod/repair.

Native `guardedProvider.provide` retains the original slot's native home, transport
identity, DB/WAL, FilePV and guard history. After same-tip ABCI handshake,
`installOperationalAuthority` independently joins the projection, native stores,
signed parent and exact key/role before starting native signing. Keep original
slot leases, authority-before-PREPARE, durable-result-before-disclosure, pending
intent refusal and exact-retry rules. This local owner lock does not fence remote
clones or detect coordinated rollback of every private copy.

Stop guarded native engines sequentially while their ABCI services and remaining
peers are alive, using `finishSyncLifecycle`/the maintained 45-second ordered-stop
budget. Wait for zero native exits, then terminate and reap the idle ABCI processes
and all children; the current Rust transport has no graceful signal-drain API,
so expected SIGTERM after native stop is not presented as Rust graceful shutdown
or power-cut evidence. Release writer/projection handles only after native use
has ended. Reopen the same retained writers first, then the same guarded native
homes, without re-provisioning or changing bound configuration. A required forced
kill is failure of this orderly case, while cleanup still must reap every child.

Report actual `financial_handover_status` (effective and financial tags, ready,
sealed, installed, credit/limit), writer halted/reservation/pending status and the
original slot mapping. Readiness is computed, not asserted false merely because
P7 was false, nor inferred from a listening socket, RPC tip or advancing consensus.
No new financial signature, unlock, handover completion or owner-operation
authority follows from service availability.

The profile already authenticates 12,000 ms and five-block epochs. Guard
`checkOperationalConfig` requires 12-second commit timeout, `SkipTimeoutCommit`
false, empty blocks enabled with 12-second interval and retained ABCI responses.
Preserve guard configuration/hash binding and historical specialized timings.
P4 must inspect actual node, guard, observer and engine executable hashes against
source/build/feature/Cargo.lock/Go/upstream provenance and the
[guard lock](../artifacts/engine-guard-s08-operational-entry-lock.json), not merely
quote source pins. Reuse matching artifacts/caches; a changed node needs its own
actual provenance. Never overwrite an in-use executable or relabel old evidence.

## Prospective S11-P4 work order — NOT_RUN

**Historical P3 work order (2026-11-11), before P4/F1/F2 execution.** The NOT_RUN
label here belongs to P3 construction, not current combined P4 acceptance.

**Execute only after a subsequent instruction.** Implement the exact interface,
ordering, fixed local resource policy and lifecycle above. Primary ownership:
`crates/cec-abci/src/cli.rs` (`NodeOptions` parsing/validation, selected genesis,
writer/application routing and private policy helper); a focused child test module
under `crates/cec-abci/src/`; one bounded controller
`scripts/dpos-s11-local-service-entry.py`; these S11 notes and support
`reports/CEC-DPoS/S11-P4/SUMMARY.md`. A minimal fixture adapter may reuse
`s07_native_tests::initialize_fixture` and the operational public specialization,
but must omit successor provisioning/rotation construction. Existing writer,
guard, application, projection, verifier, protocol and profile files are read-only
dependencies; a material defect requiring changes there must be identified with
its impact, not bypassed or silently widened.

1. **Implement and focus checks.** Preserve ordinary/P1/P2/S07 routing. Cover exact
   selection/feature, malformed/mixed/missing/duplicate inputs, crossed pins,
   helper/profile/config and both nonloopback endpoints. Exercise refusal before
   writer creation for public preflight errors. Prove separately provisioned
   original-identity creation, existing-DB/used-custody refusal, retained open and
   missing/crossed identity/history/ownership/resource refusal. Reuse pending
   initialization/Stage tests and their side-effect semantics unless routing
   invalidates them; do not invent crash/reset tests. No repeated audit matrix.
2. **Build once per affected target.** One build owner, compatible cache and
   release/locked/offline node plus necessary focused test target, existing
   candidate/test-seam features. Use `CARGO_BUILD_JOBS=16` and Cargo `-j 16` before
   `--`, reducing only for measured contention. Verify actual node/test/helper/
   guard/engine provenance before proof setup. Keep runtime proof workers at 2.
   Use managed artifacts where the selected controller's pinning requires them.
3. **One fresh fixture and preflight.** Use fresh genuine owner proof, four
   original CEC/native/operator identities and network/bond secret; independently
   configure profile/native pins and guarded original-key PoPs/bindings. P2 kept
   only public inputs and supplies no reusable signing custody. Create no successor
   and submit no rotation, payment, owner operation or handover completion. Hold
   slot 3 offline from genesis; establish initial 30/40 live power exceeds two
   thirds. Run the single slot-3 resource preflight defined above, then keep its
   retained writer offline. Failure stops before services, without new identities.
4. **Actual ordinary service and reopen.** A finite parent owns three actual
   `cec-abci-node --dpos-operational-entry --create` processes (slots 0–2), their
   pinned guarded engines and isolated loopback ports. Replace only fixture
   `serve`; do not execute it in this case. Wait for each fresh projection, then
   start engines. Allow empty native blocks, real Info/InitChain/proposal/
   FinalizeBlock/Commit callbacks, and stop engines in order as soon as all three
   have durably committed **F=2**. Keep apps alive until engines exit zero.
   Require stopped native/CEC common floor F=2; record every original guard's
   highest retained signing height `L_i`, including any F+1 decision, with
   `L_i <= 3`. A later floor is a retained bounded-case failure, not authority to
   reset. Terminate/reap apps, record stopped writer/guard/DB and projection facts,
   then reopen all three ordinary node services without `--create` and restart
   the same guarded engine homes/configuration/custody.
5. **Exact success coordinate.** Let `L=max(L_i)` and `C=max(2,L)+1`, so C is 3
   or 4. Require all three reopened writers to activate C and obtain signed
   **H=C+1** (4 or 5), whose LastCommit authenticates C and AppHash authenticates
   **S(C)**. Record a fresh durable native precommit at C above both F and L,
   matching the included public signature; no cached response counts as new
   progress. The stopped F=2 state/hash/history/checkpoint and original key/nonce/
   slot/financial state must equal reopened pre-progress values; retained journal
   prefixes remain intact, with only legitimate later appends. No fresh Initialize
   is added on reopen. Compare the resumed C state, root, issued/reward/fee totals,
   tree/spends, native sets and original four financial associations to strict
   `VerifiedReplay` through C using `load_operational_entry_component` and the
   independent profile/genesis pins, with signed H=C+1. This independent public
   replay, not the service's own report, owns expected S(2) and S(C). Require empty
   transaction history, no rotation receipt/owner operation, unchanged original
   financial keys/slots, and actual computed readiness. Ordinary reward/state
   changes are verified, not assumed zero or unchanged. Stop before E7; this is
   no rotation/financial qualification.
6. **Budgets, cleanup and publication.** Preparation has one 900-second budget;
   native service sequence has one 300-second absolute budget starting at first
   native launch, including the reopen (no deadline reset). Each ordered engine
   stop has at most 45 seconds within that budget. Reuse applicable retained
   history after diagnosis; no blind retries or proof regeneration. Stop/reap
   every owned process/group, preserve failed attempts, original identities and
   uncertain records. Complete one bounded review, focused evidence/report and
   separate authorized topic publication/readback, return ownership and stop.
   No wallet/provider, new rotation through E7, physical faults, load matrix,
   public activation, main merge, later part or S12 work is included. Relevant
   future provider work still requires verified `9c89aef`-or-successor reuse and
   full safeguards; this work order needs no provider.

## Construction boundary

**Historical P3 endpoint (2026-11-11).**

P3's result is documentation/source-inventory and construction only; every P4
executable check above remains **NOT_RUN**. Simplification removes a proposed
duplicate service implementation: reuse the existing operational constructor and
guard, with one explicit CLI route and one fixed local resource function. Keep
the two audit report contracts distinct. No generic permission framework,
resource tuning surface, recovery engine or new qualification campaign is needed.

OPEN-10/20/21 remain open, L01 observation-only, Z1/Z2 UNRESOLVED; jail/unjail and
Treasury payout stay disabled. OPEN-22 is only partially evidenced; OPEN-23 real
distribution policy remains separate. Whole S07–S11/testnet remain unqualified.
P3 stops before S11-P4 execution and S12.

## P4 implementation and retained-reopen blocker

**Historical original P4 attempt (2026-11-11), before F1 repair/F2 completion.**
BLOCKED/NOT_RUN below describe that attempt's endpoint. Its
[owning report](https://github.com/echo28303/cec-support/blob/b38e933f8e20c5c3fd6ba72faf3ab288806e38ad/reports/CEC-DPoS/S11-P4/SUMMARY.md)
is unchanged.

P4's subsequent instruction selected the work order above. The candidate-feature
CLI now implements the exact nine-value `--dpos-operational-entry` route and sole
optional `--create` switch, reusing the existing live loader, writer, application,
projection and transport. Creation and reopening share the exact
2/64/4096/68,719,476,736 resource policy. Generic Original/staking refusal, both
audits, S07 readers, ordinary 16 GiB defaults and all dependency rules remain.
There is no permission/resource framework, second service or recovery fallback.

Focused candidate and feature-disabled checks passed. One fresh original-key
fixture supplied the public-pin/custody refusals and slot-3 offline preflight;
live slots 0–2 remained pristine for actual node creation. The controller's first
attempt omitted the private umask expected by the initializer and refused writer
creation. After correcting only owned directory modes and the controller, slot-3
creation succeeded, then a collector's genesis authority-horizon assertion failed.
Both failures remain retained. The corrected collector verified the same sole
committed Initialize (sequence 1, height 0), byte-identical guard and authenticated
genesis state before reconstructing the creation boundary and checking clean
reopen. It did not reset custody, create a new writer or regenerate the proof.

At that unchanged creation boundary and clean reopen, actual journal G=23,471,
reserved credit=48,221,859,840 and margin=67,109,054 sum to 48,288,992,365 bytes,
below 68,719,476,736. Creation-boundary arithmetic is explicitly **reconstructed
after the collector failure**, not a passing initial collector invocation.
Computed slot-3 readiness was true; no financial handover occurred.

Three actual node `--create` services then ran the authenticated 12-second,
five-block profile with original 30/40 live power. All live native status and
durable authority projections reached F=2. Ordered native stop exited zero for
all three in 0.026 seconds; projections remained at 2 and each private signing
maximum was L_i=2. Idle ABCI processes were subsequently reaped by SIGTERM; this
does not claim Rust signal draining. The planned coordinates were C=3, H=4.

The stopped collector and an actual node invocation **without `--create`** both
failed with `Ledger(NativeEvidence(Incomplete))`. The exact dependency cycle is:

1. `load_operational_entry` attaches `EvidenceVerifier::from_pinned_rpc`.
2. `open_nam_with_limits` authenticates and replays retained events before serving.
3. Replaying a committed Stage calls native-context validation, whose evidence
   verifier invokes the pinned helper with `--verify-finalized-evidence --rpc-url`.
4. The selected native engines are stopped; their RPC bytes are unavailable.
   The application cannot finish opening and begin listening in the required order.

The actual refusal exited 1, was reaped and preserved its continuity journal.
No component/history loader, blocks option, alternate RPC service or dependency
change bypassed this boundary. Recovery can precede later errors under the store's
existing semantics; journal equality here is not a universal no-mutation claim.
Native pathname rereads and allocation-before-binding-size-check remain unchanged;
there is no same-FD or atomic-input-snapshot claim.

Retained service acceptance is **BLOCKED**. Reopened pre-progress state, fresh C3,
signed H4, strict S(2)/S(C) replay equality and post-reopen financial facts are
**NOT_RUN**. The stopped native state-store join also was not independently
completed; the F2 cut records live native status and post-stop writer projections.
The 900-second preparation allowance was not renewed (542.725 seconds to first
native launch). The one 300-second native allowance was retained through the
diagnostic refusal; no second network or deadline was started. All owned children
were reaped and the original instance/failures retained.

See support `reports/CEC-DPoS/S11-P4/SUMMARY.md` for exact artifact identities,
commands, failure history, review and publication. This is partial implementation
and startup evidence, not completed P4 startup/reopen acceptance. OPEN-10/20/21,
L01 observation-only, Z1/Z2, disabled jail/unjail/Treasury payout and the separate
OPEN-22/23 limitations remain as above. Whole S07–S11/testnet remain unqualified.
P4 stops at this read-only dependency blocker, before S11-P5/S12.

## P4-F1 explicit retained-history amendment

**Historical F1 attempt (2026-11-11), before F2 completion.** The amendment remains
implemented; BLOCKED/NOT_RUN below retain F1's original endpoint. Its
[owning report](https://github.com/echo28303/cec-support/blob/b38e933f8e20c5c3fd6ba72faf3ab288806e38ad/reports/CEC-DPoS/S11-P4/FOLLOWUP-01.md)
preserves receipt/test mistakes and the cleanup overrun.

The subsequent F1 instruction narrowly lifts P3/P4's dependency restriction for
ledger/store replay-source plumbing and this ordinary CLI input. All nine
original options remain individually required. Retained open may additionally
select exactly one `--reopen-native-history ABS_DIR`, with a nonempty absolute
existing directory. Empty/missing/`--`-prefixed values, duplicates, eight original
values plus history, create/history, mixed or generic use refuse. Feature/mode/
syntax checks precede history/private access and callable handlers revalidate.
No-argument open retains its previous behavior. Creation and resource policy are
unchanged; F1 performs no creation or provisioning.

`Ledger::replay_history_verifier` derives an opaque replay source from the same
authenticated live-genesis verifier Arc, already pinned executable, native
pathname and digest. Existing `EvidenceVerifier::from_pinned` verifies untrusted
history bytes with the unchanged signed-history helper. The optional source flows
only through retained `State::apply`/`Validated` Stage validation and shared native
Ledger preparation. It is never installed into a ledger, snapshot or prepared
checkpoint; their original live RPC source remains throughout. Exact Stage input,
context, time, parent, authority, evidence (including empty sets), results, root,
history, updates and persisted records still compare. Missing/crossed history
refuses; there is no RPC-failure fallback or persistent verification cache.
Guard/observer production bytes/pins, encodings, protocol and profile are unchanged.

F1's finite test-only stopped reader holds existing native owner leases, requires
existing LevelDB locks and opens state/block stores read-only/error-if-missing.
Bounded fingerprints compare after close on success and failure. It reuses the
operational guard's same-tip joins and verifies full block/meta/parts, retained
responses, parameters, ancestry/authority and real quorum. The tip uses actual
`LoadSeenCommit`, canonical=false. Public provisioning receipts retain their old
mode; a bounded no-follow/single-link/owner read authenticates their independent
pin and original guard identity rather than imposing a new custody permission.
No private credential or production file reader was relaxed.

On the same original run-01 instance, all three stopped native stores authenticated
F=2 and their real seen-commit certificates, with unchanged source fingerprints.
Frozen F2 closure is separate from P4 evidence. This authenticates native block 2,
not independently post-state S(2). History-assisted retained opening reconstructed
all three exact F2 ledgers/checkpoints and original financial associations. Live
snapshots retained RPC and new native-context preparations with RPC absent refused.
Readiness was computed true; resources stayed 2/64/4096/64 GiB, with no pending
votes/reservations/transition or signing halt. Signed H3 authentication of S(2)
and signed H4/S(3) remain NOT_RUN.

The one-use 300-second F1 allowance began before stopped capture, independently
of the historical P4 allowances. It was not renewed. Two receipt-reader failures
and a bad-authority test's modification of an unused reference file are retained.
The latter input was corrected to the signed block's validator hash; its corrected
runtime refusal remains NOT_RUN. A full construction-comparison prefix then timed
out; mandatory cleanup ended at 300.003468 seconds (recorded overrun/FAIL).
No native engine started. Actual three-service reopen/pre-progress comparison,
fresh C3/H4, strict S2/S3 replay and later closure are NOT_RUN. All original cuts,
receipts/custody/history bytes remain retained; no proof, identity, binding,
slot-3 preflight, create or allowance reset occurred. No substitute RPC service
was started. All owned processes were reaped.

The replay repair and stopped F2 component evidence are demonstrated; full P4
acceptance remains BLOCKED across the original startup prefix and this incomplete
follow-up. See support `reports/CEC-DPoS/S11-P4/FOLLOWUP-01.md` for hashes, commands,
actual scope/failures and publication. Existing recovery effects, pathname-read,
rollback and physical-fault limitations remain. All open gates and whole-slice
nonqualification remain; stop before S11-P5/S12.

## P4-F2 readiness, live and stopped verification

**F2 completion (2026-11-11): PASS across original P4/F1/F2 prefixes.**

The subsequent F2 instruction separates offline readiness, one live-service window
and finite stopped verification. It does not renew P4/F1 clocks or change the
retained-history/RPC-source contract. The explicit controller entry is
`--continue-p4-f2`, with the original root, new output, selected artifact build and
successful readiness. F1's used-marker refusal remains intact; F2 never invokes
its internal correction/fresh-setup paths.

Before services, F2 revalidated original custody, exclusive ownership and native
source fingerprints against F1's immutable capture, then reused that capture and
stopped facts. Both unfinished signed-header authority/raw-evidence refusals
passed (12.929s), followed by all three complete `NodeOptions::application()`
construction/fact comparisons with no listeners (50.829s). Each offline collector
had a separate 300-second outer bound including cleanup. No parser/inspector/
recovery matrix, new proof/identity or slot-3 preflight was repeated.

The root-bound exclusive service marker starts one 300-second allowance
immediately before actual node spawn; a separate native marker prevents another
engine attempt. It binds the original cut, P4/F1 evidence, immutable closure,
readiness, roles and output. Live work stops by start+210s, preserving 90 seconds
for shutdown. Native start requires at least 150 seconds remaining; ordered
native stop shares a 45-second bound and idle apps at most 30 more seconds.
Owned process groups are tracked and adopted orphan helpers reaped before freezing
Phase B. Forced/fallback cleanup or overrun cannot pass. Post-stop engineering
and verification do not rewrite the frozen service elapsed result.

All three actual `cec-abci-node --dpos-operational-entry` processes reopened with
`--reopen-native-history`, no create, original paths/resources/custody, and the
same authenticated 12-second/five-block profile. Before engines, Query matched
F2 state/hash/root/counts/amounts, whole continuity bytes and projection. It joined
the complete construction facts; Query is not an independent public financial or
resource status API. Native start had 286.449 seconds remaining. Original slots
0–2 supplied 30/40 power; held slot 3 remained offline.

Fresh C3 precommits from all three original keys matched the certificate carried
by signed H4. Native exits were 0/0/0; idle app exits were expected SIGTERM, not a
Rust graceful-drain claim. All seven owned groups were empty/reaped, without
fallback/force. Frozen live elapsed was 38.691187s; final committed floors and
private signing maxima were [4,4,4], below E7. Both new allowance markers are
consumed; no second service/native attempt occurred.

With services reaped, separate 300-second outer bounds covered final stopped
capture (0.085s) and strict public/nonvoting private collectors (15.556s). Each
home's complete height-4 closure, including real tip certificates, authenticated
with unchanged source fingerprints. Common floors agreed, so no per-slot native
inspector adaptation was needed. Every captured block 1–4 for every slot was empty.
Strict replay authenticated S(2) through signed H3 and S(3) through signed H4.
Every specifically named C3 checkpoint matched S3's state/root/history/tree/block/
authority; original F2 checkpoints, keys/nonces/slots/financial associations and
history prefixes remained intact. Later private S4 facts were recorded separately
and were not substituted for C3 or claimed publicly authenticated by H4.

Observed S3 issuance/rewards were 200000012000000 / 49152000000, with fees/spends
zero and tree size 9. Final private S4 issuance/rewards were 200000016000000 /
65536000000. Readiness remained computed true, sealed false, installed none;
credit was 48,221,828,624 under the unchanged 68,719,476,736 limit. No financial
handover, rotation, transaction or owner action ran. See support
`reports/CEC-DPoS/S11-P4/FOLLOWUP-02.md` for exact source/artifacts, signatures,
accounting, timing, review and publication. P4/F1 failures, including reconstructed
slot-3 arithmetic and F1's timeout, remain unchanged in their original reports.
All open gates, whole S07–S11/testnet nonqualification and pathname/rollback/
physical-fault limitations remain. F2's dated stop was before S11-P5/S12; the
P5 construction boundary is historical; current S12/S13 scopes are stated above.
