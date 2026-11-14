# B07 operator service

A01 B07 composes the ordinary `cec-node` with its single financial writer and
owned ABCI server, the existing local native guard and the pinned native engine.
The selected service is isolated loopback development; D04 exceptional recovery
remains OPEN. B04/B06 signed-history mode keeps its explicit lack of live consensus.

## Supported contract

`get_health` exposes bounded `operator_service` observations. They report facts;
they do not grant authority. Existing metrics/control authentication and bounded
responses remain in force. The native monitor checks RPC, ABCI, writer and guard
owner control. Its observation has an incarnation, generation, lifecycle epoch,
age and 15-second freshness limit. Missing/stale guard observations are UNKNOWN;
late observations cannot reopen a quiescing or stopped epoch. Financial state is
sampled from the current durable writer separately from cached native observations.

| State | Meaning and source |
| --- | --- |
| Native | VERIFIED_SYNCHRONIZED only after the ordinary RPC/application/writer/guard consistency join. A listener alone is insufficient. Snapshot-only operation is UNAVAILABLE. |
| Sync | Current application/writer height plus CONSISTENT, NOT_READY, BARRIER_PAUSED or UNKNOWN. Public history cannot reconstruct private decisions. |
| Signer | Native private signing height from the owning guard, distinct from native committed/application height; financial halt is reported separately. Missing owner evidence is UNKNOWN. |
| Financial | Current writer readiness, independent of native progress and retained receipt existence. Incomplete handover remains blocked. A receipt is not wallet spendability. |
| Lifecycle | STARTING, SERVING, QUIESCING, FINANCIAL_DRAINED, APPLICATION_STOPPED; admission status and actual collector counts. Final closure is acknowledged in owned process events after joining workers and callbacks. |

Readiness is volatile; the writer, guard and admission boundaries continue their
use-time checks. Metrics queries do not sign, create writers, restart processes or
perform another full audit. No keys, credentials, raw private decisions or private
filesystem paths are added to the health projection.

## Selected admission and execution

The exact B07 descriptor and canonical authorization bind the original root,
four original native/financial/transport identities, genesis, profile, executable
pins and loopback endpoints. This reuses unchanged authority-continuity economics
and capacity, with authenticated 12,000-ms blocks and five-block epochs. Historical
schemas remain exact and crossed old permits refuse. External native signer
configuration is unsupported and refused. No global timing or public admission
changes are selected.

The maintained controller is `scripts/dpos-b07.py`. Its managed artifact bundle
contains distinct ordinary node, fixture, engine, guard, observer, stopped inspector
and controller roles. Preparation creates one fresh custody set, checks capacity
before proving one genuine candidate, verifies admission/refusals and opens all
four writers once. Ordinary process launches and restart omit `--create`.
The only primary root is `.local/dpos-b07/service-01`; this run is retained and
must not be replaced or reused as another fresh campaign.

Each selected invocation writes an exclusive receipt under
`.local/dpos-b07/invocations/NNNN` before services start. At most three invocations
share the same fixture. Each has an absolute 900-second limit, including 120 seconds
reserved for cleanup; aggregate elapsed allowance is 2,700 seconds. Independent
profile height/capacity/retention bounds remain binding. A failure requires stopped
original-effect/custody reconciliation before continuation. Saved-output collector
corrections never launch services or repeat a completed request.

The fixed network request timeout is 30 seconds. The existing anchor coordinator
bounds one cycle to 60 seconds, four HTTP calls, two sources, 121 observations and
16 observed heights, with 500-ms polling and 60-second cycle/restart cooldowns.
It does not retry permanent custody errors or select replacement identities.
The test transport relays genuine encrypted traffic and holds bytes for at most
15 seconds; it never supplies signatures or success responses. Three remaining
original validators retain 30/40 power, strictly more than two-thirds.

## Stop and restart procedure

1. Signal the owned node with SIGUSR1. It closes new admission/queued starts and
   publishes QUIESCING monotonically, joins API handlers and cancels bounded
   producers. Accepted originals remain durable.
2. Wait for FINANCIAL_DRAIN_BARRIER. Blocking closures retain their permits and
   collector leases through completion, including fsync; cancellation of an async
   waiter alone does not release them. Actual worker/collector counts must be zero.
   This barrier covers the API/peer/collector path; ABCI is still live and it is
   explicitly not a native or whole-application signing barrier.
3. Stop the original native guard/engine with SIGTERM while ABCI remains live.
   Require its expected exit zero. Read the complete native journal/FilePV cut;
   the acknowledged native signing barrier follows actual owner exit.
4. Signal the node with SIGTERM. Join remaining ABCI callbacks/client sockets and
   readers. APPLICATION_STOPPED names the final writer sequence and application
   signing barrier. Compare that sequence and native tail after stop/reopen.
5. Reap owned process groups/helper descendants, close proxies/listeners and verify
   native/writer lock release. Forced killing, timeout or merely cancelling tasks
   is not a clean drain.

Same-custody restart requires old owners stopped, locks released, original private
keys, complete native and financial journal prefixes, FilePV, genesis/config and
binding retained. The ordinary loader reauthenticates those facts and the original
signed history; fresh readiness precedes serving. An F checkpoint does not erase
an F+1 private decision. Missing/conflicting history or uncertain/corrupt storage
stays guarded. There is no reprovision, history reset, private-history synthesis,
failover, quorum repair or D04 recovery action in this procedure.

## Implementation and simplification

The change reuses the existing runtime, writer, guard lifecycle, admission leases,
blocking-work capacity, transport, bounded metrics and process reaper. The new
projection is volatile; it introduces no durable readiness/shutdown journal or
supervisor framework. One owning cancellation/join path replaces detached ABCI
listener lifetime. Existing trust-boundary checks remain independent.

The actual execution result, measured stages, original failures, role provenance
and remaining boundaries are recorded below and in the support B07 summary.

## 2026-11-14 selected result

**Full selected B07 PASS: 3 backend + 4 testnet outcomes remain; D04 OPEN.**
One service invocation ran for 234.704 seconds, with no retry, forced exit or
budget overrun. Four ordinary nodes reached readiness at 77.685 seconds and native
H2 at 89.334 seconds. Node3 closed cleanly; its endpoint was actually unavailable
while the other three advanced to H3. The same original node reopened without
create, reached fresh readiness at 170.434 seconds and rejoined H9 at 180.778
seconds. Complete stopped native and financial journal prefixes and private keys
were retained. Native transport logs record connection refusals and bounded
reconnect attempts during this planned absence.

At H9 and H11, real native progress coexisted with financial readiness=false.
Only the two required all-old/all-target handovers were completed. One original
candidate was submitted once. At 233.620 seconds the actual collector count was
one, queued count zero, with 124 genuine transport bytes held. At quiesce, node0
still reported one active collector. All actual worker/collector counts were zero
at 233.755 seconds; native owner exit/barrier followed at 234.285 seconds, and
application/ABCI join at 234.508 seconds. All 14 owned groups exited zero, including
the four pure handover composition helpers. No forced kill was required.

Stopped native capture and independent replay passed: named **F12**, authenticated
by signed **H13**, agrees with all four writer checkpoints. All writers are actually
at H13, durable sequence 37; every private native floor retains H13/r0/step3. Native
tails and financial sequences remained unchanged after their completed barriers.
All 24 owned TCP endpoints are closed, guard/native/writer locks were released,
and both stopped collector helper groups exited cleanly. Replay took 14.848 seconds;
that is replay time, not proof-generation time.

The original API response remains **PENDING_UNKNOWN**. At stopped readback the
original transaction is uncommitted (zero fee charged), with no writer-known
candidate, reservation, vote, receipt or outbox row on any validator. The frozen
candidate and exact original request/response remain retained; no resubmission,
input release, refund or replacement is authorized by this observation. This
service result makes no payment-completion or wallet-spendability claim.

Before services, original preparation failed because its unsigned authorization
JSON had a trailing newline rejected by the strict canonical parser. The failed
bytes/result remain retained. A fixture-only serializer correction and exact
same-root unfinished preparation passed, without repeating custody creation or
proof (fixture/candidate preparation took 18.19 seconds, not an isolated proving measurement). Earlier narrow test-build
feature-closure failures are retained; the correct test closure and separate
ordinary production binary then built successfully with Cargo 16. No native
invocation failed or was repeated.

Fresh focused checks passed: eleven runtime/admission/worker/ABCI cases, failed
receipt-retention/no-success emission, genuine financial pre-sign error/reopen/
original-duty preservation, seven exact permit/loader refusals, four ordinary
preflights, two observer cases, nine guard cases and corrected stopped-capture
binding. Guard cases include missing/truncated/conflicting history, remote signer
refusal, 15 persistence-failure seams, an actual read-only journal descriptor and
sync shutdown latches. Low-space refusal used the existing impossible reservation
threshold without filling disk. Faults are component scope; physical WAL/device
failure and whole-host rollback resistance were not qualified.

The bounded independent review and its corrections passed. Rust/Go formatting,
Python syntax and scoped diff checks passed. No wallet/provider campaign, main
merge, failover, exceptional recovery, public activation, B08/B09/B10 or S14 ran.
OPEN-20 and AT-27/AT-28 have this demonstrated local scope; T03 remains separate.
Supported storage assumptions are reliable local filesystem locking, atomic
replacement and fsync on the same retained device. Missing or suspect custody
requires stop/escalation; the implementation does not repair it.

Native/stopped roles came from immutable build
`64bc636f5a5ba3745be9875a71b26ecd512824f25796210273e6a0e592dd4b1d`.
The ordinary node was build04 (`pndr-local-network-candidate` only); corrected
fixture build05 used the same candidate feature, with test-only orchestration.
Initial proof used fixture build03's recorded wallet feature dependency closure;
no wallet test or service ran. The engine reused its exact maintained pin; guard01,
observer01 and corrected inspector02 retain their actual origins. Rust was 1.98.1,
Go 1.27.1; Cargo.lock was unchanged. Per-role hashes and precise acceptance labels
are in [the support summary](https://github.com/echo28303/cec-support/blob/codex/dpos/reports/CEC-DPoS/B07/SUMMARY.md).

Private receipts are under `.local/dpos-b07/`; `invocations/0001/result.json`,
`service-01/collections/stopped-0001/{acceptance,stopped-verification}.json` and
`component-financial-fault-01/` are retained. Successful closure consumes this
selected outcome; unused invocation allowance is not a request to run again.
