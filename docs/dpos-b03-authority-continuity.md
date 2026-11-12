# B03 authority and financial-obligation continuity

**PASS: B03 closes through the original evidence plus F1–F5 continuation.**
D02/D03 remain approved and unchanged; **7 backend + 4 testnet** remain. F5's
single service allowance is consumed. Later outcomes, S14, qualification and
activation remain outside this result.

## D03 owner decision

Todd explicitly approved the unsupported operator-administration recovery
limitation in this session on 2026-11-12, separately from the prepared packet:

1. No protocol mechanism replaces, overrides or recovers a lost or compromised
   original operator-administration key.
2. An authentic, still-trusted backup may restore the same original key. This
   does not invalidate any other copy or reconstruct missing signing history.
3. A committee, privileged administrator, wallet restoration, timeout or
   consensus-key rotation cannot appoint replacement administration authority.
4. Independent financial-owner rights, delegator claims, lawful exits, historical
   liabilities, signing history and existing safety restrictions remain intact.
5. Unsupported recovery refuses safely. No workaround weakens these guarantees.

The original administrator remains the administrator. Consensus possession,
financial-protocol possession and financial ownership are distinct authorities.
`Registration.financial_owner: FieldBytes` is never interpreted as an Ed25519
financial-signing key. A compromised key is not made safe merely by restoring it.
Loss of administration does not confiscate independent claims or promise liveness
when the existing quorum/history conditions cannot be satisfied. Replacement-root
policy requires a separately approved construction.

## Selected construction

The new closed `staking::authority_continuity_profile()` authenticates 12,000 ms
blocks and five-block epochs. It preserves global/default constants and historical
profiles. B03 uses current-only matched state/control/handover encodings; there is
no old private-store migration or create-on-open recovery.

Original descriptor financial slots retain their order. An original administrator
authorizes a new candidate's separate financial key and that key proves possession
in its own context-bound nonvoting domain. Accepted canonical enrollment order
allocates append-only slots; retired slots are never reused. Historical financial
authority resolves against its own retained mapping, powers and effective
coordinate, rather than the current native key ordering.

The finite domain distinguishes 128 registered candidates, 32 lifetime financial
slots, 32 active native/financial members, 64 administrative controls and the
128-block local horizon. Fewer than three active financial members cannot enable
owner financial operations. Certificate power remains strictly greater than
two thirds of the exact authenticated total; a count hint is not a quorum rule.

The existing handover owns seal, every old report, checked manifest, durable
target installation, every target ACK and release. A new target writer supplies
no fictional old own-report; an existing signer retains its whole private history
and exact old report. A missing old report or target ACK keeps financial emission
closed independently of native progress. Original obligations and certified
restrictions retain their exact bytes and authority through the cut.

An excluded signer observes a fully completed cut without ACKing it or gaining
target signing power. A continuously dormant signer can observe subsequent
complete cuts. `join_financial_target` reuses a returning signer's intact custody
and prior private history; it does not use the pristine-new-key allowance.
`observe_financial_completion` never substitutes for any required old report or
target ACK.

An authenticated native set with missing financial enrollment or fewer than three
financial members produces `FINANCIAL_AUTHORITY_UNAVAILABLE`. Durable native
activation then records financial suspension: effective financial authority is
unavailable and readiness is false. Old intents, restrictions and the first
incomplete cut remain intact. Historical receipts still resolve both certificates
against their own authenticated snapshots. A later supported set must complete
the ordinary handover before fresh financial emission can resume.

`EnrolledWriterAdmission::verify` replays the complete bounded committed public
history from independently trusted genesis and verifies the exact enrollment and
transition. `create_nam_enrolled` requires pristine custody; `open_nam_enrolled`
requires the same admission and intact original private journal. Public history
cannot reconstruct a used key's private signing decisions. The bounded public
admission codec is consumed by the B03-only node option `--financial-admission`.

Repeated live consensus-key transitions share the stable pool's canonical
administrative sequence and retain original-admin authorization, new-key
possession, prior key exclusion and actual emission/effectiveness. The approved
D02 commission ceilings and pending decreases belong to that stable identity.
Pause/return or rotation cannot restore a higher commission or revive retirement.
Native proposal checking uses the complete common ordered monetary/resource fold
on a private hypothetical state. Its effects are discarded; it produces no native
evidence, checkpoint or signing authority. Distinct certified payments sharing an
input refuse before proposal acceptance.

## Capacity and simplification

The new path replaces fixed-four/one-successor dispatch with bounded authenticated
history. B03 manifests store canonical shared projection/dependency dictionaries
and reconstruct each exact signed report before verification. This removes
repeated payload storage without removing a trust-boundary check.

The envelope reserves for 32 lifetime origins, sixteen locally originated facts and
512 KiB local dependency bytes per origin: 512 global facts and 16 MiB dependency
union. The maximum projection is 3,620,920 bytes, manifest 20,754,362 bytes and
completion 20,848,312 bytes. Two completions plus one manifest occupy 62,450,986
bytes before checked enclosing framing, below the unchanged 64 MiB record/frame
ceiling. These are bounded development capacities, not public lifetime claims;
admission must reserve remaining completion credit before optional work.

## Execution and evidence boundary

The packet selects one fresh representative native member-plus-key case and its
same-instance handoff/reopen. Its sole 900-second service window starts immediately
before first application spawn, with useful work ending by +780 seconds and the
remaining 120 seconds reserved for cleanup. No marker, identity, private root or
completed financial action may be replaced to obtain another attempt. Stopped
collectors use separately bounded 300-second commands and retained evidence only.

Original B02 H10/Stage11 and B02-F1 H12 are not opened or modified. Original
coverage/reports, both mains and concurrent work remain outside this change.
Focused results, independent review, actual provenance, publication and final
cleanup will be recorded with their real scope in the B03 support summary.
B04, S14, qualification, deployment and public activation remain outside scope.

## Offline verification before the native window

The executed native case selected profile
`d5c81baca442ab3c7482c81aa3393f4da24a01f81c504180f5341944dccb1207`.
The corrected current capability selects
`144da3014a12d00bd66aca7c57909c9ec0a857a398de04a856da060e2997ff55`.
Original executed binaries and bindings remain retained; no old private store is
converted or repinned to the corrected capability.
Focused Rust checks passed for genuine administrator/possession authentication,
historical mapping, two authorized rotations, permanent pricing and retirement,
exact weighted quorum, all report/ACK barriers, pending-cut suspension and
retained-history return. The 32-active/512-fact/16-MiB-dependency DATA test
reconstructed all signed report bytes; its manifest was 17,963,194 bytes versus
568,046,400 bytes of standalone reports. This is format/capacity evidence, not a
32-node campaign. Genuine proof/certificate proposal testing accepted two payments
individually and refused their conflicting combined input set without mutation.

One bounded independent static review identified and corrected retired-control
parity, retained-custody return, complete monetary proposal evaluation and native
progress during financial unavailability. Its final source/helper/controller
review found no remaining material issue in that scope. The reviewer ran no
builds, proofs or services. Actual native runtime evidence remains separate.

## Selected native result and exact remaining scope

The one fresh instance used source `9ab432b1093fb9d77679beea8a677fb4b507f687`
and immutable build
`c926c7d9b8243230f16e174ad8f5e391805dd9c3cf7891884af2f41ac048340e`.
Offline setup produced genuine genesis ownership, the original fee7 candidate,
its four guarded reservation votes/certificate, registration/enrollment/rotation
objects and the self-bond proof. An initial offline financial-kind refusal was
corrected using the same identities, root, proofs and exact reservation; the
original failed preparation and its executable remain retained.

The sole live window stopped after 14.32 seconds when the first registration
submission returned CheckTx code1. All four application projections remained at
height0. All eight owned application/engine groups were reaped without force;
engine shutdown returned a nonzero native-sync error, so this is **not** a passing
orderly-lifecycle result. The marker remains consumed. No second launch, identity,
root, proof replacement or repeated completed financial action followed.

A separately bounded stopped diagnostic reproduced the exact retained input:
individual entry validation succeeded, while the ordered hypothetical fold
returned `Staking(State)`. Chronological registry validation incorrectly required
an already-committed native block for the proposed current control. The correction
allows only the current incomplete fold's own receipt, without creating a native
block. Durable encoding still refuses that preview. Focused regression checks
exercise this boundary; the corrected native path has not been rerun.

Actual non-genesis native voting, first E/E+1 authentication, native consensus-key
handoff/exclusion, genuine membership handover, pending-install/ACK reopen and
once-only final financial completion/accounting remain **NOT_RUN** after that
refusal. Component signed-fact/codec/capacity checks do not replace those results.
The original candidate and registration financial duties remain retained; no
payment completion, cancellation, refund or input release is inferred. Original
B02/F1 state and evidence were never opened or changed. Both mains and concurrent
work remain outside publication scope.

## Main integration

The main integration preserves the retained Swaps operational effect-lease journal
record at tag27, B03 financial join at tag28, and assigns B03 excluded-completion
observation tag29. The topic's provisional observation tag27 collided with main;
that provisional event was not reached by the failed height-zero B03 case. Its
original executable/state remains retained; no private store is converted.
A focused codec regression checks all three distinct encodings and refusal of
truncated/trailing bytes. Main adoption does not close B03 or renew its native
window.

## B03-F1 authorized continuation (2026-11-12)

The separately approved `CEC-DPoS-B03-F1-v0.1.0` continuation permits one
independent fresh case at `.local/dpos-b03-f1/native-01`. It preserves the failed
original B03 instance and its obligations; no old instance is reopened or repinned.
The external exclusive `.local/dpos-b03-f1/native-use.json` consumes only the new
900-second window, with its final 120 seconds reserved for cleanup. D02/D03 and
the all-old-report/all-target-ACK financial barriers remain unchanged.

Offline corrections add actual CheckTx/PrepareProposal/ProcessProposal checks
using the exact fresh certified registration and the real durable writer, plus
actual application readiness and stopped public-store history capture. Preview
routing must leave durable state and financial vote counts unchanged. Stopped
named-checkpoint observation is nonvoting and records current financial readiness
separately from native progress. Original SUMMARY and audit coverage are retained.

The original shutdown failure arose when the pinned consensus reactor attempted
`State.Stop` before that state had started while still waiting for sync. The
correction requires the owned reactor/state, unchanged waiting/not-started state,
and the paired exact diagnostic plus typed `ErrNotStarted`; unrelated errors
remain fatal and upstream diagnostics remain visible. The old nonzero exits
remain failures. The F1 follow-up report records the selected runtime outcome.

### F1 executed result and stopped correction

**FAIL, 26.803 seconds; B03 remains PARTIAL/BLOCKED, 8 backend + 4 testnet.**
Executed source `015503f84bf3456d8b2098b7212454598c74d668`, profile
`144da3014a12d00bd66aca7c57909c9ec0a857a398de04a856da060e2997ff55`, build
`5a0bb8bd2e469221c106fcdedf3abfcde3b520f67d2717d939216988154d2f4c`.
The exact fresh handler preflight passed with the real writer unchanged. Live
registration CheckTx returned zero, but every application exited 78 during first
FinalizeBlock with `SIGNED_CHECKPOINT_EVIDENCE_MISMATCH`; CEC projections stayed
at height zero. No native member/key transition, financial handover, pending ACK
reopen, obligation settlement or signed named-final replay was established.

The observer's initial `supported_native_staking` allowlist omitted the B03
profile. `inspect_finalized_native` therefore refused before spawning the signed
block inspector. The stopped correction admits only the exact existing B03
profile into that authenticated path and checks the gate in handler preflight.
A separate 13.06-second public-genesis-only check passed; it opened no writer or
native database and made no signatures. Matched corrected node/test builds passed
with Cargo16, release/locked/offline and the original feature selections. Those
outputs were never substituted into the failed case or launched as services.
The profile remains unchanged. This check does not prove full FinalizeBlock or
any missing native outcome.

The controller's secondary refused RPC connection initially masked the exited
applications. Offline correction now checks owned actor exits around observation
and records their codes without retrying RPC or signed operations; 13 focused
controller tests pass. One bounded independent review and its correction follow-up
found no remaining material issue in those inspected changes; the original review
missed the observer gate. It was not independent runtime reproduction.

All eight owned groups were reaped without force, within the 900-second allowance.
Native exits were all nonzero: one `CONTROL_QUIESCE_FAILED`, three
`PROXY_APP_STOP_FAILED`, following actual ABCI crashes and consensus failure.
They remain FAIL and are not whitelisted as orderly cleanup. The earlier
unstarted-state diagnostic pair did not occur in F1. Its correction is still
component evidence only. The fresh fee7 reservation, proofs, controls, private
history, native decisions, artifacts and consumed external marker remain intact;
no input release, replacement identity, repin or service restart occurred.

The sole F1 allowance is consumed. Full details and per-role provenance are in
[the F1 follow-up](https://github.com/echo28303/cec-support/blob/codex/dpos/reports/CEC-DPoS/B03/FOLLOWUP-01.md).
Original SUMMARY, A01 coverage, B02/B02-F1 and both mains are preserved. No later
outcome, S14, qualification, deployment or activation was attempted. Scoped
ownership returns with no owned service active.

## B03-F2 authorized closeout (2026-11-12)

The separately authorized F2 entry is `scripts/dpos-b03-f2.py`, sharing the
maintained F1 controller. It binds only `.local/dpos-b03-f2/native-01` and its
exclusive external `native-use.json`; original B03/F1 custody, consumed windows
and failures remain retained. D02/D03 are unchanged.

Before live-case binding, the signed-offline regression
`b03_finalization_tests::signed_offline_finalization` exercises the ordinary B03
loader, actual finalized-block inspector, H1/H2 FinalizeBlock/Commit, durable
Info/query/checkpoints and signed H2 authentication of S1. Fresh scratch identities
and canonical signed native blocks are separate from live custody. Its finite
public fixture transport supplies bytes without granting trust. Current-height
commit files and future headers are absent at each finalization boundary; altered
hash/prior-AppHash inputs refuse before durable activation. This is component
evidence with scripted coordinates, not native consensus acceptance.

The narrow test-fixture dispatcher now recognizes the existing B03 capability;
the production helper's verification rules are unchanged. F2 uses the same
report/ACK/reopen/controller flow and adds explicit first committed-registration
Info/query evidence before enrollment. Exact F2 history/preflight/stopped-writer
selectors replace F1-only test routing. No shutdown-crash exclusion was added.

The sole live window remains 900 seconds from first application spawn, useful
work 780 seconds and cleanup 120 seconds; planned stops/reopens consume the clock.
Every ordered stop and old-key refusal retains its 45-second bound. Unexpected
failure stops the same case without automatic relaunch. Stopped replay has a
separate 300-second bound. Native progress and financial readiness remain distinct.

Results, remaining A-F obligations, per-role provenance and publication are in
[the F2 follow-up](https://github.com/echo28303/cec-support/blob/codex/dpos/reports/CEC-DPoS/B03/FOLLOWUP-02.md).
B03 remains PARTIAL/BLOCKED until all original deliverables pass; no later
backend outcome, S14, qualification or activation is selected.

### F2 executed boundary

**PARTIAL/BLOCKED; 8 backend + 4 testnet remain.** The single F2 case
consumed 26.627142 seconds at source 15c59453c6d93635676886ec9d88039374676253,
build 757cfa8bf47b006bd3324f05ed29ac00bd54e008966aa457684b6a8f87ad2f99.
The signed-offline regression passed 1/1 in 6.28 seconds with four real-helper
refusals; exact live-case proposal preflight passed without mutation.

All four ordinary applications committed registration at native H1 and actual
Info/query agreed. All four native engines then stopped orderly with exit 0;
idle applications exited by SIGTERM. The stopped capture test executable rejected
the F2 root with `B03_F1_CAPTURE_JOB_BINDING`: its exact-root/schema dispatch
still selected F1 only. This test-role applicability gap was missed by readiness
review despite correct binary provenance. All nine actual groups were reaped
without force or timeout. Native shutdown passed at this reached boundary; the
exporter failed. Neither result rewrites F1's application-crash shutdown failures.

The case ended before enrollment/funding, 4-to-5 activation, missing-report native
progress, same-writer pending-ACK reopen, consensus successor/old-key refusal,
carried-candidate settlement or signed named-F replay. These remain NOT_RUN.
The original F2 fee7 candidate, reservation, keys and private histories remain
under their exact bindings; no cancellation, release, replacement or relaunch
follows. H1 has no H2 follow-on, so its local post-state is not claimed as signed
S1 authentication. The separately corrected stopped exporter can only improve
observation of the retained public H1 bytes; it cannot complete missing actions.

The stopped observation correction now pairs exact F1/F2 roots and schemas,
with crossed/unknown/neighboring-root refusals. Python 20 and affected Go DATA
checks pass. A separate corrected test inspector captured all four retained H1
public prefixes with source bytes unchanged; no live binding was repinned. Its
seen tip does not authenticate S1 without H2. Original failed output/result and
consumed marker remain unchanged. No live service or financial action followed.

## B03-F3 retained H1 continuation (2026-11-12)

The F3 entry `scripts/dpos-b03-f3.py --phase continue-registered` resumes only
`.local/dpos-b03-f2/native-01`. It cannot prepare/init a replacement case or
submit registration again. Its separate `.local/dpos-b03-f3/continuation-01`
contains the reviewed selection, executable roles and receipts; the exclusive
`.local/dpos-b03-f3/native-use.json` binds that selection to the original F2
root/device/inode, consumed marker, candidates and readiness. F2's bin, manifests,
failed/successful captures and result remain historical objects.

Before the one new 900-second absolute window, the bounded retained Rust phase
opens the four original H1 writers with complete authenticated history, confirms
registration once and the original fee7 restriction, and creates only missing
certificates for the retained enrollment/bond candidates. Existing entries are
verified against their exact candidate bytes. Ordinary CheckTx, PrepareProposal
and ProcessProposal check canonical ordered admission without durable mutation.
There is no new proof, reservation or registration for the original payment.

The unchanged node/guard/helper/engine retain their actual F2 build origins.
Only the affected test/controller roles change. The selected corrected inspector
is `921abe903f79346b93ddc1716d3843e5fe3137f91f42c6cbfeed735687379390`;
F3 capture jobs retain the F2 root/schema pair and write `captures/f3-*` children
of the original instance. Initial H1 capture is local post-state plus authentic
native closure; only a subsequently observed genuine H2 authenticates S1.

Actual application Info/query at H1 precedes engine startup. Planned stops,
new-member/successor starts, same pending-install writer reopen and one typed
old-key refusal share the absolute window, ending useful work at +780 seconds
and reserving 120 seconds for cleanup. The unchanged all-old/all-target barriers
control financial readiness; native progress never releases an obligation.
Final stopped replay uses separate 300-second commands. A live failure consumes
F3 and permits no automatic service relaunch. The execution disposition belongs
in support `reports/CEC-DPoS/B03/FOLLOWUP-03.md`; counts remain 8+4 until full B03
acceptance is established.

Simplification: reuse the existing controller, phase logic, guarded APIs and
reaper; separate execution/output identity from retained custody. No new campaign
controller, storage schema, quorum, migration or recovery authority is added.

### F3 executed boundary and stopped correction

**PARTIAL/BLOCKED; 8 backend + 4 testnet remain.** F3 used the same F2 instance
and one new marker, not replacement custody. Four complete H1 private journals
joined the signed H1 certificates, had maximum private decision H1 and no pending
intent. The original registration, candidates, proofs, fee7 reservation and two
restrictions were retained. Actual H1 writer readiness and ordinary exact-entry
CheckTx/PrepareProposal/ProcessProposal passed before services. Existing prepared
entries reconcile by authenticated receipt and exact candidate bytes, without
repeating their certificates. Canonical proposal order is checked independently
of submission order. The 26 controller checks passed; F2 finalization evidence
was reused, not rerun.

Executed source `7c539365f47a812e96891a07feb46dadf02663ab`, immutable selection
`9ea0baf99cb37eb739ddf80b696591b93d524efe8d34f3f79825b68621a3ad16`.
The single window ended after 112.8365 seconds: original enrollment committed H2,
self-bond committed H3, and all four applications reached H6. Native shutdown was
ordered: all four engines exited zero in 0.0369 seconds; idle applications then
received SIGTERM. The corrected inspector successfully captured the four stopped
H6 homes through the F2 schema into `captures/f3-member-E-minus-one`.

The next `anchor-6` command failed before spawning its replay helper. F3's writer
loader retained a live RPC verifier where public replay requires the exact
captured-history verifier. This controller/test routing defect, missed in the
bounded static review, consumed the allowance; no service relaunch followed.
The correction keeps history-bound genesis for stopped anchors/replay and live
RPC genesis plus bounded replay dependencies for writer phases. A separate
300-second stopped command passed on the same immutable H6 capture in 36.93
seconds including cleanup; independent replay and all four original writer
checkpoints agree. It created no signature, financial handover or payment.

Observed H6 state is
`0bc795efb6f47a60543853a68c86b4d7c33eb650361ff3b1b0f515de91349db4`,
issued 200000024000000, zero fees, one bond input spent. All four financial
writers remain unready, unsealed and uninstalled, retaining the original fee7
candidate and both restrictions. Native private maxima are H6 with no pending
intent; original private journal prefixes are unchanged. Genuine H2 now exists;
initial S1 has its real following header in the verified prefix. H6 has no H7
follow-on, and neither named F nor signed F+1 exists for the original payment.

New-member startup/signing, native progress with a withheld report, all-old/all-
target completion, pending-install reopen, successor/refusal and once-only fee7
settlement remain NOT_RUN. No new member writer or transferred native home was
created. The exact next executable boundary is the original H6 member admission/
transfer; the consumed F3 allowance grants no further service execution.
See [FOLLOWUP-03](https://github.com/echo28303/cec-support/blob/codex/dpos/reports/CEC-DPoS/B03/FOLLOWUP-03.md).
Original reports, coverage, failures, markers and frozen selections remain intact.

## B03-F4 retained H6 member continuation (2026-11-12)

`scripts/dpos-b03-f4.py` selects the same F2 instance and a separate immutable
F4 selection/output under `.local/dpos-b03-f4/continuation-01`. Its
`prepare-member` phase runs before services: ordinary authenticated admission
creates the original unused v4 writer once, retains three old reports and the
missing fourth report, transfers only checked stopped public-native stores from
v3, constructs/reopens the ordinary v4 application without serving, binds its
original guard, and invokes the selected inspector on that newly prepared home.
An existing admission/database is reconciled and reopened, never recreated.

`continue-member` starts all five ordinary applications at H6, checks actual
Info/query before native startup, and resumes at E7/signature/H8. Completed
registration, enrollment, bond and original reservation are outside its dispatch.
The first cut retains all-old/all-target refusal and same pending-install writer
reopen/exact ACK. Later necessary five-member financial cuts use the same ordinary
seal/install/release APIs. Successor coordinates come from actual rotation
inclusion and are independently checked against authenticated consensus history;
the retained E7 member boundary never changes.

Stopped anchors (including the successor anchor) and final replay remain bound
to their exact capture history. Financial opens retain live RPC context with a
bounded history dependency. Focused F4 routing exercises those actual loader paths
and the selected inspector with the unchanged F2 root/schema pair. Captures use
fresh `f4-*` children of the F2 captures directory. The exclusive, synced,
no-follow `.local/dpos-b03-f4/native-use.json` binds one absolute 900-second window,
780 seconds of work and 120 seconds of cleanup; shorter stop/refusal bounds stay
45 seconds. Failed first spawns consume the allowance. No automatic post-failure
relaunch or replacement custody follows.

Simplification: the existing controller, capture worker, guarded financial APIs,
transfer checks and reaper own the remaining path. No new chain, proof, storage
schema, quorum, profile, recovery root or broad qualification is introduced.
Actual disposition is recorded in support B03/FOLLOWUP-04.md; counts stay 8+4
until every original B03 acceptance boundary is established.

### F4 executed member result and retained financial boundary

**PARTIAL/BLOCKED; 8 backend + 4 testnet remain.** F4 performed the real H6
admission once, sealed three old reports, transferred v3's checked public stores
to v4, constructed its ordinary application without serving and bound its guard.
The selected inspector captured the new v4 home with the original F2 schema.
Five H6 writer heads matched; all remained financially unready. Preparation
completed before any service; v4 is now USED and must only be reopened.

Executed source `0a11679185788d03557e83d5f9fa83a4cab7b5ea`; immutable selection
`53724ffb9ca24461205f9105b33c58210298ec6f7d4e762127704913a66599d7`.
The single F4 window ended after 111.8553 seconds. All five ordinary applications
opened at H6 before engines. Genuine E7 new-member precommit, necessary weighted
contribution (100000000 of 120000040), exact durable authority/intent/response/
signature join and signed H8 passed. Native progress with the same three old
reports and missing fourth report passed, with every financial writer closed.
All five native engines exited zero in 0.0318 seconds with applications available;
all twelve actual live-attempt groups were reaped without force or timeout.

The fourth report was then obtained and the all-old manifest verified. The first
installation became durable on writer0, but its following reservation import
returned `Configuration` before ACK. The cause was the `LearnReservation`
capability check admitting S06/Swaps but omitting B03, despite B03 installation
already requiring that import. The one-line correction includes B03 while
preserving payment-kind, proof, accepted-root, historical-certificate, transaction,
conflict and all-old/all-target checks. A genuine retained-public-input regression
passed (valid original proof/Reserve; corrupted/crossed certificates and unsupported
admin kind refused), with unchanged profile and no writer/signing effects.
The affected ordinary node was rebuilt and frozen separately; it was not launched
or substituted into the executed selection. No service or financial resumption
followed the terminal failure.

Stopped observation and signed member replay used the same immutable five-home H8
capture. All five named H7 writer checkpoints agree with independent replay and
real signed H8; real H7 authenticates S6. Actual H8 is
`2cac04040e4750b86ad7aeca599dde6dc66ae4d224a2ac8582a54e3737be1056`,
issued 200000032000000, fees0, one bond input spent. H8 has no H9 follow-on.
All old reports are retained; writer0's exact manifest is installed without ACK
(sequence34), writers1-3 are sealed but not installed (sequence33), and v4 remains
uninstalled (sequence5). Every writer remains unready. The old four retain the
original fee7 candidate and two restrictions; v4 has not yet imported that duty.
No original fee7 publication, inclusion, settlement, refund or input release exists.

The next exact boundary is resuming that SAME partial installation and completing
the remaining target installs/ACKs, selected pending-v4 reopen and full release.
Those actions, successor/refusal and named original-payment F/F+1 remain NOT_RUN.
F4 is consumed. Source correction, compilation and member replay do not renew it.
See [FOLLOWUP-04](https://github.com/echo28303/cec-support/blob/codex/dpos/reports/CEC-DPoS/B03/FOLLOWUP-04.md).


## B03-F5 retained H8 recovery and closeout (2026-11-12)

F5 resumed the SAME F2 instance at H8, with its original profile, custody,
complete histories, candidate and Reserve. No registration, enrollment, bond,
member entry, proof, reservation or identity was recreated. F4 E7/H8 signing,
missing-report progress, signed member replay and exact old reports were reused
at their original bindings.

Before services, the corrected ordinary writer APIs resumed writer0's IDENTICAL
installed E1→E7 manifest, imported original reservation knowledge and issued its
ACK. All five targets installed that manifest. Completion omitting v4's durable
ACK refused with every writer unready and restrictions intact. SAME USED v4
reopened and returned byte-identical ACK without a sequence change. All writers
released the complete four-old/five-target result, preserving H8 monetary state.
The original rotation was then certified; actual non-serving CheckTx,
PrepareProposal and ProcessProposal passed without changing committed state or
financial signing counts. The selected inspector executed with F5 task/F2 schemas.

The thin retained route skips completed member/join-finish work and explicitly
shares F4's later-cut, history-anchor and final-replay paths. Its new marker binds
the original instance, consumed prior markers, current private histories, completed
first cut and reviewed immutable roles. The corrected node and updated financial
test execute the import repair; compatible guard/helper/engine/inspector are reused.
No profile, codec, quorum or custody migration was introduced.

The only F5 service window lasted352.7503s, including cleanup, under900s with
780s work/120s cleanup limits. Original v0-v4 reopened at H8 without --create;
actual Info/query preceded engines. Exact rotation inclusionR9 selectedH10/E12,
with independently authenticated parentH11. The genuine successor E12 signature
was necessary at113333327 of140000039 weighted power; signedH13 and complete
private-intent/certificate joins passed. Only checked stopped PUBLIC native stores
moved to the prepared successor; its application exclusively reused financial
writer4. The E7→E12 cut used every old report and target ACK; no additional
intervening cut was necessary. SAME original fee7 payment included once atF14,
with real signedF15. The old native identity naturally exited1 with typed
production exclusion, before any new old-key signing; its private maximum isH11.

Two collector defects were corrected on stopped evidence, with original failures
retained and no service/monetary retry. F5 now expects the production CLI's exact
`native guard failed closed:` prefix. The native fee accountant now checks the
consumed holding balance0, funded fee7 exactly at namedF and0 at every prior
block, plus existing once-only payment and full conservation checks. A separate
immutable corrected stopped test passed signed F14/F15 replay and all five named-F
writer checkpoint comparisons. Latest H15 readiness is separately true on all
five writers, effective=financialE12, unsealed, with original restrictions retained.

One bounded independent review and its affected collector checks completed.
Focused controller checks passed41 cases; only affected Rust test builds ran with
Cargo16 and the compatible release/locked/offline cache. All15 normal native
incarnations exited0, idle applications exited SIGTERM separately, and all46
actual runtime/preparation/verification groups were reaped without force. All1808
protected historical files, original private-history prefixes, mains, B02 H10/
Stage11, B02-F1 and original reports/coverage remained unchanged. No later outcome
or public activation followed. See
[FOLLOWUP-05](https://github.com/echo28303/cec-support/blob/codex/dpos/reports/CEC-DPoS/B03/FOLLOWUP-05.md)
for accounting, exact origins and the preserved collector failure boundary.
