# S18 joined architecture integration

**Current result (2026-11-17 UTC): selected local BTC/CEC cooperative acceptance
is complete under the owner's explicit operational-window amendments.** Final
native/BTC accounting passed at F1481 with signed successor1482, balances
Alice1039/Bob29/Carol29, exact payout-only onward input and authenticated
historical payout receipt. The one successful normal replay was reused for a
separately pinned Python verifier correction; its earlier outer failure remains
recorded. All owned services stopped and encrypted retention authenticated.

The original single eight-hour completion fit failed; this result does not
relabel it. Monetary clocks, fees, consent, signing and capacity stayed intact.
All required operators must cooperate/remain available and the owner must
respond in time. Broader public/real-value readiness, Byzantine liveness and the
remaining DPoS Exit completion are outside this result. The
[support closeout](https://github.com/echo28303/cec-support/blob/codex/swaps-s01/reports/CEC-SWAPS/S18-P2/SUMMARY.md)
records the finite acceptance decision and final topic publication.

## Historical implementation and continuation record

S18-P1 joins the completed swaps lane with reviewed main and adds selected
finalized native Claim/Refund payout receipts through the existing disclosure
and sole-owner export APIs. Its evidence scope is a fresh signed-offline monetary
component, encrypted storage and local Unix IPC/compiled CLI. The separately
selected S18-P2 implementation below composes the local BTC/CEC handover/recovery
route. Its original r1 reached native H1 and then stopped on a controller timing
write failure: P2 is **BLOCKED/PARTIAL**, and whole S18 remains **OPEN**. P1
evidence does not establish P2 acceptance. The first five continuations remain
consumed historical attempts. A subsequent explicit grant supplies five more
slots, 6–10, and a separately bound eight-hour operational window. Slot 6 consumed
one of those slots, completed all four protected enrollments and provider startup,
then stopped on the owner's S18 plan-header check. Slot 7 subsequently failed
service restoration at `CREATE_DIR`, before Alice/archive authentication or
native/Core/provider launch. Slot 8 subsequently restored all four original
service sets, restarted native at H14 and reused original Core, then failed
protection of owner 3 after the first three owners passed. Slot 9 later restored
cycle 8, completed all-four protection/saved kits and stopped at the contacts
backend's staking-configuration presence check. Slot 10 then completed contacts
for all four owners, but its first initial snapshot failed because the cold
opened wallet retained durable H1 and had not synchronized to the requested cut.
Slot 11 subsequently passed initial cold snapshots at H35 and bilateral Terms/
approvals, then stopped on the first retained Adopt prepare refusal. Its exact
backend cause was unconfirmed at that stop. Slot 12 subsequently authenticated
the original `HistoryNotReady` refusal and no-plan observation, then failed
`PRIVATE_READ` while trying to digest the protected receipt through a logical
path. No Sync/child/Prove/Submit/Exit/Fund followed in slot 12. Slot 13 then
authenticated that original refusal again, synchronized to H72, audited no plan
again and created/proved one linked semantic Adopt child. Its original Submit
was dispatched and the native API reported `CHECKPOINTED`; authenticated final
replay and accounting remain pending. The subsequent original Adopt Sync to H89
refused `HISTORY_NOT_READY`, with `PROTECTED_STATE` at replay before installation.
No private Confirm, Exit or Fund followed. Subsequent source/public-filename
diagnosis identified a signed-history cache ending at H81 while Sync requested
H89. Slot 14 then stopped before opening the wallet: exact history-byte retention
refused `RETAINED_BYTES_CHANGED`, with no new effects. Slot 15 then passed the
collector, original Adopt and real Exit preparation/proof. The original Fund was
protected and genuine `held-fund.json` exists, but independent original DPoS
Submit failed with `S09_MANAGED_STOP_UNHEALTHY` and a closed NativeReady handshake
pipe. Fund/Exit effects remain uncertain; no effective-boundary result exists.
Cleanup left all processes terminal but included an owner-stop error and forced
Carol termination, so cleanup is not PASS. Fifteen continuations are consumed;
five slots 16–20 remain and **slot 16 is NOT_STARTED**. Window 3 and the original
600-second held-Fund deadline are retained; the second additional reset is unused.
Protective wallet recovery remains NOT_RUN. Partial closeout is now blocked at
the genuine held Fund → Exit → handover boundary: shutdown ended the original
held connection and the hook has no durable reattachment API. Remaining slots or
a deadline reset cannot replace that exchange or renew its financial clock.

A subsequent finite read-only replay authenticated captured cut H152 and its
signed successor H153 using the original pinned generator and observer. It
confirms the original Adopt at H88 and the expected staking claim. The original
Fund and RequestExit are absent from that verified prefix. This narrows the
evidence through H152 only: the captured prefix predates the failed submission,
so terminal Fund/Exit outcomes and private reservations remain unresolved. The
original hold deadline has expired. No service, writer or wallet was opened, no
continuation slot was consumed, and full P2 remains BLOCKED.

Current r2 finance is **PARTIAL/BLOCKED**, not whole S18 PASS or COMPLETE.
Use20 passed original reconciliation, restore/FENCE, retained external reopen,
live stale-source refusal, full mixed-native Start checkpoint and fresh Start
authentication. START_PROTECTED then refused external-pin geometry before
ActorReady/Claims. The original first-reveal cutoff, **2026-11-16T02:54:35Z**,
passed without Claim; frozen Terms are not renewed. SDK25's narrow protected-S18
path correction has component PASS but full runtime Start is **NOT_RUN**.
The r2 stop snapshot records20 invocations and one additional reset consumed;
its window3 and signed Terms remain historical and expired. The owner has now
approved fresh r3 Terms/funding and unlimited necessary operational continuations,
resets and fresh journeys for this same goal. R3 has separately checked offline
genesis/profile preparation; its standing-authority launch selection is underway;
see [R3 offline preparation](#r3-offline-preparation). Current r1/r2 state and
all failure history remain preserved; the linked support report retains the full
attempt ledger.

The selected component passed: CEC Claim100, NAM Refund100, actual onward
Claim spend98 plus fee2, six monetary effects and24 CEC fees at cut F6/signed R7.
Both payout origins passed encrypted reopen, actual Unix IPC/private export and
the normal standalone verifier; the Refund also used the compiled wallet CLI.
The synthetic session host and historical retained-workflow setup are component
scaffolding; native proofs, certificates, signed history and receipt verification
are genuine. Execution took98.11s, including29.07s native fixture construction,
32.53s owner setup and36.45s IPC/independent verification. These phase times are
not pure proving or live-liveness measurements. Detailed checks, earlier failed
fixtures, artifact origins and publication are recorded in the single
[S18-P1 report](https://github.com/echo28303/cec-support/blob/codex/swaps-s01/reports/CEC-SWAPS/S18-P1/SUMMARY.md).

## S18-P2 bounded r1 outcome

Original r1 preparation **PASS**. Actual native startup **PASS** in 76.765 seconds,
with all four native validators observed at H1. The controller then failed its
second timing-record write with `FileExistsError`: the inherited `base.save`
writer correctly refuses replacement and was unsuitable for successive timing
snapshots. One epoch and two epochs were **NOT_RUN**. Core, providers, the native
Fund, DPoS actions, recovery, receipt and onward spending had not started.

All owned services stopped through the normal `Run.stop` path: cleanup **PASS**
in 0.155 seconds. The original parent lasted approximately 77 seconds, without
overrun. Original timing and controller start-failure evidence remains preserved.
The maintained correction appends private `phase-timings.jsonl` events instead of
replacing prior timing records; its two focused regression cases **PASS**.
That correction caused no service restart or new parent and does not qualify
the unfinished live stages. The single sanitized
[S18-P2 report](https://github.com/echo28303/cec-support/blob/codex/swaps-s01/reports/CEC-SWAPS/S18-P2/SUMMARY.md)
owns the actual failure, checked scope, artifact origins and cleanup record.

### First five authorized continuations (retained history)

The owner's later grant, “I authorize 5 more continuations,” selected at most
five continuations of this same retained r1. Each consumed an exclusive numbered
marker and an immutable corrected-source/artifact selection. All retained the
original genesis, keys, signing histories, clock origin, work cutoff and parent
deadline; no new parent or funded journey was created. The original failure and
its cleanup were preserved, with separate continuation captures and cleanup rows.

| Continuation | Actual result |
| --- | --- |
| 1 | Stopped before native restart because the original hold-channel record correctly refused replacement. Later records use the continuation number. |
| 2 | Native restart PASS; actual H1/H5/H10 gates PASS and public history through H11 captured. The normal history server rejected a lease above its 21,600-second maximum before Core setup. |
| 3 | The normal history server rejected selected DATA files with mode 0600 before native restart. Selected owned public history is now frozen to its required 0400 mode. |
| 4 | Retained native restart and epoch gates PASS; fresh local Core setup PASS. Owner-zero initialization succeeded, but protected archive enrollment refused the missing exact S18 authority mapping. |
| 5 | An explicitly selected fixture-host successor reached the corrected protected enrollment boundary. Its fresh worker namespace then refused `uid-map`; no provider or financial operation followed. |

The source correction adds exact S18 protected archive scopes and all four
service routes. `continue-create` uses the existing authenticated pre-enrollment
binding for owner zero, retaining its initialized custody; it never initializes
that owner again. Other owners follow the ordinary creation path. Offline
retention-key preparation now precedes provider bootstrap and shares the existing
protected-custody implementation. Native/BTC engines, normal consumers, proof
identity, all three Cargo locks and the enrolled genesis remain unchanged.
The selected successor fixture host passed six focused S18 tests; the current
controller passed five tests, including exact integer continuation slots,
contiguous use markers, consumed/exhausted admission refusal and read-only joins.

At the fifth stop, the namespace gate was **BLOCKED**: the mapped UID-zero
controller and the protected worker's fresh user namespace did not compose.
Initial inert probes allowed the worker with a nonzero mapped UID after complete
capability drop, but the then-current same-user-namespace private-PID wrapper
refused startup. That failure and its diagnosis remain retained. The later
shared-namespace correction and its actual bounded checks are recorded below;
the old unresolved diagnosis is not current guidance.

Every continuation completed owned cleanup without errors or deadline overrun;
no owned services remain. The original signing state, Core data, partial owner
custody and all failure evidence remain retained. The first five slots remain
spent; the later explicit grant does not reuse them. Financial handover,
protective recovery, receipt, onward spending and final accounting remain
**NOT_RUN** in the live journey.

### Additional grant and slot 6 result

The owner explicitly granted five additional continuations, numbered 6–10, and
one new eight-hour operational window. The separately bound window starts
**2026-11-15T14:30:44Z**, has work cutoff **2026-11-15T22:00:44Z** and ends
**2026-11-15T22:30:44Z**, reserving 30 minutes for cleanup. It supplies scheduling
time only for those five slots. Original parent bytes, chain-clock origin,
genesis, keys, signing histories and protocol/financial/service allowances are
preserved; this is not a new parent, r2, renewed Terms or new funded journey.
The exact window and consumed artifact/selection identities are in the single
linked S18-P2 report above.

Slot 6 completed all-four protected enrollment **PASS** in 20.848 seconds and
prepared a new retention key through the existing protected mechanism. Original native restart **PASS** in
66.242 seconds at H12; the original Core fixture was reused. Service bootstrap
**PASS** in 14.260 seconds and provider startup **PASS** in 0.816 seconds. The next
protection call failed after 13.781 seconds with `CONNECT INVALID_WALLET_ARTIFACT`
for owner 0, before any trade, Terms or Fund.

The owning service opener accepted the S18 context but demanded predecessor
`PNDRCURRENTD\x01\x01` bytes; the valid selected four-owner plan starts
`PNDRSWAPS18D\x01\x01`. The maintained host path now checks the exact selected
family. It does not accept the predecessor as an alternative S18 encoding or
change the normal runtime roles, proof identity or signed service policies.
Host07 passed six focused S18 checks before slot 6. Host08, containing the
plan-family correction and stopped-service restoration, passed eight focused
S18 checks plus one genuine age/tar/bubblewrap restoration, tamper and no-clobber
case. Fifteen focused Python checks PASS at their component scope.

The namespace composition now uses one shared child user namespace B, mapped
to UID 1000, for source wallet, recovered wallet and original Core. Bootstrap
SETFCAP is dropped after B is created; wallet effective/permitted/inheritable/
ambient/bounding capabilities are all zero. The actual inert maintained
namespace/Capture/RecoveryView integration **PASS** in 0.338 seconds. Fresh
protected worker isolation and genuine current Core process checks remain in
force. This is no longer the old unresolved `uid-map` blocker, and the inert
case is not a financial/recovery qualification.

Slot 6 stopped all owned services with cleanup **PASS**, `owner_stop_errors=[]`
and zero overrun. All four encrypted service archives passed authenticated EOF
validation in 13.329 seconds. The exact restoration path now authenticates all
four archives before publishing into empty private tmpfs, reuses Alice's original
protected key, and appends numbered cleanup archives. Host08's eight S18 checks
and genuine age-EOF/tamper/no-clobber component passed, but its slot 7 live restore
failed as recorded below. At that checkpoint no successful live restoration or
later financial PASS was claimed; slot 8's actual service-file restore is recorded
separately below. Source/artifact freeze and normal current gates remain
necessary before the next selected slot; unused slots relax no applicable limit.

### Slot 7 pre-service restore failure and next boundary

Slot 7 consumed the selected host08 continuation and failed service restoration
in 13.144 seconds with `CREATE_DIR`. Fresh private tmpfs mounts had no intermediate
`service-inputs/w` directory, while the maintained `new_dir` helper intentionally
creates only its selected single directory. The failure preceded Alice's
protected-key authentication, archive authentication and native/Core/provider
launch. Every cleanup child is terminal, with `owner_stop_errors=[]` and zero
overrun. The original cycle 0 encrypted archives remain unchanged.

The narrow owning layout helper now authenticates the actual private tmpfs mount
boundaries, creates that single required parent and then the exact empty service
destinations. It neither overwrites files nor weakens archive/key authentication.
A regression covering the exact fresh `/dev/shm` layout and no-clobber refusal is
added. Host09 compilation PASS in 80.351 seconds; its nine focused S18 checks
PASS, including actual fresh-layout/no-clobber refusal. The unchanged real
archive-EOF/tamper/no-clobber component reuses host08's actual PASS; it was not
rerun in host09 and is not successful slot 7 restoration. The 15 focused Python
checks PASS, including failed-restore-cut reuse and its relevant refusals.

The selector may reuse the failed pre-service restore's original encrypted cut
only through the hash-bound immediately previous consumed selection and exact
retention-report digest. It requires terminal cleanup with only history/restore
children, no active service state and no financial-stage marker. It performs no
archive scan to pick a generation and creates no new clock. This admits no
replacement credentials, new service enrollment or new financial original.

At the slot 7 checkpoint, slots 6 and 7 were consumed and slot 8 was NOT_STARTED.
Those failure/build records remain historical; slot 8's later result and current
slots are recorded below. P2 remains BLOCKED/PARTIAL and whole S18 remains OPEN.

### Slot 8 service restoration, fourth-owner protection and ABI correction

Slot 8's host09 restored all four original encrypted service sets **PASS** in
13.478 seconds. Native startup/gates at H14 and original Core reuse PASS;
provider startup PASS in 0.586 seconds. Protection passed for the first three
owners, then owner 3 failed `OUTGOING_PROTECTION Authority` after 19.840 seconds.
No Terms or Fund were created. All cleanup children are terminal, with
`owner_stop_errors=[]` and zero overrun; the new append-only cycle 8 encrypted
retention PASS took 13.581 seconds. Earlier encrypted cycles remain retained.
This is successful service-file restoration, not protective Bob wallet recovery.

The core transport resolver recognized S18's run but listed only p/q/r. It now
admits the exact fourth `validator3` scope, retaining alias/foreign-scope refusal.
The focused valid-four/alias/foreign core case PASS after a 12.940-second build.
Bounded actual-artifact inspection also found the original current-discovery
selection was a two-argument `cec-account-observer`, while the SDK sends one
`PNDRS17D` request file. Its configured/enrolled hash remains historical DATA;
it is not silently rewritten. The original provider is the correctly selected
`s17-coordinator` and remains unchanged.

A separately compiled discovery-only `s17-coordinator` with the exact fourth
delivery scope now matches that one-file ABI. Normal worker compilation PASS
in 14.962 seconds, test build PASS in 5.703 seconds, and two focused S18 worker
checks PASS. The source owner's execution-only override binds slots 9/10's
consumed selection, original parent/runtime/pins, actual replacement worker
build and current window. Bob's recovered `None` current-discovery branch keeps
the original q provider path. Provider, archive, envelope, verifier, native node,
normal receipt CLI and proofs retain their original selections; no service
key, authority or clock is reset. New preparation rejects the wrong identity
before live setup by requiring provider/current-discovery's expected coordinator
image. Exact original/replacement identities remain in the linked report.

The 15 focused Python checks PASS, including loaded-stage admission for slots 9
and 10. Host10, containing the frozen core/SDK correction, compiled PASS in
93.552 seconds and its ten focused S18 checks PASS, including original-pin/
exact-build-role discovery-execution refusals. The real archive EOF/tamper/
no-clobber case retains its actual host08 PASS without a fresh host10 execution.
That checkpoint preceded slot 9; its actual result and the newer authority are
recorded below. Successful Bob wallet recovery, current FENCE, explicit Claim,
receipt and onward spending remain NOT_RUN.

### Slot 9 protection completion, contacts stop and current grant

Slot 9's host10 with the separately bound discovery02 restored cycle 8 **PASS**
in 13.278 seconds. Native restart **PASS** in 65.620 seconds at H15, with adequate
epoch gates and original Core reused; provider startup PASS in 0.835 seconds.
All four owners' protection and saved-kit stage **PASS** in 21.342 seconds, with
actual four-owner `setup-result`. Contacts then **FAIL** after 27.595 seconds:
`PNDR_OWNER_STARTUP BACKEND_NEW WRONG_NETWORK_OR_PROFILE`, before any managed
owner or request started. No contacts result, Terms, trade or Fund exists;
request/result queues remain empty. Cleanup is terminal, `owner_stop_errors=[]`,
zero overrun; append-only cycle 9 encrypted retention **PASS** in 13.280 seconds.

Runtime supplied S18's real staking configuration, but the backend's profile
list for required `Some` presence omitted S18. The maintained runtime/backend
now share the exact S18/S06/B06/B04 presence predicate. This fixes configuration
agreement without adding an action, admission policy or authority. Host11 compilation PASS in 78.222 seconds, and its ten focused S18 checks PASS.
The separate regression over the actual authenticated public genesis PASS in
12.99 seconds, accepting the required staking configuration and refusing its
omission. It opens no private wallet or actor.
The selected slot 10 `owner-contacts` stage reused adequate completed protection
and saved kits after restoring cycle 9. Its later contacts/snapshot outcome is
recorded below.

The owner's latest explicit grant is: “I authorize 10 more continuations for a
total of 20, and 2 deadline resets if needed.” It was recorded with the existing
nine-use prefix held immutable. Slot 10 has since consumed the next use: ten
slots are consumed and ten slots 11–20 remain unused. The two additional resets are authorized but neither has
been used. Current window 2, its work cutoff/deadline/cleanup reserve and original
parent/chain-clock/protocol/Terms/limit bindings remain unchanged. Slot 10 used
the existing authorization 2/window 2. The new grant for slots 11–20 must be
bound by admission before those slots can be used; no new slot or reset is
claimed executed by recording the grant. Slot 11 is NOT_STARTED; auth 3/window
binding and the next checked host/source selection are being prepared. P2 remains BLOCKED/PARTIAL; whole S18
remains OPEN, with protective Bob wallet recovery and the financial tail NOT_RUN.

### Slot 10 contacts completed; initial cold snapshot stopped

Slot 10 selected host11 and unchanged discovery02. All four owners' contacts
stage **PASS** in 177.968 seconds: five trusted current contacts per owner through
the actual managed one-use authority. The initial snapshot then **FAIL** in
16.036 seconds with `CURRENT_AUTHENTICATED_HEIGHT` at the first owner. Its durable
wallet selection was still H1; cold authenticated opening does not itself issue
Sync or Discover to reach a requested target. No snapshot file, financial request
or result queue entry, Terms, trade or Fund was created. All cleanup children are
terminal, `owner_stop_errors=[]`, zero overrun; append-only cycle 10 encrypted
retention **PASS** in 13.782 seconds. The exact cleanup/report identities remain
in the linked support report.

The owning correction uses finite managed Sync/Discover to one authenticated
cut, a healthy lock/stop join, then cold reopen and audit of that durable
selection. It does not replace the cold audit with an open actor or turn
`history_target` into authority. This implementation's slot 11 snapshot result is
recorded below; the slot 10 failure is retained.
Adequate completed all-four contacts/protection stages are retained for reuse,
not repeated as another campaign.

At the stopped slot 10 checkpoint, counters were ten consumed and ten unused
slots 11–20. Authorization 3's
recorded nine-use prefix remains immutable. Neither of the two additional
resets has been consumed and window 2 is unchanged. The declared full remaining
tail no longer fits that current window; one authorized reset is planned only
at slot 11 admission, through explicit auth 3/window binding. This is
an unexecuted intention, not an active replacement clock, new parent, protocol
clock/Terms reset or enlarged capacity. Slot 11 was NOT_STARTED at that
checkpoint; its later admission activated the window below without rewriting
that earlier state. P2 remains BLOCKED/PARTIAL and whole S18 remains OPEN.

### Slot 11 snapshots/Terms completed; original Adopt reconciliation pending

The cause-unconfirmed and NOT_STARTED statements in this subsection are the
retained slot 11 checkpoint; slot 12's later owning reconciliation is below.

Slot 11 selected host12 with unchanged discovery02. Host12 compilation PASS in
75.721 seconds; 13 focused S18 tests PASS and five were ignored, while 20 focused
Python checks PASS. Restoring cycle 10 service sets PASS in 13.540 seconds;
native restart PASS in 64.995 seconds, with adequate gates and original Core
reused; provider startup PASS in 7.604 seconds. Initial cold snapshots PASS in
130.193 seconds: all selected wallets were durably audited at H35 with balances
Alice 1000 / Bob 30 / Carol 70. Bilateral Terms and explicit approvals PASS in
221.443 seconds. The finite Sync/Discover/lock/cold-audit join is now demonstrated
at that initial-cut scope, not as wallet recovery or later trade completion.

DPoS preparation then FAIL in 37.035 seconds with `S18_DPOS_ORIGINAL_REFUSED`
at the first Adopt prepare. Only its original retained request reference is
present; no Prove, Submit or Exit reference/result and no Fund exists. The
receipt is encrypted and has not been manually decoded; the exact backend
cause is **UNCONFIRMED**. The next owning client must first query/reconcile that
same original. Only an authenticated `HistoryNotReady` refusal plus an audited
`NoPlan` finding could permit one explicitly linked, identical-semantic Adopt
child after Sync. Unknown/uncertain outcomes, absent files or this documentation
do not supply retry authority. The original signed Terms, approvals and their
cutoffs remain retained and must be rechecked without replacement.

Slot 11 cleanup PASS: every child terminal, `owner_stop_errors=[]`, zero overrun.
New encrypted cycle 11 retention PASS in 14.380 seconds. No financial handover,
Fund or protective Bob wallet recovery/current FENCE/Claim/receipt/onward ran.
The actual selected identities and cleanup completion remain in the linked
report; no slot 12 build/live result is claimed.

At slot 11 admission, **reset 1 of 2 was activated** as window 3 on 2026-11-15:
start **15:52:01Z**, work cutoff **23:22:01Z**, final cleanup deadline
**23:52:01Z**, eight hours total with 30 minutes reserved cleanup. Window SHA-256
is `2fc786459f4d614c5ee5975ccc0a67c8271c04d00db09ec4279f96608bdd609e`.
Grant 3 and its recorded prefix remain unchanged. Original parent bytes,
chain-clock origin, genesis/keys/signing history and protocol/Terms/service/
capacity bindings are preserved; this changes the explicitly authorized
operational scheduling window only. Eleven slots are consumed, nine slots 12–20
remain, and one additional reset is unused. **Slot 12 is NOT_STARTED**. P2
remains BLOCKED/PARTIAL; whole S18 remains OPEN.

### Slot 12 authenticated original refusal; protected receipt digest stopped

Slot 12 selected host13 and unchanged discovery02 under the same window 3,
without activating reset 2. Host13 compilation PASS in 144.580 seconds; 15 focused
S18 checks PASS, five ignored, and 21 Python checks PASS. Cycle 11 service restore
PASS in 13.989 seconds, native restart PASS in 65.413 seconds with adequate gates and
original Core reused, and provider startup PASS in 6.853 seconds. Adequate all-H35
initial snapshots, protection, contacts and original Terms/approvals were reused;
no repeat snapshot/approval campaign or replacement Terms were created.

DPoS preparation FAIL in 32.036 seconds with `PRIVATE_READ`. Before that stop,
the actual owning query returned `Observed`, retained=false/no plan, and the
protected receipt validator authenticated the original `Refused`/
`HistoryNotReady` result as true. This is now an owning authenticated finding,
not the previous unconfirmed outer-error diagnosis or manual decryption. The
subsequent direct read of the logical protected receipt path failed before Sync,
child creation, Prove, Submit, Exit or Fund. No Unknown outcome is retried.

The correction is in progress in the owning RuntimeClient receipt validator:
compute the digest from the same authenticated record read rather than trying
a raw second read of a protected logical path. It retains original-reference,
result/context and protected-record checks and adds no manual decryption or
alternate permission. No next-host build/check or slot 13 live result is claimed;
all remain **NOT_RUN** at this checkpoint.

Slot 12 cleanup is terminal, `owner_stop_errors=[]`, zero overrun. Cycle 12 encrypted
retention PASS in 14.380 seconds; total attempt 135.037 seconds. Twelve slots are
consumed and eight slots 13–20 remain. Window3 remains active with work cutoff
23:22:01Z and deadline 23:52:01Z on 2026-11-15; the second additional reset is
still unused. **Slot 13 is NOT_STARTED**. The original refused Adopt, exact query
and receipt finding, all retained service cycles, signed Terms and previous
failures remain preserved. P2 remains BLOCKED/PARTIAL; whole S18 remains OPEN.

### Slot 13 linked Adopt checkpoint; subsequent replay stopped

Slot 13 consumed selection
`d876650f28af989b6b820109919ddf1219d1a1951fd32404c73977e2dbe747f0`.
Host14's immutable build is
`9666e9d7c90105aabd95efaac642153e62c96e3422b4691a3eecc017938f9109`,
executable SHA-256
`93f7a8e29e451f0d917ddc81ec9d6b22bcc358d9cca1b1a8eb9a7d6b52e7a15b`.
Compilation PASS in 77.647 seconds; 15 focused S18 checks PASS with five ignored,
two original-refusal checks PASS, and one new genuine protected-receipt byte-hash/
corruption check PASS. These component checks do not establish live accounting.

Restore of cycle 12 PASS in 13.789 seconds; original native restart PASS in
65.562 seconds, with adequate gates and original Core reused. Provider startup
PASS in 3.595 seconds. The original receipt again authenticated
`Refused`/`HistoryNotReady` TRUE, and the owning query reported no plan. Sync to
H72 completed, followed by another audited no-plan observation. The owning path
then created and proved one linked semantic Adopt child with an actual durable
candidate. Its original Submit was dispatched; the native API reported
`CHECKPOINTED` before the next Sync. This is submission/checkpoint evidence;
authenticated final replay and accounting remain pending.

The subsequent original Adopt Sync to H89 refused `HISTORY_NOT_READY`. Owning
replay recorded `PROTECTED_STATE` from H72 to H89 (delta 17) at `REPLAY`, before
installation. DPoS preparation FAIL in 182.218 seconds; total attempt 281.895
seconds. The lower history cause was still under diagnosis at that checkpoint. No private Confirm,
Exit or Fund followed. Preserve the Adopt, proof, Submit, fee, original Sync and
linked-child relationship. Any resumed path must query those same originals and
the same checkpointed transaction, reuse adequate immutable old results and
never repeat monetary effects. Neither the earlier no-plan observation nor the
later replay failure authorizes replacement of the now-checkpointed transaction.

Cleanup PASS: every child terminal, `owner_stop_errors=[]`, zero overrun.
Encrypted cycle 13 retention PASS in 14.282 seconds, retained as
`retained-services-13.json`; cleanup finished at monotonic ns
`222819226768888`. Thirteen slots are consumed and seven slots 14–20 remain.
Window 3 is unchanged, with work cutoff `2026-11-15T23:22:01Z` and final deadline
`2026-11-15T23:52:01Z`; reset 2 remains unused. **Slot 14 is NOT_STARTED** and
next-build/live results are **NOT_RUN**. Bob wallet recovery and the financial
tail remain NOT_RUN. This dated update supersedes slot 12's next-slot checkpoint
without changing its historical results.

### Pre-slot 14 signed-history diagnosis and split resume (2026-11-15)

Source and public-filename evidence identified the slot 13 gap: the captured
history cache ended at H81 while the original Sync requested H89.
`Captured::freeze_with_extension` encountered source `Io`, mapped to
`ProtectedState`; this was not a stale-lease or private-index defect. The owning
history validation remains required.

The maintained `dpos-prepare` phase reuses or finishes the same Adopt/Prove/Submit
and native API `CHECKPOINTED` prefix, then stops healthy while preserving pending
locks and writes `dpos-adoption.json`. The controller captures and publishes the
required signed suffix through `sync_height + 1`. The separate
`dpos-prepare-exit` phase freshly opens the owner, performs normal replay for the
fixed original Sync height H89, privately confirms Adopt and only then prepares/
proves Exit. No new handshake or guard bypass is introduced. Existing result
bytes retain the same immutable plan, transaction, candidate, outputs and IDs;
completed monetary effects are never repeated.

Twenty-one focused Python checks PASS, including completed-Adopt-prefix reuse
and replacement-candidate refusal. Host15 is building; its checks and slot 14
live results remain **NOT_RUN**. All services are stopped at this update. Counts,
window 3, reset allowances and the pending authenticated final replay/accounting
boundary remain unchanged. P2 remains **BLOCKED/PARTIAL**, whole S18 **OPEN**.

### Slot 14 retained history-byte refusal and cleanup (2026-11-15)

Slot 14 consumed selection
`171aa4ce48bffb0d498bd59f709f2b0659d56056b450ff61ef34f015d7e69aa2`,
selecting host15 build
`b2c963794c44a7d654d44af35aa380cf6c1553ae187048dc82b1d33b4048e5cc`
with executable SHA-256
`a10fa458295209fe5d90cb67f8e7651c5856178b51565251ee61f33f458f9fe1`.
Restore of cycle 13 PASS in 14.138 seconds; native restart PASS in 66.582 seconds;
provider startup PASS in 4.576 seconds. `independent_dpos_adopt` FAIL in 0.009
seconds, before opening the wallet, on exact history retention
`RETAINED_BYTES_CHANGED`. There were no new effects; the existing Adopt/proof/
Submit/fee/original Sync and child relationship remain preserved.

Observer diagnosis identified complete but unindexed history H74–H81 beyond
manifest H73. The tip commit at H81 had `canonical:false`, becoming canonical
when the chain advanced, so newly fetched raw RPC bytes can differ. The root
controller's correction is in progress: reuse complete existing unindexed DATA,
retain unchanged native verification and publish the manifest after every
completed capture. This is diagnosis and intended correction, not a correction
or live PASS. The split resume's private Confirm/Exit and final authenticated
replay/accounting remain pending.

Cleanup 14 PASS in 14.131 seconds: every child terminal,
`native_stop_complete=true`, `owner_stop_errors=[]`, zero overrun. Total attempt
101.82056649 seconds. Fourteen slots are consumed; six slots 15–20 remain unused.
**Slot 15 is NOT_STARTED**. Window 3 remains unchanged; one additional reset is
still unused. All services are stopped. P2 remains **BLOCKED/PARTIAL**, whole S18
**OPEN**. This update supersedes the pre-slot-14 NOT_STARTED checkpoint without
changing its historical evidence.

### Pre-slot 15 collector correction (2026-11-15)

The collector correction is implemented in Python only; unchanged host15 and
discovery02 are reused, with no Rust build. `restore_history_data` consumes
complete dense unindexed public block/commit/replay triples and required
validator vectors, preserves raw bytes and refuses gaps, partial captures or
mismatched bindings. Owning normal native verification/replay remains required.
`history()` now appends the manifest after every completed capture, independently
of history-server startup.

Twenty-three focused controller/continuation tests PASS. The first invocation
stopped on a missing test-fixture module attribute before behavior execution;
that fixture was corrected before the passing run. A stopped, read-only check of
actual public DATA restored 81 rows through H81 and validator vectors 77/82,
without writes or services. Independent bounded read-only observer review PASS:
no material issue; unchanged native verifier and ledger replay remain authority.
The DATA check does not establish native validation. Next native
verification and slot 15 live results remain **NOT_RUN**; **slot 15 is
NOT_STARTED**. No slots, clocks, effects or reset allowances changed.

### Slot 15 original held Fund; DPoS Submit/stop failure (2026-11-15)

Slot 15 consumed selection
`4f6c2db8b484ec33bbf42c468319cfff9516d3fc2a244643677e2eb2ecab0140`,
reusing unchanged host15/discovery02 and window 3. Restore PASS in 14.138 seconds;
native restart PASS in 65.751 seconds; provider startup PASS in 3.847 seconds.
The collector passed, original Adopt PASS in 39.222 seconds, and Exit preparation
PASS in 141.266 seconds with a real proof.

The original Fund was protected and genuine `held-fund.json` exists.
`independent_original_dpos_submit` FAIL in 120.899 seconds:
`dpos-submitted.json` exists, but the wallet reported
`S09_MANAGED_STOP_UNHEALTHY`. Its NativeReady handshake pipe closed before the
grant, followed by controller `BrokenPipe`. No `dpos-effective-boundary` result
exists. The whole Fund/handover phase FAIL in 607.992 seconds, including pre-hold
proof/protection; this outer duration is not pure proof time. Actual original
Fund/Exit effects remain uncertain and must be reconciled through the same
originals. The original 600-second held-Fund deadline is retained, never reset.
No BTC Fund, protective recovery, Claim or onward phase followed.

Cleanup left all processes terminal with `native_stop_complete=true`, but
`owner_stop_errors=[OWNER_2_FileExistsError]`; Carol required forced SIGTERM and
Bob exited 0. **Cleanup is not PASS.** Encrypted retention 15 PASS in 14.837
seconds at its archive scope. Total attempt 949.560 seconds. Root is diagnosing
Python cleanup concurrency and the Submit-wait/Stop ordering; no fix, healthy
stop or future qualification PASS is claimed.

Fifteen continuations are consumed; five slots 16–20 remain unused. **Slot 16 is
NOT_STARTED**. Window 3 is unchanged and one additional reset remains unused.
Original transaction/fee/proof/outputs, pending locks and uncertainty are retained;
unused slots do not authorize replacement effects or renewed financial clocks.
P2 remains **BLOCKED/PARTIAL**, whole S18 **OPEN**. This update supersedes the
pre-slot-15 NOT_STARTED checkpoint without changing its historical results.

### Partial closeout: original hold cannot be reattached (2026-11-15)

Full P2 qualification is **BLOCKED** at the genuine held Fund → Exit → handover
boundary. Shutdown ended the original held connection. The node hook in
`crates/cec-node/src/swaps_s18_hold.rs` retains process-local once-state, a live
`UnixStream` and an `Instant` deadline bounded by 600 seconds and the original
parent. It has no durable reattachment API. A failed exchange cannot retry in
the same process; restarting with a new nonce/PID/deadline creates a new exchange,
not a continuation of the original hold. No clock renewal or hold replacement
is authorized. Five unused continuations and one unused additional reset do not
remove this blocker. Any new qualification attempt requires fresh explicit scope.

The Python owner inbox correction now serializes inflight Fund query and cleanup
Stop under a per-owner lock; its stopping gate prevents successor requests.
Twenty-four focused Python checks PASS. The wallet Submit wait is corrected to
query the same original until a matching durable `submission_reply`, excluding
proof/intent-only observations; `UNKNOWN` remains `UNKNOWN`. Independent bounded
read-only review found no material issue in either correction. Wallet build16's
release/offline/locked test compilation PASS in 144.646 seconds with 16 Cargo
jobs. The frozen test executable `development/bin/wallet16-cec_wallet`, SHA-256
`95e5494347964f0cea675bc52035594a701d7d1de5890914a61b376c7b79aee1`,
ran selector `s18 --nocapture --test-threads=1`: 17 PASS, zero FAIL, five ignored
in 0.0063 seconds, including the new Submit-worker wait regression. This is
component-only test-harness evidence, not a managed artifact publication or
native selection/continuation; actual live execution remains host15. Unchanged
host14's three authenticated-logical-receipt checks, host11's public-staking
check and host08's real-archive checks are reused at their recorded scopes.
Source diff checks and 24 focused Python checks PASS. These fixes do not restore
the original held connection or establish full P2 PASS.

Preserve the failed hold, original Fund/Exit uncertainty, keys, reservations,
candidate, proofs and private cycle 15. All owned processes are stopped;
cleanup health remains **not PASS** because of the recorded owner-stop error and
forced Carol termination. No BTC Fund, protective wallet recovery, Claim or
onward result is claimed. P2 remains **BLOCKED/PARTIAL** and whole S18 **OPEN**.
Even this partial evidence assumes every required old/target operator and the
timely approving owner are available; it establishes no Byzantine or worst-case
availability guarantee. This update supersedes the preceding fixes-under-
diagnosis checkpoint while preserving every historical failure and result.

## Current r2 outcome and operational boundary

The original five invocations are consumed. The owner's new “I authorize 5 more
attempts” grant adds only ordinals 6–10 to the same funded r2 primary and original
shared window. R2 continuation grants remain bound to exact r2. The separately
prepared r3 route now has standing fresh operational authority and requires its
separately admitted service parent before live effects. R1's
state, uncertainty, histories and original immutable executables are retained
without import/refund/release.
For full timings, initial build/fixture failures, intermediate artifacts and
reviews, see the single append-only
[S18-P2 report](https://github.com/echo28303/cec-support/blob/codex/swaps-s01/reports/CEC-SWAPS/S18-P2/SUMMARY.md).

| Boundary | Current evidence and contract |
| --- | --- |
| Native funding and authority | Genuine same-Fund carry/handover PASS 724.114s; DPoS Submit/healthy Stop PASS 136.989s; Exit included H143/effective+observed H145. Missing-ACK handover PASS 33.001s; same Fund completed. |
| BTC funding | Original BTC Fund canonically verified PASS 72.678s; same delivery retained, never reissued. |
| Saved material | Native/swap captures checked, source denial and both inactive imports PASS. Catalog RECOVER succeeded and promoted state is preserved. Catalog CURRENT and use10 archive/audit/FENCE verified; use13 same pendingH234 publication/history advance/restore completion/recovered-owner selection/disk reopen PASS, without second FENCE/RECOVER/import. Financial readiness/Claims NOT_RUN. |
| Five terminal uses (total duration) | 1: preview FAIL 2112.021s; 2: intentional exit 143 safety stop 214.716s; 3: preserved-forecast collision FAIL 239.549521s; 4: Catalog lifetime FAIL 339.199988s; 5: provider bootstrap FAIL 100.777180s. The new explicit grant adds 6–10; no reset, new Fund or RECOVER. |
| Use 6 | FAIL 212.208954s after corrected server PASS 8.339s, same Fund/Exit queries and BTC verification. Catalog CURRENT/covered master account PASS; durable original prepareOwner/partial Bob pending created. NativeRestore COORDINATOR_OWN_RECEIVE_ENROLLMENT IO before rebind/history/archive/FENCE. Cleanup6 PASS/all terminal/errors=[]/native complete/zero overrun; retained-services6 preserved. No Claims. |
| Use 7 | FAIL 14.5247s CURRENT_PROFILE before dispatch. Cleanup7 inactive, no new archive; source6 retained. Retained NAM artifact 48579eeb... used an older workspace lock (133934 bytes, SHA c53d01d8...), with only unrelated libc entry different; NAM source unchanged. Strict profile check remains intact; SDK11 exact original NAM source-lock public profile passed before use 8 (below). |
| Use 8 | FAIL 207.971464s at COORDINATOR_REBIND RecoveryGuarded before history-cache/FENCE. Native restart PASS 73.43s/providers PASS 7.355s/original Fund+Exit reconciliation PASS. Cleanup8 healthy/all children stopped/no errors; retention8 PASS 15.337s. Exact incompatibility was inline SDK factors vs path-only rebind; corrected server passed use9 rebind, followed by separate archive-selection refusal. |
| Use9 | FAIL 205.918241s at ARCHIVE_SELECTED_RECOVERY before worker; corrected server rebind PASS, created history cache EMPTY, reconstruction custody marker only. Restore PASS 14.939s/native restart PASS 67.425s/provider PASS 6.841s; healthy cleanup9/retention9. Exact S18 destination missing from SDK original-protected allowlist; narrow pndr_sender_restore fix compiled in SDK12 and passed qualified archive/profile component checks; use10 reached recovery/FENCE. No FENCE/Claims. |
| Use10 | FAIL 268.2873s/recovery92.363s after archive recovery/full native audit and GENUINE FENCE verified+retained. History194→234 delta40 provider op3 refused PARENT_PREFLIGHT Invalid. Before restored completion/readiness/Claims. Cleanup10 healthy/all children closed/no errors/cleanup_overrun_seconds=0; retention10 PASS 15.533s. |
| Use11 | FAIL 18.107666s at first restore-retained-services13.19s, before dispatch: S18_RECOVERY_AUTHORIZATION_PARSE. CJ parser2^53 integer bound rejected immutable grant nanosecond metadata~1.79e18. No private/services reopened; cleanup11 healthy INACTIVE/native_stoptrue/errors=[]/restore child101/history0/overrun0, sourcearchive10 retained. No new FENCE/Claims. |
| Use12 | FAIL107.547477s: services restore PASS14.595s/native restart PASS69s/provider startup FAIL2.005s S28_STARTUP_PENDING_FAIL, PRE_STATEMENT_OWNER2 Invalid. Cleanup12 healthy ACTIVE/archive12/all children stopped/no errors/zero overrun. No SDK restored-financial-actor entry/new FENCE/Claims. |
| Use13 | FAIL260.960343s/provider restart PASS9.344s/saved recovery FAIL77.452s only at S18_RESTORED_RUNTIME_CONFIG AFTER same pendingH234 publication resolved, further history advanced and restore-complete/recovered-owner-selection/disk reopen verified. No second FENCE/RECOVER/import or financial actor/Claims. Cleanup13 healthy ACTIVE/all stopped/errors=[]/zero overrun, archive13/retention PASS16.987s. |
| Use14 | FAIL202.6515s S18_CURRENT_FENCED_EXTERNAL_RELOCATION AFTER runtime config PASS; no external signer/selection/directories installed/no Claims. Healthy ACTIVE cleanup/archive14/all stopped/errors=[]/zero overrun. Exact inner guard unknown. |
| Use15/current correction | FAIL192.8703s, activate08 closed S18_EXTERNAL_OPEN_CURRENT PERMISSIONS; no external records/Claim. Cleanup15 healthy ACTIVE/archive15/all stopped/errors=[]/zero overrun. current_services reads admitted Alice cipher, but RecoveredOwner.pin_bytes outside-owner requires TMPFS parent and view public-contacts/p was physical. Namespace-only fb487... creates private TMPFS public-contacts and p/q/r0700 before SAME individual RO cipher binds; no new authority paths/guard change. Enhanced one genuine disk-backed-view smoke PASS0.113s checks cipher bytes/RO/TMPFS/source exclusion/IPC102shared. Same SDK19/server04, no Rust rebuild/no16 admitted. |
| Use16/pre17 fix | FAIL200.7771s/saved20.569s, activate09 S18_EXTERNAL_RECORDS GUARDED; OPEN_CURRENT/SNAPSHOT/SELECTION/PORTABLE PASS after namespace correction. No external paths/signers/history installed/no Claims. Cleanup16 healthy ACTIVE/archive16/all stopped/errors=[]/zero overrun; retention PASS15.732s. Protected external-parent mkdir called legacy directory and hit refuse_legacy under custody-v1. Exact1630f1cf activation fix uses existing directory_custodied(parent,records) only for Some; None legacy unchanged. No-clobber/EOF/portable/Core guards unchanged. Genuine custody+legacy/foreign/repeat-mkdir test PASS in SDK20; same correction passed use17 relocation/activation. No Claims/stale-source check PASS. |
| Use17 | FAIL230.911617s after native/provider restart+original reconciliation PASS and external checkpoint relocation/COMPLETE ACTIVATION SUCCEEDED. Stale-source refusal then hit PRIVATE_READ in a legacy reader below restored custody; NO Claims. Cleanup17 healthy/all terminal/zero errors/overrun0, archive17 retained. SDK21 four-file fix built/qualified checks PASS: reuse completed attachment with exact durable association/receipt/trade/protected selection/signer plus normal retained journal/checkpoint; preserve financial snapshot checks, no reinstall/delete/new journal. Owning RecoveredOwner authenticates retained public FENCE, projects DATA for independent typedStale live probe, no legacy custody reader. Used18 owning-reconciliation/stale-source check PASS; no start-ready/Claim PASS. |
| Use18 | Selection d9ab07cbcd515a38ae41c3c6dcf4e2e000e9ff55127082a0e0ab496cfed87b8b, FAIL248.5213473s. Exact owning already-attached reconciliation PASS; actual stale-source refusal PASS nativeErrorStale/livecurrenttrue/source-control metadata unchanged/no original financial wallet/actor. Recovered Bob start preview then S18_FRESH_RECOVERED_START_PREVIEW, no ready/Claim. Existing generic payment-only census rejects retained Swap rows; S18 four-file mixed-native Start implemented with actual native Swap verifier/public+private proof/output/lock/full stable census/runtime checks. SDK23 adds all nine exact offer families+owning audit_swap_offers; no B04 token/auto-Claim. SDK23 build/qualified component checks PASS; native19 OPEN passed but Start checkpoint failed, no ActorReady/Claim PASS. |
| Use19/pre20 gate | Selection94218a3497f71862ebb0806b033391c3e1b574dfd876854f359747aafc3246d7/SDK23 FAIL241.8063109s. Original services/Funds/BTC refresh/external association/stale-source PASS; actual owner OPEN PASS, then Start CHECKPOINT NETWORK propagated to preview/no ActorReady/Claim. SDK23 inverted network-admission predicate; SDK24 corrected both exact-local-permit sites; actual qualified permit/no-permit preflight PASS, then live20 full Start checkpoint+authentication PASS. Monetary checks unchanged; START_PROTECTED still refused geometry, no ActorReady/Claim. |
| Use20 final live boundary | Selection9858d0fe046bc07269ad60a6835fae42a2fa58201787221af1297b8a8c26a00a/SDK24 FAIL336.5631033s. Originals/restore/FENCE/retained external reopen/liveStale/full mixed Start checkpoint/fresh Start AUTHENTICATION PASS. START_PROTECTED PNDR_OWNER_CONFIGURATION: pin geometry expected Bob/reconstruction vs actual Bob owner level. No ActorReady/BTC Claim/native Claim. |
| Final provider failure | Restore PASS 14.591s/native restart PASS 68.182s; original-provider Plan class 1 then OWNED_PROVIDER_TERMINAL FAIL 0.251s, before destination activation/FENCE/Claims. |
| Cleanup/retention | Earlier active uses retain their scoped results. Use18 all children terminal/native stop true/archive18 EOF healthy/overrun0, original OWNER_1_RuntimeError preserved; exact append-only failed-preview/all-terminal/archive resolution recorded, no blanket health rewrite. R1/unhealthy histories preserved. |
| Shared window | Window3 activated2026-11-16T00:54:51Z/work cutoff08:24:51Z/final08:54:51Z; anchor15selection07b38..., reselected15=372261... WITHOUT renewal. One of five resets used/four remain; original financial/protocol clocks fixed. |
| Immutable financial context | Same Funds/Terms/fees/keys/genesis/private signing histories/packages/reservations/Catalog/first-bound target retained. Repeated observation outputs use primary-NN; original commands/IDs and original_label=native-fund stay unchanged. |
| Actual use-5 live artifacts | Provider/discovery SHA 913b752c5d8a63404072ccf7d9cee6523a51bde1cf422f24ef5a59f45090c525; host SHA 7249596757fa561c37fe26f0f60f59e3f6a4a6eda1c673086e1c3053f4552a56, build 67a2fdc9da80cabc123b1d779c03c698fc5d8cf04f8f099922f945d76b489c5d. Runtime/workers retain their original frozen compiler/source provenance; fixture-only diffs never relabel a rebuild. Go helpers built with 1.27.1 are distinguished from installed 1.27.3. |
| New server-only role | Normal coordinator build PASS 5.726543s/16jobs, build 395bce803cf980826489ce4d5d6b1246a2c6a65b8f772b1ea1cd6a15ddd7375e, SHA cce096afd8491c6e1620b031c7f6f037a5b8df6ada42758c76080f22e7775bdc. Only server self.coordinator is overridden after original role checks, pinned to parent/runtime/original coordinator/locks/four actual sources. Clients 913b... and host 724.../build 67... stay unchanged; server passed live use6; use7 profile-refused before dispatch. |
| Existing recovery corrections | tmpfs/owning check_saved, staged lifetime and exact restored/master/recovered-master reopening are implemented. Existing RECOVER resumes only through open_recovered with same IDs/credential/endpoints, no RECOVER fallback. RW configuration is recovery-results/native-recovered-config.json; checkpoint inputs stay RO. |
| Final stage restrictions | No original Bob financial actor or repeated capture/import/RECOVER/Fund. Preserve old views/cuts, link prior inactive imports by hash. Amendment 3 permits only A04's bounded negative custody check after real FENCE, without actor/dispatch/metadata change. |
| Component evidence | Host05 compile PASS 146.265944s with 16 jobs; actual Catalog lifecycle 1 PASS; Python 50 PASS 1.154s including 25 helper checks, not additive. These establish no live recovery-ready/Claim PASS. |
| Offline provider correction | Startup-only parse_provider_selected fixes exact-S18 retained bootstrap; financial/i5 parse_selected unchanged. Private UID/tmpfs/dev-inode/no-account/raw-plan/full-input-digest/all-preexisting-state guards and create=false DB/full cryptographic/WAL audits retained. Independent production-diff review PASS; corrected offline provider regressions 3 PASS in 16.574257714s, 16 jobs/release/offline/locked. Initial 1 PASS/2 FAIL were test-only ErrorDenied-vs-Invalid expectations; seven assertions corrected, production unchanged. Corrected coordinator server-only passed use6; uses1–5 retained old913b...; clients unchanged. |
| Grant4 and pre-use6 eligibility | Grant 4 alone raises combined cap to 10; ordinary funded uses>5 still reject. Recovery views 5–10 are separate/no-clobber, >5 legacy-window handling schema-gated. Independent engine/guard review PASS. Python 53 PASS (29 helpers included) plus four targeted view checks PASS0.005s =57actual; independent engine/guard diff review PASS for helpers/server role/original deadline. Read-only outer UID0 eligibility PASS seq6/used5/source5/max10; no admission. |
| Pre-use7 correction | Recovery view adds only five RO provider records and ra/rb sockets, no directories/keys/DB/source custody. Owning SDK recognizes only exact authenticated original pending engine-before-cache as typed BeforeHistory, with normal no-clobber cache creation/authentication/live-FENCE checks. Independent recovery review PASS; original use6 pending/custody preserved, native outcome OWNING_API_MUST_RECONCILE. |
| New host component evidence | Host07 compile FAIL 96.586s from foreign shared CecNamAdmissionPolicy metadata; exact selected NAM mtimes invalidated, bytes unchanged. Host08 compile PASS 99.140723s/16jobs; encrypted-pending/classifier/refusal regression1PASS 0.003666s. Build ed82f143291b948d19fced269fcd9f2e407e72e4195117f9a5b077fc1c752c87, SHA 0ea05c52580e32e5c87a3e50d2617e42e9b95361ba7d976127e563540ca6d105. Server395/cce unchanged. Python61PASS 1.688s (33helper tests included), actual UID0 cut7 eligibility PASS/no admission; no further Cargo planned. |
| SDK11/profile checks | Build PASS 96.4106s, host build b6969d..., SHA c4fe42a93ff3240bfa88f1544b37eaeae6e89c58ec3b41b22085f2a3ad54a1d6. Public profile PASS 4.4702s/prehistory PASS/operational-window PASS;66 focused Python PASS. Earlier full-isolation fixture selection refused ROOT-absent precondition on retained state before fixture entry; logs retained, excluded inert case then66PASS. |
| Actual uses9–10 server/checks | Normal provider02 build PASS 123.498s/test compile5.042s;3 focused rebind tests PASS0.0027s, Python71PASS. Actual server SHA 53d77bddafc44ae9d3c972960fad91c99c91a1157fbd6bc77e1b51524b265971/build 934b25ef6c83083440c7e41082a1b54e6191aa66f2050a3a9080a4f25c2dd38e; actual rebind PASSED. SDK12 then built/checked below; component results alone do not establish recovered readiness. |
| Actual SDK12/checks | Build PASS 77.2657s, host839656..., SHA 4949c2260de9d1b12c9e93bc58aebb5b2ec568f547201dc03b4f186e2778fe3d. Public profile PASS4.5405s/qualified archive1PASS0.0030s; first wrong selector ran0tests and was rejected/retained. Python76PASS. |
| Use10 diagnosis/retention (before use13) | publication::successor_fence_work omitted exact S18/q-send after FENCE. Postrun publication.rs b140e9... fix independently reviewed PASS; provider03 build/test and genuine signed-five-record FENCE regression PASS (below), explicitly LIVE NOT_RUN. SDK poisoned-candidate abort maps Persistence→JournalRollback, displayed MISSING_OR_STALE_OPERATION_JOURNAL; no missing journal was observed. Retain current194+candidate/factors/FENCE/provider intent, no reset/replay/replacement. |
| Postrun fix only | Normal provider03 build PASS16.8809s, SHA02b29fa2fc2f1325504ed76d455ea6927e61696ae7bf2fb688f1a667cffba180; test compile5.0287s, genuine signed-five-record FENCE regression1PASS0.007s and provider-artifact-binding1PASS. New artifact1d80d7130af1472cbcfe5b034e83307cca70fefdfd5642b07727ab9586817b92 LIVE NOT_RUN. Actual use10 retained server934b.../SHA53d... and SDK12SHA4949..., never relabeled. |
| Current through20 adapter (grant5) | User authorizes 10 more invocations, combined cap20/ordinals 11–20 on SAME fundedr2; Grant5 windows3/4 supported; window3 active/first reset used, window4 unused. Third window5 authority not wired. Grant5 primary-0005.json SHA7acc5664e91854ab1bd10cc038c985cf75663c74b9019fcbf909b1db72766638 pins first10/cleanup10/retention10/post-FENCE4961metadata rows. Owning SDK route adequate; retained writer/original pendingH234 reconciled under locks in use13; history advanced and restore completed, no fresh FENCE/RECOVER. No fresh FENCE/RECOVER/Fund/reset of financial clocks. Original first-reveal cutoff02:54:35 remains unextended. SDK15 cap/window-family/u64 DATA full-grant preflight and inactive carry checks PASS. Twenty consumed/twenty unused; original r2 economic cutoff passed, no successful ActorReady/Claim. |
| Pre-use12 checks/fix | SDK14 build PASS78.4617s, SHAa7830aca353247b4856f3c47aba697cc3c14875a4bc00b828270d4d7e6d04375. Profile1PASS4.2464s/window family1PASS0.0032s/NativeReady original-marker+typed-window1PASS0.0027s;83PythonPASS. SDK15 hash-pinned u64 DATA parser/full-grant-window preflight PASS below, no global CJ change. Immediate-inactive carry checks PASS; use12 then reached separate startup refusal. |
| SDK15/current checks | Build PASS81.8974s/SHA70e8e02c42ba16bd5429a588b66199d297274ed449337e452b423ee3c87e5e36; profile PASS4.5378s/window-family PASS0.0029s/actual full-grant-window read-only PASS0.0141s. Helper inactive-carry59PASS+root18PASS; prior NativeReady evidence reused on unchanged source. |
| Pre-use13 server correction | Retained owner request used q/restore-inputs factors vs identical w/q bootstrap exports. Exact s19 a6e57... fix accepts ONLY S18/q with identical two factor bytes/all other request bytes; kit/current enrollment/tmpfs/fresh crypto unchanged. Provider04 normal build PASS17.0957s/SHA7b4b1e1f47e59f18954a87108ecc191c05f5f3d94973e98c66ab73a8ce781749; test compile5.3207s/factor-path valid+refusal1PASS0.0050s. Corrected server native NOT_RUN until selected13. |
| Pre-use14 IPC correction | Persistent Bob socket path violated tmpfs requirement. Exact shared private path ROOT/ipc/bob.sock (102bytes) preserves wallet disk/tmpfs/outside-view stopped-socket guards; four SDK consumers use same owning helper. Proposed recovery-ipc path111bytes exceeded Linux107, caught before14/never executed. Actual wrapper crossmount IPC/nonzeroUID/privatePID/caps0 smoke PASS0.107s;88PythonPASS. SDK16 build88.743s/SHA284f3c08a7b2c401fda158a69556b7b7ba31817ef853fe51c453bb8966f1afec, hostbuildca8b4d388290d9304e1e8cdefddce490851e52a1b98e87b04a4c8ad5fea2bd72; profile PASS4.2855s/socket-route1PASS0.00322s, native NOT_RUN. SDK17 shortened-path build PASS75.9122s/SHA180dd0e0d2fc5b1ebd1394dac9fa43f68bb69218d63a25fe56a8721b19c17c2b, native NOT_RUN. Bounded review also found inherited current_discovery_worker nonnull; clear ONLY SwapsS18 restored config and master typed projection to Null, retaining provider/FENCE checks and refusal of reintroduced source worker. SDK18 two-file build/profile/socket checks PASS; use14 runtime config PASS, external relocation refused. SDK19 adds closed payload-free diagnostic stages only/no guard change; server04 unchanged. |
| Pre-use15 diagnostics/authority | SDK18 build75.6925s/SHAeeea905e2c29cf37f89ddf7ad896fb60db7a84e2674e348eef80f2166feec892/profile PASS9.3242s/socket1PASS0.00275s. SDK19 ONLY closed payload-free stages OPEN_CURRENT/SNAPSHOT/SELECTION/PORTABLE/RECORDS, no guard change; build77.9598s/SHAdea36819cf160c9b7259435c24ed3fba3ea26c6ac6cefd7999af6dc22471f9c5/profile1PASS4.3395s. Use15 observed the same original operation and produced the closed PERMISSIONS diagnostic below. |
| Grant6/optional extension | Immutable primary6 SHA0e892d2f125d2431b0404e4b815b27bc715aa9f7cec0e80913f2077a72a02078 authorizes total30/three additional resets. Grant6 historical total30 remains retained; grant7 now total40/five resets.20used/20unused, original Terms expired at reveal cutoff; future extension wiring not claimed. First reset/window3 ACTIVATED00:54:51Z/work08:24:51Z/final08:54:51Z; one of five used/four remain under grant7. Anchor selection15=07b38..., actual15 reselected372261... after docs freeze WITHOUT reset/renewal. Financial clocks/Terms/fees unchanged. |
| SDK20 actual scopes | Build76.393s/public profile1PASS4.480s/custodied external-parent1PASS0.0168s. Artifact d1ad8e24614e01bbec3f4f93fd946b26a9d6d4de969080e63b801d0861f65065/frozen bin53fe562bc96a40d7b858f520764c019827b082320838dacfe73bfdf78645f85b, selection17 f2b87359ff9aaedb399248ad02794d8e3c1953555549262673f49f43d50b7623. Custodied-parent correction passed live relocation/activation use17; stale-source projection remains unfinished. |
| Latest grant7 | User total40 attempts/five additional operational resets. SHA c72e04fb498d6575e9d2dda6c18b07a6c1469da1c405e096e9144613acda1fc0.20used/20unused, window3 unchanged/one reset used/four remain; unused allowance does not renew Terms. Original financial times/fees/Funds/FENCE unchanged; Use20 passed full mixed checkpoint/Start authentication then protected geometry failed; SDK25 component fix PASS/full Start NOT_RUN after economic cut. |
| SDK21 component checks | Existing test extended with real-AEAD positive/wrong signer/changed selection/missing record refusals. Build PASS77.00827362s; qualified public profile1PASS4.3642967s/expanded real-AEAD custody+refusals1PASS0.0356325s. Artifact d999089ca9c6939cef4163cbd7715580e907c3efbf639c166f5b9d3968d768bc/frozen bin6305517231e6ab52fe2c8eb9fcd8778ddd768b4eed0692405df9679909f70a80. Initial publicprofile omitted --ignored:0passed1ignored/NOT_RUN, retained; corrected qualified test passed. Independent review no material findings; use18 reuses attachment and passes live stale-source refusal, then start-preview fails; no ready/Claims. Completed use17 attachment remains authoritative; owning current authentication/financial snapshot checks remain required. |
| Use18 cleanup scope | All children terminal/native stop true/archive18 authenticated EOF healthy/overrun0, BUT owner_stop_errors includes OWNER_1_RuntimeError waiting on the already-failed preview future. Immutable original error retained; append-only resolution a0d3fdd2b476019e15816b7584daeb4318a805bd69930ad0305e57ddb3f31ddf validates captured preactor failure/all terminal/authenticated archive, resolving only that known failed-future scope; no blanket cleanup-health rewrite. |
| SDK22→23 component boundary | SDK22 build PASS84.3032117s/bin920fdd79af38ece26f65efcc81dca3a39f1fa4213101bd18979762c0a714c62d, native NOT_RUN. Genuine component22 FAIL21.9858s after native-proof positive/plain-NAM refusal: test wrongly unwrapped encoder Err(Context) on wrong fee. Before live, review found omitted negotiation rows; SDK23 corrects nine offer families/owning offer audit and earliest-encoder+corrupt-proof refusals; build/qualified component checks PASS below, native19 NOT_RUN. Offer-negative u8 under Selected establishes DECODING refusal only, not semantic orphan. Independent review PASS/no finding; helper63PASS7.389s+controller18PASS0.104s. |
| SDK23 final components | Build PASS91.46273947s/bin831d3518a3ef10c4000403d9ca4140ab43dc538f08c7022db0dcdc9d60e5a65c/artifactffbd3295ec01531085b32f8beaf16d56d15d95984ff18ae333629f3500f6c8ab. Qualified profile1PASS8.37312459s/pure closed census1PASS0.00339072s/genuine Swap+native/plain-NAM/refusals+encrypted census+normal OfferIdentity/typed Selected decoding refusal1PASS24.05063823s. Final dpos_inventory SHAaf7835f0e3bdbef4a6f488dec5fd99f69eb1f8794f5ddbe04852d9169a9965f5; independent final-delta review no material finding. SDK22 FAIL retained; actual19 owner OPEN passed, Start checkpoint NETWORK failed; SDK24 gate correction passed component and live20 checkpoint/authentication; protected runtime geometry then refused. |
| Use19 cleanup scope | All children terminal/nativeStop/archive19 authenticated healthy/overrun0 BUT OWNER_1_RuntimeError from prepreview failure. Immutable owner error preserved; exact known-scope append resolution in progress, no blanket fully-healthy claim. |
| Actual SDK24 | Artifact8bed724aa32e21c479ab411515689fbd127a09466b82af766143e9bf8e084770/bin0179bab5f0bec693ee6366fc919e46916c04c21b8bfe4185ab0154619f661181/build PASS80.2165636s; fresh actual permit/no-permit preflight1PASS4.32841822s. Used20's original operation, no new Fund/FENCE/RECOVER. |
| Cleanup20 scope | All owned children terminal/nativeStoptrue/archive20 authenticated EOF healthy/cleanup_overrun_seconds=0, BUT original startup OWNER_1_RuntimeError remains; no exact resolution20 and no blanket cleanup PASS. |
| Postcutoff SDK25 | Minimal typed protected-S18 runtime path fix383d717... built80.09315256s; actual geometry valid/noCustody/wrong-root/alias/malformed1PASS0.00339961s. Bin19ae44d99fd74a8c4819c66db1e550b1bd7a929dfdc13e0796078a2593502f74/artifact75b435d0c66ce320fa743703d0e0fc23860bf0dd6183029cd0fb9aeefdc08a03. Independent delta review PASS. Full runtime Start with fix NOT_RUN because original economic cutoff passed. |
| R2 stop allowance/Terms | At that stop, twenty of40 consumed/twenty unused, five additional resets/one used/four remain; window3 unchanged. Original reveal2026-11-16T02:54:35Z PASSED without Claim, Terms not renewed. Fresh r3–r6 unconsumed but original fresh shared window expired; successor needs concrete fresh Terms/window authority clarification, no new Fund/service yet. |
| Unfinished tail | ActorReady, BTC/native Claims, remaining denial/receipt/onward/final F+1 accounting NOT_RUN. Current r2 PARTIAL/BLOCKED, whole S18 OPEN; no full PASS/COMPLETE. Operators/timely owner remain assumptions. |

The corrected provider source SHA-256 is
`716b25a5faf8450d25eec0b1fec398e9b6f953751a856f33ad8b1cdbcecce0e7`;
production review at `9b1420a33226794134f76b8d4a97eb1f87456eded980426a8b5ee4427f0445e3`
remains applicable after seven test-assertion corrections. The first compilation
PASS in 102.922s but tests were 1 PASS/2 FAIL on expected error codes; logs remain
retained. Final `s17-coordinator` regressions with `s13-coordinator`, selector
`swaps_s18_after_loss_`, PASS3 in16.574257714s with16 jobs/release/offline/locked.
Missing-file Denied expectations remain unchanged. Prior 50 Python checks reuse
unchanged code, not fresh execution. The fix retains original setup/input digest
and guarded private tmpfs without the lost financial wallet. At the original
five-use closeout next admission refused `PRIMARY_ORIGINAL_WORK_CUTOFF_OR_LIMIT`.
The subsequent new grant, SHA-256
`4bd9f087c4f2ba9966fef858633c3fb49a2b84b495b62cc6b991a8df87443c314`,
pins uses 1–5, cleanup/retention5, original58 immutable pins/22master metadata and
the same Funds. It conditionally permits 6–10 only, never a reset/new Fund/RECOVER.
Original Catalog/master and all previous cuts stay retained. Use6 is terminal and original pending state must be reconciled by its owning API.
Cut6 SHA3779a68f306fc4ef4ddee078968ed9322f3216e2c3ef316672c74c9a7398fe45
pins uses1–6/latest cleanup/source6 and27 master/Bob metadata entries without body
rereads. The first ten invocations are consumed. Use10 genuinely verified/retained
FENCE, then failed history194→234; current194/candidate/factors/FENCE/provider
intent remain intact. The new immutable grant at
`fresh-attempts/primary-0005.json`, SHA-256
`7acc5664e91854ab1bd10cc038c985cf75663c74b9019fcbf909b1db72766638`,
authorizes only11–20 on the same funded r2 and two optional operational resets.
Both resets are unused; existing window2 stays active. Original selected194
publication remains unknown and must reconcile under owning locks with retained
writer/pending234, without fresh FENCE/RECOVER/Fund or financial-clock renewal.
Postrun server1d80 signed-FENCE fix is ready but native NOT_RUN. Use11 failed pre-dispatch authorization parse; use12 failed provider startup after
restore/native success, twelve consumed/eight remain.
SDK15 full-grant preflight/carry and use13 server startup passed. The SAME
pendingH234 was resolved, history advanced and restore-complete/owner selection/
disk reopen verified, without another FENCE/RECOVER/import. Use17 complete external
activation and use18 owning reuse/live stale-source refusal passed; twenty
consumed/twenty unused; exact shared tmpfs IPC helper now targets ROOT/ipc/bob.sock, SDK17
shortened-path/SDK18 restored-only source-worker correction built and use14 runtime
config passed; external relocation refused before signer/selection installation.
SDK19 diagnosed mandatory TMPFS cipher-parent permission at use15; namespace-only
same-record tmpfs correction passed use16 OPEN_CURRENT through PORTABLE; Records
then guarded. Existing custody-aware SDK20 correction passed live use17 activation; legacy
stale-source reader refused PRIVATE_READ. SDK21 owning FENCE projection/retained
attachment reuse built/qualified checks PASS; no19 admitted. Financial readiness/Claims unproven. Goal ACTIVE;
completion/readiness/Claims/accounting remain unproven.



## P1 joined baseline and scope

Both retained `codex/swaps-s01` worktrees already contained the named joins when
P1 started. Source start `5fa40eb9a0431cfa4d7a875cd1579108a43b294f` contains
join `814a89a8b5309bcabdd0a2a02a35f00bda13deaa`, with parents reviewed main
`793b358c78d83c008b37f0ec357750f24bf131e0` and completed S09
`d545727b70d11711ebeeca49a74880f306a6c8ae`. Support start
`04da9045d98c23f7836dce18545ef646731509f5` contains join
`926b12407ddce9f14926631e2e183551220eba5a`, with parents reviewed main
`b1a560db63dde772fc7b25b6890042b53a9c8bd9` and S09
`cb1018e9b29b27ecb2da7a14c7207832b5b29aa8`. Viewing is already in that history.
No duplicate merge was needed; canonical main was left at its starting revision.

These newer compatible starts also inherited B10. P1 adds no B10 merge or finite
Swap admission. B10 preserves `HistoricalNam2` for this Swap path and restricts
finite first admission to its separately selected NAM3 profiles. It supplies no
bounded crosschain liveness evidence. A normal-build defect in the inherited
B10 factory feature guards was corrected: factories without the required local
capability refuse before helper execution; authorized builds keep their prior
checks. The standalone disclosure package now declares the private-decoder
dependency actually used by its Linux account observer.

New roles use the current root/private/mailbox locks and their actual compiler
features; the changed root lock/proof source replaces S09's artifact identity
only for these fresh components. The pinned fixed-four native observer retains
its original build/source origin. The support report records exact artifacts,
timings and reused versus newly executed evidence. Historical binaries, reports,
private histories and permits retain their original bindings.

## Selected receipt boundary

[`receipt_origin`](../../crates/cec-disclosure/src/lib.rs) owns the canonical
decision: ordinary Transfer, or native Swap Claim/Refund payout0. It uses the
maintained Candidate and Swap Statement decoders. Fund/change/protected C,
other Swap indexes, malformed/unknown encodings and other monetary kinds refuse.
`CECVSP01` remains 274 bytes; the exact transaction ID binds the complete candidate
and the selected ordinary opening. Pure candidate association establishes only
matching bytes and output, even if opaque proof bytes are invalid.

Authenticated receipts use the production monetary-checked `VerifiedReplay`,
independently loaded initialization/helper trust, full NAM/native contexts,
actual block/transaction/output position and membership, and signed R = F + 1.
The returned origin is descriptive DATA and is derived again on verification.
No exporter verdict, raw Ledger or decoded block can create replay authority.
The normal standalone verifier can explicitly select the existing closed
`--swaps-freshness-component` reader with independent public pins. That exact
schema always disables network admission and carries no effect grant; ordinary
startup still refuses staking history without its required authority.

The owner resolves an outgoing receipt from the retained Claim/Refund workflow
and audited original outbox, or an incoming receipt from the exact authenticated
import. Both Swap preview and export require a signed successor. The shared
resolver retains current selected-head leases, account/context/floor/guard checks,
full monetary verification, output location, owner/nullifier associations and
generation rechecks. Export reselects and checks explicit consent over the exact
record and source; preview contains no rho. The existing client writes a new
owned mode-0600 file with no-follow/no-clobber and file/directory durability.

Only the selected ordinary asset, amount, owner and rho are disclosed. The read
creates no financial command, reservation, signature, proof dispatch or exposure.
It grants no spending/refund/Continue authority. A spent payout remains a valid
historical receipt. It establishes no present availability, complete balance,
sender identity, external settlement or whole-trade recovery. Private escrow
openings, participant packages, Terms, preimages, keys and unrelated outputs stay
outside the record. Public Claim preimages and external-chain linkage remain public.

Control/nullifier proofs, later spent proofs, fixed snapshots/grants and reusable
account views explicitly retain their Transfer-only boundary. The owner refuses
these new origins before control/snapshot proof work, and independent consumers
enforce the same origin restriction. See the
[disclosure contract](../disclosure/CONTRACT.md) and
[owner API](../../crates/cec-wallet/PNDR-OWNER-API.md#selected-payment-disclosure).

Simplification: one canonical origin predicate, the existing record/verifier,
one shared guarded owner resolver and the existing private-file writer replace
any need for an escrow disclosure grammar, second financial engine or new
campaign controller.

## S18-P2 exact local profile and custody

The sections below describe implemented contracts. R1 reached a genuine held
Fund and real Exit proof but not successful handover, recovery or receipt closure.
R2 subsequently passed native handover, canonical BTC Fund, restore/FENCE and
fresh Start authentication. Protected runtime startup failed before ActorReady
and Claims; its original reveal deadline then expired.

The selected source remains this `codex/swaps-s01` worktree. Its executed r2
private root remains
`/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS/S18-P2/r2`.
The packet `CEC-SWAPS-S18-P2-v0.1.0` defines the bounded local composition; the
subsequent explicit finite grant names fresh r2–r6 slots. R3 is now separately
prepared offline. The maintained binding accepts only exact, coherent r2 or r3
paths; selecting r3 grants no live authority. No historical S06/S08/S09 permit,
arbitrary root, public admission or real funds are authorized. S09's completed zero-CEC/bootstrap case
is reused at its original scope; P2 does not repeat that extra transfer.

[`SwapsS18Local`](../../crates/cec-core/src/pndr_s28_capacity.rs) authenticates
four original native/financial slots, 12,000-ms blocks, five-block epochs,
height 4096 and the selected finite H01 sizes. Its identity is
`d1b58f1df4d45fd4967b7395e7c0889c58e214aac68b75152603285a41a9498c`.
The descriptor is `cec-network-swaps-s18-local-v1`; its distinct exact-root
permit is `cec-swaps-s18-local-network-authorization-v1`.
[`pndr_swaps_s18_binding`](../../crates/cec-core/src/pndr_swaps_s18_binding.rs)
checks the original owner/service paths and worker pins. Alice/Bob/Carol use
`w/p/account`, `w/q/account`, `w/r/account` with their existing p/q/r service
pairs and remain outside all validator reward/signing roles. The separately
protected validator3 operator uses `w/validator3/account` and its own service
pair for the genuine DPoS action; it is not a fourth swap participant.

The source-selected genesis producer preserves 200,000,000,000,000 native atoms
of issuance, with 4,000,000,000,000 bonded and 45,000,000,000,000 locked. Ordinary swap stock is Alice 1000, Bob 30, Carol 40 + 30. Validator3's
separate ordinary fee note 1000 is carved from reserve allocation, not from
those actors or added issuance. Its existing SelfBond entitlement is adopted
and an independently approved one-atom RequestExit changes power at the real
H+2 boundary while keeping the same keys and four positive powers. Adopt and
RequestExit each pay fee 1 in that separate accounting domain. The one-atom
staking exit obligation remains guarded; later exit-completion actions are
outside this selected action set.

The node, loader, lab producer and normal standalone reader select the same
profile. New immutable guard/observer locks select S18 explicitly; historical
locks retain their prior meaning. The observer's `--cec-swaps-s18` lane verifies
current/next/last-commit power vectors and signed successor history for the
original four keys. Recognizing the descriptor for signed replay does not grant
startup or financial authority. Public/default network admission remains false;
local effect authority requires the exact new permit and compiled capability.
Swap continues to use `HistoricalNam2`; no finite `ThroughHeight` Swap admission
or deadline reinterpretation is introduced.

## Original Fund and real financial handover

The owning APIs remain `DurableWriter::selected_financial_transition`,
`seal_financial`, `install_financial`, `release_financial` and
`continue_financial` in
[`financial_handover.rs`](../../crates/cec-store/src/financial_handover.rs).
[`handover.rs`](../../crates/cec-core/src/handover.rs) requires every active old
signer's ordered report for one exact transition and every active target
signer's durable ACK for the same manifest. Installation imports authenticated
dependencies and the old signer's retained report. Release cannot be inferred
from advancing native blocks or a cached ready observation.

The exact-root
[`Reserve-before-Publish hook`](../../crates/cec-node/src/swaps_s18_hold.rs)
pauses one still-owned original Fund after its genuine Reserve certificate.
The original protected candidate/proof, inputs, fee, output order, restrictions
and Reserve are retained; no comparison Fund or second proof is generated.
The separately authorized RequestExit commits while that original is held.
The maintained control/assembler transports the native-selected transition;
callers cannot choose a roster, state hash or readiness flag.

The selected observation durably installs the same manifest at all targets,
withholds one real ACK from the release collector, requires incomplete
completion assembly to refuse, and observes at least two further native blocks
with financial emission closed. Withholding is bounded by 120 seconds and the
original parent. Delivery of that exact ACK releases the original transition.
If the target was overtaken, the maintained next cut must complete within
remaining capacity. The held original then uses the carried-candidate path
under actual current authority. Missing old reports, ACKs or signing history
remain refusals. Timeouts and missing replies reconcile the original operation;
they do not release inputs or authorize replacement exposure.

S18 reuses the numeric `Capacity::DposS06Local` H01 envelope, including at most 50
actual completions and native height 4096, through its own descriptor. It reuses
neither S06's permit nor its subset/clock identity. Publication/recovery services
retain `DposI5LocalV1`. These ceilings do not promise one handover per epoch or
require consuming 50 cuts. The controller checks remaining cuts and journal
reservation against the whole remaining tail; the normal writers independently
reserve exact candidate/dependency debt. Final cut is at most 4094, retaining
F+1 and capture margin. No counter reset, new epoch rule or capacity bypass is
part of the join.

## Monitor-free saved-material recovery and approval

[`swaps_s18_master`](../../crates/cec-wallet/src/swaps_s18_master.rs) composes
existing FullWallet-v3, `RestoreOpening`, NativeCatalog and NativeOwnerRestore.
Before loss it saves the actual current package, independent native intended/
approval/expectation records, password factors and a separately encrypted
current Catalog continuity companion. The existing saved reader independently
validates the complete v3 package before loss. Catalog enrollment capabilities
come from Bob's actual q/sa and q/sb services, not a fabricated provider grant.

[`swaps_s18_recovery`](../../crates/cec-wallet/src/swaps_s18_recovery.rs) captures
the same trade's complete protected native checkpoint, external journal,
original policy, signing factor and selection/input/reservation/exposure state
under the actual native/external writer exclusion. No automatic monitor or
financial enrollment is added. The encrypted saved checkpoint uses existing
no-clobber publication, synchronized EOF readback and source rechecks; independent
latest receipt/checkpoint expectations remain separate from its ciphertext.

Bob's source owner is quiesced and the recovery child is denied old private
wallet/keyring/signing material. The maintained
[`isolation view`](../../scripts/swaps_s18_isolation.py) and direct/proc/fd
probes establish that denial; a marker alone is insufficient. Recovery receives
selected saved packages, companion/factors, independent checkpoint/trust and
reachable original services. Inactive native and external imports start zero
actors, perform no FENCE, and grant no signing or financial dispatch.

First activation uses the normal current Catalog challenge/recovery,
original-account selection, NativeOwnerRestore, original-rooted successor FENCE
and durable native reopen. After use 4's successful Catalog RECOVER, resume keeps
the staged authority alive and reopens only the exact promoted
`restored/master/recovered-master` through owning `open_recovered`; no second
RECOVER or fallback is allowed. The original source Bob financial actor stays
excluded. Amendment 3 allows only A04's bounded negative post-FENCE custody check,
with no source actor, financial dispatch or metadata change. Only that real `RecoveredOwner` capability may attach
the authenticated external checkpoint and protected relocated selection. The
managed destination uses `NativeRecoveredWallet` and fresh recovered Start
approval; it retains current authority, private signing history, writer and
recipient-policy checks. Reopen retains the same operation/destination and
completed FENCE, without reinstalling external state. SDK21 reconciles completed
attachment only through the exact durable native association/receipt/current
trade/protected selection+signer and normal retained journal/checkpoint, retaining
all original financial snapshot checks. It deletes/reinstalls no state and creates
no new journal. Owning RecoveredOwner authenticates the retained public FENCE and
projects DATA for an independently verified typedStale live probe; no legacy
reader beneath restored custody is used. Native FENCE does not
revoke copies of a Bitcoin key globally.

Before Carol's explicitly approved BTC Claim exposes the secret, the controller
must price the full original tail and establish actual current financial
readiness with restored Bob open. Independent public Bitcoin observation must
match the original trade. Bob's status/reconciliation remains read-only. The
first native ProtectiveClaim needs a separate fresh explicit owner approval;
recovered Start, an earlier Fund approval, a packet or a monitor tick cannot
supply that approval. G04's broader custody/recovery product decisions remain
unresolved, and this one dedicated-software-signer checkpoint does not answer
them.

## Receipt, exact onward input and accounting

The P1 canonical payout0 boundary above is reused unchanged. P2's normal
[`cec-disclosure`](../../crates/cec-disclosure/src/bin/cec-disclosure.rs) reader
uses `--swaps-s18-local` with independently pinned public initialization and the
exact local permit; it does not substitute the offline freshness-component
reader. Receipt preview/export still requires explicit selected consent and
monetary-checked signed F/F+1 replay. The receipt grants no spending authority.

The intended native path is Carol Fund 40 + fee 1, Bob Claim 40 + fee 1, then only that
exact payout 40 as input to Alice 39 + fee 1 with no change. Bob's separate 29 fee
change is excluded from onward input selection. Final selected swap stock is
prospectively Alice 1039 / Bob 29 / Carol 29, with
`1100 = 1039 + 29 + 29 + 3`. This is an acceptance target, not an observed result.

[`swaps_s18_accounting`](../../scripts/swaps_s18_accounting.py) joins those three
native effects, actual DPoS effects/fees, fee collector/reward/supply records,
exact nullifiers/output associations and the shared signed final wallet cut.
The staking obligation and ordinary operator fee stock stay explicit; an old
S09 four-effect or fee-collector-zero assertion cannot establish this result.
The real local Core path uses separate principal/fee inputs and local signer,
confirmed parents, genuine relay/dust/policy checks and no mocktime. Prospective
BTC stock is 1,210,000 sat with 2,000 trade fees and 1,208,000 retained stock; mining
and setup costs are separately observed. No actual balance, inclusion, delivery,
spendability, external settlement or recovery claim follows from these targets.

## One-run command and operational contract

Use the selected source checkout and prepared immutable normal roles. The
maintained [`controller`](../../scripts/swaps-s18.py) exposes preparation as:

```sh
python3 -B scripts/swaps-s18.py default-plan
python3 -B scripts/swaps-s18.py prepare --plan /absolute/reviewed-plan.json --roles /absolute/reviewed-role-selection.json
```

`default-plan` prints the prospective contract. `prepare` requires the absent
exact selected r2 root, complete actual compiler role metadata and matching source/lock/
artifact pins. It publishes immutable artifact selection and initializes the
new closed native configuration. It does not start the live-service parent.
No old executable or old private runtime is silently rebound. Normal wallet
roles retain `wallet-accounts-candidate,pndr-local-network-candidate`; compiling
Rust uses one build owner with `CARGO_BUILD_JOBS=16` and `-j 16`, unless an
observed shared-host constraint requires a lower coordinated budget.

Private-worker NAM source includes the root `Cargo.lock` bytes. A changed root
lock therefore requires fresh compatible NAM-linked private-worker outputs even
when the workers' own lock files did not change; ancestry or an unchanged binary
name is insufficient. The selected provider01 executable has its own independent
compatibility audit. Preserve that actual per-role origin rather than describing
all outputs as one fresh build.

The normal wallet, node and independent verifier executables are built without
`local-fault-tests`. The wallet-test fixture harness separately requires
`local-fault-tests` because existing W06 unit-module dependencies compile with
that test target; no fault selector is selected for live S18. This does not turn
the harness artifact into a normal production binary. Current focused
kernel/Rust and normal compiled-CLI transport checks are PASS at their stated
component scope. The original r1 and continuations 1–15 stopped as recorded above.
Epoch gates, retained native/Core startup, all-four protected enrollment,
provider startup and encrypted service retention have scoped PASS evidence.
Slot 8 service-file restoration PASS; owner 3 protection FAILED. Host09's nine
checks and the unchanged host08 archive component retain their recorded scope.
The 15 Python/core/two worker checks PASS at their scope; host10 compilation
and ten focused S18 checks PASS.
Slot 11's initial cold snapshots and bilateral Terms/approvals PASS; the first
original Adopt prepare then refused. Slot 12 authenticated HistoryNotReady/no
plan, then failed the raw logical receipt digest read before Sync/child creation.
Host13's 15 checks and 21 Python checks retain their component PASS scopes.
Slot 13 subsequently created/proved one linked Adopt child and its original
Submit reached native API `CHECKPOINTED`, pending authenticated final replay/
accounting. Its next Sync failed at replay before installation; no private
Confirm/Exit/Fund followed. Host14's 15 S18, two original-refusal and one genuine
protected-receipt byte-hash/corruption checks PASS at component scope.
Slot 14 then failed exact history retention before wallet opening, with no new
effects. Cleanup 14 PASS. Python complete-unindexed-history reuse and
per-capture manifest publication are implemented; 23 focused controller/
continuation tests PASS and stopped public DATA readback PASS at their scopes.
Slot 15 subsequently passed the collector, original Adopt and real Exit proof;
the original Fund was protected/held. Independent DPoS Submit/Stop then failed,
with original Fund/Exit effects uncertain and no effective-boundary result.
Cleanup left all processes terminal but had an owner-stop error/forced Carol
SIGTERM, so it is not PASS; encrypted retention 15 PASS at archive scope. Slot 16
is NOT_STARTED and the remaining financial/recovery tail is not established.
The original held connection ended on shutdown and cannot be durably reattached;
full P2 is BLOCKED at this boundary. Python inbox serialization/stopping-gate
checks PASS (24 focused tests); wallet Submit-wait correction is implemented,
with build16 component compilation PASS and 17 S18 tests PASS/five ignored. No new native selection or continuation occurred; actual live remains host15. Neither fix authorizes a replacement hold or clock.

The original r2 command (already consumed; not a resume command) was:

```sh
python3 -B scripts/swaps-s18.py run --root /media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS/S18-P2/r2
```

It used the exact batch-grant/usage-ledger binding, prepared immutable roles and
r2 `offline-validation.json`, then consumed its parent/use marker. Reissuing a
fresh `run` at this retained primary is not the resume path. The original r1
command and fifteen consumed continuations remain historical; no r1 private
state or executable is rebound to r2.

The r2 route remains PARTIAL/BLOCKED after use20. Its historical allowance
record is20 invocations and one additional reset consumed. Current standing
authority removes prospective attempt/reset/fresh-journey ceilings. R2 window3 remains 2026-11-16T00:54:51Z–08:54:51Z, work cutoff
08:24:51Z. The independent original first-reveal cutoff02:54:35Z has PASSED
without Claim. Reissuing Start/Fund, renewing Terms or changing roots is not a
continuation of the frozen original financial contract.

Preserve the same settled Funds, original approvals/fees/protocol times, restored
custody/FENCE/journals and pending/uncertain state. Full ActorReady, BTC/native
Claims, remaining denial/receipt/onward/final F+1 checks were not reached. SDK25
geometry correction is component-checked; full Start with it is NOT_RUN after
the economic cut. The old shared fresh window expired. R3 now has explicit
fresh Terms/funding approval plus standing authority for necessary continuations,
resets and fresh journeys. Its prepared identity/genesis stay retained; compatible
prelaunch selection supplies current orchestration without renewing R2 Terms.

| Independent operational limit | Selected ceiling |
| --- | ---: |
| Original live-service parent record | 28,800 seconds; unchanged historical binding |
| Reserved signing-safe cleanup | 1,800 seconds |
| Original work cutoff | Original parent minus cleanup reserve; retained |
| Prior window 2 | 14:30:44Z–22:30:44Z on 2026-11-15; work cutoff 22:00:44Z, historical binding retained |
| Retained r1 window 3 (reset 1 of 2) | 15:52:01Z–23:52:01Z on 2026-11-15; work cutoff 23:22:01Z; historical binding unchanged |
| Historical r2 shared window | Window3 2026-11-16T00:54:51Z–08:54:51Z/work08:24:51Z unchanged; twenty used/twenty unused, one of five resets used/four remain. Original financial reveal cutoff02:54:35Z PASSED/no Claim; no Terms renewal |
| Fresh funded journeys per attempt | 1 |
| Native horizon / final cut | 4096 / 4094 |
| Actual H01 completions | 50, also constrained by remaining reserved debt |
| One monetary proof job | 1,800 seconds, clipped by caller/policy cutoff |
| Held original Fund coordination | 600 seconds, clipped by original work parent |
| Withheld target ACK observation | 120 seconds, clipped by original work parent |

Original quote/new-exposure/reveal/refund cutoffs, signed service horizons,
current authority and complete recovery tail remain independent guards. The
controller records phase boundaries and overlaps, separates pure proof work
from protection/publication/release and cold audit, and stops only owned
services with signing-safe cleanup. Necessary failure evidence, uncertain
originals and journals stay retained. A failed run does not mint another parent.

Simplification: reuse existing package formats, Catalog continuity, protected
managed owners, current financial handover, receipt codecs, Core mechanics and
accountants. A small exact-root adapter and natural held-Fund hook replace any
need for a new recovery database, financial engine, scheduler, monitor service,
marketplace or automatic-recovery policy. Historical S08/S09 exception
controllers and mutable readiness assertions are not imported into S18.

## Original S18 outcome map

| Original criterion | Current evidence boundary |
| --- | --- |
| A01: selected swap crosses actual authority handover with original obligations/accounting intact | PARTIAL overall: r2 native Fund carry/handover PASS, 724.114s, Exit included H143/effective+observed H145, missing-ACK handover PASS, 33.001s and same Fund completed. Canonically verified BTC Fund PASS, 72.678s. R1 failure/uncertainty retained; complete joined recovery/accounting tail not established. |
| A02: measured financial liveness and actually available protective recovery | Funding/handover/restore/FENCE/external reopen/live stale refusal/full mixed Start checkpoint+authentication PASS. START_PROTECTED geometry blocked ActorReady; original reveal cutoff passed without Claims, so no full financial readiness/liveness PASS. SDK25 component-only correction does not establish runtime Start. |
| A03: authorized selected disclosure without spending authority, early secrets or false balance claims | PASS at P1's recorded signed-offline receipt scope. P2 live receipt/approval/ordinary onward composition NOT_RUN. |
| A04: representative composed route/recovery and changed-interface refusals with honest provenance | PARTIAL: use20 FAIL336.5631033s after Start authentication, protected runtime geometry refusal before ActorReady/Claims. All children terminal/archive20 EOF healthy/zero overrun, but original owner RuntimeError unresolved, no blanket cleanup PASS. SDK25 typed path/geometry/refusal component PASS, full runtime Start NOT_RUN after economic cut. Twenty used/twenty unused; R3 now has standing fresh operational authority; its composed live tail remains pending. All earlier histories retained. |

Every required old/target operator and the timely approving owner must remain
available even for the selected partial local cooperative evidence. This does not establish a
Byzantine availability theorem or a worst-case time guarantee. Only all P2
criteria together may yield
`S18_P2_LOCAL_BTC_HANDOVER_AND_APPROVED_RECOVERY_PASS`; whole S18 may then close
only at `COMPLETE_AT_SELECTED_LOCAL_BTC_CEC_COOPERATIVE_SCOPE` with its stated
assumptions. Neither success label is claimed: P2 remains BLOCKED/PARTIAL and
whole S18 remains OPEN. Retained r1 history: fifteen continuations consumed,
slots 16–20 unused, first additional reset recorded as retained window 3 and the
second unused. Those counters do not authorize a new r1 exchange. Later invocations require exact authority/window
binding and original-operation reconciliation; unused time or slots confer no
Unknown-outcome retry authority. Neither the stopped original parent nor unused financial work
supplies authority beyond that explicit grant. The terminated original held
exchange cannot be reattached; unused slots/reset allowance do not bypass this
hard blocker or authorize renewal/replacement. The subsequent explicit grant now
authorized the new finite batch. R2 alone is selected; use0001 is consumed and
terminal FAIL after native handover/BTC Fund PASS and recovery-preview failure.
The first five invocations are consumed after use 5's provider bootstrap failure.
The owner subsequently granted five more, ordinals 6–10, exclusively on the same
funded r2; first ten are consumed after use10's post-FENCE history-advance failure.
The new user grant now authorizes11–20 on SAME r2 and two optional operational
resets, not fresh FENCE/RECOVER/Fund or financial/protocol clock renewal. Both
Five additional operational resets are authorized; one used/four remain. Twenty
of forty invocations are consumed/twenty unused, window3 unchanged. Current r2
finance is PARTIAL/BLOCKED: original first-reveal cutoff02:54:35Z passed without
Claims; frozen Terms are not renewed by remaining invocation/reset allowances.
SDK25's protected-S18 geometry fix is component-checked but full Start NOT_RUN.
No ActorReady/remaining denial/receipt/onward/final F+1 accounting PASS follows.
All current payments/Terms/fees/states and original r1/r2 histories remain.
The old shared fresh window remains expired. Fresh r3 Terms/funding and
unlimited necessary operational continuations/resets/journeys are now authorized;
current launch integration uses that standing authority without renewing R2 Terms. Neither whole S18 PASS nor COMPLETE is claimed.

S09 remains `COMPLETE_AT_SELECTED_LOCAL_CLI_IPC_SCOPE`. S10–S17 remain
`SKIPPED_BY_OWNER`, never passed. S08 slot26 and S09-P2 attempt5 remain unused.
Their private histories, signing state and original permits are not consumed.
No public activation, real funds, S19, seed-only recovery promise or whole
custody-product qualification is authorized or established here.


## Current standing operational authority

The owner subsequently authorized fresh r3 Terms/funding and then removed the
remaining operational ceilings: use as many continuations, resets and fresh
Terms/journeys as needed to achieve this same local goal. The historical40-
attempt/five-reset grants and their consumed records stay retained; they are
not prospective ceilings. No further operator approval is required for these
necessary in-scope operational steps.

R3 keeps its prepared identities/genesis and receives a separate append-only
prelaunch selection, local invocation ledger and eight-hour service window with
30-minute cleanup reserve. Scheduling windows may be reset under that standing
authority when needed; they do not renew an admitted trade's signed Terms or
release uncertain inputs. Fresh Terms belong to a fresh explicitly selected
journey, preserving old obligations. Protocol validity, owner consent, signing
history, accounting, privacy, service/capacity and original-operation checks
continue to define valid execution. The goal remains one composed local BTC/CEC
acceptance case, with public activation and real funds outside its scope.

The private standing record SHA256 is
`6e7df53d7747be8727140c2744d63e66145d8c4bfc2fd63c10ae45ad12089b82`.
The current launch adapter implements first R3 admission21/window1, with fresh
instance2/additional reset2 recorded for historical continuity. Standing authority
imposes no future count ceiling. This is not an automatic retry/reset framework: a
necessary later path will bind its actual retained state under the same standing
authority, without another approval or replacement of uncertain originals.
All R2 ledger readers and original runtime/genesis/keys stay unchanged. A
controller-only overlay and compatible SDK selection bind changed orchestration
to the prepared R3 run without regenerating it. Earlier pending-authority and
remaining-allowance ledger entries are historical snapshots superseded by this
standing grant; they do not impose a new permission gate.

## Historical R3 offline preparation

R3 is **OFFLINE_READY**, with fresh Terms/funding/window authority now granted.
The launch integration is being updated under the standing authority above.
The exact root is the sibling `S18-P2/r3`; r2 remains the default. Shared binding
validation now selects one complete r2 or r3 owner/validator/worker route. Mixed
roots, raw path aliases and unlisted r4 refuse. Recovery, IPC, observer, native
hold and provider paths follow that checked route. R2 constants, grants, clocks,
Funds, FENCE and all private history are retained. The controller, Core launcher,
common lab start and SDK operational factory require its exact standing authority
and admitted service parent before service effects. Historical pending guards
are replaced through a compatible prelaunch selection.

This removes duplicated Python root selection through `swaps_s18_roots.py` and
reuses the existing protocol, recovery and accounting paths. Offline genesis is
separated from identity creation so a corrected generator can finish using the
retained identity. No retry CLI or automatic financial monitor was added. The
original absent-root guard remains: do not reissue `prepare` at retained r3.

Verification: 28 focused Rust library cases, 12 provider/archive boundary cases,
one genuine frozen-worker r3 archive case and 24 current controller cases PASS.
The three focused lab-driver checks, root/continuation/isolation coverage and
unchanged kernel evidence remain applicable. Changed Python syntax and scoped
diff checks PASS. Rust builds used one owner, Cargo16, release/offline/locked
and the isolated target with the retained NAM source-lock override.

Initial offline preparation FAIL in 16.298s after identity creation: the reused
build workspace contained an older embedded `scripts/cec-lab`. Rebuilding only
the generator corrected its identity. Offline continuation then PASS in 92.403s
without repeating identity creation; the four retained identity files have
unchanged metadata. Genesis and profile validation authenticate 12000ms/five
blocks and four independent validator owners. All three preparation children
exited0; no live-service window, live attempt, native service or Fund started.
The 92.403s is the complete offline continuation, not a proving-only measurement.

Prepared runtime build
`f581ab03bf930005d5df4f7deb9c39dfd0b02570226c1a3b290326cf9d055927`,
workers `acde5f1f2b3b8355a371994c89ff9f1118b7ae9e70a365fab54ef3f839940b11`.
Generator SHA256
`d26b29259196d31864923013b28ea106ed0d95fc96ccad2d0f640aadb1f4c9ed`
embeds current driver
`7a4ee3d041c82349ee42196923e1703b0a3692e9b940523a9ddc9d30aa2fd0e5`.
Other role identities, initial compile/fixture failures and the corrected copied
provider source are recorded in the linked single support report and private
compiler metadata. These prepared artifacts have not executed a live journey.

The historical stop count is20 live invocations and one additional reset used.
R3's next global invocation is21, with fresh instance2/reset2 recorded for
continuity. The owner now authorizes as many necessary continuations, resets and
fresh journeys as needed for this goal. The selected R3 economics retain40 CEC/
1,000,000sat and native fees1/BTC fees1000. R2's expired Terms are never renewed.
P2 remains **PARTIAL/BLOCKED**, whole S18 **OPEN**. ActorReady, Claims, explicit
first-Claim denial, selected receipt/onward spend and final F/F+1 accounting
remain unproved in the composed live journey. All-required-operator and
timely-owner assumptions remain mandatory.


## R3 invocation21 and same-funded continuation22

Invocation21 used source48004313.../SDK40f7b9... and the standing grant. Native
startup/12s-E5 gates, local Core, protected owners, initial stock, exact bilateral
Terms and independent DPoS setup passed. The original native Fund crossed the
real power handover; withheld ACK closure passed35.664s and the complete
Fund/handover stage passed729.138s. Bitcoin Fund passed69.889s. Original native
Fund `dee208c5e58cb1dfbb12dd77e8beaa028429b8629bcc823ff2fbdc498e2a37ab`,
BTC Fund `1ecf555d2ab05720ebd41e4ecf93dd4a907a1931f4ed52e3a45534f5721481fa`.

Saved-material capture, inactive imports, genuine native activation/FENCE,
external association, typed stale-source refusal and restored Bob managed Start
passed. Subsequent financial readiness failed at a Python fee-assembly launcher:
`S18_EXACT_CORE_KERNEL_DESCRIPTORS`. The non-Core assembler inherited three Core
descriptor environment names without those descriptors. Its caller now removes
only those names from its child environment; parent handles and all actual
kernel-descriptor guards remain intact. The reproducing regression and malformed
launch refusals pass. No Claim or secret exposure followed this failure.

Invocation21 ended2563.761s with all recorded children terminal/native stop
complete/owner-stop errors empty/zero cleanup overrun. Encrypted retention
passed15.282s. Raw cleanup.success=false remains the failed journey result; it
is not rewritten to overall PASS. Restored Bob stopped without proof/network
jobs or unfinished workers. SDK25's protected-runtime correction is now
demonstrated by actual restored Start, while full financial readiness remains
incomplete.

Continuation22 uses the same Funds, trade, restored writer/FENCE, Core chain,
parent/window1/use21/prelaunch and original Terms. Original service window
13:56:02Z–21:56:02Z/work21:26:02Z remains unchanged. Quote21:07:28Z, new-exposure
21:12:28Z, BTC refund23:07:28Z, native refund2026-11-17T02:07:28Z are unrenewed.
The current implementation binds this concrete stopped state and current source
through an R3-owned append-only selection/use22; no R2 allowance or ledger is
changed. It queries original operations, restores retained services, opens the
already-restored owner and resumes readiness/Claim/receipt/onward/final checks.
The Fund/import/activation/FENCE creation paths are absent from this resume path.
A new view uses exact read-only aliases of original completed import/activation
DATA; old view files and original private source remain preserved.

Stopped-cut21 SHA256
`645024eeb77220f640b241a19eebdcd89707e448c637e95d75d3065ee838cd66`
binds59 small DATA files and3856 lstat-only destination entries. Native locked
readers still own full authentication before effects. SDK/controller artifacts
remain unchanged; the correction is Python-only. Focused tests, one genuine
read-only activation-alias namespace smoke, actual stopped-cut reconciliation
and one bounded independent correction review pass. Full P2 remains incomplete.


## Retained pending handover after invocation22

Invocation22 reopened the same restored owner but stopped before Claims at
`S06_CLEAN_BEFORE_HANDOVER`. All four native control statuses retain the same
sealed original transition: invocation21's launcher failure occurred after
sealing and before manifest assembly. Recovery must complete those original
signed reports, real target ACKs and release through normal native controls
before waiting for clean current authority. An overtaken target does not imply
financial readiness; the ordinary next handover remains required.

The same-funded invocation23 binds the actual stopped22 state and latest
encrypted archive22, preserving original parent/window/Terms/Funds/FENCE and
source denial. It neither repeats a financial operation nor resets signing
history. Both failed invocations and cleanup.success=false remain historical
facts. P2 still requires the actual Claim/receipt/onward/final-accounting tail.

The correction reuses existing transition queries, report assembly, uploads,
install ACKs and release. It removes the assumption that restored readiness
always starts with a clean handover. Four focused recovery/refusal cases and
two inherited readiness checks PASS; independent owning-source review found
no material issue. Controller23 and view/final boundary checks also PASS. The
next native execution must still establish actual current financial readiness.


## Current signed-history publication before disclosure

Use23 completed the retained pending cut and established genuine current
financial readiness. Carol's subsequent Claim preparation correctly refused
`HISTORY_NOT_READY`: shared signed history reached247 while the published
history worker still served235. The normal anti-rewind guard refused before
replay. Capture a current signed successor before financial readiness, then publish
the complete captured cut before the final disclosure forecast and normal Claim
preparation. Preparation owns its full history refresh and native verification.

Same-stage continuation selection follows the exact immediately preceding
stopped invocation and latest encrypted archive without a numeric attempt
ceiling. It still admits one explicit invocation and retains the complete
original DATA prefix. New current-readiness records use unique sequence paths;
earlier readiness and refused preparation records survive. This simplifies the
recurring sequence-specific edits while preserving original-operation, history,
current authority, Terms and privacy requirements.

Before a subsequent Claim preparation, the normal owning Bitcoin Status must
confirm the exact original trade, an empty attempt journal and no exposure. A
public refused reply alone is insufficient because some refusal paths can occur
after durable preparation. Existing attempts must retain their original route.


## Continue the confirmed Bitcoin Claim through restored observation

Use24 completed the original Carol Bitcoin Claim and independent delivery.
Bob's next observation refused because backend construction used the wallet's
reconstruction parent instead of the already validated restored owner directory.
Admission and backend construction now share the same typed S18 custody path
resolver; legacy paths retain their existing derivation. The selection, external
journal, protected owner and FENCE stay at their original locations.

The explicit post-Claim continuation queries the retained Carol attempt and
verifies existing delivery, then resumes Bob's independent observation and
fresh manual native Claim. A compatible wallet_test-only artifact binds the
one Rust correction to actual compiled source and the original admitted context.
It is applied after historical prelaunch selection. Current readiness and native
refund/tail checks remain required; the already public Claim is not disclosed
or paid again. P2 still requires the native payout, receipt, exact onward input
and final accounting.


## Current native view and authority before first native Claim

Use25 independently observed the retained Bitcoin Claim and passed the manual
denial/zero-proof stop. Its later protective forecast correctly refused after
financial authority changed during owner startup. Reuse those completed public
observation and denial records; start a fresh managed actor for native review.

After startup, establish current financial readiness and publish its captured
history. Normal Discover/status must show the published cut fully scanned in
Bob's native view before the protective forecast and approval. Native
ProtectiveClaim consumes the loaded view; it does not refresh history like
Bitcoin preparation. Current view and financial authority must hold together,
under the original deadlines, capacity and first-Claim approval checks.


## Reconcile the accepted original before native payout

Use26 accepted the first native Claim but lost its original-query result after
provider WorkflowOwnerKeyBinding refusal. Keep the original command and all
reservations UNKNOWN until normal owning query and native inclusion resolve it.
The protected financial provider route now authenticates existing original
exports, q factors, enrollment and FENCE/successor rather than reading a legacy
plaintext recovery path. Normal owner, route and capacity checks remain intact.

Reconciliation starts the normal protected runtime paused with matching fresh
approval and NativeReady. Query the exact accepted original before Resume; use
ContinueOriginal only for that retained pending intent. No new Claim or review
is created. A single completed reconciliation joins the actual paused/query/
control/settlement receipts to the preserved old cleanup error. After verified
settlement, normal actor opening owns payout intake, receipt and onward spend.
Checked execution successor pins cover both coordinator roles without mutating
enrolled worker configuration. Original Terms, fees, history and clocks persist.

Use28 established the actual paused owner and queried the exact accepted native
original. The query retained intent without a confirmed transaction. Its Resume
checker then refused before ContinueOriginal and discarded the control reply;
that reply remains UNKNOWN. The corrected checker saves the actual reply and
accepts normal Accepted or Observed acknowledgments only with no error. It then
requires an independent normal Status reporting `paused=false` before allowing
continuation. An acknowledgment alone establishes no policy change or settlement.
The SDK, controller and final collector share this distinction. This removes an
incorrect synchronous-response assumption while preserving query-before-Resume,
fresh approval, original-command identity and native settlement checks.

Use29 retained the actual Resume reply: UNKNOWN/QUERY_COMMAND, followed by an
Observed Status with `paused=false`. The owning IPC server's 800-ms actor reply
wait can expire after Resume persists policy but before its response returns.
This is unresolved control delivery, not proof that the acknowledgment passed.
The original query succeeded and no ContinueOriginal was sent. Preserve both
raw responses and fix normal bounded response delivery before another attempt.

Resume now has a separate five-second actor / twelve-second client reply
allowance. Other command waits, one-use approvals, action deadlines and UNKNOWN
handling are unchanged. A real managed Unix IPC test delays the actual reply
2.2 seconds, verifies that acknowledgment and a separate unpaused Status, and
refuses missing or reused approval. No financial command is dispatched by it.

An explicit `select-r3-funded-continuation --reset-deadline` appends a scheduling
window under standing authority. It preserves original parent/window1/use21 and
binds the new window separately in the current selection and consumed use.
Retries reuse that immutable window; another reset requires the next invocation.
The same checked reset decoder serves normal provider selection and the native
SDK. Current admission cannot be future-dated. Start respects active work bounds;
Stop and encrypted retention remain available for cleanup after expiry. Signed
Terms, monetary operations, fees, signing history and service capacity are never
renewed by scheduling. The corrected controller-only artifact binds its actual
source, original native context and active window without replacing the enrolled
native driver or original prelaunch selection.

Use30 found the remaining recovered NativeReady consumer still rejected R3
reset windows. Its refusal preceded master activation, wallet opening and actor
creation. That gate now reuses the private factory-issued R3 schedule marker
after full context/chain/use validation. It preserves the original seven-field
device-loss marker, parent pin and socket/nonce/phase checks; arbitrary windows
and R2 reset decoding do not qualify. A latest terminal owner error may enter
only the already-accepted-original paused reconciliation path, after exact
original request/approval and mode validation. Native stop, terminal children
and encrypted retention remain required. Historical cleanup errors remain errors.

Use31 continued the exact accepted original and retained a checked signed native
candidate, but did not establish protection, dispatch or checkpoint. A later
owning query returned UNKNOWN at the existing 180-second actor wait. The raw
OperatorResult already survives that refusal; it must not be relabeled.

Exact CommandStatus is an alias of the owning payment query. During its matching
durable protection flight it now receives the existing Deferred/TransportBusy
read response before refresh can queue behind that same protection job. The
paused control gate remains closed until actual Observed/no-error. A bounded
retry reads the same original; it creates neither another Continue nor approval.
Once a signed candidate is known, later queries and settlement must retain its
exact transaction. Normal startup also records the exact node status envelope
before private owner effects, including refusals, in one private observation
journal. Only normal positive checkpoint/history/accounting checks settle money.

Use32's raw node reply was UNKNOWN. Recovered Start then refused a valid saved
sender-frame row: the census expected a 32-byte suffix, while the maintained
writer includes command, output and purpose in 34 bytes. Start already supports
pending originals; no checkpoint exception is needed. The census now recognizes
only keys reproduced by the maintained frame-key encoder, including its output
and purpose bounds. Full frame/body/native/lock audits remain required.

Use33 reopened that state and queried the same candidate. Continue then returned
AuthorityGuarded: a protected, unapplied outbox requires a selected-original
release scope after restart. Generic Continue consent does not supply that scope.
The S18 adapter must bind the existing selection, exact outbox and proof to the
normal selected-release mechanism, preserving fresh consent and all current
release checks. It must not remove the guard or borrow an older run's permit.

An interrupted read is also retained. Paused startup completes only the exact
pinned unanswered query through the ordinary handler before publishing its next
Ready sequence. That response grants no Resume credit; a new observed query is
still required. Shutdown drains a queued read under its existing deadline before
using the next request number for Stop. It never overwrites a pending request.

Use34 settled the exact retained native Claim at checkpoint663. Its own
Observed query and normal node checkpoint establish settlement of the original
candidate; no further Claim or Continue is appropriate. Normal recovered payout
intake then reached included=true, two owned and two witness-verified outputs,
and matching private/verified height697. The explicit selected payout preview
showed40 and denial exported nothing. Positive receipt authorization refused
because this adapter used the original owner's factor slot for the recovered
master. Use the recovered master's credential constructor for that call; keep
fresh authentication, sensitive consent, custody and preview checks unchanged.
An immutable settled cursor makes missing fresh settlement confirmation stop
the continuation before Resume or any further financial release of that Claim.
Both the owning original and normal node reply must identify the same candidate,
with its exact checkpoint and no node error. This continuation can restore normal
policy for payout work but never sends another Continue for the settled Claim.

Each funded R3 continuation gives its fresh payout Sync/Discover a continuation
label. Sync has no financial command ID: an old UNKNOWN Sync cannot be queried
through financial-original reconciliation. Keep that response unchanged and
approve a fresh view refresh for the new signed cut. Financial original labels
and their query-only continuation rules remain unchanged.

Use35's retained `captures/s18-resident-bob-20/stderr` is genuinely empty.
Authenticate that exact historical capture's empty bytes and private file
identity without fabricating log output. Authority, request and state documents
retain their nonempty decoding rules; this is no general empty-file waiver.

After receipt verification and onward settlement, a completed-payout cursor
pins those original results and Alice's receiving evidence. Reconfirm the exact
Claim and onward originals; do not export another receipt, Quote or Confirm.
The remaining path collects terminal observations and final accounting only.

Before fresh terminal Abort consent, wait for normal Discover's Observed
completion, then history completion at the published cut. Its Accepted reply is
insufficient. An initially Observed reply can belong to the previous scan: allow
one additional Discover cycle in that case, without another Sync. Use a normal
read-only Status barrier before each fresh Discover approval, and stop polling
as soon as that cycle returns Observed.
An exact UNKNOWN/QUERY_COMMAND discovery reply remains unanswered and earns no
completion credit. Terminal-only polling may retain it and wait for a later
normal Observed completion under the same absolute bound; guarded refusals stay
strict and monetary receiving/intents keep their existing rules.
Use the normal receiving view with exact remaining-change counts (Bob's Claim:
two owned/one unspent witness; Carol's Fund: one/one) and matching private/verified
scan heights.
The original full-payout receiving predicate remains unchanged. This prevents
the ordinary120-second grant expiring behind discovery without extending it or
relaxing native observation freshness.

Stopped-cut metadata uses its own bounded8MiB reader and32768-entry inventory.
Authority documents keep their4MiB reader. Full stopped identities and subsequent
locked native audits remain required; these are representation bounds only.

Recovered S18 Start prepares its full owning checkpoint before minting approval
and retains that same locked opening across fresh factor authentication. Its
approval binding includes the entire launch configuration and selected-current
fingerprint, so a grant cannot move between different prepared actions;
fresh custody, context and physical-current checks still precede consumption.
The held audit is retired before authorized policy mutation, and normal full
runtime opening/audits remain before actor creation. The120-second grant and
original parent deadline are unchanged.

After terminal intake has consumed its published history, publish a real signed
public successor strictly above the actual returned owner floor before fresh
Abort approval. Do not refresh the wallet between publication and Abort: the
normal observer owns incremental replay and must see a successor above its base.

After both actual terminal decisions and their orderly Stops are retained, a
final-only continuation pins those original requests/results, use/selection,
readiness and original-command reconciliation. It retains their actual sequence
and selection identities; it does not manufacture current actor evidence.
Restart the same services, check the original native checkpoints, prepare the
current source-denied view, and use the normal owning financial captures and
same-cut cold-wallet audits before the single independent replay/accounting join.
Skip warm swap actor openings, repeated discovery/Abort, receipt export and new
monetary operations. Both paths share the same final collection tail. Its normal
DPoS capture still confirms the already submitted RequestExit under fresh owning
approval, verifying the retained candidate and committed inclusion before local
durable confirmation. This is not a new proof, submission or later Exit action.

The financial capture request path follows its selected owner. Only restored Bob
uses `recovery-inputs/requests`; original Alice and Carol use `requests`. The
journey-wide recovery marker does not relocate their custody. Exact path/schema/
label/owner checks and the normal recovered-current/source-denial audits remain.

Completed native financial captures can likewise be carried as exact pinned
originals, including their requests, inputs, proof/candidate associations and
successful execution records. Skip only those two repeated capture calls;
current node checks, cold wallet snapshots and independent accounting remain.
Before DPoS capture, publish a genuine current signed history successor and pass
that current target to the owning Sync. A history-target configuration alone
does not advance the owner's view.
If the original DPoS confirmation was refused before that history intake,
preserve its request/reference and receipt. The managed exact-original
continuation validates those originals and performs read-only confirmation
lookup first. Only an incomplete result reaches fresh normal approval, followed
by another parent check at IPC writes. No new retained identity, proof, Submit,
payment or later Exit action is introduced.

The final carry join distinguishes staking snapshot IDs from weighted certificate
authority tags. Reconstruct source, predecessor and target tags with the owning
Roster domain/framing, effective height, authenticated snapshot and descriptor-
ordered CEC keys/powers. Keep exact Reserve bytes, height, unique pool/consensus/
key slots and power checks; a snapshot ID is not itself a certificate authority.

A completed use42 with successful cleanup and its one successful normal signed
replay can receive a separately hash-selected verifier-only Python correction.
Bind original execution source, current correction source, unchanged compiled
files/locks/binaries and exact retained inputs/replay before the corrected join.
Normal effect/admission source guards stay strict. This detached mode constructs
no Capture or Run and cannot start services or another replay. Preserve the
failed outer event and original execution provenance; record the correction and
reused replay separately in the resulting accounting record.
