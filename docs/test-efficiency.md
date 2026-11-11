# Efficient local-chain testing and retained run constraints

This maintained runbook is part of the [CEC engineering instructions](../AGENTS.md).
Read the relevant sections before an expensive provider/wallet test or any S06
continuation. The rules below preserve implementation provenance, fresh audits,
financial authority and exact historical allowances; moving them here does not
change their force or grant new execution authority.

## Default for new isolated local-chain tests

Todd's standing default for **new, compatible, isolated local-chain tests** is
12-second blocks and five-block epochs. Resolve the tested behavior and its
profile first. Select an existing authenticated profile that actually binds both
values, or make the smallest authorized profile change with matched configuration,
fixtures and artifacts before a new run. A `12000` interval override alone does
not establish a five-block epoch or a valid profile.

The existing `DposS06Local` profile authenticates `BLOCK_INTERVAL_MS=12000` and
`EPOCH_BLOCKS=5`; the [lab profile gate](../crates/cec-lab/src/lib.rs) compares
profile identity and cadence, and the [S06 controller](../scripts/dpos-s06.py)
requires that cadence and five-block scheduling. Its exact roots, permits and
continuation mechanisms remain scoped to S06; the default grants no new root or
lifecycle authorization. Select a compatible profile for the actual task.

Keep historical signed runs and exact reproductions on their enrolled profile,
clock, genesis and binary bindings. Keep a purpose-required incompatible profile,
including the S07 native one-second fixture and the distinct `SwapsS04Local`
profile; do not substitute S06 merely to obtain its timing. A deliberately faster
specialized fixture may retain its cadence when that serves its bounded test.
Record the concrete exception once. Do not automatically change production or
global epoch constants, reinterpret retained evidence, or widen maturity, expiry,
height, handover or service-horizon limits.

## Reuse improvements and diagnose before another campaign

Before a costly launch, inspect the relevant current implementation, compatible
prior results and actual executable/artifact pins. Reuse **all verified relevant
optimizations**, including the provider and wallet paths below. Rebuild only the
outputs affected by a source/profile change, then select matching artifacts using
the [artifact guide](../crates/cec-lab/ARTIFACTS.md). A source checkout alone does
not update a frozen or running binary. Preserve known-good performance work in
maintained code, configuration and documentation; do not leave a verified fix as
session-only instructions or discard it on the next branch/run.

Continue measured deletion and simplification as development proceeds. Remove
redundant work only after identifying its purpose and consumers; preserve fresh
authentication, trust boundaries, accounting, signing history and recovery.
Diagnose the measured component bottleneck or setup failure with the smallest
useful check before rerunning a costly campaign. Change one relevant dimension
at a time, reuse unaffected evidence and distinguish component timings from
whole-journey claims. The [verification and runtime rules](../AGENTS.md#4-use-the-smallest-meaningful-verification)
and the standing **16 Cargo build jobs per build** remain in force.

## Required PNDR provider optimization for relevant testing

Use the provider read-reuse implementation introduced by CEC commit [`9c89aef34c1eeb4cd7424935f3481f694a6da9d6`](https://github.com/echo28303/cec/commit/9c89aef34c1eeb4cd7424935f3481f694a6da9d6), **or a verified equivalent or successor**, for future DPoS, PNDR, NAM, wallet, swap, and recovery tests that exercise this provider. This is a minimum implementation baseline, not an instruction to check out that old commit or change unrelated test paths.

- **Check the selected source before an expensive relevant run.** A quick ancestry check is `git merge-base --is-ancestor 9c89aef34c1eeb4cd7424935f3481f694a6da9d6 HEAD`. Account for cherry-picks, refactors, and later reverts; verify the relevant implementation, not just the commit's presence. The original changes are in `experiments/pndr-mailbox/src/{store,admission,publication}.rs`, with batch regressions in `get_batch_tests.rs`. If absent, carry forward the focused change within the active task's scope and file ownership before running; do not merge unrelated branch work or reset retained state. An exact historical reproduction may retain its old binaries when explicitly required, but must be labeled as such.
- **Check what will actually execute.** Use provider binaries and source-including workers built from that verified source with the task's required profile, features, and locks. Rebuild only affected outputs and create/select matching immutable artifacts through the existing artifact workflow when needed. A current source checkout does not update a frozen provider, an already running process, or a manifest pinned to older bytes. Preserve historical artifacts and runs; do not replace executables in use or silently change an existing run's bindings. Resolve missing source or artifact provenance before the affected run; continue independent authorized work if an exact pin or ownership conflict prevents adoption.
- **Preserve the optimization's trust boundary.** It reuses authenticated object bytes, receipts, and audit metadata within the same locked request/audit; it does not authorize a persistent cache of mutable state or skipped audits. Keep the complete fresh audit, corruption detection, response limits, current authorization, accounting, and WAL/durability checks. The commit requires no new optimization flag; preserve existing feature and admission controls.
- **Keep performance evidence scoped.** Todd reports **83.6% fewer cached read bytes** and **43.4% less elapsed time** in the focused case. These are not whole-network throughput claims or mandatory thresholds for every test. The commit includes the ignored `funded_provider_read_cost` measurement. Use focused correctness/regression coverage under [AGENTS §4](../AGENTS.md#4-use-the-smallest-meaningful-verification); rerun performance measurements only for a relevant change or suspected regression, with matched conditions and no competing heavy work. Do not add the benchmark to every DPoS run.

## Reuse the current wallet and provider paths

- Preserve the later provider improvements: bounded parallel object audits, object/receipt reuse within one fresh locked audit, and bounded publication-certificate batches. Completed-history groups are reusable only when both providers return identical full signed terminal certificates for every item. Discard incomplete groups before scalar reconciliation; retain pending/quarantine handling, response limits and final fresh authority checks. Do not cache mutable authority across requests.
- The current-local GET batch allows up to 64 objects within the owner-approved 64 MiB aggregate payload, still at most 8 MiB each, and at most 67,132,496 framed bytes. Keep catalog-page and publication batch limits separate. Keep scalar limits, fresh complete audits, exact receipts, retirement checks, WAL durability and two-copy protection. Use exact-size direct serialization and move the final response buffer. Budget up to 136 MiB of response buffers per slot; six namespaces with two slots each can require about 1.6 GiB per provider process, in addition to metadata and database caches. Select matching provider/coordinator artifacts explicitly; this optimization does not renew native deadlines or prove whole-journey fit. The matched 64-object check reduced audit reads from 512 to 64 and elapsed time from 123 ms to 79 ms; these are component results, not whole-run predictions.
- Use existing resident-owner execution, exact in-flight status polling, paired snapshots and confirmed public-candidate export where applicable. Avoid reopening a wallet just to report progress or export an already confirmed public candidate. Keep candidate identity/context/digest joins, spent/evidence checks, provider freshness, proof verification and required two-copy protection.
- If an ordinary transfer already has its checkpoint observation but lacks its input export, use the export-only path. Validate the original attempted Confirm and request hash, saved terms, canonical public transaction/context/kind/fee and any prepared candidate. Public nullifiers equal the sorted original input set; preserve the exact singleton payout-input check. Missing or invalid export DATA stops observation without entering readiness, opening a wallet actor or continuing the payment. Authenticated follow-on history and paired intakes remain required.
- S06 observations perform the required current discovery/intake once. Do not repeat NAM's duplicate-discovery exercise at every staking snapshot; retain that check in NAM's own qualification, plus S06's exact input, spent-note, recipient/change and final accounting checks. Never alter an already running observation to remove work.
- Batch history-context reads under fresh checks at both edges, preserving each recovery floor and anti-rewind comparison. A cached query result or a missing row in a stopped store is observation only; neither establishes current financial authority or resolves UNKNOWN. Lost replies continue through the exact original query/lookup path.
- Native current-publication/observation reads can use the remaining explicit parent time under their existing 120-second reply ceilings; ESCAPE retains its 600-second ceiling. Keep that same absolute deadline across admission and I/O, require complete authenticated replies, refuse expiry before dispatch, and preserve UNKNOWN after a possible durable ESCAPE. Other operation budgets are unchanged. Closed release-guard stage timings distinguish current-writer, selected-head, escape and final-head checks without logging payloads. This removes an unnecessary admission floor; it does not skip fresh checks or establish a whole-run speedup.
- Publication PREPARE store replies use one 120-second absolute response deadline across length and body, retaining the existing ten-second write limit and other operation limits. This replaces a ten-second per-read limit observed expiring during a genuine fresh audit. A lexical parent can shorten it; the owner deadline is not transmitted over this IPC protocol, and native publication retains its existing caller bound. Lost replies remain UNKNOWN and reconcile the exact retained statement and signed records; never prepare a replacement, reset a poisoned owner, or skip full audits to obtain a reply.
- A failed S06 resident session can continue its original Move Confirm only through an explicitly selected, one-use supplement bound to the old admission, failed actor/report, retained request and original Prepare/Prove/Submit. Reuse the SDK's lookup-first confirmation continuation and confirmed public-candidate export. Require the new actor to stop healthily with zero proof/network jobs before recording completion; preserve the old failure and deadline. An action result alone does not prove a healthy actor exit. Ordinary incomplete-session refusal remains in place.
- If provider startup fails before that Confirm actor starts, preserve the unused permit and its original deadline. A separately selected controller/provider correction may use it only while that original parent remains live; bind the failed startup and guarded stop, and retain the one-use actor marker. Diagnose startup with a bounded provider-only component check before spending more native blocks. This grants no replacement publication, candidate, proof or financial submission.
- Sealed private S06 publications use the existing DposI5-capacity restart checks at the two admitted `q/send` paths. Keep path classification consistent across loading, pending inventory and successor-writer ordering. Scope routing does not authenticate a record: retain the exact parent/session/request, complete signed ancestry, FENCE, original successor writer and material checks. Uncommitted or undecided publication remains pending.
- The final S06 snapshot reuses its freshly opened restored owner for the full recovery checks before writing either snapshot. Keep authenticated history advance even at the same height: it refreshes selection and reconciles outboxes/locks. Retain all mixed-inventory, commitment, spent, lock and eligibility checks, and join the original recovery-witness schema by exact path/hash at final F. This removes the separate final reopen only; earlier and cold recovery stay unchanged. Measure opening and recovery checks separately; the old combined reopen duration is not the amount saved.
- Price remaining work from matched boundaries. A guarded original-query component measured 19 s actor opening and 17.6 s querying; a separate unchanged completion check measured 22.1 s, including 0.5 s inventory, 17.3 s capacity and 3.9 s reserve/current checks. These are observations, not permanent limits. Preserve the closed test-only capacity/proof timers; outer Prove phase duration is not proof-generation time. Do not optimize a cheap inventory copy to explain unmeasured hours. The one-use diagnostic phase was removed after measurement; retain its private source/artifact evidence.
- Keep component improvements separate from whole-run claims. Retained startup took about 123 seconds after certificate batching and 86 seconds after the larger GET aggregate, including cleanup; these observations do not establish the remaining financial journey's duration. Before a bounded continuation, include startup, reconciliation and remaining recovery/spend/reopen work in the deadline, block, service-horizon and handover budgets. Use explicit supplements for compatible frozen-role changes; never overwrite running executables or silently extend enrolled limits.
- Expiry of the original S06 controller lifetime still refuses ordinary resume. A post-expiry fee component requires new explicit owner authorization and an exactly bound controller supplement, with one 840-second work allowance and 60 seconds reserved for guarded cleanup. Preserve the original deadline and both prior continuation records; consume a new one-use marker before services. Require retained recovery, realization and Close completions so this allowance cannot expand into earlier work. Stop after the original fee and paired intakes, before Redeem. Keep an independent total-budget observer and report any cleanup overrun without interrupting signing-safe cleanup. This capability is not runtime authorization or whole-journey qualification.
- The owner's subsequent approval to continue S06 until complete covers remaining bounded stages. Select each compatible completion supplement explicitly, pin earlier allowances and completed financial/recovery records, preserve the original deadline, and consume its one-use marker before services. Measure the required fee intakes before selecting the financial tail; retain startup, provider-horizon, height, handover and reconciliation headroom. A stage cap or local speedup does not establish full-tail fit. This approval does not change the enrolled 12-second cadence, five-block epochs, 4096 height limit, maturity or service horizon.
- Preload immutable handover assembly before its short dispatch window. A separately pinned S06 helper can retain one genuinely validated genesis for exactly one signed manifest and its matching completion; use the existing codecs, descriptor-selected bounds and signatures. Keep live signer checks and fresh post-hook authorization. Do not cache readiness or skip provider audits. Measure the critical path before tightening scheduling: an earlier boundary alone can exhaust the cut allowance when initialization finishes too late.
- A successful native admission followed by collector `NOT_READY` remains an uncertain original transaction. Reconcile it through the original query and retained continuation; preserve candidate bytes, locks and all consumed cuts. Any additional bounded continuation must explicitly bind the failed attempt and earlier allowances instead of resetting their deadlines or markers. A failed public export after confirmation remains observation-only work.


## Privacy Coin ChatGPT project instruction

The following concise text is suitable for the project's custom instructions.
Updating this repository does not update ChatGPT project settings.

> For Privacy Coin engineering, use 12-second blocks and five-block epochs by
> default for new compatible isolated local-chain tests. Select a profile that
> authenticates both values; a block-interval flag alone is insufficient. Preserve
> historical signed-run bindings, purpose-required incompatible profiles and
> deliberate specialized faster fixtures. Do not automatically change production
> or global epoch constants. Reuse all verified relevant provider/wallet/build
> optimizations and check the actual binary/artifact provenance before costly
> runs, including provider read reuse from 9c89aef or a verified successor with
> full fresh audits and correctness safeguards. Persist verified improvements in
> maintained code, configuration and docs. Diagnose measured bottlenecks with
> focused checks before repeating costly campaigns; keep deleting unnecessary
> work and simplifying what remains. Default each Rust build to 16 Cargo jobs,
> reducing only for a concrete resource constraint. Follow the matching source
> checkout's AGENTS.md and docs/test-efficiency.md for operational constraints;
> retained S06 allowances do not authorize unrelated work.

## Protected owner fixture (W04/W05 S01B)

S11 independent integration uses an external normal-library construction example
and focused nonphysical checks; see [GUI-HANDOFF](wallet-keys/GUI-HANDOFF.md).
It starts no services/chain and does not run the S10 journey, receipt audit or
saved-boundary continuations. Physical Linux lifecycle, Windows/macOS and the
remaining S10 native qualification are deferred by the owner.

The S10 procedures below are historical selections, not currently eligible
commands or renewed authority. `scripts/wallet-w04-w05-s10.py` selected a minimum
two-block signed history authenticating 12000 ms and five-block epochs. Its
intended path included Restore, Start, quote and cold reopen without a new payment
or validator campaign. Actual completion stopped after Restore/FENCE and Start;
quote/healthy close/financial cold reopen are NOT_RUN. Preserve S09 R1/R2 and S08 R5.

Before the physical run, compile the changed wallet and source-including worker
roles with 16 jobs, publish immutable artifacts with their consumed source,
lock/features and native library provenance, then run the launcher's `--check-only`
against the exact manifest/public credential descriptor/HID node. Run `--ready`
only in the operator's concrete trusted terminal after displaying numbered
PIN/touch purposes. This reuses an existing credential; it does not register,
delete or reset a key. The source-denied child receives only named encrypted
recovery files, independent expectations, destination state, exact services
(including both receiver configs), selected HID/terminal and a bounded inherited
lifecycle pipe. No raw companion identity or CEC password file is admitted.

The fresh launcher accepts an absent S10 root and a finite original deadline,
retaining private evidence on failure. Its exact `--resume-saved-fullwallet`
continuation is limited to the stopped pre-companion checkpoint: the original nine
saved recovery files, source custody, service identities, 16 noncaller roles and
original deadline remain fixed. It reopens existing custody and saved FullWallet;
it does not recreate, reenroll or recapture. Appended continuation records preserve
the original FAIL. Existing companion, destination or FENCE state refuses this
selector. An uncertain attempt is not permission to repeat it or extend its deadline.
Diagnose the actual failed component and preserve its candidate/FENCE before any
further specifically justified continuation. A single `--retry-empty-pin` restart
accepts only the recorded local empty-input refusal before factor submission, with
all checkpoint/custody bytes unchanged. `--resume-complete-set` instead requires
all 18 saved-set/service checkpoint files, the exact recorded pre-custody failure,
and an empty destination. It skips source exports and proceeds through the original
source-denied destination and cold reopen. Both append separate records and retain
the original deadline and worker pins. A host-only NativeCatalog correction retains
the verifier's original source snapshot separately: that executable's finite entry
modes do not reach the changed GUI custody API; it is not relabeled as rebuilt.
`--resume-pre-fence` is limited to the exact marker-only destination left by the
first custody-preparation refusal. It authenticates all 34 retained files, preserves
the original OwnerCustody operation and allocation, and neither reexports nor
replays Catalog recovery. Its original deadline is not renewable. The corrected
native owner handoff adopts only the authenticated CURRENT produced by its own
payload update while the original session remains live; concurrent revocation wins.

The S10 retained attempt subsequently completed Restore/FENCE and explicit Start,
but its original VerifyContact did not yield the required contact before it was
stopped. Quote, healthy close and financial cold reopen are unqualified. The
original allowance is expired. Preserve that request/receipt and the completed
owner instead of relaunching the financial journey. VerifyContact is synchronous:
its native host now requires an observed matching contact and immediately retains
an unresolved outcome instead of silently polling until the deadline.

The ignored `wallet_w04_w05_s10_native::journey::inspect_original_verify_contact_receipt`
selector supports a separate read-only stopped-state audit. Its preflight hashes
all destination files and validates saved shapes before any PIN; read-only public
page objects keep their legitimate permissions. The audit uses one fresh hidden
PIN/touch with its own local 120-second factor bound and a native lifecycle pipe,
authenticates only the original encrypted request/receipt, emits closed status
fields, and requires unchanged destination bytes. It starts no owner/provider,
dispatches no request, and grants no extension of the expired financial allowance.
Each private terminal attempt must use distinct captures so restarting a stopped
window cannot overwrite evidence or fail on an existing log filename.

Native screen-lock or sleep evidence is separate from injected event-policy tests
and must not disrupt an unrelated workstation session without a ready operator
procedure.

S09 has its own bounded `scripts/wallet-w04-w05-s09.py` selection and fresh
authorization. Its minimum financial recovery fixture reuses the genuine
two-block signed-history construction with authenticated 12000 ms blocks and
five-block epochs, plus real provider stores. It requires no validator campaign
or new payment to establish recovered-owner startup/reopen and a quote. Keep
Catalog writability and financial recovery results separate. Original S01B/S08
paths, deadlines, failed attempts and signed-worker pins remain unchanged.
For source-denied recovery, pass the exact bounded independent original factors
through the S09 tagged native rebind carrier; sharing source `/dev/shm` would
invalidate isolation. Every recovery process has its own empty filesystem and
only allowlisted saved package/companion, destination, immutable helpers,
provider interfaces and authenticated public history.

Catalog's new dependency on existing core authority types changes only its
workspace lock dependency list, including its existing Ed25519 test dependency.
That still changes NAM's lock-bound proof identity: build fresh S09 Rust roles
against the new lock and preserve every historical role/profile binding. The
retained Go observer is reusable only with its authenticated supported
descriptor schema and cadence profile; current source bytes alone do not attest
an older executable.

The bounded `scripts/wallet-w04-w05-s01b.py` controller runs one selected owner,
two real protection domains and the minimum two-block signed history in an
empty filesystem. It admits the exact new S01B permit, not an old S06 runtime.
The profile authenticates both 12000 ms and five-block epochs. Validators and
payments are not launched by this fixture. Use the explicit immutable 17-role
selection with actual source-including worker provenance; the helper must match
its compiled known-subset lock, even when current Go source differs.

The controller takes `--roles /absolute/roles.json --seconds 3600`. After a
corrected component failure, optional `--storage /absolute/cec/.local/s01b-build/NEW`
selects absent private backing storage; the logical namespace remains fixed.
It never resets an old financial destination. Preserve failed state and
diagnose the affected worker/component before another full genesis run.
A new fresh representative case is not an exact retry of the failed account.
Only whitelisted public genesis/profile/history inputs are copied out; private
services, workers and top-level captures stay in verified tmpfs or encrypted
records. Keep original parent/service deadlines and safe namespace teardown.

The controller retains a failed attempt's private runtime in an exclusive
mode0700 `/dev/shm/cec-s01b-runtime-*` allocation. This preserves actual service
keys/stores for stopped diagnosis; only encrypted account paths and admitted
public files enter ordinary storage. Successful teardown removes only its
verified owned runtime unless `--retain-runtime` deliberately retains that
owner-only tmpfs allocation after process cleanup. A retained protection intent must use its original
service arrangement, never newly generated replacement services.

The explicit `--resume-pre-enrollment --storage EXISTING` route is narrower:
it authenticates the original permit, unchanged worker pins, saved public
genesis/history, vault, Catalog receipt and exact request. It requires the
Initialized financial phase and selected operational keys, with no backend or
dependent enrollment/service records. It reconciles that same Original rather
than creating keys or a genesis. Any later phase refuses this loader.

The separate `--resume-enrolled-before-protection` mode requires the exact
enrolled records/backend, original diagnostics and no later protection or saved
selection. It opens the actual supplied-key Local state, rejects publication
markers and completes the existing private audits under writer ownership. It
preserves legitimate enrollment head/generation changes and never calls initial
creation again. The protection caller must supply the authenticated original
self route, even when no other recipient is selected.

Executable/library/workspace mounts use explicit FD APIs. A parent `/proc/.../fd`
path is not a substitute across user/PID namespaces. Rebuild affected helpers
and source-including workers after a relevant change; reuse unchanged immutable
roles and the compatible target. Worktree builds that need bindgen use the
installed absolute `CLANG_PATH` and `LIBCLANG_PATH`, rather than altering shared
configuration. All Rust builds retain `CARGO_BUILD_JOBS=16` and `-j 16`.
The outer private procfs must permit nested bubblewrap UID/GID-map writes;
remounting it read-only causes a genuine nested-worker refusal. The finite
`--worker-probe` checks this boundary with real crypto and no host account
mounts before another integration. Child source-denial mounts remain separate.

Use an optimized caller/verifier for the genuine NAM lifecycle. Repeated debug
profile/genesis preparation took roughly 130–170 seconds before owner work;
this is startup evidence, not proof-generation timing. `--release` reuses the
compatible target and keeps the same authenticated public material and protocol
bounds. The verifier tmpfs ceiling is 20 GiB: the unchanged initial maintenance
reserve is 17,933,074,432 bytes, and one ordinary reservation's completion
allowance raises the requirement to 20,973,223,936 bytes. The former 18 GiB limit
rejected that otherwise valid candidate; a stopped comparison of the exact
archive through the original verifier confirmed acceptance at 20 GiB. Actual
archive input stays bounded at 64 MiB and tmpfs allocates only written pages.
Check host memory headroom before launch and keep the reserve checks intact;
larger obligations still refuse if they exceed the finite workspace.
Do not repeat the unchanged KDF benchmark for owner/record integration.

S01B restore invocations select a 900-second watchdog beneath the unchanged
3300-second fixture and 3600-second controller limits. Publication op3 retains
its full 600-second handler/reply allowance. A 600-second caller invocation
cannot admit that request after setup has consumed any time; the observed
588.44-second remainder refused before dispatch. Preserve the staged original
publication and FENCE on continuation; do not shorten the handler budget.

Completed imports reopen and fully audit their retained guarded DATA; only an
actually interrupted encrypted import journal uses child resume-import. Preserve
both distinctions through owner/FENCE continuation. The actual fresh account
and exact stopped continuations may be selected with the narrow named flags;
none permits replacing its immutable original worker pins. A worker admission
fix requires a fresh account with corrected pins. Keep the failed original
FENCE/candidate guarded, as in the retained S01B attempt04.

Protected catalog discovery uses private tmpfs beneath the authenticated S01B
endpoint so the pinned provider's original/output namespace check remains intact.
A reconstructed account uses the existing default for owner-local Pause policy;
that non-rooted encrypted sidecar is not in the native recovery archive. Verify
source Pause across its normal password reopen separately from recovered policy.

### S02 session and ordinary-reservation fixture

`scripts/wallet-w04-w05-s02.py --roles /absolute/s02-roles.json --storage
/absolute/cec/.local/s02-build/NEW --seconds 3600` selects one fresh native case.
The storage directory must be absent. Its distinct S02 permit authenticates
12000 ms blocks and five-block epochs; the fixed S01B logical sandbox namespace
is only an ABI, backed by new private state and new identities. Never repin or
reset an earlier S01B/S02 attempt. The controller preserves encrypted backing
and private service runtime after teardown, including successful runs.

The case obtains a real quote, admits the exact retained Confirm and reaches
actual durable input reservation before a test-only scheduling latch stops
proof dispatch. It locks/joins, reopens and queries the original, checking that
intent, input locks, request and receipt remain unchanged. This demonstrates
session admission and reservation preservation, not a proof or payment campaign.
The same selected owner covers scoped view/recovery export and encrypted
Observer-corruption refusal, plus the real selected public-repair wrapper, before
actor startup. The separate `--case recovered-start` case uses its own fresh
storage and exercises actual restore/FENCE, current authentication, reconstructed
policy display and explicit Start. Run it for changes to that boundary; it is
not a prerequisite for unrelated ordinary-payment edits.

Use optimized wallet-test and verifier roles with explicit per-role source
provenance. Rebuild changed roles only; unchanged provider/private/history/Go
helpers retain their original immutable build identities after checking their
actual consumed source and locks. The provider audit-reuse baseline and all
fresh audits, authority, response limits and WAL requirements above still apply.
Keep the 3300-second inner and 3600-second outer budgets; diagnose the first
failed stage before any new attempt. A missed completion report after real
reservation calls for reconciliation of that original, not another Confirm.

### S08 live shared-account fixture

The S08 runner admits a fresh signed DposS06Local chain with 12000 ms
checkpoints and five-block epochs. It uses the native payment endpoint and
independent signed-history endpoint from the S08 permit. The S01B/S02
retained-history services remain setup and recovery fixtures.

Select the current immutable wallet caller, source-including coordinator and
provider, and matching archive, contact, history, engine and proof artifacts
through the S08 launcher. Its preflight checks the current source closure,
S08 purpose, roles and pinned Cargo.lock. Reserve cleanup time before setup.
The host coordinator and its daemon children have an independently recorded
executable identity. Retained continuations preserve every original signed request-worker
pin when only that host implementation needs correction. Verify
the actual daemon source closure and the original request-worker closure
separately. The finite original clock, grants and execution deadline still
bound the continuation.

S08 Sync retains its existing queued discovery. The completed discovery turn
fetches and verifies live signed history before importing notes. This keeps
a request admitted during busy work on the same reconciliation path. A
retained candidate with observed native inclusion first takes this history
path under its original command and proof.

The focused journey uses one payment before transfer and one after restore.
Return readiness uses a fresh quote. Preserve original proof, candidate,
request and provider-decision records through any interrupted continuation.

Consensus startup readiness does not establish native financial readiness.
The S08 runner uses the existing signed validator handover controller at
each epoch. It retains the exact transition before sealing, assembles the
original operators' reports, installs the manifest on every target, and
releases only the verified completion. Keep that controller active through
payment submission. A retained payment continuation queries its original
command first and uses its existing outbox through ordinary Continue. It
preserves the original proof, reservation, clock and runtime deadline.

S08 fresh-history checks measured roughly 330 ms both before and after an
actor read. Contact-policy and received-witness observations therefore use
the existing finite observational reply allowance. Their old 800 ms actor
allowance returned UNKNOWN while valid reads continued. Payment mutation,
framing, queue capacities and the original native/service deadlines retain
their existing bounds.

The source-denied destination uses a separate PID namespace. Linux can report
its selected coordinator's peer PID as zero. Owner-local PNDR admission uses
the kernel-mapped owner UID, private parent/socket permissions and pinned
inodes across connect. Signed provider evidence and current writer checks
remain the protocol-authority boundary.
