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

The [B04 retained half-Move stop](dpos-b04-owner-recovery.md) demonstrates why
financial fixture planning must include the owning prospective completion debt,
including retained branches and possible carry Merges, before selecting proofs.
Three originals plus fourteen future facts exceed its unchanged sixteen-fact
local envelope. Removing duplicate padding, advancing headers or completing a
prepaid fact does not release that lifetime shortfall. Preserve the original
proof and locks; a capacity refusal does not authorize a replacement operation.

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


- For Swap Claim recovery permits, validate the complete retained DATA on one immutable selected reader per check, using the existing selected-send audit scope. Authenticate the live selection/generation/context/wallet and current writer at both edges, recheck expiry after the traversal, and retain original/child/mode/unsigned/partial-frame checks. Never retain that reader or mutable authority across requests. Administrative recovery and separate service preflights remain independent. The effective reissued getter also reuses its child reader's original validation rather than performing the same original subtree twice; no elapsed saving is claimed without measurement. The common effective-record getter now owns that selected DATA scope, including reads used by post-consumption verification and monitor deadlines. Metadata presence derives from the same complete result, removing its separate reader adapter and repeated predecessor traversal. The full read-only monitor selector likewise shares one selected DATA reader across original/successor/completion/recovery projections; both scheduler deadline checks still perform their own fresh observation and retain their distinct failure and permit-consumption behavior. Standalone recovery projection, complete swap-owner audit and recovery-binding traversals also use finite selected scopes, retaining all orphan/dispatch/unsigned/partial-frame checks and deriving binding source_head from the captured selection. Keep scopes separate across history refresh, witness reconstruction and service admission. Existing stage timers identify projection, reconciliation, reservation, service and response work; remaining scalar response reads are not a demonstrated whole-workflow speedup. Historical/component fallbacks and previously readable expired, Proved, paused or revoked DATA retain their existing semantics; no permit is created.
- The S08 Core executor retains bounded private stderr as chunks arrive, before the terminal response. Use those stage lines to diagnose a stalled preparation without attaching to an owned process merely to locate its phase. A partial log, Accepted Continue or absent outbox cannot establish zero worker jobs; preserve UNKNOWN until actual terminal or financial evidence resolves it. The separately authorized Unit4 continuation binds the latest consumed Unit3 grant and missing terminal evidence, and performs fresh writer-locked reconciliation inside its own single 7,200-second allowance before considering its one fixed new child. Earlier clocks and consumed rows remain retained; no new allowance follows automatically. A fixed append-only software correction after a normally stopped metadata-only failure may retry the still-unused Unit4 capability under the same original clock; bind the actual failed request/reply/actor and stopped inventory, and refuse any already-consumed Unit4 row.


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

### W06–W10 S06 original payment selection

`scripts/wallet-w06-w10-s06.py` selects only the fresh `.local/w6s1` fixture in
the W06–W10 checkout, with its own exact purpose/permit and one original payment.
It reuses the S05B fixture builders, never S05B custody or its allowance. The
distinct route authenticates 12000-ms blocks and five-block epochs. The existing
test signer and production native replay advance genuine funded history from
height 2 through the one real payment at 3 and signed successor at 4. This is
signed local test history, not a live consensus or chain-restart qualification.

One prospective parent allowance covers 7200 seconds of setup, recovery, held
reservation/reply loss, source-denied observation, explicit reviewed proof,
protection/submission, finality/intake and cold terminal recognition, followed by
600 seconds reserved for cleanup. Original protocol/service restrictions remain
independent. A failed stage retains the original clock, command, keys, candidate
and diagnostics; there is no automatic renewal or second fresh fixture. The
controller checks 3000 seconds of remaining monetary tail before Continue and
600 seconds before final cold observation.

The 17 frozen roles include a normal-library external consumer and omit S05B's
unused read-only history executable. Only the unit fixture needs local-fault-tests;
the external consumer uses the normal candidate features. Record actual source
closures and root/private/mailbox locks, reuse compatible Go helpers honestly,
and rebuild changed Rust/source-including roles with one 16-job build owner.
The real initial reply-loss hook waits for the original durable reservation and
preserves its encrypted attempted-UNKNOWN receipt. Automatic review must report
zero proof/network work. The chain signer remains live across separate wallet
processes; recovered children cannot access source private custody or credentials.
Proof, authenticated inclusion, private delivery, exact fees, resolved original
locks and healthy close are separate acceptance facts, not implied by an ACK.

The first S06 attempt stopped after 15.30 seconds during protected source
enrollment: the exact S06 authority path was missing from the protected-worker
allowlist. That omission is corrected with an exact-path regression. The stopped
fixture retains signed height 2 and encrypted source setup, but its ephemeral
signer has exited and no supported private signing history remains for height 3.
Do not reset `.local/w6s1`, regenerate signing identities, or relaunch it as fresh.
The reviewed monetary continuation and cold terminal acceptance are **BLOCKED**;
the source correction alone does not qualify them. A later fresh campaign needs
separate owner authority. The original deadline and failed diagnostics remain.

### W06–W10 S05B selection

The separate `scripts/wallet-w06-w10-s05b.py` selects only the fresh
`cec_subagents/w06-w10/cec/.local/w5b1` Linux/password/Derived recovery fixture.
It authenticates `DposS06Local` 12000-ms blocks and five-block epochs with a
genuine minimal signed funded history. The historical S09 controller and retained
roots remain unchanged. The new selector requires its exact 17 immutable roles,
current root/private/mailbox locks and actual transitive consumed-source closure,
including source-included coordinator/archive checks. Use the canonical compatible
targets and installed Clang paths with one 16-job build owner.

Before services, retain the finite parent budget, cleanup reserve, role/proof/
source pins, exact receiving configurations and stage forecast in private metadata.
The normal route stages a saved current v3 body, admits current Catalog recovery,
restores one covered original Derived account, checks owning inventory and fresh
policy Start, obtains a nonzero quote and closes healthily. A controlled durable
Catalog reply loss reconciles its original request. Fresh source-denied cold open
uses destination custody/credential and current services without package credentials;
the original FENCE remains unchanged. No monetary settlement or continuation is
selected. A final held pre-dispatch original reservation checks actual native and
backend startup refusal without proving or sending it; retain that guarded state.

Per-stage elapsed lines are cumulative campaign times; use differences for stage
durations. They do not measure proof generation. Corrected work retains its original
clock, identities, service horizons and attempt limits; expiry grants no new run.
Missing terminal actor output is UNKNOWN. Results and any blocked tail belong in
the single retained S05B report, not an inferred extension of S09 qualification.

The retained campaign's `--resume-capture` supplement is restricted to its exact
stopped pre-export source checkpoint. It reuses original custody, factors, Catalog,
service plans, signed history, 16 noncaller pins and deadline, appends diagnostics,
and requires the priced remaining tail before restarting original services. Its
correction removes a Derived-only capture's accidental import-custody dependency:
capture and plan resume select the existing original owner key when import custody
is absent, preserving the existing import key whenever that custody exists.
It cannot recreate funding, reenroll, reset a destination or repeat a consumed run.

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

### CEC-SWAPS S08 selected fixture

S08 selects `SwapsS08Local`, with four validators, authenticated 12,000 ms blocks
and five-block epochs, only at
`/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS/S08/r2`.
The chosen replacement `r2` is the sole maintained S08 fixture root. The prior
`r1` preparation failed before native services or funding because its generated
Rust identity used the S07 domain while the Go guard correctly required S08.
Retain its signed genesis, keys, failure records and never-reinitialize marker
exactly as created; do not rebind, reset or copy that state into `r2`. The new
fixture needs new identities and isolated native/Core state under its unchanged
finite policy. No fallback or retry ladder is admitted.

Its replacement destination is `restored/bob`. Its profile identity is
`e6df6597b8fd4d34868f0cb7f3ea49d1a657bf1d8c052f9d3b80e3531c10b1fc`.
S07 and earlier roots, private histories, allowances and build pins remain separate.

Use the S08 plan/binding through `scripts/cec-lab`; it checks the exact fresh root,
clock, committee, selected worker files and guard/observer pins before writer
initialization. `__initialize_swaps_s08_writers <root>/native` binds only pristine
original validator identities after canonical genesis and permit generation; it
refuses existing writer databases. Reopen an initialized run through ordinary lab
loading or the S08 wallet runtime; do not rerun writer initialization or regenerate
genesis. The S08 observer record reuses the unchanged reviewed fixed-four Go
observer executable; the S08 guard has its own reviewed source/binary candidate.

S08 reuses the existing original-kit recovery/FENCE engine. Before device loss,
kit checks read `saved-recovery`; after the authenticated loss marker, restoration
reads only the inactive-import staging kit/card in `s08-import/native`, with check
workspaces in `recovery-checks`. The selected package adapter checks recovered
state while held and again after normal disk reopen. These path selectors supply
data routing; they do not grant native signing or external-key authority.

The S08 controller queries the pinned generator afresh with two Rayon workers
under the existing 30-second limit, then passes that checked identity through the
unchanged active-profile validation. The measured query took 19.700 seconds;
one worker exhausted the same limit doing CPU work. Retain the held executable
descriptor, before/after identity checks and exact cache binding; a historical
query result is not a fresh profile check.

Core and the restored owner share a private user/PID namespace so the unchanged
Core executable/configuration/RPC verifier can inspect its declared service.
Original Bob/Carol state and host process-root aliases remain hidden. The
declared host coordinator is outside that PID namespace: only the exact S08
`r2/q/c.sock` endpoint admits kernel peer PID zero, with matching UID and all
pinned-parent/socket and authenticated native-authority checks retained.

The two resident idle ticks measured 30.279 and 24.073 seconds. At the retained
Core height, each made 913 CLI calls; unchanged tick two appended zero journal
bytes. The adapter still scans from its anchor separately for public preimages
and canonical attempts. Its two-second due interval is not a latency result or
an incremental-scan claim. Revisit shared checked reads when larger history or
production monitoring becomes an active requirement.

Refresh the owned regtest Core service with its existing real-block helper
immediately before the restored monitor tick. Recovery and startup can outlast
the selected tip-age bound, and Core can briefly report initial block download
after restart. Preserve the original freshness policy and wall clock. A first
Deferred or Unknown reply must end the fixture through normal owner stop/report
instead of waiting on status indefinitely. Retain its receipt and reconcile the
original command before another tick; no financial uncertainty is released.

The separately owner-authorized **S08-C1** continuation uses the same activated
`r2/restored/bob` and original Claim. Finish offline code, affected builds, focused
checks, review and artifact selection before `resume-c1` consumes its distinct
7,200-second allowance. Its action deadline is at most start plus 6,600 seconds,
with 600 reserved for cleanup; record boot, monotonic and Unix clocks before the
first retained service restart. Bind the final 72-process stopped audit, not an
older consumed 56/64-process correction. The selected supplement must reach the
controller, elapsed observer, phases, native-ready handshake, Core executor and
successor monitor grant. A controller timer alone cannot replace an old service
parent. Keep frozen unaffected roles and the old parent/enrollment unchanged.

Reconcile actual current recovered authority, original workflow/outbox, C/N and
original fee note before issuance; reprice the complete Claim/onward/replay tail
after startup and audits. Fresh committed native history and real Core blocks
must satisfy the unchanged 300-second freshness checks. Preserve original
64-tick usage, monitor/native height limits 4095/4096, service horizons and signed
trade clocks. An explicit corrected retry uses the same remaining grant after
normal owner stop and original-operation reconciliation, never a renewed clock,
fresh root, repeated funding or repeated recovery campaign.

The recovered publication epoch includes its enrolled primary verifier identity.
C1 keeps that primary and selects a required current supplemental auditor through
the existing dual-audit path; both inspect identical archive/context bytes and
must agree. An execution correction retains the initial failed selection and
same C1 clock. Its stopped-state hash is evidence of the original epoch file;
ongoing checks pin immutable epoch fields while native anti-rollback checks own
normal publication-floor advancement.

An automatic admission can stop before its first proof. Reconcile the exact
retained workflow/request and durable dispatch bit before an explicitly selected
preproof Continue; absence from native history alone is insufficient. Keep
ordinary Continue, protected-outbox and ESCAPE guards. The selected proof and
release deadline comes from the successor action bounds while the immutable
original policy retains its expired deadline. Also check the authenticated signed
first-reveal deadline independently. A refused headroom gate ends through normal
stop and preserves the request, original inputs and reservations.

Capture label allocation treats plain `{label}.json` records as occupied alongside actor config, before/after and terminal reports. A repeated query appends a new attempt filename; immutable save must never overwrite the earlier authenticated query.

An explicitly owner-approved S08 time-only completion allowance can use the still-unused Unit4 financial slot. Preserve every earlier clock and failed capture; bind the new start to the latest stopped reconciliation after offline checks and review. Route one current deadline consistently through controller/Core/native-ready and wallet effects. A time-only allowance creates no financial child and never makes a consumed Unit4 permit reusable.

A normally stopped S08 signed outbox can use a fixed postproof execution selection under the same current clock. Reconcile the actual candidate, original locks/C/N/fee and consumed Unit4 record first; require absent initial protection before ordinary exact Continue enters retained protection. This path creates no proof permit or financial child and must report zero additional proof jobs. A 900-second unchanged operation projection is diagnostic evidence, not proof that synchronous preparation has stopped progressing. Inspect the existing streaming stages; preserve the absolute action/cleanup deadlines and diagnose an actually unchanged stage after 15 minutes.

If that stopped path no longer fits, continuing owner authority requires a distinct prospective retained-candidate time selection and start after offline checks, review and stopped inventory. Preserve the 2,500-second financial tail plus measured startup/query/actor work. Freshly validate the signed outbox before installing its one fixed candidate-completion row; never reconstruct the proof or reuse the consumed Unit4 permit. Validate that row in one finite selected DATA scope with both live edges, while current policy/service/clock/C/N/lock checks remain at installation and effects. Expired, paused or settled DATA must stay readable for audit and snapshots without authorizing an effect.

Ordinary Continue can outlive its 180-second IPC reply wait while the handler continues. Preserve its exact empty UNKNOWN/QUERY_COMMAND response, query the original command, then observe without repeating Continue; never label the lost reply Accepted. A fixed SDK-only execution correction after a normal zero-job stop retains the same clock and installed grant. Its pre-start forecast includes 350 seconds for services, 900 for the measured 705-second query/actor path plus margin, and the unchanged 2,500-second financial tail. Keep the actual final 2,500-second check immediately before Continue.

An already protected S08 Claim requires a separate exact-original release selection. Check stopped signed history through the latest available successor, then reconcile the original outbox and durable protection under the current restored writer. An authenticated successor time row binds the earlier retained candidate row without rewriting it. The selected runtime consumes a one-use pin for that same Claim before it can refresh protection and release. Preserve the original proof, frames, fee input and transport UNKNOWN. Ordinary protected Continue still refuses.

Budget the protected continuation from the observed release stages and the existing exact-payout tail. The original protected selection reserved 350 seconds for service startup, 3,400 seconds for reconciliation through final evidence, and 600 seconds for cleanup. The later fixed release correction reserves 700 seconds for startup and 5,300 seconds before reconciliation. After the measured query and actor opening have completed, require 4,200 seconds before Continue. Those stage-specific estimates retain the unopened payout tail and margin without crediting projected optimization savings. Check the remaining allowance at each boundary. Guarded submission needs the full I/O allowance after final write authorization even when both protection and NativeReady have completed. Keep that time inside the selected absolute deadline.

At NativeReady, a read-only fee status call can return `BUSY` during a commit. Treat the exact response as a missing sample inside the existing poll deadline. Read all four current statuses before accepting readiness. Any observed authority change still invalidates the selected window. Reuse the bounded same-window samples around the handover, and execute each seal, upload, install and release once. A normally stopped protected S08 attempt that refused before the final write guard can use one fixed, separately authorized readiness correction after stopped signed replay. The correction links the original protected time row and used pin and keeps the exact candidate.

Keep history catch-up before selecting the fresh handover window. Manifest and completion assembly validate genesis, signed reports and acknowledgements directly. The outer readiness export cost about 24.4 seconds. Removing it exposed a second export inherited from `swaps-s04.py::fee_assemble`, which still waited 16.67 seconds after manifest assembly. That handover took 32.904 seconds before the 38.987-second final authorization and again crossed the epoch boundary. The maintained regression now exercises the actual inherited handover, assembly and upload methods. Both post-window history calls are removed, with membership, reference, BUSY, current-authority and deadline checks preserved. The resulting approximately 55-second window-to-write interval remains a projection until native completion.

The original 450-second ABCI preopen cap proved insufficient at H2987. Node startup replays all authenticated guard batches before binding ABCI. The fixed startup execution correction permits 600 seconds for that replay and reserves 850 seconds for startup, retaining the 5,300-second phase and 600-second cleanup forecasts. It selects a separate prospective clock only after the failed attempt stopped and all signed tips matched the retained replay. The release query, time row and one-use pin must still be absent. Reuse that unused release slot with the explicit execution selection and preserve the original clock, failure and signing records.

After a consumed release attempt, the fixed handover successor links the actual release-row digest and retains its used pin. Its next prospective allowance reserves 1,150 seconds for startup, including an 850-second preopen cap at the larger retained height. The 5,300-second phase and 4,200-second post-query estimates use the measured first-successful-write path. They exclude only 369.716 seconds of timed failed prequeue rechecks from the previous three-refusal run, with no projected history-removal savings credited. These estimates include the unopened payout tail. The runtime checks remaining headroom at each stage. Further contention retries consume the same absolute allowance.

A normally stopped Handover attempt that installed its time row but refused before ordinary Continue may use one fixed UNUSED Handover time amendment under continuing owner authority. Preserve the base row, original clock/query/pin and every failed capture. The amendment embeds and checks the actual predecessor and changes only completion time; the original `swap-s08-protected-claim-handover.used` remains the sole consumption marker. Install and consume refuse an existing marker. The old query supplies candidate identity evidence, while current stage, history, policy, service and authority checks remain at installation and effect boundaries. The proposed amendment requires a separate explicit approval of one 9,000-second allowance, recorded independently of the unchanged financial authorization quotes, followed by offline checks, review and current stopped inventory. Its 8,400-second action clock and 600-second cleanup reserve apply only to this fixed unused-time amendment; every historical clock retains its original 7,200/6,600-second bounds. The code and a proposed clock alone do not authorize the Claim.

The unused-time amendment reserves 1,300 seconds for all startup work. Authenticated journal reopen grew from 367 seconds at H2671 to 526.9 at H2987 and 811.66 at H3347; the stopped tip is H3490. Treat that growth as forecast uncertainty with zero performance credit. The amendment derives its preopen deadline from the current action cutoff less the full 6,300-second phase and 300 seconds for post-node startup, with a 1,800-second maximum wait. Adoption must finish before action cutoff minus 6,300 seconds. Historical paths keep their fixed caps. Its 6,300-second prephase estimate includes the latest measured 1,386.871-second query and 193.435-second actor opening plus the 3,750.687-second first-success residual and unopened payout tail, 300 seconds for recovered dual audits, 120 for history, 300 for signed replay and 123.84 contingency. The 4,700-second late gate reserves that remaining path once query and opening have completed. The 7,600-second startup-plus-phase forecast fits the proposed 8,400-second action budget. Until the separate approval is actually recorded, preparation refuses. A fresh inner typed completion grant is minted after current checks for at most 6,600 seconds and must fit inside the selected outer clock; the original proof, financial slot and sole consumption marker remain unchanged. These first-success estimates have thin margins and can be exceeded. The forecast credits zero DATA-optimization or projected handover savings. Every gate remains subordinate to the selected action cutoff, with 8,400 seconds for this amendment, and a separate 600-second cleanup reserve; an overrun ends through normal stop.

The finite reconciliation DATA observation replaces repeated scalar and ancestor reads with one selected read and a final identical-head check. Current policy, service, clock, lock and native-history checks remain outside that immutable DATA scope.

A frozen node opens ABCI before it waits up to 90 seconds for its own engine. During skewed cold reopening, waiting for every node before starting any engine let an early node exit while the last node was still reopening. The fixed amendment startup starts the preserved clock before the first engine and launches each original engine as soon as its own node opens ABCI, using the frozen signing preflight and owned spawn. The ordinary launcher then adopts the exact four node and engine identities, independent of readiness order. Normal cleanup owns every process started during the preopen. Preserve an unobserved descendant exit as `NOT_RUNNING_EXIT_UNOBSERVED`; current PID absence and closed sockets/listeners remain mandatory, while the original 152-record baseline still requires its recorded PIDFD observations.

If that original startup stopped before any engine, provider, Core or Claim phase, one fixed startup execution packet may select a distinct prospective 9,000-second clock under recorded continuing approval. Preserve the first amendment selection, clock and decision, compare the stopped signed tips, and require the same absent query/time-pin/amendment row and original unused consumption marker. The new decision preserves the earlier approval quote and question exactly and records continuing authority without inventing another independent reply. Current native getters still own the unused-row check before installation. No financial or proof slot changes.

Collect one protection snapshot in a selected immutable DATA read. Validate its outbox once, reuse the checked outputs for the frame checks, and check current selection at both edges. The snapshot still binds the same request, intent, candidate, frames, native selection and generation. The proof scheduler can skip network-only retained/protection phases when no proof is queued. The actual network preparation, handoff, result, ESCAPE and socket-write boundaries retain their current checks.

The retained native writer reconstructs its authenticated journal before opening ABCI. At H2671 all four nodes reached the managed 300-second wait without opening their sockets. If that exact startup stops before engines, providers or the Claim actor, check the stopped process census and signed tip. A fixed controller correction can pre-open the original four tracked nodes under a 450-second cap and the existing action deadline, then let the frozen launcher adopt those same process identities for ordinary engine startup. Budget 700 seconds for startup, retain the 3,400-second tail forecast, and consume the correction once. Keep all original signer, profile and journal checks.

Before another retained S08 continuation, inventory the actual financial-handover
count and remaining signed height from stopped evidence before an expensive
restart. The 2026-11-11 stopped cut is H3825/signed H3826, with eight completed
seal/release transitions on every validator: references
1→82→2307→2952→2967→2982→3312→3327→3342. The enrolled legacy capacity permits
eight transitions; its ninth seal returned MALFORMED before any HTTP write guard.
Existing prepaid/carried paths still require current financial readiness and
cannot bypass that limit.

Only 269 blocks remain below monitor height 4095, which cannot accommodate the
maintained 6300-second full/4700-second late forecasts at 12-second blocks. Time
alone cannot fix either bound. Both bounds belong to the authenticated
profile/storage contract; do not reset a counter, reinterpret the profile or
silently raise a controller constant.

The final host handover.used is consumed and binds the selected time pin, clock
and query; an absent guest-mirror marker is not evidence of unused authority.
Preserve that marker, all earlier UNKNOWN outcomes, the original candidate/proof
and input locks. The same frozen full replay proves Fund only at this cut;
Claim/onward completion and the corrected final write window remain unverified.

Owner approval now permits one separate operational extension for this exact S08
`r2`: **14 total handovers**, native height **4608**, and monitor height **4607**.
After offline checks, review and the current stopped census, resume starts one
prospective **9000-second clock: 8400 action + 600 cleanup**. The original
descriptor, configuration, genesis, NAM context, terms, candidate/proof, signing
history and consumed handover predecessor remain unchanged. The extension uses a
distinct completion capability and consumption marker for the retained original
Claim and one exact payout-only onward; it permits no replacement Claim proof.
At the verified H3826/count-eight/no-pending boundary, each node must retain the
guarded extension and its funded reservation within the existing 64 GiB budget.
The first successor staking state commits the permit digest.

Select qualified new node, generator, wallet and supplemental-verifier artifacts,
plus the matching provider/current-discovery binary and qualified history reader.
Keep archive, contact, seal,
envelope, escrow and the enrolled primary verifier pinned. Only immutable verified
coverage DATA may be reused; current HEAD audits, corruption checks and ESCAPE
authorization remain fresh. The execution selection pins the actual build metadata
and roles separately from the original native manifest and authorization.

From the selected source checkout, use the reviewed immutable generator path in
`S08_GENERATOR` and qualified roles JSON in `S08_ROLES`:

```sh
S08_ROOT=/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS/S08/r2
"$S08_GENERATOR" __s08_operational_extension_prepare "$S08_ROOT/native" "$S08_ROOT/s08-operational-extension-permit.json"
"$S08_GENERATOR" __s08_operational_extension_verify "$S08_ROOT/native" "$S08_ROOT/s08-operational-extension-permit.json"
python3 scripts/swaps-s08.py prepare-operational-extension --root "$S08_ROOT" --roles "$S08_ROLES"
python3 scripts/swaps-s08.py resume-operational-extension --root "$S08_ROOT"
```

Run the publisher once: it creates the fixed private permit with O_EXCL and
fsync. For an existing permit, use the verify command; overwrite is refused.
The frozen enrolled primary verifier has its own 4096-history bound. The exact
extension therefore requires a typed `s08-operational-extension-reader-adoption-r3.json`
record pinned by the roles metadata. Existing standing completion authorization
and the approved operational envelope authorize this reader implementation update;
no new owner reply or allowance is implied. The original enrolled verifier identity,
artifact, configuration and publication marker remain retained. The archive token
records the actual qualified reader and adoption digest. Primary and mandatory
supplemental audits run in separate processes using one qualified implementation,
compare identical descriptors, and share the existing deadline. Ordinary selection
still refuses an identical primary/supplemental binary. Keep the adoption record
with the other retained authority DATA; keys or the original package alone do not
supply this continuation authority. Alice's intake/snapshot and Carol's final
snapshot use separate checked tail-participant tokens bound to their exact retained
full Original160 digests and publication pairs. These tokens extend the required
history/private-publication envelope under the same permit and live clock; the
default Bob pair check and exact financial-command authority remain unchanged.

Preparation publishes DATA and the frozen selection without starting a clock or
opening a writer. Resume requires
the fresh stopped receipt before starting the selected clock; every live effect
remains bounded by it. Historical replay may verify the same permit after expiry.
Native completion and any performance improvement remain unverified.

The first offline reader check accepted the archive in its primary process but
exhausted the shared 60-second deadline in the sequential supplemental process.
The corrected prestart selection uses the `-r2` selection/roles/reader-adoption/
stopped-state filenames, preserving all first-selection DATA and that failed check.
Only the typed adoption path runs the two isolated audits concurrently under the
same absolute deadline and accepts their equal successful results. The single
prospective clock filename and financial capability remain unchanged and unused
until the required checks finish.

The subsequent offline SDK profile check caught a missing supplemental-verifier
addition in its retained-role allowlist. Revision `-r3` fixes that check against
the actual eleven-role retained layout and keeps all prior metadata and failed
captures. It uses the same still-unused clock and one-use financial capability.


The r3 allowance subsequently started at **2026-11-11 19:31:04 UTC** and is
retained unchanged. Startup refused the mismatched driver/generator identity
before opening services. A matching frozen pair later passed the complete
profile gate in a DATA-only check (12.225 seconds). The same-clock retry refused
its unchanged 7600-second startup-plus-tail requirement before any service or
financial capability; the original action/cleanup cutoffs remain 21:51:04 and
22:01:04 UTC. These are failed startup attempts, not native completion.

The next prestart selection uses `-r4` files and an absent
`s08-operational-extension-started-r4.json`. It directly pins the matching host
driver and generator in `roles._build_metadata.host_execution`; there is no
intermediate host-repair overlay. Selected-node process records bind the exact
selection and executable while retaining boot, PID, start-time and argv checks.
A qualified history worker accepts the approved 4608-height DATA envelope only
with the strict permit and original H3826 anchor in its hash-pinned manifest;
ordinary history remains limited to 4096. Provider/current-discovery implementation
selection is checked separately from original enrollment, with the original
archive/verifier/envelope pins and all live authorization/audit guards preserved.

Preparation and offline profile validation grant no time. Starting r4 requires
one new explicit time-only owner decision in
`protected-claim-operational-extension-time-owner-decision-r4.json`, linking the
old selection, clock and stopped failure. The v2 clock binds that decision's
SHA256. An absent approval refuses startup. Do not create that record from the
old allowance or restart/reset an old clock. Existing financial commands,
candidate/proof, locks, UNKNOWN records and consumed predecessors remain intact.

The first r4 run completed genuine four-node reopening and fresh query validation,
then refused `NATIVE_READY_OWNED_SUPERVISOR`: the SDK operational family was missing
from the inherited private-PID handoff dispatcher and fell back to the expired
original device-loss clock. The fix selects the checked operational clock while
retaining the actual socket peer, UID, declared controller, nonce, CLOEXEC and
7200-second child bounds. The disposable inherited-socket probe exercises that
real handoff without opening a wallet or native service.

Run 1 installed its completion record and original pin before this refusal; its
original `.used` marker is absent. Do not reinstall, erase or reissue that record.
Run 2 uses a separate effect lease over the same exact record, candidate/proof,
old pin/query and consumption slot. Only its contained time grant changes; all
non-time financial and authority bindings remain checked. Snapshot/audit/reopen
must preserve that lease and refuse missing, crossed or rolled-back data.

The native extension is already installed. A distinct private journal event27
renews only its effect clock under a fixed owner-authorized Run2 v3 clock; it
must not rearm, add capacity/credit, change ledger hash or reset signing history.
Historical event26/v2 clocks remain readable after expiry. The renewal path
checks the new live clock at each persistence boundary; all ordinary events keep
the current clock guard. Before appending, full native replay must match the
expected stopped H3951 checkpoint and post-state; a header's previous app hash
is not the post-state hash.

The owner authorized five additional runs and per-run limit adjustments. Run2
selects **10800 total seconds: 10200 action + 600 cleanup**, with the same
14/4608/4607 material permit. The original 6300-second full-tail forecast already
includes fresh reconciliation, Claim and the late tail; do not add query time
twice. Keep the 4700-second late-tail and 1300-second startup forecasts plus a
fresh actual-height check. A larger time allowance never overrides the height,
policy, funded-service or financial guards. The new r5 selection/roles/adoption,
query/lease and clock files preserve all r4 records and the actual first-run
clock; starting remains after offline checks and stopped inventory.

Current main uses a newer staking body format than this retained fixture. Keep
using the pinned historical execution artifacts for `r2`; current-format component
checks do not qualify replay of those historical bytes. Main reserves
`CECSTK\x16\x00` for rotation/removal and uses extension tag
`CECSTK\x17\x00` and explicitly refuses the historical `CECSTK\x10\x00`
wrapper without converting or resetting retained state.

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

### W06–W10 S06-R2 acceptance follow-up

The R2 controller selects exact new `.local/w6s2` and, only after diagnosed,
corrected and affirmatively payment-free failure, `.local/w6s3`. Historical
`.local/w6s1` and `.local/w5b1` remain retained and cannot be execution inputs.
One shared finite action deadline covers all R2 attempts, including diagnosis and
rebuilds after launch; cleanup has its separate 600-second reserve. The signer
lives under the campaign owner through wallet child failures and cold reopens.
The finite campaign owner enforces the action cutoff and joins the signer during
cleanup; the R2 signer has no hard Go-test timeout that could interrupt an admitted
signature. Cleanup overruns must be recorded. Public history cannot restore a lost
ephemeral signer.

Before a funded launch, run the selected corrected worker through real protected
pinning and enrollment in the R2 nonmonetary preflight. Artifact `--check-only`
validates identity and source consistency; it does not establish enrollment.
Rebuild affected source-including roles and preserve historical object provenance.
The selected result belongs in support `reports/CEC-W06-W10/S06/FOLLOWUP-01.md`;
the original `SUMMARY.md` remains the unchanged BLOCKED history. R2 never implies
whole-wallet, hardware, external-chain or S07 acceptance.

R2 execution is now retained and stopped: both allowed fresh roots were consumed.
The primary stopped before selected-original creation; the replacement retains
one prepared original and its locks. Do not relaunch either root, reset the
shared clock or recreate the departed ephemeral signer from public history.
`FOLLOWUP-01.md` records the BLOCKED monetary result and all corrected attempts.

The actual selected runtime proof timeout was 300 seconds. Proof-only tail
planning was corrected to use that value, with startup 300, protection/finality
600 and measured cold review 300 (1500 mandatory action seconds). The original
7200 action/600 cleanup ceiling and protocol/service/quote/height rules never
changed. The final corrected role selection had only 1484 action seconds left;
no proof-only child was admitted after that boundary. Earlier conservative
headroom estimates and their refusals remain in private diagnostics.

The exact R2 child supplement joins only the existing carrier's owned namespaces,
uses fresh source-denied mounts and immutable corrected callers, and preserves
all fifteen enrolled service/helper/verifier role pins. It supplies no setup or
signer restart path. Its old carrier FAIL remains a FAIL. The normal consumer
creates and validates its private tmpfs checker workspace before opening custody;
its reply-loss hook treats UNKNOWN as uncertainty and still waits for a genuine
reservation signal. Actual refusals are not turned into acceptance.

### W06–W10 S06-R3 independent qualification

`scripts/wallet-w06-w10-s06-r3.py` selects one fresh `.local/w6s4`, never a
continuation/replacement of w6s3. Its new independent identities/genesis/payment
use the authenticated 12000-ms/five-block profile. Existing-root refusal is final;
no second R3 fixture is available. Preserve all historical wallets, clocks and
signing state without executing them.

Before funded launch, freeze matching caller/worker sources and run the actual
guarded-worker and signer-survival preflights, Catalog export, endpoint/geometry,
protected recipient binding and effective history-target checks. The unfunded
signed-history component uses its independently pinned existing S07 evidence
helper/fixture and scripted one-second timestamps; these component roles do not
enter the R3 campaign. Preserve failed pin/configuration checks as failures.

The new clock starts before setup/services: 7200 action seconds plus 600 cleanup.
The retained prospective plan records actual ceilings separately from phase-entry
headroom: restore900, startup300, proof300, seal30, release30, held acquisition300,
query120 and intake120 seconds. A completed cold Restore reopens Selection rather
than repeating the original restore. These are ceilings, not proving measurements
or a guarantee every stage can consume its full ceiling in one finite campaign.
Admission preserves 5400 seconds before Confirm, 5100 before preparation, 4800
before observation, 4200 before approved completion and 900 before terminal cold
opening. The unchanged 1500-second startup/proof/protection-finality/cold floor
and all actual protocol limits remain. Refuse if required remaining work no longer
fits; do not shorten a guard, renew a horizon or reset the clock.

R3 retains one Confirm/UNKNOWN receipt, then explicitly approves any preparatory
Continue needed for the genuine input hold. Fresh observation must have zero
automatic Continue/proof/network work. A real initial transport UNKNOWN requires
an authenticated exact-original owning query/review; refusal and bare ACK never
select deliberate reply loss. Only durable completion permits completion-reply
discard and destination-only cold terminal acceptance. Reuse the finite R2 carrier
and exact source-denied supplement with `--r3`; no signer restart exists.
The support result is `reports/CEC-W06-W10/S06/FOLLOWUP-02.md`; no outcome resolves
w6s3 or authorizes S07.

R3's funded attempt is consumed and stopped after initial protection bootstrap
refused the worker's separate `w6s4/protected-worker` transport path. Enrollment
alone did not exercise that path. The worker preflight now also runs the selected
frozen executable in a fresh empty-filesystem subprocess through real enrollment,
seal/open and refused neighbor/codec/role/original cases. It reports coordinator
bootstrap NOT_RUN explicitly. Postfailure no-funded checks may mount fresh scratch
at the exact R3 path while the retained host root exists; they never mount its
wallets/state. A funded launch still refuses that root. The original H1/H2, failed
pins, clock and zero selected-payment counts remain unchanged; stopped ephemeral
signing authority cannot be reconstructed for H3/H4.

### W06–W10 S06-R4 bootstrap and shared retry allowance

`scripts/wallet-w06-w10-s06-r4.py` selects only exact fresh w6s5, then conditionally
w6s6/w6s7 in the retained W06 worktree. Its no-funded selected-binary subprocess
and bootstrap-carrier checks precede funding. Shared route descriptions close
native/protected-worker/archive/export/restored-service/history joins; each trust
boundary still validates its own pins, purpose, root, codec and authority.
Coordinator protection plus saved kit/card readback/export is the first funded
milestone, not a separate rehearsal. Existing roots refuse; no historical private
state or signing identities are copied/restarted.

One clock, hash-bound to the prospective stage plan and launch records, covers
7200 action seconds and 600 cleanup seconds across all attempts, diagnosis and
later builds. Only one new monetary original is allowed. Replacement is possible
only before any original/intent/reservation/possible dispatch, with affirmative
owning callsite evidence, diagnosed/tested correction, prior process shutdown and
full remaining-tail fit. The launcher verifies exact records and selected-role
process absence; missing files/zero UI counts cannot substitute. Uncertain
bootstrap stops rather than replaying enrollment/seal/publication. Recovery,
cold/Confirm and preparatory hold are not blind-retry phases.

R4 removes the copied whole-journey guards: unfinished-stage entry requirements
are launch4500, Confirm2700, hold2700, fresh observation2400, approved completion2100
and terminal600 seconds. The unchanged full monetary-to-cold floor remains1500;
proof/startup300, restore900, seal30, release30 and service/height/quote limits stay
independent. The terminal600 includes cold300 plus the final private destination
accounting read within its additional300 budget. Actual recovered note openings
must be5/994, not merely inferred from a quote and total999. A small Python
consistency check owns these exact Rust/Python stage constants. Guards cannot be
reduced after launch. The retained signer survives the same injected bootstrap
catch path before H2 progress and healthy finish/join; the old arbitrary failed
child check alone is insufficient. The support outcome belongs only in
`reports/CEC-W06-W10/S06/FOLLOWUP-03.md`; stop before S07.

R4 consumed only w6s5. Coordinator protection/readback/export, all three no-funded
route transports and same-carrier bootstrap fault/progress checks passed. A
caller-only correction reconciles initial UNKNOWN through the typed original
Query before a fresh observation-only review; all fifteen non-caller enrolled
pins remain unchanged. Fresh normal-library observation had zero Continue/proof/
network jobs and preserved the original ciphertexts. One approved proof then
reached native submission, where the test chain signed a raw NAM2 candidate as H3
instead of a certified receipt. Native admission of a candidate is not checkpoint
admission. The retained signed H3 fails the owning outer receipt codec; it cannot
be rewritten, skipped or repaired by signing H4. This is the exact remaining
qualification blocker. Do not retry proof, replace the fixture after Confirm,
restore signing keys, lower guards or run another campaign under R4. The failed
carrier/continuation and reserved UNKNOWN remain retained; no S07 work follows.

### W06–W10 S06-R5 certified checkpoint follow-up

`scripts/wallet-w06-w10-s06-r5.py` configures the existing finite carrier for
exact fresh w6s8, then conditional pre-payment replacements w6s9/w6s10. The one
7200-action/600-cleanup clock starts only at the first funded setup. Retained
Confirm/attempt/intent/reservation or possible dispatch closes replacement
permanently. Historical w6s3/w6s5 are never execution inputs or resolved by R5.

Before funding, run the independent genuine proof/certificate/pre-sign/fee-flow
component and selected worker transport checks with matching immutable objects.
The component uses fresh disposable ledger identities and real signatures/proofs;
it is separate from the one selected wallet payment. The signing boundary uses
the production ordered proposal evaluator without a manufactured NativeBlockInput,
then genuine signed replay. CEC certificate custody uses original DurableWriter
vote history, separate from the finite consensus Driver and absent from recovered
children. Preserve exact candidate/receipt/entry and signed bytes on retry.

R5 retains the unchanged1500-second monetary-to-cold floor and prices an
additional300 seconds for certification/proposal/replay: phase entry requires
launch4800, Confirm3000, hold3000, observation2700, completion2400 and terminal600
seconds. These guards are prospective headroom, not measured stage durations;
startup/proof300, restore900 and service/quote/native horizons remain independent.
Before Confirm, recover the actual self-recipient/capacity route, effective history
target and replayed H2 financial roster/certificate custody/checkpoint readiness.
Fees are measured from owning finalized funding/consumption records, excluding
subsidy, rather than a growing fee holding or archived height. Full signed
application, recipient eligibility, original spent input, outputs5/994, fee1 and
cold terminal recognition remain acceptance requirements. Record the actual
outcome only in support `reports/CEC-W06-W10/S06/FOLLOWUP-04.md`; stop before S07.

The selected R5 original genuinely reached certified H3 and authenticated empty
H4; finalized records prove one applied payment, one original spend and fee1
with subsidy accounted separately. Fresh destination output accounting reads
5/994, total999. These facts do not replace terminal-operation/cold acceptance.
A completed-history full recovered review measured35.592s, exceeding its prior
30s actor reply. Query's UNKNOWN was mapped to a guarded review by the facade.
The corrected private reply selector allows180s actor/362s client delivery for
recovered Review/Continue and exact-ID Query/CommandStatus only. All approval,
service, quote, proof and phase horizons and full fresh audits remain unchanged.

Caller-only continuation uses an exact old/new source-hash compatibility gate for
that reviewed private selector. The verifier consumed runtime_ipc.rs but only
links unchanged DTO codecs; immutable selected workers have no runtime transport
entrypoints. Keep their original objects/compilation origins and the live signer
carrier; do not treat this exact exception as a general source-change waiver.
Use Status as a hint before full review, and retain every failed child honestly.
The final result and shared-clock cleanup belong in FOLLOWUP-04, not a rewritten
historical report. The existing one-second/five-block S07 evidence fixture was
used only for the disposable pre-sign/fee component, not S07 slice execution.

Selected w6s8 completed genuine S06 acceptance: certified H3/H4, one applied
transaction/one original spend/fee1, actual outputs5/994, terminal reply loss and
three same-original queries, then a separate healthy cold terminal process with
zero extra proof/network jobs. Shared elapsed4086.967s, no cleanup-reserve use or
overrun; all selected processes stopped. The interrupted original outer selector
remains FAIL; successful same-original supplements do not rewrite it. Only w6s8
was funded. Whole-wallet recovery remains PARTIAL, old w6s3/w6s5 unresolved, S07
not started. Full owning evidence is in support FOLLOWUP-04.

### W06–W10 S09 recovered writer selection

The S09 packet selects only the fresh closed `.local/w9c1` purpose and conditional
`.local/w9c2`/`.local/w9c3` setup replacements before any selected shared-handoff
intent or possible dispatch. One 7200-action/600-cleanup monotonic clock covers
all live attempts, corrections and continuations. A retained shared intent
closes replacement; exact-original reconciliation stays on that original root,
predecessor, successor and deadline. Earlier wallet fixtures and their unused
slots are never execution inputs.

Use the ordinary-library `recovered_shared_writer` consumer without
`local-fault-tests`, with the separate unit-only S09 setup and subprocess
preflight. Finish route, bootstrap, format and worker checks before the live
clock, then select immutable matching caller, verifier, archive, coordinator and
history objects. Reuse compatible public helpers with their original compilation
provenance. The selected profile authenticates 12000 ms and five-block epochs;
H1/H2 are sufficient for the no-payment witness, so join the finite signer after
that prefix. Do not import S06's monetary-tail floor or extend independently
bound startup, restore, service, quote, height or trust limits.

The live witness is recovered C → spending import B → recovered C, one durable
lost handoff reply, exact reconciliation, stale-owner refusal, a nonzero quote
and C-only cold reopening at the same operation/epoch. Confirm, payment proofs,
submission, financial Continue and historical-run execution remain unselected.
Keep the failed child outcome even when its same-original continuation succeeds.
Release every parent Vault lease before the cold child and include the actual
nested bwrap/ldd/private-tmp dependencies. The scoped S09 report records actual
execution, timings and remaining gaps; this runbook does not itself claim PASS.

For a corrected S09 caller/launcher, reuse its already frozen role objects and
record their original compilation origins. Compare the complete original
consumed-source map and identify the exact caller-only difference. Do not import
unchanged roles again from shared mutable Cargo outputs: another checkout may
have overwritten both executable bytes and dep-info. A shortened local source
closure is not evidence of compatibility. Coordinate publication while outputs
are stable, freeze once, and keep subsequent selections on those immutable
objects; reject an incoherent reselection before services.

S09 caller details: keep each `StagedRestore` alive until every owner/wallet it
promoted is closed; dropping staging revokes its Catalog lifecycle. Use the
socket returned by owning `configure_runtime` (the initial recovered owner
requires `root/r`), rather than an invented caller path. Keep failed socket-bound
requests/receipts/locks intact. A usable quote needs authenticated current receive
and change contact policies; the final caller can verify the signed public bundles
through ordinary native approval, while a cold process must reuse its retained
policies without source credentials.

The history helper's 3600-second limit is per process, including its maintained
retained-history restart; it supplies immutable public DATA only. Bound any such
restart by the original shared action cutoff, and preserve separate actual
provider/trust/height limits. No signing history or grant is renewed by restarting
that helper. Price only genuinely unfinished stages after an authenticated handoff
cut; never lower a still-required tail or renew the shared clock to admit a run.

The executed S09 result is PARTIAL: the genuine recovered C → B → C cycle,
exact lost-reply reconciliation and both stale-owner refusals are demonstrated.
The quote failed for missing fixture contact policies; its caller correction is
compiled, while usable quote/returned-C healthy close, unavailable-authority and
source-isolated cold acceptance remain unexecuted. The final current-C-only tail
refused before launch under its recorded 720-second remaining-stage plan. Retain
current C at generation 4 and all failed evidence; no S10 work is implied.

The separately selected S09-R1 follow-up uses
`scripts/wallet-w06-w10-s09-r1.py` and the ordinary-library
`current_c_verification_tail` selector. It cannot enter setup or either handoff.
Its one new 2400-action/300-cleanup allowance is recorded under
`.local/s09-r1-verification`, bound to the original w9c3 backing, clock, stopped
failure, role selection and return operation. The original expired clock remains
unchanged. Preparation and a no-wallet nested dependency probe precede the new
allowance; service startup, diagnosis and retries consume it. A cold-only suffix
requires saved successful warm/provider evidence and its own prospective suffix
budget within that same allowance. No protocol horizon, signed history or worker
pin is renewed. This entry documents the selected follow-up mechanism, not a
standing grant to reopen another historical run.

The current-C caller distinguishes an authenticated `ContactAbsent` response
from a failed, invalid or unavailable Contact observation. Only actual absence
permits retaining the exact original signed self-policy verification; attempted
or uncertain originals are preserved instead of reissued. Shared current-writer
readiness reuses the recovered-owner checkpoint and eligible-input observation;
it starts no actor and grants no Start. Save actual actor reports before health
assertions, restore a withheld provider socket, and release all parent custody
leases before the C-only cold child. Append follow-up evidence to
`reports/CEC-W06-W10/S09/FOLLOWUP-01.md`; preserve the original PARTIAL summary.

S09-R1 executed the warm generation-4/H2/input1000 quote and healthy close,
then a genuine required-provider refusal with restored-current control. Both
VerifyContact delivery receipts remain UNKNOWN; authenticated Contact reads
established the stored policies without reissuing either original. Cold failed
before opening C: the current transport's constructor/every-request guard and
independent wallet/archive authority checks require the source recovery kit and
provider configurations excluded from that namespace. C has no supported
receiver-owned replacement for these checks in the retained worker graph.
Do not fix this by mounting source custody, copying/aliasing provider configs,
accepting enrollment alone, or bypassing the guard. A future isolated-authority
design must preserve all grant/config/signature checks and qualify compatible
workers under separately selected scope. The single allowance is closed with
PARTIAL/BLOCKED evidence; the launcher refuses its closure record. No cold retry,
worker repin, new allowance or S10 follows this result.


### W06–W10 S09-R2 receiver evidence and fresh qualification

`scripts/wallet-w06-w10-s09-r2.py` selects only fresh `.local/w9r2a`, then
conditionally an independent diagnosed `.local/w9r2b`. It does not reopen R1,
repin w9c3, resolve historical UNKNOWNs, or authorize S10. A second fixture needs
a tested correction, stopped predecessor processes and affirmative owning
no-monetary-dispatch evidence; technical effects in the first remain retained.
One shared `.local/s09-r2-verification` clock starts immediately before the first
integrated setup: 7200 action seconds and 600 reserved cleanup. Later builds,
diagnosis and replacements consume that clock. Entry requires the recorded 2400
seconds; the final missing-evidence/positive C-only tail requires 900. These
prospective guards cannot be lowered after launch and do not extend service,
quote, height, trust or native deadlines.

Finish full static acquisition/attenuation, exact protected selection and actual
archive/discovery worker interfaces before launching. The no-wallet nested
bwrap/ldd/tmpfs probe and source-denied real transport/archive/discovery component
must pass on the selected immutable roles. A constructor or path-only ldd probe
cannot establish the worker boundary: use the real pinning and cryptographic
operation. Retain failed component results and diagnose the first failing seam.
Freeze each successful compiler executable immediately with its consumed-source
map before another Cargo invocation can replace shared outputs. Preserve source-
including private/mailbox locks and actual reused helper compilation origins.
A stale shared dependency variant may need a targeted current-source rebuild;
unchanged source timestamps can be refreshed without deleting caches or claiming
that the prior incompatible output was qualified.

The receiver owns a protected adjunct containing bounded signed static evidence,
not raw provider configs or journal WRITER. Acquisition checks the complete
original config commitments; cold checks protected independent expectations and
retained signatures. Real current provider agreement, full fresh audits, input
eligibility, capacity/accounting, FENCE exclusion, socket/UID/inode checks and WAL
durability remain. Native protected original inputs use the actual `owner` leaf;
workers must not invent an `original-inputs` alias or widen general path scopes.
With nested capabilities dropped, bind the exact public `/dev/null` and
`/dev/urandom` devices explicitly; inherited device mounts can refuse stdio
opens before ldd or a worker can start. Keep the staging lifecycle guard until
every promoted owner has closed, and drop
all parent Vault/runtime leases before C-only children.

The fresh zero-payment witness is C2→B3→C4, one exact lost handoff reply,
current readiness/input 1000, native amount 5/quoted fee 1 quote, real required-
provider refusal/restoration, then missing-adjunct refusal and healthy C-only
cold reopen on the same return. R2 starts no technical Resume; old unchanged
Pause/Lock/Busy/census evidence retains its original scope. See support
`reports/CEC-W06-W10/S09/FOLLOWUP-02.md` for actual results, timings and limits;
this runbook entry is not an independent execution grant or acceptance claim.

### B04 exact retained half-Move: authorized 20-slot continuation

The owner's subsequent instruction, **“I authroize continuation. I authorize
20 slots.”**, selects continuation of the same stopped B04 fixture and original
half-Move. The [B04 note's appended authorization](dpos-b04-owner-recovery.md#authorized-same-case-20-slot-continuation--planned-not-executed)
owns its concrete scope. Preserve the original sixteen-slot failure, signed
H10/authenticated F9, candidate/proof, custody, locks, completed effects and failed
evidence; no replacement Move, reset or new fixture follows this instruction.

Budget the complete path before continuation: actual/proposed originals 3 +
exact future owner facts 14 + ONE selected exit-destination Pause 1 + two
ordinary transfers 2 = **20 local facts worst case**. The positive retained
EntryResidual and possible source carry merges stay counted; do not spend
future rounding savings before genuine realization. A scoped B04 supplement
raises only the independently bound local-origin allowance from 16 to 20.
Retain global/dependency-byte bounds, eight handovers, economic rules, original
E/liability/maturity and the existing 12-second/five-block profile. The supplement
does not supply financial authority or alter other profiles.

Use the single selected exit-destination Pause and retain three survivors. All
four old reports, all three target ACKs/releases and the departing validator's
completion observation precede its unavailability. The original wallet remains
unavailable to the restored caller. The source pool's retained Active half and
original PR01-H source attribution remain intact. Keep the provider/saved-material
recovery contract distinct from either unavailable source.

The existing readiness sites plan seven of eight handovers: E1→7 (retained),
then 7→17→22→27→37→42→47. Additional empty epochs need no automatic cut; payout
H43 and transfer H45 share E42 readiness. Actual guards, original history and
complete all-old duties still decide each cut. This is a prospective bound, not
executed acceptance or permission to infer missing reports.

Continue with the existing finite service/cleanup bounds and normal recovered/
recipient SystemClock callers. The signed economic aging remains explicitly
scripted component time. Until the whole selected backend path and final
accounting pass, B04 remains incomplete at **5 + 4**, D04 OPEN; no public-native
consensus, activation or additional outcome is selected.

### B04 same-original collector and recovered runtime continuation

Current 2026-11-14 UTC: selected B04 local-backend **PASS through actual 0062
close**, **4 + 4 remain; D04 OPEN**. Invocation-specific pending/failure statements
below retain their as-of history; the final closure note supersedes current
status. They are not authority to retry or repeat money.

Before another expensive recovered opening, check the stopped owned runtime's
`r` and `r.control` paths and process ownership. Unexpected retained sockets
are an eligibility failure to diagnose before reopening; never automatically
unlink them or infer that a missing listener makes deletion safe. Preserve the
failed invocation, original aliases, candidate, clocks and cleanup boundary.

Reuse a completed child only with its immutable successful-close receipt,
binding the exact label, role, command, input/output paths and hashes. Raw
output can precede actor shutdown and is insufficient. Missing or conflicting
receipts require diagnosed exact-original reconciliation before replay. A Submit
collector waits for the same transaction's actual Node durable receipt before
closing the actor; an initial retained Submit intent is not that receipt. For
an already retained Confirm, collect current `LookupConfirmation` for the same
plan and transaction through the query-only path. Do not redispatch Confirm or
replace its original authorization merely to collect completion.

The measured recovered cold opening exceeded 315 seconds. Quote and Confirm in
one opened actor avoid a redundant opening; preserve the exact quote, retained
command material and normal approval boundary. Quote's 300-second lifetime uses
the selected PNDR service clock and current policy bounds. It must not be compared
with Unix time by the collector: 0042 exposed that wrong-domain comparison for
service time 112 and original expiry 412, before any Confirm or submission.
The owning Confirm freshly reads the service clock and checks the original
expiry, digest, context and current policies. Native chain trust independently
uses production SystemClock; economic maturity comes from authenticated signed
state. Do not change these clocks, extend TTL, renew a cached quote or create a
replacement command after uncertainty.
Use the literal finite B04 substages, successful-close caches and exact inclusion/
readiness markers to bound later openings without repeating proofs, submissions
or completed handovers. Measure independent Bob openings before selecting his
onward quote rather than assuming recovered-owner timing applies to him.

A retained proof result is valid inactive history, not automatically an active
job. The B04 recovered checkpoint derives its expected annotations from actual
archived originals and mandatory context-bound barriers, matching candidate
bytes and proof-started identity. Require the exact inactive census before and
after the existing complete mixed-history audit, with stable selection, private
manifest and generation. Preserve the proof-result record and UNKNOWN locks;
active, orphaned, conflicting or cross-context records still refuse. This
checkpoint neither schedules work nor supplies continuation authority. Historical
policy-only census rules remain unchanged outside the admitted B04 path.

Within one recovered checkpoint, the census's optional per-candidate probes
repeated at least nine provider `CURRENT` checks per archived candidate. Batch
only the bounded, derived slots (at most 96) in one freshly current- and
selection-checked owner scope: six `CURRENT` checks cover that batch, with the
same encrypted envelopes, absence behavior and before/after checks. Keep the
full mixed audit and both complete censuses unchanged; never cache authority
across requests or trust boundaries. Independent review and three focused
checks passed; `.local/dpos-b04/inactive-census-batch-focused-tests-01.json`
retains that scope. The healthy 0035 Submit child took 480.96 seconds before the
following Confirm reached its action deadline. Later 0037 owning confirmation
passed with a 454.10-second normal child and healthy close. These whole-call
durations cover different operations and cannot isolate one census cost.

Name Node configurations and captures by invocation, signed height and launch
ordinal, as history launches already do. Keep `create_new` and every failed
capture. The 0036 collector collision stopped after 72.09 seconds without a
financial call; 0037 subsequently passed both same-H44 Node launches and the
normal owning payout confirmation. Those completed effects do not establish
recipient/onward spending or whole B04 PASS.

The private `.local/dpos-b04/continuation-20-checkpoint-16.json` records the
diagnosed failure; `.local/dpos-b04/inactive-census-focused-tests-01.json` records
the focused exact-annotation, conflict and historical strict-census checks. They support this correction only.
Same-fixture financial continuation and final accounting remain separate; this
note does not declare whole B04 PASS or change **5 + 4**, D04 OPEN.

For a delivered command without a command ID, `query_original` cannot invent
one. Preserve its encrypted original receipt, request, intent and delivery lock.
Observe VerifyContact through a separately retained Contact read, requiring the
exact original signed root, label, generation, parent, policy and validity.
That current state is not an acknowledgment of the original reply. A conflicting
original or later observation refuses; do not redeliver VerifyContact.
Observe selected Sync through exact unguarded Status/scan completion and original
Discovery through the exact Activity transaction/root/asset/amount before the
separate ReceivedSpendability check. Managed Discovery remains Ordinary and is
not repeated as a read. Quote and money commands retain their original rules.

The measured recovered contact calls took 449–467 seconds. The existing finite
contact, receive, spendability, disclosure and final-inventory substages therefore
retain one fresh recovered call each, with prior healthy-close caches. Splitting
collectors does not extend an invocation, refresh a quote, repeat money or waive
fresh owning audits. Selection 34's focused observation DATA check and independent
affected static review passed; actual current contacts passed in 0039/0040.

### B04 SAME-held audit and parent-capped transport

The 0046 Start failure measured two full checkpoints at 122.810/123.602 seconds;
the second exhausted the unchanged 120-second grant. Mint the opaque,
nonserializable SAME-held snapshot token only after the full audit and two
complete censuses. Within that one held opening, reuse immutable money/proof
semantics only. Keep physical current-record audit, fresh complete census and
exact head/manifest/generation/context/policy/provider/trust checks. A token or
census is not a fresh physical reread of every private byte. Drop the token
before joining history; keep the full post-join audit and each new backend's
fresh audits. Never cache mutable writer authority or carry this token across
requests. The earliest original, Start and ambient deadline also bounds the
actor; it does not renew the grant.

Actual 0047 readback passed: preview checkpoint 123.613 seconds, revalidation
6.966 seconds, Start consumed at 11.702 seconds since preview, healthy normal
child 466.75 seconds. Three focused checks passed for current-row bitrot/missing
ciphertext, exact inactive-original census and complete encrypted records/active
markers/directories; receipt: `.local/dpos-b04/start-audited-snapshot-focused-tests-01.json`.
Keep those costs separate; whole-call time is not proof time or an isolated
audit speedup. The wallet/Node still reported transport uncertainty, not absence.

In the test-only HTTP proxy, cap read/write waits at the smaller of 30 seconds
and remaining original parent time. The former two-second read failed while
genuine guarded HTTP checks were progressing. Keep framing/authentication
bounds and the same absolute parent deadline; do not retry or renew it per
fragment. The 2.2-second-silence/late-frame and dripped-parent-deadline regression
passed, followed by actual owning readback in 0047. Transport UNKNOWN never
establishes absent work or authorizes another effect. Preserve original
request/proof/locks and reconcile through owning wallet/Node/writer APIs.
Recipient/onward/final accounting remain separate: **5 + 4; D04 OPEN**.

### B04 exact original continuation and minimal disclosure

An uncertain wallet result, Node UNKNOWN and current writers with no duties are
owning observations, not proof of absent work or automatic retry permission.
After pinned exact-original reconciliation and fresh normal native approval,
use only the selected same-command Continue: retain Quote/TX/proof/outbox/locks,
load/query the original first, and query any existing Continue alias rather than
redelivering it. Keep original Confirm and Continue IDs/replies distinct. Adopt
an actual receipt/final state without Continue; require same-TX durable Node
receipt before healthy close. Roles 40's focused ID/Quote and decision controls
passed, but 0048 runtime continuation is still PENDING at this entry.

For opening-bearing disclosure, call the existing dedicated public
`RuntimeClient::disclosure_preview` API rather than generic retained-command
dispatch. Validate selector and exact context, keep only the owner-private
TX/index/asset/amount/commitment/context/pinned-target projection, and require
actual healthy close. Do not export openings/nullifiers/note root or synthesize
RuntimeRecord/RuntimeResponse. The focused canonical private-projection check
passed; selected onward runtime evidence is pending. Keep **5 + 4; D04 OPEN**.

Actual 0048 same-original continuation passed at receipt/inclusion scope:
721.691245666 seconds overall, normal child 615.66 seconds with healthy close.
Its immediate Continue response remained UNKNOWN; later exact same-TX durable
Node receipt and H45/authenticated H46 inclusion established the result. Original
proof reused, singleton payout input/fee 7/no change checked. Preserve the
separate original and Continue IDs/replies and require the actual receipt before
close; successful reconciliation does not relabel the initial reply. Bob
intake/onward and F47/H48/accounting/whole-case close remain pending; 0049 is
running, not PASS. See [B04 current evidence](dpos-b04-owner-recovery.md).
**5 + 4; D04 OPEN.**

0049 then observed the same H45/pin46 sender operation as verified_final/sent
with a healthy 509.17-second recovered Query; reuse that exact successful cache.
Bob failed wallet.start before runtime-client/Discover on publication Permissions/
EXACT_BINDING. Imported original kit material does not itself carry writer
authority: new binding/descriptor/archive files do not establish a writable
original. Preserve old committed writer state and signed credentials; diagnose
the exact original route before any repair or fresh intake. No repair has run.
Runtime is STOPPED/root-owned; Bob/onward/final accounting remain pending.
See [0049 B04 evidence](dpos-b04-owner-recovery.md); **5 + 4, D04 OPEN**.

0050's selected Bob-only coordinator passed its full INVENTORY_Q in 122 ms and
exited normally after exact signed-parent/request correction checks. Bob Start
then failed before Discover: DATA prepare_install reached the operational guard
while ReadOnlyOpen. Clean activation intentionally refuses pending history;
do not clear that guard or recreate writer state. Exact history-finish joining
is under design/review, not implemented/executed. Reuse the already healthy
sender final-Query cache. Runtime remains STOPPED/root-owned; no onward or final
acceptance follows. [B04](dpos-b04-owner-recovery.md): **5 + 4; D04 OPEN**.

Roles 42's exact recipient history-finish correction has three focused PASS
cases and independent static GO, including physical parent CAS after provider
waits; original replay/publication integration is still pending (0051 not
started). Preserve initial test-setup failure separately: its raw executable SHA
pin was wrong, before guard assertions. The correction was cfg(test)-only;
retain the already frozen private build's actual origin after proving excluded
test-code compatibility, rather than rebuilding or relabeling it. Count actual
selected entries: 20 = two callers + 18 noncallers (17 prior plus recipient
coordinator); store_test is provenance-only, engine/engine_guard NOT_RUN.
Do not equate aliases, manifest entries and executed workers. **5 + 4; D04 OPEN**.

0051 actual history publication/selection succeeded and Start returned: absent
`start_ms` is not a pre-Start witness. Original Discover was delivered; bounded
samples showed empty Activity then Deferred TRANSPORT_BUSY, not an established
DTO-shape cause. Preserve original and legitimate committed head/history advances;
thousands of read records do not prove intake or a new payment. Parent cutoff
left no final observation/healthy close. Clean only explicitly approved stopped
endpoints after inode/owner/mode/ECONNREFUSED checks. Timing/coordinator lifecycle
correction is not yet executed. [B04](dpos-b04-owner-recovery.md): **5 + 4; D04 OPEN**.

0052 measured Activity Incoming **1267 ms**, eligibility **1086 ms**, beyond
its former 800-ms reply window. Activity now uses the existing 30-s actor/62-s
client observation class; queue/framing and financial/service/native/consent
bounds are unchanged. Delayed 2.2-s framed Activity/classification tests passed,
then actual query-only Discover, idempotent Sync/import and spendability closed
healthily (37.16/39.72/36.95 s). Preserve the original 0051 request/receipt/output;
do not replay Discover to observe it. Scoped Bob note audit holds the actual
coordinator/input lifetime through full audit and healthy close. Onward/final
accounting remain separate. [B04](dpos-b04-owner-recovery.md): **5 + 4; D04 OPEN**.

0053 completed contacts and retained the original protected onward Quote
result, then the generic no-command-ID query collector failed before Confirm.
Do not obtain another Quote to repair observation. The proposed SDK correction
returns only the validated authenticated same-Quote historical receipt, with no
IPC, re-Quote or currentness/expiry refresh; it is not built/executed yet. Keep
ciphertext metadata distinct from plaintext validity and require actual healthy
close before caching a completed child. No onward proof/Submit ran. **5 + 4;
D04 OPEN.** [B04](dpos-b04-owner-recovery.md) retains the failed boundary.

Roles 44's protected same-Quote query correction now has actual 0054 positive
evidence: authenticated historical receipt read without IPC/re-Quote/expiry or
currentness renewal, focused protected/refusal test PASS 0.06 s, static GO, both
caller builds with identical current source maps. Same Quote observation 35.72 s
and first Confirm 122.33 s closed healthily; actual proof worker 2522 ms, then
H47/auth48 onward inclusion. Preserve 0053's failed child separately; no fresh
Quote replaces it. Recovered intake/disclosure/final accounting/close remain
pending. [B04](dpos-b04-owner-recovery.md): **5 + 4; D04 OPEN**.

0055 failed before a normal child because the collector used current F47
roster to decode the retained pre-E47 receipt. Reuse the existing historical-tag
resolver used by signed inclusion/final collection, never trial rosters or
fallback: unknown/future/tag-mismatched authority and all context/profile/phase/
TX/certificate failures still refuse. Static GO and existing original-snapshot/
ordinary-untagged test PASS are not yet genuine continuation evidence; private
build is running, normal44 unchanged. Preserve accepted H47/auth48 and original
receipt without reproof/new header/money. **5 + 4; D04 OPEN.**

0056 actually passed the retained pre-E47 receipt resolver and recovered
Discover: final ONE exact incoming TX/root/NATIVE/amount Activity match after
intermediate reads 7/8 UNKNOWN QUERY_COMMAND. Preserve intermediate responses;
they are not conclusive predicate failures and justify no extra reply-window
change. Bob final 50.89 s/recovered 802.17 s closed healthily. Full Start audit
131581 ms, revalidate 7191 ms, consumed 12009 ms since preview within unchanged
120 s; selected import phases all OK, not an explanation of the entire caller
time. Private45 build passed, normal44 correctly reused for cfg(test)-only
collector change. Receive Sync/spendability/disclosure/final accounting/close
remain separate. [B04](dpos-b04-owner-recovery.md): **5 + 4; D04 OPEN**.

### B04 final close — 2026-11-14 UTC

Selected B04 local-backend **PASS through0062**, **4 + 4 remain; D04 OPEN**.
0061 retained pending=1 at Bob F47/private47/target47: QueryVerifiedFinal is a read,
not local completion retirement, and cached freshness alone is not refusal.
Existing native-approved Sync at SAME F47 checked exact inclusion and atomically
checkpointed/retired completion/locks before the SAME saved Status query. No extra
money/proof/Confirm/Continue/Submit/header. Keep this final Sync when composing
recipient close; do not relax pending=0 to turn an observation into completion.

0062 passed in 175.158811989 s with actual Driver::finish request 0101/H48/successful wait,
Rust 1 PASS/controller exit 0, Bob pending=0/generation 8 and zero owned jobs/sockets. Thirty-three
physical close receipts represent 28 unique input/output pairs, not 33 new runs;
all SUCCESS/hash-verified. Reuse actual healthy caches; final-result written
before cleanup is insufficient without this driver/child/process gate. 0057–0060
actual Sync/spendability/dedicated disclosure/inventory and all final arithmetic
pass. Historical failures/timings remain as-of records, not new retry authority.
[Final B04 scope](dpos-b04-owner-recovery.md#final-selected-result) is signed offline,
fresh-SystemClock financial/recovery integration, not public consensus/retention
or whole release/activation qualification.
