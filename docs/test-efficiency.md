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


- For Swap Claim recovery permits, validate the complete retained DATA on one immutable selected reader per check, using the existing selected-send audit scope. Authenticate the live selection/generation/context/wallet and current writer at both edges, recheck expiry after the traversal, and retain original/child/mode/unsigned/partial-frame checks. Never retain that reader or mutable authority across requests. Administrative recovery and separate service preflights remain independent. The effective reissued getter also reuses its child reader's original validation rather than performing the same original subtree twice; no elapsed saving is claimed without measurement. The common effective-record getter now owns that selected DATA scope, including reads used by post-consumption verification and monitor deadlines. Metadata presence derives from the same complete result, removing its separate reader adapter and repeated predecessor traversal. The full read-only monitor selector likewise shares one selected DATA reader across original/successor/completion/recovery projections; both scheduler deadline checks still perform their own fresh observation and retain their distinct failure and permit-consumption behavior. Standalone recovery projection, complete swap-owner audit and recovery-binding traversals also use finite selected scopes, retaining all orphan/dispatch/unsigned/partial-frame checks and deriving binding source_head from the captured selection. Keep scopes separate across history refresh, witness reconstruction and service admission. Existing stage timers identify projection, reconciliation, reservation, service and response work; remaining scalar response reads are not a demonstrated whole-workflow speedup. Historical/component fallbacks and previously readable expired, Proved, paused or revoked DATA retain their existing semantics; no permit is created.
- The S08 Core executor retains bounded private stderr as chunks arrive, before the terminal response. Use those stage lines to diagnose a stalled preparation without attaching to an owned process merely to locate its phase. A partial log, Accepted Continue or absent outbox cannot establish zero worker jobs; preserve UNKNOWN until actual terminal or financial evidence resolves it. The separately authorized Unit4 continuation binds the latest consumed Unit3 grant and missing terminal evidence, and performs fresh writer-locked reconciliation inside its own single 7,200-second allowance before considering its one fixed new child. Earlier clocks and consumed rows remain retained; no new allowance follows automatically. A fixed append-only software correction after a normally stopped metadata-only failure may retry the still-unused Unit4 capability under the same original clock; bind the actual failed request/reply/actor and stopped inventory, and refuse any already-consumed Unit4 row.
- Native retained-state replay borrows the unchanged staking state for historical epoch projections; only monetary overlays copy it. Keep the full chronological accounting audit. The opaque prepared checkpoint retains the canonical staking bytes from the same audit that produced its state hash, and activation persistence reuses them only at the matching context, height and hash. No journal, signing-history or database comparison is skipped. Publication-candidate audits likewise run their overlapping engine, credit, history and blob checks once on the same immutable reader, retaining owned-input scope checks and the send audit. Repeated escape decisions may share one ancestor projection within that observation; each decision and the final live selection still receive their own checks.
- The S08 controller reuses genuinely hash-verified immutable executable images within one process. Every use checks the canonical path and non-writable executable metadata; a changed expected digest, inode, size, timestamps, mode or owner forces revalidation. Selection, source, clock and current authority are not cached. On the retained 672,852,240-byte generator, one host-pin check read 673,441,650 bytes in 0.294 seconds; after first verification, 20 checks read 5,894,100 bytes total in 0.020 seconds. These are host-pin measurements, not native replay or financial-completion timings. An already running frozen selection remains unchanged.
- Focused checks of this reuse passed: the existing 4,096-height staking construction/reopen case took 38.015 seconds, and `staking_prepared_bytes_survive_stage_activate_and_reopen` took 16.55 seconds excluding compilation. The latter checks two empty authenticated checkpoints, persisted canonical bytes, Stage/Activate reopen, repeat commits and wrong-input refusal; its three existing genesis ownership proofs create no payment proof or network service. These are component timings; full native restart timing with the optimization is still unmeasured.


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
declared host coordinators are outside that PID namespace. DIAG5 aligns the
transport with the receiving mounts: only exact S08 `r2/p/c.sock`, `r2/q/c.sock`
and `r2/r/c.sock` admit kernel peer PID zero, with matching UID and all
pinned-parent/socket and authenticated native-authority checks retained. The
owner-client/Stop policy remains separate and requires a visible positive PID.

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

Run2 stopped normally when both archive verifiers reached their fixed 60-second
deadline. Their retained status files show timeouts at 59.970/59.975 seconds;
`HistoryTiming`'s `scoped=false, remaining_ms=0` means no scoped deadline and is
not an expiry diagnosis. The failed archive remains private, but its complete
input frame and accepted descriptor were not retained. Do not fabricate an exact
requalification or assume the staged Run2 lease is absent.

Run3 uses separate r6 files and a v4 clock over the actual stopped H4064 cut,
with the same material permit and the owner's five-run authorization. Preserve
the v2/v3 clocks, original completion, any selected or staged Run2 DATA, and the
sole original consumption marker. Append a distinct Run3 lease that binds the
observed Run2 digest or absence. No proof, command, input, signing history,
credit or handover count is reset. The first ten empty committed blocks are an
observational performance checkpoint before any Claim action; overlap collection
with normal service readiness and reuse the same services afterward. Measure
cold reopening against the 60-second target and bound the ten-block observation
at 180 seconds. Keep the 6300/4700/1300-second forecasts and recheck actual height
after the probe. A private replay timing does not replace signed-public replay
or wallet-tail evidence.

Stopped Run3 inventory pins the four continuity journals by exact canonical file
identity and metadata, without reading their contents. Keep those journals out of
both inventory hash maps. Only normal locked native reopening owns complete
journal authentication and database/event reconciliation before the H4064 check;
the inventory does not establish signing history. Historical receipts remain
unchanged. Small metadata and historical immutable records retain their hashes.

The S08 reward/fee path reuses a private, exact checked staking-history prefix
through checked native begin/finish transitions. Public encode, decode and hashing
retain full validation; changed bytes, context, pending effects or unsupported
owner/evidence/monetary state cannot use that receipt. The receipt is not serialized
and grants no authority. Measure actual cold startup during the next necessary
continuation, then reuse those services for the ten-block checkpoint and remaining
work. Do not rerun the retained copy merely to attribute test-only reference-audit
time; the first copy check passed correctness in 139.108 seconds and missed its
60-second total-time target. That test duration is not a native startup result.

Run3's first native startup stopped at the 60-second gate, before engines or
Claim work. Its four continuity-journal file images remained unchanged; RocksDB
had opened and rotated small metadata. Preserve that failure and the original
Run3 clock. The scoped execution-adoption sidecar selects a corrected node,
matching generator and driver under that same live clock, with a single-use
startup marker; it does not change the financial selection, lease or run count.
The correction omits DPoS claim key setup because S08 admission rejects those
transactions. Required NAM and swap setup remain. Reuse the unchanged SDK profile
result and artifacts; check the new generator's compiled profile. Host validation
shares its checked executable images across preparation, profile and launch
calls. Each node verifies its own actual executable once and owns its locked
native history audit. Record the corrected runtime measurement separately before
claiming a performance improvement.

Both Run3 startups stopped before engines or Claim work, with all four journal
file images unchanged. The next authorized allowance is Run4/r7. Its v5 clock
retains the v4 fields and 10800/10200/600-second budget. The prior spent allowance
is Run3/r6, while the last installed native effect lease is Run2/r5; keep those
distinct. Core accepts only the exact Run4-to-installed-Run2 transition. Wallet
and Store append separate Run4 records, preserve the original records and
uncertainty, and refuse a conflicting Run3 selection. The old one-use Run3
execution API is removed from current code; its immutable artifacts remain.

Replay now reuses the existing cached empty NAM tree root instead of deriving
the identical 32-level root during every staking validation. Read-only epoch
projections borrow state, and an absent deferred commission does not trigger an
unused full-state clone/checkpoint. Required canonical checks at real mutation
boundaries remain. The host shares checked immutable executable images between
artifact preparation, profile and launch checks within the same startup.

The 60-second cold-start target is recorded separately from startup authority.
A progressing startup may finish within the existing preopen/adoption deadlines
and reserved 6300-second tail; it is not killed merely to turn a missed target
into another full reopen. Record a missed target honestly, keep the two-epoch
observation bounded, and continue with those same services when current checks
permit. No speedup is inferred from source changes alone.

Run4/r7 completed native preopen and lease adoption in **106.498 seconds**. The
60-second target was missed. Its measurement collector then rejected valid
processes because it compared integer start ticks with the launcher's string
records. The failure occurred before any commit samples or Claim query, but was
only surfaced after history/provider/Core setup. The collector now uses the
existing string identity, has a real local-process refusal regression, and
surfaces terminal failures before later expensive setup. Preserve the failed
report; do not relabel it as a two-epoch measurement.

Normal Run4 cleanup left all 356 recorded native PIDs absent. The stopped signed
tip is H4081; its small read-only checkpoint lookup took 0.067 seconds, and the
terminal inventory read zero continuity-journal bytes. With the unchanged
6300-second completion forecast, H4081 leaves no block for another startup under
the 4607 monitor bound. Do not repeat that known-failing path. The final allowance
under the existing five-run decision needs a separately recorded, authenticated
height successor; earlier permits, clocks, hashes and financial uncertainty stay
unchanged. This preparation does not start that allowance.

The owner's current testing order is **one block, one epoch, two epochs, then
advanced tests**. For Run5's authenticated five-block profile, the controller
checks cumulative 1, 5 and 10 consecutive committed blocks, with cumulative
36-, 90- and 180-second budgets. Each successful stage retains a small receipt;
the first failed stage stops before history, provider, Core owner or wallet setup.
The same native processes continue into the next stage and the original payment
only after all three gates pass. The former background-observer overlap is
removed. Local RPC commit observations remain distinct from the required final
independent signed replay. No new chain or duplicate journal scan is introduced.

Paged staking materialization now retains one `encode_with_hash` result for both
persisted bytes and the state-hash contribution, removing the second full audit
of the identical state. External decode/open checks and checks after actual
mutations remain. Runtime savings are not yet measured.

Run5/r8's fixed successor preserves the original permit as its authenticated
parent and binds the actual installed Run4 clock and stopped H4081 checkpoint.
It allows native/monitor heights 5120/5119, keeps 14 handovers and the
10800/10200/600-second allowance, and preserves the original descriptor,
configuration, genesis, Claim candidate/proof, terms and uncertainty. Earlier
canonical state bytes stay unchanged through H4081; the successor is encoded
from H4082. Store and wallet records append distinct Run5 entries, including
the observed earlier wallet leases or their absence. No generic height increase
or new financial/proof slot is introduced.

Providers and Core readiness do not consume the retained-history service.
Create its corpus at the first wallet step's actual cut, instead of creating an
earlier corpus and rebuilding it after startup advances the chain. The corpus
builder reuses the already parsed block header. Current policy, service, source
and financial authority checks still apply at their effect boundaries. Explicit
sandbox metadata copies include required predecessor selection/clock/roles, so
continuation does not depend on leftovers from an earlier service mirror.

The corrected Run5 probe completed one/five/ten committed blocks in
12.017/60.073/122.167 seconds. Its weighted quorum check authenticates the current
validator vector and requires more than two thirds voting power; two signatures
can suffice for this profile. Reuse this completed block/epoch evidence for the
unchanged consensus path. Startup activation and current authority are checked
freshly. The report remains distinct from final independent signed replay.

The subsequent original-continuation phase exposed repeated provider payload
audits: two provider domains accumulated 1.294 TB of logical reads before normal
stop. Scalar private facts and public inclusion checks can each reach a fresh
provider observation. Reconciliation now groups its existing bounded operation
page through one immutable private snapshot and one public inclusion batch,
retaining authority checks before/after and ordinary checks at mutations. The
small signed fixture establishes parity and relevant refusals; runtime savings
on retained state remain unmeasured until the next necessary continuation.

Five further prospective allowances are separately authorized. A bounded v7
clock maps ordinals 6 through 10 to r9 through r13, preserves the installed
Run5 permit and 5120/5119 bounds, and separates consumed allowances from the
actual installed predecessor. Earlier clocks, UNKNOWN, proofs and financial
inputs remain immutable. No allowance begins during offline implementation,
checks, review or stopped inventory. The next necessary run reuses the passing
block/epoch gates rather than repeating them.

Run6/r9 reused those gates and stopped normally at provider startup after two
provider domains accumulated about 396 GB of logical reads. It had not reached
Core, history export or the wallet continuation. The reached multiplier was
startup inventory: each bounded object or certificate batch repeated a full
payload audit. Wallet reconciliation batching cannot fix that earlier path.

Current-local startup inventory now uses one finite request per provider domain.
The existing write lock, complete physical/metadata/accounting audit, current
capability checks and WAL barrier cover the whole request. The payload bytes
already checked by that audit are emitted in bounded provisional frames, along
with signed catalog pages and historical certificates. The client returns an
inventory only after the complete frame and exact catalog/receipt/count checks;
EOF or failure cannot yield a partial trusted result. This adds no cross-request
authority cache. Ordinary endpoints retain their existing explicit path, and a
failed current-local stream never falls back to repeated scans.

Only identical, fully verified terminal certificates from both domains survive
as immutable historical DATA during discovery. Pending and absent observations
are discarded before any reconciliation; those operations retain fresh scalar
checks and mutations. A pending ID therefore does not make all later completed
IDs repeat full audits. Startup logs report each scope's exact payload bytes and
elapsed time. The retained runtime benefit is not established by a small fixture;
measure it at the next necessary continuation without repeating block/epoch
smoke checks or scanning the stopped journals.

The genuine socket regression uses three 64-byte objects, multiple catalog and
transaction frames, and asserts exactly three payload readbacks and 192 emitted
payload bytes. It passes in 0.65 seconds, including incomplete/corrupt/foreign
authority refusals. The existing signed-certificate regression passes in 0.017
seconds with complete–pending–complete history and crossed-history refusal. These
are scoped payload measurements, not whole-process I/O ceilings.

Artifact selection, the S08 manifest and original worker checks share the same
process-local immutable image receipt. Role aliases and hard links reuse one
verified read of that inode; another inode or a changed image requires its own
validation. Build manifests, current context, owner/mode, expected digest and
deadlines remain checked. The tiny artifact cases exercise both loader orders,
changed bytes, replacement and crossed identity without opening retained binary
objects.

Before binding the private Core supervisor control socket, a refused connection
may remove only that fixed, privately owned, unchanged socket inode. Live or
uncertain endpoints and owner/wallet sockets remain untouched. A clean probe
connection that sends no command or descriptor does not stop the live supervisor.
This handles a retained control socket after interrupted supervisor cleanup.

After the original S08 Claim and its exact payout audit complete, use the explicit
`prepare-operational-tail` / `resume-operational-tail` entrypoints with the next
remaining finite run ordinal. Pin and reuse the completed Claim, payout snapshot,
and original onward approval; query that same onward command before ordinary
Continue. A dispatch marker without a retained outbox still refuses. This path
does not issue another Claim, replace the onward request, or repeat completed
snapshot imports. New capture labels bind the prospective slot's deadline while
preserving the old captures and financial command. Incomplete snapshots retain
their original authenticated cut. Once all financial observations are complete,
only the missing final signed replay runs.

The fixed tail height successor retains the Run5 permit and the installed Run8
clock as predecessors, with native/monitor limits 6144/6143 and the same 14
handover ceiling. Its expected activation checkpoint is H4961; historical state
bytes through that height retain their earlier permit. Stopped database point
reads are only preflight hints. The normal single writer reopen must authenticate
the checkpoint and reject staged or pending transitions before activation; the
existing Comet handshake then reconciles its retained H4962. No signing journal
scan is added to stopped inventory. The remaining forecast excludes the completed
Claim/payout and retains 3000 seconds for onward/intakes, 600 for final accounting
and replay, plus the separate startup and cleanup reserves.

Comet may retain block H4962 while its application is still committed at H4961.
Its startup handshake replays that block before the RPC listener starts. The
final slot selects a separately pinned observer that reads the two retained
public block/validator records for this one typed successor block. It applies
the same hash, time, app-hash, validator, signature and evidence checks as RPC;
missing or altered records refuse. Later blocks use normal RPC. Original
genesis and history verification keep the original observer and signing state.
The focused real Comet handshake test covers this recovery with RPC absent;
do not repeat a full native launch merely to test the transport correction.

Restored-wallet recovery authenticates the original helper's pathname as well
as its bytes. Select the captured `runtime.json` artifact pin and mount that
same path into the Core view; a same-byte `native/bin` copy is not an equivalent
recovery identity. Before another expensive continuation, construct the actual
restored owner configuration and exercise the runtime's existing worker-pin
check offline. A successful SDK/profile check alone does not cover this join.

The ignored S08 `swaps_s08_sdk_restored_config_and_guarded_onward_preflight`
check additionally uses the existing guarded wallet reader for a single local
audit and exact original-command observation. It cannot write the selected
wallet, start providers or issue a command. It reports dispatch, retained
outputs, pending publication, input locks, amounts and saved policy horizons,
then verifies the selected head and publication marker stayed unchanged.
Ordinary Contact's saved creation ID is distinct from its owner workflow ID;
bind both through the same native command instead of assuming equality.
These local facts do not establish fresh provider authority or public input
nonconsumption. Keep normal current checks and the dispatched-without-outbox
refusal before any financial continuation; the diagnostic grants no recovery
permission. Reuse its unchanged results rather than launching a network to
rediscover the same refusal.

The separately approved original-Transfer continuation uses typed slot 11/r14,
clock v8, and exactly 7200 seconds (6600 actions plus 600 cleanup). Its owner
amendment and original preparation receipt are pinned independently. Preserve
the historical clocks, 14-handover ceiling and 6144/6143 heights. Finish offline
profile/configuration work before the first selected live service launch starts
this one clock; live provider/public reconciliation belongs inside it.

Startup deadlines must use the selected remaining-work forecast too. The r14
onward-only tail is 3600 seconds (3000 onward/intakes and 600 final accounting
and replay), not the historical 6300-second Claim tail. Retain the separate
300-second post-node startup reserve and 600-second cleanup reserve. The first
r14 launch exposed this stale reserve before any native node or provider
started. A narrowly bound controller correction may continue only that same
clock after verified orderly cleanup; it does not renew time, issue another
financial command or restore a consumed reconstruction capability.

The r14 node launch must pair ordinal 11's master digest with
`s08-original-transfer-owner-amendment-r14.json`, not the older five-further-runs
file. The production evidence constructor and its focused file/hash test cover
this join. A fixed executable cannot replace the node pinned by an already
started clock's immutable selection: preserve that failed selection and stop
rather than overwrite its artifact, rewrite its clock, or silently select a
successor. The failed r14 startup reached this refusal before opening a writer;
no engine, provider, onward worker or reconstruction capability was started.

Recovery keeps the original Contact owner command, native command and distinct
creation ID. Compare the immutable preparation digest with the original guarded
receipt, while deriving the current head and ownership immediately before
atomic one-use consumption. The serving actor answers the exact original query,
receives typed recovery DATA through its private handle, then processes the same
Continue. It first reuses an exact retained candidate with zero new proofs.
Missing output after dispatch remains guarded for ordinary callers; partial or
crossed retained results and consumed grants never authorize another proof.

Completed selected-job results are retained in the existing encrypted auxiliary
records before adoption checks or orderly cancellation. This inactive DATA uses
the held writer lock and authenticated local identity/selector, changes no
financial head, and grants no publication authority. Exact ticket and output
bindings reject a late original result after another generation is selected.
Stop prevents further handoff, drains available results, and gives unfinished
workers only a bounded grace; unfinished work remains UNKNOWN. An unobserved
hard crash is never proof of nonexecution. Later adoption/protection/publication
still requires current authority, policies and unspent inputs; each seal exchange
is clipped to the original absolute parent deadline.


S08-NS1 selects one closed ordinal-12/r15 time-and-artifact successor (clock v9).
It preserves failed r14 clock/selection/cleanup and the original Transfer amendment
and preparation receipt. Its financial master and native-command keyed one-use
reconstruction record remain r14's; its separate prospective time-owner record
cannot replenish that permission. The installed predecessor remains ordinal 10,
because the failed r14 nodes refused before opening writers. The initial selected
checkpoint is H5001. No general renewal or arbitrary next slot is supported.

Prepare with `prepare-original-transfer-successor --run-ordinal 12 --roles <checked-roles>`
and execute with `resume-original-transfer-successor --run-ordinal 12` through
`scripts/swaps-s08.py`, using the retained root. Complete affected builds, focused
checks, independent delta review, actual selected-metadata node preflight and
restored helper/configuration checks before execution. The new 7200-second clock
(6600 actions plus 600 cleanup) starts at the first selected live service launch.
Keep the 3600-second onward/accounting tail and separate startup reserves; reuse
original Claim/payout evidence and reconcile the exact original onward operation
before any permitted reconstruction. The six requested stage durations describe
necessary execution, with pure proof time separate and overlaps explicit.

This successor removes no financial guard. It reuses existing immutable selection,
clock, effect-lease and recovery records rather than adding another journal or a
renewal service. Historical r14 records remain immutable.


The first r15 node reopen exposed a separate durable-store omission: effect-lease
keys existed only for ordinals 2 through 10. The explicit 11/12 keys and focused
persistence/reopen regression preserve the existing key prefix. Its failed
135.609-second startup and zero-overrun cleanup remain retained.

The one closed `prepare-original-transfer-store-correction` /
`resume-original-transfer-store-correction` route uses `--run-ordinal 12 --root`
with the exact retained root (and `--roles` for preparation). It selects separate
`r15-store-corrected` artifact/reader records, pins the failed clock, selection and
cleanup, and uses the same original r15 absolute clock. Corrected execution
identity is checked separately from the original financial clock-selection digest.
The v9 parser, installed predecessor, recovery-grant schema and original one-use
consumption remain unchanged; this route grants neither time nor reconstruction.


R15 closeout retained further controller failures: create-only updates of the
six-duration table and fixed capacity-report path, plus rejection of the two
pinned host-correction variables at the private Core supervisor boundary. Timing
updates are now atomic and non-authoritative; capacity reports use the existing
selected-attempt path. The supervisor accepts those two variables only for the
exact selected host pin. Actual writer, CLI dispatch and supervisor-envelope
regressions cover these observed paths. Authority records remain create-only.

Current matched measurements support a 500-second startup forecast: native
startup 156.284 seconds, provider initialization 121.859 seconds, and measured
artifact/profile/Core setup within the remaining envelope. The final retry's
native startup was 162.101 seconds. Keep the 3600-second onward/accounting tail,
300-second post-node scheduling reserve, original absolute cutoffs and cleanup
reserve. Do not substitute these component measurements for completed payment
or replay evidence. The final capacity-report fix was checked offline after
cleanup; no subsequent live financial execution was selected. Original onward
reconciliation, proof/protection/publication and final accounting/replay remain
incomplete. Another allowance or reconstructed payment is not implied by the
published fixes; retain the original unused financial permission and UNKNOWN.

S08-NS2 is one separately authorized closed ordinal-13/r16 time/artifact
successor, clock v10, with 7200 total seconds (6600 action and 600 cleanup).
Its predecessor is the actually installed ordinal-12 clock, not the earlier
ordinal-10 setup. The current stopped signed checkpoint is H5012; the older
H5001 receipt remains historical. Preserve both original and corrected r15
selections. The financial master and native-command keyed reconstruction quota
remain the original r14 records; this successor grants no additional proof.

Use `prepare-original-transfer-successor --run-ordinal 13 --roles <checked-roles>`
and `resume-original-transfer-successor --run-ordinal 13` through the retained
S08 controller. Finish the real Store append/reopen, CLI/broker/guest envelope,
restored helper, repeated telemetry/capacity, selected-artifact and stopped
inventory checks before the first live launch starts the single new clock.
The broker and guest rehearsal uses the same receiver functions as production
with a bounded no-wallet executor; its disposable namespace fixture does not
establish retained financial acceptance. Repeated capacity captures append
distinct attempt files, and financial capacity checks still fail closed.
Keep the measured 500-second startup and 3600-second remaining tail forecasts,
with the 300-second post-node reserve within startup and 600 cleanup separate.
The original onward operation must reconcile first; exact retained results or
inclusion require zero new proofs. Collect the six stage durations only during
necessary execution. Simplification: extend existing finite paths and fixtures,
without a renewal framework, second financial journal or replacement payment.

NS2 reached actual ordinal-13 native adoption and provider readiness, then the
same original Transfer Continue returned `AUTHORITY_GUARDED`. Its remaining
read-only queries did not establish candidate progress. The attempt is closed;
no further live continuation is selected. Controller cleanup stopped the owned
services with zero overrun. The private PID boundary refused host-side actor
Stop, so controller shutdown was used and no terminal actor report was produced.
Keep the old worker UNKNOWN, the shared reconstruction consumption unresolved,
and all locks/records retained; do not infer an unused permit or zero new jobs
from the missing report. The onward receipt, final accounting and independent
signed replay remain incomplete. See the current S08 support report for the
measured scopes; do not restart or recheck the closed window without new authority
or materially changed evidence.


### S08-DIAG1 offline diagnosis and orderly Stop

DIAG1 supplies no retained service restart, clock, effect lease, reconstruction,
Continue or payment authority. NS2's original financial scope and UNKNOWN evidence
remain retained. Its archive-helper receipts identify the immediate refusal:
both pinned helpers were killed at their shared 60-second verification deadline
(`Verifier::verify_before` timed-out completion guard). That maps through
`Poisoned` and `PersistenceUncertain` to public `AUTHORITY_GUARDED`; it does not
establish expired financial time or missing approval. The verification deadline
and all financial checks remain unchanged. The retained receipts do not identify
why helper work exceeded that budget, or distinguish the failed policy-floor
selection from an attempted consumption selection.

The existing `swaps_s08_sdk_restored_config_and_guarded_onward_preflight` diagnostic
uses a guarded exclusive local head and protected read lease, with complete
index/domain checks and unchanged head/marker checks. It now classifies the
original-native-keyed retained/selected consumption pair and the retained
result/outbox independently, including on a broader projection failure. Expired
consumption records are authenticated historical DATA, never a recreated permit.
The supplied metadata target is not a claimed tip: `selected_replay_height` comes
from the authenticated selected head. Current provider authority, public inclusion
and spending permission are not checked. Keep the private report local.

Closed internal `PNDR_CONTACT_RECOVERY` stages distinguish original lookup/Query
association, request/preparation checks, paired consumption commit/readback,
post-consumption refresh/deadline, queue and response. They preserve errors and
check order, carry no private payloads, and are not evidence of durable consumption.

Orderly Stop follows the active authenticated supervisor/guest request connection
into the serving PID namespace. Only the closed `owner_stop` control is accepted;
the guest invokes the exact owner's existing authenticated IPC Stop. Long logical
paths still use pinned path/inode checks, and `SO_PEERCRED` still refuses foreign
or PID-zero peers. Stop gets one finite 15-second cleanup grace independent of the
financial action cutoff; duplicate Stop cannot reset it. The controller waits for
the terminal executor response before tearing down services. A missing terminal
response remains a failed shutdown, even if process cleanup succeeds. Existing
completed-result retention is reused; no replacement retention mechanism is added.
Retained-wallet continuation, full financial integration and final S08 replay
remain outside DIAG1 authority.

The completed DIAG1 guarded audit authenticated local wallet H4695/generation125:
`ABSENT_PAIR_VERIFIED_AT_LOCAL_HEAD`, separately result `ABSENT`, with original
40-CEC reservation/scope intact and no outbox, protection, frames or pending
publication. Head and marker stayed unchanged. These are local DATA facts; old
worker UNKNOWN and NS2 new proof count UNESTABLISHED remain. Public inclusion,
provider freshness and current spending authority were not checked. A later
exact-original continuation requires separate explicit authority, fresh current
checks and resolution of the archive-workload timeout; no replacement grant or
live window was created. Focused component checks and the disposable long-path
Stop rehearsal passed; full retained financial continuation/replay was not run.

### S08-DIAG2: bounded immutable archive audit DATA

DIAG2 selects offline archive inspection only. It grants no retained startup,
owner activation, Continue, financial reconstruction/proof permission, clock,
lease, live artifact adoption, main merge or S09. Reuse DIAG1's unchanged Stop and
local consumption evidence at its original head; local absence, old-worker
UNKNOWN and an unestablished NS2 proof count remain distinct from authority.

The failed NS2 roots each retain one `input.native` and one failed status. Their
archive bytes agree. Recover the complete request from the authenticated target,
retained source head/private descriptor, original context/wallet and age identity.
The native command kind is **not** the rooted-private format tag: the producer in
`joint_head` selects kind 1 when the public record is unchanged, otherwise kind 2.
A reconstructed canonical frame is not a retained original stdin capture. Keep
missing bindings and representative requests explicit rather than substituting a
bootstrap target/source pair.

The helper's publication audit now uses a temporary immutable DATA reader for its
runtime domains, retaining the owning guarded Joint lease and the exact selection
checks at both edges. The reader has no writer, history overlay, publication
budget or export capacity. Its bounded object table reuses authenticated decrypted
bytes only inside that one audit: at most 8192 objects and 8 MiB of zeroizing
plaintext. First reads hash/decrypt and validate the complete envelope. Reuse opens
the same no-follow 0400 object and checks device, inode, length, mode, owner, link
count, modification time and change time including nanoseconds. Rewrites or
replacement fail closed; envelope schema/wallet/context and all domain validators
still run. Above the soft table bounds, reads retain complete validation without
reuse. Nothing survives into another request or writer.

The matched workload showed repeated workflow/swap object decryption and reads;
merely switching to an immutable reader did not materially reduce runtime.
Keep complete restore passes, index/blob/key/domain audits, parent/retention and
ancestry checks, archive hashes, durability, descriptor equality and independent
helper execution. No necessary audit or fsync was removed. Do not broaden this
DATA scope into a live-state or cross-request acceptance cache.

The parent explicitly enables `CEC_PNDR_ARCHIVE_TIMINGS=1` in its cleared child
environment. Direct helper invocations retain their quiet-stderr contract unless
that diagnostic variable is selected. Closed helper stderr stages record wall
time and process CPU and `/proc/self/io`
counters without payloads. Counters are cumulative; subtract stage endpoints and
keep nested/overlapping stages separate. Binary stdout is unchanged. Parent status
records separate frame preparation, spawn, pipe delivery and successful result
parsing. Both children still share the same absolute production 60-second bound,
including comparison and final immutable-reader checks; they each use Rayon4.
Cargo16 is a separate build budget.

`pndr_archive::genuine_reader_adoption_tests::archive_component_pair` is an ignored,
non-authorizing DATA seam for an explicitly supplied private request, pinned 0500
helper and fresh private scratch root (`CEC_ARCHIVE_COMPONENT_REQUEST`,
`CEC_ARCHIVE_COMPONENT_HELPER`, `CEC_ARCHIVE_COMPONENT_ROOT`). Optional
`CEC_ARCHIVE_COMPONENT_DESCRIPTOR` supplies an independently checked private
reference. It calls the production parallel subprocess join and final pinned
reader/deadline checks, then discards the completion. It does not construct live
reader-adoption authority. Run with a read-only retained filesystem and only fresh
private scratch writable; preserve all original evidence. A separately capped
single-helper diagnostic (at most 180 seconds) cannot satisfy paired readiness.
See the matching support S08 SUMMARY for actual artifacts, measurements, refusals
and remaining live selection requirements. No helper timing is a live-stage or
proof-generation duration.

### S08-NS3: checked adoption and the original Transfer

The submitted closeout v0.3.0 goal authorizes one closed ordinal-14/r17 successor,
clock v11, with 7200 total seconds (6600 actions and 600 cleanup). Its installed
predecessor is ordinal 13/r16. A bounded stopped public-data check independently
verified committed H5075 on all four validators; this is distinct from the old
lease's H5012 activation checkpoint and the last-signed metadata. Normal locked
reopen still authenticates the retained history before effects.

Use `prepare-original-transfer-successor --run-ordinal 14 --roles <checked-roles>`
and `resume-original-transfer-successor --run-ordinal 14` with the retained root.
Preparation requires the separate prospective NS3 owner record, exact prior
clock/selection/cleanup, unchanged original r14 financial master and preparation,
and current stopped inventory. No previous clock, selection or consumption row
is overwritten. The 4100-second restart forecast remains 500 startup (including
300 post-node), 3000 onward/intakes and 600 final accounting/replay; cleanup is
separate. The 14-handover, 6144/6143-height and signed service/policy limits remain.

Before starting retained services, run the actual selected reader-adoption test
`s08_reader_adoption_selected_archive_two_invocations` on the pinned authenticated
DIAG2 kind-1 generation125-to126 request and independent full-audit descriptor.
It reads the selected paths, roles and adoption, checks the original context,
pins both immutable helpers in separate scratch roots, calls `Verifier::verify`,
compares the reference and discards the completion. The shared 60-second bound,
Rayon4 per helper and both full audits remain. Compile affected successor readers
beforehand and verify their new clock/grant/paired-consumption DATA through actual
archive/domain readers in disposable encrypted scratch; the old helper's success
on pre-successor DATA alone does not establish that compatibility. Keep all
retained files read-only during these checks, with the explicit
`CEC_S08_READER_GENUINE_SCRATCH` path beneath the only writable scratch mount.
The `contact_ns3_disposable_archive_selected_helper_accepts_complete_rows` fixture
uses the pinned DIAG2 archive as its cryptographic DATA source because the original
master fixes the real payout nullifier and preparation. It appends only absent
rows in a fresh guarded copy and invokes the selected helper; no retained writer
or financial permission is consumed. Reuse unchanged DIAG1/DIAG2 refusal
and Stop evidence instead of repeating their campaigns.

The running owner must first reconcile the exact original command, shared quota,
retained results/publication and current public input state. Reuse exact retained
bytes or inclusion with zero new proofs where possible. Only the same original
at-most-one reconstruction authority may continue; old local absence, UNKNOWN,
missing reports and time succession cannot replenish it. Capture the six actual
durations with nested archive/proof/protection work separated. Use the DIAG1
authenticated in-namespace Stop and retain the terminal actor report before
teardown. A conclusive refusal closes this one attempt; there is no automatic
renewal, replacement payment, main merge or S09.

Simplification: extend the existing finite paths and append/reopen fixtures,
and reuse the existing selected wrapper and encrypted records. No renewal
framework, second financial journal or extra proof capability is introduced.

The initial r17 controller construction stopped at the lab selection-path check,
before any retained service or clock. Preserve that selection and its successful
offline reader checks. One fixed prestart correction selects `r17-checked`
selection/roles/adoption/stopped records, with the same absent `started-r17.json`,
original NS3 owner and financial master. Its immutable correction record pins the
failed selection and refusal; it grants no time or reconstruction. Check the
actual normal lab loader and publication effect-clock guard before starting.
The checked loader rehearsal then caught a JSON encoding mismatch in its new
adoption digest check: use compact sorted JSON without a newline, as the existing
producer and Rust reader do. Its fixed `r17-final` selection retains both earlier
selections and correction records, and still uses the same single NS3 clock and
financial master. No retained service or clock preceded these DATA refusals.
The later fresh-handoff check exposed an added duplicate profile query in the
lab selector. Remove that duplicate; retain the original bounded fresh handoff
and its full checks. `r17-ready` binds this pre-clock refusal and preserves all
earlier selections, with the same original NS3 clock. The real preflight now
exercises selection, SDK profile validation **and** fresh handoff together.

### S08-NS4: confirmed-transfer receiving and immutable replay

The submitted closeout v0.4.0 goal selects one prospective ordinal15/r18 window:
7200 seconds total, 6600 actions and600 cleanup. Clock v12 binds the installed
NS3 clock, actual stopped H5599 checkpoint and confirmed original Transfer.
The financial master and consumed reconstruction remain historical DATA. No
ordinal15 financial recovery grant is supported. Native6144/monitor6143 and14
total handovers remain independent limits; a run ordinal is not a handover count.

Use the closed `prepare-intake-only-successor` and
`resume-intake-only-successor` entries with `--run-ordinal 15`. They require the
original request/result/input and consumed-pair joins before receiving work.
Missing or crossed evidence refuses; it cannot select the payment tail. The
receiving actor refuses outgoing commands and background financial work, while
normal incoming validation, protection and publication remain enforced.

The offline `swaps_s08_ns4_guarded_data_preflight` reads the selected Bob/Alice
heads under their guarded read leases and writes a new private report selected
by `CEC_SWAPS_S08_NS4_DATA_REPORT`. It checks original consumption/result DATA,
Alice's cursor and frames, pending-publication presence and unchanged sources.
Pending payloads require reconciliation through their normal exact receiving
path. Offline DATA never supplies current publication authority.

Stop derives the active owner from the checked request and binds its phase,
session and actual socket identity in the guest PID namespace. Owner0 receiving
and any selected owner2 observation use the same authenticated route. Preserve
peer/path guards, available results and the single nonrenewable15-second cleanup
grace. Reserve drain headroom before cutoff; synchronous audits retain their
full bounds. Missing terminal reports remain unknown.

H5477 is the shared observation candidate, distinct from stopped H5599. Reuse
Bob's complete snapshot/audit only with matching independently signed H/H+1
replay and original transaction inclusion. Resume only missing Alice/Carol
observations, without rewinding selected state. Immutable replay uses the
supported generator `__replay` DATA entry with the selected tail permit and a
finite1800-second bound; it grants no service restart or writable-owner open.
Stop live dependencies before offline replay/report work. Keep all failed
attempts and their clocks, including NS3's missing Alice terminal report.

Simplification: the new entry removes completed funding, Claim, Transfer,
reconstruction and Bob intake from execution; it reuses existing receiving,
snapshot, external-accounting and signed-replay checks. Remaining-stage budgets
come from retained measurements and explicit uncertainty, never the superseded
4100-second whole-payment forecast. Component tests, actual cutoff/Stop and
selected-reader checks precede the sole live window. The support S08 report
records their actual scope and the final acceptance result.

The first NS4 Journey preflight refused before any clock or retained service:
its full signed replay result exceeded a metadata-only1 MiB pin bound. The
checked preparation uses the existing64 MiB capture bound for that replay only.
`r18-checked` selection/roles/adoption/stopped records bind the fixed prestart
correction and preserve the rejected unsuffixed records. The same absent
`started-r18.json`, owner instruction and consumed financial lineage remain;
this correction supplies no additional time, reconstruction or financial grant.

### S08-DIAG3: isolated provider reopen only

The stopped q/sb database has263 secure regular files:181 archived RocksDB info
logs and82 other files. The original `verify_db_files` total256 limit rejects it
before DB open. RocksDB11.8.1 rotates info logs on open and defaults to retaining
1000; these diagnostic files are distinct from WAL, MANIFEST, CURRENT, OPTIONS
and SST. Provider options now select that1000 retention explicitly. Preflight
keeps the existing256 budget for other files (including current LOG), plus at
most1000 exact `LOG.old` / `LOG.old.<decimal-u64>` archives. Every admitted entry
still requires a regular non-symlink file, current ownership and0600; roots remain
0700 with no-follow traversal. At most1256 entries pass. The extra archive slot
beyond normal999 archives permits one pre-purge rotation. Repeated failed opens
or deletion failures can exceed this finite local admission policy; it is not a
promise to admit every recoverable RocksDB directory. No originals were cleaned.

The focused selector is `--lib db_file_tests` in
`experiments/pndr-mailbox/Cargo.toml`, with the standing Cargo16, release, locked,
offline build policy and compatible target. The ignored
`store::reopen_component_tests::retained_copy_complete_reopen` is DATA only and
requires a private-copy marker plus explicit diagnostic selection. It invokes the
production domain reopen/full audit and compares a length-delimited digest of
every logical key/value before and after. Its test-only phase counters separate
config, metadata, writable scratch DB open and full audit. Never point it at an
original writable namespace: use the existing read-only-host bubblewrap pattern,
private PID/user/network namespaces and a complete independently authenticated
copy mapped at the original logical path. Preserve all WAL/diagnostic files,
config, seed and copied clock; record inode/device/ctime/path differences.

Use finite process/output bounds and reap the component. Bound stdout/stderr in
the collector; a process-wide file-size limit also limits RocksDB recovery writes
and invalidates the experiment. Copies and recorded logical time grant no service
authority. DIAG3 selects no provider listener, Core/owner actor, live artifact
adoption, clock/lease, financial action, replay rerun or next execution allowance.
The maintained support S08 report owns actual outcomes and timings; the six
historical live-duration rows and incomplete financial acceptance remain separate.

### S08-NS5: corrected provider and the missing receiving tail

The submitted closeout v0.5.0 goal selects one prospective ordinal16/r19,
clock v13, through the existing `prepare-intake-only-successor` and
`resume-intake-only-successor` entries with `--run-ordinal 16`. Its predecessor
is the actually installed ordinal15/r18 clock, authenticated post-NS4 stopped
inventory and signed H5599 checkpoint. Preserve every earlier record. The
7200-second allowance (6600 actions plus600 cleanup) starts immediately before
retained services, after offline checks, review and artifact verification.
No ordinal16 financial recovery grant exists; reconstruction remains consumed.

Select the frozen corrected DIAG3 production coordinator as both `provider` and
`current_discovery`, with its actual compilation origin and exact source closure.
Its domain children use that same executable. Inspect metadata across all twelve
selected provider namespaces before launch; retain full normal locked startup
audits. Reuse DIAG3's complete copied-domain reopen and record equality; do not
repeat its campaign or manually remove RocksDB logs. Rebuild only the operational
clock/selector/reader consumers invalidated by the new finite slot.

Reuse the exact confirmed original Transfer, Bob's H5477 snapshot and the
independent H5477/H5478 replay with unchanged corpus/context/verifier/result
bindings. Finish Alice's original39-CEC receipt/protection/normal reopen and
eligibility, Carol's matching observation, and native/external accounting.
Receiving publication requires current authority independently of accounting at
an earlier cut. Never rewind a wallet, repeat the Transfer or issue a new proof.
Use authenticated active-owner Stop and collect actual terminal counters.

The starting forecast remains5030 action seconds plus600 cleanup; Alice1800 and
Carol1500 remain uncertain intake allocations. At stopped H5599 the monitor6143
limit leaves544 blocks, nominally6528 seconds. Four validators,12000ms/five-block
cadence, native6144,14 total handovers, signed policies and service horizons are
unchanged. Recheck the full unfinished tail against live bounds at its existing
boundaries. A conclusive refusal closes this single attempt without renewal.

Simplification: extend the existing finite receiving route and reuse corrected
provider bytes and completed financial/replay evidence. No new scheduler, repair
path, recovery capability or general renewal mechanism is introduced.

The missing final Bob Abort observation reaches the maintained Bitcoin tip/MTP
freshness checks. NS5 alone may use the existing six-block real regtest refresh
when those actual predicates are stale; record before/after heads and fixture
blocks separately. This dependency grants no trade transaction signing/broadcast
or term/mocktime change. Its request is checked before any refresh.

NS5's preclock Store fixture caught an omitted ordinal16 metadata key; the exact
key and fixture sequence were corrected before retained services. The first
unused reader-adoption sidecar remains frozen. The corrected build selects only
`reader-adoption-r19-store-fixed.json`; r19 selection/roles and its single absent
clock retain their original names. This offline correction grants no new window.

The actual NS5 SDK rehearsal also caught a retained-helper qualification range
ending at15. Extend that qualified observer selector through16 and cover both
receiving slots in its existing role-crossing regression. The new checked
selection/roles/stopped/adoption files use `r19-checked`; rejected unsuffixed and
Store-fixed packets remain retained. The owner instruction and absent
`started-r19.json` remain unchanged. A public signed-checkpoint receipt's group
write permission was removed (0664→0644), with unchanged pinned bytes; no provider
metadata or runtime database/journal was normalized.

NS5's sole live attempt ended conclusively at Alice owner0 start,
`ACTOR_START / PNDR_OWNER_CONFIGURATION`, after native/provider startup passed.
No receiving actor was accepted, so its monetary-worker terminal counters are
NOT_RUN; older NS2/NS3 unknowns stay unchanged. The selected clock is closed even
though its wall deadline had unused time. Preserve the exact failed snapshot and
retained state; no restart, new allowance or runtime correction follows this
result. Signed stopped H5623 is distinct from reused accounting H5477/H5478.
The support S08 SUMMARY records actual durations, cleanup and remaining gates.

### S08-DIAG4: original receiving configuration, offline only

NS5's exact Alice config is the saved **service-view** copy, not the older
similarly named top-level file. Its production path reaches
`PndrOwnerServices::check_selected_original_services`, then reads the selected
owner's `original-recovery-kit` before verifying local archive authority. The
NS5 p/r namespace omitted that immutable input. The resulting `WALLET_IO_ERROR`
was mapped by service construction to `PNDR_OWNER_CONFIGURATION`; expiry,
provider corruption and missing financial permission were not that refusal.

`original_receiving_local_mounts` now supplies each original owner's own kit
read-only alongside its enrollment and provider configurations. It does not
change the original kit, share Bob's identity, enable an outgoing operation or
relax archive-authority verification. Closed internal stage/reason attribution
identifies the failing boundary without logging private values or paths.

The test-only `preflight_receiving_configuration` shares production's mode checks
and after-genesis constructor composition: runtime worker/pin conversion,
owner/context/enrollment checks, service construction, supplemental reader
attachment and local release selection. Production calls the same composition
at its original position, with setup leases and all later wallet/current-authority
checks retained. The offline check creates no lease, wallet, actor or transport.
Its caller must authenticate genesis with the real immutable loader and isolate
all retained data read-only, mask original filesystem endpoints, and isolate
network/PID/proc aliases. A new diagnostic executable is not an adopted SDK;
`Run::load`'s actual-executable check remains intact.

The receiving paths are original Alice and Carol. The separate exact Bob Abort
uses `config(1, target, true)`: its change route has no discovery worker, so this
constructor does not enter capacity IPC. Offline admission requires the fixed
restored layout, explicit matching original trade and no discovery/plan/bootstrap
or continuation capability. A Bob receiving snapshot is a different route and
is not admitted by this offline boundary. No constructor result is serialized as
authority or used to skip startup validation.

DIAG4 grants no service restart, receiving publication, live adoption, clock,
proof, reconstruction, Continue or payment. Full archive audits, normal wallet
reopen/reconciliation, current service authority, receiving/protection/eligibility,
Carol's accounting join and Bob's live Abort remain unevaluated here. Reuse the
confirmed Transfer, consumed reconstruction, provider adoption, Bob snapshot,
Stop evidence and H5477/H5478 replay. The maintained support report records the
component checks separately from historical NS5 timing; no new allowance follows.

### S08-NS6: corrected receiving namespace and final accounting

The submitted closeout v0.6.0 goal selects exactly one prospective ordinal17/r20,
clock v14, through `prepare-intake-only-successor` and
`resume-intake-only-successor --run-ordinal 17`. The checked selection, roles,
reader-adoption and stopped-state paths use `r20-checked`; the sole clock is
`started-r20.json`. Its actual predecessor is NS5 ordinal16/r19 and signed stopped
H5623. Preserve that closed attempt and every older clock. The new window has
6600 action seconds and600 cleanup seconds, starts immediately before retained
services after offline preparation/review/artifact checks, and cannot renew.

Use DIAG4's `original_receiving_local_mounts` in the selected runtime and shared
`compose_after_genesis`: each original Alice/Carol receives only her own immutable
kit/enrollment/configuration inputs read-only. Keep receiving state and IPC
separate. Check the actual selected three-role composition: Alice0 receiving,
Carol2 observation and Bob1 exact restored CHANGE-route Abort. The offline positive
checks own no wallet/service authority; normal startup retains full locked archive
and wallet audits and all current authority, capacity and publication checks.
Rebuild only invalidated selected roles, retaining honest compilation origins;
DIAG4's diagnostic executable is not the selected live SDK. Reuse the already
live-verified corrected provider/current-discovery bytes and unchanged DIAG4
refusal/Stop evidence, Bob's H5477 snapshot and signed H5477/H5478 replay.

The confirmed original Transfer and consumed reconstruction are immutable DATA.
Ordinal17 has no financial recovery grant, outgoing Continue, new monetary proof,
payment, reconstruction or swap. Complete only Alice output0/39 receipt,
protection, normal durable reopen/eligibility, Carol's matching observation and
native1039/29/29 plus original external accounting. Historical financial cut5477
is separate from current live receiving/publication authority. Never rewind a
wallet or invoke payment recovery when evidence is absent. One conditional
six-block real regtest refresh is scoped solely to the exact original read-only
Bob Abort after request validation and actual tip/MTP staleness; no external
transaction signing/broadcast or timing change is permitted.

The starting forecast remains5030 action seconds plus600 cleanup, with uncertain
Alice1800/Carol1500 allocations. At H5623,520 monitor blocks nominally provide6240
seconds; live height,14 TOTAL handovers, capacity and signed service/policy limits
can impose a tighter cutoff. Remove only conclusively completed work from remaining
forecasts. Collect the six existing duration categories, separate receiving work
from completed Transfer/reused replay, and require authenticated active-owner Stop
and terminal evidence for every started actor. A conclusive refusal closes this
attempt; retain its exact stage/inner error/durable state and finish immutable
reporting/publication without another live retry or closed-clock check.

Simplification: extend the existing finite intake/record/reader path and reuse
completed financial, provider and replay work. No renewal framework, extra
financial capability or parallel validator is added. The maintained support S08
report owns actual execution results and remaining NOT_RUN/PARTIAL boundaries.

NS6's sole live attempt is now **closed** after Alice's normal receiving startup
reached `REOPEN_PUBLISHED / MISSING_OR_STALE_OPERATION_JOURNAL`, with inner
`OPEN_PUBLICATION / PERMISSIONS` and native op2 `CONNECT Permissions`,
`dispatched=false`. Preserve `ACTOR_START / PNDR_OWNER_WALLET_OPEN`, the exact
snapshot-12 capture and original durable state. No actor was accepted; no new
receipt/protection/reopen/eligibility, Carol observation or final accounting was
established. Do not recheck or reuse its unused clock. Native/provider startup
passed179.373/184.327 seconds; native Stop passed5.104 seconds and signed stopped
H5641 is distinct from accounting H5477/H5478. All owned services/endpoints are
stopped, with zero cleanup overrun. Provider terminal exit1/class7 is retained;
healthy provider terminal completion is not claimed. The current support report
contains full timings, exact artifact identities and the preserved acceptance gap.

The NS6 Store fixture appended the correct seventeenth lease but retained a stale
expected committed count16. Its expected count17 passed in a read-only source
overlay using identical production code. The one-line test correction is committed
after execution; selected runtime bytes remain bound to their original NS6 build
commit. This does not alter or re-adopt any artifact, clock or retained record.


### S08-DIAG5: isolated receiving coordinator transport correction

DIAG5 reproduced the q-only `owner_peer_credentials_allowed` mismatch through
`connect_owner_nonblocking` with genuine ancestor dummy listeners and a private
PID/user namespace. Alice p and Carol r refused `Permissions` after kernel connect
and before application dispatch; Bob q succeeded. Corrected exact p/q/r coordinator
paths pass; an unselected ancestor endpoint still refuses with no request bytes.
Historical NS6 peer credentials were not captured: this is topology reproduction,
not a recovered historical credential sample or live wallet acceptance.

Reuse the existing `pndr_transport::tests::s08_ancestor_peer_connects_only_the_dummy_selected_socket_in_private_pid_namespace`
and long-logical-path fixtures. Both original source/main `.local` trees and host
process-root aliases must remain hidden; only independent private scratch may be
mounted at the selected logical names. Do not run a retained endpoint probe.
Relevant checks are the transport group, `local_socket::tests` and endpoint-authority
file refusals, using Cargo16 and compatible caches. Dummy op2 replies establish
framing only. Signed enrollment/currentness, private modes, canonical/no-follow
paths, pinned inodes, deadlines and the distinct owner-client/Stop guards remain.
The old p PID-zero refusal intentionally becomes positive; wrong UID/negative PID,
other roots/roles/leaves, provider sockets and alias refusals remain negative.

The maintained S08 report owns baseline/corrected timings and provenance. Provider
terminal class7 means `StorageUnavailable`; retained append metadata cannot prove
terminal-event/teardown causality or corruption. No original journal/DB repair,
service/wallet restart, receiving publication, artifact adoption, payment, proof,
reconstruction, successor ordinal or live allowance follows from DIAG5. NS6 remains
closed. Reuse DIAG4 composition/Stop, DIAG3 provider, DIAG2 archive, Bob H5477 and
H5477/H5478 replay evidence where unchanged; do not repeat them for this boundary.

Simplification: extend the existing production predicate and disposable fixture;
no proxy, selectable peer-policy flag, second validator or new test framework.


### S08-NS7: corrected transport adoption and final accounting only

The submitted v0.7.0 goal authorizes one finite ordinal18/r21/v15 intake successor
of closed NS6 ordinal17 and signed stopped H5641. Checked selection, roles,
reader-adoption and stopped-state names use `r21-checked`; `started-r21.json` is
the only prospective clock. Start immediately before retained services, after
changed joins, review and artifact verification;7200 total/6600 action/600 cleanup,
no renewal. Do not reopen a closed NS7 attempt or select another slot.

Actual SDK/wallet compiled dependency closures must include DIAG5's corrected
transport source SHA256 `01bd36ba7ee14c52a96b7cee7e0a03904e4e54199382e3013976ef8829f9c7de`.
Preserve DIAG4's owner-specific read-only mounts and shared composition, all signed
enrollment/currentness checks, exact private pinned endpoints and the separate
owner-client/Stop policy. Reuse the live-verified corrected provider with its own
compilation origin, DIAG5 focused evidence and earlier unchanged optimizations.
Check only changed finite consumers and actual selected artifact/configuration joins.

Receiving-only ordinal18 creates no financial grant: confirmed Transfer and consumed
reconstruction are immutable. Finish Alice's exact39/output0 protected intake,
normal reopen/eligibility, Carol's matching observation and original native/external
accounting; reuse Bob H5477 and signed H5477/H5478 replay where bindings match.
The unchanged forecast is5030 actions (770 startup,1800 Alice,1500 Carol,600
accounting,300 export,60 shutdown) plus600 cleanup. H5641 leaves502 monitor blocks,
nominal6024 seconds; every stage remains subordinate to actual height6143/6144,
14 total handovers, capacity and signed policy/service limits. No socket timing
is a receiving forecast. Remove only conclusively completed work.

Record closed monotonic provider readiness/exit, owner-stage results and dependency
teardown markers. An unexpected provider exit forbids new stages and requests Stop
from active phases through their existing authenticated route. Preserve actual
terminal reports before dependencies; process absence is not graceful completion.
Historical NS6 class7 uncertainty remains. Conclusive refusal closes NS7: retain
exact stage/inner error/durable state, finish offline reporting/topic publication
and stop without another retained startup or closed-clock/status check.

Simplification: reuse the finite intake, artifact, composition and Stop paths;
no financial fallback, new renewal framework, broad transport/provider campaign,
main merge or S09. Actual execution results belong in the maintained S08 report.


NS7 is now **closed** after a conclusive external-accounting preparation error.
Corrected production transport adoption, native/provider startup, Alice's exact
39/output0 protected intake/reopen/eligibility and Carol's H5477 observation pass.
Both actual receiving actors stopped with proof0/network1, no unfinished workers,
no failures and no terminal error. The immutable maintained native-accounting join
passes1039/29/29 with exactly the original3 effects/3 fee1 records and reused signed
H5477/H5478 replay. No monetary operation or reconstruction was repeated.

`IntakeOnlyJourney.external` reached the exact Bob Abort's stale-Core dependency,
but `persist_c1_record` tried to JSON-encode a header containing `Decimal` before
the one-use refresh record was created. The six-block helper and Bob Abort/actor
were NOT_RUN. External final accounting remains incomplete. Preserve the exact
TypeError and request/state; do not infer RPC refusal, provider failure or journal
corruption. Do not retry the refresh or reuse the closed NS7 clock. A subsequent
owner-directed correction should record a bounded canonical header shape or use
the maintained decimal-safe encoding, with a realistic Decimal-header regression,
while preserving consume-before-refresh and the one-invocation limit. No successor
allowance or runtime repair is created by this closeout.

Provider readiness preceded both owner stages; it was still running at the first
teardown marker and subsequently returned actual exit0. All captured child exits
are0; native Stop passed6.496s, with no cleanup overrun. Signed stopped H5733 is
separate from financial accounting H5477/H5478. Historical NS6 class7 uncertainty
remains historical. The maintained S08 report owns exact timing/provenance/results.
The node unit's stale negative18 expectation was corrected to19 in an already
verified read-only source overlay; production bytes are identical. Actual live
artifact compilation origin remains the pre-closeout source, not this test/docs
commit. Full S08 acceptance is NOT_ACHIEVED; no main merge or S09 follows.


### S08-NS8: decimal-safe external observation and final joins

The submitted closeout v0.8.0 goal authorizes one finite ordinal19/r22/v16
successor of closed NS7 ordinal18 and signed stopped H5733. It permits only the
original restored Bob `final-external-bob` Abort observation, conditional fixture
freshness and original external accounting. Abort is read-only observation. The
Transfer remains confirmed and reconstruction consumed; no outgoing Continue,
financial proof, payment, swap, signing or trade broadcast is authorized.

Validate the pinned NS7 Alice/Carol snapshot, audit and healthy terminal bundles,
original Bob snapshot, native1039/29/29 accounting and NS4 H5477/H5478 replay before
pricing remaining work. Reuse them with their original execution provenance.
Never start a completed receiving actor to fill a report or satisfy a finalizer.
The initial remaining forecast is1730 action seconds (startup770, Bob observation
and accounting600, export300, shutdown60) plus600 cleanup. Omit export only after
its exact retained signed corpus/result bindings satisfy the maintained finalizer.
These are estimates, not measured Abort performance. Preserve native6144,
monitor6143,14 total handovers, capacity and signed service/policy horizons.

Core RPC fractional values remain Decimal and monetary values remain exact
satoshis. Freshness evidence projects only validated hash, height, timestamp and
median-time identity fields. Reject missing/malformed fields and booleans used as
integers. Do not change strict canonical JSON encoders or signed freshness bounds.
The exact original request and selected Core context precede a durable one-use
record/readback; only then may the existing real six-block refresh run once if
actual tip/MTP checks require it. BEFORE and AFTER use the same bounded format.
An interrupted/missing AFTER result leaves consumption intact and forbids reissue.
A fresh tip needs no refresh or artificial consumed marker.

Finish affected offline checks, one bounded review and checked artifact adoption
before the single prospective7200-second window (6600 actions plus600 cleanup).
Start only dependencies needed by Bob's normal restored CHANGE route and retain
them through the observation. Keep actual provider readiness/exit/teardown and
Bob authenticated Stop/terminal evidence. Whole-journey PASS requires the missing
external accounting, original native/receiving/replay joins and actual new cleanup;
native-only PASS or COMPLETE_PENDING_REPLAY remains insufficient. A conclusive
refusal closes this attempt without renewal. No main merge, S09 or activation.

Simplification: drop completed Alice/Carol execution and their forecast allocations;
reuse the existing controller, accountant, strict encoder and finite selection
paths. Actual execution status and all six timing categories belong in the matching
support S08 SUMMARY; historical failures, clocks and role origins remain retained.


NS8 ordinal19/r22 is **closed** after Bob's exact read-only observation failed at
`S04_QUERY_ORIGINAL`. Opening/audits passed104.320s. The streamed trace then records
an archive `PERSISTENCE` refusal while installing history5477→5750 (delta273),
followed by `MISSING_OR_STALE_OPERATION_JOURNAL`. `ARCHIVE_WORK` took41.772s;
`scoped=false, remaining_ms=0` means no scoped request deadline was present, not
proof of deadline exhaustion. Preserve the exact command and any uncertain history;
no journal corruption or precise underlying cause is established by these labels.

The Decimal-safe one-use refresh passed: durable BEFORE, exactly one real six-block
invocation481→487, authenticated common ancestor, fresh AFTER and readback. Its
consumption remains permanent. Bob produced a healthy stopped terminal with
proof0/network0/no worker failures or unfinished workers; the command itself failed.
Providers exited0, native Stop passed4.334s, cleanup6.046s had zero overrun, and the
final stopped public checkpoint isH5783. The maintained external accountant and
whole-journey join were NOT_RUN after their Abort prerequisite refused. NS7 receiving/
native and NS4 signed replay remain reusable PASS at their original scopes.

The owner's subsequent instruction permits making a concrete fix and one additional
run attempt. This does not reopen r22, replenish monetary/reconstruction authority,
change signed policy/height/handover/service limits, or qualify the missing external
accounting. Record any further selected authority and outcome separately.

Subsequent offline diagnosis identified both archive helper processes timing out
at59.961/59.962 seconds, with zero descriptor output, on the same retained63,301,764
byte input. This establishes a helper timeout; it does not establish archive
corruption. Separately, the client rejected informational Abort in its financial
`query_original` path before IPC. The original local request and UNKNOWN receipt
remain immutable. The explicit additional attempt may reobserve that exact Abort
once; a new UNKNOWN result stops without automatic redispatch.

The proposed S08-NS8-R1 ordinal20/r23/v17 implementation keeps all earlier clocks
closed and financial grants restricted to11–14. Its selected Bob archive pair has
a proposed120-second shared limit, bounded by the authenticated action deadline
and any earlier request deadline; other selections retain60. The owner explicitly requested another attempt after fixes. This covers the one
new finite attempt and its necessary conditional six-block dependency, with the
old successful consumption/AFTER retained. The120-second implementation watchdog
is not a signed service-lifetime extension; all service/action limits remain.
Candidate compilation and disposable immutable-input checks create no live clock
or new financial permission. Reuse the same maintained
verifier and accountant; preserve the successful r22 BEFORE/AFTER pair permanently.

Stopped S08 subprocess inventories distinguish a historical process leader from
an unrelated reused kernel thread ID: absence or an exact valid nonleader identity
proves the old subprocess is gone. Current leaders, malformed identity and read
errors still refuse; recorded exits, sockets and listeners remain checked. This
replaces duplicate negative /proc existence predicates without touching live
process identity, effect deadlines or termination. Native binaries are unchanged
by this controller-only correction; keep their actual prior compilation origin.


S08-NS8-R1 ordinal20/r23 is now **closed** after the one owner-requested additional
attempt. Native startup passed189.944s, provider initialization188.887s and Bob's
fresh opening/audits94.804s. The actual primary/supplemental archive helpers passed
at60.993/61.088s under the bounded120-second watchdog; the prior60-second timeout
correction therefore passed the live boundary. History archive work42.315s and
provider publication170.718s/local selection1.132s are nested stages, not additive
whole-attempt timings. The612.847s read-only Abort ended at
`S08_ORIGINAL_ABORT_OBSERVATION_PENDING`; its owner trace reports
`SWAP_STALE_OBSERVATION`. This is a native-observation freshness refusal; the
exact failing predicate was not captured. Core-tip staleness is not established
(the BTC checked-tip error maps separately to `SWAP_OBSERVATION_INVALID`). Preserve
the original request and UNKNOWN receipt. No successful original Abort result,
external accounting or final whole-journey PASS
was produced. Do not infer a new monetary failure or undo the confirmed Transfer.

One newly authorized conditional six-block refresh passed487→493 in0.019253s,
with durable consumption before invocation and validated AFTER. Both the earlier
r22 and new r23 consumption/results remain permanent. Bob's new actual terminal
is healthy, with proof0/network0/failures0/unfinished0. Providers exited0; native
Stop passed4.392s and cleanup6.089s had zero overrun. Final stopped H5848 leaves295
monitor blocks, nominal3540s; native6144/monitor6143,14 total handovers and all signed
policy/service limits remain. This arithmetic creates no new time allowance.

The old600-second Bob/accounting forecast underestimates this failed613-second
attempt. A successful remaining-tail estimate is not established under the
unchanged freshness policy. Retain startup770/shutdown60 as conservative historical
estimates and cleanup600 as a reserve; do not invent accounting/join timings or
credit unmeasured reuse of the newly advanced history. Completed Alice/Carol and
signed H5477/H5478 replay remain excluded. Exact original Bitcoin principal/fees/
change/reserve accounting and the final evidence joins are still required.
All owned services stopped; useful scoped fixes and the matching report are the
closeout. No automatic retry, new allowance, main merge, S09 or activation follows.

### Preserved S08-DIAG6 v0.1: native freshness attribution, offline only

DIAG6 is **S08_FRESHNESS_DIAGNOSIS_ONLY**, not component readiness or financial
acceptance. It creates no next ordinal, clock, lease, refresh, proof, original
Abort dispatch or retained-service permission. NS8/R1 remain closed; both refresh
consumptions and the original UNKNOWN receipt remain permanent.

`NativeFunding` now emits one closed `SWAP_NATIVE_FRESHNESS` row per evaluated
freshness check. `InitialVerification`, `AbortPostExternal` and
`CurrentConsumption` distinguish the three Bitcoin owner sites; `Observation`
and `Funding` retain other existing callers. The row derives native age,
observation age, future offset and elapsed ceiling from the **same wall/monotonic
sample used for the verdict**. It contains no request/trade identifiers, keys,
openings or arbitrary error strings. `first_refusal` reports the first failure
in the original evaluation order: wall/elapsed/expiry overflow, then observation
lifetime, future native time, native clock lag. Overflow remains `Deadline`;
the three freshness predicates remain public `SWAP_STALE_OBSERVATION`. `None`
means that sample passed, not that the surrounding operation succeeded.

No freshness policy, native/BTC ordering, proof/approval/selection check, full
audit, parent deadline or retry behavior changed. The separate consumption check
remains: time can cross the strict lifetime boundary after the post-external
check. There was no demonstrated redundant immutable traversal safe to remove
from these distinct trust boundaries. Consolidating the policy into one sampled
calculation removes diagnostic ambiguity without adding a second verifier.

Retained successful archive outputs bind Bob's actual stopped selection to
H5798/generation140, consensus time1794591846.864743284, rather than H5848 or the
old H5477 accounting cut. Both output hashes and bindings were checked; prior
full signed audits were reused. The primary status file's completion mtime is
1794592258.450047793. With no subsequent wall rollback this implies initial
policy native lag at least414s (integer seconds plus2 uncertainty), exceeding
300 by at least114s. **This is a conditional chronology bound, not a captured
production clock sample or proof of the historical failing call-site.** Exact
issuance, elapsed, wall and first refusal remain UNESTABLISHED. Bilateral original
terms signatures independently verify age300/lag300/uncertainty2; modified timing
refuses signature verification.

Focused deterministic tests cover each predicate below/equal/above, initial
signed-data aging versus subsequent observation aging, monotonic ceiling,
rollback, all checked overflows and first-refusal precedence. They do not mint
`NativeFunding` or establish authenticated owner composition. The existing short
S03 signed corpus lacks the matching approval/protected owner selection; C2's
structural native context cannot substitute. Original owner/replay/archive
campaigns were not rerun to fill that gap.

The missing component is an actual protected `OpenedJointHead`/read lease and
`VerifiedIncremental` with matching genuine funded terms/C/N and recorded BTC
inputs, exercising history installation, issuance and both final caller checks.
Only a demonstrated sequence obtaining new authenticated evidence under the same
parent, with both chains revalidated, can justify an ordering/resampling change.
Changed context/view/selection/winner, stale/unavailable sources, external tip
changes and deadline/no-progress refusal still need that composition. Do not
renew an old timestamp, add an unbounded catch-up loop or call arithmetic tests
owner integration. The matching S08 SUMMARY records exact checks, margins and
unchanged six historical durations. Successful live-tail fit remains unmeasured.

### S08-DIAG6 v0.2: bounded protected-owner freshness composition

The disposable component demonstrates **S08_NATIVE_OBSERVATION_COMPONENT_READY**;
original S08 financial acceptance remains **NOT_ACHIEVED**. The historical exact
refusal sample/site remains UNESTABLISHED and the conditional >=414s inference
above is unchanged. This section supersedes v0.1's missing-component status only.
It grants no original service, wallet, endpoint, clock, refresh, Abort/Continue,
artifact adoption, main merge or S09 authority.

`bitcoin_swap_command(Abort)` now uses the shared `observe_bitcoin_abort` sequence.
Protected history preparation can age its target before `NativeFunding` issuance.
On a freshness refusal, select at most one genuinely newer authenticated suffix:
**two source selections total**, the same absolute parent deadline, and strictly
increasing height AND consensus seconds. No progress, other verification failure,
or exhausted parent refuses. Adapter/trade/approved intent/funding/C/N stay bound;
the command is never redispatched. After real Bitcoin observation and tip checking,
the native post-external and consumption checks remain distinct. Bitcoin tip time,
MTP and observation age are rechecked against the **same latest sample** returned
by final native consumption. This avoids accepting external evidence that aged
while a native suffix was installed. The signed300/300/2 policy, normal60s archive
watchdog, separately selected original120s watchdog and parent are unchanged.

Simplification: reuse the existing protected refresh/replay/publication and adapter
validators; factor the owner observation sequence once rather than implementing
another test algorithm. Do not skip independent audits or cache mutable authority.
The actual measured final protected suffixes were10.478s and12.870s in this small
fixture; neither a suffix nor publication is assumed cheap.

The ignored wallet test
`wallet_store::swap_owner_store::tests::freshness_component::genuine_protected_abort_freshness`
uses fresh signed bilateral approvals, three real monetary proofs/certified entries,
64 real signed blocks, authenticated12000ms/five-block epochs, an actual protected
WalletV2/OpenedJointHead/read lease/VerifiedIncremental and two independent complete
archive-reader child audits for each of six publications. Its extra descriptor
`cec-network-swaps-freshness-component-v1` is fault-test-only, authenticated into
the normal bindings, and **never admitted**. The component clock requires an actual
protected view with precisely this descriptor/context. It cannot attach to an
original S08 descriptor or authorize public admission. Native corpus transport and
wall/elapsed advancement are test seams; proof/signature/replay/storage checks run.
Real Core28.1 supplies coherent raw blocks/coinbases/headers/parents/Merkle and
chain identity through the normal adapter. External state is NoFunding: there is
no escrow-spend/witness/Bitcoin settlement qualification. A framed local bridge
uses real provider Stores/WAL/protection/publication; its age-envelope roundtrip
is a fixture substitute for the coordinator recovery codec, not portable recovery.

Build the ordinary wallet test with compatible caches/toolchains and16 Cargo jobs:

```sh
CARGO_BUILD_JOBS=16 cargo test -j16 --release --offline --locked \
  -p cec-wallet -p cec-lab -p cec-swap-base \
  --features cec-lab/pndr-local-network-candidate,cec-wallet/local-fault-tests \
  --lib --no-run --message-format=json
```

Select the wallet executable from that invocation's `compiler-artifact` JSON, not
an arbitrary matching shared-target filename. The fixture also needs these explicit
executables in one private directory: `signed-fixture`, `observer`, `provider`,
`archive-verifier`, `supplemental-verifier`, `bitcoind`, `bitcoin-cli`. Build the Go
test driver from `swaps_fixture_test.go` and its existing base/S07 helper dependencies;
its entrypoint is `TestS08FreshnessSignedSwapFixture`. Preserve the old S03 driver.
Use the normal S08 fixed-four observer lock, **not** the retained operational-tail
observer. Build `pndr-archive-verifier` and the distinct
`swap_freshness_archive_verifier` example with the same wallet/lab feature selection.
Both execute the production complete reader; the normal distinct-reader pin gate
remains active. Build `experiments/pndr-mailbox`'s `swap_freshness_provider` example
with `s13-coordinator`, its own unchanged lock and compatible cached native RocksDB
archive. Keeping this bridge a standalone example avoids changing the root's exact
zeroize1.9.0 to the mailbox's1.9.1. Do not copy keys, datadirs or active state.

Run only with current explicit disposable-fixture authority, masking **all** source
and support worktrees' `.local` trees, private configuration, host `/proc` and
network. The maintained launcher accepts already selected executables:

```sh
python3 scripts/swaps_s08_freshness_component.py \
  --binary /absolute/path/to/selected-wallet-test \
  --tools /absolute/private/directory/of/fixture-executables \
  --mask-repository /absolute/path/to/matching-support-worktree
```

It uses read-only host mounts, fresh private PID/network namespaces and loopback,
a new `/tmp` fixture, and a900s outer watchdog. It records private executable hashes,
stdout/stderr and exit status; it does not build or create a retained allowance.
The signed-driver budget is360s, Core readiness60s/index30s/stop10s, archive helpers
retain60s, and owner observations share one180s fixture parent. Normal completion
stops/reaps Core, signer and provider; private-PID teardown also contains failures.
Keep useful private captures; never stage them. The runner itself was syntax/help
checked after the successful component, not used to claim another full execution.

The successful composition took123.529s total: fixture setup63.378s, owner
setup6.068s, full protected H1→H3 catch-up5.436s, baseline refusal0.321s,
corrected initial11.641s and corrected external-aging14.138s. Virtual414s and300s
delays are additional policy advances, **not** measured work or real wall changes.
All three native caller samples after each correction had age8s and observation
age2s (lag/lifetime margins292s/298s). The tighter external final sample had tip-age
margin4s and MTP margin1s; another virtual2s correctly refused external MTP while
native remained fresh. Fifteen relevant refusal/invariant cases, protected/journal reopen,
no new observation monetary proof/trade dispatch, and a bounded independent review
passed. The existing three DIAG6 boundary tests, quote test, three retained-Abort
identity/no-redispatch tests and original-parent deadline test also passed on the
final compiled source. See the maintained S08 SUMMARY for counts,
nonadditive stage timings, exact scope and the remaining original-live boundary.
Do not extrapolate these sub-megabyte archives to the original63,301,764-byte archive
or promise a fit within the historical295 monitor blocks.


### S08-NS9: offline readiness closeout, original window unused

The v0.9.0 closeout requires a credible retained-workload freshness margin before
any original service launch. That gate is **NOT_ESTABLISHED**. No ordinal21/r24/v18,
original clock, service, owner open, Abort admission, protected selection or refresh
was allocated or executed. The closed ordinal20/r23 predecessor, original UNKNOWN,
r22/r23 consumptions and confirmed Transfer/consumed reconstruction remain intact.
This is an offline partial closeout, not whole-S08 acceptance or automatic renewal.

Source tracing corrects the overlap model: archive construction42.315s, the maximum
of the concurrent complete readers60.993/61.088s, and the enclosing publication/local
selection174.207s are sequential, totaling277.610s. Do not add the nested170.718s
publication and1.132s local selection again. The successful r23 archive is63,773,351
bytes;63,301,764 bytes names the earlier failed input. These are retained measurements,
not a measured successful new suffix or a mathematical runtime lower bound.

One fresh real-Core funded/claimed subset reproduced anchor1/Fund158/Claim242/tip493.
Its actual adapter observation took1.752381s and final check0.016286s. It deliberately
has no retained attempts; original Bob has one Fund attempt. It therefore omits
original-attempt reconciliation and cannot forecast the complete original branch.
Combined with the retained subtotal and2s uncertainty, optimistic planning leaves
18.621333s before sampled-header age, native fetch/replay/reconciliation/proof and
remaining guards. No positive original margin or whole-tail forecast follows.
The supported immutable archive reader audits DATA in guarded scratch; it does not
measure successful current protected suffix publication. Do not reopen an original
writer or construct a padded/different-wallet benchmark to fill that gap.

The scoped late-refresh implementation uses the existing Core executor with a
separate nonfinancial socket, after protected preparation and genuine initial native
verification. It preserves one conditional six-block effect, durable consumption
before invocation, exact scope and one parent across both selections. The proposed
ordinal21 path remains dormant because finite original selectors still refuse it;
no checked runtime adoption is claimed. The component-only fixture path cannot
select original descriptors or grant original authority. The focused regression
reuses the genuine signed/protected fixture setup and skips the completed DIAG6
negative campaign; all virtual timing is separate from actual work. Current checks
and precise qualification limits are recorded in the matching S08 report.

The unchanged production two-selection correction, both-chain final checks,
300/300/2 policy, normal60s and selected original120s reader watchdogs, complete
audits and consumption-winner checks remain required. The new component tool's
`observe-only` phase measures real `observe_abort` plus final tip checking without
an extra preliminary preimage scan; its synthetic native terms do not establish
native financial authority. Reuse the completed NS7/NS4 immutable joins rather than
reopening Alice/Carol or repeating signed replay. No original execution follows
this closeout automatically; the missing matched suffix evidence is the readiness
boundary for a separately directed continuation.

NS9 focused verification passed42 Python checks (one existing skip), one genuine
100.486s scheduling fixture and the bounded independent review after its deadline
finding was fixed. The corrected fixture performed one real six-block refresh on
selection1, then H38→H63 selection2 without another handshake. Its final native
lag/lifetime margins297/298s and Bitcoin tip/MTP margins3/0s are virtual component
samples, not original margins. A first fixture scalar-decoder setup failure was
preserved; the focused retry used unchanged Rust bytes. Six fresh setup proofs
across both attempts remain separate from zero original proofs. All owned fixture
services stopped. Exact stage/overlap/bytes and all six historical durations are
in the maintained support report; the A01 original readiness blocker remains.

### S08-OBS1: verify public Abort history without a private archive refresh

Informational Bitcoin Abort now uses `PndrOwnerServices::observe_swaps_history`
and the shared owner `observe_bitcoin_abort`. The protected base stays selected;
`begin_observation_suffix` holds its exact current lease and the existing native
observer/evaluator verifies the bounded public suffix. The mandatory
`observe_after_successor` also verifies H+1 and its application hash/parent before
issuing H's unselected observation. H+1 does not supply a newer observed time.
No public trusted-source trait, selected-view conversion or alternative consensus
verifier is involved. Financial/receiving paths keep their existing protected
selection, complete audits and publication obligations.

This removes full private-archive size from each informational refresh by
construction. Public capture/COW writes, exact external journals, ordinary owner
opening/audits and request/result persistence remain. Measure them separately.
The public downloader uses one bounded turn including successor evidence, with
at most two targets, strict height and signed-time progress and one parent.
Signed300/300/2, final both-chain checks, the one-use late Core decision and
normal60s/selected original120s archive watchdogs remain unchanged.

Use the existing `scripts/swaps_s08_freshness_component.py --observation-only`
mode with explicit compatible executables and repository masks. It reuses the
DIAG6 genuine native/protected fixture, adds actual funded/claimed Bitcoin with a
retained Fund attempt, and compares the new result with a monotonic ordinary
selected reference. The OBS1 native/Core action parent is the same absolute180s
from before setup; legacy component modes keep their historical bounds. The
component clock is sealed to the authless, nonadmitted12-second/five-block profile;
virtual delays are never original performance or freshness evidence.

For fresh Core coin setup, set fixture mock time **before** creating its wallet so
the descriptor birthday covers mined blocks. Supply a deliberate setup fee on the
fresh chain. After a fixture setup failure, diagnose that boundary first: the
Core-only birthday/maturity check and the cheap retained-Abort UNKNOWN helper
avoid repeating monetary setup merely to debug RPC or IPC inputs. Keep failed
scratch and count all fresh setup effects separately from observation effects.

The maintained S08 SUMMARY contains the filled measurement return, work counts,
refusals, actual compiled identities and remaining original adoption boundary.
The historical277.610s archive-path subtotal is not an implementation gate or a
promised saving. S08-OBS1 selects no original service, owner open, Abort, refresh,
clock, ordinal21 or runtime artifact adoption. NS7 receiving/native accounting and
NS4 signed replay remain reused historical evidence, not new execution.

OBS1's focused genuine composition passed in152.202s under that parent. Its two
public targets took11.426s together and each recorded zero observation-driven
private archive builds, paired audits, provider publications and native selections.
The ordinary selected reference still performed one of each publication/build/
selection and both complete helper audits. Those small-fixture times are real work;
the injected freshness samples remain virtual and establish no original forecast.

### S08-OBS2: one original public observation and accounting closeout

The submitted v0.10.0 instruction selects only unused ordinal21/r24/v18 after
closed ordinal20/r23. Its 7200-second outer cap contains at most6600 action
seconds and600 cleanup seconds, starting immediately before the first original
service launch after preparation. Native6144/monitor6143,14 total handovers,
capacity and signed service/freshness bounds remain stricter independent limits.
Historical stopped H5848 leaves295 nominal monitor blocks, not7200 usable seconds.

The old full-private-archive benchmark gate is superseded for this public route.
Measure original public restore/download/replay/H+1 and Bitcoin work within the
same single authorized observation. Reuse OBS1's genuine/reference/refusal evidence
and unchanged NS9 late-refresh evidence; check changed runtime/download/control
joins only. Neither the old277.610s archive subtotal nor fixture11.426s predicts
original performance. Known authority or capacity failure still blocks startup.

Before building, check that the original enrolled helper, primary verifier and
fixed worker objects still exist at their exact pins. Historical manifests alone
do not preserve executable bytes after binary retirement; missing pins block
adoption without starting the original clock. Under authorized rebuild work,
recover a surviving exact object or reproduce the recorded source, toolchain,
features, lock and source path, then require the original executable SHA256 before
importing it. A missing file alone does not establish that reproduction is impossible.
S08's retained original roles were recovered this way without changing enrolled pins.
Keep the workspace lock byte-identical
to the original profile's `Cargo.lock`: NAM proof identity includes that lock.
OBS1's two incidental swap-base dependencies were removed using existing ABCI type
reexports, preserving the original proof identity without changing signed pins.

Select actual SDK, ordinary wallet and native compiled closures with that exact
lockfile. Preserve the enrolled primary and each reused role's true origin,
including DIAG3 provider, DIAG4 mounts, DIAG5 transport/Stop and DIAG2 archive reuse.
The managed wallet-test late scheduling channel uses real original clocks and
identity; it does not select ComponentClock or grant financial Ready/release.
The actual managed `IntakeOnlyJourney` constructor must accept the selected
r24 metadata before launch. Wallet composition alone does not exercise that lab
selector. A change to `scripts/cec-lab` also invalidates the generator's embedded
driver bytes; rebuild that owning executable and verify its profile binding.

The exact original Bob Abort may have one new current admission with a distinct
durable attempt record; preserve its original UNKNOWN request/receipt. Authenticate
and reuse an existing exact completion first. At most two increasing public targets
share the same parent and unchanged protected base. Each turn reserves signed H+1
inside2048 downloaded heights, so at most2047 target blocks advance. H's timestamp
and exact Fund/approval/C/N/winner and final both-chain checks remain authoritative.
Normal owner opening/audits and client/external journal persistence remain required.
Do not run wrapper history advancement or a full archive publication solely for
this observation. Actual target work and before/after protected identities must
show zero archive builds, complete helper audits, provider archive publications
and native selections; public cache/COW work is reported separately.
The original enrolled history address needs the finite OBS2 public source bridge
after removing the fixed-prefix wrapper. It forwards only checkpoint and native
validator DATA from the selected original native API, captures exact responses,
and shares the admitted command's parent. The original helper, trust record and
protected-base verifier remain unchanged; the bridge supplies no trusted verdict.

Only the late decision after initial native verification may conditionally invoke
the existing six-block helper once, after durable consumption/readback. Preserve
both r22/r23 records; target2 cannot renew the decision. No legacy early refresh,
background mining, original mocktime, financial command or reconstruction is allowed.
Reuse NS7 receiving/native1039/29/29 accounting and NS4 signed H5477/H5478 replay.
The current public target, protected base and historical financial cut are distinct.

Capture authenticated Bob Stop/terminal, actual provider lifecycle and native safe
cleanup before whole-journey PASS. On a conclusive refusal preserve the exact stage
and durable state, finish offline reporting/topic publication and stop. No automatic
redispatch, new slot, renewal, main merge or S09. The maintained S08 report records
the actual outcome, all six timing categories and unsupported values as UNMEASURED.

### S08-OBS4: attempt evidence lifecycle; original successor unused

The v0.12.0 scoped repair removes the shared mutable capture/output location.
`observation_attempt_tag` derives the location from the exact finite ordinal,
revision and selected execution digest. The bridge config binds that location,
the selected source, clock and absolute parent. The source exclusively allocates
its capture directory before serving; another start cannot reset its sequence.
Request method/path/body, sequence, source association and response bytes/hash
remain together. Historical `obs2-public-source` bytes stay in place.

The same attempt location owns the service view and separately retained Bob
result. The original command label, request and UNKNOWN receipt are unchanged.
Collection authenticates the new result against its admission, dispatch, clock,
selection and original client identity; a refused response remains a refusal.
Both final consumers reject it. No native or Bitcoin verifier was replaced.

The existing finite builder now records immutable mount roles and exact backing
identities. Only its three intentional input copies may have nonempty backing;
other mount-only backing must be empty. Collection verifies host pins and backing
identity/content before excluding those inputs, including after namespace teardown.
Retained result/snapshot copies from the finite builder are also inputs, not fresh
outputs. Unexpected results and missing/empty/changed mandatory output still refuse.
Identical collection does not rewrite evidence. Source error, phase error,
collection error and actual cleanup remain separately attributable; collector
failure cannot skip dependency shutdown.

`PYTHONPATH=scripts python3 -B scripts/test_swaps_s08_lifecycle.py` runs one
disposable connected rehearsal with the shared bridge, builder, both restrictions,
scheduler and collector. It seeds earlier captures, approvals and a refused result;
uses successive selected attempts, multiple requests/two targets, fresh/stale Core
facades, collection before/after teardown and repeated collection; and checks
duplicate, path, scope, permissions, output and first-cause refusals. Facades are
plumbing evidence only. Final execution passed in7.391s; focused existing checks
and one bounded independent review also passed. No broad proof/swap campaign ran.

**Live closeout is BLOCKED; slot23/r26/v20 remains unused and unallocated.**
Installed22 and stopped H5928 were checked against retained metadata and both-view
closed records. The earlier2145s action forecast plus600s cleanup already exceeded
215 nominal blocks/2580s. Moving120s immutable joins offline still leaves2625s,
45s too much. Allowing120s additional public-history growth/variance across two
targets restores a2745s planning total,165s too much; original BTC and accountant
allocations remain unmeasured. This is a forecast, not a new protocol bound.
Current RPC/accounting and authenticated Stop cannot be relabeled offline work.

No successor23 selector, artifact adoption, original clock, service startup,
observation, refresh or accountant was performed. Native/Store/SDK selectors keep
their existing closed upper bound. Python changes invalidate a future embedded
`cec-lab` generator selection; any later explicitly authorized adoption must check
that closure and all finite selectors. Historical compiled roles and optimization
receipts remain historical, not current execution claims. Signed300/300/2,
H/H+1 and H timestamp, protected-base lease, native6144/monitor6143, handovers,
capacity and all consumed financial records remain unchanged. Stop before any
automatic new slot, main merge or S09. The S08 report owns the complete return.

### S08-OBS3: late scheduler namespace repair and one successor

OBS2 ordinal21/r24/v18 is consumed and closed. Its late decision failed while
reading `requests/terms.json` inside the restricted executor, before a decision
or refresh. The guest dispatch is authoritative retained evidence even though
its host alias is absent. Preserve the guest dispatch, first error, terminal and
consumption records byte-for-byte before updating a service view.

The submitted v0.11.0 instruction permits only unused ordinal22/r25/v19 after
the installed21 predecessor and stopped H5892 are checked. Keep the original
UNKNOWN, consumed reconstruction, r22/r23 refreshes and all financial grants
unchanged. This is one new current informational Abort, with at most two internal
public targets and one shared conditional late six-block refresh. No second
startup, redispatch or automatic successor follows a conclusive failure.

Validate the finite scheduler inputs through the shared service namespace builder
and both executor restrictions before original startup. Original terms, trade,
request/pointer, Core setup and selected policy have exact owner-bound hashes;
only required files are exposed read-only. The setup policy's additional selected
escrow association remains independently bound. Selected clocks, artifacts,
original client identity and predecessor refresh records retain their existing
validators. Static validation performs no original RPC, wallet open, clock start,
dispatch or consumption. Current Core checks still run at consumption.

Use disposable private inputs and the production handler to check missing-file
refusal, immutable input protection, fresh/no-refresh, stale/consume-before-invoke,
AFTER/ack, scope/deadline/output refusals and duplicate/target2 nonrenewal. A bounded
Core facade establishes namespace/control behavior only. Reuse the genuine Core
and OBS1 evidence; no full swap fixture or broad observation campaign is needed.

The new forecast separates OBS2 startup201.704s/provider250.063s from the
292.099s command. Opening95.005s and public target55.298s are nested within that
command; its remaining141.796s is counted once as command overhead. Allocations
are675s startup/providers,150s opening,180s command overhead,300s per target
(60s public work plus240s unmeasured BTC work),360s accountant,120s final joins
and60s shutdown:2145 action seconds plus600 reserved cleanup. The2745s estimate
fits251 nominal monitor blocks/3012s with267s nominal slack, without guaranteeing
progress. Every signed freshness, service, height, handover, capacity and absolute
parent check still applies. No original-scale BTC success or matched speedup is
inferred from earlier refused targets.

Keep the OBS1 exact protected-base lease, mandatory signed H+1 and H timestamp,
signed300/300/2, both-chain final checks and four measured zero-work counters.
Reuse NS7 receiving/native accounting and NS4 replay. Whole-journey acceptance
requires the original Bitcoin accountant, final evidence joins, authenticated Bob
Stop, provider lifecycle and safe native cleanup. The S08 report owns actual
results, all six timing categories and explicit NOT_RUN/UNMEASURED boundaries.

OBS3's one authorized execution is now **consumed and closed**. The repaired
static namespace passed through the real builder and both restriction layers
before its clock; disposable handler checks covered fresh/stale, durable consume,
AFTER/ack and refusals. The original attempt then refused its first public fetch:
`obs2_history_source` still selected `obs2-public-source/00001.bin`, colliding with
retained OBS2 bytes (`RETAINED_BYTES_CHANGED`). No H/H+1 target, late decision or
refresh completed. The guest retained `HISTORY_NOT_READY`; collection subsequently
refused `S08_ORIGINAL_RESULT_UNCHANGED` on zero-length guest approval-result mount
placeholders, while the original host approval results remained unchanged.

Preserve both causes and both views; do not import those placeholders, rewrite
the old capture, reopen22 or allocate23. Any later explicitly authorized work must
isolate public capture names by attempt and exclude immutable mount placeholders
from result collection, with retained predecessor collisions represented offline.
This is a recorded follow-up, not authority for another repair/execution campaign.
Actual startup/provider/opening/Abort were181.728673/200.594625/93.921/246.867530s
(opening nested); accountant/final joins were NOT_RUN/NOT_REACHED. Bob Stop was
authenticated, provider exited0, native Stop took4.617735s, and all eight new native
process records stopped at signed operational H5928. Four observation-work deltas
were zero at the first-fetch refusal only. This does not establish whole-journey
PASS. The support S08 report retains the full timing and provenance return.

### S08-OBS5: terminal native shutdown before Core-only accounting

The submitted v0.13.0 instruction authorizes only the verified-unused finite
slot23/r26/v20 after installed22. It supersedes native residency through Bitcoin
accounting, while preserving the original financial locks, UNKNOWN, consumed
reconstruction, both permanent r22/r23 refresh records and closed21/22. OBS4's
attempt-scoped capture, input-aware collection and first-cause handling are reused.

The controller completes the same original Bob informational Abort through OBS1's
public-only protected-base lease, full H/H+1 verification using H's time, exact
original Claim winner and final both-chain signed300/300/2 checks. It collects the
bound successful result and actual healthy Bob terminal before safe native Stop.
Missing/refused results, collection failure, missing terminal or failed native Stop
cannot enter accounting-only work. Stop is terminal: no new native query, target,
owner command, refresh or restart follows. The stopped signed checkpoint remains
historical evidence of this completed decision, not a later freshness sample.

The maintained Bitcoin accountant uses retained original receipts/setup and live
Core RPC. Core, executor and required provider/control dependencies stay under the
same parent while native engines/validators and the native-only source stop. Final
cleanup retains the earlier actual Stop receipt and stops remaining dependencies
on success or failure. Whole-journey PASS still requires the accountant, immutable
NS7/NS4 joins, actual terminals, collection and cleanup.

Forecast allocations remain675 startup/provider,150 Bob opening,180 command
overhead,720 for two targets,360 accountant and60 shutdown:2145 actions plus the
same full600 cleanup reserve equals2745 wall/service seconds. Native-dependent
work excludes only the post-Stop360 accountant:1785+600=2385. At retained H5928,
5928+ceil(2385/12)=6127<6143 leaves195 nominal seconds, not guaranteed capacity.
Actual runtime headroom, source/command parents, service horizons, handovers and
height limits remain independent checks; add any uncovered transition overhead.
After Stop, use its immutable height evidence and keep wall/service checks live.
Do not contact stopped native endpoints or reset the clock to check headroom.

Use `PYTHONPATH=scripts python3 -B scripts/test_swaps_s08_core_only.py` and the
affected finite-selector checks; facade results establish controller orchestration
only. Reuse completed OBS1,
OBS4, NS7 receiving/native1039/29/29 and NS4 signed H5477/H5478 replay at their
original scope. Rebuild only invalidated consumers, including the embedded lab
driver, with16 jobs and the unchanged proof-bound lock; retain exact enrolled
helpers/workers and the corrected provider's verified compilation origin. The
maintained S08 report records actual adoption/execution results and all six timings.
No automatic successor, main merge or S09 follows a conclusive failure.

#### OBS5 actual result: slot23 closed after pending original observation

The sole original r26/v20 execution used controller source
`15f55ea2e41edb3eb4593e5d693b87fa951ebe54` and compatible compiled-role origin
`f027363c414a64cc287b6a89776cb9ef173ddd53`. Its one public target fully verified
H5961/H5962 in66.429788s using H's time and the unchanged H5798/gen140 protected
base. The four observation-driven work deltas stayed zero. The single conditional
six-block refresh was durably consumed; old UNKNOWN and r22/r23 consumptions remain.
Nevertheless the actual original command failed with
`S08_ORIGINAL_ABORT_OBSERVATION_PENDING`; no completed current Bob result was saved.
A successful target is not a successful returned observation. The inner cause of
the pending response is unestablished; no retry or new owner request is permitted.

Collection also refused `S08_MOUNT_INPUT_BACKING_CHANGED`: the pre-command
`sync_input` replaced the already-bound request with identical bytes but a new
inode. The offline correction validates and reuses selected immutable mount
inputs, removing that redundant replacement. A focused production-builder/sync/
collector-input regression checks repeated sync plus changed source/backing
refusals. The original failure is preserved; this correction was not run against
the closed original attempt and does not resolve its pending observation.

Bob's authenticated terminal was healthy with zero proof/network/unfinished jobs.
The successful-observation gate blocked the Core-only transition and accountant;
final financial joins are NOT_REACHED. Failure cleanup safely stopped native in
4.824942s at signed operational H5968, by03:45:57.419 UTC on2026-11-14, with zero
overrun. There are548 retained native process records, all711 recorded owned PIDs
absent,14 closed ports and no post-stop native/owner activity. The compact stopped
checkpoint is signed-header/post-state metadata, not new financial replay.
All exact host/guest records,179 public responses and the first/secondary causes
are retained under `.local/CEC-SWAPS/S08/obs5`. The maintained support S08 report
contains all six timings, service horizons and complete limitations.
**Slot23/r26/v20 is CONSUMED AND CLOSED. Whole-journey PASS is NOT_ACHIEVED.**

### S08-REPLY1: bounded informational Abort reply and completed-result collection

Offline REPLY1 reached `S08_ABORT_REPLY_DELIVERY_COMPONENT_READY`; it grants no
original execution or artifact adoption. Slot23/r26/v20 remains consumed and
closed. The historical OBS5 inner cause is **UNESTABLISHED**: the executed closure
confirms a180s server actor wait and362s client wait for ordinary Swap, but no
original IPC/actor/frame timestamps or reply status identify the actual lost
boundary. The294.688466s phase minus91.134s opening is not a measured actor wait.
The reproduced component mechanism is server receive timeout returning UNKNOWN,
then the same invocation's reply finding a disconnected receiver.

The correction reuses the synchronous reply channel. Only the exact informational
External Abort selected by the receive-only owner's independent configuration
uses its existing absolute observation parent. The server captures that scope at
actor startup; wire fields cannot extend it. The client, frame delivery and shared
harness use the selected parent without renewal. Real owner configuration still
clamps work to its original continuation/action/service bounds. Unselected Swap
waits, bounded queues,128KiB responses, peer authentication and12s/13s Stop waits
are unchanged. Abort is not added to the late-read cache and is never redispatched.

Closed stage/status/error/length diagnostics separate backend, channel, encoding
and client failures. The shared harness saves an attempt-bound diagnostic before
rejecting pending/invalid replies, preserving the original UNKNOWN. Exact current
results require durable save/readback within the same parent. A successful-looking
file alone is insufficient: collection also requires the actual current
`Capture.call` successful phase exit and pins its wait/process records. Failed
post-rename sync or final deadline checks leave sampled bytes private and cannot
promote completion. OBS4's immutable input and attempt collection paths remain.

The initial production-server timeout reproduction used a40ms test-only wait
(simulating180s) and finished in0.063762s. The corrected connected fixture uses
real private Unix sockets, RuntimeClient, shared persistence, both namespace
restrictions and the collector. Its100ms delayed invocation executed once,
returned the exact1128-byte response and saved/collected it after authenticated
Stop and namespace teardown; UNKNOWN stayed byte-identical. Three connected cases
passed in2.427428s, including post-save durability and parent-expiry refusals.
Sixteen focused Rust checks passed; the affected earlier lifecycle and immutable
sync checks passed in7.521861s and0.222375s. Controls are confined to test code;
there is no financial backend or new original zero-proof measurement.

Only the wallet test consumer was rebuilt, with16 Cargo jobs, compatible1.98.1
cache/toolchain, unchanged proof-bound Cargo.lock and release opt-level3. The final
build took50.335125s; these outputs are component executables, not adopted roles.
The single bounded review's completion-evidence finding was fixed and tested.
Private traces/builds/results remain under `.local/CEC-SWAPS/S08/reply1`; the single
support S08 report preserves the six historical timings and exact remaining work.
At H5968,175 nominal blocks give2100s, below the unchanged2385s native-plus-cleanup
plan. No successor, reduced reserve, extended height limit or new allowance follows.

### S08-OBS6: reply adoption and measured forecast amendment

The submitted v0.14.0 GOAL prospectively authorizes only verified-unused
slot24/r27/v21 after installed23 and stopped H5968. Slot23 and all older attempts
remain closed. Preserve the original UNKNOWN, consumed reconstruction and complete
r22/r23/r26 refresh pairs, including the r26 guest-only paths. No additional
monetary proof, payment, receiving campaign, reconstruction or full replay is
selected. Historical OBS5 inner cause remains **UNESTABLISHED**.

Reuse completed REPLY1 connected/refusal evidence and adopt its actual runtime,
server, client, SDK and shared harness closure. Promotion still requires exact
current durable output and successful `Capture.call` wait/process evidence;
Observed bytes, a target PASS or a healthy terminal alone are insufficient.
The finite managed constructor, both restricted namespaces, original configuration
reply-parent composition and changed selector/forecast controls must pass before
starting the one clock. Rebuild only invalidated consumers with16 jobs and the
unchanged proof-bound lock; keep enrolled workers/helper and verified provider
origins exact. The generator embeds the managed driver and must follow its edits.

The owner-amended forecast keeps675s startup/providers,150s Bob opening,180s
non-target command/reply/persistence/collection,360s Core-only accounting and60s
shutdown. Each of TWO targets retains120s public/Fund plus60s Bitcoin/late/final
join. OBS5 measured2.324846s Bitcoin plus8.507920s final join within66.429788s
whole target; late decision/consume/refresh intervals overlap. These estimates
are neither maxima nor new stage timeouts. Whole actions1785+cleanup600=2385s;
native actions through Stop1425+the full600=2025s. At H5968 nominal room is2100s,
with75s nominal slack and rounded end6137<6143. Public suffix growth from H5798
can reach344 blocks through target H6142, with authenticated H+1=6143; both
selections retain their own full unselected replay and2048/2047 bounds.

For24, choose the command/source/reply parent once within original action/source,
funded-service and initial/current native nominal cleanup bounds. Both targets,
late scheduling, reply delivery and persistence inherit it. The existing provider
watch also samples actual native height and requests authenticated owner Stop
at the selected cleanup boundary or parent expiry; it stops polling when native
shutdown begins. Nominal cadence does not guarantee runway. Keep current capacity,
14-handovers, native6144/monitor6143, signed300/300/2 and safe Stop authoritative.

Collect the actual successful current Bob result and healthy terminal, then safely
stop native and its public source before the maintained live Core accountant.
Retain the same parent and Core/service checks; perform no native RPC/restart after
Stop. Reuse NS7 receiving/native accounting and NS4 replay for immutable final joins.
Whole-scope PASS requires original accounting, terminals, collection and cleanup.
A conclusive failure closes24 without redispatch, renewal or successor25; publish
useful scoped work and the six timing categories in the maintained S08 report.

#### OBS6 actual result: slot24 closed at the controller provenance join

Slot24/r27/v21 is **CONSUMED AND CLOSED**. The selected runtime at
`0b43afc58a7474421cffa74d1ceb82352cbf1579` delivered and durably saved the actual
Observed reply, with current Capture.call exit0 and a healthy Bob terminal.
One public target verified H6001/H6002 in68.381305s from unchanged H5798/gen140;
all four observation-driven work deltas remained zero. Its one late refresh was
durably consumed and completed499->505; used/AFTER/ACK remain preserved, including
the actual guest-only records. The original UNKNOWN and prior r22/r23/r26 remain.

The controller then refused `S08_OBS2_DISTINCT_AUTHENTICATED_OBSERVATION_BASE_AND_TARGET`:
it read provenance from the response's top level, while the runtime nests it under
`abort_observation`. The offline correction reads that maintained nested contract;
its focused regression also rejects a top-level substitute and wrong H+1. The
finite collector additionally includes OBS6/r27 decision/dispatch/refresh names;
a focused production-collector check covers import, idempotence and changed-output
refusal. Neither correction was adopted into the closed run or used to resume it.
No Rust rebuild, native restart, new owner command or accounting RPC followed.

Core-only accounting was **NOT_ENTERED/NOT_RUN** and final financial joins were
**NOT_REACHED**. Failure cleanup safely stopped native at signed H6008 in5.750053s,
completed by2026-11-14 13:47:06.927 UTC. Complete teardown took7.255230s; all724
recorded owned PIDs were absent,14 ports closed, provider/Core exited0 and overrun
was zero. The preserved command/source cutoff remained unchanged. Whole-scope
PASS is **NOT_ACHIEVED**; no successor25 or further original activity is selected.
The maintained support report contains all six timings, target/freshness/reply/
refresh facts and actual artifact origins. Historical OBS5 cause remains
**UNESTABLISHED**; this current successful191.810s reply does not prove its cause.

#### Later owner authorization: separate Core-only completion

The owner subsequently authorized two additional slots. Closed24/r27/v21 already
contains the exact durable Observed reply, successful current `Capture.call`,
healthy Bob terminal and safe failure-cleanup Stop at H6008. Its controller remains
failed and closed: it did not take the early-success accounting transition. At
H6008 the unchanged2025s native forecast does not fit the remaining1620 nominal
seconds. Reuse that completed native decision; keep native services stopped.

`scripts/swaps-s08-accounting.py` admits only separate Core-only slots25 and26,
with7200/6600/600 outer/action/cleanup limits and the existing funded-service
horizon. Offline `prepare` records this owner's exact grant after checking the
original preserved result, phase/process/terminal/Stop/checkpoint closure and
unchanged stopped native metadata. The run pins its Python source closure, starts
only the enrolled Bitcoin Core in a private network namespace, executes the
maintained original accountant, safely stops Core, then completes the immutable
NS7/NS4 joins. Decimal RPC values remain exact. The remaining conservative forecast
is675s startup +360s accounting +60s shutdown +600s cleanup, without a new native
growth allocation. These are planning estimates, not RPC timeouts or maxima.

After the one-time offline preparation, the selected command is
`python3 -B scripts/swaps-s08-accounting.py run --slot 25`. Each attempt keeps its
own accounting, journey, replay-binding and cleanup outputs. A failed25 stays
closed;26 requires an explicit correction record naming25's closed result and the
corrected source identity. There is no automatic retry. The historical native
Stop and old failed parent remain separate from the new Core-only parent; the new
grant does not renew old freshness or authorize native restart, Abort, target,
refresh, receiving, replay, proof or payment. Only an actually successful accountant,
final joins, terminals and cleanup may publish the final accounting selection.

Slot25 completed on2026-11-14 at14:33:38 UTC with
`LOCAL_SWAP_MONITOR_AND_RECOVERY_PASS`. The original accountant made16 live RPCs
in0.019446s (0.019631s checked accounting;0.020351s enclosing stage): Fund and Claim
each retained1000000sat principal and1000sat fee, with9000/99000sat change;
the100000sat refund reserve remained unspent. Setup fees were a separate846sat.
The canonical source tip stayed H505; no new refresh or observation occurred.
Core startup/validation took0.488796s, authenticated normal shutdown0.072043s,
and clock through final closed result0.612970s, with no cleanup overrun. The
maintained NS7/native/NS4 final joins passed after Core stopped. Original24 remains
failed/closed, installed native remains24/H6008, and26 is unused. Private results
are in `r2/accounting-continuations/slot-25`, with process/lifecycle receipts in
`.local/CEC-SWAPS/S08/obs6-continuation/slot-25`; no private evidence is committed.
