# CEC engineering instructions

Updated 2026-11-08. Applies to CEC development, including DPoS, PNDR, NAM, wallets, swaps, and supporting tools.

## 1. Default: pre-testnet development

Build a small, working, understandable system that remains easy to change. Deliver the requested behavior with enough evidence to trust the changed path. Avoid spending days polishing, optimizing, or exhaustively qualifying code likely to be replaced before testnet.

This owner-directed policy supersedes earlier **engineering-process defaults** that make full acceptance matrices, repeated native campaigns, formal artifact publication, or elaborate evidence packages prerequisites for ordinary development. Historical goals, slice packs, and reports provide context; their process requirements are not automatically current completion gates. Merely referencing an old slice does not reactivate its entire campaign.

An explicit current request for a named qualification, release, or activation retains its stated requirements and attempt limits. Do not silently weaken that scope. This policy changes development effort and validation breadth; it does not change protocol guarantees, security boundaries, or action permissions.

## 2. Question, delete, simplify, accelerate, automate

Apply this order to code, requirements, tests, tooling, and reporting before extending them:

1. **Question.** Identify the actual outcome and who or what currently requires it. Challenge inherited assumptions, obsolete compatibility, and speculative future needs.
2. **Delete.** Look for unnecessary components, duplicate work, unused paths, redundant representations, and process steps. Remove them when current consumers and obligations permit.
3. **Simplify.** Prefer a direct implementation and existing primitives. Add abstractions or configuration only for a demonstrated need.
4. **Accelerate.** Improve the remaining workflow or a measured bottleneck when it materially helps the current goal.
5. **Automate.** Automate necessary, stable repetition when its saved effort justifies maintaining the automation.

Adapted from the [five-step framework](https://youstartups.com/elon-musk-algorithm) for this project. There is no deletion quota. Restore an incorrect deletion; never manufacture removals or remove a safeguard merely to satisfy the framework.

For each substantial change, briefly record what can be removed or simplified. “Nothing useful to remove here” is acceptable when justified. Do not create a separate audit or approval ceremony for this decision.

## 3. Spend effort where it will survive

- Read the active task and the affected code, contracts, and known replacement plans. Avoid exhaustive project rereads. Use `rg` for discovery.
- Establish checkout, branch, HEAD, dirty state, and concurrent work once. Keep the implementation plan short: intended behavior, simplification choice, concrete risks, and the checks that answer them.
- Before substantial optimization or hardening, ask whether the component will survive the next planned architectural change. If not, prefer a minimal correctness fix or defer the improvement with a specific revisit trigger.
- Build the smallest complete path that demonstrates the intended behavior across its actual interfaces. Temporary code must still be correct within its stated scope.
- Fix observed correctness defects and current blockers. Defer speculative scale tuning, exhaustive fault combinations, broad compatibility layers, and framework building until they are needed.
- Remove obsolete code and its orphaned tests together after checking live callers and retained-state obligations. Never delete a failing test solely to conceal a defect.
- For replacements in this experimental chain, remove obsolete readers, writers, migration paths, fallback, negotiation, flags and compatibility-only fixtures unless the owner explicitly requests backward compatibility. Unsupported old inputs must fail without conversion or reset. Preserve current monetary, privacy, signing and recovery guarantees and retained historical evidence; plan a coordinated current-format cutover separately.
- Do not start a future roadmap feature merely to avoid improving the current one. When the future design is uncertain, choose a small reversible implementation and continue.
- Do not preserve old limits or experimental restrictions as permanent architecture. Change protocol rules through the approved design process; do not silently bypass them to make a run pass.

## 4. Use the smallest meaningful verification

Choose checks for the behavior that changed and the concrete failures it could introduce. Reuse adequate existing coverage. Add a regression only when it detects something the existing checks miss.

| Change | Default evidence |
| --- | --- |
| Documentation, comments, or a trivial mechanical edit | Review the diff and relevant paths, commands, or format. No unrelated build or network run. |
| A local behavior or deletion | A targeted existing test or focused group covering the affected contract and callers. |
| An interaction across components | A representative integration through the changed path when component checks cannot establish it. |
| Money, proofs, authorization, privacy, signing, persistence, or recovery | A genuine valid case plus the relevant refusal, accounting, or durable-state check for the specific risk changed. Add an interruption test only where the changed behavior requires it. |
| Explicit formal qualification or activation | The specifically requested acceptance contract and its recorded scope. |

These are selection rules, not a new mandatory matrix. One existing case can cover several risks. Use real cryptography and native integration where needed to demonstrate actual payment, settlement, or recovery behavior; mocks do not establish those claims.

- Use **edit → focused check → affected integration if needed → finish**. Do not automatically run format, check, Clippy, unit tests, workspace tests, and release builds as separate gates for every change.
- A test that compiles the affected target normally replaces a separate compile check. Apply relevant formatting/lint checks to changed code; avoid unrelated cleanup.
- Reuse compatible fixtures, caches, and applicable prior results. Rerun checks only when the edit could invalidate their evidence. Never relabel old results as fresh execution.
- Broad suites, long fuzzing, soak tests, large validator matrices, repeated crash permutations, and peak-load benchmarks require a concrete unresolved risk or an expressly active qualification.
- Before an expensive run, identify the question it will answer and the smallest run that can answer it. Resolve known fixture, configuration, capacity, and launch problems first.
- Measure slow components separately before another long integration run. Distinguish startup, wallet opening/audit, provider discovery, history fetch/replay, proving, protection/publication, readiness, IPC, confirmation and export; outer phase time is not proof-generation time. Use existing timings or minimal private counters, not a general profiling framework.
- Start with the smallest meaningful case that passes within a declared budget, then add one component or size dimension at a time. Reuse unchanged results and fixtures. Diagnose the first addition that exceeds its budget before expanding further; do not increase limits to conceal a bottleneck. An unchanged stage without meaningful progress for 15 minutes needs diagnosis, while a necessary progressing actor may continue under its existing authority.
- Retry a failed expensive attempt only after a correction, new hypothesis, or identified transient cause. Repeated setup failures call for focused diagnosis, not another complete network launch.
- Stop when the requested behavior works, the identified risks and affected integration have adequate evidence, and no known material defect remains in the changed path. Additional passing tests are not a separate objective.

A failure of a necessary correctness check must be fixed or reported as a blocker; expense alone does not turn it into optional work. Unrequested broader qualification may remain `NOT_RUN` without blocking ordinary implementation. Record deferred work briefly with a trigger such as interface stabilization or the pre-testnet integration milestone.

## 5. Preserve the guarantees while simplifying the implementation

Keep exact parameters and evolving feature rules in their maintained specifications, not duplicated here.

- **Valid money and authenticated context:** preserve value/fee accounting, proof and signature verification, nullifier rules, capacity accounting, and required network/genesis/profile/configuration bindings. Derive ledger results from authenticated committed state and proposed bytes.
- **Safe signing and spending:** preserve atomic reservations, durable intent before signatures or irreversible effects, prior signing history, and locks during uncertainty. A timeout, missing reply, restart, or collector failure is not authority to refund, release inputs, or create a new payment. Missing or incomplete private signing history forbids further voting with that key; public replay cannot reconstruct it.
- **Verified history and recovery:** preserve anti-rewind checks and recovery guards. Independent signing experiments use fresh identities; restart/recovery scenarios retain their original state. Never reset history to evade a failure.
- **Private delivery:** preserve payment/ciphertext bindings, recipient authorization, and required delivery/recovery obligations. Keep submission, finality, protection, retrieval, and spendability distinct. Recovery claims must include required retained data as well as keys.
- **Private information:** keep secrets, private notes, witnesses, credentials, and wallet/runtime state out of Git, routine logs, and public exports. Confine mock cryptography and malicious signers to test targets.

Repeated validation may be consolidated only when the remaining check owns the same authenticated data and context. Keep checks at separate trust boundaries when they establish different guarantees. Raise a material protocol or security change with its impact and a concrete recommendation; continue independent authorized work.

## 6. Reuse builds and keep operational work light

### Rust build parallelism

- **Standing owner default: select 16 Cargo build jobs per Rust build, with 16 as the per-build maximum.** This applies across CEC sessions, branches, worktrees, helpers, and subagents. Do not default to 2–4 jobs because an older example or session used that value. No repeated permission is needed.
- Set `CARGO_BUILD_JOBS=16` in each build invocation or its launching wrapper environment. For direct Cargo commands, use `-j 16` / `--jobs 16`; keep explicit command-line limits consistent with the selected budget. Apply this to commands that compile Rust, including `build`, `check`, `test`, `clippy`, and `run`. Inspect the relevant wrapper/configuration for stale lower overrides; a shell export from a previous tool invocation may not persist.
- Reduce the budget only for an observed CPU, memory, or I/O constraint, a smaller execution environment, competing heavy work, or an explicit current instruction. State the concrete reason once and restore 16 when the constraint ends. Coordinate simultaneous builds against actual host capacity; do not multiply 16 across agents without accounting for combined load or start duplicate builds.
- Build jobs are separate from runtime test threads, prover workers, and validator counts. Configure those for their own resource and correctness needs. Sixteen is a concurrency budget; dependency ordering, linking, and available work can leave fewer jobs active.

Examples of the default command shape; select the actual package, target, profile, and features required by the task:

```sh
CARGO_BUILD_JOBS=16 cargo build -j 16 <task-specific options>
CARGO_BUILD_JOBS=16 cargo test -j 16 <task-specific options>
CARGO_BUILD_JOBS=16 python3 <build-or-test-wrapper> <task-specific options>
```

The angle-bracket fields are placeholders, not literal shell arguments. If a lower budget is justified, use that same value in the environment and Cargo options. For `cargo test`, put Cargo's `-j` before `--`; test-harness options after `--` do not set build parallelism.

### Reuse and runtime hygiene

- Reuse compatible Cargo targets, dependency caches, public fixtures, and existing helpers. Avoid routine `cargo clean`, duplicate build trees, or a new framework for a one-off experiment.
- Ordinary development checks may use normal local build outputs. Do not publish every intermediate binary as a qualification artifact.
- Managed lab runs still use `scripts/cec_artifacts.py`, `CEC_ARTIFACT_STORE` or the main checkout's `.local/artifact-store`, and [the artifact guide](crates/cec-lab/ARTIFACTS.md). Respect their actual pinning contracts; do not bypass them to shorten a run.
- Run routine immutable artifact identity validation once per managed startup and reuse its validated result for that startup. Do not repeat the expensive derivation for each child launch, poll, or report. Revalidate after a relevant artifact, source, or binding change, or a diagnosed failure that invalidates the result. Keep current-context, authorization, signing-history, and distinct trust-boundary checks where they are required.
- Never overwrite an executable in use or hard-link mutable build outputs into frozen artifacts. Keep source and artifact identities honest when reusing evidence.
- Share executable objects and public fixtures; isolate private wallet/signing state, databases, and logs. Preserve important historical evidence and enough diagnostics to explain failures, without repeatedly packaging or re-auditing it.
- Use practical timeouts and clear process ownership. Stop owned services and child processes after work. Delete only verified disposable owned data after checking retention needs and active use.

### Required PNDR provider optimization for relevant testing

Use the provider read-reuse implementation introduced by CEC commit [`9c89aef34c1eeb4cd7424935f3481f694a6da9d6`](https://github.com/echo28303/cec/commit/9c89aef34c1eeb4cd7424935f3481f694a6da9d6), **or a verified equivalent or successor**, for future DPoS, PNDR, NAM, wallet, swap, and recovery tests that exercise this provider. This is a minimum implementation baseline, not an instruction to check out that old commit or change unrelated test paths.

- **Check the selected source before an expensive relevant run.** A quick ancestry check is `git merge-base --is-ancestor 9c89aef34c1eeb4cd7424935f3481f694a6da9d6 HEAD`. Account for cherry-picks, refactors, and later reverts; verify the relevant implementation, not just the commit's presence. The original changes are in `experiments/pndr-mailbox/src/{store,admission,publication}.rs`, with batch regressions in `get_batch_tests.rs`. If absent, carry forward the focused change within the active task's scope and file ownership before running; do not merge unrelated branch work or reset retained state. An exact historical reproduction may retain its old binaries when explicitly required, but must be labeled as such.
- **Check what will actually execute.** Use provider binaries and source-including workers built from that verified source with the task's required profile, features, and locks. Rebuild only affected outputs and create/select matching immutable artifacts through the existing artifact workflow when needed. A current source checkout does not update a frozen provider, an already running process, or a manifest pinned to older bytes. Preserve historical artifacts and runs; do not replace executables in use or silently change an existing run's bindings. Resolve missing source or artifact provenance before the affected run; continue independent authorized work if an exact pin or ownership conflict prevents adoption.
- **Preserve the optimization's trust boundary.** It reuses authenticated object bytes, receipts, and audit metadata within the same locked request/audit; it does not authorize a persistent cache of mutable state or skipped audits. Keep the complete fresh audit, corruption detection, response limits, current authorization, accounting, and WAL/durability checks. The commit requires no new optimization flag; preserve existing feature and admission controls.
- **Keep performance evidence scoped.** Todd reports **83.6% fewer cached read bytes** and **43.4% less elapsed time** in the focused case. These are not whole-network throughput claims or mandatory thresholds for every test. The commit includes the ignored `funded_provider_read_cost` measurement. Use focused correctness/regression coverage under §4; rerun performance measurements only for a relevant change or suspected regression, with matched conditions and no competing heavy work. Do not add the benchmark to every DPoS run.

### Reuse the current wallet and provider paths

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

## 7. Delegate useful work, not ceremony

Use native subagents proactively for independent implementation, focused diagnosis, or a bounded review. Preserve the selected primary model and explicit routing; otherwise prefer the latest supported Sol model at High for ordinary children.

Give each child a clear outcome, file ownership, and stopping condition. Use one writer per file set. Avoid duplicate builds, repeated reviews, unnecessary worktrees, and agents assigned merely to fill concurrency slots. Review sensitive changes independently when that is likely to catch a material error; a separate report is not required for every iteration.

Before expensive parallel work, inspect actual CPU, memory, disk, and competing jobs. Use available capacity productively and coordinate worker counts. Keep matched performance comparisons free of competing heavy work. Authorized Daybreak-specific work uses an appropriately authorized GPT-5.6-Sol/High child; unavailable access is a blocker for that operation, not a reason to bypass restrictions.

## 8. Scope, commits, and completion

Complete authorized work autonomously. Honor current slice boundaries, stop conditions, attempt limits, and publication scope; a roadmap alone is not authorization to implement it.

| Repository purpose | Workstation default |
| --- | --- |
| Source | `/media/echo/WD4TB1/privacy_coin/cec/` |
| Support | `/media/echo/WD4TB1/privacy_coin/cec-support/` |
| Optional worktrees | `/media/echo/WD4TB1/privacy_coin/cec_subagents/` |

Resolve paths explicitly from worktrees. Routine in-scope local edits, dependency setup, available sudo, Git commits, and CEC-owned development services are authorized within existing permissions. Preserve unrelated work, configured tools, approval settings, model choices, and notifications. Never request or store sudo passwords. Keep development networks isolated and test APIs on loopback.

Commit completed scoped changes in each affected repository unless instructed otherwise; keep source and support commits separate. Verify the intended remote before network Git operations. Pushes, PRs, merges, releases, deployment, paid resources, and real-fund actions require task authorization; do not ask again when it is already present. Keep experimental admission and public activation disabled unless separately authorized.

Update maintained documentation when behavior changes. One concise completion note normally suffices: what changed or was removed, checks actually run, remaining limitations or deferred work, commits, and any owned processes/worktrees still active. Keep verbose logs private. Do not create duplicate status reports or evidence catalogs without a concrete need.

Report `PASS`, `FAIL`, `BLOCKED`, and `NOT_RUN` with their actual scope. Distinguish implementation demonstrated, formal qualification incomplete, and activation unauthorized. Never claim a skipped campaign passed. Finish the authorized task once its useful evidence is sufficient.
