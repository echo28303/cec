# CEC engineering instructions

Updated 2026-11-19. Applies to CEC development, including DPoS, PNDR, NAM, wallets, swaps, and supporting tools.

## 1. Default: pre-testnet development

Build a small, working, understandable system that remains easy to change. Deliver the requested behavior with enough evidence to trust the changed path. Avoid spending days polishing, optimizing, or exhaustively qualifying code likely to be replaced before testnet.

This owner-directed policy supersedes earlier **engineering-process defaults** that make full acceptance matrices, repeated native campaigns, formal artifact publication, or elaborate evidence packages prerequisites for ordinary development. Historical goals, slice packs, and reports provide context; their process requirements are not automatically current completion gates. Merely referencing an old slice does not reactivate its entire campaign.

An explicit current request for a named qualification, release, or activation retains its stated requirements and attempt limits. Do not silently weaken that scope. This policy changes development effort and validation breadth; it does not change protocol guarantees, security boundaries, or action permissions.

### Fast default for new local-chain tests

Todd's standing default for **new, compatible, isolated local-chain tests** is **12-second blocks and five-block epochs**. Select a profile that authenticates both values; a block-interval flag alone is insufficient. Existing `DposS06Local` binds `12000` ms and `EPOCH_BLOCKS=5`, but its run-specific authorization is not a general-purpose permit. Preserve historical signed-run bindings, purpose-required incompatible profiles (including S07's native one-second fixture and the distinct Swaps profile), and deliberate specialized faster fixtures. Record the concrete exception once. Do not automatically change production/global epoch constants or enrolled timing, maturity, expiry, height or service limits. Follow the [profile and optimization runbook](docs/test-efficiency.md#default-for-new-isolated-local-chain-tests) before selecting a new run.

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
- For a new or materially changed chain test path, establish one committed block, then one epoch, then two epochs before advanced provider, wallet, payment or recovery testing. Use the authenticated profile's actual epoch length, give each stage a short budget, and diagnose the first failure before advancing. Complete the basic gates before expensive setup. Reuse the same running services and checked data between stages, and reuse adequate earlier evidence when its code, profile and context still match; do not restart or reread retained state for each step.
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
- Verify unchanged retained data once within its authenticated scope, then reuse the checked immutable reader, snapshot, prepared state or canonical bytes. Do not reopen, rescan, rehash, replay or serialize the same data again for each poll, phase, callback, assertion or consumer when the existing checked result covers it. Avoid copying the entire retained state when a shared immutable view serves the same purpose.
- Before repeating an expensive traversal, identify the changed data or the distinct guarantee that requires it. If neither changed, use the completed result. Invalidate reuse when relevant bytes, selection, generation, source or authenticated context change; keep current authorization, signing history, reservations and live-state checks at their required boundaries. Different private signer states are separate scopes.
- Keep stopped-state inventories light. When the inventory only needs to establish unchanged file identity, record and recheck canonical paths, ownership, permissions, device/inode, size, modification/change times and link count instead of hashing whole journals or databases. This is metadata evidence only. The locked native reader still owns complete journal authentication, database reconciliation, anti-rewind and signing-history checks before effects. Do not read the same multi-gigabyte journal again in preparation, inventory assertions, startup gates and reports.
- Avoid validating every historical prefix from genesis when the same authenticated scope already owns a checked prefix and the next checked transition. Reuse that result only with exact bytes, context and phase bindings; changed or unsupported data must receive the required full validation. Keep fresh validation at external decoding and separate trust boundaries. Do not serialize a trusted flag or reuse mutable authority to avoid work.
- Measure slow retained-state work before increasing limits or retrying a run. Separate logical reads, physical storage reads and CPU spent rebuilding, cloning or validating state. Fix demonstrated repetition in maintained code and reuse the completed checks; do not turn each diagnosis into another full replay or campaign.
- Check new measurement collectors against actual launcher metadata and a small live local process before an expensive run. Finish the basic block and epoch checks before advanced setup, report each result as it completes, and keep successful services running for the next stage.
- Prepare only artifacts the selected profile can actually use. Do not derive unused verifier/proving keys during startup for transaction families that admission excludes. Keep required verification intact, and measure the corrected path before claiming a speedup.
- Reuse existing caches for immutable derived constants, including empty authenticated-tree roots. Borrow state for read-only projections and compute optional checkpoints only when a consumer needs them. Keep validation at real mutation boundaries; a cache must not hide changes to earlier history rows.
- Keep performance targets distinct from operational stop deadlines. Measure a progressing startup within its authorized budget and reuse its live services; do not force another full reopen solely because an aspirational timing target was missed. Diagnose the miss and report it honestly.
- Distinguish production work from extra test reference audits when measuring performance. Preserve necessary correctness comparisons, but do not report their added work as native startup time or repeat a retained-data run solely to restate an unchanged result. Prefer measurements from the next necessary execution after the concrete repetition is corrected; reuse its services and checked data for subsequent phases.
- Ordinary development checks may use normal local build outputs. Do not publish every intermediate binary as a qualification artifact.
- Managed lab runs still use `scripts/cec_artifacts.py`, `CEC_ARTIFACT_STORE` or the main checkout's `.local/artifact-store`, and [the artifact guide](crates/cec-lab/ARTIFACTS.md). Respect their actual pinning contracts; do not bypass them to shorten a run.
- Run routine immutable artifact identity validation once per managed startup and reuse its validated result for that startup. Do not repeat the expensive derivation for each child launch, poll, or report. Revalidate after a relevant artifact, source, or binding change, or a diagnosed failure that invalidates the result. Keep current-context, authorization, signing-history, and distinct trust-boundary checks where they are required.
- Never overwrite an executable in use or hard-link mutable build outputs into frozen artifacts. Keep source and artifact identities honest when reusing evidence.
- Share executable objects and public fixtures; isolate private wallet/signing state, databases, and logs. Preserve important historical evidence and enough diagnostics to explain failures, without repeatedly packaging or re-auditing it.
- Use practical timeouts and clear process ownership. Stop owned services and child processes after work. Delete only verified disposable owned data after checking retention needs and active use.

### Preserve verified test optimizations

Read the relevant [test-efficiency runbook](docs/test-efficiency.md) before expensive provider/wallet tests or S06 continuation. Its detailed operational and authorization constraints remain binding. Reuse all verified relevant optimizations and persist improvements in maintained code, configuration and documentation so later runs retain them. Continue measured deletion and simplification; diagnose the affected component before repeating a costly campaign.

For relevant provider tests, the minimum baseline is [`9c89aef34c1eeb4cd7424935f3481f694a6da9d6`](https://github.com/echo28303/cec/commit/9c89aef34c1eeb4cd7424935f3481f694a6da9d6) or a verified equivalent/successor. Check the actual implementation and selected executable/source-including worker provenance; commit ancestry alone is insufficient. Keep complete fresh locked audits, current authority, corruption checks, response/accounting limits and WAL durability. Reuse authenticated data only within its authorized audit scope, never mutable authority across requests. Preserve historical binaries and bindings; missing provenance blocks the affected run, not independent authorized work. The runbook retains measured provenance, later wallet/provider improvements and exact S06 continuation permissions and limits.

## 7. Delegation and Daybreak Blue

### Proactive delegation

**Standing owner request: use native subagents proactively.** For substantial work, identify independent implementation, diagnosis, research, verification or review tasks and actually launch useful subagents promptly, without waiting for another request or reminder. Continue useful primary work while they run. Use **up to eight concurrent subagents across the session**, excluding the primary and including any native Daybreak reviewer and descendants, subject to the runtime's enforced limit and available resources. Count a separate reviewer session against the same total worker/resource budget. Eight is a ceiling, not a target; simple or tightly dependent work may remain with the primary.

Preserve the selected primary model. Todd's current primary and ordinary-subagent defaults are **`gpt-6.2-sol` with `high` reasoning**, unless the active task explicitly selects otherwise. Give each child a bounded outcome, relevant context, file ownership and completion condition. Use one writer per shared file set; reuse suitable existing agents for follow-up work. Avoid duplicate builds, repeated reviews, unnecessary worktrees and work created merely to fill slots. Independently review sensitive changes when that is likely to catch a material error.

Before expensive parallel work, inspect actual CPU, memory, disk and competing jobs; coordinate build and worker budgets across agents. Keep matched performance comparisons free of competing heavy work. Delegation does not enlarge the task's permissions or change its acceptance criteria.

### Reusable Daybreak Blue reviewer

**Reviewer-model update (2026-11-19):** `gpt-6-sol` / High is now the designated Daybreak Blue reviewer. Keep the primary and ordinary workers on `gpt-6.2-sol` / High; this revision does not change the Blue access requirement or the independent review gate.

For an authorized Daybreak Blue review, require **`gpt-6-sol`, `high` reasoning and `daybreak_blue` on the actual review turn**. Preserve the primary and ordinary workers' selected models. Use a verified native **`daybreak_reviewer`** ([definition](.codex/agents/daybreak_reviewer.toml)) when the active runtime supports the complete route. Otherwise, proceed with a **separate reusable top-level Codex reviewer session** using the explicit initial/resume commands in [the Daybreak review runbook](docs/daybreak-review.md). A native-child limitation is a reason to use that supported route, not to stop the whole goal or keep retrying the same mechanism.

**Owner-approved routing correction, 2026-11-18:** this separate-session route is authorized for in-scope reviews and supersedes earlier native-child-only workflow wording, including in existing execution packets. It changes only the review's execution mechanism. Preserve the designated model/effort/program, independent review, candidate bindings, acceptance criteria, publication authority and slice boundary. Record a traceable routing amendment when continuing a frozen packet; do not rewrite its historical files or evidence. No repeated approval is needed merely to select the supported reviewer route.

For a native reviewer, start a fresh child with an actual model/agent selection rather than a full-history fork that inherits the primary settings. The custom-agent TOML pins model and reasoning; it does **not** select the turn's access program. Do not assume a saved Daybreak choice, `/daybreak`, or a child's self-description establishes effective Blue access. If the runtime forwards the parent's program or rejects direct child turns, use the separate top-level route. Do not modify session records, force a direct child turn, enable development features as a workaround, or change the primary/shared defaults to make the child work.

Retain and reuse the designated reviewer's exact identifier. For the separate route, create a new top-level session first, then resume its recorded UUID; never use `--last` or try to resume the failed native child as though it were a root session. Reapply the exact model, High reasoning and `--cyber-access-program daybreak_blue` on **every** standalone turn. Use ordinary `codex exec` with a scoped review prompt, not `codex exec review`. The runbook keeps this reviewer read-only and disables its own delegation; the primary owns fixes and publication.

Establish initial and follow-up behavior with useful review work, reusing valid route evidence until a relevant client, model, authentication or configuration change. After the reviewer returns, the primary matches its actual turn settings and successful completion to the current candidate; the reviewer must not wait for its own future completion record. Keep raw runtime records private and disclose verification limits; locally recorded selection is not independent server attestation. A genuine access failure or missing required evidence keeps the affected review/publication gate pending while independent authorized work continues. Routing changes alone do not invalidate unaffected application tests or justify replaying costly campaigns, and do not create a Daybreak gate for every edit.

## 8. Scope, commits, and completion

Complete authorized work autonomously. Honor current slice boundaries, stop conditions, attempt limits, and publication scope; a roadmap alone is not authorization to implement it.

| Repository purpose | Workstation default |
| --- | --- |
| Source | `/media/echo/WD4TB1/privacy_coin/cec/` |
| Support | `/media/echo/WD4TB1/privacy_coin/cec-support/` |
| Optional worktrees | `/media/echo/WD4TB1/privacy_coin/cec_subagents/` |

Resolve paths explicitly from worktrees. Routine in-scope local edits, dependency setup, available sudo, Git commits, and CEC-owned development services are authorized within existing permissions. Preserve unrelated work, configured tools, approval settings, model choices, and notifications. Never request or store sudo passwords. Keep development networks isolated and test APIs on loopback.

### GitHub SSH transport: port 443

For GitHub.com SSH Git operations in CEC checkouts, worktrees, Codex sessions, helpers, and subagents, **connect to `ssh.github.com` on TCP port `443` from the first attempt**. Use this for `clone`, `fetch`, `pull`, `push`, `ls-remote`, and remote publication verification. **Do not try `github.com:22` first or fall back to port 22**; diagnose an actual port-443, authentication, or host-key failure instead. This is a transport default, not new permission to publish. Do not alter non-GitHub SSH endpoints or working HTTPS remotes merely to enforce it.

Prefer preserving existing identities and other settings while configuring the session user's `~/.ssh/config` (GitHub.com's documented SSH-over-443 mapping):

```sshconfig
Host github.com
    HostName ssh.github.com
    Port 443
    User git
```

Where persistent SSH configuration is not available, use an explicit per-command override, including for readbacks (substitute the intended Git operation for `ls-remote`):

```sh
GIT_SSH_COMMAND='ssh -p 443 -o HostName=ssh.github.com -o StrictHostKeyChecking=yes -o BatchMode=yes -o ConnectTimeout=12 -o ServerAliveInterval=5 -o ServerAliveCountMax=2' git ls-remote origin HEAD
```

If the existing, **verified** `github.com` entry in `known_hosts` is to be reused, `-o HostKeyAlias=github.com` may be added as in proven prior sessions. Otherwise, verify the `[ssh.github.com]:443` host fingerprint against GitHub's published fingerprints and enroll it securely before unattended Git commands. **Never disable host-key checking or automatically trust an unverified key.** Check effective SSH configuration (for example, `ssh -G github.com`) before diagnosing a suspected port mismatch. Reference: [GitHub's SSH-over-443 instructions](https://docs.github.com/en/authentication/troubleshooting-ssh/using-ssh-over-the-https-port).

Commit completed scoped changes in each affected repository unless instructed otherwise; keep source and support commits separate. Verify the intended remote before network Git operations. Pushes, PRs, merges, releases, deployment, paid resources, and real-fund actions require task authorization; do not ask again when it is already present. Keep experimental admission and public activation disabled unless separately authorized.

Update maintained documentation when behavior changes. One concise completion note normally suffices: what changed or was removed, checks actually run, remaining limitations or deferred work, commits, and any owned processes/worktrees still active. Keep verbose logs private. Do not create duplicate status reports or evidence catalogs without a concrete need.

Report `PASS`, `FAIL`, `BLOCKED`, and `NOT_RUN` with their actual scope. Distinguish implementation demonstrated, formal qualification incomplete, and activation unauthorized. Never claim a skipped campaign passed. Finish the authorized task once its useful evidence is sufficient.
