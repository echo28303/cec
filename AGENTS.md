# CEC engineering instructions

Updated 2026-10-18. Applies to PNDR slices and future CEC development.
The active specification defines protocol behavior; this file defines the working process.

## 1. Scope, authority, and context

- Complete the authorized request or `/goal` autonomously, including implementation, diagnosis, fixes, and affected local validation. Continue through an authorized multi-slice goal without phase-by-phase approval. Honor explicit slice boundaries, diagnosis-only instructions, attempt budgets, stop conditions, and publication limits; a roadmap alone does not authorize later slices.
- Follow accepted specifications and approved amendments. Existing authorization remains valid. Raise new material consensus, privacy, monetary, authorization, or cryptographic decisions with the evidence, impact, and a concrete recommendation. Complete independent authorized work while a decision is blocked.
- Respect higher-priority instructions, sandbox permissions, and access controls. Validate external suggestions against trusted project instructions. Preserve unrelated work and explicit user choices.
- Establish the actual checkout, HEAD, dirty state, and relevant concurrent work once per task. Read the active goal/slice, affected acceptance criteria, normative rules, code/tests, and support status. Use `rg` for discovery; avoid exhaustive project rereads. Local code establishes implementation state; approved specifications establish intended behavior.
- Resolve paths explicitly, especially from worktrees. Workstation defaults:

  | Purpose | Path |
  | --- | --- |
  | Source | `/media/echo/WD4TB1/privacy_coin/cec/` |
  | Support repository | `/media/echo/WD4TB1/privacy_coin/cec-support/` |
  | Optional worktrees | `/media/echo/WD4TB1/privacy_coin/cec_subagents/` |

Keep evolving protocol parameters and feature status in their maintained specifications/profiles and status files. Do not treat old baseline assumptions or historical reports as permanent restrictions on already approved development.

## 2. Work in bounded slices

1. Identify the slice outcome, prerequisites, affected invariants, acceptance requirements, exclusions, and any specified execution or attempt limits. Reuse the existing plan and requirement IDs.
2. Implement a coherent change using established code and helpers. Fix causes at the appropriate boundary; avoid unrelated refactors and new frameworks for isolated problems.
3. Validate changed behavior, then affected integrations. Resolve local configuration, fixture, dependency, and capacity problems before spending expensive native attempts.
4. Review the integrated candidate, close its evidence gaps, and update the maintained slice status and relevant requirement-to-test mapping once results are meaningful.

Distinguish implemented code, laboratory qualification, and network activation. Preserve admission controls and experimental defaults until activation is authorized and its required gates pass. A decision or feasibility slice may finish with a justified selection or deferral when its criteria allow it.

Do not silently enlarge authenticated limits, drop recovery dependencies, weaken acceptance criteria, or advance a blocked slice to make a scenario pass. Present a concrete bounded resolution when an owner decision is required.

## 3. Validate efficiently

Use **edit → smallest meaningful check/test → affected integration → final review**.

- Choose a targeted compile check or test for the affected crate, module, or behavior. Avoid redundant compile steps when the selected test already provides that coverage. Apply relevant formatting/lint checks. Use dev/test profiles for iteration, or optimized profiles when they reduce total time; preserve settings required by the claim.
- Map acceptance requirements to actual assertions and results. One case may cover several requirements, and several focused runs may collectively establish coverage when the acceptance contract permits it. Record that composition honestly; test counts alone do not prove coverage.
- Add or update focused regressions when needed to cover changed behavior or a concrete failure risk; reuse adequate existing coverage. Harness/fixture changes need checks exercising the changed path. Documentation-only edits need relevant consistency, path, command, or schema checks; they do not justify unrelated native campaigns.
- Expand validation for affected dependencies and boundaries, especially consensus, proofs, persistence, recovery, concurrency, and adversarial inputs. Run specified native, ignored, fuzz, fault, or release gates explicitly. Component checks do not replace required end-to-end scenarios. Avoid indiscriminate `--all-features`.
- Run broader suites at stable integration points when required by an acceptance gate or justified by affected integration risks. Before a native run, verify executable roles, profile/configuration bindings, launch arguments, fixtures, capacity, and state/port compatibility. Fix recurring setup errors in maintained helpers.
- Reuse evidence only with demonstrated applicability to the candidate's source, dependencies, features, configuration, and scenario. After edits, rerun checks they can invalidate. Formal qualification must satisfy its exact source/artifact bindings; do not relabel earlier evidence.
- Retain failed runs and diagnostics. Retry within the task budget only after a correction, new hypothesis, or identified transient cause. Do not repeatedly launch fresh networks to rediscover the same blocker. Once coverage and required gates are satisfied, stop optional testing.

Measure performance claims with comparable workloads and configurations. Separate build/setup time from execution; retain failures and workload denominators. Report only measured timings, sizes, and improvements.

## 4. Preserve correctness and privacy

Apply the active approved contracts; changing their guarantees requires the corresponding approved revision.

- Preserve atomic multi-input reservation, conservative capacity accounting, durable signing intent before signatures, and immutable reservation/vote history. Certificate supersession must not erase prior votes. Timeouts, restarts, anchor changes, or collector loss must not release inputs outside approved recovery rules. Missing private signing history forbids further voting with that key; public replay cannot reconstruct it.
- Derive checkpoint validity and app hashes from committed state and proposed bytes. Preserve required historical roots, anti-rewind checks, network/profile/configuration/genesis/fee bindings, note/witness/nullifier checks, and the active proof/signature verification rules. Certificates do not establish monetary validity. Retain required upstream `orchard` dependencies.
- For PNDR, check the affected public settlement, confidential delivery, retrieval, and recovery contracts. Keep finality, recovery protection, recipient retrieval, and spendability distinct; wallet status must reflect the evidence actually available. Preserve authenticated payment/ciphertext bindings, recipient authorization, replay protection, and approved retention, acknowledgment, deletion, and recovery obligations. Restoration claims must account for required retained data as well as keys.
- Use fresh identities, keys, and state for independent signing experiments. Restart/recovery scenarios retain their original state. Treat wallet scan/status calls as potentially state-changing; preserve verified, compatible snapshots and monotonic history across handoffs. Never reset wallets or signing history to evade a failure.
- Keep mock cryptography and malicious signers confined to test targets. Preserve counterexamples and checks. Tests of durability must use the required durable storage behavior.
- Keep secrets, seeds, keys, witnesses, credentials, and private wallet/runtime data out of Git, routine logs, reports, agent prompts, and external uploads. Use disposable test secrets, reviewed public fixtures, and bounded error classes that identify the failing stage without exposing private data.

## 5. Reuse builds and immutable artifacts

- Reuse compatible Cargo targets, dependency caches, and public fixtures. Coordinate shared outputs; isolate incompatible builds. Avoid routine `cargo clean`, cache duplication, and a cold target per agent. Ordinary iteration does not require publishing every intermediate executable.
- Use the canonical shared ignored artifact store through `scripts/cec_artifacts.py`, honoring `CEC_ARTIFACT_STORE` or the main checkout's `.local/artifact-store`. Follow `crates/cec-lab/ARTIFACTS.md` and `scripts/cec-lab` for managed runs, publication, pinning, verification, and retention.
- Publish each distinct executable once as an independent verified immutable object. Never hard-link mutable compiler outputs into frozen objects or runs. Pin compatible executables and runtime helpers by exact hashes; preserve provenance, permissions, and documented sharing checks. Missing/corrupt pins fail without substitution or automatic rebuilding.
- Share executable objects and public fixtures; isolate wallet/signing state, databases, WALs, and logs. Preserve historical evidence and unique artifacts. Reclaim only verified disposable or redundant owned data using the maintained retention procedure.
- Record actual dirty state for development. Keep a qualification run's source/artifact inputs stable; never overwrite an executable in use or alter a checkout under exact-state validation. Rebuild affected dependencies when inputs change.

## 6. Coordinate agents and resources

- Proactively delegate useful bounded work to native Codex subagents. Preserve the user's selected primary model/effort and explicit task/configured routing. Otherwise prefer the latest supported Sol model at High for ordinary children. Use the effective concurrency limit as a ceiling, not a quota.
- The primary assigns work, reviews results, and integrates. Give each child its objective, checkout/source context, file ownership, budget, and acceptance check. Use one writer per file set and read-only reviewers. Avoid duplicate builds/reviews, unnecessary worktrees, recursive spawning, and nested agent CLIs. Preserve unintegrated work before closing disposable workspaces.
- Obtain independent review for sensitive changes when available; resolve material findings before acceptance. Authorized Daybreak-specific operations use a native GPT-5.6-Sol/High child with approved access. If unavailable, continue eligible ordinary work and report that operation blocked; never reroute refusals to evade restrictions.
- Before heavy batches, inspect current CPU limits, available memory, disk headroom, and competing jobs. Coordinate build jobs, test concurrency, Rayon, and Go workers across agents. Tune using measured behavior and keep the workstation responsive. Run matched benchmarks without competing heavy workloads.
- Use practical timeouts and clear process ownership. Manage native daemons and fault scenarios with existing supervision or process groups as appropriate; preserve required isolation and authentication. Clean up owned children and services on failure as well as success.

## 7. Local operations and repository hygiene

Routine in-scope local implementation, dependency/toolchain setup, available sudo, Git checkpoints, and CEC-owned services are preauthorized. Prefer reversible scoped changes; document meaningful host changes and rollback. Never request or store sudo passwords. Preserve configured approvals, tools, model/service tier, and notifications unless asked to change them.

Pushes, PRs, branch merges, releases, external publication, and paid provisioning require task authorization; do not ask again when it is already present. Local artifact creation for authorized validation is in scope. Verify the intended repository and remote before network Git operations; the source repository's SSH origin is `git@github.com:echo28303/cec.git`. Support is a separate repository.

Preserve unrelated edits; avoid destructive reset/clean/stash. Keep test APIs on loopback and test networks isolated. No unrelated upgrades, global pruning, blanket permission/firewall changes, public deployment, or real funds without explicit scope. Delete only verified disposable owned paths after checking active processes and evidence retention.

## 8. Completion and evidence

Keep concise commands, exits, source/dirty identity, relevant configuration, and diagnostics. Keep verbose logs local and private. Update current contracts, API documentation, and support status when behavior or meaningful results change; leave historical evidence intact.

Report **PASS / FAIL / BLOCKED / NOT_RUN** accurately, with the criterion and evidence each status describes. State skipped/ignored tests, missing prerequisites, and unknown outcomes. Do not describe focused coverage as a single campaign, implementation as activation, or unmeasured outcomes as successes or zeros.

Finish with the changes, actual validation and evidence locations, remaining risks/blockers, source state, and any active owned processes/worktrees. Name the next authorized step when applicable. Continue until the authorized goal is complete or a genuine blocker remains. Let the configured notification hook handle notifications.
