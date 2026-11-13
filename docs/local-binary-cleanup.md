# Clean up old local build outputs and retired test runs

Open Codex in `/media/echo/WD4TB1/privacy_coin/cec` and say:

> Read `docs/local-binary-cleanup.md` and carry out the cleanup prompt below.

## Cleanup prompt

Clean up legacy compiled binaries and verified obsolete small files from this
checkout's `.local`, the explicitly retired LLWR runs listed below, idle
generated Cargo outputs in this checkout's `target/`, and the additional Cargo
cache/executable scopes below. Target **500 GiB** if eligible files provide it;
otherwise report the recovered space and shortfall without expanding the scope.
Finish the eligible selections in these authorized scopes even if they exceed
the target.
Select binaries, disposable fixtures, aliases and Cargo outputs **older than three
days** at execution time. LLWR retirement has its own exact-run authorization
below. Proceed without another confirmation for this bounded cleanup.

### Compiled binaries

These outputs can be rebuilt; retiring their exact historical replay is
authorized.

- Inspect the current checkout and active processes. Preserve unrelated work and
  binaries in use; do not stop unrelated processes.
- Select regular compiled files by ELF or static archive format, including Rust
  executables, shared libraries, object files, `.a` and `.rlib` files. Executable
  permission or a `.bin` extension alone is insufficient. Require archive magic
  and an `.a` or `.rlib` suffix for static archives: Debian packages also use the
  archive format and must remain. Skip symlinks and nested mounts, including
  same-device bind mounts.
- Include eligible frozen run copies and `.local/artifact-store` executable
  objects. Account for every hard link inside the authorized scope. Do not delete
  copies outside the authorized roots. The Cargo and subagent passes below
  explicitly extend this checkout's `.local` scope; they do not permit a general
  scan or cleanup of all `privacy_coin` content.

### Idle Cargo outputs in the main checkout

The owner also authorizes retiring old, idle generated Cargo outputs under
`/media/echo/WD4TB1/privacy_coin/cec/target/`. These are rebuildable compiler and
build-script products, including dependency artifacts, fingerprints, incremental
caches and generated build directories; they are not limited to ELF/archive
formats. Do not use a broad `cargo clean`. Other worktrees are covered only by
the exact Cargo and executable scopes below; `experiments/`,
installed tooling and arbitrary directories named `target` remain excluded.

- Identify current Cargo/rustc processes and their actual output paths, open files
  and mappings. Preserve the entire profile/output tree used by an active build,
  including a build launched from a different worktree. Do not stop that build.
- Coordinate deletion with the existing Cargo cache/profile lock for the selected
  output tree, acquiring it nonblockingly and holding it through removal. A newly
  invented lock does not exclude Cargo. Preserve a locked profile or one whose
  inactivity cannot be established; do not remove lock files to bypass a writer.
- Select only positively identified generated outputs. Check every contained
  entry's age before selecting a whole cache/build directory; preserve mixed or
  recent directories, or select only separately verified old children. Preserve
  source, user-maintained manifests, custom files, environments and tooling even
  when found under `target/`.
- Apply the same no-symlink, nested-mount, ownership, identity, active-inode and
  hard-link safeguards as the binary pass. Leave outputs with unresolved current
  use in place and report the skipped scope. Keep recent useful build caches.

### Additional approved Cargo outputs

The owner subsequently approved the **37.12 GiB reviewed rebuildable scope** in
`.local/main-local-review-20261113T213611Z/additional-Cargo-caches.json`. Include
these three roots, relative to `/media/echo/WD4TB1/privacy_coin/`, in future
cleanup selections:

```text
cec/.local/combined-w07-w08-canonical-build-01/target
cec_subagents_archive_20260927/w05-provenance-v2-astra-20260920/.local/target-w05-provenance-v2
cec-explorer/target
```

Apply the main Cargo pass's three-day age, current-use, existing profile-lock,
identity, ownership, no-symlink, nested-mount and complete hard-link checks.
Select only generated `debug/` and `release/` products and their known compiled
root artifacts. Preserve recent outputs, lock files, cache markers, custom files,
source, tools and environments. Keep the explorer's `target/audit/`, `target/tmp/`,
`.local/`, `node_modules/` and source tree; they are outside this selection.

The archived `target-w05-provenance-v2` retains top-level Cargo artifacts after
its dependency caches were pruned. Missing `deps/` alone does not invalidate
that recorded provenance. Confirm its Cargo marker, existing profile locks and
artifact identity; require ELF/archive magic for compiled products and Cargo
provenance for `.d` outputs. Preserve adjacent native diagnostic fixtures and
all other directories. Do not remove a whole cache based on its name.

Build a fresh selection rather than replaying the dated review file or helper.
The corresponding cleanup record is
`.local/additional-cargo-cleanup-20261113T215102Z/`. This approval covers rebuildable
outputs only; it does not authorize artifact-generation retirement, NSR/native
history retirement or verifier-scratch deletion.

### Reviewed subagent build outputs and frozen executable aliases

On November 13, 2026 the owner authorized the reviewed **228.11 GiB candidate
scope** from `.local/artifact-subagent-review-20261113T202933Z/`, subject to fresh
safety checks. Follow-up removal records are in
`.local/expanded-binary-cleanup-20261113T205700Z/`. Neither historical inventory
substitutes for the current checks below. This permits retiring old generated
compiler products and compiled executable copies only. It does not retire any
additional native run or private state. The review's byte estimate is not a
promised filesystem gain.

The owner's later approval of the rebuildable-first proposal in
`.local/subagents-cleanup-review-20261113T211236Z/proposal.json` adds the old DPoS
Cargo children and copied test/observer executables below (review estimate
**58.61 GiB**). This is separate from the earlier 228.11 GiB selection; it does
not approve verifier scratch, wallet/history retirement or worktree removal.
The corresponding removal receipt is
`.local/subagent-rebuildable-cleanup-20261113T212655Z/receipt.json`.

Resolve the following thirteen Cargo cache roots relative to
`/media/echo/WD4TB1/privacy_coin/`:

```text
cec_subagents/dpos-source/.local/dpos-s02-target
cec_subagents/efficiency-phase1-20261024/.local/efficiency-phase1/target
cec_subagents/efficiency-phase2-20261024/.local/efficiency-phase2/target
cec_subagents/efficiency-phase3-20261024/.local/efficiency-phase3/target
cec_subagents/efficiency-phase4-20261024/.local/efficiency-phase4/target
cec_subagents_archive_20260927/a5-w05-provenance-compat-sol6-20260922/.local/w05-v3-qualification-01/target
cec_subagents_archive_20260927/a5-w05-provenance-compat-sol6-20260922/.local/w05-v3-qualification-02/target
cec_subagents_archive_20260927/a5-w08-release-astra-20260923/target
cec_subagents_archive_20260927/cec-a4-fuzz-20260919/fuzz/target
cec_subagents_archive_20260927/cec-a5-backlog-runtime-diagnostics-20260920/.local/target
cec_subagents_archive_20260927/cec-ironwood-final-qualification-freeze-20260920/.local/final-source-qualification-target
cec_subagents_archive_20260927/cec-ironwood-source-qualification-20260920/.local/source-qualification-target
cec_subagents_archive_20260927/primary-a5-w07-integration-20260921/target
```

Apply the main Cargo pass's generated-layout, per-entry age, ownership, current-use
and existing profile/cache-lock checks to each root. Recognize Cargo products
through actual `debug/` or `release/` layouts (`deps/`, `build/`, `.fingerprint/`,
`incremental/` and `examples/`) and their generated root artifacts. Preserve lock
files, cache markers, recent outputs, custom files, environments and source.
Do not delete a mixed-age cache wholesale. A missing cache is already cleaned;
a newly reused path still needs current classification and inactivity checks.

The later rebuildable-first approval supersedes the earlier exclusion of
`cec_subagents/dpos-source/.local/dpos-s02-target`. Clean only its individually
verified old generated outputs while the selected cache/profile is idle and its
existing Cargo locks are held. Preserve its recent outputs and every active or
unresolved profile. This mixed-age cache must never be removed wholesale.

Preserve the reviewed native diagnostic fixtures named `crossed-target` and
`different-target`; a `*-target` name is not evidence of a Cargo cache. Do not
automatically add newly discovered cache roots.

The same approval covers copied test executables in these direct-entry build
output directories, relative to `cec_subagents/`:

```text
wallet-w04-w05/cec/.local/s03-build
wallet-w04-w05/cec/.local/s04-build
wallet-w04-w05/cec/.local/s05-build
llwr-future-threads-20261008/.local/release14-20261009-01
dpos-source/.local/dpos-s05-p7-build
```

It also covers the generated observer executable in direct children matching
`nam-dpos-main-integration-source/.local/observer-builds/observer-build-*`.
Recheck each child's build provenance and expected observer role before scanning
its direct regular files. Newly generated children in this fixed family are
covered when they meet the same age, ownership, format and inactivity rules.

Use `.local/subagents-cleanup-review-20261113T211236Z/additional-old-executables.json`
as the original classification record, not a replayable deletion list. Scan only
direct regular ELF files and magic-verified `.a`/`.rlib` products in these
explicit directories. Check all links and current use again. Preserve reports,
manifests, source, GPM/browser profiles, keys, tools, physical-test evidence and
all other subdirectories. A `*-build` name does not authorize removing the whole
mixed-content directory or traversing its private data.

For frozen executables, derive the fixed allowed directories from the parents of
reviewed **non-Cargo compiled-file** paths in
`.local/artifact-subagent-review-20261113T202933Z/fully-accounted-candidates.json`.
Use `runtime-binary-directories.json` there to confirm their executable-directory
classification. Exclude the main artifact object directory from this derivation;
it is already covered by the artifact-store pass. Scan direct entries of these
explicit runtime/native `bin/` and build-output `bin/` directories only, rechecking
ELF/archive format and age. Do not traverse their surrounding wallet, database,
keyring, public-page, signing, recovery or evidence trees. Source `src/bin/`
directories, scripts and noncompiled entries remain untouched.

This historical inventory fixes the allowed directory scope; it is not a reusable
deletion list. Build a fresh selection and process/identity census each time.
Do not rerun its dated review helpers unchanged. If the scope inventory is
missing, report that expanded frozen-executable scope as unresolved instead of
searching broader native state. Other independently authorized scopes may proceed.

Preserve installed tooling even when an inventory entry happens to sit under a
run directory. In particular, retain the Bitcoin installation at
`cec_subagents/swaps-s01-source/.local/CEC-SWAPS/S07/tools/bitcoin-28.1/`, all other
`tools`/toolchain/environment trees, and any aliases of protected inodes. Keep the
shared CometBFT engine while its complete link set/current use remains unresolved;
keep unmatched external aliases such as the reviewed `sleep` test inode too.

Coordinate the complete old compiled-file selection across the main artifact
store, allowed frozen executable directories and allowed Cargo caches. Account
for **every hard link of each selected inode** before deleting any of its names;
if any link is unlocated, recent, active, installed tooling or outside the
explicitly authorized roots, preserve that inode and all its selected aliases.
Count shared data once. Hold the main artifact store's existing `writer.lock`
and `migration.lock` throughout deletion of its objects, existing Cargo locks
through cache removal, and existing managed-run operation leases for affected
frozen run entries. Preserve a busy tree rather than stopping unrelated work.
Retain manifests, selectors, source, useful logs and every native state/history
file; record any loss of historical executable replay without rewriting those
records or repointing selectors.

### Explicitly retired LLWR native runs

On November 13, 2026 the owner authorized permanent retirement of the following
eleven run roots under `.local/llwr-v1.0-20261005/`:

```text
B1-N9
B1-N9-02
B1-N9-03
B1-N9-04
B1-N9-05
B1-N9-06
B1-N9-07
B1-N9-08
B1-N9-09
B1-N9-10
B1-N9-11
```

This exact allowlist supersedes the older preservation checkpoint for these runs
only, including their failed, paused and uncertain outcomes. Retire their
generated native state as complete runs: wallet databases, keys, signing history,
public indexes/pages, raw replay history and other run payloads go together.
Their identities must never be resumed or reused. This is permanent retirement,
not a claim that source, reports and keys can reconstruct the same run afterward.

Before removal, preserve small run reports, manifests and useful logs in a fresh
private cleanup directory outside the selected roots. Preserve the surrounding
LLWR root reports, handoffs, source drafts, worktrees and all nonlisted runs in
place. Record the original run-root identities, preserved-file inventory and
retirement disposition in the cleanup receipt; do not overwrite the historical
failure or pause records. Mark any retained metadata clearly as belonging to a
retired, nonresumable run.

Verify the selected roots are the same historical runs, inactive, owned and
canonical, with no nested mounts or registered source worktrees inside them.
Use bounded descriptor-anchored removal without following symlinks. Handle
read-only directories through their verified directory descriptors; restore modes
on any surviving directories. Report an active or otherwise unresolved root and
preserve it rather than broadening the selection.

The November 13 retirement record is in
`.local/run-retirement-20261113T201152Z/`: consult `retirement-plan.json`,
`llwr-receipt.json` and its private `preserved/` archives. The LLWR parent also
contains `B1-N9-RETIREMENT-20261113.json`, marking the identities as retired.
These dated helpers are evidence, not reusable cleanup commands.

On repeat cleanup, consult prior retirement receipts first. Missing retired roots
are an already-completed selection. Continue a recorded partial retirement only
after rechecking the remaining root's identity and current use; do not recreate
old state, rerun dated helpers unchanged, or treat a newly reused path as the same
authorized historical run. Age or a `B1-N9*` glob does not authorize other runs.

### Obsolete small files

Remove complete, independently generated synthetic/unit-test fixture directories
when their maintained test generator and current references establish that they
are disposable. Check every contained entry's age; an old directory name or
parent timestamp alone is insufficient. Remove a fixture's synthetic state
together, preserving surrounding reports and logs.

Known candidate families from the November 10, 2026 cleanup are:

| Location under `.local` | Required classification |
| --- | --- |
| `lab-driver-test-<uuid>`, `lab-profile-gate-test-<uuid>`, `net-observe-test-<uuid>` | Exact test-generated names and matching synthetic sentinel; inspect `crates/cec-lab/tests/`. |
| `eth-public-policy-v1/store-<label>-<pid>-<random>` and `monitor-<label>-<pid>-<timestamp>` | Standalone fixtures from the `cec-swap-core`/`cec-swap-eth` test helpers; preserve measurement dependencies. |
| `llwr-v1.0-20261005/store-tests/cec-llwr-store-<hex>` | Standalone store regression fixtures; keep the parent test logs. |
| `abci-unit-tests/<pid>-<counter>` | Synthetic probe fixtures from `crates/cec-abci/src/probe.rs`. |
| `nsr-backlog-tests/<label>-<pid>-<timestamp>` | Synthetic accounting fixtures with the matching no-secrets sentinel. |

Recheck these generators and references at execution time. In particular, retain
`eth-public-policy-v1/store-audit-32769-293461-17559842518988819208` while its
measurement report refers to it. Preserve `core-tests`, specialized native and
qualification histories outside the exact LLWR retirement above, and top-level
reports. Preserve intentionally retained failed diagnostics, including
`storage-metrics-tests`; do not infer disposability from a `test` or `wallet` name.
Leave fixtures containing unclassified special files alone.

Also remove redundant `.publication-<pid>-<timestamp>-<sequence>` hard-link aliases
in inactive, explicitly identified **public** PageStore index `objects/`
directories. Start with the old `llwr-v1.0-20261005` public indexes; obtain index
names from the maintained PageStore/paged-state implementation. Require both
paths to be old, owned, read-only regular files, with a same-directory lowercase
64-hex canonical name sharing the **same device and inode** and link count at
least two. Recheck immediately before unlinking, retain the canonical name, and
verify its identity, size, modification time and mode afterward. Preserve every
unmatched or partial publication file. Do not modify authenticated budget journals
or counters. Removing these aliases mainly reduces file count; their shared data
blocks remain allocated.

### Preservation, execution and results

- Preserve source, scripts, manifests, useful reports and logs, installed tools,
  and all databases, keys, wallets, signing history and recovery data outside the
  complete disposable fixtures and exact LLWR retirement identified above. Age
  alone never authorizes retiring another native run or deleting its private
  state. Keep other failed, unfinished and `UNKNOWN` histories.
- Prune wallet, keyring, identity, signing and public-page/index state trees
  **before the binary scan**. Only examine narrowly identified public index
  directories for the alias pass. Avoid repeated whole-`.local` size scans or
  reading millions of nonbinary evidence objects just to inspect binary magic.
- Preserve installed tooling and dependencies, including `.local/tools`,
  `.local/toolchains`, `.local/go-mod`, `.local/schema-venv`, Python environments
  and `node_modules`. Detect nested environments through `pyvenv.cfg` and prune
  them before traversal.
- Use a fresh cleanup directory under `.local` for the selected file list and
  concise result. Previous cleanup folders and their receipts are historical
  evidence; never execute their dated helpers unchanged or overwrite records.
- Preserve active files and their aliases. Inspect current executable, working
  directory, open-file and mapped-file references; do not reuse old PID exception
  lists or stop unrelated processes. Report partial process visibility honestly.
- Hold the artifact store's writer and migration locks while deleting its
  objects. Recheck selected identities, ages and formats before removal. For
  whole fixtures, revalidate their complete metadata inventory, then use bounded
  removal that does not follow symlinks. Apply the exact-run checks above for
  LLWR retirement and the generated-output checks for Cargo cleanup. Never use
  path-based permission changes through untrusted links; skip read-only fixtures
  or use anchored directory descriptors. Restore any temporary modes on surviving
  directories.
- Verify selected paths are gone and measure **actual filesystem available-space
  gain**. Count hard links once. Distinguish file-count reduction from storage
  recovery, and note concurrent disk activity if it affects the measured gain.
  Report preserved exceptions and active files skipped.

Finish with files/directories removed, actual space recovered, remaining free
space, cutoff, retired run roots, skipped active build scopes and result location.
This task needs no builds, native campaign, push or deployment.

## Scope notes

Rebuilding can produce different bytes. Retained manifests and reports stay in
place, but retired binaries may no longer support exact historical replay.

For lean future builds, follow the [artifact guide](../crates/cec-lab/ARTIFACTS.md#publish-and-select).
Cleanup must not strip or rewrite retained executables through any alias.

This cleanup permits only the bounded binary, disposable-fixture, redundant
public-alias, explicitly listed Cargo-output/cache and subagent executable
scopes, and exact LLWR retirement selections above. It does not authorize
general deletion of old native runs, other wallets or whole subagent worktrees.
`scripts/cec-lab-cleanup.py` has a different bounded run contract and is not a
general bulk-cleanup tool. `cec_artifacts.py gc-dry-run`
deletes nothing. Alias removal preserves canonical data but changes directory and
inode metadata; LLWR retirement removes the selected runs' replay and recovery
state. Do not describe either result as an unchanged forensic snapshot.
