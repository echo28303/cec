# Clean up old local build outputs and retired test runs

Open Codex in `/media/echo/WD4TB1/privacy_coin/cec` and say:

> Read `docs/local-binary-cleanup.md` and carry out the cleanup prompt below.

## Cleanup prompt

Clean up legacy compiled binaries and verified obsolete small files from this
checkout's `.local`, the explicitly retired LLWR runs listed below, and idle
generated Cargo outputs in this checkout's `target/`. Target **500 GiB** if eligible files provide it; otherwise
report the recovered space and shortfall without expanding the scope. Finish the
eligible selections in these authorized scopes even if they exceed the target.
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
  copies outside this checkout's `.local` in this binary pass. The separate Cargo
  output pass below also covers this checkout's `target/`.

### Idle Cargo outputs in the main checkout

The owner also authorizes retiring old, idle generated Cargo outputs under
`/media/echo/WD4TB1/privacy_coin/cec/target/`. These are rebuildable compiler and
build-script products, including dependency artifacts, fingerprints, incremental
caches and generated build directories; they are not limited to ELF/archive
formats. Do not use a broad `cargo clean` or extend this permission to other
worktrees, `experiments/`, installed tooling or arbitrary directories named
`target`.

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
reports. Preserve intentionally retained failed diagnostics, including `storage-metrics-tests`; do not infer disposability
from a `test` or `wallet` name. Leave fixtures containing unclassified special
files alone.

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
  path-based permission changes through untrusted links; skip read-only fixtures or use anchored directory
  descriptors. Restore any temporary modes on surviving directories.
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

This cleanup permits only the bounded binary, disposable-fixture, redundant
public-alias, main-checkout Cargo-output and exact LLWR retirement selections
above. It does not authorize general deletion of old native runs, other wallets
or subagent worktrees. `scripts/cec-lab-cleanup.py` has a different bounded run
contract and is not a general bulk-cleanup tool. `cec_artifacts.py gc-dry-run`
deletes nothing. Alias removal preserves canonical data but changes directory and
inode metadata; LLWR retirement removes the selected runs' replay and recovery
state. Do not describe either result as an unchanged forensic snapshot.
