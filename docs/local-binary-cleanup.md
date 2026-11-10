# Clean up old local binaries and disposable small files

Open Codex in `/media/echo/WD4TB1/privacy_coin/cec` and say:

> Read `docs/local-binary-cleanup.md` and carry out the cleanup prompt below.

## Cleanup prompt

Clean up legacy compiled binaries **and verified obsolete small files** from this
checkout's `.local`. Target **500 GiB** if eligible files provide it; otherwise
report the recovered space and shortfall without expanding the scope. Select
files **older than three days** at execution time. Proceed without another
confirmation for the bounded cleanup described here.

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
  copies outside this checkout's `.local`.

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
qualification histories, and top-level reports. Preserve intentionally retained
failed diagnostics, including `storage-metrics-tests`; do not infer disposability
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
  complete disposable fixtures identified above. Age alone never authorizes
  retiring a native run or deleting its private state. Keep failed, unfinished
  and `UNKNOWN` histories.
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
  removal that does not follow symlinks. Never use path-based permission changes
  through untrusted links; skip read-only fixtures or use anchored directory
  descriptors. Restore any temporary modes on surviving directories.
- Verify selected paths are gone and measure **actual filesystem available-space
  gain**. Count hard links once. Distinguish file-count reduction from storage
  recovery, and note concurrent disk activity if it affects the measured gain.
  Report preserved exceptions and active files skipped.

Finish with files/directories removed, actual space recovered, remaining free
space, cutoff and result location. This task needs no builds, native campaign,
push or deployment.

## Scope notes

Rebuilding can produce different bytes. Retained manifests and reports stay in
place, but retired binaries may no longer support exact historical replay.

This cleanup permits only the bounded binary, disposable-fixture and redundant
public-alias selections above. `scripts/cec-lab-cleanup.py` retires broader native
run contents and is not a general cleanup tool. `cec_artifacts.py gc-dry-run`
deletes nothing. Alias removal preserves canonical data but changes directory and
inode metadata; do not describe the remaining tree as an unchanged forensic
snapshot.
