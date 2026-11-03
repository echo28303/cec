# Purge old local Rust binaries

Open Codex in `/media/echo/WD4TB1/privacy_coin/cec` and say:

> Read `docs/local-binary-cleanup.md` and carry out the cleanup prompt below.

## Cleanup prompt

Permanently purge legacy compiled binaries from this checkout's `.local` to
recover at least **500 GiB**. Delete eligible binaries **older than three days**
at execution time. These outputs can be rebuilt; retiring their exact historical
replay is authorized. Proceed with this cleanup without another confirmation.

- Inspect the current checkout and active processes. Preserve unrelated work and
  binaries in use; do not stop unrelated processes.
- Select regular compiled files by ELF or static archive format, including Rust
  executables, shared libraries, object files, `.a` and `.rlib` files. Executable
  permission or a `.bin` extension alone is insufficient. Skip symlinks and
  nested mounts.
- Include eligible frozen run copies and `.local/artifact-store` executable
  objects. Account for every hard link inside the authorized scope. Do not delete
  copies outside this checkout's `.local`.
- Preserve source, scripts, manifests, reports, logs, databases, keys, wallet
  contents, signing history, recovery data and other noncompiled state. Prune
  wallet and public-page state directories before scanning; those trees contain
  millions of irrelevant files.
- Preserve installed tooling and dependencies, including `.local/tools`,
  `.local/toolchains`, `.local/go-mod`, `.local/schema-venv`, Python environments
  and `node_modules`.
- Use a fresh cleanup directory under `.local` for the selected file list and
  concise result. Previous `binary-cleanup-*` folders are historical evidence;
  their dated helpers must not be executed unchanged or their records overwritten.
- Hold the artifact store's writer and migration locks while deleting. Recheck
  each selected file's identity, age and format immediately before unlinking.
  Restore any directory permissions temporarily changed for removal.
- Verify selected paths are gone and measure **actual filesystem available-space
  gain**. Hard-linked copies must not be counted repeatedly. Report any active
  files skipped or limits on process visibility.
- If eligible binaries provide less than 500 GiB, report the amount recovered and
  the shortfall. Preserve recent binaries, installed dependencies and private
  state rather than expanding the deletion scope.

Finish with the actual GiB recovered, remaining free space, cutoff, and result
file location. This task needs no builds, native campaign, push or deployment.

## Scope notes

Rebuilding can produce different bytes. Retained manifests and reports stay in
place, but retired binaries may no longer support exact historical replay.

This cleanup deliberately unlinks compiled files instead of removing whole run
directories. `scripts/cec-lab-cleanup.py` retires broader run contents and is not
the tool for this binary-only task. `cec_artifacts.py gc-dry-run` deletes nothing.
