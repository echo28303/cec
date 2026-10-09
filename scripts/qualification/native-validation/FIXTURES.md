# W07 snapshot and process fixtures

These commands expose the focused W07 checks without initializing a native
network. Run them from the CEC checkout root.

## Signed snapshot lifecycle

The Rust test
`reference::concurrent_driver::workers::snapshot_tests::w07_after_warmup_checks_replace_stale_snapshot_and_allow_monotonic_replay`
is intentionally ignored in the ordinary filtered Rust suite. It launches fresh
encrypted test wallets, synchronizes their signed history through the production
CLI, constructs a shared snapshot with `VerifiedReplay`, and checks the stale
height-5 refusal, maximum verified height selection, and monotonic replay. The
test never reads or resets a retained wallet or signing history. The signed
history input is required; the test does not construct a `VerifiedReplay` token
or treat a reported API height as verified.

The tracked source is
`fixture-inputs/w07-signed-history-v1/`. Its strict member manifest pins the
engine genesis, crypto profile and lock, public verification material, root
`Cargo.lock`, and seven public block/commit pairs. The runtime observer is a
qualified local build image and is deliberately not included in the repository.
Select its exact path from a build record compatible with this fixture family;
do not discover it by choosing the newest file under `.local`.

This is a frozen historical fixture family. Its source lock pin is
`5893c9e049e3442332616ead725a868ad06c71280d8ec4ee209f393a5d537a46`.
The validator checks the public bundle's integrity separately from compatibility
with the selected checkout's `Cargo.lock`. An incompatible checkout refuses
descriptor generation and validation with `W07_SNAPSHOT_SOURCE_LOCK_MISMATCH`,
before inspecting an observer or creating output. Select an explicitly reviewed
source/build/fixture family with the matching lock, or prepare and qualify a new
public history family as separate work. Do not rewrite this manifest, its crypto
lock or historical bytes to fit a new checkout. A passing public-bundle parsing
test does not establish current-source fixture compatibility or signed replay.

Generate a descriptor in ignored local storage and validate it before using it:

```sh
OBSERVER=/absolute/path/to/fixture-compatible-qualified/cec-engine-observer
FIXTURE=.local/native-validation/w07-snapshot-fixture.json
python3 -B scripts/cec-dev.py fixtures snapshot --observer "$OBSERVER" --output "$FIXTURE"
python3 -B scripts/cec-dev.py fixtures validate --fixture "$FIXTURE"
```

The descriptor generator checks the complete public input allowlist and its
content hashes, requires an explicit regular executable observer with no
symlink path or group/world write permission, and writes a mode-0600 descriptor
only below `.local`. It does not copy the observer or modify any fixture input.
The output is create-only: rerunning with identical content succeeds, while a
different descriptor at an existing path is refused. Use a new explicit output
path when the selected observer changes.

The focused lifecycle regression can then run with the same explicit target
directory used by the selected build:

```sh
TARGET=/absolute/path/to/current-compatible-cargo-cache/target
env CEC_W07_SNAPSHOT_FIXTURE="$FIXTURE" cargo test --locked --release \
  --target-dir "$TARGET" -p cec-wallet --example concurrent_load \
  reference::concurrent_driver::workers::snapshot_tests::w07_after_warmup_checks_replace_stale_snapshot_and_allow_monotonic_replay \
  -- --ignored --exact --test-threads=1
```

The target path must be the explicit compatible cache selected by the current
build route, below `.local`, with Cargo's `CACHEDIR.TAG`. It must not name a
retained run directory. The example does not select a cache by timestamp.

This is a focused lifecycle regression, not a native W07 outage attempt. The
test's production CLI calls and independent native replay establish its stated
component result. A separate qualification and fresh native workload are still
required for native acceptance.

The Python validator and its negative fixtures can run without Cargo:

```sh
python3 -B -m unittest discover \
  -s scripts/qualification/native-validation -p 'test_fixtures.py' -v
```

The validator entry point used by preflight is also directly available as:

```sh
python3 -B scripts/qualification/native-validation/fixtures.py \
  validate --fixture "$FIXTURE"
```

It reports a fixed failure code for an absent/malformed descriptor, changed
public input, incompatible source lock, mismatched profile/lock, unsafe path or
missing observer. It does not query a wallet or call a node. A successful structural check does not
replace the Rust replay test.

The inert Python descriptor tests use an isolated temporary checkout and an
explicit substitute manifest to exercise path, observer and schema refusal
boundaries. Separate tests exercise real frozen-bundle integrity and strict
source-lock refusal. They need no populated `.local` directory, observer build
or wallet state. They do not run the signed lifecycle test.

## Actual-process barrier fixture

The barrier runtime regression checks two live peer authentications, process
start identity, executable hash, namespace identity, capability drop, release
framing, child reaping and closeout. It uses disposable Python children and no
CEC genesis, payment, private key or native node. The command builder checks the
required local runtime directory, source files, `systemd-run`, `unshare` and
`python3`, and always appends the required `--parent` mode. It prints the
complete argument vector, including a fresh service name:

```sh
python3 -B scripts/cec-dev.py fixtures barrier-command
```

The fixture must run inside a finite transient CEC user service because the
unchanged production `cec-net-exec.py:cgroup()` check accepts only a
`cec-ram-*.service` or `cec-bench-concurrent-*.service` cgroup. Running the old
bare `unshare` vector reaches that check and fails with
`NAMESPACE_CEC_SERVICE_REQUIRED` before the peer starts. `barrier_command()`
therefore returns an outer `systemd-run --user --wait --pipe --collect --quiet`
command followed by the same real namespace invocation:

```sh
systemd-run --user --wait --pipe --collect --quiet \
  --unit=cec-ram-w07-barrier-<fresh-12-hex>.service \
  --working-directory="$PWD" \
  --property=RuntimeMaxSec=120 --property=TimeoutStopSec=10 \
  --property=KillMode=control-group --property=SendSIGKILL=yes \
  --property=TasksMax=64 -- \
  unshare --user --net --map-current-user --keep-caps \
  python3 -B crates/cec-lab/tests/w07_barrier_peer_runtime.py --parent
```

This fixture needs `.local` to exist because it retains a bounded private
process record there. The workflow already creates that directory for its
private outputs; for an isolated invocation, create it first with
`install -d -m 700 .local`. The fixture performs its own namespace, capability,
identity and cleanup checks. The `cec-ram-` prefix satisfies only the existing
process/cgroup ownership identity check. This process-only fixture makes no
zero-swap or memory-cap claim; the service has a 120-second runtime, a 10-second
stop bound, control-group cleanup, and a 64-task limit. The W07 check runner
imports `barrier_command()` and executes its returned argv directly, without a
shell. Omitting `--parent` exits before creating the process fixture, with
`W07_SYNTHETIC_ARGUMENTS`.

## Public-input review boundary

The tracked bundle contains only these members: `manifest.json`, four named
public genesis/profile/verification files, and `history/block-{1..7}.json` plus
`history/commit-{1..7}.json`. The root `Cargo.lock` is hash-checked separately.
The generator rejects any extra member or symlink. Its JSON checks use exact
field allowlists for the public CometBFT envelope, genesis validator set,
profile and lock; the blocks contain no evidence records. Blocks 1–4 and 6–7
have no transactions. Block 5 contains the single hash-pinned public CEC
transaction that provides the already-signed warmup prefix; it is base64
bounded and is consumed only by the native replay path. Public validator and
profile signatures remain because they are needed to verify this source. The
bundle contains no private signing keys, wallet/keyring files, standalone
witnesses, runtime databases, signed private run traces, or observer binaries.

The bundle's original byte hashes were checked against the W07 repair report's
fixture descriptor. Only the explicit public members above were read and
copied; no directory-wide scan was performed. Retained wallet state, journals
and the raw attempt trace were not read or added to Git. Hashes and structural
checks are preflight evidence. Only the Rust fixture performs actual native
history verification.
