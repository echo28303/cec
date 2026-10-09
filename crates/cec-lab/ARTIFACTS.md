# Local immutable executables

The maintained helper is `scripts/cec_artifacts.py`. The workstation store is
`/media/echo/WD4TB1/privacy_coin/cec/.local/artifact-store` on ext4. Set
`CEC_ARTIFACT_STORE` explicitly in support workflows and workers; otherwise the
helper resolves the selected checkout's Git common directory to the main
checkout's `.local/artifact-store`. Linked worktrees share that root. An isolated
test may pass `--store` or `Store(root=...)`; production experiments must use the
canonical store. Pass workers the resolved root and exact build ID.

Objects are `objects/sha256/<digest>`, bundles `builds/<build-id>.json`, selectors
`refs/<name>.json`, and migration receipts `journals/<plan-digest>.jsonl`. Object
bytes are hashed, length checked, owner-owned and mode `0500`. Read-only modes
prevent accidental writes; they do not defend against a malicious owner/root.
Object names alone are never integrity evidence.

## Publish and select

Use coordinated stable compiler outputs, with no concurrent Cargo writer. Keep
the existing release profile. Import copies bytes into independent storage before
sharing; it never links mutable compiler outputs. Rebuilding an output cannot
change a previously published object. Publication uses a private temporary file,
hash/readback checks, fsync, and no-overwrite atomic link. Existing objects must
verify before reuse. Publication and materialization share `writer.lock`.

From the main checkout:

```sh
export CEC_ARTIFACT_STORE=/media/echo/WD4TB1/privacy_coin/cec/.local/artifact-store
python3 -B scripts/cec_artifacts.py publish \
  --provenance .local/artifact-task-20261001/published-provenance-current.json \
  --role engine=.local/bin/cometbft-v0.38.26-cec-p0-deps \
  --role helper=.local/bin/cec-engine-observer \
  --role engine_guard=.local/engine-guard-builds/nsr-logging-candidate-01/bin/cec-engine-guard \
  --role generator=target/release/cec-lab --role node=target/release/cec-node \
  --role wallet=target/release/cec-wallet --role driver=scripts/cec-lab \
  --role scenario=scripts/cec-scenarios.py --role artifact_helper=scripts/cec_artifacts.py \
  --selector dev-current
python3 -B scripts/cec_artifacts.py select dev-current
```

Supply provenance for the selected outputs, rather than copying another build's
records. The example provenance file is retained local test evidence from before
the NSR guard update; regenerate source-matched provenance before using this
recipe. The current guard is pinned to SHA-256
`65cce87bc5ab05342286978f8ad47b27ecfc7d0f33a1ec60bd79a35912e541b2` by
`cec-support/evidence/native-guard/nsr-logging-candidate-01/candidate-lock.json`
(SHA-256 `92595a1d36b1e1ac0b01a0eea623b088279f3d5819fcb1a43523fd4206ee1633`).
These pins do not renew any retained build's qualification. Include available
source/dirty identity, Cargo.lock hash,
toolchain/target/profile/features/flags and profile/guard bindings. Explicitly
mark missing historical compilation metadata as unknown. A set of object hashes
is not evidence of a coherent build. Store build IDs hash the exact role map and
supplied provenance; selectors merely select a build.

For unselected fresh initialization, the lab publishes selected stable outputs
and records observed source HEAD, dirty-status/diff hashes, Cargo.lock, profile
identity and source paths. It does not invent earlier compiler settings.

## Create new runs with exact pins

Rebuild the affected generator when the maintained driver changes: its profile
identity embeds the driver hash. `cargo build --release --locked -p cec-lab
--bin cec-lab` was tested using the existing coordinated target. This does not
renew native campaign authority or qualify old binaries for a changed driver.

```sh
python3 -B scripts/cec-lab init --artifact-build dev-current \
  --input crates/cec-lab/examples/local-plan.json --run .local/my-new-run
```

Use a new directory and fresh identities. The selector resolves once. The lab
requires the exact compatible role set, driver/helper/scenario hashes, compiled
profile identity and reviewed engine guard; there is no rebuild fallback. Runs
retain their own network identity, keys, signing state, logs and configuration.
`artifact-build.json` is manifest-pinned and records the store, exact build ID and
role hashes. Run-local `bin` names are regular hard links, including the frozen
artifact helper. Frozen drivers may read/replay their own inputs; only the
maintained initializer creates new runs.

Two source-matched test runs were initialized with one exact build and distinct
network identities; their nine executable roles shared the same object inodes.
Creating the second run allocated no second executable payload copy.

## Inspect, verify, and migrate

```sh
python3 -B scripts/cec_artifacts.py inspect
# Separately account for explicitly reviewed caches (no deletion):
python3 -B scripts/cec_artifacts.py inspect --cache-root /media/echo/WD4TB1/privacy_coin/cec/target
python3 -B scripts/cec_artifacts.py verify DIGEST
python3 -B scripts/cec_artifacts.py materialize BUILD_ID ROLE /absolute/new/path
python3 -B scripts/cec_artifacts.py plan \
  --root /media/echo/WD4TB1/privacy_coin/cec/.local \
  --output /media/echo/WD4TB1/privacy_coin/cec/.local/new-plan.json
python3 -B scripts/cec_artifacts.py apply /absolute/plan.json --limit 8
python3 -B scripts/cec_artifacts.py apply /absolute/plan.json
```

Replace uppercase arguments with the exact selected values. Materialization
requires an absent destination. Same-filesystem hard links are the supported
representation; unsupported filesystems fail explicitly, with no full-copy
fallback. Symlinks and incompatible ownership/modes are refused. Never chmod,
strip, rebuild or write shared objects through any alias. New bytes need a new
digest. State, WALs, databases and ordinary build intermediates are outside this
mechanism.

Plans authorize only regular `0500` manifest-bound lab binaries with valid
manifest checksums and canonical run sentinels. CLI migration roots must be
within registered CEC worktrees' `.local` trees or the support `.local` tree.
Other schemas, relocated sentinels, unverified metadata and missing files are
protected/skipped. Do not infer compatibility from an old recipe: some frozen
namespace/source readers explicitly require single links. Those captured source
files and incompatible candidate snapshots stay outside this migration.

Apply takes `migration.lock` and each run's nonblocking `operation.lock`, verifies
manifest/role/sentinel bindings, original inode/metadata and bytes, and checks
live process cwd/exe/FD/mmap references before publication and replacement. An
unreadable process census or active lease causes a skip. It never kills work.
The replacement is a verified temporary sibling hard link with durable prepared
journal evidence before atomic rename and directory fsync. Originals are retained
on a mismatch. Reapplying the same plan recognizes already shared objects and is
resumable; no second full-size backup tree is created.

When Linux hides owner/root process references, authenticate and invoke the
exact reviewed apply command in a private terminal:

```sh
sudo /usr/bin/python3 /media/echo/WD4TB1/privacy_coin/cec/scripts/cec_artifacts.py \
  --store /media/echo/WD4TB1/privacy_coin/cec/.local/artifact-store \
  apply /absolute/reviewed-plan.json --limit 8
```

Sudo apply binds the original owner to the private store, drops supplementary
groups and effective file-operation credentials to that owner, and elevates only
for the `/proc` census. The process restores owner credentials after every census.
Never send sudo passwords or credentials in chat. Sudo is not required for
ordinary builds, publication or disposable fixture tests.

## Fresh initializer proof capacity

Local plans normalize `local.initializer_proof_threads` to 8 when omitted,
with an explicit finite range of 1 through 32. New healthy LLWR declarations
select and pin this value from `cec-support/config/resource-policy.json`, bounded
by available CPUs; the supplied policy selects up to 32. Existing frozen plans
keep their recorded width. Before fresh keys, the generator checks actual Rayon
pool width against the normalized plan and rejects mismatches;
its public capacity report records requested and actual widths. It controls only the Rayon pool in
`__generate`, including genuine Orchard proving. Genesis bundles remain generated
and verified in their original indexed order. Runtime `proof_workers`, node proof
threads, checkpoint intervals and native round timeouts keep their own settings.
The maintained P1 fixture explicitly selects its original two initializer threads.
The original resolved network-input schema does not carry this setup-only field;
its bytes and the cryptographic profile remain unchanged.

The normalized plan and `manifest.resources` pin the selected width; generator
command records contain only the two selected worker environment settings.
Capacity/preflight reports retain separate initialization and runtime opportunity,
checking their maximum against the aggregate budget because these phases do not
overlap. These opportunities describe configured pools, not measured utilization.

Rebuild the generator, regenerate source-matched artifact provenance and qualify
the new driver/harness before a fresh run. The generator embeds the driver bytes,
so an old generator with a new driver is not compatible. Existing runs retain their
original frozen executables, manifests, resource settings and histories. Changing
setup capacity does not qualify a speedup; measure genuine proving wall time and
resource use before making that claim. Setup finishes before formal measurement.

## Retention and disk pressure

```sh
python3 -B scripts/cec_artifacts.py gc-dry-run \
  --root /media/echo/WD4TB1/privacy_coin/cec/.local
```

This command deletes nothing. All retained build manifests are pinned, live lab
manifests are inspected, and unsupported/unreadable reference schemas keep the
reference scope unproven. Support candidate locks and external historical
references require review; the dry run protects every object and reports no
deletion eligibility. Age, link counts, mutable counters and timestamps are not
retention authority. Indefinitely retaining genuinely different versions still
needs an owner-approved archive/retention policy.

`CEC_ARTIFACT_BUDGET_BYTES` configures the advisory object budget (default 128 GiB).
`CEC_ARTIFACT_FREE_MARGIN_BYTES` configures the publication free-space margin
(default 1 GiB); new unique payloads need their length plus that margin. Reusing
an existing object does not reserve a duplicate bundle. `CEC_CACHE_BUDGET_BYTES` sets the advisory cache budget (default 160 GiB).
`inspect --cache-root PATH` may be repeated for explicitly reviewed caches and
counts each inode once across those roots. Without cache roots, cache usage is
unknown. Inspection reports protected builds, selectors, and observed active use;
an incomplete process census reports an unknown active total. Pressure never
triggers automatic deletion. Keep useful warm caches and do not use routine
`cargo clean` as deduplication.

The inspected development node has about 490 MB of DWARF sections in a 515 MB
executable. A separately designated future development build with less debug
information, or separately retained debug symbols, could substantially reduce
new unique-version storage. No retained executable was stripped and the current
qualified release profile remains unchanged. Different build configurations
require new bindings and separate benchmark results.
