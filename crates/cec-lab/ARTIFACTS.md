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

Use coordinated stable compiler outputs, with no concurrent Cargo writer. The
current workspace release profile uses `debug = 0` and `strip = "debuginfo"` for
new outputs. Keep the existing task-specific `--release` command and shared Cargo
cache; no additional profile or build tree is needed. These defaults apply to
checkouts containing the updated `Cargo.toml`, including new worktrees. Existing
unmodified worktrees keep their own configuration.

For a single diagnostic build, use the following command shape with the same
reviewed package, target, feature and target-directory options in place of
`TASK_OPTIONS`:

```sh
CARGO_PROFILE_RELEASE_DEBUG=1 CARGO_PROFILE_RELEASE_STRIP=none \
  CARGO_BUILD_JOBS=16 cargo build -j 16 --release TASK_OPTIONS
```

To make an explicitly selected new lean build from an existing unmodified
worktree, use the same command with `CARGO_PROFILE_RELEASE_DEBUG=0` and
`CARGO_PROFILE_RELEASE_STRIP=debuginfo`. These are per-command overrides; do not
change global environment/configuration or rewrite the retained worktree's
profile just to build a new artifact. Keep actual Cargo JSON profile records,
command options and explicit overrides with the selected output's provenance.
Current defaults cannot establish an old or externally supplied binary's settings.

Import copies bytes into independent storage before sharing; it never links
mutable compiler outputs. Rebuilding an output cannot change a previously
published object. Publication uses a private temporary file,
hash/readback checks, fsync, and no-overwrite atomic link. Existing objects must
verify before reuse. Publication and materialization share `writer.lock`.

Source-checked publication shape from the main checkout, for separately
authorized future work. Replace every uppercase placeholder with reviewed
stable output/provenance paths; this does not derive artifacts or build roles:

```sh
export CEC_ARTIFACT_STORE=/media/echo/WD4TB1/privacy_coin/cec/.local/artifact-store
python3 -B scripts/cec_artifacts.py publish \
  --provenance REVIEWED_PROVENANCE_JSON \
  --role engine=PINNED_ENGINE --role helper=PINNED_HELPER \
  --role engine_guard=PINNED_GUARD \
  --role generator=MATCHED_GENERATOR --role node=MATCHED_NODE \
  --role wallet=MATCHED_WALLET --role driver=scripts/cec-lab \
  --role artifact_helper=scripts/cec_artifacts.py \
  --selector dev-current
python3 -B scripts/cec_artifacts.py select dev-current
```

Supply provenance for the selected outputs, rather than copying another build's
records. The generic driver's default NSR guard selection is not S12's guard
selection: the S12 controller explicitly uses its current S12 candidate lock.
Bind the actual profile-compatible guard and original candidate lock; accepted
S12 role identities are in the
[S12 report](https://github.com/echo28303/cec-support/blob/e2eb4240cfac9eab8f03cfcf505fc2a1fadca927/reports/CEC-NAM/S12/SUMMARY.md#identity-and-applicability).
Reuse does not renew any retained build's qualification. Include available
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
identity embeds the driver hash. Future builds must select the pinned toolchain,
the existing coordinated target and locked dependencies, with
`pndr-local-network-candidate` for current native roles. Source-included workers
also require matched private/mailbox locks and feature selections in their role
provenance. See [the lab prerequisites](README.md#controller-procedures).
This does not renew native campaign authority or qualify old binaries for a changed driver.

```sh
python3 -B scripts/cec-lab init --artifact-build dev-current \
  --input /absolute/private/nam-plan.json --run .local/my-new-nam-run
```

Use a new directory and fresh identities. The selector resolves once. The lab
requires the exact compatible role set, driver/helper hashes, compiled
profile identity and reviewed engine guard; there is no rebuild fallback. Runs
retain their own network identity, keys, signing state, logs and configuration.
`artifact-build.json` is manifest-pinned and records the store, exact build ID and
role hashes. Run-local `bin` names are regular hard links, including the frozen
artifact helper. Frozen drivers may read/replay their own inputs; only the
maintained initializer creates new runs.

This lower-level lab form does not generalize the controller's exact S12 roots
or enroll PNDR services. The completed S12 roots must remain untouched; a new
controller journey first needs separately authorized bindings as described in the lab guide.

Two source-matched test runs were initialized with one exact build and distinct
network identities; their historical nine executable roles shared the same object inodes.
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

## Current NAM initialization and proof material

The maintained current role map contains exactly eight roles: engine, helper,
engine_guard, generator, node, wallet, driver and artifact_helper. The retired
indexed-wallet scenario is neither frozen nor dispatched by a current lab run.
Historical manifests retain their original role maps and immutable objects.
S11 removes the obsolete Ironwood builders and standalone qualification launchers.
Current recovery descriptors are strictly `P4-JOINT-DATA-v2` and contain no fixed
network fee; the current wallet store uses its matched current schema. Original
source-bound executables and historical private stores remain retained evidence.
A changed source-included worker or driver requires new matching artifact pins;
replacing an executable does not convert existing state or authorize a restart.

The S12 controller additionally selects nine roles: wallet_test, provider,
archive, envelope, seal, contact, verifier, history and current_discovery.
Provider and current_discovery use the same `s17-coordinator` executable;
the other roles retain their own matched entry points. These roles are outside
the eight-role native manifest and are pinned in the controller/kit bindings.
Cold preflight exercises their archive, history, kit and same-pair FENCE paths
before the primary is enrolled. It does not run a second financial journey.

Use matched current binaries built with `pndr-local-network-candidate`; the
feature alone grants no admission. [The lab guide](README.md) describes the
current selected NAM plan, public owner commitments and approved complete
synthetic allocations. A current plan has wallet names only; predecessor
fixed-fee/allocation-request objects refuse. Owner setup, service enrollment and
funding stay outside the native generator.

The generator derives the one compiled NAM relation, parameters and verifier.
It exports `nam-parameters.bin`, `nam-verifier.bin` and the exact `Cargo.lock`
alongside independent `initialization-trust.json` pins for complete genesis,
proof, resource policy and descriptor. Startup checks exported material against
compiled derivation; supplied files cannot appoint a different verifier. The
launcher derives its compiled profile identity once per `Run` process and keeps
that validated result only in memory. Do not repeat the expensive identity query
for each child launch, readiness poll or completion report. A relevant artifact,
source or binding change, or a diagnosed failure that invalidates the result,
requires revalidation; a warm-check mismatch refuses startup. Subsequent launch
checks recheck current executable
bytes/inode, source/material/driver/context pins and network/signing-history
prerequisites. Neither a serialized client cache nor cached mutable readiness is
accepted. Each node still performs its own trusted material initialization.
The native-genesis and checked loopback development permit bind the selected
configuration, original roster, endpoints and guarded native files.

`local.initializer_proof_threads` defaults to8, bounded1 through32. Before fresh
validator identities the generator compares the actual Rayon pool width with
the selected plan and records both. This pool serves current compiled-artifact
and complete-genesis initialization; no predecessor Orchard genesis proof or
paired genesis bundle is generated. The default eight approved allocations, or
the explicitly selected S12 twelve, use common current initialization. Setup has a finite180-second
deadline. These are development settings, not measured throughput or prover
performance results.

Runtime proof workers, verification workers and native timing keep their own
finite settings. Initialization and runtime do not overlap, so capacity checks
compare the larger phase opportunity against the aggregate declared budget.
Rebuild the generator after driver edits because it embeds the exact driver;
new bytes require a new artifact build. Never overwrite executables in use or
reinterpret an old run as a current-format store.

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

The lean release default reduces debug-data growth in future unique versions;
it does not reclaim existing frozen objects. Compiler stripping applies while
producing a new output, before publication and hashing. Never strip or replace a
retained object through any alias. Diagnostic overrides and lean builds both
produce their own artifact identities and provenance. Historical native bindings
and qualification remain scoped to their original exact bytes; new builds do not
renew them. Artifact retirement still needs a separate reference/use review and
owner-approved scope; this profile change adds no automatic collection.
