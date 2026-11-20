# Guarded native launcher — source candidate

The inactive synthetic S01 candidate uses its own descriptor, native projection
and genesis possession schemas. The existing `--a8-authorization-sha256` and
`--a8-source-commit` arguments select the exact independent S01 permit under
`.local/dpos-s01/<run>`. S01 checks the permit's free-byte and free-inode
floors at start and before signing. Its signing authority still depends on the
authenticated committed native view and retained custody.

An S01 journal validates the entire locked, checksummed signing history through
EOF before reopening custody. Once the journal reader has validated the exact
S01 binding, the journal can grow past the historical aggregate limits. Frame
and request bounds, filesystem capacity and maximum file length, and numeric
representation still apply. Cold verification grows with retained history.
There is no pruning, conversion or recreation of signing history.

S07-H01's separate closed DEVELOPMENT profile uses the pinned engine unchanged.
Its ABCI client intercepts `cec.terminal`, binds height/block/result/context, and
fsyncs `TERMINAL_FENCE` in the existing private signing journal before returning
FinalizeBlock. No later vote or proposal may be signed. The fence is completion
guarding only: authenticated application Stage/Activate and independently verified
signed terminal history establish the application result. Ordinary restart can
reconcile the same H across the application/engine persistence gap; it cannot
clear the fence or resume signing. Frozen engine rosters grant no post-H authority.
The exact H01 descriptor and genesis possession selector support fresh synthetic
tests only; public activation and automatic recovery remain closed. See the
[maintained contract](../../docs/dpos-native-exit.md#s07-h01-terminal-commit-and-halt).

S06 selects `cec-network-swaps-s06-local-v1` and
`cec-swaps-s06-genesis-pop-v1`, with a distinct profile and fresh exact S06/r3
application permit and authenticated five-block epochs at 12-second cadence.
The superseded 240-block S06 identity refuses; its offline r1 evidence remains
retained without conversion. The complete original four-key roster and retained PoP
journal remain required. S04/S05 profiles and retained records remain distinct.

S05 separately selects `cec-network-swaps-s05-local-v1` and
`cec-swaps-s05-genesis-pop-v1` with its own profile and retained possession
records. It shares the unchanged complete fixed-four verifier and refuses
crossed S04 or unsupported S05 selectors. S04 pins and retained runs remain
unchanged.

S04 selects the distinct `cec-network-swaps-s04-local-v1` descriptor and
`cec-swaps-s04-genesis-pop-v1` possession statement. It requires the complete
original four-key roster and retained original possession records. It keeps the
fixed committee verifier; S06's original-key subset capability does not apply.
Unsupported S04 descriptor versions fail before the ordinary static fallback.
The S04 candidate's build/component results do not establish the wallet journey.

Current source also admits the separately bound fresh `NamS10Local` fixed-four
descriptor and genesis-possession statement. It preserves complete original-key
roster checks, retained signing history and the existing guarded lifecycle. It
does not migrate old identities or enable public admission. The S10 report
records its exact candidate and actual native evidence.

The following candidate snapshots are historical. The synchronization control
and terminal lifecycle owner candidate `sync-candidate-02` passed build, vet, 34 component
groups, ten owned signing-history crash children and the selected upstream
signing tests. **Actual daemon shutdown, same-image exec and checkpoint sync for
this new candidate remain NOT_RUN.** Its separate candidate lock is
`cec-support/evidence/native-guard/sync-candidate-02/candidate-lock.json`
(`48b3159aa48f240ed90caf83e50359c0112362c2e99e9bf3ddb092941efa1994`).
The original candidate, signing policy and frozen runs remain unchanged.
See [the component report](../../../cec-support/reports/P5-native-sync-adapter-component-03.md)
for the status epoch barrier, retained failures and exact scope.

The text below records the original candidate's historical implementation and
test snapshot. It is not the current lab startup policy; current reference
startup requires the reviewed full guard and never migrates old histories.

This is a separately reviewed operational durability wrapper around CometBFT
v0.38.26 commit `94d77f9f51a72e2b7d832798859f6222f08028f8`, using the existing
dependency-only repair. **Candidate build, vet, component tests and bounded
n=1 CEC/control native restart integration PASS.** Guarded n=4, running-network
partial-vote faults and full durability acceptance remain NOT_RUN. Build evidence is
`cec-support/evidence/native-guard/source-candidate-01/`. It does not change native
HRS checks, canonical sign bytes, timestamps, cryptography, consensus or CEC money
rules. The existing pinned native engine and historical evidence are unchanged.

The private adapter implements the upstream `types.PrivValidator` interface and
delegates to the unchanged `privval.FilePV`. A custom `node.Provider` passes only
that adapter to `node.NewNode`. Remote signer overrides are rejected. Startup has
no key generation, empty-state loading, reset, import or public replay fallback.

For each signing call, a mutex protects this order:

1. Verify the retained native key/state and bound context; decode a bounded deep
   copy of the exact native request.
2. Append and fsync its exact private intent with the previous state digest.
3. Delegate native signing on the copy. Native semantic rejection with unchanged
   state gets a durable rejection record. A write error or panic disables signing.
4. Verify the complete returned native object, signature, native state and HRS
   continuity. Check and fsync the state file and its parent directory.
5. Append and fsync the exact result/state record. Only then copy the signed object
   into the caller's pointer. Native empty-extension signatures remain intact;
   upstream `SignAndCheckVote` removes them when extensions are disabled.

Startup validates every framed record, hash/sequence link, native result and the
exact retained state. Missing, stale, corrupted or inconsistent files fail closed.
An incomplete intent also disables startup in this first slice: there is **no
automatic pending-intent recovery**. A hash chain is not an unrollbackable anchor;
coordinated rollback of all trusted copies remains outside the honest-storage
assumption. The exclusive guard/key locks prevent competing compliant processes
using the same retained files, not malicious full-identity cloning.

Each record is at most 64 KiB, each native request 16 KiB, and the append-only
journal stops at 64 MiB or 131,072 records. These are local operational bounds;
reaching them disables new signing without pruning history. No new native RPC,
remote signer, PEX, state-sync, unsafe RPC, profiler or nonloopback listener is
enabled by the launcher. CEC transaction validation remains in the Rust app.

The proposed commands are deliberately narrower than the upstream maintenance
CLI. All paths are absolute and canonical. Private roots are owner-only; native
key/state/guard files are 0600. `provision` requires absent native and guard
directories with existing 0700 parents and generates fresh native voting and
peer keys. It does not create a genesis or `config.toml`; the run generator must
write those, or use upstream `init` strictly for the freshly provisioned home,
before binding. Binding requires a pristine, retained, unbound guard created by
this provisioner. It cannot adopt an arbitrary existing key.

```text
cec-engine-guard provision --home /absolute/new/native --guard-dir /absolute/new/guard
cec-engine-guard bind --home /absolute/native --guard-dir /absolute/guard \
  --run-id <32 lowercase hex> --cec-config-hash <64 lowercase hex> \
  --genesis-sha256 <64 lowercase hex>
cec-engine-guard start --home /absolute/native --guard-dir /absolute/guard \
  --run-id <same run ID> --cec-config-hash <same config hash> \
  --genesis-sha256 <same genesis hash>
```

The binding pins the exact genesis and native configuration file and checks the
native static equal-power Ed25519 roster. The adapter requires disabled application
vote extensions, fixed initial height one and the bound validator address/index.
Directory relocation or configuration replacement under retained keys is not a
supported recovery path in this initial slice. The separate CEC history checks
remain mandatory; this journal never enters application hashes.

The reviewed bounded candidate build command was:

```text
python3 scripts/engine-guard-build.py --name source-candidate-01
```

The script uses the pinned Go executable with `GOTOOLCHAIN=local`, two Go workers,
the unchanged module and `-mod=readonly`. Package retrieval is disabled; cached
dependencies are verified. It freezes source under ignored `.local`, runs bounded
component/upstream tests, and emits a **separate candidate lock** under support
evidence. It never replaces the existing native binary, lock or lab driver.

Candidate 01 passed all seven commands, six top-level component groups and 36
subcases, plus the pinned upstream signing tests. The parent test skips only its
subprocess dispatcher; ten actual child SIGKILL records were retained and every
child exited. Tests completed on the local ext4 filesystem. A rerun requires a
new build name; existing candidate evidence must stay intact.

Test controls and the subprocess dispatcher exist only in `_test.go`; the
launcher has no failure-injection flags or environment variables. Tests cover
native equivalence, timestamp retry, conflicts, private partial votes without a
checkpoint, selective stale/missing files, duplicate owners, caller-object
nonmutation on failure, an actual write error on an owned read-only descriptor,
injected EIO boundaries and recorded child SIGKILLs. Incomplete intents must refuse
startup; durable completed responses must retry identically. Private test keys,
journals and exact outgoing native captures remain in the ignored retained test
root. They are disposable component fixtures, never operational validator keys.

The optional lab path uses `--engine-guard-candidate` at fresh init, with the
reviewed lock and binary hashes pinned in the trusted driver. It provisions
before original native init, verifies exact retention of the new keys/state and
guard, synchronizes the completed native genesis/configuration, then binds once.
The two native key JSON files retain required mode 0600 and immutable content
hashes. Existing frozen runs keep their original launcher and evidence scope.

The lab operational suite passed 15 tests. Fresh n=1 CEC and BFT-control runs each
passed 16 lifecycle checks, including newly signed checkpoints after normal and
SIGKILL restart and independent full replay. All their owned processes are
stopped, with private histories retained. See
`cec-support/reports/P4-lab-native-guard-integration.md` and
`cec-support/evidence/native-guard/lab-integration-runtime-01.json`. The original
candidate lock remains immutable build provenance; later runtime evidence is
separate from its historical component-only scope.

Native internal temporary-file write/rename kill points, actual ENOSPC/EIO
devices, all-system cold backup/restore, guarded n=4 and running-network
partial-vote faults remain follow-up acceptance work. No physical-power-loss
claim is made.
