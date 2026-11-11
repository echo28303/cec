# S08 guarded successor-signer operational entry

Current capability and remaining gates are in the [S08 overview](dpos-s08-entry.md#current-s08-capability-and-evidence-p8-2026-11-10).
P6, F1 and P7 results below supersede construction-era status only at their
stated scopes. [S09 entry](dpos-s09-entry.md) is future work, NOT_RUN here.

## Historical P5 construction inventory

This construction covers one routine original-to-fresh-successor consensus key
rotation for one stable pool. D29A separates native consensus, original-operator
administration and CEC financial authority. D29B requires durable signing
decisions, safe retries and exclusive local ownership. D29C.1 supplies the
operator-authorized fresh key with PoP, H+2 and historical accountability.
D29D.1/D.2 supply local observation and guarded restart. PR01-H and D31W
continue to govern economics and lifetime liability.

The inspected source is `111f79bec00bee98aa2e00c06256c039f2d526c5`. P4's
bounded offline result on support `f7e57330437337e5a02adf43621097824589826e`
establishes the joined rotation/removal history and both handovers. The original
redundant-validator-reference assertion remains FAIL. The public-only correction
passed on the same history. The earlier peer-history, guarded native sync and
cold-copy evidence retains its original scope. [P4 result][p4], [S08 historical inventory](dpos-s08-entry.md#existing-evidence-reused-before-choosing-the-gap).

## Current owners and limits

| Boundary | Inspected owner and current behavior |
| --- | --- |
| Native custody | `provision`, `validatedGenesis`, `bindFresh`, `guardedProvider.provide` require a fresh identity or an existing exact bound identity. They require the signing key in genesis and retain its original validator index. The provider supplies the guarded PrivValidator to Comet. [provider.go](../tools/engine-guard/provider.go) |
| PoP and native persistence | `signGenesisPop` owns a genesis-only domain and durable intent/result. `openGuard`, `acceptRecord`, `sign`, `verifyResult` use exclusive locks, a mandatory journal, and upstream FilePV for H/R/S. Static lanes check the original index. S07 and selected reweighted lanes accept a bounded index with the bound key/address, leaving exact height-index membership to the engine. [genesis_pop.go](../tools/engine-guard/genesis_pop.go), [guard.go](../tools/engine-guard/guard.go), [journal.go](../tools/engine-guard/journal.go) |
| Rotation and height authority | `Rotate::verify`, `check_rotation`, `accept_rotation`, `authority_snapshot`, `observe_rotation` own checked administration, exact promises, keyed selection and actual effectiveness. `Rotate::identity` hashes the completed request including both signatures. [admin_rotation.rs](../crates/cec-nam/src/dpos/admin_rotation.rs), [rotation.rs](../crates/cec-ledger/src/staking/rotation.rs), [scheduler.rs](../crates/cec-ledger/src/staking/scheduler.rs) |
| Finalization and replay | `CecApplication::{check_tx,prepare_proposal,process_proposal,finalize_block,commit}` route to the common evaluator and guarded writer. The S07-core live filters refuse CheckTx and close nonempty proposal/finalization blocks. `inspect_finalized_native` currently builds genesis-positioned authority, while `VerifiedReplay` and the Go helper have a separate offline keyed lane. Live authority needs an exact new selector and keyed inspection. [application.rs](../crates/cec-abci/src/application.rs), [observer.rs](../crates/cec-abci/src/observer.rs), [main.go](../tools/engine-observer/main.go) |
| Native sync and shutdown | `readDposP3Descriptor` enumerates older profiles, `validP3Set` checks original keys, and `validState` has static fallback. `newNativeSyncControl` observes state and `finishSyncLifecycle` owns quiesce/stop/wait/close and same-image restart sequencing. S07 restrictions remain exact. [dpos_p3.go](../tools/engine-guard/dpos_p3.go), [sync_control.go](../tools/engine-guard/sync_control.go), [sync_lifecycle.go](../tools/engine-guard/sync_lifecycle.go) |
| CEC financial signing | `financial_pool_slots` and `cec_roster` map the stable pool to its immutable descriptor slot. `DurableWriter`, its separate guard, and `financial_handover_status` own durable financial authority and obligations. [descriptor.rs](../crates/cec-ledger/src/descriptor.rs), [lib.rs](../crates/cec-ledger/src/lib.rs), [writer.rs](../crates/cec-store/src/writer.rs), [financial_handover.rs](../crates/cec-store/src/financial_handover.rs) |

## Fresh custody and immutable binding

Use the same local slot's native home, Comet block/state databases and WAL,
transport identity, CEC application and financial writer. Prepare a **separate
successor signer directory and guard directory**, with a fresh FilePV key and
pristine FilePV state. Extend `provision` with this explicit custody role and
its CREATE record. Bind transport identity to the existing slot at binding time.
Preserve the old key, its exact paths and its private history in place. There
is no key import, FilePV state copy, genesis rewrite, synthetic registration,
bootstrap PoP for the successor or genesis index assigned to the successor.

Keep the original genesis-PoP enrollment and binding for the four original
keys. Use the verified genesis/descriptor loader to derive immutable
registration, context and original slot mapping from the managed run's independently pinned
inputs. The owner-held launch manifest pins the run and chain IDs, exact engine
genesis bytes, trusted NAM artifact/proof/policy/descriptor identities, CEC
config and semantic profile, native config bytes, app and helper artifacts,
original slot paths and native transport identity. These pins predate the
request. The protected local application, writer and native databases are the
trusted local execution boundary. RPC, request bytes and observed file hashes
cannot choose or replace those pins. A separate runtime for an unrelated slot
cannot supply this slot's committed application state.

Select one rotation-specific PoP command through the existing guard command
dispatcher. Its only input is the canonical sequence1/action2 `CECROT01`
body and the original administrator's signature, with the possession field
absent in the command envelope. Parse exact fields and verify the same body, strict Ed25519 acceptance and
administrator domain as `Rotate::verify`, against the immutable original
registration and pinned full context. Require the provisioned public key as
`new_key`, the original pool and key, and the bounded key-role exclusions.
Sign only `Rotate::possession_message`. Cross-check canonical bytes and both
domains against the Rust codec. The on-chain verifier still checks the completed
request and current admission rules.

Reuse the genesis-PoP journal pattern in a separate rotation record family.
Only the pristine CREATE identity can start it. Fsync the intent with the full
canonical body, original administrator signature and immutable pending slot/
context binding, then sign, verify the result and fsync the exact result before
disclosure. Store the completed `Rotate` bytes and its derived identity in
the result. Before PoP, the body and request ID identify the intent, since the
completed request digest includes the PoP itself. The exact completed PoP is
readable on identical retry while holding the same exclusive guard locks,
including after binding and safe reopen. A
different request, raw message, crossed domain, used key, stale or inconsistent
state, or an intent without a result refuses. The command never calls FilePV
proposal/vote signing or changes its H/R/S state.

Persist one successor binding in that same journal under its exclusive locks,
after matching the committed checked receipt byte-for-byte with the PoP result.
Bind the immutable launch pins, original operator, stable pool, original and
successor public keys, complete request and receipt acceptance coordinates,
original slot/transport and exact custody identity. The verified receipt may
be accepted before emission. The binding enables guarded startup with signing
closed until the height check succeeds. An exact binding retry returns the
existing binding. A conflicting binding, pending I/O, missing or altered
journal, or wrong chain/config/profile refuses. No re-provision or recovery
root can replace a partially used identity.

The original node follows the normal committed chain while the successor is
pending. Select the cut only after that original slot has durably applied E−1
in both its native stores and CEC writer. Verify the exact E−1 BlockID, tip
commit and joined projection before stopping. Use the maintained stop/wait/
close lifecycle to quiesce the original native process and release its guard
and DB handles. On successor startup, recheck the same retained floor.
Comet block sync verifies a block using the following block's LastCommit.
If the E−1 floor is missing or mismatched, this first-E attempt stops closed.
Peer sync cannot supply a missing E−1 at a stalled tip through this path.

The successor uses the original slot's existing guard owner-lock inode as an
additional local lease for its entire runtime, as well as its own directory/key
locks. Match the existing lock inode to its immutable slot path, refuse
replacement or aliases, and preserve the original lock file. Keep the original CEC app/writer and transport identity in place. Launch
the pinned provider for that same native home with the separately bound
successor FilePV behind `types.PrivValidator`. Ordinary original-key startup
takes the same slot lease and uses the same height gate. The retained handoff
keeps both identities' custody paths and private histories, with one native
home and one CEC writer. Comet loads the successor's guarded public key on
startup. The bound role supplies `GetPubKey` to `node.NewNode` with signing
closed. Allow genesis initialization for original slots and a same-tip
handshake for a retained slot. Refuse startup that requires pre-RPC
`FinalizeBlock` replay, since the finalized-block inspector uses the node's
loopback RPC. After the handshake, wire the managed store handles and verify
the startup projection under the guard before `native.Start`. Only then can
the first consensus callback reach an eligible view. Ordinary block sync
after startup uses the same closed-until-joined gate. State sync, arbitrary
snapshot import and S07 recovery control remain outside this path.
[Pinned startup][engine-node], [pinned block sync][engine-sync].

## The first E request

Let R be finalized acceptance, H the routine emission, and E=H+2. Write S(h)
for the CEC state **after** Commit at h and V(h) for the exact keyed native set
at h. Comet's signed header at h commits S(h−1) in `AppHash`, V(h) in
`ValidatorsHash`, and V(h+1) in `NextValidatorsHash`. At height zero use
the pinned genesis/application initialization. Each later parent proof uses
a verified commit under the parent's own current set. Comet's pinned
`state/execution.go::updateState` moves the pre-existing next set into current
and applies H's validator delta to the next-next set. [Pinned engine][engine], [engine lock](../artifacts/abci-engine-lock.json).

Use one joined local view of application and native state at each new signing
height. In the new profile, `CecApplication::commit` publishes a small canonical
projection after durable writer activation. Add one narrow
`DurableWriter::native_authority_projection` accessor under the writer lock
to derive it from the committed ledger and matching checkpoint together.
The existing `snapshot`, `committed_head` and `checkpoint_record` calls
lock separately. The owner-controlled,
manifest-bound private directory and atomic replace plus file/directory sync
provide the local delivery boundary. Require a regular mode-0600 file with checked
owner, path and size, using the existing private file checks. A projection can be regenerated on
startup from the validated original writer. It carries the exact context,
height h, committed native block hash, prior and resulting app hashes,
checked checkpoint authority for h−1/h/h+1 and the resulting schedule
for h+1/h+2, the checked rotation receipt and terminal/security facts.
Derive the checkpoint vectors from retained checked native input and keyed
history. Derive prospective vectors from the committed scheduler. It carries no key, financial signature or reservation.
Only the pinned app writes it. Neither an ABCI Stage result nor a caller
supplying a projection file selects an authority.

The Go provider uses its own managed Comet state/block stores after handshake
(`Node.ConfigureRPC().StateStore`, `Node.BlockStore()`) and the pinned app
projection. Join the exact `LastBlockHeight`, block ID including part-set,
`AppHash`, and `LastValidators`/`Validators`/`NextValidators` (parent, request,
and request+1) with the committed app view. Verify the parent header and
`LoadSeenCommit` at the tip, or the retained canonical commit when available,
against the independently derived parent set, full weighted quorum and every
included signature. Require chain, time, previous block/LastCommit linkage,
prior app hash, consensus/results hashes and keyed current/next commitments.
Recompute the full native block ID from the block and part set and compare
it to managed block metadata and the committed native state.
Use the existing observer's strict keyed set/commit checks and Rust common
evaluator, rooted in the frozen genesis and successive durable finalized
application execution. The first new authority after restart must extend the
retained journal's exact parent block and height floor; check retained native
blocks and checked CEC checkpoints for a gap. Coherent older signed headers
alone cannot rewind the local writer, native state or private signing history.

The successor's first request at E requires the following three checks.

1. The trusted committed S(H) contains the exact checked receipt, H emission
   and scheduler-derived V(E) with this successor. The E−1 header commits S(H)
   in `AppHash` and V(E) in `NextValidatorsHash`. Recompute the native set
   hash with the exact positive keyed powers, and require the E−1 current-set
   commitment and commit signed by V(E−1) with the old key in the set.
2. The original writer and native store have both applied that exact E−1 block.
   The common evaluator verifies the E−1 transition from S(H), including
   LastCommit and evidence, commits S(E−1), and derives V(E) again with the
   original promise intact. The native post-state `Validators` and app
   projection agree on V(E). Its post-state `AppHash` is S(E−1), the locally
   executed result. The **E−1 header does not commit S(E−1)**.
3. The guarded provider authorizes a new E request only on that joined view and
   the intact local private state. It needs no E block, E commit or signature
   from the successor as an input. If canonical evidence or a terminal fence
   closes this authority, refuse. A promise cannot revive an excluded pool.

| Phase | Fresh authority | Observation |
| --- | --- | --- |
| Provision/PoP, before acceptance | Original set at the authenticated height. Successor may only produce the restricted PoP. | Provisioned or PoP retained |
| Accepted before emission | Original set. Acceptance alone supplies no successor signing right. | Accepted, H/E unavailable |
| Emitted before E | Original key through E−1. Successor refuses all fresh pre-E requests. | Exact promise for E |
| First E request | V(E) with successor and without original key, if the joined parent proof and guard pass. | Eligible at E, effectiveness pending |
| E finalized | Actual E verified under V(E), then future requests use the current joined view. | Observed E, distinct from financial completion |
| Unavailable/conflicting context or unsafe private history | New signing refused. | Unavailable or refused |

LastCommit(E) verifies V(E−1). LastCommit(E+1) verifies V(E). In the local app,
actual E is observed when the authenticated E block contains the successor set
and is applied. The independently signed E+1 header binds S(E). Neither
historical LastCommit validation nor a future scheduled row changes a request's
role or confers a new signature at another height.

## Signing, durable restart and status

At `SignProposal` and `SignVote`, route all new calls through `guard.sign`
with a fresh check **under the existing guard mutex** after acquiring it.
Verify the chain and request height equals joined parent+1. For votes, use
the native current set's own index/address and validate prevote or precommit
shape. For proposals, the sole pinned in-process Comet caller checks actual
proposer and round in its live round state under the consensus lock before
calling `SignProposal`. The guard checks the proposal's shape and H/R/S and
requires the bound key to be eligible in V(h). Keep that sole call path.
Comet's proposer-priority changes on round skips remain with Comet's live
state, so the guard does not reconstruct priority from a supplied round.
Verify prevotes and precommits, including nil votes, with unchanged FilePV conflict,
timestamp and extension rules. Check full key and power membership before
delegation. The genesis index remains binding metadata for original keys
only and is never a dynamic vote index.

Use the existing `terminalClient` hook to close the previous new-signing view
under that mutex before forwarding a new FinalizeBlock. Release the mutex
before ABCI I/O. After Commit, require the newer committed projection and
native persisted state to join before reopening a height. Refuse while
catch-up or handshake lacks this join. Do not call consensus `GetState` from
inside a PrivValidator callback, since the callback can already hold the
consensus lock. Use managed store handles and bounded local projection reads.
An earlier queued request is checked against the joined view after the lock
is acquired, so it cannot spend an earlier eligibility decision after E.
A staged result, partially advanced stores, or absence of a required proof
leaves the gate closed.

Append and sync the verified height/parent authority fact in the existing
private journal before the first PREPARE using it. Record the binding and
receipt identity, parent BlockID and application hashes, verified set digests,
and effective signing height and role/index context. Repeated rounds can
reuse immutable proof at the same coherent parent. The live closing barrier,
current context and private state are still checked for each request. Replay
validates the record ordering and joins each intent with the authority fact
that existed then. Keep existing journal bounds and account for these bounded
records before signing.

Preserve PREPARE fsync → FilePV decision → verify result and sync exact native
state → COMMIT fsync → response disclosure. Restart validates the same keys,
locks, binding, native state and complete journal before considering a new
request. A lost response may return the exact latest retained committed
request's response only if it remains safe under FilePV H/R/S, the
current guard and the joined chain view. After exclusion that retry returns
only the stored bytes, including the retained timestamp and signatures.
Conflicting, regressive, changed-timestamp historical, undecided and missing
history cases refuse. While currently eligible, existing FilePV timestamp-only
reuse rules remain. Pending intents, terminal fences and corruption still
close the guard. Public reconstruction verifies chain history and supplies
no private H/R/S decisions or recovery authority.

Use `GetHealth` and `financial_handover_status` for existing readiness facts.
Use local checked receipt and native authority provenance to distinguish
accepted, emitted, eligible, and observed E. Report unavailable facts
explicitly. `Run.status`'s aggregate and `Run.start` retain their process/
consensus meaning. Read financial readiness separately. For this profile, expose the existing control STATUS only. A successful
STATUS advances the control epoch and remains an explicit lifecycle barrier. Pinned
snapshot reads inside the provider own signing eligibility. Status never grants
authority. [Node health](../crates/cec-node/src/lib.rs), [lab](../scripts/cec-lab).

## Financial and historical continuity

The successor replaces one native key. Its original operator, stable pool,
owner authority and all four CEC financial slots remain bound to genesis. The
same CEC writer and independent financial guard retain reservations, protected
inputs, carry/debt, source exposures and uncertainty. `financial_ready` and
the durable seal/install/release/continue gates still require all four old
reports and all four target ACKs in this rotation. An unfinished predecessor
cut remains pending. Native progress or a local native stop cannot supply a
financial report or release a lock. Historical key attribution and the lifetime
event/tombstone rules remain in the checked evaluator, including a genuine
offense at an old authorized height finalized later.
[Financial protocol](../crates/cec-core/src/protocol_handover.rs),
[Financial writer](../crates/cec-store/src/financial_handover.rs).

Local leases address cooperative processes on this host. Protocol authority
changes with authenticated finalized progress, which requires quorum. Remote
copy exclusion, coordinated rollback of all trusted copies, physical power
loss, manual standby and automatic failover retain their separate evidence
requirements. OPEN-10/20/21 remain open, L01 is observation-only, jail/unjail
remain disabled and Z1/Z2 are UNRESOLVED. Whole S07/S08 remain outside the P5
completion claim.

[p4]: https://github.com/echo28303/cec-support/blob/f7e57330437337e5a02adf43621097824589826e/reports/CEC-DPoS/S08-P4/SUMMARY.md
[engine]: https://github.com/cometbft/cometbft/blob/94d77f9f51a72e2b7d832798859f6222f08028f8/state/execution.go
[engine-node]: https://github.com/cometbft/cometbft/blob/94d77f9f51a72e2b7d832798859f6222f08028f8/node/node.go
[engine-sync]: https://github.com/cometbft/cometbft/blob/94d77f9f51a72e2b7d832798859f6222f08028f8/blocksync/reactor.go

## One follow-on implementation work order

**Future execution is NOT_RUN.** On separate authorization implement one
guarded original-to-fresh-successor native entry for a single stable pool.
Use the custody role, same-slot stopped handoff and joined E−1 authority
mechanism above. Use one fresh closed native profile, proposed descriptor
`cec-network-dpos-s08-operational-entry-local-v1`. Bind the P2 sequence1
rotation and S07 PR01-H, M01, funded entry, checked evidence, historical
liability and terminal semantics. Authenticate 12000 ms native cadence
(including the lab's matching commit timeout and skip setting) and five-block
epochs. Match exact descriptor/profile/capability across components; derive
final identities and format/lock pins from implementation. Bound history to
four original keys plus one reserved successor, including if it never becomes
effective. Keep normal security subsets and terminal handling. This profile
has only the routine administrative transition, closed ordinary client
admission, original financial slots and no fallback to static, old native,
or offline P2/P4 admission.

1. **Profile and checked callback path.** Own profile and scheduler selection
   in ledger `descriptor.rs` and `staking/mod.rs` with the existing rotation
   reducer and codec. Own native initialization and runtime routing in
   `cec-abci/src/genesis.rs` and [node runtime](../crates/cec-node/src/runtime.rs).
   Narrow the closed ABCI filters in `application.rs` to admit only the
   canonical framed, checked `Rotate` on this exact profile. Use existing
   managed loopback broadcast into CheckTx, then independently apply the
   checked proposal/finalize path. Keep one byte-identical accepted retry path. Add the narrow committed writer/checkpoint accessor in
   `crates/cec-store/src/writer.rs` for the projection. Extend
   `observer.rs::inspect_finalized_native` and Go `main.go` on this exact
   profile to use scheduler-derived keyed previous/current/next vectors,
   verify actual native LastCommit and evidence, and retain exact finalized
   request/hash/time/entries comparison. Reuse keyed strict offline history
   and existing helper pinning. Keep protected wallet/public admission closed.
2. **Guarded handoff.** Own provisioning, pending PoP, successor binding and
   the distinct custody/runtime paths in `tools/engine-guard`'s `main.go`,
   `provider.go`, PoP adapter, `journal.go` and `guard.go`. Wire the existing
   terminal/ABCI wrapper and managed store handles to the joined height gate.
   Own exact profile recognition and height-key sync checks in `dpos_p3.go`
   and `sync_control.go`. Reuse stop/wait/close and managed startup,
   retaining STATUS barriers and profile-specific recovery refusals. Lab
   artifact/manifest and per-slot launch handling in `crates/cec-lab/src/lib.rs`
   and `scripts/cec-lab` own same-host custody and frozen timing pins. Keep the upstream Comet signer and execution paths.
3. **Focused evidence, all NOT_RUN.** One matched component group checks genuine
   restricted PoP, exact retry, changed context/pool/body and used-key refusal,
   authority at pre-E/E, wrong role and stale queued request, wrong/missing
   parent proof and crossed/static profile, old-key LastCommit versus fresh
   signing, and pending/corrupt/missing state. Reuse existing H/R/S coverage.
   Select one reopen after durable successor binding with the original pair
   of custody directories, then exact retry and guarded entry. One small
   isolated native run is required to test real provider startup, handshake,
   callback timing and the first signature under actual Comet consensus.
   Use four original slots and one successor, one accepted rotation before
   H5, H5/E7 and a deliberately stopped unchanged validator from genesis. Verify stake and quorum before
   launch and at the cut: old plus the two live survivors can finalize E−1,
   two survivors alone cannot finalize E, and successor plus survivors can.
   Use the existing managed per-operator launch and shutdown path for those
   owned processes, with the held slot an explicit fixture input. Do not
   redefine the lab aggregate. Require the original slot to retain the joined E−1 floor before stopping it.
   Observe one successor first-E request before any E commit, actual E, then signed E+1 authentication of
   S(E). Check unchanged financial slots and false financial readiness when
   the first cut is incomplete, with no payment or handover campaign.
4. **Build and evidence budget.** One build/signing owner. Use
   `CARGO_BUILD_JOBS=16` and `-j 16` before Cargo harness arguments. Coordinate
   actual host capacity and reuse verified compatible release toolchains,
   absolute Clang/libclang paths where needed, locked/offline caches and
   matched source/lock/features. Verify actual guard, engine, observer, node
   and source-including worker binary provenance before a run, using the
   managed artifact workflow. Use fresh isolated identities and the minimum
   genuine genesis proof dependencies. Preserve historical 1-second fixtures
   and enrolled limits. Preserve all relevant wallet/provider improvements,
   including provider read reuse at `9c89aef34c1eeb4cd7424935f3481f694a6da9d6`
   or verified successor when exercised, with full fresh locked audits,
   corruption checks, response/accounting limits and WAL durability. Prior
   S06 allowances are unrelated. [Runbook](test-efficiency.md),
   [Artifacts](../crates/cec-lab/ARTIFACTS.md).
5. **Stop.** Stop after the first real guarded successor entry, the selected
   retained reopen/retry, authenticated E/E+1 and financial separation
   observations. Preserve any original failure and reconcile it before any
   further operation. Stop owned services and return ownership. The only
   prospective PASS is this one isolated routine successor entry. Recovery
   after removal, repeated rotation, compromised-operator recovery, financial
   reentry or quorum change, remote fencing, Treasury payout, broader fault
   qualification and public activation remain outside this work order.

## P6 implementation and native result

The closed native profile uses descriptor
`cec-network-dpos-s08-operational-entry-local-v1`, profile hash
`c2e56a2695836bb25757fbcefd557ee0b62bbad1f32b9e3348054736772a911c`
and guard/observer capability `cec-dpos-s08-operational-entry-v1`. The
profile binds 12,000 ms and five-block epochs. Guard startup checks the
native commit and empty-block intervals and requires the commit timeout
to be honored. This profile admits one checked sequence-1 Rotate through
native CheckTx, proposal and finalization. It keeps the original four
financial slots and exposes the native sync STATUS barrier.

Fresh successor custody retains the original-operator-authorized PoP
and checked receipt binding in its own journal and FilePV. Startup
takes the existing original slot lease and reuses its native home,
transport, block/state stores, WAL and CEC application. Before native
startup, the guard joins the exact retained H6 BlockID, signed commit
and keyed native sets to the durable application projection published
under the writer lock. Pre-RPC block replay or a missing joined floor
refuses. The H6 header AppHash binds S(5). Its NextValidatorsHash binds
V(7), and the native stores and writer independently agree on S(6).

The guard closes fresh signing before FinalizeBlock and rejoins the
durable view before a new request. The pinned Comet call path owns
proposer selection. Fresh requests require the current role, index and
height. Eligible exact retries use retained bytes under the joined
authority and intact private history. The authority record precedes
PREPARE and the durable COMMIT record precedes disclosure.

The representative case accepted at H2 and emitted at H5 for E7, with
one unchanged original validator held offline from genesis. The original
slot durably applied H6 and stopped at signing height 6. After an exact
binding reopen and PoP/binding retry, the successor startup verified that
same floor. Its first E7 vote used the H6 proof before an E7 commit existed.
The successor's power was required for E7 to commit. Signed H8
authenticated S(7). The H7 LastCommit used the original key for H6, and
the H8 LastCommit used the successor for E7. The original financial
writer and four financial keys/slots remained in place with the first
handover incomplete and financial readiness false.

The native entry and public replay passed at runtime source
`91d1ebca25fc9445151e450061c8598f15dfe881` and immutable artifact build
`f78d42f4adc8e0bf00c8441d255cda13888fb46085b30f06fb7cd6b655065b2d`.
The first fresh attempt failed to include the request after CheckTx
succeeded. The exact P6 preview now evaluates an authorized Rotate
without manufacturing a prospective block record. Both attempts and
their original bindings are retained.

The successful entry's successor process returned a shutdown error after
H8. All owned processes exited and strict public replay completed. The
fixture now stops and waits for the successor before stopping survivors
and applications, and reports a nonzero native shutdown separately from
successful entry. The correction passed focused offline checks. At P6
publication a new native shutdown check was NOT_RUN; the later F1 result below establishes one
fresh ordered shutdown. The original failure is retained.

The result covers this isolated routine entry. P5's construction-phase
executable status remains NOT_RUN. P4's original FAIL and public-only
correction are retained. OPEN-10/20/21 stay open, L01 stays
observation-only, jail/unjail remain disabled, and Z1/Z2 remain
UNRESOLVED. Whole S07/S08 and full fault/fencing qualification remain
outside the result.

[Guard lock](../artifacts/engine-guard-s08-operational-entry-lock.json),
[observer lock](../artifacts/abci-observer-s08-operational-entry-lock.json),
[fixture](../scripts/dpos-s08-operational-entry.py).

## P6-F1 orderly native shutdown

One fresh guarded successor case passed the ordered shutdown check.
After signed H8 and public collection, the successor exited zero while
its application and both surviving peers were live. The surviving
engines stopped next, then the maintained application cleanup ran.
All four native exits were zero, including the earlier H6 handoff.
The ordered waits completed within the original 45-second budget
without fallback or forced kill. Strict public replay and the
financial join passed with the first cut incomplete and
`financial_ready=false`. The run reused the verified P6 binaries
under a new immutable selection for the current runner. The original
P6 shutdown failure and offline correction remain historical
evidence. [Follow-up evidence](https://github.com/echo28303/cec-support/blob/21e3eb47fe3a833617a1d74e391d8780be0b4e61/reports/CEC-DPoS/S08-P6/FOLLOWUP-01.md).

## P7 ordinary restart of a used successor

Ordinary guarded `start` can reopen a used successor after its
rotation takes effect. After the same-tip handshake, the caller's floor
must equal the independently joined native stores and committed CEC
projection. The guard requires the same bound receipt and slot lease,
next-set membership, a replay-verified native COMMIT with the first
signing height at E, and intact FilePV state. The current floor must
extend the retained authority. A valid private decision at F+1 stays
in history when the committed floor is F. PoP, binding, an authority
record or a public commit cannot establish completed private signing.
The E−1 entry and safe retry branches remain available. Operational
control remains STATUS-only.

In the fresh P7 case, the initial successor stopped normally with its
app and surviving peers live. Ordinary restart reverified F=8 and
L=8, preserving the same custody, original-slot stores and writer.
The restarted process durably precommitted C=9. Its signature
matched the successor's necessary vote in the canonical LastCommit
carried by signed H10, which authenticated S(9). A new H9 financial
observation matched that checkpoint, the original four financial
slots and the incomplete first cut with `financial_ready=false`.
All five native incarnations stopped normally.

The native result uses runtime
`5efcbaf7a6f7e165c51213c0b19a1c993e1be0d8` and artifact build
`017f94367212a3d33d277022b0610b1f87947bd50f072d7d85632c965c66881e`.
The P6 and F1 outcomes above remain historical.
[P7 evidence](https://github.com/echo28303/cec-support/blob/d6c088068ab639cc914507fafe050976ec7fa5be/reports/CEC-DPoS/S08-P7/SUMMARY.md).
