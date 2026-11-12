# B02 live candidate registry

B02 implements the independent A01 registry/administration work. **D02 remains
UNRESOLVED**: commission and declared-maximum edits have no accepted grammar.
Initial/current/maximum bounds remain in each immutable origin registration.
Full B02 is open; remaining work stays **9 backend + 4 testnet**.

## Selected interface and format

`cec-network-dpos-b02-live-registry-core-v1` selects the source-bound
`staking::live_registry_profile()` offline application capability. It retains
PR01-H economics, five-block routine snapshots and H+2 authority interpretation.
The compact supported domain is 128 blocks, 128 retained candidates and 64
accepted controls, within the existing 16 MiB staking ceiling. These finite
supported-input bounds refuse admission before losing completion capacity; they
are not a new positive fee or permanent public candidate cap. DATA fixture block
coordinates use 12-second spacing; no native engine timing/finality is established.
Existing historical profiles and codecs keep their original bindings.

The sole live registry is authenticated staking state. Genesis seeds it once.
Each row retains its complete immutable registration (original administrator,
consensus key, financial owner and commission ceilings), accepted metadata,
voluntary-pause predicate, minimum, u64 sequence and registration coordinate.
The distinct CECSTK 0x19 codec includes full rows and exact control receipts.
Missing/crossed records refuse; reopen does not reconstruct authority from absence.
Historical rewards use immutable commission rates; selection and funded entry use
chronologically reconstructed live records. Original genesis remains immutable.

NAM `DposAdmin` (tag 10) carries the closed `CECLIVE1` control grammar. Register
requires stable network/original-admin identity, distinct valid keys and genuine
consensus possession. The original administrator signs the completed canonical
candidate, including its funding proof. The immutable financial-owner association
is signed at registration; owner knowledge and actual value are established by
the separate genuine self-bond ownership/funding path. Registration creates zero
value and zero voting power. Asset issuance/rotation has no staking authority.

Allowed later actions are bounded metadata, Pause, Return and nondecreasing
positive HigherMinimum. Metadata cannot carry keys, owner, pricing or economics.
Return changes only voluntary pause; security/retirement predicates, shortfall,
owner rights, liabilities and historical obligations continue to apply. Accepted
facts are queryable immediately; current power and already emitted snapshots stay
fixed until their lawful effective coordinate. Later edits cannot restamp H+2.
Per-pool sequence starts at one for live registration (genesis starts zero), then
increments exactly; gaps, regression, conflicts, reused requests and overflow
refuse. Exact settled reconciliation uses the original checkpoint/candidate,
never re-includes a new payment or charges another fee.

Zero fee is valid. Positive offers reuse the existing CEC-only liquid funding
proof and exact change, bound to the same complete control intent. Operator
signature and fee ownership are separate checks. Common resource accounting
includes canonical bytes, actual admin/PoP verification and monetary proof work.
Common evaluator staging commits registry, notes, nullifiers and fees atomically.
No sidecar registry, fee balance, fallback codec or new sponsorship target exists.

## Verification and scope

**PARTIAL: independent implementation demonstrated; D02 BLOCKED.** Seven final
focused checks passed: genuine admin/PoP/context/closed grammar (2), staking
sequence/exclusion and retained sharing (2), 32/33 exact DATA ranking (1), net
operator ownership after debit (1), and common resource envelope (1).

One compact genuine writer case passed as a retained composite, with synthetic
native coordinates. It committed a candidate absent from genesis, optional
metadata, Pause/Return and minimum 1→100; immutable identity, original ownership
and initial/current/maximum commission remained unchanged. A separately owned
liquid CEC input funded fee **7**, returning exact change **993**. Stage, drop,
reopen, exact original retry and committed reconciliation collected once. Invalid
admin/context/PoP/funding, financial-key collision, decreasing minimum, supplied
native evidence, future receipt and crossed codec inputs refused. The metadata
256-byte limit/one-over refusal is covered by the focused grammar check.

A genuine owner-77 proof and independently owned liquid CEC funded self-bond
**100**; owner 11 paid the earlier administration fee. Principal remained pending
without power/reward, was projected at H10, and became effective at E12 in the
common memory/paged evaluator. Full codec/replay and paged reopening matched.
The guarded writer committed through H10, retained Stage 11 and refused Activate
11 because the fifth candidate has no original financial slot. Its reopen retained
H10 and the single fee. This is the explicit B03 dependency below; no successful
five-member financial activation is claimed.

The original initial invocation failed before writer creation on a genesis-height
validation defect. The same unused identity and authenticated genesis resumed
after correction. Two later H0 preparations exposed an inherited S07 verifier
classification and an omitted paged payment-kind reader; neither committed an
operation. Corrections reused the same initialized writer and exact original
registration candidate. The original failures, genesis, descriptors, keys,
continuity, candidates, Stage and logs remain private under `.local/dpos-b02`.
No replacement identity, principal or positive-fee proof was generated on retry.
The final successful invocation took 49.49 seconds; this is whole-case time,
not proof-generation time. One fee proof and the joined self-bond claim/funding
proofs were generated; setup included genuine genesis ownership proofs.

One bounded independent static review found three material gaps: future receipt
validation, zero-fee resource advice, and the bootstrap/decode row ceiling. All
were corrected; future/crossed bytes and zero-fee advice were exercised in the
joined case, and the row ceiling now applies to initialization and validation.
Root also corrected the observed initialization/caller defects above. Review was
static, not a separate native acceptance claim.

B02 is an explicit offline application capability: network admission, native
verifier attachment and supplied native evidence are closed. S07/native profiles
keep their verifier requirements. Synthetic native coordinates are **DATA** even
when application signatures/proofs/writer effects are genuine. Native/provider
campaigns, B01 reruns, qualification and activation are **NOT_RUN**.

Builds used one owner, Cargo16, release/locked/offline, retained target
`cec_subagents/dpos-source/.local/dpos-s02-target`, absolute retained Clang18 and
a compatible retained `librocksdb-sys 0.19.0+11.8.1` static archive. Actual lock,
features, source-file hashes, test executable hashes and dependency origins are
in private `.local/dpos-b02/*provenance*.json`. Final focused units used core
`pndr-ledger-candidate`, NAM's empty features and ledger
`pndr-ledger-candidate,local-fault-tests`; the joined test target used store
`default,pndr-ledger-candidate` plus ledger `local-fault-tests`.

After success, consumed one-use prewriter/H0 continuation branches were removed
from the maintained test. Their exact executed source and binary are retained
privately. The remaining fresh-case test was compiled and statically compared;
its unchanged expensive assertions were not rerun. The only maintained test
entry is `dpos_b02::genuine_live_registry_fee_selfbond_and_durable_replay` in
`cec-store --test nam` (ignored; requires a fresh `CEC_B02_PRIVATE_DIR`).
A broad exploratory build also exposed pre-existing Units/Shares errors in three
unselected NAM integration test targets; these were left unchanged. Selected
library and joined writer targets compile and pass at their stated scopes.

## B03 boundary

B02 exports real ledger/writer registry interfaces. Dynamic native membership,
generic financial slots/quorum and repeated key/obligation handover remain B03.
The original four-slot financial gate is preserved. A fifth scheduled consensus
identity does not confer a fifth financial signing identity. Any actual guarded
activation refusal is reported separately from D02; DATA selection is not native
membership or financial completion.

Fresh controls for one identity serialize across committed checkpoints; pending
financial sequencing never grants the next sequence early. Accepted registration
reserves sixteen existing completion-claim slots before any future optional work.
Inactive delegations can enter without appointing the pool or relabeling a
delegator as operator.

The simplification removes genesis-only current lookup from the changed path and
reuses the existing exact top-32 selector, funded claim owner, shared fee proof,
scheduler, state codec and guarded writer. Historical genesis readers retain
bootstrap/financial attribution meaning. No new commission calculator is needed.
