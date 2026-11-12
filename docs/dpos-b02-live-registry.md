# B02 live candidate registry

**PASS across original B02 + B02-F1 at offline application scope.** D02 was
explicitly approved by Todd in this same session after the returned-ownership
BLOCKED stop. Commission edits now implement that approval. Current remaining
work is **8 backend + 4 additional testnet** outcomes. Fifth-member financial
activation remains the separate B03 boundary; no native qualification or public
activation follows from this result.

## D02 owner approval and implementation

The authority is Todd's separate user message beginning **“I explicitly approve
D02 for B02-F1”**, supplied after the F1 packet's conditional start instruction.
The packet proposal itself supplied no consent. Todd approved these exact rules:

1. “Current commission is permanently decrease-only for the same stable
   validator identity. It cannot increase again. Pause/return or key
   rotation cannot reset its commission history.”
2. “The declared maximum may remain unchanged or decrease, never increase.
   Current commission must respect both the initial-rate ceiling and
   the applicable declared maximum. Lowering the maximum below the
   current rate requires an atomic accompanying current-rate reduction.”
3. “An edit accepted at R becomes effective at E=H+2, where H is the first
   routine snapshot at or after R. The old rate applies through E−1;
   the new rate applies to E’s rewards. No additional notice delay
   is required.”
4. “Conflicting requests cannot overwrite or raise an accepted pending
   reduction. Exact retries preserve the original request and timing.”

`Commission { current: u32, maximum: u32 }` carries one complete atomic fixed-point
pair, bounded by the existing scale1,000,000. The accepted current rate cannot
exceed the prior accepted rate or immutable initial rate; maximum cannot exceed
its prior accepted value; current cannot exceed the resulting maximum. Zero is
valid and cannot later be restored upward. The stable pool's original pricing
origin and every exact signed receipt survive pause, return and varying consensus
key data. No metadata, ownership or consensus-key field supplies pricing rights.

A row stores the accepted pair and its last effective coordinate separately from
its immutable registration. `commission_terms_at(pool, height)` derives effective
current/maximum terms from the retained chronological receipts. The reward
consumer and durable reward replay query the actual reward block height, so
accepted pending terms never reprice H/H+1 or earlier rewards/carries. R/H/E come
from original accepted coordinates and the existing routine scheduler; retries do
not restamp them. The one-pending-edit-per-identity bound lasts until E, including
permission for a fresh edit accepted exactly at the prior E. This is a finite
supported-input restriction, not an additional lifetime pricing rule or notice.
No second commission calculator, mutable pricing sidecar or separate fee account
was introduced. Original nominal/owned quantities, rounding and reserve rules
remain with the existing accountant.

## Selected interface and format

`cec-network-dpos-b02-live-registry-core-v1` selects the source-bound
`staking::live_registry_profile()` matched B02-F1 offline application capability. It retains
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
The distinct CECSTK 0x1a codec includes full rows, accepted pricing/E and exact control receipts.
Missing/crossed records refuse; reopen does not reconstruct authority from absence.
Historical rewards use their effective pricing at the historical block; selection and funded entry use
chronologically reconstructed live records. Original genesis remains immutable.

NAM `DposAdmin` (tag 10) carries the closed `CECLIVE2` control grammar. Register
requires stable network/original-admin identity, distinct valid keys and genuine
consensus possession. The original administrator signs the completed canonical
candidate, including its funding proof. The immutable financial-owner association
is signed at registration; owner knowledge and actual value are established by
the separate genuine self-bond ownership/funding path. Registration creates zero
value and zero voting power. Asset issuance/rotation has no staking authority.

Allowed later actions are bounded metadata, Pause, Return, nondecreasing
positive HigherMinimum and the approved complete Commission pair. Metadata cannot carry keys, owner, pricing or economics.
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

## Original B02 evidence (historical, reused)

Original B02 was **PARTIAL: independent implementation demonstrated; D02 BLOCKED**. Seven final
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

## B02-F1 evidence

Six focused checks and one fresh compact genuine four-slot writer case passed.
The two new NAM commission tests plus existing control tests use genuine original
administrator signatures and refuse wrong signer/context, changed signed fields,
malformed/old/unknown grammar and exact integer bound violations. DATA policy
checks cover permanent current/maximum ceilings, zero, atomicity and conflicting
pending requests. The common-State check loads only the new F1 public snapshots:
future/crossed receipts, malformed accepted tuple/E, sequence/height overflow,
out-of-domain E and old codec refuse. Synthetic consensus substitution leaves the
stable pool's historical/effective pricing intact and cannot encode as a lawful
B03 key transition. At an actual retained H6 snapshot, fresh command admission for
R7=prior E succeeds without an extra-block delay.

The genuine case used fresh operator, consensus, financial, finalizer, network,
bond-owner and liquid-owner identities. It prospectively signed/proved a four-pool
genesis at5%; no original B02 private state or old proof was reused under another
intent. A liquid-funded rate2%/maximum3% edit accepted R2 promised H5/E7, retained
its selected Stage/reopen/exact retry and collected fee7 once with change993.
Changing the rate and re-signing while retaining the funding proof refused. Pause
R3/Return R4 retained the lower pending commitment and original identity. A second
atomic rate1%/maximum1% edit accepted exactly at H10 applied at E12. Restoration,
maximum increase, inconsistent pair, bad authorization and pending overwrite
refused without partial effects. Positive actual subsidy/fee allocations supplied
old rate through E−1 and new rate at E; integer commission/carry and backing/net/
reserve conservation matched the existing accountant. Memory, pages, codec,
checkpoints, full replay and guarded-writer reopening matched through H12, with
all four original financial slots still supported. Synthetic native coordinates
remain DATA throughout.

The case passed on its first execution in18.28s whole-case time (not proving time),
generating one fresh joined fee proof plus necessary genuine genesis ownership
proofs. One bounded independent Sol/High static review found no implementation
defect and identified the missing refusal/overflow evidence; the new read-only
common-State check closed that gap without another financial run. A compile-only
FieldBytes Debug assertion error was corrected; original diagnostics remain.

Exact selectors are `dpos_b02_commission::genuine_decrease_only_commission_fee_and_durable_replay`
in `cec-store --test nam`, and `staking::live_commission_tests::b02_f1_common_state_history_refusals_and_identity_seam`
in the ledger library (both ignored/explicit). They require the new
`CEC_B02_F1_PRIVATE_DIR`; the latter reads the former's public snapshots only.
The ordinary policy/grammar selectors are recorded in private logs. One build
owner used Cargo16 release/locked/offline, the retained dpos-s02-target/Clang18 and
compatible RocksDB archive; actual lock/source/feature/executable provenance is
in `.local/dpos-b02-f1/execution-provenance.json`. Writer features were store
`default,pndr-ledger-candidate` plus ledger `local-fault-tests`; ledger focused
features were `pndr-ledger-candidate,local-fault-tests`; NAM had no features.

The current grammar/codec/profile reject CECLIVE1/CECSTK0x19 and crossed state;
there is no compatibility conversion or reset. Original B02 objects and its
executed binary remain retained under their original bindings. The original H10
writer and pending Stage11 were never opened and their complete312-file byte/
mode/owner/mtime inventory remains unchanged. Original support SUMMARY and A01
coverage remain byte-identical. Only dated audit progress is appended.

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
