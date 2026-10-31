# DPoS S04 effective-authority and bounded claim components

The current [I4 exact-backing contract](I4-CONTRACT.md) connects genuine owner
intent, the existing H+2 scheduler, one bounded-unit accountant and later private
realization of the recorded exit. Owner-approved S04-P01 uses exact stake/minimum
comparisons, followed by one aggregate whole-CEC power projection. The retained
[I3 contract](I3-CONTRACT.md) records its earlier whole-role domain;
native/durable/PNDR integration remains NOT_RUN.

The retained [I2 bounded-unit contract](I2-CONTRACT.md) describes the full-range
authenticated I1 bridge, Q4096 accounting, exact owned carry, approved liability
resolution and private consuming relation under the owner's finite-precision
continuation. The [original rational contract](history/I2-RATIONAL-CONTRACT.md)
and its BLOCKED evidence remain historical. The candidate is not a native
admission path; S02 coverage below remains limited and independently labeled.

This standalone workspace implements checked bootstrap DATA, an in-memory
effective-authority component, and the retained bounded funding/continuation
Halo2 construction. It has no production dispatch, persistent
ledger, native services or PNDR integration. S01 economics remain **PROPOSED**:
separate reward sources, post-net commission, deferred power, fixed historical
principal and exact Fraction ownership are not approved production rules here.

Run from the retained DPoS source worktree (2 workers while NAM is active):

```sh
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo test --release --locked \
  --manifest-path experiments/dpos-claims/Cargo.toml \
  --target-dir .local/dpos-s02-target -- --nocapture --test-threads=1
```

## S04 effective-height component

`effective::Reducer::from_plan` takes the checked S03 plan, independently selected
artifact/preparation pins and matching accepted registry. `checked_funding`
rederives native self-bond/delegation from dispositions, checks owner/role and full
partition conservation, and compares the exact initial selection. Liquid151T,
locked45T, future-unissued800T and claim representations do not add stake to the
4T bonded fixture. There is no constructor accepting a desired validator vector.
The additional small selected-fixture constructor is test-only.

Initial/routine selection share one comparator: exact eligible bonded backing,
then eligible currently effective incumbent on a tie, then stable pool ID; up to32
from the complete bounded funded candidate set. Aggregation, per-entry i64,
1Q supply and pinned CometBFT total bounds are checked. The existing `Funded`
interface represents S03/genesis whole-atom inputs. The joined I4 accountant
supplies exact pool backing and role units directly, checks B*U>=M*Q*S, ranks
before projecting, and emits floor(B/Q) once per selected pool. Projection never
changes backing or ownership. The retained historical Fraction fixtures still
require their original whole-role snapshots; they are not the joined I4 path.
Component power uses precision0 independently of tokens.

Selected `ComponentBlock` DATA bind network, plan context, contiguous height,
block identity, previous state, distinct maturity-time DATA and ordered event IDs
and bytes. These records **do not prove native finality or monetary authority**.
`prepare` works on a clone; rejected inputs leave full state unchanged. An exact
previous block returns its saved result with no second effect; same-height changes
and reused operation IDs refuse. This is in-memory replay, not crash durability.

Pending funding and outgoing reservations are distinct from effective authority.
Routine H operations and net rewards precede snapshot selection; H/H+1 use old
powers, H+2 applies emitted updates and entitlement changes before rewards.
The explicit **test-only** epoch convention starts at initial_height and snapshots
at initial_height+239, then every240 blocks. Height is never multiplied by15.
Maturity time is separate selected input; seven-day exit DATA do not grant a spend
or prove production clock/hold/liability checks.

A small exact share book exercises S01's **PROPOSED / COMPONENT-TESTED** construction:
B=S=100, outgoing20, pending30 schedules110; H+1 net reward10 gives exit22,
retained88, entry shares300/11, total shares1180/11 and backing118. Emitted110 stays
frozen and deferred8 waits for a later snapshot. Net rewards transfer selected
already-issued liquid reserve; the scheduler mints no fee/subsidy. These fractions
are not encoded in S02 proofs, whose denominator/width limits remain unchanged.
This is not the full reward, commission, slash, monetary or private-claim engine.

**Owner-amended30C.1: emitted activation commits stake.** Immediate inactive-pool
unbonding applies only when the affected stake has neither effective active power
nor backing/eligibility committed in an already-finalized, emitted update.
An exit of committed stake is accepted as pending and uses the existing scheduled
exit/power-reduction path. The next applicable routine calculation includes it
once; the already-emitted activation and its backing remain intact. There is no
expedited ordinary-withdrawal update, rewritten validator set or activation halt.
Rewards follow effective membership and entitlements. Unbonding starts at the
actual effective exit using selected finalized consensus-time DATA. Truly inactive,
unscheduled stake keeps immediate request-finality unbonding. Exit requests remain
selected owner-authorized component DATA; native financial-owner authorization,
historical-liability enforcement and private recovery remain production joins.

The original S04-A02 BLOCKED trace is retained unchanged in source commit52d4c46
and the original portion of the support report atdcba969. This continuation
removes the obsolete blocker diagnostic/duplicate future-economics simulation and
reuses the existing pending queue. Its regression carries the original pending
exit at241 through unchanged activation242, the next snapshot480, and effective
exit482, including final rewards, exact accounting, obligation references and
replay. The earlier aggregate-exit trace likewise reaches its next routine exit.

Removal-only security events use S03's actual strict lifecycle signatures as
explicit component trust inputs; they create no production emergency key or
evidence verifier. Future deltas compose against already projected updates,
including key rotations, with no earlier revocation or stale-key resurrection.
Immutable logical history records pool/key/power, context, start and transition;
current reward, next-height and previous-commit roles are separate. The digest is
**not CometBFT ValidatorsHash**. Empty authority refuses before emission; quorum-loss
and all-removed recovery are unimplemented.

Strict Ed25519 component messages bind purpose, payload, network, context, roster
and height. Historical attribution selects immutable history and checks unique
signers with `3*signed_power > 2*total_power`. It does not use signer count.
`record_current_example` adds a current-height/replay boundary and retains an
outstanding obligation reference, without any reserve/spend/cancel capability.
Old evidence remains attributable but cannot authorize current admission.
Durable private signing restrictions and obligation transfer across disjoint
rosters remain required; weighted signatures alone do not provide that safety.

**Native activation NOT_READY; durable/PNDR/native consensus NOT_RUN.** Obtain
named shared-file owners for S04-I's true
NAM initializer/full claims, accounting/time/durable schedule, dynamic ABCI/observer
verification, historical weighted CEC authority and cross-roster obligations.
S05 requires actual block-bound fees under native effective authority. No native
installation, new certificate codec, network launch or next-slice execution occurs.

## S03 checked bootstrap interfaces

`registry::Registry` owns one canonical bounded reducer, stable pool IDs derived
from the network and initial operator key, strict NAM-pinned Ed25519 administration
and separate consensus-key PoP domains. Public signed bytes bind every relevant
field, including commission limits, nondecreasing declared self-bond minimum,
metadata, sequence and the salted pool-specific financial-authority root. The
financial mapping opening (NAM owner hash and salt, never a spending secret) stays
private and has no Debug/public owner export. The single four-slot authority-tree
encoder is shared with the retained synthetic S02 fixture; non-authority padding
cannot nominate another owner. Financial nomination alone creates no stake.

Consensus keys are globally unique across current/retired history; operator,
consensus and independently selected lifecycle credentials have distinct roles.
Metadata edits, unequivocal commission decreases, pause/unpause and permanent
retirement preserve immutable economic/financial commitments. A valid lifecycle
signature adds jail/tombstone state; operator pause/unpause cannot erase it. No
unjailing/evidence-verifier or native H+2 engine scheduler is implemented. Commission
restoration after a decrease remains **NOT_SELECTED**. The positive protocol floor
is independently selected and committed in the registry root; eligibility uses
max(protocol floor, declared minimum). Registration itself requires no funded floor.
Candidate limit4096, metadata256 bytes, sequence1024 and numerical test floors are
explicit component bounds, **not selected mainnet parameters**.

`FixtureState::from_registry` accepts only the actual checked registry mapping and
matching complete binding. Its root cannot be selected by the proof producer.
`admit_from_registry` rechecks the current selected registry root/context and
new-funding status before admitting the genuine proof. Ordinary synthetic `admit`
refuses registry-backed states, so it cannot bypass that gate. A snapshot created
before retirement/tombstoning cannot admit new funding after the registry changes.
This remains an in-memory component adapter; current ledger/finality, durable
registry transitions and historical-claim lifecycle continuation need the native
consumer. Retained claims/history are never erased by status changes.

`genesis_plan::Preparation` receives independently selected configuration and
canonical NAM allocation declarations. It reuses NAM's actual
`check_genesis_declarations` at precision0 (including retained token supplies),
without calling NAM `Genesis::build` or creating ordinary all-liquid notes.
Network/campaign, allocation/token digests, compiled profile, rules, cutoff policy,
finalizer, registry context, allocation classes and checked vesting schedule bind
an acyclic preparation identity. This declaration-only bootstrap check grants no
NAM admission authority. Owner instructions cannot appoint a finalizer or trusted
artifact. Canonical typed serializers define one component encoding; this is not
a complete external wire/file parser or a production genesis descriptor.

`owner_auth::OwnerArtifacts` is a small K10 Halo2 knowledge proof of the existing
NAM owner relation `owner = Poseidon(OWNER_TAG, nonzero secret)`. The verifier gets
the allocation's existing owner and the **complete instruction digest recomputed
by Preparation**, not an unchecked caller digest or an unrelated signing key.
The full digest/profile limbs enter constraints and the transcript. Exact pool,
role, amount, allocation, revision and preparation campaign are bound. Instructions
replace the entire vector at the highest valid revision. Exact retries have one
effect; every ordinary `Err` refusal leaves complete state unchanged. Valid owner
equivocation is an explicit successful `EquivocationRecorded` evidence transition:
it does not apply the conflicting instruction, and neither gossip arrival order
can freeze that latest revision. A valid higher revision resolves it. Revision64,
legs64 and at most two conflicting digests per revision bound retained input.

The independently selected finalizer signs the complete deterministic closed-input
manifest. The consumer separately selects `PlanTrust`'s exact preparation/artifact
pins; `InitializationPlan::authenticate` checks those pins and the checked frozen
reducer receipt. Unsupported/mutated plan bytes, including a self-hashed
substitution under unchanged trust, refuse. There is no public unchecked plan
constructor, automatic pin adoption, fallback or second authoritative ledger.
Independent checking can replay the canonical inputs through the same checked
reducer. A signature proves the selected closed set, **not receipt before a clock
cutoff, absence of withheld revisions, or global completeness**. Owners/operators
must review that frozen set before adopting a genesis hash.

The full synthetic declaration fixture independently checks public recipients30T
(27T liquid+3T bonded), inventory120T liquid, PeerLync50T (4T liquid+1T bonded+45T
locked): **151T liquid+4T bonded+45T locked=200T issued**, future800T unissued,
subsidy count/cumulative subsidy/fee holdings0. Each entitlement has one disposition;
backing/owner claims are not additive issuance. Two selected pools have2T each.
Token555 and its supply/allocation records remain byte-identical; tokens cannot
fund native stake. Inventory's no-staking mandate is a separate custody-program
check at manifest finalization: ordinary unlocked native inventory is not a
consensus-invalid asset class. Registry arithmetic separately tests33 eligible
candidates plus an underfloor candidate, positive exact power and stable-ID ties
for top32. That vector launches no nodes and proves no operator independence.

`vesting::Vesting::from_plan` receives its fixed financial owner and checked
schedule only from authenticated plan DATA. Its45 tranches of1T are issued locked
backing, separate from the initial5T. Eligibility at `origin+n*interval` is checked
for n1..45, tracks monotonic observed height, and accounts for skipped observations.
Cumulative release tracks consumed entitlement separately and returns only fixed-
owner DATA; exact retries release zero again. There is no recipient override,
admin/consensus spending authority, spendable-note list or mint capability.
`FinalizedHeight::from_verified_application` is the explicit **future externally
verified committed-application boundary**, not a finality verifier or proof that an
RPC tip/local timer is finalized. Tests supply synthetic boundary values and show
halts produce no additional eligibility. The reference interval172800 is tentative.
Native redemption, actual owner-delivered private claims and durable installation
are **NOT_RUN**. These locks do not protect today's ordinary production NAM notes.

`InitializationPlan::install_native` unconditionally refuses. Required coordinated
consumers remain **NOT_READY**: the single shared NAM genesis/descriptor and native
precision0 configuration; complete current monetary claim representation and private
delivery; ledger/store atomic installation, state hash/replay, nullifier/fee/pool
updates and ordinary spending/vesting guards; initial engine powers and dynamic
historical weighted CEC/CometBFT rosters. Relevant current surfaces include
`crates/cec-nam/src/genesis.rs`, `crates/cec-ledger/src/lib.rs::initialize_nam`,
`crates/cec-abci/src/genesis.rs::native_validators`,
`crates/cec-core/src/certificate.rs` and `tools/engine-observer/main.go`.
A static initial top32 is not dynamic DPoS integration. S04 has no automatic
execution grant here and unmet native prerequisites remain **NOT_READY**.

S03 simplification: consolidate authority-tree construction, reuse NAM's exact
owner/declaration/amount primitives and strict signature checker, and share the
existing bounded proof circuit/owned target. No hosted enrollment/cutoff service,
new asset registry, monetary initializer, wallet, VM or general policy framework
was added. Shared NAM/root manifests/lock, S01 economics, services and private
runtime state remain unchanged. Test identities deliberately use reproducible
synthetic secrets/keys; no real keys, raw proofs, openings or witness/runtime dumps
are committed or printed.

## Retained S02 source-local relation contract

`Binding` contains the unchanged NAM `Context` (bootstrap, genesis, monetary-proof
profile, policy), a separate compiled staking profile, and stable pool ID. The
explicit synthetic network ID is framed together with the canonical NAM context
identity. That256-bit component identity, staking profile and pool ID each use two
independently range-constrained128-bit limbs, never modular digest reduction.
Proof verification requires this binary's derived profile/VK. Fresh admission
separately checks the expected complete fixture binding and epoch. Authority roots
are canonical Pasta Fp, not truncated hashes. Statement encoding fixes action,
field count, canonical Fp bytes, and rejects extensions; proof reads must consume
all bytes. Fiat-Shamir binds the complete statement. There are no caller keys or
parameters.

Funding exposes context/profile/pool limbs, epoch, accepted native root, native
nullifier, change commitment, claim commitment, deposit, offered fee, birth,
self-bond flag, and accepted financial-authority root. Its private witness is the
current NAM input opening, owner secret,32-level membership path, same-owner
native change opening, pending claim opening, and private authority leaf/path.
The circuit uses NAM's exact `owner_hash`, note commitment, TREE_TAG/level-aware
membership, NATIVE=(0,0) limbs and NF_TAG nullifier. Ordinary transfer and staking
funding thus have the **same native nullifier**, independent of action. All three
owners equal hash(secret), secret is nonzero, and native amounts are positiveu64.
Input = deposit + change + offered fee; offered fee is zero-permittedu64, without
a floor. The funding claim is pending, integer-valued and has no invented prior
exposure. It is bound to its context/profile/pool and birth. The valid vector is
native1000 → pending600 + native393 + fee7 (also a zero-offer mock case).

A pool-specific salted authority leaf commits pool limbs, hidden financial
owner and salt. The retained explicitly synthetic constructor uses salt79; the S03 join uses
its actual operator-authorized checked mapping and a distinct synthetic test salt; padding uses a distinct domain and
cannot appoint a second authority. Its private two-level path reaches the accepted registration
fixture root when self-bond is asserted. Knowing a consensus key or setting a flag
does not appoint the financial owner. No owner hash, authority leaf, index or
consumed claim commitment is in the public statement. The original fixture constructor remains explicitly synthetic; the S03 checked
constructor and admission gate establish the registry join described above.

The claim opening contains owner, class, exact rational numerator/denominator,
historical basis, historical checkpoint height and time, liability deadline,
exit maturity, origin birth, preserved self-bond role and fresh randomness. A purpose-specific sequential Poseidon
commitment covers every field plus context/profile/pool. The continuation
privately proves32-level claim membership and reveals only
`Poseidon(CLAIM_NF_TAG, secret, consumed_cm)`. This nullifier has no action,
successor, version, split size or fresh randomness input. All supported consumption
uses this one identity. Both new openings have the same owner, distinct new
randomness, fixed permitted classes and constrained commitments.

## Explicit selected state, fractions and exposure

`FixtureState` receives its initial NAM root and financial authority independently
of sender evidence. Funding installs its actual produced claim in a32-level tree
with three ineligible synthetic decoys. This small known fixture makes no
anonymity-set claim: public amount/timing correlation remains visible, while
neither the consumed commitment nor its tree index is a public input. `activate_and_reward` owns explicit
records: funding at10, activation12, historical checkpoint20, reward21, request22,
old backing600, gross backed reward6 and commission1/3 =2. Historyheight20 is
associated with finalized timestamp1000seconds; effective exitheight22 with
finalized timestamp1002seconds. Heights and elapsed time are separate fields. It adds external
synthetic reward funding6 once; commission2 is separately owned. It computes
net4 and reduced growth604/600 =151/150 independently of the sender.
`split_descriptor` derives the exact public facts from those selected records.
A caller-selected digest/rate cannot replace them at admission.

The continuation consumes the actual pending600 produced by funding, including
its original context, pool and birth. It proves selected activation growth,
retained principal500 and exit principal100, exact entitlements1510/3 and302/3,
fixed offense-height bases500 and100 and inherited source checkpointheight20/
time1000 on both outputs. Retained bonded liability stays ongoing (deadline0 is
a class-specific ongoing sentinel); no new movement restriction is invented.
The exiting claim retains liability through maturity1002+604800 =605802.
No redelegation operation is supported or claimed. Later growth4 is excluded
from the historical600 basis; fractional entitlement is owned backed value, not
a fractional spendable native note. Both fractions and all basis values are
constrained; no empty history digest or liability-reset field exists. This narrow
profile supports this selected pending-to-activation/split shape, not arbitrary
active claim histories or targeted penalties. It does not assume all lineages
have uniform current-pool exchange rates.

The vector has the same growth ratio as S01's `test_A04_owned_commission_carries_split_merge_and_growth`
(B100, gross1, commission1/3, net2/3), scaled by6, and carries fixed historical
principal as in S01 A03/A04 exposed splits. It demonstrates the selected proposed
construction, not a new economic approval or complete S01 encoding.

Prototype exact fractions have positive32-bit numerators and denominator1 or3.
For denominator3 a constrained quotient/remainder decomposition proves remainder1
or2, so integral values cannot use3 as a redundant denominator. Denominator0,2,
unsupported precision, oversized values and field-wrapped negatives refuse.
This deliberately small domain covers the joined fractional vector; other S01
examples with denominator151,302,909 etc are **unsupported without rounding**.
Production representation is **NOT_READY**: no lifetime denominator bound,
compaction/aggregation or protocol width is selected. Unsupported state must be
refused before exposure, never truncated or forgiven.

All descriptor quantities, claim numerators/bases/times are unsigned32-bit;
classes, self-bond role and denominator selectors are additionally exact. Context/profile/pool
limbs are128-bit; monetary amounts/fee remain64-bit. Native conservation sums
are <2^66. Rational decomposition products are <2^34; reward/growth equations
are <2^65; entitlement cross-products are <2^66 (denominator≤3). Liability/maturity time
addition is <2^33 and equality to range32 prevents overflow. Every arithmetic
bound is far below Pasta Fp (>2^254). Hash/state-root/owner/randomness variables
are full Fp and are used only in cryptographic equations, not integer accounting.

## Three different authorities

The proof establishes the private relation for the exact statement. The fixture
separately establishes current binding/root, eligible selected facts, native and
claim exclusion sets and exact public effects; it verifies before changing state.
Its in-memory changes occur only after all fallible checks. Exact proof replay can
remain cryptographically valid but a second effect/conflicting input is refused.
Ordinary native conflict insertion uses the same set and assumes an independently
verified ordinary proof. This is not a second ordinary-spend verifier.

In the retained S02 path, root/configuration/registration mapping and economic
records are explicitly synthetic. S03 authenticates the registry mapping and
preparation plan; activation, reward funding, commission/history remain synthetic
fixture records. A later full node must authenticate those records against committed
history, verify current profile/context and eligibility, and atomically persist
nullifiers, value/fee/pool changes and required private delivery. No real FeeHolding
debit, pool credit, active validator, finality, mature redemption, durable recovery
or public activation is claimed. Pending/activation timing here is a selected
component fixture, not the complete S01 H/H+1/H+2 power scheduler.

## S03 executed evidence and limits

**COMPONENT PASS: S03-A01–A04,4/4.** Final focused execution passed **10 tests,
0 failed,0 ignored in27.77s** (16.05s incremental compilation). Exact command:

```sh
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 timeout 600 cargo test --release --locked \
  --offline --manifest-path experiments/dpos-claims/Cargo.toml \
  --target-dir .local/dpos-s02-target -- --nocapture --test-threads=1
```

The final suite generated **9 genuine proofs**:6 actual canonical allocation-owner
instruction proofs (including a valid replacement, equivocation and a separate
inventory-program-policy check),1 checked registry-to-funded-claim proof and2
retained S02 funding/continuation proofs. Admin, PoP, lifecycle and finalization
use real strict Ed25519 signatures. Unauthorized private witnesses/padding and the
other-owner permitted delegation are explicitly **MockProver constraint evidence**;
mutated genuine public statements/proof encodings exercise actual verifier refusals.
Complete state comparisons cover ordinary refused registry, preparation, funding
and vesting mutations. Accepted authenticated equivocation evidence is explicitly
reported as its own state transition. Typed plan/fixture refusals are in-memory
component evidence, not a native consensus result.

One independent read-only review covered authority/domain binding, key roles and
history, financial padding/consent, revisions, pins, supply, locks and replay. It
caught ordinary-Err equivocation mutation and retirement/stale-registry funding
bypasses; those were corrected before genuine execution. Initial no-run compilation
caught a test-local name shadow and a FieldBytes Debug assertion, both corrected.
There was no genuine-proof failure. An earlier focused profile also passed10/10
in27.79s; added complete-state and signed-manifest/proof-encoding refusals changed
source-bound profile bytes, so the final suite was rederived/rerun. **18 genuine
proofs were generated across both actual runs**,9 in the final profile. These are
verification observations, not a benchmark or monetary/mainnet qualification.

Final local-lock SHA256:
`2ce5f37c5ea379287d8d01be956661ff77377c58ff37d7c7d7213e8da5b33d0c`.
Source-derived claim profile:
`45fd373591685376ed58061237221ab12f91c194fae34f11662106d0b0ccf0d1`;
owner-authorization profile:
`c4e82396dd54142fd20028d6e04f6ce9e9a401995c3ec0c06430d9cd2d9a95a5`.
These IDs are recomputed from the exact framed compiled-source/dependency inputs;
parameters/VKs were actually derived by the final test. Formatting and scoped
whitespace checks pass. A retained non-test dead-code warning concerns the existing
Native::cm test helper. Full private logs remain under the owned ignored
`.local/dpos-s03-*` paths; no raw proofs/witnesses/keys were logged.

No shared source/NAM state, root manifest/lock, S01 source, production artifacts or
native services changed. No owned process/service remains running. Retain the
owned `.local/dpos-s02-target` for reuse. Publication/commits belong to the parent
handoff; production financial/engine/finality/durability/private-delivery joins
remain **NOT_READY / NOT_RUN** as specified above.

## Historical S02 evidence and handoff

Focused tests distinguish malicious-witness constraint failures (MockProver),
real proof/public-statement verifier failures, and state admission failures. Tests
never print openings/secrets and use no real wallet/key material. Setup/prove/verification sizes/times and actual sample counts are recorded below.
One read-only independent review covered constraints, bounds, state, authority and
nullifier semantics before genuine proof execution. It found and corrected a
second valid authority padding leaf, an unearned retained-claim movement window,
missing carried self-bond role, and public root/fee width mistakes. Initial
compilation also caught a local Result alias collision and test visibility.
Focused corrected Mock runs passed before real proofs; failures are retained in
the task tool transcript. No guarantee was relaxed to obtain a pass.

Reusable interfaces are `Statement`/`Evidence`, compiled `Artifacts`, private
`FundingWitness`/`OwnedClaim`/`ContinuationWitness`, and the fixture's separate
admission boundary. Future NAM integration needs named ownership of note/proof
API, ledger/store/exclusion, registration financial-authority mapping and wallet/
PNDR interfaces. Shared native integration remains read-only in S03.

Simplification: this reuses NAM public hashes/tree/openings and upstream Poseidon,
with one small local arithmetic adapter; it does not fork the NAM monetary
circuit or build a claim VM, economic interpreter, precision framework or evidence
catalog. No production or S01 source files change.

Historical S02 execution at source1a760f703be72079d75d38998a008d8f23d7e8bb:
**2 tests PASS,0 FAIL,0 ignored**,12.88s
(excluding12.79s incremental compilation). The Mock test covers the joined valid
relations, zero offered fee,11 funding mutations,18 continuation mutations,
other-owner self-bond theft versus permitted delegation, and padding-position
authority theft. Malicious successors recompute their public commitments before
checking owner/value/history failures. The genuine test creates **two real proofs**,
reuses them for42 altered-instance field refusals and malformed proof/statement
checks, and tests native/claim reuse, stale state, independently selected descriptor
refusal and unchanged fixture state. Sibling-continuation constraint validity is
checked with MockProver; the shared admission function then refuses its already
consumed canonical nullifier. This is not a third real proof claim.

| Observation | Funding | Continuation |
| --- | ---: | ---: |
| Setup seconds |6.184261 |0.920416 |
| Proving seconds |1.692239 |1.675404 |
| Verification seconds |0.043665 |0.043780 |
| Proof bytes |3232 |3232 |
| Canonical public statement bytes |526 |846 |
| Successful timing samples |1 |1 |

These old measurements are historical; the S03 compiled profile includes the
new dependency and component source bytes, and is honestly rederived. No old S02
artifact identifier or timing is relabeled as current evidence.

Both circuits use K14, Halo2_proofs0.4.0/Pasta0.6.0/Poseidon0.2.0 with
halo2_gadgets0.6.0 and ff0.14.0, pinned in the local lock. One shared derived
parameter set is included in the funding setup observation; continuation setup
measures its own VK+PK derivation. Timings were observed on a contended workstation
with2 Rayon/build workers, not a benchmark or fee calibration. No proof artifacts,
openings, witness dumps or private runtime state are committed. The retained target
is `.local/dpos-s02-target`, outside this workspace's source files. No services
were started.

S02-A01 **COMPONENT PASS** (bounded contract); A02 **COMPONENT PASS** (genuine
joined fractional/history path); A03 **COMPONENT PASS** (distinct constraint,
verifier and in-memory admission refusals); A04 **COMPONENT PASS** for bounded
representation, observations and one focused independent review. Publication is
owned by the parent task and reported separately. Production representation and
integration remain **NOT_READY**; native/finality/durability/PNDR qualification is
**NOT_RUN**. Source baseline is `6c3e876cde9ad8f979b1a9475faff20ea7be8c72`,
S01 support baseline `7dbead04d506eb83253275c67d7dbf20b8271208`; the containing
source commit and separate support summary bind final publication identities.
