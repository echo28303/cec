# DPoS S02 bounded claim proof component

This standalone workspace implements one synthetic component construction, with
funding and continuation Halo2 profiles. It has no production dispatch, persistent
ledger, native services or PNDR integration. S01 economics remain **PROPOSED**:
separate reward sources, post-net commission, deferred power, fixed historical
principal and exact Fraction ownership are not approved production rules here.

Run from the retained DPoS source worktree (2 workers while NAM is active):

```sh
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo test --release --locked \
  --manifest-path experiments/dpos-claims/Cargo.toml \
  --target-dir .local/dpos-s02-target -- --nocapture
```

## Source-local relation contract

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
owner and salt. This fixture uses deterministic public synthetic salt79, not a
production registration randomness service; padding uses a distinct domain and
cannot appoint a second authority. Its private two-level path reaches the accepted registration
fixture root when self-bond is asserted. Knowing a consensus key or setting a flag
does not appoint the financial owner. No owner hash, authority leaf, index or
consumed claim commitment is in the public statement. Root trust is explicitly
synthetic, and registration is not implemented.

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

Today root, configuration, registration mapping, activation, reward funding,
commission and historical checkpoints are explicitly trusted synthetic fixture
records. A later full node must authenticate those records against committed
history, verify current profile/context and eligibility, and atomically persist
nullifiers, value/fee/pool changes and required private delivery. No real FeeHolding
debit, pool credit, active validator, finality, mature redemption, durable recovery
or public activation is claimed. Pending/activation timing here is a selected
component fixture, not the complete S01 H/H+1/H+2 power scheduler.

## Evidence and handoff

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
PNDR interfaces; these remain read-only in S02. No S03 execution is authorized.

Simplification: this reuses NAM public hashes/tree/openings and upstream Poseidon,
with one small local arithmetic adapter; it does not fork the NAM monetary
circuit or build a claim VM, economic interpreter, precision framework or evidence
catalog. No production or S01 source files change.

Successful focused release execution: **2 tests PASS,0 FAIL,0 ignored**,12.88s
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
