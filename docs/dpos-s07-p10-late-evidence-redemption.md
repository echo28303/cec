# S07-P10: first late evidence with mature ordinary redemption

P10 joins the ordinary Exit owner path and first late evidence in one genuine
signed offline history. It changes test integration, not economic eligibility,
settlement, custody or public admission. The result contributes a selected
OPEN-08 / AT-21/AT-22 case; general native acceptance remains separate.

## Authenticated construction

The existing S07-P3 component supplies four solvent operators and one selected
genesis delegator. Adopt and RequestExit use the real owner relation, reserve,
retained candidate and confirmation path. H3 duty belongs to the source while
the adopted origin is still bonded; the full ordinary Exit takes effect at E7.
The test consumes the actual immutable `ExitResult`, its original request lineage,
E timestamp, stored liability deadline and upward-rounded seven-day maturity.
PR01-H's H move settlement is not applied to this ordinary Exit.

At H4 the fixture authenticates its signed history and historical roster, creates
two genuine conflicting precommit signatures and verifies the DuplicateVote proof
with pinned Comet `VerifyDuplicateVote`. It durably retains canonical protobuf
bytes, their SHA256/native evidence identity and the H4 anchor. It creates no
finalized ledger verdict or hold. All earlier blocks omit the proof. R loads those
exact bytes without new evidence signing; its signed native evidence root and the
complete native/CEC verifier own the final disposition.

This is fixture knowledge of early materialization and deliberate delayed
inclusion. Scripted timestamps and withholding are COMPONENT context; signatures,
owner proofs, history verification, evaluation and writer transitions are genuine.
There is no live gossip, submission, proposer intent or censorship-resistance claim.

The executed scripted timing is below (seconds plus nanoseconds, not wall-clock
waiting). Every listed block has four genuine native precommit signatures.

| Fact | Height | Signed time / bound |
| --- | --- | --- |
| Adopted source duty, before effective exit | 3 | `102.000000123` |
| Proof materialized, verified and retained | 4 | `103.000000123` |
| CEC inclusive offense cutoff | — | `518502.000000123` |
| Actual ordinary Exit settlement | 7 | `106.000000123` |
| Stored exit liability deadline | — | `518506` seconds; closure requires strictly later |
| Stored rounded maturity | — | `604907` seconds |
| Empty maturity jump | 9 | `604907.000000123`, one block reward |
| Genuine Settle / native age predecessor | 10 | `604908.000000123` |
| First proof inclusion plus genuine Redeem | 11 = R | `604909.000000123` |
| Signed authentication of R result | 12 = R+1 | `604910.000000123` |

Generated native evidence parameters are exactly 100,000 blocks,
`172800000000000` ns (48 hours), and 1,048,576 maximum evidence bytes. The actual
pinned `IsEvidenceExpired` inputs use predecessor height 10/time `604908.000000123`
and offense height 3/time `102.000000123`: age 7 blocks and `604806000000000` ns.
Duration exceeds its bound, block age does not, and the native predicate returns
false because both bounds must expire. CEC uses containing R time instead and
returns `VerifiedLate`. CEC's 4096 retained-block capacity is a different bound.

The retained canonical raw SHA256 and native evidence hash are both
`4cf4dd8b93de7e3437cd7394c9bf5181b4ba267b29005ab65049056062286aef`.

## Financial and persistence boundary

An empty signed block jumps to the stored lawful maturity and receives one normal
block reward. Settle is prepared from that genuinely mature state. Redeem then
uses the actual Resolved lineage and is included with the first proof at R.
Evidence is ingested before owner work. A terminal `VerifiedLate` record is
retained, but current `derive_serious_events` selects only `VerifiedTimely` with
native expiration false. Thus this first late-only case produces no new E01,
tombstone, assessment/debt, evidence-driven Treasury collection or indefinite hold.
It does not clear unrelated obligations. Under this policy the delayed proof
cannot claw back the released ordinary note.

The shared `finish_exit` path checks the genuine confirmed payout note, exact
whole atoms and retained carry, held-reserve debit, tree append, claim nullifier,
spent-candidate refusal and idempotent owner confirmation. Conservation separates
normal rewards and fees from the owner payout; elapsed days create no extra issuance.

At R only, the existing Stage seam closes and reopens the same fresh writer,
identity, database, guard and signing journal, retries the exact original input,
and activates once. Post-commit exact retry remains committed and does not repeat
evidence or payout. This is writer/reopen integration, not power-cut qualification.

A new copy of public genesis/blocks/commits/rosters independently reconstructs R's
application/state/root, evidence and accounting. Signed R+1 authenticates R's
application result. A separately bound copy missing the H3 reference block refuses
the real replay; caller-created verdict DATA cannot create clearance or payout
authority. No private owner/writer store is copied or restored.

## Executed accounting and scope

**PASS at genuine offline financial/evidence integration scope**, composed from
the completed genuine financial prefix and corrected public verification tail.
No full-test PASS is retroactively assigned to either failed invocation below.

The genuine net claim is **43,357,656,902 quanta**:
`10,585,365 atoms × 4096 + 1,862 carry`. The confirmed payout note contains exactly
10,585,365 native atoms. Source held reserve changes from 43,357,656,902 to 1,862
quanta, a debit of 43,357,655,040. The ordinary tree grows from 2 to 3 leaves;
claim nullifier consumption and exact confirmation prevent duplicates. No onward
spend is needed for this note-opening/inclusion result.

At R, original bonded stock 1,679,360,000,000 plus 44,000,000 actually issued
reward atoms × 4096 equals 1,859,584,000,000 quanta. Closing pool/held/reserve stock
1,816,226,344,960 plus paid owner cash 43,357,655,040 equals the same total.
Treasury and fees are zero. R itself issues 4,000,000 atoms; the mature timestamp
jump also issues only 4,000,000. The original H12 check accounts for 48,000,000
reward atoms across twelve blocks. A raw stock delta is not used as payout evidence.

Immutable Exit result:
`85f6df48711926e184646d04f13e4218676ffcc2ce025e7ca20390788875b937`;
original request lineage:
`c947d636cb195b83ea7ab9bcd93a857b72a0076a81e76c6fd5b34224defc2e11`.
Independent R state hash:
`83b32581089dc333f53d821ba1d9dd4f5baa8c9a2ea4d3d1395993d6ed1a4676`.
The copied replay compares exact staking bytes, state/root/tree, applied/spent maps,
issuance and fees. R+1 is genuinely signed and checked by `verify_follow_on_until`.
The damaged copy fails with `Observed { source: Native(Incomplete), ... }` before
forming evidence/clearance authority.

The fresh journey performed five owner action proofs (Adopt, RequestExit,
RealizeExit, Settle, Redeem), twelve signed native blocks/48 precommits and two
additional evidence signatures. Genuine initialization also used the unchanged
two genesis owner-instruction proofs and nine registration/PoP/finalizer signatures.
The four-operator fixture includes an unused liquid-owner allocation; only the
selected delegator made owner actions. Each included action used four Reserve and
four Publish votes. Existing financial-handover signing remains separate from
these native/owner/receipt counts; it was not replaced or bypassed.

The initial full test remains **FAIL** (50.64s runtime after 2m52s build): all R
money/evidence/retry/confirmation and H12 issuance/conservation assertions completed,
then the final collector assumed empty native evidence was an array. Native JSON
encodes nil evidence as null. The collector now accepts only null-as-empty or an
array, and shares one public verification tail with an observation continuation
of this exact new history. The completed financial actions were not repeated.

The first public-tail invocation remains **FAIL** (39.22s): its positive independent
R/R+1 comparisons succeeded, but removing an optional validator export still
verified because signed updates reconstruct the roster. The refusal now removes
the required H3 canonical reference block from a separately bound copy. No verifier
or protocol rule was changed to force refusal.

The corrected affected public-tail selector **PASS 1/1** (40.26s after 45.01s build),
with zero new owner proofs, signatures, writers or owner-store opens. Its fresh pages
and copied history complete the missing independent/refusal checks. Initial failed
source/executable/input hashes and logs are retained privately. The original
financial prefix is reused accurately; the full fresh test was not repeated after
collector-only edits.

## Source and selected check

The integration is in
[`dpos_s07_p10_tests.rs`](../crates/cec-wallet/src/dpos_s07_p10_tests.rs), with a small
Redeem callback in the existing S07 helper and retained-proof selection in the
existing signed driver. The Go seam is test-only in
[`s07_evidence_test.go`](../tools/engine-observer/s07_evidence_test.go).
Unused DuplicateVote/LightClientAttack signature construction was removed; the
existing default fixture cases retain their included evidence and economic rules.
There is no second exit implementation, synthetic cleared certificate, new database
or production verifier branch.

The maintained helper builder records the actual selected sources/engine/toolchain
and fresh test fixture. Root is the sole build owner; Rust uses
`CARGO_BUILD_JOBS=16` and Cargo `-j 16` with the compatible DPoS target, canonical
clang18, `RAYON_NUM_THREADS=4` and `GOMAXPROCS=2`. With the matching helper/fixture
paths selected in `CEC_S07_OBSERVER` / `CEC_S07_FIXTURE_BIN`:

```sh
CARGO_BUILD_JOBS=16 cargo test -j 16 --release --locked --offline -p cec-wallet \
  --features pndr-local-network-candidate,local-fault-tests --lib \
  wallet_store::dpos_mixed_tests::exit_tests::s07::p10::genuine_first_late_evidence_and_mature_redeem \
  -- --exact --ignored --nocapture --test-threads=1
```

For the completed collector-only continuation, set `CEC_S07_P10_OBSERVE_SOURCE`
to the exact fresh P10 root and select the same prefix ending
`::retained_p10_public_completion` instead. It needs `CEC_S07_OBSERVER`, not a live
fixture signer. The selected source must be this slice's `joined-*` directory;
the continuation opens public inputs only and creates fresh observation pages.

Selected baseline source `18a253ad22aba01d80e7c65b4ea07da6bb91fc55`, S07 profile
`f5570084872b5ef4f400ff6c7c31aa3c9f2a15c8b7b806eeebd89b939575226a`, engine
`94d77f9f51a72e2b7d832798859f6222f08028f8`; Rust 1.98.1 / pinned Go 1.27.1.
The production observer source/bytes are unchanged. The source S07 lock is
refreshed for the actual changed test fixture source; historical outputs remain.

| Actual artifact | SHA256 |
| --- | --- |
| Pinned observer | `d12e2d255a4c3a799a4298bba0d7ef27e68a43d1e99b047b8235a4d7487c2825` |
| Fresh S07 test fixture | `6b95104da30ac72cd5ac901e0197497315f5715e28c2e01162b9c520a49c5dde` |
| Initial financial-prefix test executable | `55110506511ac6097687cd88f430dc9321170594c74b5615fab1348012ac838c` |
| Corrected public-completion test executable | `22160fae873bd9d16496b3b7f32d776394a198d7c125ef0cc620174f59dce310` |
| Unchanged Cargo.lock | `7bd79841339c7f433dfe4044b681e19573923f73daa88bdb14fec31228b2668e` |

The helper builder's selected `TestS07GenuineProofsRefusalsAndTime` passed its
eight malicious-field subcases; the first helper compile failed on a missing
local error variable in the extracted test helper and was fixed before journey
execution. These failed commands are retained. Ordinary Cargo outputs are mutable
test binaries, not frozen qualification artifacts; hashes were captured before
each replacement. No dependency, economic bound or native age parameter changed.

The specialized S07 five-block epoch and scripted-second history are preserved;
no native chain is launched and no S06 runtime allowance is borrowed. Existing
six-day -1ns/exact/+1ns, dual native-age and historical successful-penalty evidence
remain reused at their original scopes. A synthetic retained gross certificate
is still DATA, not a newly timely proof at ordinary seven-day maturity.

## Remaining boundary

P8/P9 current-client admission still requires the independently authenticated pin,
genuine replay and five-day clock checks. This historical replay creates no current
wallet session or saved trust permit. Operational pins, clock/rollback protection,
wallet integration and broader AT-41 remain OPEN-10. L01 remains observation-only,
historical Z1/Z2 remain UNRESOLVED and whole S07 is not PASS. No old-store restart,
migration, native/provider campaign, real funds, Treasury payout, public/default
activation, dependency/cap change, main merge or P11/S08 is included.
