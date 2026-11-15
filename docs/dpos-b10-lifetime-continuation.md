# B10-P7 finite lifetime and authenticated continuation

2026-11-15 UTC — **P7 PARTIAL. The selected authenticated boundary and exact
original completion pass; whole-lifetime completion and a total retained-disk
bound remain unestablished.** Full B10 remains incomplete: one backend plus four
testnet outcomes remain.

P7 is a prospective inactive context. It does not extend the used P6 profile,
reconstruct a signer from public history, or authorize public admission. The
[B10 completion requirement](dpos-completion-audit.md#b10) remains open, including
its terminal completion route and complete retained-disk bound. D04, final public
D05 and D07 remain OPEN; B09 remains observation-only Choice 1.

## Selected construction before effects

The canonical selection is
[`pndr_dpos_b10_p7_binding`](../crates/cec-core/src/pndr_dpos_b10_p7_binding.rs).
Its semantic identity is
`f28443cddd339f8673c2f2c3ecd97e93cc230e504bb9537a2f9b38685637b430`;
it excludes operational roots and actors. The exact independent
local permit selects only source `.local/dpos-b10-p7/lifetime-01`; no P1–P6 custody
is an input. Descriptor/configuration, proof/genesis/resource and native-genesis
identities remain independently checked. Ordinary monetary semantics and candidate
context are constant across both windows.

| Coordinate / allocation | Selected value and owner |
| --- | --- |
| Cadence | Authenticated 12,000 ms / five-block epochs; signed-offline history is component evidence, not live cadence. |
| Windows | H1–16 and H17–32; one supported boundary, aggregate native/signing terminal H32. An ordinary F/F+1 authenticated final cut must be at most F31 with H32; no H33 authority is supplied. |
| State cut | F14, retaining its exact application state and native block identity. |
| Transition | One 304-byte `CECLIF01` body (308 framed bytes) in H15, binding original context, NAM/native genesis, F14 state/block, immutable schedule and H15 current/next native input. No self-hash. |
| Anchor | Signed H16 authenticates the selected H15 post-state. H16 fits predecessor authority; H17 does not manufacture its own permission. |
| Selection / floor | Ordinary native Stage is preparation only. Guarded Activate commits H15 selection; actual writer floor and native signing maximum remain distinct. Sequential progress must authenticate H16 before H17. |
| Fresh work | Predecessor head <12; selected successor head ≥17 and <28. Fresh admission checks the permanent union of verified originals (including imports) at each writer, ceiling2; crossing cannot renew it. This is not global absence knowledge. |
| Permission / facts | Eight permanent permission rows; sixteen local writer facts, 512 global dependencies, eight conditional slots and eight financial handovers under existing B03 owners. Twelve fixture originals is a test bound, not an additional production guard. |
| Per checkpoint | Existing 67,000-byte candidate, 131,072-byte frame, 1,048,576-byte checkpoint, 64 entries, all-one weights, 1 MiB public bytes / 2,000,000 work. |
| Reserved journal | Existing 16 GiB per selected writer. Whole aggregate H32 work is reserved from initialization, independently of active-window eligibility. |

The entry is public DATA until the common evaluator verifies the exact preceding
state and authenticated native input. Selected bytes persist in canonical staking
state (codec `CECSTK 1d 00`) and normal checkpoint events. Normal native replay
executes the same reducer. The native fixture's separate private-custody guard
checks signed H15/H16 and original request/response decisions before successor
signing; it is not a second CEC financial evaluator.

No new administrator, selection signature, quorum, fee rule, numerical public
setting, alternate financial engine, snapshot recovery root or dynamic upgrade
framework is added. The existing Stage/Activate lock, journal and guarded reopen
replace a separate continuation selector. Historical profile meanings remain
exact; shared dispatch predicates name P6/P7 explicitly.

## Whole supported-state inventory and pricing

The following are conservative logical/encoded bounds, not measurements of disk
peak size. They cover every enabled P6 family. They are deliberately separate
from the two-original demonstration and from unestablished physical-disk claims.
All additions/multiplications use checked arithmetic at their owning encoders.

| Retained class / families | Bound and production owner |
| --- | --- |
| Native blocks, powers, schedules, tombstones, keys, admin sequences | Aggregate H32; current/future/historical power vectors remain absolute. Live registry ≤128 pools /64 controls, separate stable financial slots ≤32. No window restamping, key reuse or sequence reset. Staking scheduler/live/codec own these bounds. |
| Permissions and block references | Eight rows, `4+40P` encoded bytes (324 at P=8), immutable original H and authenticating retained native blocks. Admission is not a promise of financial settlement. |
| Common notes/nullifiers/receipts; Transfer and every monetary family | Public ceiling K=32×64=2,048 accepted entries gives at most 7K=14,336 new note leaves, 3K=6,144 nullifiers and K applied receipts, plus actual genesis leaves. This deliberately overprices entries that append no note. Merkle depth32 alone is not the resource budget. Checkpoint bytes ≤32 MiB before separate framing/native evidence. |
| Claims, carry, exposure, liability and unrequested rights | Shared claim/capture domain4096, at most two histories per claim; occupancy `2R+D≤C`. Native monetary capacity prices actual records plus promised owner/commission/parented branches, assessments, carries, held outflows, Treasury and lag/capture metadata under the same16 MiB staking ceiling. The initial96 native claim completion slots do not cover the separate45 vesting deliveries. |
| Supply and issuer Register/Mint/Burn/Rotate | ≤4096 token rows, registry encoding ≤`256+4096×200` bytes. Issued/burned/outstanding and issuer/admin nonces remain checked scalars; H/K/fact limits bound operations. A 64-bit nonce namespace is not a realistic storage allowance. Native subsidy remains separate from fees. |
| Vesting | Exactly45 retained original source identities/consumed bits and remaining delivery rights. Immutable genesis schedule and backing remain; no forced redemption or expiry. Each possible delivery must be priced separately from claim slots. |
| Financial originals, partial/complete votes, RC/PC/conditional certificates | Existing facts/dependencies and eight retained conditional slots include uncertain competing branches. Largest32-slot certificate is2,133 bytes; full original dependency73,527; future owner dependency22,911. Local/global dependency ceilings512 KiB/16 MiB. Settlement and exact retry reclaim neither signing history nor lifetime allocation. |
| Escrow Funding/Claim/Refund | Existing exact C/N promise prepays one resolution; a competing original stays fresh work. Reserve full67,000-byte resolution dependency and seven notes, not only the smaller owner-claim allowance. Current proof, backing, beneficiary, disclosure and time checks remain. |
| Pending handovers and completion credit | All-old/all-target reports, manifests, completions, acknowledgements, refusals/retries and final F/F+1/F+2 are priced by `financial_headroom`. Aggregate remaining blocks multiply maximum staking+registry+four native-input encodings+64 KiB; transition/phase work, eight checkpoints and halt reserve are additional. Selection consumes existing credit and adds none. |
| Journal and batches | Production checked batch maximum64 MiB /one million items; projected journal length plus remaining completion credit must fit16 GiB. Repeated exact success is idempotent; failed/uncertain records remain. This is the private journal bound only. |
| WAL/index/page/snapshot and owner originals | RocksDB WAL/SST/compaction, PageStore temporary+canonical publication peaks, public snapshots, private outbox/UNKNOWN/approval/proof originals and operational failure records are separate retained storage. Existing PageStore publication budgets are opt-in; a descriptor does not install a total physical disk cap. Complete lifetime backpressure for all these stores is **unestablished**, so a total retained-disk bound is not claimed. Owner claim plans separately cap32; retained originals are never deleted to make room. |

The staking codec's checked base bound is
`1024+308N+4096(3×32+720+130+32+10)+H(136+92M)+(4+72M)`
`+2(8+8+4+72M+4)+(floor(H/E)+2)(12+72M)`, where N is the
retained pool population and M the supported authority width. The maintained
codec separately adds bounded live/control rows, permanent permissions, the
337-byte selected-continuation reserve, owner facts and the monetary book's
prospective completion branches. These are checked before encoding, within the
16 MiB ceiling; the base formula alone is not a complete state bound. Real
encoder/guard tests cover overflow, one-boundary progress and aggregate refusal
without allocating millions of records. Journal credit uses aggregate H32 from
initialization even while native window entry stops at H16.

The selected demonstration prices two full original dependencies plus12 local/48
global future owner branches: 421,986 local and1,246,782 global bytes. It uses one
original finite Transfer and one genuine Adopt, leaving an occupied live claim,
consumed entitlement and unchanged nonzero genesis vesting rights. Locked
Treasury remains zero in this selected case. A
separately approved/proved NoExpiration original is retained when fresh work is
refused. Its local refusal neither cancels it globally nor releases its locks.

## Owning gates and continuity

The decisive new-work check is the serialized writer's prospective capacity check,
before durable intent or signature. Permission admission separately checks its
native window and permanent row allowance. NoExpiration skips only the signed
deadline. Exact retained originals and prepaid typed continuations retain current
proof/input/authority/trust, exclusive custody, dependency, note and journal checks.
The native-financial shortcut in the older component horizon helper does not prove
terminal lifetime completion; P7 does not claim otherwise.

Complete private journals are authenticated by each normal guarded reopen. Stage
and selection cannot clear H01/Integrity/authority-loss stops or incomplete financial
handover. The same candidate/proof, approvals/outbox, original H/D, reservations,
partial votes, certificates, rights and economic origins remain. Public state and
metadata inventories are not secret recovery material. An interruption after the
actual DB batch and before Guard commit reconciles through the original guarded
journal; no pending record is manually removed. Fault injection is compiled only
under the explicit test feature, and is absent from normal builds.

## Finite endpoint and unestablished lifetime claims

H33 is unsupported even after successful continuation. There is no second token,
cycle, new directory allocation, downgraded context or quota renewal. This finite
stop is not indefinite operation, pruning or completed payout.

It cannot solve dormant/time-dependent rights under unchanged semantics. The
existing genesis schedule (`origin=10`, `interval=172800`) puts the last tranche at
H7,776,010; even a higher finite height would not guarantee owner exercise. Claims
require actual scheduled E and genuine six/seven-day clocks. Refunds require the
previous committed native timestamp to reach their original `refund_after`.
Twelve-second test cadence cannot guarantee those events before a fixed height.
Preserving bytes at H32 supplies neither delivery nor a supported route beyond it.
No expiry, shortened clock, invented E, forced redemption or cancellation is added.

Therefore whole B10 lifetime completion and a total retained-disk bound remain
OPEN even if selected boundary execution passes. Required caller/X01/provider joins,
D07 and T01–T04 also remain; do not turn these limitations into a release waiver.

## Selected verification and remaining acceptance

| Acceptance | Result and actual evidence |
| --- | --- |
| A01 | PARTIAL: canonical schedule, checked logical/encoder/count bounds, root/context and overflow controls pass. Total physical retention/backpressure remains unestablished. |
| A02 | PASS for selected fresh-original refusal: the genuine NoExpiration third original is valid but all four writer/peer paths refuse at H12 without new duty. At H17 the window is open but the same original still refuses the exhausted permanent union of authored/imported IDs, with unchanged sequence/credit. Family-wide time-dependent completion guarantees remain open. |
| A03 | PASS selected boundary: independent F14 full replay and signed H15 join occur before selection Stage; H16 authenticates H15 state. Normal replay executes the transition. Production reducer/native producer controls refuse H17 without selection; normal observer refuses saved history missing H15. |
| A04 | PASS: real H15 Activate interruption after DB write/before Guard commit, failed-owner stop, normal same-custody reconciliation, exact retry with unchanged sequence. Changed native/context bytes and P6 downgrade refuse. |
| A05 | PASS: original Transfer permission/partial Reserve at H11/D11 crosses the boundary and ordinary all-old/all-target handover; current-authority continuation and settlement occur at H18 with unchanged original proof/approval/deadline. |
| A06 | PARTIAL: actual Adopt/consumed entitlement, one live claim, 94 remaining native completion slots and 45 trillion locked vesting atoms survive the boundary. Their terminal delivery route is not established. |
| A07 | PASS selected final cut: four writers agree/reopen at F20; signed H21 authenticates it and actual H22 authority is computed before signing. Duplicate Commit changes no sequence or money. One common nullifier/output, one fee atom, 80 million subsidy atoms only in issuance, and 327,680,004,096 funded staking units reconcile. Adopt creates a claim; it is not a redemption payout. |
| A08 | PASS selected normal-consumer/review scope: normal production dependency builds exclude fault features; actual normal F20 replay, missing/crossed permit and missing-H15 history refusals execute. Exact node history selection tests and one bounded sensitive review with affected corrections pass. Local component results do not establish live services or public readiness. |

Actual canonical staking encodings at F14 / reopened H16 / F20 are
11,974 /13,630 /15,946 bytes. Their contemporaneous checked maxima are
6,603,729 /6,584,849 /6,547,089 bytes; permissions stay1 and claim commitments1.
The common tree moves12→12→13 leaves and spent nullifiers0→0→1. Each writer
retains two known originals, three completed handovers, five remaining handovers
and its original16 GiB journal allocation. Final reserved completion credit is
1,519,378,786 /1,693,996,865 /1,693,996,865 /1,958,213,119 bytes. No selection
credit is added. Encoder work occurs once per changed phase; metadata inventories
are not substituted for private journal authentication or a total disk bound.

The sole primary remains `.local/dpos-b10-p7/lifetime-01`. Attempt01 stopped before
H1 on a duplicate application allowlist omission; the shared closed B10 predicate
replaces that duplication. Attempt02 reached F14 with H15 already signed, then a
collector incorrectly used a live-RPC selection for offline public replay.
Attempt03 refused before effects because its continuation derived replay authority
before selecting the live verifier. These original failures/custody are retained.
Compatible continuation authenticated the same init/private decisions/databases,
reused the exact signed H15 and original owner proofs, and completed in52.939 seconds
including cleanup. No prior block, money, genesis or proof was repeated. Every
financial invocation kept its own fixed900-second/120-second-cleanup boundary.

Focused evidence: two core selection tests, current ledger dispatch/permit test,
two production window/codec tests, selected store completion/import tests, wallet
prepricing, exact node history test and three focused Go tests pass. The genuine
selector is `dpos_b10_p7_tests::genuine_lifetime_boundary_and_original_completion`.
Actual normal F20 replay plus three refusal controls passed in59.742 seconds;
the earlier stopped normal F14 replay passed in39.688 seconds, each under its
300-second collector bound. Compiled roles/source deltas and invocation records
remain private; the support summary records publication and exact provenance.

One bounded review corrected imported-original quota accounting and prior verified
Reserve-certificate completion classification. P7 checks the permanent union of
known IDs; exact learned duties remain prepaid only if present before merging the
new request. Current proof/RC/context, signing history, input/authority/readiness,
note/dependency/journal checks remain. Successful services are stopped and custody,
unused original locks, failed attempts and immutable binaries remain retained.

Whole-family terminal rights, complete disk/operational-repeat bounds, required
caller/X01/provider joins and D07 remain OPEN. No P7 PASS or full B10 closure,
physical-fault qualification, live consensus, exceptional repair, release or
activation is established. Stop before P8 and T01–T04.
