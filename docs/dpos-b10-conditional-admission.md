# B10-P4 conditional fee admission

P4 selects independently funded manual FeeContribution admission and exact-target
continuity. It reuses the [P1 permission](dpos-b10-admission-deadline.md),
[P2 owner policy](dpos-b10-owner-admission.md) and [shared fee engine](nam-fees.md).
**B10-P4 PASS at local conditional-fee admission and exact-target continuity scope.**
Full B10 remains incomplete: **1 backend + 4 testnet outcomes remain**.

Current contribution requests explicitly choose `admission` before semantic
consent, quote, encrypted approval, plan identity and the monetary proof:
`{"policy":"no_expiration"}` or `{"policy":"through_height","height":D}`.
Missing, malformed, zero, unknown and overflowing policies refuse. Supported
historical NAM2 callers explicitly choose NoExpiration; a missing field does not
select current NAM3 or convert old custody. The NAM3 body intent binds policy in
the genuine monetary proof, independently of candidate-ID hashing.

A finite contribution needs its own native permission committed at inclusive
H <= D before the first ConditionalPublish financial intent, funding restriction
or signature. The target Reserve is independent evidence of target eligibility.
It cannot approve the contributor's policy or spend its funds. NoExpiration skips
only the new permission marker; all ordinary authority, history, readiness,
monetary, target and capacity guards remain.

The normal API queues a bounded `CECADM02` contextual marker containing the exact
contribution, public target and complete original Reserve. The common evaluator
checks both proofs, historical weighted Reserve authority, authenticated context,
exclusion link, disjoint current inputs and the native completion envelope. It
requires no conditional certificate: that certificate cannot exist before the
permission it needs. The existing candidate-ID/height permission map is the only
permission store. CheckTx, proposal, Stage, queue acceptance and old-head signing
are not permission; only ordinary authenticated Commit installs the row.

A marker spends or locks no financial input, appends no change, occupies no
conditional slot, collects no fee and creates no payment receipt. Its actual
native bytes, verification and storage still consume resources. Ordered native
validation observes preceding real effects and refuses a marker whose target has
already settled or conflicted in the same proposed checkpoint. Owner-local
approval/input locks are separate and remain under their ordinary rules.

The serialized writer checks committed permission at intent creation, replay,
original/continuation signing and emission. Installed handover dependencies carry
the same requirement. After D, a timely admitted partial duty remains valid under
the existing all-old/all-target handover and current authority. An empty local
record, old target certificate, timeout or missing response creates no new
signing authority or input-release right. Exact lookup/reopen returns the original
candidate, target, slot, proof, approval and retained certificate bytes.

FeeGroup applies its unchanged target and selected additions atomically in one
native checkpoint. The target's principal, output bytes, approvals and fee remain
unchanged. Each included contribution pays only its own exact fee from its own
proved CEC; target outputs cannot fund an addition in the same checkpoint.
Bare/orphan contributions and post-terminal collection remain forbidden, including
settled-result cache routes. Fees enter the existing once-only native fee holding
and pool distribution; they are not new issuance.

An omitted addition retires only after normal authenticated target terminality.
Its original uncharged input remains unspent; its proposed change never appears
as a refund. Immutable signing history and unrelated restrictions remain. Any
subsequent spend requires fresh explicit approval and normal current checks.
Deadline expiry and local absence never cancel a duty or release a pending slot.

The distinct local profile/permit selects only Transfer targets and
FeeContribution at `.local/dpos-b10-p4/conditional-01`, with authenticated
12,000-ms blocks, five-block epochs, four validators and actual weighted quorum,
maximum native height32, twelve originals and eight permission markers. Existing
eight conditional slots, sixteen originals per writer, dependency/journal and
handover ceilings remain. This is a signed-offline component selection; it does
not authorize live consensus, public admission or activation.

Simplification: reuse the existing owner request, NAM3 proof intent, target and
Reserve encodings, canonical permission map, conditional engine and serialized
writer. No second financial engine, reservation phase, cancellation service,
clock, receipt authority or permission database is introduced.

## 2026-11-15 UTC — genuine retained primary

The single fresh `conditional-01` established signed native H1/H5/H10 before
financial preparation. A real Transfer spends100, pays1 and produces99. Its
own permission and original Reserve were established at H11; its cutoff passing
at H12 does not cancel that Reserve. The independent owner approved three300-atom
contributor inputs: fee2/ThroughHeight14/slot0, fee3/NoExpiration/slot1, and
fee4/ThroughHeight13/slot2. The normal semantic gate, proof worker, encrypted
approval/outbox, exact lookup and reopen preserve every original. Policy mutations
refuse both consent reuse and genuine proof verification.

At H13 the real API queues the exact contextual marker and returns NotReady.
CheckTx/Stage/reopen do not grant permission. Native H14 Commit installs only the
finite permission, with no financial spend, change, slot or fee. The otherwise
valid expired contribution refuses through direct writer, peer and API/collector
before a duty or queue entry. Finite partial ConditionalPublish occurs at H14;
the same writer reopens its exact vote. NoExpiration obtains a genuine complete
conditional quorum without an own marker, but is deliberately not collected.

Actual all-old/all-target epoch handover at H15/H16 retains both obligations.
A distinct current writer joins the finite original at H17 after its cutoff.
This exposed an existing imported-duty defect: the binding/learned restrictions
were present, but this signer's local contributor history was absent. After all
current guards, the common core now materializes that exact history and active
restriction before signing, without duplicating counters or completion debt.
The signed-handover regression and the same retained native continuation pass.

An actual successful conditional-certification HTTP response is withheld with
zero response bytes. The missing result remains unknown; owner reopen retains
locks and exact outbox data;
GetFeeContribution precedes exact retry and returns the original group/certificate.
H18 atomically settles the unchanged target and finite addition, collecting3.
H19 authenticates terminality for normal owner reconciliation. The omitted and
expired originals pay zero and create no change/refund. Fresh explicit approval
then spends the NoExpiration original's uncharged300 input at H20, with299 and1
outputs and zero fee. Finite change298 and the reuse outputs are imported through
the actual retained local encrypted frames; guarded writer/owner reopen matches.

Strict normal replay through F20 and genuine signed F21 verify the same state,
including the roster promised for H22:
`34e4a56c8abe38f5d188d32b1a95458277f1b261af4b3704c0f8c09323c4c81f`.
Three inputs and four appended outputs reconcile by exact ID/position/ownership;
duplicate Commit changes no sequence. The stopped public collector separately
proves that a real target preceding its marker in one proposed block refuses
Spent with no activation. Pool assets increase327680012288 staking units, the
canonical4096-units/atom equivalent of80000000 subsidy atoms plus3 fee atoms.
Native issuance grows only by the subsidy; token supply, staking note commitments
and genesis issuance are unchanged, and fee holdings finish at zero.

## Verification, failures and limits

PASS: the connected native primary; stopped public ordered/accounting collector;
focused real policy/approval, marker grammar, profile create/restore, NAM body
intent and imported-duty regressions; normal Go P4 selection and exact-prefix
continuation; production-feature node/wallet builds; external normal CLI finite
request parsing and exact UNKNOWN retention. Missing policy refuses before
retention. The external original-only query correctly remains guarded without
actor evidence; it is not reported as successful reconciliation. The primary's
real GetFeeContribution reconciliation is a separate successful boundary.

The one bounded independent sensitive-path review and correction readbacks found
no remaining material defect. Unchanged eight-slot, ordinary-cache/orphan and
group-atomicity subcases reuse the original
[NAM-S11 evidence](https://github.com/echo28303/cec-support/blob/codex/dpos/reports/CEC-NAM/S11/SUMMARY.md),
including its genuine73.20-second T1/C1 integration; that campaign was not rerun.

Four failed financial invocations remain preserved in this same primary:
H10 optional proposal window closed; H12 fixture counted a legitimate extra owner
genesis note; H17 imported-duty local history absent; and H17 read-only audit used
a test view without native context. Each was diagnosed before exact compatible
continuation. No signed header, deadline, key, proof or completed effect was reset
or replaced. Collector-only receipt-adapter/unit assertion corrections reused
saved public evidence without another financial invocation. Compiler/CLI harness
corrections and original failure outputs are retained privately.

The final continuation took31.124s, including0.595s strict replay and1.158s cleanup;
the stopped accounting collector took14.251s internally. These are scoped phase
observations, not total development duration, pure proving time or a speedup.
Each financial invocation had an absolute900s bound including120s cleanup; each
stopped collector had300s. Pre-sign accounting priced7 originals,2 markers,2
occupied conditional slots, at most5 cuts,4 current writer facts plus unchanged12
future padding, and3 pending completion blocks. No capacity was raised.

Executing roles are immutable copies from entry source
`5fa40eb9a0431cfa4d7a875cd1579108a43b294f` plus their recorded scoped deltas.
The original normal observer is reused; the producer was rebuilt only for exact
prefix restoration, the owner/native test role for the diagnosed corrections,
and all four source-including ND1 roles for current NAM3. Production node/wallet
were built separately without fault-test features. Full role hashes, toolchains,
bindings, actual commands and publication receipts are recorded in the
[P4 support summary](https://github.com/echo28303/cec-support/blob/codex/dpos/reports/CEC-DPoS/B10/P4/SUMMARY.md)
and retained private build selections. A final commit does not relabel earlier
executables as newly compiled.

No provider was necessary before the normal owner protection/release boundary.
This case uses actual local sealed delivery frames and encrypted outbox plus
separate real node/API/peer/collector/writers. It makes no provider protection,
PNDR publication, resident graphical wallet, live cadence or power-loss claim.
All owned drivers, servers, workers, process groups and listeners are stopped;
private custody, failed evidence, immutable roles and both worktrees are retained.

D07 public cumulative/rate/concurrency/suggestion policy remains OPEN. These
individually approved synthetic manual offers do not implement that policy.
Native Swap admission, coherent inactive profile and bounded-lifetime completion
remain later B10 work; X01 GUI defaults/choice also remains. D04 and final public
D05 remain OPEN. P5, qualification, release/profile freeze, main merge, deployment
and activation are outside this task.
