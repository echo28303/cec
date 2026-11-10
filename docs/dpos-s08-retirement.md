# S08-P1 authenticated routine retirement

This is the closed offline construction selected by the owner's S08-P1 execution
instruction from the [P13 work order](dpos-s08-entry.md). Implementation and the
selected genuine offline retirement/handover verification are **PASS**. This does
not declare whole S08 or S07 PASS. The [scoped result][result] records exact
artifacts, commands, failures, reuse and publication identities.

`cec-nam::dpos::admin::Retire` is a fixed-size current-only Ed25519 request. Its
distinct domain binds the network, complete NAM genesis artifact, exact network
configuration, proof profile, immutable staking configuration/semantic binding,
stable pool, original consensus key, client request identity, Retire action and
sequence one. Only the immutable registration's original operator key can
produce `CheckedRetire`. Consensus possession, financial-owner knowledge and
asset issuer rotation provide no administration authority.

The common checkpoint evaluator recognizes this bounded control envelope only
for `cec-network-dpos-s08-retirement-core-v1`, and applies it only during the
authenticated native operation phase. Existing transaction/byte/work ceilings
and the resource mapper remain active; the administration signature and retained
receipt inspection are charged. No public service or ordinary-wallet admission
is added. Acceptance prepays the receipt and entry-order additions within the
unchanged 16 MiB staking ceiling and the existing writer journal reservation.

The instance retains one receipt, with the exact signed request, accepted R and
canonical operation position, emitted H and actually observed E. Exact bytes
retry before fresh-admission gates without changing any receipt fact; a different
request at the used sequence conflicts. Another pool cannot consume a second
retirement slot. Admission requires the currently active original four and a
four-member aggregate known projection, including emitted schedules, pending
entry/exit/move requests and security exclusions.

Acceptance permanently closes new entry/delegation into that pool. Retained
entry reconstruction uses original acceptance height and operation position,
so an entry earlier in the same block survives. A later entry refuses under the
existing whole-block atomic failure rule. Previously accepted entry and move
obligations retain their original economics and clocks. The genesis registration,
self-bond, owner shares, rewards, commission, debts, exits, reservations, spent
facts and uncertain financial intents are retained. Retirement creates no
penalty, Treasury credit or forced liquidation.

The first routine snapshot including R emits the canonical E=H+2 vector with
the existing effects. Already promised H+1 authority is preserved. Old effective
rewards continue through E-1; the retired member has no E allocation. H01 may
retain a pending accepted receipt; absent emission or E history cannot supply
an invented completion fact. Later genuine security exclusion remains binding,
including a combined reduction to two. The permanent identity/key history and
lifetime security limits remain independent of voluntary retirement.

Financial readiness is separate from acceptance and actual E removal. The
unchanged original-key handover requires all four old reports, including the
retiring signer, and all three surviving target ACKs. Native progress, an admin
receipt, a timeout or a missing response cannot release locks. Original candidate
bytes, restrictions and signatures continue only through the existing guarded
handover protocol. Two-member financial signing remains closed.

The semantic profile is
`0f87207ec325ca4551d2c959aa888e4374e1671ebe331e39f2d78966560a684c`.
The finite `pr01_h_profile` predicate explicitly selects both the historical S07
profile and this retirement profile for five-block epochs, funded entry, M01,
PR01-H, genuine evidence, original-key subset observation and financial handover.
The staking format is `CECSTK\x13\x00`; old/crossed formats refuse without
migration. The separate matched helper lock is
[`artifacts/abci-observer-s08-retirement-lock.json`](../artifacts/abci-observer-s08-retirement-lock.json).
Historical S07/default/S06/swaps helper locks remain at their original identities.

The selected fixture reuses S07's deliberately scripted one-second offline
component timestamps and five-block epochs. It runs no live chain. A future new
compatible isolated local chain still requires authenticated 12-second blocks
and five-block epochs under the [test-efficiency runbook](test-efficiency.md).

Simplification: one finite capability predicate replaces repeated exact-profile
comparisons. One bounded receipt reuses the common evaluator, staking codec,
scheduler and Stage/Activate writer. No generic operator log, new circuit,
recovery service, key replacement or financial quorum implementation is added.

The genuine journey used R=H=5, E=7 and independently reconstructed F=11 from
copied public history, with a signed F+1=12 kept separate. It included a funded
same-block entry before retirement, all four old reports, three target ACKs,
missing-participation refusals, exact carried-candidate/signature continuation
under three, and later genuine security exclusion to two without an owner
operation under two. Five focused authorization/reducer/format tests supplement
that path; reducer-native observations are DATA, not native service execution.

The first attempt passed durable Stage/reopen/exact preparation but failed
activation because the writer indexed the control as a financial receipt. The
corrected dispatcher checks the canonical request against the committed receipt
and context, retains it in the existing checkpoint/staking records, and creates
no financial receipt index. A stopped reconciliation committed the **original**
new writer's exact Stage with zero new signatures/proofs and preserved its
reservations. The corrected journey reused that case and added no second Stage
interruption. This is combined evidence, not a single uninterrupted passing run
or physical power-cut qualification; the failed attempt remains retained.

The maintained result is support `reports/CEC-DPoS/S08-retirement/SUMMARY.md`.
OPEN-10 stays open, L01 observation-only and historical Z1/Z2 UNRESOLVED. Public
activation, native/provider qualification, old-store restart, key rotation,
compromise recovery, Treasury payout, S08-P2 and S09 are outside this slice.

[result]: https://github.com/echo28303/cec-support/blob/codex/dpos/reports/CEC-DPoS/S08-retirement/SUMMARY.md
