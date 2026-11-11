# S07 development handoff

P13 completes documentation and source inventory only. **Whole S07 is not PASS.**
The accepted inputs are source [3d3cef0beda6c6c63e4371ffeacd07f62d7b9849][source]
and support [39c1cea80e34cd0e82effe73b3ddfa5c4a458e01][support], the exact clean
`codex/dpos` bases inspected. Results below are retained evidence, not P13 test
executions. The [native overview](dpos-native-exit.md) supplies the maintained
integration contract; the [S08 entry](dpos-s08-entry.md) selects one next work order.

## Approved current contract

[PR01-H](dpos-s07-p6-pr01.md#approved-amendment-pr01-h), approved as all ten deltas
at source `e0861cda212fc36db06fe9486770feb25a6442e0`, is implemented in the fresh
matched S07 DEVELOPMENT format. Actual source bindings are:

| Binding | Source owner / current value |
| --- | --- |
| Claim metadata / statement | [claim.rs](../crates/cec-nam/src/dpos/claim.rs): DPCM v7 / DPCS v9 |
| Staking / monetary state | [codec.rs](../crates/cec-ledger/src/staking/codec.rs): S07 CECSTK v17, other CORE v18; [monetary.rs](../crates/cec-ledger/src/staking/monetary.rs): CECMON05 |
| Local economic profile | [evidence.rs::s07_profile](../crates/cec-ledger/src/staking/evidence.rs): `S07-PR01-H/development/v1`, `f5570084872b5ef4f400ff6c7c31aa3c9f2a15c8b7b806eeebd89b939575226a` |
| Claim profile | `056d832a2a970214b542fc53d6db7014692315ce5e5f77501a56273a8b2cf552`; matched [P6 implementation](dpos-s07-p6-pr01.md#pr01-h-implementation-continuation), not an old proof-reader fallback |
| Native verifier | Pinned CometBFT v0.38.26 `94d77f9f51a72e2b7d832798859f6222f08028f8`; selected [S07 helper lock](../artifacts/abci-observer-s07-evidence-lock.json), [genesis loader](../crates/cec-abci/src/genesis.rs) and [observer](../crates/cec-abci/src/observer.rs) |

Old/mismatched bytes refuse. No migration, retained-store restart, public/default
or ordinary wallet admission follows. P13 does not rebuild or repin artifacts.
The [P12 artifact table][p12] remains the actual source/binary provenance, including
observer SHA256 `5d134357ec9e130bc0d3d619d3bd453b35174e9c8a1862996723752a029f5588`.
Five-block/scripted one-second S07 component fixtures remain specialized; this
handoff does not substitute S06 timing or borrow its runtime allowances.

At snapshot H, after actual rewards/commission/debt, [pr01::candidate](../crates/cec-ledger/src/staking/pr01.rs)
settles or refuses the canonical move batch before emitting E=H+2 power. Admission
rechecks the final book's operator minima and same-pool Bonded lag beneficiaries;
future E capital cannot repair H admission. H01 at H discards candidate moves
atomically. Later H01 preserves already-settled ownership and unresolved E locks.

Source owns H rewards; moved principal then belongs to destination and participates
in its ordinary H+1 rewards. [economic_snapshot](../crates/cec-ledger/src/staking/monetary_state.rs)
adds fixed extracted X once to the source H+1 assessment basis and descendant
scope. The bridge is historical metadata, not cash, debt duplication or reward
weight. Its one-height attribution contribution ends, while authenticated history
and obligations remain available for the normal timely-evidence/collection window.
Destination H+1 uses actual current cash, which can differ from fixed X or quoted C.
Both distinct validators' applicable first events can collect from the same moved
origin in canonical order, bounded by real collateral. Debt is not Treasury cash.

Stable lot keys determine physical origins independently of immutable economic
bodies. [MoveResult / move_activation](../crates/cec-ledger/src/staking/redelegation.rs)
and authenticated `blocks[E]`/authority history bind original E clocks. E performs
no move division, debit, issuance or repricing. Successful realization remains
E-locked; missing E cannot invent time or release completion reservations.
Six-day clearance, seven-day maturity and anti-chaining stay E-based. Ordinary
Exit continues its own E settlement. Debts, historical exposure, lag rights,
accepted fees, owner quantities, reservations and uncertainty survive replay.

## Evidence against requirements

Original INV/AT/OPEN names below identify requirements, not a new acceptance
matrix. Later owner amendments govern conflicts with the original design.
Every linked report is immutable at the accepted support commit and preserves
its own executed source/artifact/profile pins. No original checklist is promoted
wholesale to PASS.

| Requirement / decision | Current implementation boundary | Strongest retained result / scope | Remaining limit and trigger / owner |
| --- | --- | --- | --- |
| INV-01/09/10/11/12; OPEN-04/11; M01 / 31W | Authenticated first event, historical origins, exact collection, locked Treasury; common Stage/Activate | [P6][p6] H-settlement proof journey plus DATA monetary/capacity checks; [P11][p11] source H+1 collection after E; [P12][p12] both H6 first events, genuine signed offline integration | Selected histories, not universal zero/collateral or native slashing qualification. Engineering extends only for a concrete changed risk or named activation qualification. Treasury payout needs owner authority. |
| INV-06/07/13/27; OPEN-05; PR01-H | H economics, H+1 rewards/bridge, original E power/time; actual owner authorization and retained locks | [P11][p11] original clocks/realization and Stage retry; [P12][p12] R8/R9 collection, R9 same-writer Stage/reopen/exact retry, H10 genuine RealizeMove through 4-report/3-ACK handover; saved F11 authenticated by signed H12, missing H6 refused | P12 residual=0; no claim for every residual/zero outcome or physical power cut. Future changed settlement/persistence boundary requires affected genuine check, not rerunning every journey. |
| OPEN-08/09; AT-22/23 timing concerns | Terminal timely/late dispositions, native dual-age limits and actual ExitResult lineage/maturity | [P10][p10] first inclusion after CEC cutoff with mature ordinary Redeem; accepted composite of original financial prefix and corrected public-only tail | No live censorship resistance or arbitrary halt recovery. Native defaults were 100000 blocks / 48h, separate from CEC six-day cutoff. Further work triggered by serious-slashing activation/clock qualification; owner decides any changed guarantee. |
| INV-06/24; subset authority and financial separation | S07 1–4 original active keys; S06 3–4; strict signatures/quorum/no reentry/scheduler comparison; financial 3–4 | [P12][p12] signed singleton reader coverage and signed scheduler refusal; two-event financial join stops with both survivors `ready=false`, zero owner actions under two | Singleton is reader/component scope. No one/two-member financial continuation or wider-key admission. Any extension requires a separately authorized contract; native observation alone grants none. |
| H01 / INV-02/24/27 | Terminal Stage financial fence, native journal fence, retained claims, no post-H effects | [P3 H01 continuation][p3]: native H4 on all four, **PASS_AFTER_STOPPED_AUDIT**; original writer retries/reopens and guard reopens refuse H5 | Historical CECSTK v14 / S07-H01 at native source `918875679bb5e07c720ac38c82c267d33534fce7`, not current PR01-H native qualification. Full-node post-cleanup restart not executed there; no recovery committee approved. Activation or terminal recovery needs separate authority. |
| OPEN-12; AT-24/25; L01 | Existing ParticipationWindow; canonical Commit/Nil/Absent observations | [P7][p7] real signed omission-versus-signing discriminator plus consecutive-height DATA regression | **Observation-only; L01-C not adopted. AT-24/AT-25 NOT_RUN** at required native jail/unjail scope. Omission is not accountable downtime. Owner must explicitly accept P7's weaker certificate-omission trigger before that proposed lifecycle can be implemented. |
| OPEN-10; AT-41; INV-27 | Five-day ClientTrust, still-valid renewal, independently pinned recent-header rebootstrap; guarded observation continuity | [P8][p8] signed offline trust checks; [P9][p9] actual handler/files/session destruction and normal reopen, exact stage recovery/refusals/local-time floor | **OPEN-10 open**: operational independent pin authentication, trustworthy clocks, rollback protection and admitted wallet integration remain. Older valid selected record without pending stage can be restored undetectably. Public light-wallet deployment is the original gate; source inventory is permitted now. |
| INV-23; OPEN-20; AT-27/28 | Native journal and CEC financial journal are separate protected authorities | [NH peer evidence][nh], [cold-copy][cold], [native sync][sync], [S05-P5][s05p5], [S06-P13][s06p13]: genuine native partial votes, selective stale-history refusals, bounded cold restoration, same-image restart, financial handover/recovery at their recorded profiles | Not all of AT-27/28. No whole-image antirollback, malicious remote clone fencing or electrical power-loss proof. Existing protection is reused, not declared missing from old candidate README snapshots. See [authority map](dpos-s08-entry.md#authority-and-persistence-map). |
| Historical E-move / NO_MOVE; Z1/Z2 | Pre-PR01-H speculative H projection / actual E conversion | [P4][p4] safety refutation/blocked policy; [P6 original analysis][p6] initialized DATA / failed lemmas, source `30f88514e6f9de8b43d07aa8f4b64a2e1117f7d1` | **Z1/Z2 UNRESOLVED under their original bindings**, not current-format PASS or refutation by a policy change. Preserve source/profile facts; reopen only with explicit authority for that historical question. Current selected PR01-H checks are not a general proof. |
| OPEN-21; INV-06/24/27; AT-29 | Bounded S08 offline retirement/rotation/removal/composition and scoped native routine successor entry/restart now exist | [Current S08 handoff](dpos-s08-entry.md#current-s08-capability-and-evidence-p8-2026-11-10); original P13 work order remains historical | OPEN-21 stays open: native removal admission, repeated lifecycle/recovery and broader fault/fencing/product gates remain. No whole AT-29 or S08 qualification follows. |

P12 actual totals: source R8 nominal/collected 23,626,926,080 quanta; destination
R9 23,626,927,010; each debits moved collateral 2,147,902,371. Locked Treasury
47,253,853,090, debt zero. The H6 bases differ (472,538,521,600 versus
472,538,540,218); source X=42,958,047,418 and destination moved cash=42,958,047,417.
The [P12 allocation/accounting note](dpos-s07-p12-subsets-and-exposure.md) owns the
full origin allocation, rewards and conservation. Two uniform floor(X/20)
charges would misdescribe it.

## Retained failures and deployment gates

[P10][p10] retains its whole-journey collector failure (null evidence treated as
array), then its public-only tail failure (optional validator export incorrectly
required). The final corrected public tail passes using the original completed
financial prefix; **the two invocations remain FAIL**. The early extracted-helper
compile failure is also retained. No fresh full financial rerun is implied.
[P12][p12] retains the initial singleton tip+1 export failure, ten other passing
Go groups, the correction to signed tip.NextValidatorsHash and the affected
passing singleton rerun. Reused groups are not fresh execution.
[P3][p3] preserves original BLOCKED results, the first untriggered native fixture,
and the second fixture's LCA lookup-hash collector failure beside the later exact
canonical-byte stopped audit. H01 was reached on the latter native run; neither
all-native NOT_RUN nor retroactive success of each controller is accurate.

The current owner decides rights, attribution/economic amendments, recovery roots,
financial quorum extensions and rollout. Engineering owns already-approved
construction, source binding and focused checks. D29C.2 leaves compromised
operator-authority recovery/security gates/priority/halt handling undecided.
No person, recovery root or deployment gate is invented by this handoff.

Live censorship resistance, remaining native/provider qualification, public/default
admission, operational client trust, wallet integration and production release
remain separate. Earlier native I5/S06/H01 evidence keeps its own narrower scope;
P10–P12 offline histories do not qualify it on new bytes. Treasury remains locked.
The original mainnet standard was not approved by testnet D31P. OPEN-10 is not a
prerequisite to this read-only S08 inventory; it gates public light-wallet rollout.

Simplification: one current summary and links replace conflicting entry prose;
no frozen report, failure, codec, helper, profile, runtime or test is rewritten.
P13 builds/proofs/protocol campaigns are **NOT_RUN / not required**. P13 stops at
handoff/publication; [the selected S08 contract](dpos-s08-entry.md) is not executed.

[source]: https://github.com/echo28303/cec/commit/3d3cef0beda6c6c63e4371ffeacd07f62d7b9849
[support]: https://github.com/echo28303/cec-support/commit/39c1cea80e34cd0e82effe73b3ddfa5c4a458e01
[p3]: https://github.com/echo28303/cec-support/blob/39c1cea80e34cd0e82effe73b3ddfa5c4a458e01/reports/CEC-DPoS/S07-P3/SUMMARY.md#s07-h01-completion-continuation--2026-11-08
[p4]: https://github.com/echo28303/cec-support/blob/39c1cea80e34cd0e82effe73b3ddfa5c4a458e01/reports/CEC-DPoS/S07-P4/SUMMARY.md
[p6]: https://github.com/echo28303/cec-support/blob/39c1cea80e34cd0e82effe73b3ddfa5c4a458e01/reports/CEC-DPoS/S07-P6/SUMMARY.md
[p7]: https://github.com/echo28303/cec-support/blob/39c1cea80e34cd0e82effe73b3ddfa5c4a458e01/reports/CEC-DPoS/S07-P7/SUMMARY.md
[p8]: https://github.com/echo28303/cec-support/blob/39c1cea80e34cd0e82effe73b3ddfa5c4a458e01/reports/CEC-DPoS/S07-P8/SUMMARY.md
[p9]: https://github.com/echo28303/cec-support/blob/39c1cea80e34cd0e82effe73b3ddfa5c4a458e01/reports/CEC-DPoS/S07-P9/SUMMARY.md
[p10]: https://github.com/echo28303/cec-support/blob/39c1cea80e34cd0e82effe73b3ddfa5c4a458e01/reports/CEC-DPoS/S07-P10/SUMMARY.md
[p11]: https://github.com/echo28303/cec-support/blob/39c1cea80e34cd0e82effe73b3ddfa5c4a458e01/reports/CEC-DPoS/S07-P11/SUMMARY.md
[p12]: https://github.com/echo28303/cec-support/blob/39c1cea80e34cd0e82effe73b3ddfa5c4a458e01/reports/CEC-DPoS/S07-P12/SUMMARY.md
[s05p5]: https://github.com/echo28303/cec-support/blob/39c1cea80e34cd0e82effe73b3ddfa5c4a458e01/reports/CEC-DPoS/S05-P5/SUMMARY.md
[s06p13]: https://github.com/echo28303/cec-support/blob/39c1cea80e34cd0e82effe73b3ddfa5c4a458e01/reports/CEC-DPoS/S06-P13/SUMMARY.md
[nh]: https://github.com/echo28303/cec-support/blob/39c1cea80e34cd0e82effe73b3ddfa5c4a458e01/reports/P5-native-history-peer.md
[cold]: https://github.com/echo28303/cec-support/blob/39c1cea80e34cd0e82effe73b3ddfa5c4a458e01/reports/P5-cold-backup-mode.md
[sync]: https://github.com/echo28303/cec-support/blob/39c1cea80e34cd0e82effe73b3ddfa5c4a458e01/reports/P5-native-sync-cec-success-02.md
