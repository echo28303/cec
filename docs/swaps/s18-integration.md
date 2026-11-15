# S18 joined architecture integration

S18-P1 joins the completed swaps lane with reviewed main and adds selected
finalized native Claim/Refund payout receipts through the existing disclosure
and sole-owner export APIs. Its evidence scope is a fresh signed-offline monetary
component, encrypted storage and local Unix IPC/compiled CLI. The later actual
BTC/CEC handover/recovery exercise requires its own execution selection.

The selected component passed: CEC Claim100, NAM Refund100, actual onward
Claim spend98 plus fee2, six monetary effects and24 CEC fees at cut F6/signed R7.
Both payout origins passed encrypted reopen, actual Unix IPC/private export and
the normal standalone verifier; the Refund also used the compiled wallet CLI.
The synthetic session host and historical retained-workflow setup are component
scaffolding; native proofs, certificates, signed history and receipt verification
are genuine. Execution took98.11s, including29.07s native fixture construction,
32.53s owner setup and36.45s IPC/independent verification. These phase times are
not pure proving or live-liveness measurements. Detailed checks, earlier failed
fixtures, artifact origins and publication are recorded in the single
[S18-P1 report](https://github.com/echo28303/cec-support/blob/codex/swaps-s01/reports/CEC-SWAPS/S18-P1/SUMMARY.md).

## Joined baseline and scope

Both retained `codex/swaps-s01` worktrees already contained the named joins when
P1 started. Source start `5fa40eb9a0431cfa4d7a875cd1579108a43b294f` contains
join `814a89a8b5309bcabdd0a2a02a35f00bda13deaa`, with parents reviewed main
`793b358c78d83c008b37f0ec357750f24bf131e0` and completed S09
`d545727b70d11711ebeeca49a74880f306a6c8ae`. Support start
`04da9045d98c23f7836dce18545ef646731509f5` contains join
`926b12407ddce9f14926631e2e183551220eba5a`, with parents reviewed main
`b1a560db63dde772fc7b25b6890042b53a9c8bd9` and S09
`cb1018e9b29b27ecb2da7a14c7207832b5b29aa8`. Viewing is already in that history.
No duplicate merge was needed; canonical main was left at its starting revision.

These newer compatible starts also inherited B10. P1 adds no B10 merge or finite
Swap admission. B10 preserves `HistoricalNam2` for this Swap path and restricts
finite first admission to its separately selected NAM3 profiles. It supplies no
bounded crosschain liveness evidence. A normal-build defect in the inherited
B10 factory feature guards was corrected: factories without the required local
capability refuse before helper execution; authorized builds keep their prior
checks. The standalone disclosure package now declares the private-decoder
dependency actually used by its Linux account observer.

New roles use the current root/private/mailbox locks and their actual compiler
features; the changed root lock/proof source replaces S09's artifact identity
only for these fresh components. The pinned fixed-four native observer retains
its original build/source origin. The support report records exact artifacts,
timings and reused versus newly executed evidence. Historical binaries, reports,
private histories and permits retain their original bindings.

## Selected receipt boundary

[`receipt_origin`](../../crates/cec-disclosure/src/lib.rs) owns the canonical
decision: ordinary Transfer, or native Swap Claim/Refund payout0. It uses the
maintained Candidate and Swap Statement decoders. Fund/change/protected C,
other Swap indexes, malformed/unknown encodings and other monetary kinds refuse.
`CECVSP01` remains 274 bytes; the exact transaction ID binds the complete candidate
and the selected ordinary opening. Pure candidate association establishes only
matching bytes and output, even if opaque proof bytes are invalid.

Authenticated receipts use the production monetary-checked `VerifiedReplay`,
independently loaded initialization/helper trust, full NAM/native contexts,
actual block/transaction/output position and membership, and signed R = F + 1.
The returned origin is descriptive DATA and is derived again on verification.
No exporter verdict, raw Ledger or decoded block can create replay authority.
The normal standalone verifier can explicitly select the existing closed
`--swaps-freshness-component` reader with independent public pins. That exact
schema always disables network admission and carries no effect grant; ordinary
startup still refuses staking history without its required authority.

The owner resolves an outgoing receipt from the retained Claim/Refund workflow
and audited original outbox, or an incoming receipt from the exact authenticated
import. Both Swap preview and export require a signed successor. The shared
resolver retains current selected-head leases, account/context/floor/guard checks,
full monetary verification, output location, owner/nullifier associations and
generation rechecks. Export reselects and checks explicit consent over the exact
record and source; preview contains no rho. The existing client writes a new
owned mode-0600 file with no-follow/no-clobber and file/directory durability.

Only the selected ordinary asset, amount, owner and rho are disclosed. The read
creates no financial command, reservation, signature, proof dispatch or exposure.
It grants no spending/refund/Continue authority. A spent payout remains a valid
historical receipt. It establishes no present availability, complete balance,
sender identity, external settlement or whole-trade recovery. Private escrow
openings, participant packages, Terms, preimages, keys and unrelated outputs stay
outside the record. Public Claim preimages and external-chain linkage remain public.

Control/nullifier proofs, later spent proofs, fixed snapshots/grants and reusable
account views explicitly retain their Transfer-only boundary. The owner refuses
these new origins before control/snapshot proof work, and independent consumers
enforce the same origin restriction. See the
[disclosure contract](../disclosure/CONTRACT.md) and
[owner API](../../crates/cec-wallet/PNDR-OWNER-API.md#selected-payment-disclosure).

Simplification: one canonical origin predicate, the existing record/verifier,
one shared guarded owner resolver and the existing private-file writer replace
any need for an escrow disclosure grammar, second financial engine or new
campaign controller.

## Original S18 outcome map

| Original criterion | Current boundary and remaining evidence |
| --- | --- |
| A01: a real selected swap crosses authority handover with original obligations/accounting intact | OPEN. P1 preserves ancestry and owner interfaces; a real outstanding original BTC/CEC obligation must cross financial authority in the later selected journey. |
| A02: demonstrated timing/financial liveness and actually available protective recovery | OPEN. Signed-offline timestamps and continued native blocks cannot establish financial signing availability or an available recovery authority. |
| A03: selected authorized disclosure without spending authority, early secrets or false balance claims | PASS at P1's narrow signed-offline receipt/component scope. It must compose with the later actual payment/recovery journey. |
| A04: representative composed route/recovery exercise and changed-interface refusals with honest artifact origins | OPEN for the composed route. P1 supplies the affected receipt/interface checks and scoped build provenance. |

S09 remains `COMPLETE_AT_SELECTED_LOCAL_CLI_IPC_SCOPE`. S10–S17 remain
`SKIPPED_BY_OWNER`, never passed. S08 slot26 and S09-P2 attempt5 remain unused.
P1 opens none of their private state or services. Whole S18, portable recovery,
live consensus qualification, public readiness, S19 and activation remain outside
this execution.

## Next smallest composed case and required authority

The later packet should select one actual local BTC/CEC swap with a real
outstanding original Swap obligation across a genuine financial authority
handover, final native/external accounting, ordinary payout onward spend and
the selected receipt. It must demonstrate the chosen protected recovery path
with operators and retained factors actually available.

The owning APIs are `DurableWriter::seal_financial`, `install_financial`,
`release_financial` and original continuation in
[`financial_handover.rs`](../../crates/cec-store/src/financial_handover.rs).
They derive the old/target transition from the committed native checkpoint.
[`handover.rs`](../../crates/cec-core/src/handover.rs) requires every active old
signer's ordered report for one exact transition, then every active target
signer's installation ACK for the same manifest. Installation imports exact
dependencies and the old signer's own retained report before ACK. Release
requires the complete installed manifest. Current authority and exact candidate
checks precede original continuation. A lost reply queries the same retained
request; it cannot create replacement exposure or release uncertain inputs.

Prospective evidence must bind old/new authority, complete private signing
history, all-old/all-target availability, service retention/height/handover
capacity, original signed native/BTC deadlines, and startup, audit, proof,
protection, release, recovery tail and cleanup costs. Measure real phase costs
and overlaps separately from pure proving. Prior overall goal time is not a
phase forecast. A new live fixture must first establish one committed block,
one authenticated epoch and two epochs, reusing the same services thereafter.

Cooperative availability of every required operator may be an explicit local
test assumption. Missing signers, reports or signing history cannot be replaced
by timeout, reduced quorum, fake readiness or public replay. Without an actually
available authenticated protective path, A02 stays open/blocked. Complete native
and external histories/factors are required; seed/keys alone do not establish
recovery. Select that execution separately and stop after P1 publication here.
