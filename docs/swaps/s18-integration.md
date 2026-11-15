# S18 joined architecture integration

S18-P1 joins the completed swaps lane with reviewed main and adds selected
finalized native Claim/Refund payout receipts through the existing disclosure
and sole-owner export APIs. Its evidence scope is a fresh signed-offline monetary
component, encrypted storage and local Unix IPC/compiled CLI. The separately
selected S18-P2 implementation below composes the local BTC/CEC handover/recovery
route. Its original r1 reached native H1 and then stopped on a controller timing
write failure: P2 is **BLOCKED/PARTIAL**, and whole S18 remains **OPEN**. P1
evidence does not establish P2 acceptance. The five subsequently authorized
continuations are now consumed. They established both epoch gates and local Core
setup, then stopped during protected owner enrollment at the archive worker's
`uid-map` namespace gate. Providers and swap funding remain **NOT_RUN**.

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

## S18-P2 bounded r1 outcome

Original r1 preparation **PASS**. Actual native startup **PASS** in 76.765 seconds,
with all four native validators observed at H1. The controller then failed its
second timing-record write with `FileExistsError`: the inherited `base.save`
writer correctly refuses replacement and was unsuitable for successive timing
snapshots. One epoch and two epochs were **NOT_RUN**. Core, providers, the native
Fund, DPoS actions, recovery, receipt and onward spending had not started.

All owned services stopped through the normal `Run.stop` path: cleanup **PASS**
in 0.155 seconds. The original parent lasted approximately 77 seconds, without
overrun. Original timing and controller start-failure evidence remains preserved.
The maintained correction appends private `phase-timings.jsonl` events instead of
replacing prior timing records; its two focused regression cases **PASS**.
That correction caused no service restart or new parent and does not qualify
the unfinished live stages. The single sanitized
[S18-P2 report](https://github.com/echo28303/cec-support/blob/codex/swaps-s01/reports/CEC-SWAPS/S18-P2/SUMMARY.md)
owns the actual failure, checked scope, artifact origins and cleanup record.

### Five authorized continuations

The owner's later grant, “I authorize 5 more continuations,” selected at most
five continuations of this same retained r1. Each consumed an exclusive numbered
marker and an immutable corrected-source/artifact selection. All retained the
original genesis, keys, signing histories, clock origin, work cutoff and parent
deadline; no new parent or funded journey was created. The original failure and
its cleanup were preserved, with separate continuation captures and cleanup rows.

| Continuation | Actual result |
| --- | --- |
| 1 | Stopped before native restart because the original hold-channel record correctly refused replacement. Later records use the continuation number. |
| 2 | Native restart PASS; actual H1/H5/H10 gates PASS and public history through H11 captured. The normal history server rejected a lease above its 21,600-second maximum before Core setup. |
| 3 | The normal history server rejected selected DATA files with mode 0600 before native restart. Selected owned public history is now frozen to its required 0400 mode. |
| 4 | Retained native restart and epoch gates PASS; fresh local Core setup PASS. Owner-zero initialization succeeded, but protected archive enrollment refused the missing exact S18 authority mapping. |
| 5 | An explicitly selected fixture-host successor reached the corrected protected enrollment boundary. Its fresh worker namespace then refused `uid-map`; no provider or financial operation followed. |

The source correction adds exact S18 protected archive scopes and all four
service routes. `continue-create` uses the existing authenticated pre-enrollment
binding for owner zero, retaining its initialized custody; it never initializes
that owner again. Other owners follow the ordinary creation path. Offline
retention-key preparation now precedes provider bootstrap and shares the existing
protected-custody implementation. Native/BTC engines, normal consumers, proof
identity, all three Cargo locks and the enrolled genesis remain unchanged.
The selected successor fixture host passed six focused S18 tests; the current
controller passed five tests, including exact integer continuation slots,
contiguous use markers, consumed/exhausted admission refusal and read-only joins.

The remaining namespace gate is **BLOCKED**. The current mapped UID-zero
controller and the protected worker's fresh user namespace do not compose.
Inert probes found that using a nonzero mapped UID after complete capability
drop allows the worker, but the existing same-user-namespace private-PID wrapper
then refuses startup. A source-only capability addition does not establish the
recovered wallet's zero-capability path. No capability or worker-isolation check
was relaxed, and no complete namespace correction is claimed. Resolve this
composition before any further live continuation under new owner authority.

Every continuation completed owned cleanup without errors or deadline overrun;
no owned services remain. The original signing state, Core data, partial owner
custody and all failure evidence remain retained. All five slots are spent.
Financial handover, protective recovery, receipt, onward spending and final
accounting remain **NOT_RUN** in the live journey.

## P1 joined baseline and scope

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

## S18-P2 exact local profile and custody

The sections below describe implemented contracts. Their funded handover,
recovery and receipt paths were not reached by the original r1 or its five
authorized continuations.

The selected source remains this `codex/swaps-s01` worktree; the single new
private root is
`/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS/S18-P2/r1`.
The packet `CEC-SWAPS-S18-P2-v0.1.0` authorizes the bounded local composition,
not a historical S06/S08/S09 permit, another attempt root, public admission or
real funds. S09's completed zero-CEC/bootstrap case is reused at its original
scope; P2 does not repeat that extra transfer.

[`SwapsS18Local`](../../crates/cec-core/src/pndr_s28_capacity.rs) authenticates
four original native/financial slots, 12,000-ms blocks, five-block epochs,
height 4096 and the selected finite H01 sizes. Its identity is
`d1b58f1df4d45fd4967b7395e7c0889c58e214aac68b75152603285a41a9498c`.
The descriptor is `cec-network-swaps-s18-local-v1`; its distinct exact-root
permit is `cec-swaps-s18-local-network-authorization-v1`.
[`pndr_swaps_s18_binding`](../../crates/cec-core/src/pndr_swaps_s18_binding.rs)
checks the original owner/service paths and worker pins. Alice/Bob/Carol use
`w/p/account`, `w/q/account`, `w/r/account` with their existing p/q/r service
pairs and remain outside all validator reward/signing roles. The separately
protected validator3 operator uses `w/validator3/account` and its own service
pair for the genuine DPoS action; it is not a fourth swap participant.

The source-selected genesis producer preserves 200,000,000,000,000 native atoms
of issuance, with 4,000,000,000,000 bonded and 45,000,000,000,000 locked. Ordinary swap stock is Alice 1000, Bob 30, Carol 40 + 30. Validator3's
separate ordinary fee note 1000 is carved from reserve allocation, not from
those actors or added issuance. Its existing SelfBond entitlement is adopted
and an independently approved one-atom RequestExit changes power at the real
H+2 boundary while keeping the same keys and four positive powers. Adopt and
RequestExit each pay fee 1 in that separate accounting domain. The one-atom
staking exit obligation remains guarded; later exit-completion actions are
outside this selected action set.

The node, loader, lab producer and normal standalone reader select the same
profile. New immutable guard/observer locks select S18 explicitly; historical
locks retain their prior meaning. The observer's `--cec-swaps-s18` lane verifies
current/next/last-commit power vectors and signed successor history for the
original four keys. Recognizing the descriptor for signed replay does not grant
startup or financial authority. Public/default network admission remains false;
local effect authority requires the exact new permit and compiled capability.
Swap continues to use `HistoricalNam2`; no finite `ThroughHeight` Swap admission
or deadline reinterpretation is introduced.

## Original Fund and real financial handover

The owning APIs remain `DurableWriter::selected_financial_transition`,
`seal_financial`, `install_financial`, `release_financial` and
`continue_financial` in
[`financial_handover.rs`](../../crates/cec-store/src/financial_handover.rs).
[`handover.rs`](../../crates/cec-core/src/handover.rs) requires every active old
signer's ordered report for one exact transition and every active target
signer's durable ACK for the same manifest. Installation imports authenticated
dependencies and the old signer's retained report. Release cannot be inferred
from advancing native blocks or a cached ready observation.

The exact-root
[`Reserve-before-Publish hook`](../../crates/cec-node/src/swaps_s18_hold.rs)
pauses one still-owned original Fund after its genuine Reserve certificate.
The original protected candidate/proof, inputs, fee, output order, restrictions
and Reserve are retained; no comparison Fund or second proof is generated.
The separately authorized RequestExit commits while that original is held.
The maintained control/assembler transports the native-selected transition;
callers cannot choose a roster, state hash or readiness flag.

The selected observation durably installs the same manifest at all targets,
withholds one real ACK from the release collector, requires incomplete
completion assembly to refuse, and observes at least two further native blocks
with financial emission closed. Withholding is bounded by 120 seconds and the
original parent. Delivery of that exact ACK releases the original transition.
If the target was overtaken, the maintained next cut must complete within
remaining capacity. The held original then uses the carried-candidate path
under actual current authority. Missing old reports, ACKs or signing history
remain refusals. Timeouts and missing replies reconcile the original operation;
they do not release inputs or authorize replacement exposure.

S18 reuses the numeric `Capacity::DposS06Local` H01 envelope, including at most 50
actual completions and native height 4096, through its own descriptor. It reuses
neither S06's permit nor its subset/clock identity. Publication/recovery services
retain `DposI5LocalV1`. These ceilings do not promise one handover per epoch or
require consuming 50 cuts. The controller checks remaining cuts and journal
reservation against the whole remaining tail; the normal writers independently
reserve exact candidate/dependency debt. Final cut is at most 4094, retaining
F+1 and capture margin. No counter reset, new epoch rule or capacity bypass is
part of the join.

## Monitor-free saved-material recovery and approval

[`swaps_s18_master`](../../crates/cec-wallet/src/swaps_s18_master.rs) composes
existing FullWallet-v3, `RestoreOpening`, NativeCatalog and NativeOwnerRestore.
Before loss it saves the actual current package, independent native intended/
approval/expectation records, password factors and a separately encrypted
current Catalog continuity companion. The existing saved reader independently
validates the complete v3 package before loss. Catalog enrollment capabilities
come from Bob's actual q/sa and q/sb services, not a fabricated provider grant.

[`swaps_s18_recovery`](../../crates/cec-wallet/src/swaps_s18_recovery.rs) captures
the same trade's complete protected native checkpoint, external journal,
original policy, signing factor and selection/input/reservation/exposure state
under the actual native/external writer exclusion. No automatic monitor or
financial enrollment is added. The encrypted saved checkpoint uses existing
no-clobber publication, synchronized EOF readback and source rechecks; independent
latest receipt/checkpoint expectations remain separate from its ciphertext.

Bob's source owner is quiesced and the recovery child is denied old private
wallet/keyring/signing material. The maintained
[`isolation view`](../../scripts/swaps_s18_isolation.py) and direct/proc/fd
probes establish that denial; a marker alone is insufficient. Recovery receives
selected saved packages, companion/factors, independent checkpoint/trust and
reachable original services. Inactive native and external imports start zero
actors, perform no FENCE, and grant no signing or financial dispatch.

Explicit activation uses the normal current Catalog challenge/recovery,
original-account selection, NativeOwnerRestore, original-rooted successor FENCE
and durable native reopen. Only that real `RecoveredOwner` capability may attach
the authenticated external checkpoint and protected relocated selection. The
managed destination uses `NativeRecoveredWallet` and fresh recovered Start
approval; it retains current authority, private signing history, writer and
recipient-policy checks. Reopen retains the same operation/destination and
completed FENCE, without reinstalling external state. Native FENCE does not
revoke copies of a Bitcoin key globally.

Before Carol's explicitly approved BTC Claim exposes the secret, the controller
must price the full original tail and establish actual current financial
readiness with restored Bob open. Independent public Bitcoin observation must
match the original trade. Bob's status/reconciliation remains read-only. The
first native ProtectiveClaim needs a separate fresh explicit owner approval;
recovered Start, an earlier Fund approval, a packet or a monitor tick cannot
supply that approval. G04's broader custody/recovery product decisions remain
unresolved, and this one dedicated-software-signer checkpoint does not answer
them.

## Receipt, exact onward input and accounting

The P1 canonical payout0 boundary above is reused unchanged. P2's normal
[`cec-disclosure`](../../crates/cec-disclosure/src/bin/cec-disclosure.rs) reader
uses `--swaps-s18-local` with independently pinned public initialization and the
exact local permit; it does not substitute the offline freshness-component
reader. Receipt preview/export still requires explicit selected consent and
monetary-checked signed F/F+1 replay. The receipt grants no spending authority.

The intended native path is Carol Fund 40 + fee 1, Bob Claim 40 + fee 1, then only that
exact payout 40 as input to Alice 39 + fee 1 with no change. Bob's separate 29 fee
change is excluded from onward input selection. Final selected swap stock is
prospectively Alice 1039 / Bob 29 / Carol 29, with
`1100 = 1039 + 29 + 29 + 3`. This is an acceptance target, not an observed result.

[`swaps_s18_accounting`](../../scripts/swaps_s18_accounting.py) joins those three
native effects, actual DPoS effects/fees, fee collector/reward/supply records,
exact nullifiers/output associations and the shared signed final wallet cut.
The staking obligation and ordinary operator fee stock stay explicit; an old
S09 four-effect or fee-collector-zero assertion cannot establish this result.
The real local Core path uses separate principal/fee inputs and local signer,
confirmed parents, genuine relay/dust/policy checks and no mocktime. Prospective
BTC stock is 1,210,000 sat with 2,000 trade fees and 1,208,000 retained stock; mining
and setup costs are separately observed. No actual balance, inclusion, delivery,
spendability, external settlement or recovery claim follows from these targets.

## One-run command and operational contract

Use the selected source checkout and prepared immutable normal roles. The
maintained [`controller`](../../scripts/swaps-s18.py) exposes preparation as:

```sh
python3 -B scripts/swaps-s18.py default-plan
python3 -B scripts/swaps-s18.py prepare --plan /absolute/reviewed-plan.json --roles /absolute/reviewed-role-selection.json
```

`default-plan` prints the prospective contract. `prepare` requires the absent
exact r1 root, complete actual compiler role metadata and matching source/lock/
artifact pins. It publishes immutable artifact selection and initializes the
new closed native configuration. It does not start the live-service parent.
No old executable or old private runtime is silently rebound. Normal wallet
roles retain `wallet-accounts-candidate,pndr-local-network-candidate`; compiling
Rust uses one build owner with `CARGO_BUILD_JOBS=16` and `-j 16`, unless an
observed shared-host constraint requires a lower coordinated budget.

Private-worker NAM source includes the root `Cargo.lock` bytes. A changed root
lock therefore requires fresh compatible NAM-linked private-worker outputs even
when the workers' own lock files did not change; ancestry or an unchanged binary
name is insufficient. The selected provider01 executable has its own independent
compatibility audit. Preserve that actual per-role origin rather than describing
all outputs as one fresh build.

The normal wallet, node and independent verifier executables are built without
`local-fault-tests`. The wallet-test fixture harness separately requires
`local-fault-tests` because existing W06 unit-module dependencies compile with
that test target; no fault selector is selected for live S18. This does not turn
the harness artifact into a normal production binary. Current focused
kernel/Rust and normal compiled-CLI transport checks are PASS at their stated
component scope. The original r1 and the later five continuations stopped as
recorded above. Native epoch gates and Core setup passed during those
continuations; no funded or recovery stage ran. The remaining live financial
criteria stay **NOT_RUN**.

The selected one-run command contract is:

```sh
python3 -B scripts/swaps-s18.py run --root /media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS/S18-P2/r1
```

The parser exposes `default-plan`, `prepare`, `run`, `select-continuation` and
`continue`; `run --help` verifies the command syntax above. The original r1 command has now been used
for the bounded attempt above. It requires the prepared `offline-validation.json`
and an absent original `controller-parent.json`; reissuing it at the existing
r1 now refuses the retained parent. The later five-continuation grant is fully
consumed; its selector refuses another admission. Help output and source
corrections grant no additional execution authority.

The live dispatch must reuse only that frozen prepared selection and consume the
sole original parent before the first selected service spawn. The bounded
continuation commands preserve that parent and require an unused authorized
slot; none remains. No r2 or fresh funded retry is granted. The progressive gates require one committed
block, one five-block epoch and two epochs before expensive owner/provider/proof
setup. The original attempt reached H1 only; continuation 2 passed both epoch
gates and continuation 4 reused that prefix after a normal retained restart.

| Independent operational limit | Selected ceiling |
| --- | ---: |
| Entire live-service parent | 28,800 seconds |
| Reserved signing-safe cleanup | 1,800 seconds |
| Work cutoff | Original parent minus cleanup reserve |
| Fresh funded journeys | 1 |
| Native horizon / final cut | 4096 / 4094 |
| Actual H01 completions | 50, also constrained by remaining reserved debt |
| One monetary proof job | 1,800 seconds, clipped by caller/policy cutoff |
| Held original Fund coordination | 600 seconds, clipped by original work parent |
| Withheld target ACK observation | 120 seconds, clipped by original work parent |

Original quote/new-exposure/reveal/refund cutoffs, signed service horizons,
current authority and complete recovery tail remain independent guards. The
controller records phase boundaries and overlaps, separates pure proof work
from protection/publication/release and cold audit, and stops only owned
services with signing-safe cleanup. Necessary failure evidence, uncertain
originals and journals stay retained. A failed run does not mint another parent.

Simplification: reuse existing package formats, Catalog continuity, protected
managed owners, current financial handover, receipt codecs, Core mechanics and
accountants. A small exact-root adapter and natural held-Fund hook replace any
need for a new recovery database, financial engine, scheduler, monitor service,
marketplace or automatic-recovery policy. Historical S08/S09 exception
controllers and mutable readiness assertions are not imported into S18.

## Original S18 outcome map

| Original criterion | Current evidence boundary |
| --- | --- |
| A01: selected swap crosses actual authority handover with original obligations/accounting intact | PARTIAL: preparation, retained native restart, H1/H5/H10 gates and local Core setup PASS. Original Fund, genuine DPoS power transition and financial handover NOT_RUN. |
| A02: measured financial liveness and actually available protective recovery | P2 financial liveness/recovery NOT_RUN. Native progress, component timestamps and compiled interfaces do not establish current financial readiness or available cold recovery. |
| A03: authorized selected disclosure without spending authority, early secrets or false balance claims | PASS at P1's recorded signed-offline receipt scope. P2 live receipt/approval/ordinary onward composition NOT_RUN. |
| A04: representative composed route/recovery and changed-interface refusals with honest provenance | Composed live route/recovery NOT_RUN. Six successor-host and five current controller checks PASS at their component scope. All original and continuation failures remain retained; owned cleanup PASS. Protected enrollment remains BLOCKED at the namespace gate. |

Every required old/target operator and the timely approving owner must remain
available for the selected local cooperative result. This does not establish a
Byzantine availability theorem or a worst-case time guarantee. Only all P2
criteria together may yield
`S18_P2_LOCAL_BTC_HANDOVER_AND_APPROVED_RECOVERY_PASS`; whole S18 may then close
only at `COMPLETE_AT_SELECTED_LOCAL_BTC_CEC_COOPERATIVE_SCOPE` with its stated
assumptions. Neither success label is claimed: P2 remains BLOCKED/PARTIAL and
whole S18 remains OPEN. All five continuations are consumed. The stopped
original parent and unused financial work do not supply further authority.

S09 remains `COMPLETE_AT_SELECTED_LOCAL_CLI_IPC_SCOPE`. S10–S17 remain
`SKIPPED_BY_OWNER`, never passed. S08 slot26 and S09-P2 attempt5 remain unused.
Their private histories, signing state and original permits are not consumed.
No public activation, real funds, S19, seed-only recovery promise or whole
custody-product qualification is authorized or established here.
