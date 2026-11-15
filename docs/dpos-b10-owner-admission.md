# B10-P2 owner admission and original caller continuity

2026-11-14 UTC — **B10-P2 PASS at demonstrated DPoS owner-admission/caller-continuity
scope.** The connected original trace, genuine proofs, encrypted reopen and
signed replay establish this component result. Full B10 remains incomplete.

The [P1 admission contract](dpos-b10-admission-deadline.md) also applies to
the maintained DPoS owner-claim path. `ThroughHeight(D)` is inclusive native
Commit of the exact admission entry at H <= D, before any private Reserve.
`NoExpiration` is an explicit owner selection. Admission is permission to attempt
the original operation, with current authority and economics checked again at
Reserve and application. It is neither a claim transition nor settlement.

## One owner choice and one original

Every preparation command requires `admission`, using the existing
`WalletAdmissionPolicy` encoding:

```json
{"policy":"no_expiration"}
```

or `{"policy":"through_height","height":3}`. The example height is not a
default duration. Missing, malformed, zero, overflow and unknown fields refuse.
Prove, Check, Submit, continuation, lookup and confirmation take the retained
plan reference; they do not choose another policy.

The encrypted `cec-dpos-owner-plan-v3` stores the policy, selected NAM grammar,
exact canonical owner command, original statement, private openings, funding and
output order. Its ID binds these choices. Current decoding requires the fields;
old absence does not become current NoExpiration, and there is no store migration.
Historical supported profiles still produce their historical NAM2 candidate for
an explicitly selected NoExpiration; they refuse a finite selection. Their
descriptor meanings are unchanged. P2 requires explicit NAM3.

The exact semantic Staking command owns native consent. The transport request
ID is a different identity and cannot authorize another policy. The genuine
shielded claim proof absorbs the full candidate body intent into its proof
transcript, including when the fee is zero. Independent CEC funding proofs bind
the same intent when a fee is positive. Recomputing public IDs cannot repair a
proof after changing or stripping the policy. Claim value is never a fee source.

All existing owner preparation actions share this retention/proving path. Exact
preparation lookup selects the stored original command, without preparing again:

| Owner command | Existing action |
| --- | --- |
| Adopt / Commission | Adopt / Adopt with finalized-prefix commission selection |
| Deposit / RealizeEntry / RefundEntry | Deposit / RealizeEntry / RefundEntry |
| Split / Merge | Split / Merge |
| Request / Realize | RequestExit / RealizeExit |
| WithdrawAboveTarget / RealizeTarget | RequestTarget / RealizeTarget |
| CaptureReserve / RealizeReserve | CaptureReserve / RealizeReserve |
| WithdrawReserve | RequestReserve |
| Move / RealizeMove | RequestMove / RealizeMove |
| Close / Redeem | Settle / Redeem |

These are existing economic actions, not new monetary permissions. Their
maintained profile, eligibility, minimum, liability, maturity and accounting
checks still apply. Automatic rewards and evidence processing have no owner
deadline. Shared-path coverage is not a separate genuine journey per action.

## Admission and execution remain separate

The common admission evaluator verifies the exact claim proof and current claim
eligibility without applying its economic transition. Native marker validation
also owns this dry check; it cannot rely on a financial apply step that a marker
does not have. Native Stage remains private; successful Commit installs the
bounded immutable permission in existing staking history.

A marker creates no claim output, payout, nullifier consumption, fee, capture,
exit/move clock or financial receipt. Its real resource charge remains. The
serialized writer checks committed permission under its lock before Reserve and
retains normal current-state checks at financial execution. CaptureReserve still
selects ALL_CURRENT_AT_EXECUTION. Admission freezes neither that amount nor prices.

An admitted partial original can complete after D, including participation by a
distinct writer with authenticated permission and fresh current authority.
Local absence is not evidence that no remote duty exists. Expiry cannot cancel a
claim, clear a lock or replace an uncertain proof. A late certificate, exact retry
or duplicate Commit remains the same original and applies its effects once.

Submit can only make admission progress while waiting for Commit. Lost replies
remain UNKNOWN; an exact NotReady observation remains guarded progress. The
caller retains the candidate, request and private locks, looks up first after
encrypted reopen, and requires fresh exact native consent for its bounded
same-original continuation. No new proof, output or request policy is generated.
Submission timeout and native deadline expiry are different observations.

## Isolated selection and verification boundary

P2 selects `cec-network-dpos-b10-owner-admission-local-v1`, profile
`99ffeada6d95fcedace0bdf82ae3d482eb87aa009ba69548d5ed59c43fe14fd1`,
with its distinct owner permit and normal helper lock. It authenticates 12,000-ms
blocks, five-block epochs, four validators/quorum three, at most height32, one
marker and a three-original trace envelope. Ordinary B03 prepaid claim/native
completion credit and journal bounds remain in force. P1's profile, two-marker
limit, lock and used state retain their exact meanings.

The selected P2 owner is an encrypted local custody component, bound to its exact
owner key and namespace by the checked local permit. It makes no PNDR protection
or resident-wallet acceptance claim. Existing publication-selected callers retain
their provider, custody, current-writer and protection preflights. The component
composition invokes actual node/API/collector/peer handlers, serialized writers,
native Finalize/Stage/reopen/Commit and the normal pinned signed-history verifier.
Test readiness is not a production launch authorization.

## Demonstrated original trace

The one primary is retained at the selected topic source's
`.local/dpos-b10-p2/owner-admission-01`. Its four original genesis entitlements
and four pools reserve 96 existing claim/native completion slots before owner
candidate proofs;
the separate marker row costs 44 bytes in canonical staking storage. Existing
B03 prospective completion and the 16-GiB journal envelope were checked before
signing. There is no B04/B08 capacity override or mature-withdrawal campaign.

| Original | Executed evidence |
| --- | --- |
| Explicit NoExpiration Adopt | Genuine owner consent, encrypted plan and shielded proof; ordinary Submit queues the exact candidate without a marker; receipt settles at H1. |
| Request, ThroughHeight(3), fee1 | Independent liquid CEC funding/change; genuine proof; actual successful node reply omitted after marker broadcast; UNKNOWN and locks survive encrypted reopen; exact lookup/consented continuation; marker Commit at equality H3; one v0 Reserve at H3; distinct v1/v2 join at H4; late certificate/Publish, actual collector and receipt; H5 Stage/reopen/Commit. |
| Independent fresh Adopt, ThroughHeight(3) | Prepared against the same current claim anchor as Request. At H4 the unchanged proof and current economics still validate, while the actual writer refuses for expired admission. Its entitlement stays unconsumed. |

Marker Stage leaves committed permission absent, and Commit changes no claim,
spend, fee, financial receipt or exit result. Two financial originals apply once;
one claim input is consumed, three claim commitments are retained, and the one
ordinary CEC change output conserves its independent input less fee1. Payouts
are zero. Duplicate Commit and repeated owner confirmation retain the result.
The Request is accepted at H5 and observed effective at E7, time172.000000123;
its original seven-day maturity and six-day liability coordinates are checked
exactly, with no deadline-derived clock. Per-pool assets, held/paid values,
actual subsidies, fees and native issuance reconcile.

The same writers reach H5 and H10. Genuine signed H11 authenticates replayed F10,
state `92c254215aed2e0050c6cc17f7b846e9cfd322acd6c91ff86029636ebb6266c8`.
Changed/stripped policy, crossed context, corrupted permission heights and altered
signed H3 data refuse. The normal helper identifies `wrong Header.DataHash`.
All twelve private financial phase votes finish at H4. Native and financial
readiness remain separate; no new financial signing is needed after this cut.

The initial attempt stopped at H0 during encrypted initialization: the keyed
native-prefix create/restore selectors omitted P2. The exact admitted P2 branch
was added to both existing selectors. A zero-signature restoration reconciled
the original private init/custody; genesis proofs and native init were not repeated.
The next attempt retained the genuine NoExpiration proof, then a negative-control
assertion incorrectly unwrapped the encoder's correct crossed-context refusal.
Its correction reopened and checked that same proof. The final continuation
passed in55.77 seconds, constructing only the two remaining candidate proofs.
The original failures, keys, decisions and used executable/source snapshots stay
private and retained. No used proof or root was replaced.

Focused evidence also includes ten owner tests plus the exact-command mapping
test, genuine zero-/positive-fee policy binding, six NAM admission checks, six
ledger admission checks, the distinct core/Go selectors and the genuine P2
commission-credit control with P1 refusal. The normal-built wallet parser retained
the exact finite request, refused missing policy, and granted no delivery authority.
One bounded independent sensitive-path review and correction checks found no
remaining material issue. The maintained fresh regression is compiled after
removing consumed restoration helpers; it is not rerun on used custody.

Simplification: canonical protected owner-command lookup replaces the old
eight-action term matcher and its orphan test. Existing body/proof, common
admission, staking state, writer and recovery primitives own the path. There is
no second policy enum, expiry service, cancellation engine or recovery database.
Actual role origins, retained failures and separate publication are recorded in
the [P2 support summary](https://github.com/echo28303/cec-support/blob/codex/dpos/reports/CEC-DPoS/B10/P2/SUMMARY.md).

## Remaining B10

| Boundary | P2 scope | Remaining full-B10 work |
| --- | --- | --- |
| Signed admission / NoExpiration | Owner command/claim/caller integration selected here, alongside P1 Transfer/admin. | Remaining required transaction-family/caller integrations, including swaps, vesting and supply/contribution paths; GUI choice X01. |
| Coherent profile / bounded lifetime | One bounded isolated owner trace only. | Integrated inactive testnet-capable profile, bounded retention and obligation-preserving continuation near capacity. |
| Conditional fee approval budgets | Existing exact fees/contributions preserved. | D07 selection and cumulative/rate/concurrent durable authorization. |
| Public numerical configuration / freeze | Explicit local values only. | T01 measurements, final D05 selection and T04 release identities; activation separately authorized. |

Full B10 is incomplete: **1 backend + 4 testnet outcomes remain**. D04, final
public D05 and D07 remain OPEN. B09 remains closed at its approved Choice1
observation-only initial synthetic-testnet scope. Stop after P2 publication and
handback, before P3, public-profile qualification, new fee policy or activation.

## B10-P3 supply and vesting extension

The separately selected [P3 supply/vesting path](dpos-b10-supply-vesting-admission.md)
extends the same contract to Register, Mint, Burn, issuer Rotate and Vesting.
P2's original evidence, limits and report above remain historical. The P3 note
owns the current remaining-B10 table; full B10 still has 1 backend + 4 testnet outcomes.

P3 remains PARTIAL at its retained F25/F26 authority boundary; see its linked note
for the exact demonstrated scope and corrected-fixture NOT_RUN limitation.

The separately owner-authorized fresh P3 F1 selection now passes the complete
supply/vesting admission-continuity component contract, including F25/F26 and
final reopen. The original partial run above remains retained; see the P3 note.
