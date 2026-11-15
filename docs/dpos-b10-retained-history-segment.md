# B10-P7-A1 retained-history segment — implementation in progress

2026-11-15 UTC. **Path A APPROVED; A1 IN_PROGRESS, not PASS.** The selected
end state remains one retained segment through an unpinned dormant commission
right, its real native payout, interrupted durable selection/same-custody reopen,
and unchanged completion of this primary's original partial duty. This page does
not narrow that objective to the implementation dependencies completed so far.

## Actual adopted decision and authority

The owner stated:

> I approve Path A: exact-history, provisioned growth for a future NEW
> inactive initial synthetic-testnet context.
>
> I adopt the complete “Exact draft owner approval — UNAPPROVED”
> section of docs/dpos-b10-lifetime-decision.md at source commit
> 25a1737e1cb881ab2deb426aa94eab0d44b22631, including its narrower
> B10/P7 lifetime acceptance and all preserved safeguards and limitations.

The adopted section is retained verbatim in the [historical decision](dpos-b10-lifetime-decision.md#exact-draft-owner-approval--unapproved),
at [the exact adopted revision](https://github.com/echo28303/cec/blob/25a1737e1cb881ab2deb426aa94eab0d44b22631/docs/dpos-b10-lifetime-decision.md#exact-draft-owner-approval--unapproved).
The owner also explicitly acknowledged growing retention, ongoing provisioning
and data availability, possible indefinite safe halt, and absence of fixed-total
lifetime storage or guaranteed completion from already reserved physical space.

The canonical `CEC-DPoS-B10-P7-A1-v0.1.0/GOAL.md` was launched on 2026-11-15.
It supplies the concrete A1 implementation, focused verification, one financial
primary, one independent read-only review and separate topic-publication work
order required by the adopted section. Architecture approval is effective; it
does not await another decision. R1's implementation NO-GO is superseded only for
this launched increment. Path B, pruning, old-context conversion, custody import,
automatic successors, public activation and T01–T04 remain unselected.

Independent genesis validity, recent canonical-chain trust, exact origin/
liability/economics, original deadlines, signing exclusions, reservations and
UNKNOWN remain mandatory. Resource loss may halt indefinitely without releasing
or replacing an original. D04, final public D05 and D07 remain OPEN; B09 remains
Choice 1 observation-only. P7 remains PARTIAL; 1 backend + 4 testnet outcomes remain.

## Implemented dependencies, not the selected segment yet

The shared `staking/retained_history.rs` cursor hashes the exact existing v3
prefix bytes in steps of at most 64 rows. A first pass determines SHA256's
length-framed input size; a second hashes the same immutable borrowed range.
Scratch bytes are confined to one row. The source still resides in `State.blocks`;
this does **not** establish bounded total resident state or total query work.
Rewards and Reserve use this same production serializer, retaining arbitrary
supported cutoffs, predecessor/phase ordering, absent allocations and Reserve
generation tails. Existing synchronous callers still finish all cursor steps.

Read-only monetary count/value/single-origin consumers fold the original origin
sequence without retaining an expanded vector. Exact per-origin splitting and
lineage remain. The mutation consumer still obtains its full validated vector
before touching the monetary book, so a late invalid origin cannot introduce
new partial mutation. Resumable monetary mutation remains required.

`StateView` borrows the selected staking snapshot for authorization and fee
queries. Memory/paged ledger snapshots share immutable staking state; mutable
overlays detach, and materialization moves the resulting state instead of
cloning it again. External decode, full audits, current trust and signing guards
remain. These changes remove duplicate prefix buffers, origin vectors and
snapshot copies; they do not replace canonical history with a trusted pointer.
The newly included helper is bound into the source-derived core profile closure.
Historical executables/proofs/context bindings are not relabelled or reused.

## Evidence so far

- PASS: packet consistency and all 17 pinned local references; source/support
  topics and remote tips matched the R1 baselines at entry.
- PASS: two exact-prefix differential/resumption/refusal tests, including absent
  allocations, after-reward terminal omission and Reserve tails.
- PASS: 13 existing monetary-state component tests, including fractional-origin
  split refusal and historical commission/evidence/exit accounting. These are
  component DATA/accountant checks, not A1 native payout evidence.
- PASS: the current-selection/permit test with a new shared-snapshot detachment
  assertion; a hypothetical overlay leaves both selected snapshots unchanged.
- PASS: downstream `cec-abci` test-target compilation, including the wallet and
  changed `ClockView` adapter. No test in that target was executed.

One build owner used the compatible `dpos-s02-target`, `CARGO_BUILD_JOBS=16`,
`--release --locked --offline -j 16`, and `LIBCLANG_PATH=/usr/lib/llvm-18/lib`.
Ledger tests select `--features pndr-local-network-candidate`. An initial attempt
without that existing test feature failed to compile; a monetary selector with
the wrong module path selected zero tests and supplies no passing evidence.
The initial immutable-snapshot build found two mutable extension-arm callers;
both now detach explicitly, and the corrected build passed. Private logs retain
these attempts under `.local/dpos-b10-p7-a1/`; none is financial-primary execution.

## Remaining implementation and execution boundary

Still required: authenticated paged canonical history/codec and bounded live
validation; repeatable segments without a semantic final height; exact dormant
prefix/origin processing across that storage boundary; bounded monetary mutation;
writer/Guard/DB generation selection and reconciliation; interval pricing of
latent/automatic rights and fee feedback; a new inactive semantic binding and
exact execution permit; native/trust/private-owner joins; the one genuine
financial trace, interruption/reopen/refusals and independent review; final
source/support publication and ownership readback.

The next owning join is the canonical retained-record representation and its
incremental live validation, before enabling the new descriptor or any effects.
The old whole-state 16 MiB encoding, complete-history audits and finite H32 remain
in their old contexts. No old constant has been widened and no new final protocol
height is selected. Checked coordinate exhaustion must remain a visible refusal.

The single future primary is selected at the source checkout's
`.local/dpos-b10-p7-a1/retained-01`. **It has not been created or invoked.** The
1,800-second invocation allowance is unconsumed; build time is separate. Before
expensive owner/proof setup, the new path must establish a committed block, one
five-block epoch and two epochs, each with a 180-second observation budget,
using authenticated 12,000 ms/five-block semantics. The primary must retain one
original partial duty across interruption and complete it unchanged once.

Total public/private/DB/WAL/owner/archive retention and total replay/query work
may grow. The required bounded working steps and actual low-resource safe
refusal/recovery are not established by the checks above. No physical completion
reservation, elapsed live maturity, final public setting or testnet readiness is
claimed. No service or financial actor has started; old private roots remain closed.
