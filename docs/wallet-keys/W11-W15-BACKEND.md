# W11–W15 native backend foundation contract

## Selection and evidence

S00 establishes this implementation map and a normal Rust host preflight. The
foundation target is a trusted native host, bounded private projections and the
existing sole financial engine. **Thirty mapped records are not thirty delivered
features. S01 supplies exact amounts; S02 adds the bounded ordinary-owner read
path below. S03 adds restricted observations and CEC funding advice; its bounded offline owning/transport/native-attachment checks passed. S04–S12 remain unimplemented.**

| Identity | Selected value |
| --- | --- |
| Source base and S00 entry | `5fa40eb9a0431cfa4d7a875cd1579108a43b294f` |
| Support base and S00 entry | `04da9045d98c23f7836dce18545ef646731509f5` |
| Topic in both repositories | `codex/w11-w15` |
| Source worktree | `/media/echo/WD4TB1/privacy_coin/cec_subagents/w11-w15/cec` |
| Matching support worktree | `/media/echo/WD4TB1/privacy_coin/cec_subagents/w11-w15/cec-support` |
| Read-only design authority | `4a673c87f0e84fb5ffa4fa323fb8faefa9110cbf` |
| Parent plan ZIP SHA-256 | `ba5abd9069b9ed6cf03c1c9e177175c9720356ad8fd5bca88fa5d5ee023df5db` |
| Historical W06–W10 S15 source / support | `849bb54c00f8b250bfa67f1da4ae9ba1cd670fa9` / `c0a7507d699e974a20d21093943962265eefbdba` |

The integrated bases include the W06 tips without another merge; main and design
matched the selected pins at S00 inspection. The [caller handoff](GUI-HANDOFF.md)
and [W06–W10 contract](W06-W10-BACKEND.md) retain their owning details. This
[session's support result](https://github.com/echo28303/cec-support/blob/codex/w11-w15/reports/CEC-W11-W15/S00/SUMMARY.md)
owns commands, compiler provenance, publication and cleanup.

Evidence labels: **CONSTRUCTION_ONLY** means compiled callable composition without
executing its functions; **REUSED_RECORDED_SCOPE** means earlier execution at its
original report's scope; **PLANNED** means required later implementation;
**PARTIAL/BLOCKED** names an unresolved dependency; **NOT_RUN** means no execution.
An integrated ancestry or successful compilation is not combined runtime evidence.
Todd owns product/policy choices; the executing session owns bounded S00 work.
Future slice names assign implementation routing, not unassigned crypto-review,
enrollment, operator or external-review roles.

## Thirty live decisions

The exact choices and scope below are from the pinned [archived register](https://github.com/echo28303/cec-wallet-design/blob/4a673c87f0e84fb5ffa4fa323fb8faefa9110cbf/docs/archive/2026-11-13/REGISTER.md#L54).
`L-` denotes the recorded live question; `O-` denotes original catalogue scope.
There are **29 votes and one carried protocol fact**, with no new vote for
L-W12.01. The condensed archive lacks the full live prompts/options/transcript and
exact answer timestamps. Do not invent those or use the archive date as a vote date.
The pinned [question map](https://github.com/echo28303/cec-wallet-design/blob/4a673c87f0e84fb5ffa4fa323fb8faefa9110cbf/docs/interview/QUESTION-MAP.md)
owns residual original scope. Matching live/original numbers need not match meaning.

S01 implements the amount foundation below. S02 implements the ordinary-owner
read path with bounded offline owning/native evidence below. S03 adds the restricted
attachment and advisory arithmetic described below, with bounded offline component evidence.
Remaining consumers and S04+ stay **PLANNED**. Reentry requires a separately selected named
slice with its dependencies met. Recorded choice labels and scopes are unchanged.

| Live ID | Recorded choice | Exact approved scope | Existing owner/reuse | Remaining work / planned reentry |
| --- | --- | --- | --- | --- |
| L-W11.01 | A | available balance first, total holdings accessible. | [Funds](#funds) | S02 bounded ordinary read and offline native acquisition; S03 same-cut known CEC subtotal implemented, bounded offline checks PASS; no whole-wallet total. |
| L-W11.02 | A | expandable accounting explanation for reservations, awaiting-availability, staking, swaps, other restrictions. | [Restrictions](#restrictions) | S02 whole-input ordinary reservations; S03 accepted staking-claim explanation implemented, bounded offline checks PASS; swaps/vesting/other families unsupported. |
| L-W11.03 | A | last-verified amounts visible with explicit freshness/coverage qualification. | [Host / funds](#host-and-observation) | S02 coherent cut and last-success RAM cache implemented; positive operational acquisition demonstrated at offline component scope. |
| L-W11.04 | A | independently safe operations during partial synchronization, guarded otherwise. | [Host / restrictions](#host-and-observation) | S03 preserves independently safe unlocked metadata and current financial guards; CEC funding prerequisites implemented, bounded offline checks PASS. |
| L-W11.05 | C | asset amounts only initially; no fiat pricing. | [Amounts / assets](#amounts) | S01 exact scalar and S02 ordinary per-asset read implemented; S04 PLANNED; no fiat. |
| L-W11.06 | A | remember per-installation Hide Amounts preference; exact financial reviews remain visible. | [Privacy](#privacy) | Installation-local remembered preference; exact consent stays visible; S11 (PLANNED). |
| L-W12.01 | Prior protocol fact; no new vote | native CEC precision zero; one CEC equals one atomic unit. | [Amounts](#amounts) | Precision-zero CEC boundary implemented in S01. |
| L-W12.02 | B | full grouped numbers by default, no compact abbreviations. | [Amounts](#amounts) | Full-digit grouped formatter implemented in S01. |
| L-W12.03 | A | preserve exact meaningful decimal digits, omit unnecessary trailing zeros for assets allowing fractions. | [Amounts / assets](#amounts) | Exact conversion/registry selection implemented in S01; authenticated asset acquisition S04 PLANNED. |
| L-W12.04 | A | full numeric amount entry and strict parsing; no K/M/B/T shorthand initially. | [Amounts](#amounts) | Strict full-numeric parser implemented in S01. |
| L-W12.05 | A | monetary arithmetic in local native backend, exact monetary strings at frontend boundary. | [Amounts / host](#amounts) | S01 exact scalar; S03 exact restricted quanta/atoms/carry strings implemented, bounded offline checks PASS; remaining S12 adapters PLANNED. |
| L-W12.06 | A | copy ungrouped exact amount by default, explicit amount-with-asset alternative. | [Amounts](#amounts) | Both exact copy forms implemented in S01; original accessibility/export scope remains open. |
| L-W13.01 | A | CEC, actually held assets and user-followed assets, not every admitted asset. | [Assets / personal records](#assets) | Held/followed list and deliberate protected follow preference; S04 (PLANNED). |
| L-W13.02 | B | familiar names ordinarily, identity detail emphasized on unfamiliar/conflicting assets and always inspectable. | [Assets](#assets) | Full identity and truthful familiarity/conflict treatment; S04 (PLANNED). |
| L-W13.03 | A | authenticated asset information; no arbitrary enrichment initially. | [Assets](#assets) | Authenticated fact projection with explicit unavailable friendly metadata; S04 (PLANNED). |
| L-W13.04 | A | asset balance, activity, supported actions first. | [Assets / host](#assets) | Compose balance, scoped activity and capability advice; S04, S12 (PLANNED). |
| L-W13.05 | A | guided CEC fee shortfall handling within Send, without automatic conversion or cross-account funding. | [Restrictions / assets](#restrictions) | S03 exact CEC funding advice implemented, bounded offline checks PASS; native same-acquisition fee binding required; complete Send and S04 remain PLANNED. |
| L-W13.06 | A | restricted issuer management with existing protocol powers and authenticated issuer authority. | [Assets](#assets) | Restricted existing issuer capability with independent authority checks; S04 (PLANNED). |
| L-W14.01 | A | receiving details first; optional exact payment request. | [Receiving / requests](#receiving) | Bounded public receive details and optional exact request; S07, S08 (PLANNED). |
| L-W14.02 | A | one reusable receiving identity per account/network with authenticated receiving-policy updates. | [Receiving / trust](#receiving) | Compose reusable original identity and authenticated policy maintenance; S07, S06 (PLANNED). |
| L-W14.03 | A | fixed-amount requests usable by any payer, optional payer-specific restriction; requires explicit backend extension from payer-bound model. | [Requests](#requests) | Real signed any-payer/restricted forms and runtime/durability extension; S08 (PLANNED). |
| L-W14.04 | A | tracked fulfillment and same-payer duplicate protection, no network-wide single-payment guarantee. | [Requests](#requests) | Reviewed receiver association plus durable exact-original same-payer handling; S09 (PLANNED). |
| L-W14.05 | A | compact authenticated QR/share references; complete-package alternatives; verify resolver data independently. | [Sharing](#sharing) | Bounded authenticated compact/full forms and deliberate unapproved intake; S10 (PLANNED). |
| L-W14.06 | A | optional explicitly scoped locked-screen receiving details, off by default, without exposing wallet secrets. | [Privacy](#privacy) | Off-by-default scoped public locked projection without credentials; S11 (PLANNED). |
| L-W15.01 | A | explicit save; one-off payments do not auto-add contacts. | [Personal records](#personal-records) | Explicit optional save separate from one-off recipient use; S05 (PLANNED). |
| L-W15.02 | A | user accepts exact first-use recipient identity, independent comparison optional. | [Recipient trust](#recipient-trust) | Compose explicit acceptance of the exact first-use identity; S06 (PLANNED). |
| L-W15.03 | A | authenticated routine maintenance automatically; changed identity/destination requires explicit acceptance; independent comparison optional. | [Recipient trust](#recipient-trust) | Separate routine maintenance from changed identity/destination consent; S06 (PLANNED). |
| L-W15.04 | A | one contact may group multiple independently accepted receiving destinations. | [Personal records / trust](#personal-records) | Multiple independently accepted destinations per contact; S05, S06 (PLANNED). |
| L-W15.05 | A | search, favorites, private notes; no groups/tags initially. | [Personal records](#personal-records) | Private search, favorites and contact notes; no groups/tags; S05 (PLANNED). |
| L-W15.06 | A | remove optional contact data, preserve original financial/trust and conflict evidence; no archive. | [Personal records / trust](#personal-records) | Optional-data removal preserving financial/trust/conflict evidence; S05, S06 (PLANNED). |

## Existing owners and implementation seams

The following are current sources to compose. Internal modules/methods are named
as owning seams, not newly public host APIs. No proposed callable API is asserted
to exist. New projections must derive from the existing owners; no second ledger,
trust database, request journal or general serialization/event framework is needed.

### Host and observation

[NativeWallet](../../crates/cec-wallet/src/native_session.rs),
[NativeCatalog](../../crates/cec-wallet/src/native_catalog.rs),
[NativeSetup](../../crates/cec-wallet/src/native_setup.rs),
[interactive authority](../../crates/cec-wallet/src/interactive_authority.rs) and
[NativeNetwork](../../crates/cec-wallet/src/native_network.rs) own credentials,
CURRENT, exact consent, lifecycle and final publication. Native session/network
APIs are Linux/`wallet-accounts-candidate`; the selected normal-host example
additionally requires `pndr-local-network-candidate`. No renderer DTO grants
custody or spending authority.

`NativeNetwork::{sample_current,cached_view,token,publish}` separates explicit
acquisition from cached presentation. Preserve exact account origin, full runtime
network/configuration/profile/genesis tuple, selected view and private generation;
A→B→A cannot resurrect an old token. Lock revokes private publication, quiesces
owned work and preserves originals; retain the cleanup owner until successful
stop/join. Conceal acquired private views before lifecycle fanout. Fresh authority
and signing/reservation checks remain at effects, never cached across requests.

The current [observer views](../../crates/cec-wallet/src/native_session_views.rs)
(`ObserverSummary`, `observer_summary`, `observer_poll`) report bounded observation
facts, not a complete ordinary balance. [Observation](OBSERVATION.md) has separate
spent/all-origin/currentness limits. S02's read model belongs alongside the
resident financial owner and existing typed runtime/native publication path.
Pure rendering must not reopen providers, replay history or prepare proofs.

### Amounts

[`Atomic::{parse,note,fee}`](../../crates/cec-nam/src/amount.rs) owns canonical
unsigned decimal atomic strings and checked `u128` parsing. `note` requires
positive `u64`; `fee` permits zero within `u64`. The
[`pndr_api` amount/fee codecs](../../crates/cec-wallet/src/pndr_api.rs) are reusable
exact boundaries, not a complete grouped/fractional display parser.

The public normal-build [`native_amounts`](../../crates/cec-wallet/src/native_amounts.rs)
module supplies S01's pure foundation. `Amount` wraps `Atomic`, retains every u128
atom and uses `Atomic::{parse,note,fee}` for canonical decoding and explicit checked
narrowing. Its serde boundary accepts/emits canonical atomic **strings only**;
required numeric/float/bool/null substitutes refuse. Optional unavailable values
remain `None`, never zero. Heights/counts/precision retain their nonmonetary types.
Existing command codecs and original wire encodings are unchanged.

`Precision::new` range-checks DATA against `supply::MAX_PRECISION` (0–9);
`format` returns grouped `display` and ungrouped denominated `copy`. Integer
quotient/remainder conversion preserves all meaningful fractional digits and strips
only trailing fractional zeros. `parse` accepts a mandatory canonical whole part,
either ungrouped or comma groups of three (first group 1–3 nonzero-leading digits),
with an optional dot and 1..precision fractional ASCII digits. Precision zero
refuses any dot. Input is bounded at 64 bytes before normalization. Signs,
whitespace, Unicode/lookalikes/control characters, leading-zero variants, malformed
grouping, exponents, shorthand, excess precision (including extra zeros), overflow,
`.5` and `1.` refuse. No trimming, rounding, float or locale inference occurs.
This comma/dot grammar is a bounded engineering convention, not a recovered locale
vote. Display parsing and canonical atomic parsing are separate boundaries.

`Denomination::select` obtains precision from `Registry` using all 32 asset bytes
and compares its context to the independently expected native `Context`. CEC's
zero ID is valid and requires native precision zero; unknown tokens, wrong context,
out-of-range precision and conflicting CEC metadata refuse. The native owner must
already authenticate the registry and independently select the context: decoding
or comparing synthetic DATA does not authenticate chain state. The helper grants no
session, spendability, balance disclosure or spending right. Lock/publication and
fresh financial authority remain with their existing native owners.

`Denomination::project` supplies typed canonical `atoms`, labeled presentation,
precision, full asset identity and explicit copy-with-asset. Default copy is exact
**denominated units**, without commas; the explicit form is `value CEC` or
`value asset:<full lowercase 64-hex ID>`. It is human-readable DATA, not a payment
URI or clipboard service. CEC fee conversion stays separate from token units.
There is no cross-asset total or automatic conversion.

S01 result: **S01_EXACT_AMOUNTS_AND_NATIVE_BOUNDARY_PASS**, pure native-library/
component scope. On 2026-11-15 the isolated normal consumer compiled in 53.113 s
and its compiler-selected executable ran **10 tests: 10 passed, 0 failed/ignored/
filtered**, under the 120-second watchdog (0.006 s process time). The checks cover
63 independent fixed vectors, every precision 0–9, u128 maximum and overflow,
strict grammar/refusals, note/CEC-fee caps, registry/context selection, exact copy,
nested string serialization and unchanged public command codecs without dispatch.
All CEC dependency artifacts had ordinary non-test profiles and no
`local-fault-tests`; only the external test harness had test cfg. Scoped rustfmt,
diff checks, decision-label/scope and documentation link checks passed. A bounded
independent static review found no material defect. This proves amount DATA
behavior, with no ledger authentication or financial execution claim.

S01 focused external-consumer provenance is recorded in the
[S01 summary](https://github.com/echo28303/cec-support/blob/codex/w11-w15/reports/CEC-W11-W15/S01/SUMMARY.md).
The maintained [`exact_amounts` test](../../crates/cec-wallet/tests/exact_amounts.rs)
uses ordinary production dependencies and deterministic DATA fixtures. Portfolio acquisition evidence is scoped below; additional family adapters (S12), authenticated
asset acquisition (S04), GUI integration and complete locale/speech/export remain
later work. No fiat service is selected.

### Funds

[`WalletV2`](../../crates/cec-wallet/src/wallet_v2.rs),
[`WalletStore`](../../crates/cec-wallet/src/wallet_store.rs) (`NamNoteData`,
`LockData`, `lock_data`), [imported note storage](../../crates/cec-wallet/src/pndr_import_store.rs)
and the [owner backend](../../crates/cec-wallet/src/pndr_owner_backend.rs) retain
actual ownership, note, history and reservation validation. `runtime_status` and
`received_spendability` are not a complete W11 balance API.

The public [`ordinary_balances`](../../crates/cec-wallet/src/ordinary_balances.rs)
DATA types are `OrdinaryBalances`, `OrdinaryBalanceCut`, `OrdinaryAssetBalance` and
`OrdinaryCoverage`. The resident `WalletV2::ordinary_balances` collector and
`PndrOwnerBackend` read dispatch own their construction. A structural `valid` or
`valid_for` check on decoded DATA grants no ledger or financial authority.

Acquisition validates both retained scan floors and public payment count, captures
the full public/private cut, and traverses `nam_notes(after,128)` until an **empty**
page. Short byte-limited pages are not EOF. Strict nullifier order and unique
positions forbid repeats. The existing production validator rechecks genesis or
exact accepted transaction/output association, opening/owner/nullifier, commitment,
current witness and ordinary-output rules. It shares only immutable accepted-height
and decoded-payment facts within this acquisition. Authenticated spent facts are
applied separately; a spent source contributes no holdings even if an original
lock remains. Malformed lock/original associations refuse. Reads never clear locks.

Every unspent ordinary note belongs once to available or reserved inputs. Per asset,
`ordinary_held = available_at_cut + reserved_inputs`; reservations count the **whole
locked input**, not requested payout or fee. Uncreated change is absent. Internal
change and separately received self-payment outputs use their own authenticated
positions and count once. Totals use checked u128 and S01 `Amount` strings; no note/
fee narrowing is applied to sums. CEC is zero-ID/precision zero. Precision is selected
from the same authenticated registry/NAM descriptor context, which is distinct
from runtime network/config/profile/genesis. Missing denomination preserves raw
atoms with `precision=None`; inconsistent metadata refuses. No cross-asset sum or
whole-wallet total exists.

The cut exposes an opaque digest, runtime context, verified/private scan heights,
private generation and public scan count. It omits roots, nullifiers, openings,
witnesses, paths and keys. The digest binds those internal facts plus joint wallet,
NAM context, selection and tree count; a final full cut comparison rejects drift.
Limits of 16,384 indexed notes and 256 assets are acquisition bounds, not protocol
limits. Exhaustion, response-size or interruption failures return unavailable/refusal;
no truncated result becomes complete zero. Expected escrow/restricted positions are
outside ordinary notes; invalid masquerading indexed rows refuse.

Coverage separately names local enumeration, scan coherence, retained intake counts,
`discovery=Unknown` and `restricted_included=false`. The reconciled intake cursor is
not a completed prefix: completed and reconciled each may be <= delivered without
ordering between them. These counts cannot prove complete external discovery. Empty
assets means zero locally known ordinary unspent notes **at that cut**, with unknown
discovery and omitted restricted families. Invalid ownership/witness facts never
become an unavailable-owned numeric bucket.

`TypedRuntimeCommand::OrdinaryBalances`, `RuntimeResponse::ordinary_balances`, and
`RuntimeClient::ordinary_balances` use the existing bounded private transport. The
read creates no financial original or retained command ID, uses the normal lane,
and cannot use a late/original read cache. Actual server and client `valid_for`
checks refuse mixed/foreign response variants or malformed projections. Current
chain trust remains required; existing recovered observation-only admission is
unchanged. Receipt bookkeeping is distinct from financial state mutation.

The public [`native_balances`](../../crates/cec-wallet/src/native_balances.rs)
composition is `NativeNetwork::ordinary_balance_cache` followed by
`OrdinaryBalanceCache::{acquire,cached_view,publish}`. Hold one RAM cache per held
native account scope. The factory requires the actual operational `SelectedOwner`,
authenticated `AccountRoute`, original wallet/context, same native session and
selected network generation; method-only/observer/imported routes do not gain an
operational owner. An already normally admitted recovered/shared owner may use the
same existing route; no recovery permit is broadened.

`acquire` requires the actual managed client and current native trust before and
after the read, validates the returned account/cut, and finishes through the native
publication gates. `cached_view` is pure RAM/token/session rendering. It carries
`LastVerifiedAtCut`, the original cut, and latest acquisition state separately.
Only explicit transient I/O/busy/deferred acquisition may retain last success;
invalid DATA, foreign context, rollback or authentication failure discards it.
Unknown is never replaced by zero. A cold/new session starts without cache history.

Explicit `publish` samples CURRENT and the authenticated network-store revision,
then checks native session/token before calling the host's publication closure.
Local or external A→B→A cannot revive an old token. The host must deliver native
lifecycle events and conceal copied values immediately on Lock; RAM rendering does
not watch external files. Cache revocation clears retained snapshots. Cached DATA
has no conversion to spend/approval/reservation-release authority. It starts no
provider, replay, proof, import, wallet reopening or automatic refresh.

S02 checks and exact execution scope are recorded in the
[S02 summary](https://github.com/echo28303/cec-support/blob/codex/w11-w15/reports/CEC-W11-W15/S02/SUMMARY.md).
S02 earns **`S02_ORDINARY_BALANCES_AND_FRESHNESS_PASS`** at the bounded offline
owning/native component scope recorded in [FOLLOWUP-01](https://github.com/echo28303/cec-support/blob/codex/w11-w15/reports/CEC-W11-W15/S02/FOLLOWUP-01.md).
The original failed cases and published S02 SUMMARY remain historical evidence.
The explicit S02-R1 amendment selects two narrow prerequisites and a fresh bounded
owning case; it does not resume or rewrite an old signed run:

- The existing offline B03 descriptor now selects the same v7 keyed representation
  at the genuine `CompletedReplay` producer and genesis-aware restore boundary.
  Live network admission remains disabled; historical v6 fixed-power and v7 keyed
  formats and the original operational-profile gates retain their meanings.
- A fresh protected original can use only the three exact R1 `case-01` through
  `case-03` custody/account leaves and the owner's subsequently selected `case-04`
  continuation. Selected custody supplies the authenticated
  original; a current component marker binds that same original to its isolated
  worker namespace. Paths confer no custody or signing authority. The host mounts
  the marker, pinned executable/libraries and disposable tmpfs invocation graph;
  the worker admits only original-enrollment/local-record roles in this dialect.
- The source-owned owning fixture now initializes and enrolls the actual Catalog-
  derived owner whose genesis allocations are collected. Its effect-inert read
  actor calls the production collector on that store, and uses the public native
  factory, managed client, `acquire` and `publish` with independently selected trust.
  Method-only DATA tests remain separate and cannot qualify this positive.

The fixture stays ignored by default. Execution requires an explicitly selected
fresh case, actual immutable observer/worker/test pins and the original bounded
clock. The inert protected-worker probe precedes signing/enrollment and creates no
original or backend credential. Case-04 completed genuine certification and F11/H12
history; its same-clock read continuation completed CEC999/token1400 accounting,
spent-lock preservation, invalid-association refusal and the connected public
factory/acquire/publish positive. The initial failing invocation remains FAIL; no
additional proof, header, key or enrollment was created by its read continuation.
The corrected fixture completes required financial handovers through existing
guarded durable writers at each epoch boundary before admitting a Transfer proof.

Owning and native evidence must remain distinct from current live freshness and
whole-wallet qualification. S03 extends the observation below; authenticated asset
acquisition and remaining GUI consumers remain later.

### Restrictions

S03 implements an optional `OrdinaryBalances::restrictions` attachment through
[`restricted_holdings`](../../crates/cec-wallet/src/restricted_holdings.rs).
**Implemented and demonstrated at bounded offline component scope.** The ordinary
asset partition and `restricted_included=false` retain their S02 meanings; inspect
the separate attachment for supported restricted value. Absent attachment means
not acquired, never zero. The same attachment is exposed by `OrdinaryBalanceView`;
there is no second cache, session authority, ledger or renderer inventory export.

The resident `WalletV2::balances_with_restrictions` first binds the supplied genesis
ledger to the selected runtime context, genesis and descriptor. It captures the
owning cut, calls the ordinary collector, obtains restricted facts, then rechecks
private generation, selection, scan floors and context before returning one result.
The existing `PndrOwnerBackend` OrdinaryBalances read dispatch selects this collector
with `pndr-local-network-candidate`. It retains the S02 managed client, response
bounds and public factory/acquire/publish path. Mixed cuts and hard ownership or
history contradictions refuse; transient last-success retention preserves the
entire original cut. Cached display performs no new owning scan or CURRENT poll.

[`dpos_inventory`](../../crates/cec-wallet/src/dpos_inventory.rs) factors typed facts
from its existing complete owning audit instead of decoding diagnostic JSON.
Supported monetary profiles require that audit's genuine accepted openings,
owner/nullifier/commitment, context/profile, lineage and covered inventory checks.
Only current private claim outputs are valued with
[`State::owned_assets`](../../crates/cec-ledger/src/staking/monetary_state.rs);
authenticated `claim_spent` ancestors contribute no current restricted value.
Original locks remain retained, including spent sources. Pending/result records
are not additional rights. Ordinary realized payouts count only through S02;
reserved ordinary inputs remain a partition, and proposed change is absent.

`StakingHoldings` has at most 256 current positions, each containing only class,
exact `EconomicValue` and lock status, plus the spent-claim count. It exposes no
opening, nullifier, source association, witness, owner key, path or diagnostic
hash. `Quanta`, `atoms` and `carry_quanta` use canonical decimal strings, including
nested/optional values. Shares are not backing. Native CEC payment precision stays
zero; Q=4096 economic quanta per atom is taken from the owning implementation.
Checked u128 portfolio sums normalize quanta once, preserving carries across rows;
they do not reuse the finite per-position Units cap as a portfolio cap.

`staking_claims=CompleteAtCut` means the covered accepted private claim inventory
passed, including a verified empty inventory. Unsupported profile valuation yields
`Unsupported` with `staking=None`. Unadopted reserve/commission rights, swaps,
vesting and other families remain explicitly `Unsupported`; offers, schedules,
expected payouts and conditional counterparty funding supply no balance here.
`known_cec_subtotal` combines only ordinary CEC and supported current claims at one
cut. Discovery remains Unknown and this subtotal is never complete wallet wealth.
Stale acquisition is distinguished by the existing cache status; no partial or
hard-invalid collection is published as an empty complete family.

[`holding_advice::transfer_fee_advice`](../../crates/cec-wallet/src/holding_advice.rs)
provides pure Transfer funding DATA. The native caller must capture/recheck an
actual same-owner `FeeEstimate` acquisition at the balance cut and supply its
`estimate_cut` in `TransferFeeSelection`, plus independently selected wallet,
cut, NAM context, policy, time, exact intent legs and optional selected fee. A
serialized estimate or matching numeric height cannot establish this provenance.
The function checks the existing intent/debit projection and fee policy, current
estimate window, same complete cut and exact principal. It computes required CEC
as CEC principal plus selected fee, using only S02 `available_at_cut` CEC. Tokens,
reserved inputs, restricted backing, speculative payouts and other accounts cannot
fund that arithmetic. Missing policy, observation or fee returns the corresponding
unknown prerequisite; scope or integrity contradictions refuse. A supported explicit
zero offer promises no inclusion. Even a zero shortfall returns
`RequiresSpendingReview`, never spending or receiving permission.

Unlocked `NativeNetwork::cached_view` remains independently available for network
metadata without complete balance or chain observation. Its session/Lock gate
still applies. Financial effects retain current chain trust, owner authority,
protection, input selection, maturity/profile and exact approval checks; advice
cannot call or bypass them. No receiving-readiness claim, W23/W24 action engine,
live staking/swap campaign or public activation is introduced. S03 normal DATA and
fresh genuine owning checks are selected separately; their final evidence scope
belongs in the S03 support summary, with any untested required join left explicit.

S03 earns **`S03_RESTRICTED_HOLDINGS_AND_ACTION_AVAILABILITY_PASS`** at the
bounded scope in the [S03 report](https://github.com/echo28303/cec-support/blob/codex/w11-w15/reports/CEC-W11-W15/S03/SUMMARY.md).
Ten normal no-fault consumer checks pass. The fresh S07 scripted component's
actual H20 owning view passes the combined collector with a genuine ordinary
redemption payout, five spent ancestors excluded and two current claims, including
Mature carry. It also exercises actual same-cut fee estimation and the exact
result through managed IPC and native cache/publication lifecycle checks.
That last native attachment test is method-only; unchanged operational
factory/current-trust/public acquire evidence is reused from S02 at its recorded
scope. No live freshness, all-origin wealth or staking/swap service is qualified.
The initial S03 helper-pin failure remains retained; no old pin or case was reset.
The 256-position bound applies only to this display acquisition; recovery and
other existing inventory consumers retain their original limits and behavior.

### Assets

[`Registry`](../../crates/cec-nam/src/registry.rs) and the
[supply records](../../crates/cec-nam/src/supply.rs) provide full asset identity,
authenticated context, precision, issuer, policy and counters. S04 joins CEC,
actually held full asset IDs and deliberate protected follows. Follow/unfollow
changes neither admission nor holdings. The registry does not authenticate arbitrary
friendly names/tickers/logos; show unavailable/generic/full-ID labels and provenance
unless a qualified source exists. Names never merge asset identity or networks.
Reuse bounded activity references and expose only currently supported actions.
Issuer information is not possession of issuer authority: restricted existing
powers still require independent authenticated ownership and profile support.
No price feed, arbitrary enrichment or new issuer workflow is selected.

### Personal records

[`PersonalValue`, `PersonalMutation`, `PersonalResolution`](../../crates/cec-wallet/src/personal_records.rs),
[`NativeWallet::{open_personal_records,personal_records,mutate_personal_records}`](../../crates/cec-wallet/src/native_personal_records.rs)
and [`PersonalSync`](../../crates/cec-wallet/src/personal_sync.rs) own protected
optional metadata, causal history, conflicts, tombstones and manual encrypted-file
sync. Contact currently contains one recipient/identity and advisory provenance;
Preference currently contains Appearance. Multi-destination grouping, favorites,
contact-specific private notes, search and remembered Hide Amounts remain future
work. Saving is explicit; one-off payment use must not auto-create a contact.

S05 reuses those stores and bounds. Each destination remains independently accepted
through the trust owner; grouping by nickname never combines authority. Removing
optional data preserves financial/trust originals, causal conflicts and tombstones;
there is no archive or inferred blocking policy. Account sharing between independent
wallets does not share personal metadata. Sync/import does not establish trust or
financial consent. Any required active-format change needs a narrow coordinated
cutover: preserve historical bytes, refuse unsupported input without reset or silent
conversion, and avoid a speculative migration framework.

### Recipient trust

Internal [`pndr_contact_runtime`](../../crates/cec-wallet/src/pndr_contact_runtime.rs)
(`verify_contact`, `lookup_contact`, `selected`, `revalidate_current_policy`) and
[private contact history](../../experiments/pndr-private/src/contacts.rs)
(`ContactState`, `OwnerTrustEvent`) own signed identity/policy validation,
monotonic floors and original journal evidence. S06 composes exact first-use and
changed identity/destination acceptance; independent comparison is optional.
Authenticated routine maintenance is automatic only within accepted bounds.
A root signature alone does not silently accept a new destination, nor can a
nickname, imported record, sync or UI flag appoint recipient trust. Retain original
uncertain contact/control operations and current policy revalidation.

### Receiving

[`NativeSetup::receiving`](../../crates/cec-wallet/src/native_setup.rs) is currently
Create-only. It requires actual `ReadyToReceive` protection from the owning
[`pndr_owner_setup`](../../crates/cec-wallet/src/pndr_owner_setup.rs) enrollment,
reads the original receive-bundle and reveals it through the native secret-output
boundary. Root allocation or a bare key is not readiness. S07 must project bounded
authenticated public receiving details and policy with genuine origin limits;
it must not serialize custody, entire setup objects, private paths or bearer grants.
A reusable account/network identity is not a permanent mainnet namespace or a
freeze of DevV1 derivation. Changed destinations still need S06 acceptance.

### Requests

[`pndr_api::Command::{CreateRequest,InspectRequest,DismissRequest}` and `RequestView`](../../crates/cec-wallet/src/pndr_api.rs)
are real command/data seams. Internal
[request runtime](../../crates/cec-wallet/src/pndr_request_runtime.rs),
[worker](../../crates/cec-wallet/src/pndr_request_worker.rs),
[mailbox](../../crates/cec-wallet/src/pndr_request_mailbox.rs),
[workflow store](../../crates/cec-wallet/src/pndr_workflow_store.rs),
[private requests](../../experiments/pndr-private/src/payment_requests.rs) and
[signed contact grammar](../../crates/cec-crypto/src/pndr_contacts.rs) own validation,
request identity, durable originals and payer-specific delivery.

The current request is payer-bound: CreateRequest requires `root_hex`, RequestView
has `payer_root_hex`, and signed `PaymentRequestBody.intended_payer` plus envelope
payer context are required. `PNDRS25R\x02` encodes the actual payer key. **S08 requires
a genuine strict versioned any-payer and explicitly restricted-payer extension**
through signatures, context validation, native runtime and durable original handling.
A null/zero payer, UI wildcard or permanent Unsupported result cannot satisfy it.

Current local Approved→Paid follows the associated original command's
`FinancialState::VerifiedFinal`; it is not receiver fulfillment by arbitrary payers.
S09 must preserve same-payer duplicate handling through the sole writer/journal,
exact request, payer authority and original command. Restart, expiry, lost replies
or missing ACK retain/reconcile that original; no network-wide once-only promise.

**S09 design dependency:** `pndr_contact_runtime::payment_memo` retains quote memo
bytes; current NAM output payloads carry no request reference. A reviewed genuine
pre-payment association must bind the request to the actual finalized output and
receiver import, preventing reassignment of an unrelated receipt. Equal asset/amount,
a signed sidecar, encryption or a payer assertion alone cannot establish Paid.
Keep uncorrelated fulfillment Unknown. New consensus/proof/identity construction
needs separately selected scope/review; S00 adds none. This gate does not prevent
independent slices or excuse missing payer-local safeguards.

### Sharing

S10 reuses native input/draft/preview, existing authentication and lifecycle owners.
It must bind compact references to exact context, intended identity and complete
content digest, bound resolution, independently authenticate fetched data, and keep
full-package alternatives. A resolver is not a trust root. Deliberate file/link/QR
intake produces only an unapproved account/network proposal; it cannot switch
networks silently, overwrite an unfinished draft, modify an approved original,
auto-pay or become a generic signing bridge. No public resolver service, camera,
GUI adapter or directory is selected in S00.

### Privacy

S11 composes installation-local Hide Amounts with exact visible native reviews.
Locked receiving is an explicit off-by-default opt-in for an exact account/network,
with a reviewed minimal public-field allowlist. It must not retain an unlocked
session or expose keys, balances, notes, contacts, private paths, grants, approvals
or request history. Relevant scope/policy changes invalidate or visibly stale that
projection; old public details promise no live service readiness. Existing Lock,
sleep/close and cleanup guards remain. Restoring/synchronizing metadata cannot
transfer another installation's display opt-in consent.

## Account origins, storage and recovery limits

| Origin | Existing supported boundary | Missing or guarded scope |
| --- | --- | --- |
| Original Derived | Authenticated original allocation and protected setup; `AccountRoute::authenticate` joins the actual allocation receipt via `network_account_binding` and `AllocatedAccount::authenticate`. | Catalog presence alone is neither routing nor complete balance/readiness. Full current context and owner checks remain required. |
| Imported spending | Selected spending import and owning retained custody exist at their recorded supported scope. | Current native network route requires an original allocation receipt; imported routes and general imported financial recovery are unsupported here. Do not synthesize them from a Catalog row. |
| Imported viewing | Inactive observer custody with explicitly exported delivery/READ/DISCOVER scopes. | No spending, complete wealth or current available balance from selected outputs without complete spent/all-origin coverage. Unknown is explicit. |
| Recovered original Derived | Staged/recovered-master and shared adapters retain their original supported recovery path. | FENCE, current history, independent factors, explicit Start and actual surviving services/material remain separate; no automatic general imported route or whole-wallet recovery. |

The [account bridge](ACCOUNTS.md), [network route implementation](../../crates/cec-wallet/src/native_network_store.rs),
[recovery contract](RECOVERY-PACKAGE.md), [restoration](RESTORE.md) and
[W06 recovery limits](W06-W10-BACKEND.md#dependencies-inherited-limits-and-next-boundary)
own details. FullWallet v3 excludes the separately required `PNDRW09EV1` /
`CECRXE01` receiver endpoint adjunct. Drafts, selections and original routes stay
local-only, outside portable backup and personal synchronization. Manual metadata
sync is not automatic delivery. Backup revision/capacity constraints, actual owning
saved-file verification and independent opening material remain; no automatic
retention deletion or unattended unlock is implied. Validator private signing
history and external-chain keys/history are separate recovery dependencies.
**Whole-wallet recovery remains PARTIAL.**

## Six residual original scopes

| Original question | Preserved residual and reentry trigger |
| --- | --- |
| O-W12.06 | Exact copy does not close speech/accessibility (O-W29.05) or complete W21 history export; revisit in those later scopes. |
| O-W14.04 | Partial/overpayment, withdrawal and expiry UI scope remains PARTIAL / SOURCE_NEEDED; recover E02 before freezing that contract. No invented cancellation or partial-settlement policy. |
| O-W14.06 | Full offline/expired-policy receiving remains PARTIAL / SOURCE_NEEDED; recover E02. A locked public projection is narrower. |
| O-W15.04 | Unsolicited contact content/spam/rendering remains PARTIAL / SOURCE_NEEDED; recover E02 before any such feature. |
| O-W15.05 | Blocking remains PARTIAL / SOURCE_NEEDED; optional-data removal does not define it. Recover E02, then ask only a genuine remaining policy question. |
| O-W15.06 | Public usernames/directories remain PARTIAL / SOURCE_NEEDED and unselected; recover E02 before a new policy question. |

E01/E02 recover missing source, not new votes or instructions to repeat known
answers. L-W15.02 means first-use acceptance (O-W15.01); L-W15.04/.05 mean multiple
destinations and search/favorites/notes (O-W15.02); L-W15.06 means optional-data
removal (including O-W15.05), not directory approval. Device retirement stays
removed; inheritance and PNDR economics stay deferred.

## Planned slices and stop boundaries

Dependencies below are from the master SLICES.json, not authorization to run them.
S01 is implemented at pure library/component scope. S02 has the implemented
bounded read path and bounded owning/native acquisition evidence above. S03 has
implemented restricted observations/advice with bounded offline component evidence. S04–S12
remain **PLANNED / NOT_RUN** and require their own selected packets.

| Slice | Required predecessors | Outcome |
| --- | --- | --- |
| S01 | S00 | Implemented: pure exact amounts, parsing, formatting and copy |
| S02 | S00, S01 | Implemented bounded ordinary read; native acquisition demonstrated at offline component scope |
| S03 | S01, S02 | Restricted attachment and CEC advice implemented; bounded offline checks PASS |
| S04 | S01, S02, S03 | Authenticated assets/detail |
| S05 | S00 | Protected contact organization |
| S06 | S05 | Exact recipient acceptance/maintenance |
| S07 | S00, S04, S06 | Reusable receiving details/full packages |
| S08 | S01, S06, S07 | Any-payer/restricted signed requests |
| S09 | S02, S08 | Fulfillment association and same-payer safeguards |
| S10 | S06, S07, S08 | Compact authenticated sharing/intake |
| S11 | S01, S02, S05, S07 | Installation display privacy |
| S12 | S01–S11 | Normal native host composition and honest handoff |

S05 may later proceed under separate selected authority and coordinated
file/build ownership. Missing normal-build capability blocks dependent paths;
unresolved current context, ownership, trust, monetary/privacy/signing/recovery
guarantees stop the affected consequential action. Continue independent authorized
work. Never waive a guard to produce a green build or feature label.

W10 S13/S14 remain **DEFERRED / CONDITIONAL_NOT_READY / NOT_STARTED**. The
[G1–G7 register](PREGENESIS-RECEIVING.md#prerequisite-and-decision-register) remains
separate: G1 derivation, G2 unfunded control, G3 enrollment, G4 launch authentication
and G5 allocation/delivery/recovery are OPEN; G6 participation is intentionally
undecided; G7 public execution is disabled/not selected. Review/operator roles stay
as recorded. Linux/password evidence does not qualify Windows/macOS, physical
factors, OS lifecycle, camera or GUI. W16–W24 workflows, broad accessibility,
permanent mainnet identities, public deployments and whole-wallet recovery closure
remain later. Preserve historical w6s3/w6s5/contact/control UNKNOWNs, locks, originals,
closed clocks, failed diagnostics and worker pins. Main ancestry does not adopt
branch-only DPoS/swaps features or renew any run allowance.

## S00 construction result and evidence reuse

The unchanged full [native host example](../../crates/cec-wallet/examples/native_backend_handoff.rs)
compiled successfully as a standalone ordinary path-dependency consumer on Linux,
with both `wallet-accounts-candidate,pndr-local-network-candidate` active and no CEC
`local-fault-tests`. The scratch workspace excludes wallet dev-dependency feature
unification; the substantive cfg-gated host functions were included. This is
**CONSTRUCTION_ONLY**; its binary/functions were not run. Compiler artifact records
match the selected source, actual features and release profile. The support summary
records locks, cache reuse and exact output identity.

Both reported candidates from `24ab2b7874c14197267e9299bd63a5b2578b3950` were
inspected and **not needed for this consumer**: the selected ledger feature already
enables crypto's private candidate, and the local-network feature enables all four
B10 authorization methods. No manifest/genesis/source-lock correction was applied;
the separate swaps-freshness exposure hunk and financial changes were not imported.
Other feature combinations remain unqualified here.

The [S15 report](https://github.com/echo28303/cec-support/blob/c0a7507d699e974a20d21093943962265eefbdba/reports/CEC-W06-W10/S15/SUMMARY.md)
is **REUSED_RECORDED_SCOPE**: two top-level Linux/password local host tests and
an explicitly executed fresh child cover its own custody/CURRENT/Lock/reopen path;
its example service/FENCE/restore/hardware/financial functions were construction-only.
Earlier financial/recovery/platform evidence remains at each linked recorded scope.
No S15 campaign, historical wallet state, provider, chain, signer, payment, physical
factor or GUI ran in S00. No managed artifact, private runtime root or clock was
selected. Simplification is reuse of the unchanged host and owning primitives,
with one maintained map and one support summary. S00 stopped before S01; the
separately selected S01 stopped before S02. S02 closed its ordinary-only component
scope; separately selected S03 stops before S04. The remaining whole-wallet,
platform and successor-slice gaps above stay explicit.
