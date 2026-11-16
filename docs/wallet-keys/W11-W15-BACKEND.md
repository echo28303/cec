# W11–W15 native backend foundation contract

## Selection and evidence

S00 establishes this implementation map and a normal Rust host preflight. The
foundation target is a trusted native host, bounded private projections and the
existing sole financial engine. **Thirty mapped records are not thirty delivered
features. S01 supplies exact amounts; S02 adds the bounded ordinary-owner read
path below. S03 adds restricted observations and CEC funding advice; its bounded offline owning/transport/native-attachment checks passed. S04 implements assets/detail, local follows and bounded activity; bounded offline checks passed, including corrected issuer-review publication in case-02. S05 adds protected contact organization, native private search and same-wallet manual sync. S06 adds exact native recipient acceptance, signed maintenance and protected cold-reopen evidence; S07 adds the original receiving read and full public-package verifier, with genuine protected owning/cold evidence at read-only retained scope; S08 implements explicit signed AnyPayer/restricted requests with genuine protected owner signing/cold reopen and normal native proposal intake PASS at bounded local scope; S09 adds payer-local durable duplicate protection and R2 demonstrates internal receiver correlation at bounded offline scope. S10 adds compact authenticated references and protected unapproved intake as described below. S11 adds protected installation-local privacy and qualified public receiving after Lock. S12 composes the bounded native foundation described below.**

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
The [S06 report](https://github.com/echo28303/cec-support/blob/codex/w11-w15/reports/CEC-W11-W15/S06/SUMMARY.md)
records actual signed acceptance, maintenance, cold reopen, refusals and paired
topic publication; it does not qualify GUI, live-chain or financial execution.

Evidence labels: **CONSTRUCTION_ONLY** means compiled callable composition without
executing its functions; **REUSED_RECORDED_SCOPE** means earlier execution at its
original report's scope; **PLANNED** means required later implementation;
**PARTIAL/BLOCKED** names an unresolved dependency; **NOT_RUN** means no execution.
An integrated ancestry or successful compilation is not combined runtime evidence.
Todd owns product/policy choices; each selected session owns its bounded slice.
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
S04 implements the asset read, local visibility preferences and advisory hooks below;
its bounded offline checks passed, including corrected issuer-review publication
in fresh case-02. S05–S11 implemented their bounded owning paths; S12 distinguishes newly executed integration from reused financial evidence.
GUI and later roadmap work require separate selection.
Recorded choice labels and scopes are unchanged.

| Live ID | Recorded choice | Exact approved scope | Existing owner/reuse | Remaining work / planned reentry |
| --- | --- | --- | --- | --- |
| L-W11.01 | A | available balance first, total holdings accessible. | [Funds](#funds) | S02 bounded ordinary read and offline native acquisition; S03 same-cut known CEC subtotal implemented, bounded offline checks PASS; no whole-wallet total. |
| L-W11.02 | A | expandable accounting explanation for reservations, awaiting-availability, staking, swaps, other restrictions. | [Restrictions](#restrictions) | S02 whole-input ordinary reservations; S03 accepted staking-claim explanation implemented, bounded offline checks PASS; swaps/vesting/other families unsupported. |
| L-W11.03 | A | last-verified amounts visible with explicit freshness/coverage qualification. | [Host / funds](#host-and-observation) | S02 coherent cut and last-success RAM cache implemented; positive operational acquisition demonstrated at offline component scope. |
| L-W11.04 | A | independently safe operations during partial synchronization, guarded otherwise. | [Host / restrictions](#host-and-observation) | S03 preserves independently safe unlocked metadata and current financial guards; CEC funding prerequisites implemented, bounded offline checks PASS. |
| L-W11.05 | C | asset amounts only initially; no fiat pricing. | [Amounts / assets](#amounts) | S01 exact scalar and S02 ordinary per-asset read; S04 asset facts implemented, bounded offline checks PASS; no fiat. |
| L-W11.06 | A | remember per-installation Hide Amounts preference; exact financial reviews remain visible. | [Privacy](#privacy) | S11 encrypted installation preference and native redaction; S12 setting/cold persistence, with S11 display evidence reused. |
| L-W12.01 | Prior protocol fact; no new vote | native CEC precision zero; one CEC equals one atomic unit. | [Amounts](#amounts) | Precision-zero CEC boundary implemented in S01. |
| L-W12.02 | B | full grouped numbers by default, no compact abbreviations. | [Amounts](#amounts) | Full-digit grouped formatter implemented in S01. |
| L-W12.03 | A | preserve exact meaningful decimal digits, omit unnecessary trailing zeros for assets allowing fractions. | [Amounts / assets](#amounts) | Exact conversion/registry selection implemented in S01; S04 authenticated asset collector implemented, bounded offline checks PASS. |
| L-W12.04 | A | full numeric amount entry and strict parsing; no K/M/B/T shorthand initially. | [Amounts](#amounts) | Strict full-numeric parser implemented in S01. |
| L-W12.05 | A | monetary arithmetic in local native backend, exact monetary strings at frontend boundary. | [Amounts / host](#amounts) | S01 exact scalar; S03 exact restricted quanta/atoms/carry strings implemented, bounded offline checks PASS; S12 executes signed request amount parsing; other adapters retain their individual evidence. |
| L-W12.06 | A | copy ungrouped exact amount by default, explicit amount-with-asset alternative. | [Amounts](#amounts) | Both exact copy forms implemented in S01; original accessibility/export scope remains open. |
| L-W13.01 | A | CEC, actually held assets and user-followed assets, not every admitted asset. | [Assets / personal records](#assets) | S04 held/followed union and protected installation-local follow preference implemented; bounded offline checks PASS. |
| L-W13.02 | B | familiar names ordinarily, identity detail emphasized on unfamiliar/conflicting assets and always inspectable. | [Assets](#assets) | S04 full-ID identity and truthful unavailable friendly metadata implemented; bounded offline checks PASS. |
| L-W13.03 | A | authenticated asset information; no arbitrary enrichment initially. | [Assets](#assets) | S04 verified-registry fact projection with unavailable friendly metadata implemented; bounded offline checks PASS. |
| L-W13.04 | A | asset balance, activity, supported actions first. | [Assets / host](#assets) | S04 balance/detail, separately acquired bounded activity and advisory hooks implemented; earlier bounded checks retained; corrected issuer-review confirmation PASS at bounded offline scope; S12 reuses these authenticated cuts; its receiver fixture does not collect assets. |
| L-W13.05 | A | guided CEC fee shortfall handling within Send, without automatic conversion or cross-account funding. | [Restrictions / assets](#restrictions) | S03 exact CEC funding advice implemented, bounded offline checks PASS; S04 same-cut wrapper and explicit no-intent prerequisite implemented, bounded offline checks PASS; complete Send remains PLANNED. |
| L-W13.06 | A | restricted issuer management with existing protocol powers and authenticated issuer authority. | [Assets](#assets) | S04 exact-request protected issuer advice implemented for existing review; corrected positive/publication confirmation PASS in case-02. |
| L-W14.01 | A | receiving details first; optional exact payment request. | [Receiving / requests](#receiving) | S07 receiving and S08 exact signed request APIs implemented; owning checks are recorded in their support reports. |
| L-W14.02 | A | one reusable receiving identity per account/network with authenticated receiving-policy updates. | [Receiving / trust](#receiving) | S06 authenticated exact-destination maintenance implemented; S07 original receiving projection and protected owning/cold checks PASS at retained offline scope. |
| L-W14.03 | A | fixed-amount requests usable by any payer, optional payer-specific restriction; requires explicit backend extension from payer-bound model. | [Requests](#requests) | S08 explicit signed modes, protected runtime/durability and unapproved native intake implemented. |
| L-W14.04 | A | tracked fulfillment and same-payer duplicate protection, no network-wide single-payment guarantee. | [Requests](#requests) | S09: durable same-payer originals; R2 genuine native receiver association/import/cold evidence passed at bounded offline scope. Internal read-only evidence; no receiver GUI/Paid writer (W14.04 product scope remains PARTIAL). |
| L-W14.05 | A | compact authenticated QR/share references; complete-package alternatives; verify resolver data independently. | [Sharing](#sharing) | S07 complete signed public packages implemented; S10 compact supplied resolution and protected unapproved draft; S12 invokes them. Camera/resolver UI remains deferred. |
| L-W14.06 | A | optional explicitly scoped locked-screen receiving details, off by default, without exposing wallet secrets. | [Privacy](#privacy) | S11 off-by-default public RAM projection; S12 actual Lock/cold integration, services NotChecked. |
| L-W15.01 | A | explicit save; one-off payments do not auto-add contacts. | [Personal records](#personal-records) | S05 explicit protected save and non-authoritative native actions implemented; bounded checks recorded in S05 report. |
| L-W15.02 | A | user accepts exact first-use recipient identity, independent comparison optional. | [Recipient trust](#recipient-trust) | S06 exact native signed-recipient review and protected acceptance implemented; scoped checks in S06 report. |
| L-W15.03 | A | authenticated routine maintenance automatically; changed identity/destination requires explicit acceptance; independent comparison optional. | [Recipient trust](#recipient-trust) | S06 owning path limits routine maintenance to accepted destinations; changes require exact native acceptance. |
| L-W15.04 | A | one contact may group multiple independently accepted receiving destinations. | [Personal records / trust](#personal-records) | S05 full-identity advisory grouping implemented; S06 each root/destination requires independent exact acceptance. |
| L-W15.05 | A | search, favorites, private notes; no groups/tags initially. | [Personal records](#personal-records) | S05 bounded private search, favorites and notes implemented; no groups/tags. |
| L-W15.06 | A | remove optional contact data, preserve original financial/trust and conflict evidence; no archive. | [Personal records / trust](#personal-records) | S05 terminal optional-data removal preserves originals/conflicts; S06 trust originals remain in the separate protected financial owner. |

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
uses ordinary production dependencies and deterministic DATA fixtures. Portfolio
acquisition evidence is scoped below. S04 asset acquisition is implemented below
with bounded offline checks PASS; additional family adapters (S12), GUI integration and
complete locale/speech/export remain later work. No fiat service is selected.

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
whole-wallet qualification. S03 extends the observation below. S04 implements
authenticated asset acquisition with bounded offline checks PASS; GUI consumers remain later.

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

S04 implements [`assets`](../../crates/cec-wallet/src/assets.rs), the
`TypedRuntimeCommand::Assets { selection }` private read and `RuntimeClient::assets`.
`AssetReadSelection` contains sorted full followed IDs, one optional explicit
`detail` and an optional exact existing `SupplyRequest` in `issuer_request`.
`AssetSnapshot` contains rows/detail, optional owning-cut `issuer_advice`, the NAM
context digest and the original `OrdinaryBalances` cut/coverage with S03 restrictions. `WalletV2::assets`
acquires the current `VerifiedIncremental::nam_registry` once and uses the same
ordinary/restricted scan, then rechecks selected history and private generation.
`AssetSnapshot::project` is structural DATA computation, not an authentication
factory; arbitrary decoded registry/response JSON cannot install trusted native data.
The earlier bounded normal-library/offline native-component results remain at
their recorded scope. Corrected issuer-review advice and positive native
publication await fresh case-02 confirmation; the earlier whole-S04 PASS claim
does not establish this corrected path. The
[S04 report](https://github.com/echo28303/cec-support/blob/codex/w11-w15/reports/CEC-W11-W15/S04/SUMMARY.md)
retains execution history and limits.

Rows are the deduplicated union of CEC, positive ordinary holdings (including
reserved value) and explicit follows. Spent-only history and unrelated admitted
registry tokens do not enter the default list. Unfollowing never removes held
assets or CEC. A bounded explicit detail lookup does not add all registry assets.
Unknown follows are deliberately retained as `AssetFacts::Unresolved`, with no
invented precision, issuer, admission or zero holding. An admitted unheld row has
local zero only because the same-cut ordinary enumeration is complete; discovery
stays Unknown and unavailable acquisition never becomes an empty complete list.

`AssetFacts::Native` projects CEC's actual `NativeSupply`; it has no synthetic token
issuer. `AssetFacts::Token` projects precision, current issuer, policy, lifetime
issued, burned, outstanding, authority nonce and optional next nonce through the
owning checked supply methods. Lifetime-cap remaining headroom subtracts lifetime
issuance; burning does not restore it. `IssuerManaged` has no policy cap, while
arithmetic still has checked finite bounds. Every monetary value, including nested
caps and totals, uses canonical exact strings. `AssetMetadata::ProtocolCec` supplies
CEC's protocol label; other friendly names/tickers/logos remain unavailable and
`AssetRow::label` uses `asset:<full lowercase ID>`. The full ID stays inspectable.
Following is visibility preference, not branding, issuer endorsement or recipient
trust. No price feed, URL/image fetch, enrichment or same-label identity merge exists.

[`NativeNetwork::asset_cache`](../../crates/cec-wallet/src/native_assets.rs) creates
an opaque `NativeAssetCache` for the actual operational `AccountRoute`, native
session, full context, detail selection and protected follow revision. Explicit
`acquire` uses the bound managed client, checks current chain trust before/after
IPC and validates the ordinary cut. `cached_view` is RAM-only and performs no
collector work or CURRENT polling; `publish` owns final native checks. Failed or
foreign account/context/cut responses, changed detail/follow revision, local or
external A→B→A and Lock cannot restore late private data. Last verified values
retain their original acquisition freshness; host-owned copies must also be
concealed on Lock. These observations establish no complete wealth or aggregate
spendable balance.

Follows use the existing protected
[`NetworkStore`](../../crates/cec-wallet/src/native_network_store.rs), rather than
portable personal records or a new file/database. `NativeNetwork::{followed_assets,
cached_followed_assets,set_asset_follow}` require the existing unlocked session and
selected view token. `set_asset_follow` takes the original operation ID and full
AssetId; the store's exact-intent reconciliation/CAS and selected/candidate protocol
preserve drafts, selection and original routes. Exact retry reconciles its original;
conflicting reuse or a stale writer refuses. Missing/corrupt initialized state is
not recreated. Absent/empty optional `follows` omits the field, preserving old-shape
canonical bytes and originals. A fresh child reauthentication is the required cold
reopen evidence; a retained source handle/key is insufficient. The normal external
consumer passed this cold-child check against the same saved encrypted preference.

The follows are scoped to this custody installation and complete runtime context;
they may apply across its accounts without granting account access. They are absent
from portable FullWallet and PersonalSync. The trace is explicit:
[PersonalSync envelope](../../crates/cec-wallet/src/personal_sync.rs) carries a
`PersonalSnapshot` and its six selected sync families, while
[`PersonalValue::Preference`](../../crates/cec-wallet/src/personal_records.rs)
contains Appearance only. Both own-only and origin-aware
[`protected_capture`](../../crates/cec-wallet/src/protected_capture.rs) obtain
`personal_snapshot()` and construct
[`wire::CurrentPayload`](../../crates/cec-wallet/src/wallet_recovery_package/wire.rs)
from derived custody, imported factors and that personal snapshot; none reads the
local NetworkStore body. Restoring to a fresh destination therefore infers no
follows. This local-only recovery limit is intentional in S04.

Bounds refuse exhaustion without truncation, eviction or pruning: 128 follows per
installation, at most eight represented runtime contexts, at most 385 asset rows
(CEC + 256 ordinary assets + 128 follows), one optional detail, and the unchanged
16,384-note scan bound. NetworkStore retains its 256-operation history, 768-KiB body
and 1-MiB encoded-record bounds; private IPC responses remain bounded at 128 KiB.
The first applicable limit can refuse before the maximum row count is reached.

[`asset_activity`](../../crates/cec-wallet/src/asset_activity.rs) filters one existing
bounded Activity response through `RuntimeClient::asset_activity` or
`NativeAssetCache::activity` for the explicit detail. The latter rechecks its
account/session/context/follow revision and current trust at publication. Original
`ActivityItem` identities, all multiasset legs, supply/contribution data and unknown
incoming fee remain intact. Associations cover matching full-ID payment legs and
supply records, explicit CEC contribution funding and outgoing CEC fees; opaque
contribution-target commitments disclose no token ID. Filtering preserves scanned
count, original cursor and continuation even when no rows match. Coverage is always
`BoundedScannedPage`, provenance `SeparateOwnerActivityAcquisition`; it is not
coherent with the asset balance cut, complete history, sender identity or a balance
sum. There is no scan-to-exhaustion or W21 history/export implementation.

[`asset_actions`](../../crates/cec-wallet/src/asset_actions.rs) returns typed advisory
DATA. `AssetRow::issuer_management` reports CEC not applicable and tokens
`RequiresExactRequest`. The existing `NativeWallet::preview_command` supports
ordinary `Supply` commands; a review route already exists. Use
`NativeNetwork::asset_issuer_cache(wallet, session, account, request)` to bind the
full asset ID and one exact existing `SupplyRequest` into the selected acquisition.
An ordinary list/detail cache carries no inferred issuer-review positive.

The owning collector sets `AssetSnapshot::issuer_advice` at its authenticated cut.
The shared `inspect_issuer_request_at_registry` /
`ContactRuntime::supply_authority_at_registry` path reuses that acquisition's
verified registry for current issuer, profile, nonce/cap and exact-request checks.
WalletStore's read-only presence check validates the genuine protected
`NamAuthorityData` purpose/public key without exporting a seed or signing a probe.
A valid exact request with its required issuer key yields `CanOpenExistingReview`.
This permits navigation to the existing exact review only; it grants no approval,
signing, funding or burn-note ownership. Current exact approval, admission,
reservation, accounting and all owning checks still run at financial use.

`NativeAssetCache::cached_view` masks a retained positive as
`RequiresCurrentProtectedOwner`: RAM DATA cannot claim live issuer readiness.
Explicit `publish` rechecks the live chain/cut, native session and current selected
state before presenting `CanOpenExistingReview`. Wrong profile/request,
missing/wrong-purpose/current-rotated issuer key, viewing-only origin, stale trust,
lost custody/session and Lock cannot produce an enabled review hook. Register
requires separate admission authority and remains unsupported by this issuer hook;
the native issuer-cache factory refuses it. A public registry key alone proves no
possession, and holding CEC grants neither authority.

The original `NoQualifiedHostReviewRoute` conclusion was incorrect and is
superseded by this existing-route composition. Confirmation of the corrected
positive, refusal and publication behavior passed in fresh H0 and signed case-02.
The generic review exists; no approval, signature, reservation or submission is
created by this hook.
No S04 read dispatches a supply command or performs a signing probe.

`AssetSnapshot::transfer_fee_advice` delegates unchanged S03 arithmetic with exact
intent/fee selection, NAM context and acquisition-cut/policy bindings; only eligible
ordinary CEC funds the fee. Without that intent, `fee_prerequisite` returns
`RequiresExactIntentAndFeeSelection`. `receive_cec` returns only
`OpenReceivingDetails` navigation to the S07 native receiving acquisition; it
claims no ReadyToReceive and
performs no conversion, sponsorship or cross-account funding. Asset reads create
no financial intent, reservation, proof, signature, submission, reconciliation or
automatic refresh; follow mutations write their protected local metadata only.

Twelve normal no-fault consumer checks and the protected preference parent plus
fresh child passed. Four focused internal checks cover old canonical bytes,
interrupted follow reconciliation, purpose-bound key custody and contribution
associations. Fresh H0 case-02 verifies the actual registry/owner collector,
missing/wrong-purpose issuer, invalid request/profile and configured issuer positive
with zero headers/proofs. Fresh B03 case-02 passes H1/H5/H10 before protected owner
work, keyed H10 enrollment and independent H11 pin under authenticated 12000-ms/
five-block epochs. Its actual public exact-issuer factory/acquire publishes
`CanOpenExistingReview`, masks RAM advice and refuses stale-trust publication.
It uses one genesis-owner proof, eleven headers, zero transaction proofs and zero
financial intents. The exact case route retains original160, current custody,
worker-role, executable/library and no-network namespace checks; inert preflight
and exact-route refusals passed. Acquisition took 0.059339864 seconds; 32 RAM views
took 0.000010891 seconds with no CURRENT or collector work. These are component
observations, not a speedup or live-freshness result. Late selection, follow revision,
external A→B→A and Lock checks passed. Original case-01 and its source/report remain
retained; their route-absence conclusion and issuer acceptance claim are superseded.
Unchanged S01/S02/S03 evidence is reused only at its recorded scope. No GUI, live
provider/chain, financial execution, all-origin wealth or whole-wallet recovery
qualification follows.

### Personal records

[`PersonalValue`, `PersonalMutation`, `PersonalResolution`](../../crates/cec-wallet/src/personal_records.rs),
[`NativeWallet::{open_personal_records,personal_records,mutate_personal_records,search_contacts}`](../../crates/cec-wallet/src/native_personal_records.rs)
and [`PersonalSync`](../../crates/cec-wallet/src/personal_sync.rs) own protected
optional metadata, causal history, conflicts, terminal tombstones and manual
encrypted-file sync. S05 extends the existing Contact with omitted-default
`additional_destinations`, `favorite` and `private_note`. Existing primary recipient
and full operating identity stay immutable; grouping never substitutes another
identity for that original. Each additional destination retains its own recipient,
owner, network, configuration, profile and genesis. Eight total unique full
destinations are allowed, including the primary. The same root under a different
full context is a distinct advisory destination. There is no trust/acceptance flag.

Saving and editing use an explicit `PersonalMutation`; one-off recipient use,
quotes, previews and reading imported metadata do not create contacts. Names are
bounded to 256 bytes and private notes to 4096 bytes. New local edits refuse control
characters. Original old-shape names retain their historical decoding semantics
and exact-original retries; they are never rewritten. Default fields are omitted,
keeping old canonical v2 Contact bytes, revision identities and commitments exact.
New fields remain in the existing Contact sync family, not a seventh category.
The existing 16-KiB record, 128-record, 512-revision and 1-MiB snapshot caps apply
without truncation or eviction. Appearance remains local and Hide Amounts remains
future work. S04 follows stay installation-local NetworkStore data outside personal
sync and FullWallet personal snapshots.

`search_contacts` acquires the current authenticated selected snapshot and returns
at most the requested 1..32 rows, ordered by record ID. Query input is at most 256
bytes and control-safe. Matching is a deterministic Unicode-lowercased substring
of name or private note, with no normalization or external index. Empty query lists
contacts; optional favorites filtering tests the same matching alternative. A
matching unresolved conflict returns only its conflict marker and record ID, with
no chosen value/revision; callers obtain alternatives through sync's existing
private conflict detail. Any terminal deletion excludes the contact from search,
including competing stale edits. There is no unmatched-result count or diagnostic
note content. Views and destinations have redacted Debug implementations. Every
read/edit/search retains the native session, Lock and current-custody checks;
renderers must discard copied private views when the lifecycle changes.

Deleting optional data preserves financial/trust originals, causal alternatives,
resolutions and bundle receipts; there is no archive or inferred blocking policy.
Protected reopen, manual same-wallet sync and current FullWallet v3 personal codec
reuse their existing owners. Account sharing between independent wallets does not
share contacts. Metadata is advisory after import, sync or restore as well as local
creation. S06 keeps each destination's exact recipient acceptance and policy
maintenance in the existing protected trust owner. No contact action signs, pays, reserves or approves a payment.

### Recipient trust

[`NativeWallet::open_recipient_trust`](../../crates/cec-wallet/src/native_recipient_trust.rs)
opens the already initialized selected owner's existing encrypted `WalletStore`
for contact trust alone. It authenticates CURRENT and the original wallet/context/
seed bindings, retains the setup lease and issues no enrolled runtime, signer,
financial operation or spending capability. Missing initialization and recovered
operational material refuse; this opener does not reconstruct or initialize them.
Advisory personal/recovery inventory can read the authenticated initialization
context at height zero. Full capture/export retains its existing nonzero-height
requirement; this metadata correction grants no enrollment or recovery authority.

`recipient_contact_preview` authenticates the complete signed history through the
pinned contact-history worker and returns an opaque `ContactAcceptance` action.
`recipient_contact_display` presents the full root, owner and network/configuration/
profile/genesis, destination, signed policy/bundle/parent/generation, directory/
arrangement/locator, delivery/recovery generations and key digests, issuance/expiry
and exact history identity. Signature verification and the existing acceptance
state are separate. Independent comparison is optional; no human identity proof
is asserted. Presentation `ContactReview` DATA has no native authority. Contact
conflict and genuine expiry have distinct native/IPC errors; a worker that cannot
complete verification reports `ContactUnavailable` (IPC Deferred), never absence
or a fabricated unaccepted state. Malformed bytes and known worker verification
refusals remain hard refusals. Unavailability does not clear saved acceptance.

An explicit native ordinary approval of `authorization_preview()` is consumed by
`accept_recipient_contact`. The owner reauthenticates signed history and checks
every reviewed fact before one atomic protected write selects policy and exact
acceptance and retains its immutable original. The action binds the full original
command, selected owner, protected generation and session. Lock, external CURRENT,
network selection changes (including A→B→A), stale writers, changed review and
expired policy refuse at their owning boundaries. The short commit guard runs
after worker verification. The native original lookup reconciles the same exact
request without rewriting a later selection or renewing an old clock.

[`ContactRuntime`](../../crates/cec-wallet/src/pndr_contact_runtime.rs) and
[`pndr_send_contact`](../../crates/cec-wallet/src/pndr_send_contact.rs) retain the
existing signature, lineage, time, rollback and conflict rules. `VerifyContact`
now performs routine maintenance only for an already exactly accepted destination.
A new signed destination or root requires separate exact acceptance. The typed
normal-host route exposes `PreviewContact` and native-authorized `AcceptContact`;
unmanaged command structure cannot grant first-use trust. All send/current-creation
paths enforce the accepted destination; an unaccepted internal self policy can
only pay the actual protected owner's NAM destination. Quote, confirmation and
financial authorization remain separate and unchanged.

Historical canonical root+label trust rows decode without conversion and remain
root-only historical evidence: they require fresh exact acceptance before current
recipient use. New exact acceptance is an omitted-default extension in that same
protected trust owner, with a retained request index. Each original includes the
exact offered signed history, context, destination, policy and request identity.
No original is inferred from a friendly name or signature alone. S05 search,
favorites, grouping, import/sync/restore and metadata tombstones remain advisory
and cannot appoint a payee or erase trust/conflict/financial originals. Historical
financial commands retain their original policy/quote bytes when a new destination
is accepted. No second identity database or trust bit is added to personal records.

### Receiving

[`NativeWallet::acquire_receiving_read_only`](../../crates/cec-wallet/src/native_receiving.rs)
is the normal credential-authenticated post-setup receiving read. A native method
session supplies lifecycle only; fresh current credentials, real Catalog allocation,
original protected setup material and an independently authenticated account/context
supply the owning observation. This path exposes no operational wallet, signer or
financial capability and loads no monetary proof/genesis artifacts. The existing
`acquire_receiving` also reads an already selected operational owner.

Use `NativeNetwork::open_read_only` for a fixed host-selected context without
opening or initializing saved network state. Existing/partial saved selection
refuses, and later initialization revokes the fixed view. It reuses native session, CURRENT,
account and publication gates. Selection/draft/follow/original-route persistence
refuses; RAM configuration replacement revokes tokens. The ordinary saved-network
mode retains its protected snapshot checks, including external A→B→A revision
refusal at explicit publication.

Both readers require a genuine enrolled original. The exact role-1 receiving root
and destination come from authenticated protected custody, not a Catalog nickname,
third-party contact or own change route. Initial derived owning routes are supported;
uninitialized, restored/shared and viewing-only roots without this owning route
refuse. This is not permanent mainnet or pregenesis enrollment.

The accessor reads the immutable original protected `receive-bundle` at the
writer's exact `BUNDLE_BODY_LEN+64` cap. It authenticates its genuine signature,
root, destination and full context. The result deliberately describes the
**original enrolled policy**, not an unobserved newer external selection. There
is no own-policy rotation writer in this owner. It distinguishes original setup
completion, retained original protection, missing recovery factors/kit stages and
policy validity at the observed time. Completed setup requires semantic checking
of the actual saved kit/card through its original pinned worker, not just green
markers. Service availability stays `NotChecked`; the separately protected
receiver endpoint dependency stays `NotEstablished`. These fields never assert
current receipt readiness, online delivery or permanent protection.

`ReceivingDetails::publish` rechecks session, account, CURRENT, local/external
selection revision and the original dependency identities under the setup lease.
Use its closure for explicit copy/export/presentation; it must not reenter native
authority. `cached_view` uses RAM and time only; it cannot observe external changes
until the host samples/current publication runs. Lock conceals the held view.
The native host must discard held results on lifecycle/selection refusal. No
bundle reserialization, protected reopen, worker or poll belongs in a render loop.

[`ReceivingPackage::verify`](../../crates/cec-wallet/src/receiving_package.rs)
requires a host-selected independent intended contact, complete delivery context,
exact destination and trusted time. Generation 1 preserves exact `PNDRS08B` bytes.
Later generations use `CECRECVP\x01`, one count byte and 2–4 fixed signed records;
full ancestry, ordinal, parent, monotonic key/time floors and current validity are
checked through the existing contact-history auditor. Strict length/cap/version
checks refuse alternate, partial and trailing encodings. The public package
contains signed public KEM keys and arrangement identifiers, never secret keys,
bearer grants, recovery kit or private paths. Debug is redacted.

Import is a read-only proposal. It installs no route, writes no contact, accepts
no trust and creates no draft/request/payment. Explicit S06 review/acceptance may
subsequently use its original `records()` under the intended root/context; changed
destinations still require exact acceptance. The outer history wrapper is not a
new `SignedInput::Receiving` single-record format, QR grammar or resolver.

Normal public signature/history/codec checks, genuine protected original read,
independent cold reopen, missing saved factor, missing/corrupt policy, local/external
selection revision and Lock checks have passed at bounded offline scope. The owner
authorized read-only reuse of the original S10 w10b fixture; its files stayed
unchanged. Kit/card checks used its actual pinned crypto worker. Historical signed
bytes, service limits and monetary-profile identity were neither renewed nor
reinterpreted. Current validity is checked separately from retained setup completion;
this establishes no present service availability or delivery guarantee.

The original Create-only `NativeSetup::receiving` retains its protection gate.
FullWallet v3 still lacks the separate receiver adjunct; W10 G1–G5/S13/S14 and
full offline/expired receiving semantics remain open. The [S07 support report](https://github.com/echo28303/cec-support/blob/codex/w11-w15/reports/CEC-W11-W15/S07/SUMMARY.md)
records original PARTIAL/BLOCKED history, later authority, actual executed scope
and exact artifact pins. Its S07 stop boundary is historical; S08 is described below.

### Requests

[`pndr_api::Command::{CreateRequest,InspectRequest,DismissRequest}` and `RequestView`](../../crates/cec-wallet/src/pndr_api.rs)
are real command/data seams. Internal
[request runtime](../../crates/cec-wallet/src/pndr_request_runtime.rs),
[worker](../../crates/cec-wallet/src/pndr_request_worker.rs),
[mailbox](../../crates/cec-wallet/src/pndr_request_mailbox.rs),
[workflow store](../../crates/cec-wallet/src/pndr_workflow_store.rs) and its
[fixed request records](../../crates/cec-wallet/src/pndr_fixed_request_store.rs),
[private requests](../../experiments/pndr-private/src/payment_requests.rs) and
[signed contact grammar](../../crates/cec-crypto/src/pndr_contacts.rs) own validation,
request identity, durable originals and payer-specific delivery.

The historical v2 request remains payer-bound: `CreateRequest`, `RequestView`,
`PaymentRequestBody.intended_payer`, `PNDRS25R\x02`, its signature domain and
`PNDRS25E` mailbox retain their exact bytes and meaning. They do not interpret a
missing/zero payer or a v3 object as a wildcard.

S08 adds `FixedRequestBody` / `SignedFixedRequest`, `PNDRS25R\x03` and independent
`CEC-PNDR-S25-REQUEST-AUTH\x03` authentication. `PayerRule::AnyPayer` and
`RestrictedPayer(ContactPublicKey)` are explicit authenticated modes. The signed
body includes requester, full network/configuration/profile/genesis, exact bundle,
generation, policy, destination, asset, positive atomic amount, unpredictable ID,
bounded UTF8 memo and original issuance/expiry. Canonical padding, lengths, mode,
key, signature and EOF checks refuse unsupported data. AnyPayer authenticates the
request issuer; it makes no claim about a payment sender.

The normal actor commands are `CreateFixedRequest`, `InspectFixedRequest` and
`ExportFixedRequest`, with `FixedPayerRule` and `FixedRequestView` DTOs. Export
alone intentionally returns complete signed bytes, including the public memo.
The request-specific worker operation 6 signs without HPKE, a payer kit or mailbox
publication. Existing v2 operations and transport remain independent. Native
clients retain the exact command and verify response exclusivity and all signed
export fields.

The normal owner actor authenticates enrolled custody, current consent and the
existing publication authority before request creation. V3 selects the authenticated
native `receive-bundle` through the exact protected service-custody reader, joins
its root/full context/destination/time to the actual wallet, and preserves any
existing application contact history/floors with an exact-byte join. A fresh owning
wallet needs no duplicate own-contact enrollment. This currently supports the
original generation1 protected native route; unsupported custody layouts and bare
later generations refuse. The old v2 contact-selection path remains unchanged. Both modes persist the
original body before a durable dispatch marker, and retain the first exact signed
result. Missing results after dispatch report `SigningUnknown` and remain guarded;
a restart cannot sign a replacement. `RuntimeClient::retry_original_fixed_request_authorized`
queries the original first, returns retained results, refuses signing uncertainty
and permits only the unchanged undispatched Pending creation with fresh native
preview/approval. Original delivery/receipt records remain intact. Cold original lookups preserve signed bytes even after expiry;
new signing still requires a current receiving policy. Storage reuses the existing
encrypted creation/request/index/retained records, with strict version selection
at the existing audit boundary; there is no second request ledger or conversion.
A portable-only `RequestSettings` needs the pinned signer, protected authority
input and timeout. Mailbox fields are optional as one complete capability; partial
configuration refuses. Without it, v2 creation/discovery refuse and no mailbox
lane is scheduled. Current publication and owner admission remain unchanged.

[`verify_fixed_request_proposal` and native inspection](../../crates/cec-wallet/src/native_requests.rs)
require independently supplied recipient root, full delivery context, destination
and the complete S07 signed history. They join the exact request bundle, policy,
generation and validity. The native wrapper derives payer identity from current
protected custody and rechecks session, CURRENT, selected context, A→B→A and Lock
before publication. `payment_proposal` returns only exact unapproved `PaymentLeg`
DATA. S06 recipient acceptance and future Send consent remain separate explicit
actions; inspection never accepts a recipient, creates an approved original,
reserves inputs or dispatches money. Local cold reopen is covered separately from
portable whole-wallet recovery; the latter's existing gaps remain open.

S08's [normal owning consumer](../../crates/cec-wallet/tests/fixed_requests_owner.rs)
passed actual protected owner Create/Inspect/Export, immutable operation6 signing,
two protected native payer proposal imports and independent owner/client cold
reopen with identical signed bytes. The [private setup fixture](../../crates/cec-wallet/src/wallet_w11_w15_s08_fixture.rs)
uses separately authorized isolated enrollment/services and ten empty signed headers
(12-second blocks/five-block epochs); its fault-enabled graph is separate from the
normal consumer. No financial proof, reservation, payment or activation ran. Earlier
refusals, expired intents and a lost-reply original remain retained; that original
was genuinely queried as unsigned Pending without another signature. The [S08
report](https://github.com/echo28303/cec-support/blob/codex/w11-w15/reports/CEC-W11-W15/S08/SUMMARY.md)
records exact scope, failed attempts and pins. Its stop-before-S09 boundary is historical; the selected S09 scope follows below.

Current local Approved→Paid follows the associated original command's
`FinancialState::VerifiedFinal`; it is not receiver fulfillment by arbitrary payers.
S09 uses the same encrypted request/ID index, retained observations and atomic
Approved→original-operation→native-command batch for historical v2 and portable
v3. The common checked terms view verifies each original signature in its own
version/domain; its in-memory v2 terms projection is never persisted or signed.
No request/financial ledger, migration or new journal is added. Canonical content,
including issuer/full context/request ID, is independent of randomized signatures;
changed bodies and cross-version reuse of the same identity refuse. Exact first
signed bytes remain retained. Issuer-qualified operation reads preserve previously
resolvable originals when unrelated issuers happen to use the same request ID;
ID-only queries refuse ambiguity.

`Command::ImportFixedRequest` retains a proposal only after the real payer root,
full context and current accepted receiving policy verify. This performs no
recipient acceptance, financial approval, input reservation or proof. Ordinary
Quote→Confirm still owns exact fee/policy/current-consent checks. Approval is
committed before begin-send/reservation/proof and binds the selected encrypted
financial owner. Independent payer wallets have independent originals. Restricted
requests must authenticate the selected payer, including on retained lookup.

`Command::RequestOriginal` returns the retained original command ID (or no
approved original for an existing unapproved request). It is a private observation,
not payment permission or finality. Use ordinary Query on that exact command to
obtain its actual financial state. Exact v3 reimport also returns that association
after request expiry. A changed command/fee cannot replace an approved obligation:
confirmation resolves the existing link before current expiry checks and refuses
with RecoveryGuarded. Exact original-command retries retain the existing quote;
UNKNOWN/lost ACK/restart never erase the association, release locks or reissue.
Missing/corrupt retained state refuses. Contact metadata removal cannot remove
this financial link. This is bounded to the supported owner/writer lineage, with
no network-wide or independent-wallet single-payment guarantee.

The [focused protected owner test](../../crates/cec-wallet/src/pndr_duplicate_tests.rs)
passed with normal features and no local-fault-tests: two fresh unfunded protected
owners at authenticated height zero, genuine contact/request signatures and pinned
verification worker, exact native acceptance/new request import, atomic workflow
approval, conflict/refusal and independent cold-process checks. Both received and
created v3 originals pass native workflow audit; an unrelated issuer's colliding
v2 ID cannot invalidate the approved original. Financial intents/outboxes remain
zero. This establishes pre-effect owner durability, not full runtime financial
approval, monetary finality or delivery. The [S09 support report](https://github.com/echo28303/cec-support/blob/codex/w11-w15/reports/CEC-W11-W15/S09/SUMMARY.md)
records actual pins, scoped evidence and deferred receiver work.

Recovery scope is retained owning custody plus its complete encrypted index/journal,
as exercised by the separate cold process. This adds no personal-sync or portable
backup/recovered-Start capability. In particular, the closed S06
`recovered_payment_workflow_row` inventory does not admit request records; its
unsupported-row path returns RecoveryGuarded. It cannot restore a v3 request
barrier and then authorize a fresh payment without that state. Do not reconstruct
duplicate history from keys, public replay or an address book. A future portable
request recovery path needs explicit complete request/original retention and
owning refusal/continuity evidence; whole-wallet recovery remains PARTIAL.

**S09-R1 historical result: private construction/component PASS; native receiver execution was BLOCKED.**
The private request association uses existing `Opening {asset,amount,owner,rho}`
and the unchanged NAM monetary commitment/circuit. The exact transcript is:

```text
D = existing v2/v3 body.content_id() = SHA256(exact canonical unsigned body)
T = "CEC-W11-W15-S09-RHO\x01" || request_format_u8 || D[32]
    || NAM_Context.identity()[32] || output_index_le16 || asset[32]
    || amount_le64 || owner_canonical_le32 || fresh_secret_salt[32]
rho = first nonzero canonical FieldBytes::new(SHA256(T || counter_le32))
      accepted for counter in [0, 1023]; otherwise refuse
```

`cec_nam::private::RequestAssociation` implements this transcript with fallible
OS-CSPRNG salt selection and canonical field rejection, without masking/reduction.
The counter is recomputed, never supplied by a payload. Existing Poseidon note
commitment and proof semantics already constrain rho. Independent source review
found no new circuit/consensus relation necessary. Binding remains limited by the
existing field/commitment (roughly 127-bit generic collision resistance), not a
256-bit claim. Final transaction identity cannot enter rho because it depends on
output commitments; native inclusion/output association is checked afterward.

The existing encrypted `WorkflowOperation` now retains the format/digest/salt
atomically with the exact signed request approval and native command mapping,
before reservation or proof. Exact retries return that original; historical
operations without the optional field stay unbound and are never backfilled.
The single-recipient request planner derives output zero from this saved choice,
checks signed asset/amount/destination, and carries it into the final outbox.
Outbox validation compares the original association and actual commitment. No
second journal or duplicate request/salt field in `SendRequestData` is added.
A retained salt never grants permission to reprove: existing dispatch, UNKNOWN,
original-result, locks and recovery authorization gates remain unchanged.

Historical `CEC-NAM-PRIVATE\x01` payload bytes remain exactly 291 bytes with no
request claim. Explicit private v2 is 356 bytes and appends format/digest/salt;
strict readers recompute rho against the opening. Both fit ND1's actual 886-byte
raw capacity within the unchanged 2048-byte padded encrypted frame. Full signed
requests are independently retained in the request owner, not squeezed into the
payload. Updated ND1 worker/open/seal/recovery re-encryption readers preserve the
association, independently of mutable transport key/purpose changes. Rebuild and
pin source-including workers before future execution; old frozen workers remain
bound to their original formats.

Receiver import retains private association bytes in the same encrypted batch as
the note/accepted-output association. Internal read-only `pndr_verify_request_note`
selects an issuer-qualified signed original, verifies its original v2/v3 signature
and full terms, then rejoins the actual imported transaction/index/append position,
commitment, nullifier, owner knowledge and current authenticated membership.
Existing reverse commitment/nullifier/position indexes identify repeated evidence;
the returned canonical locator is one output, never an additional fulfillment for
another provider delivery. Correlation remains meaningful after spending and grants
no current spending authority. This internal method has no GUI/API status writer.

Missing original or private association yields Unknown; modified claims, context,
terms, output index or native association refuse. Unrelated equal-value notes,
signed/HPKE notices, post-hoc sidecars and public transaction IDs cannot establish
correlation. Recovery must retain the complete encrypted request/original/import
records, not merely keys/openings or public history. Existing portable/recovered
request restrictions remain; no whole-wallet recovery capability is added.

Focused normal-feature construction, signed-original refusals, encrypted import
retention and protected pre-proof cold evidence are recorded in the
[S09-R1 follow-up](https://github.com/echo28303/cec-support/blob/codex/w11-w15/reports/CEC-W11-W15/S09/FOLLOWUP-01.md).
They establish R1 component behavior only. The subsequently owner-authorized
[S09-R2 native test](../../crates/cec-wallet/src/s09_r2_native_tests.rs) passed
actual protected request approval, proof dispatch and one NAM Transfer, paired
provider protection/guarded release, authenticated H11 inclusion through H12,
recipient import and `pndr_verify_request_note`, with 4 CEC funding becoming
2 CEC recipient, 1 CEC fee and 1 CEC change. Same-value request substitution,
changed salt/context/index, duplicate import and missing-claim refusal preserve
the genuine note/accounting. An independent cold receiver authenticates its
retained signed original, imported note and native output without another payment.
The [R2 follow-up](https://github.com/echo28303/cec-support/blob/codex/w11-w15/reports/CEC-W11-W15/S09/FOLLOWUP-02.md)
records exact provenance, original failures and bounded offline scope.

R2 also corrects the live private-history writer to honor the existing cumulative
4-MiB initial allowance, as the retained-history validator already does. It shares
that rule while retaining rewind, object inclusion, aggregate capacity and strict
later-generation bounds; no profile constant changes.

There is no receiver Paid/CorrelatedFinal writer, GUI activation or full product
W14.04 PASS. The unchanged original payer result retains its recorded scope. Correlation establishes
neither sender identity, payment-before-expiry, protection/availability nor global
uniqueness. Multiple genuine payers may fulfill the request independently;
partial/overpayment/withdrawal and expiry product policy remain unselected.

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
implemented restricted observations/advice with bounded offline component evidence.
S04 implements assets/detail, local follows and activity/advisory joins; earlier
bounded offline results are retained, and corrected issuer-review confirmation
passed in fresh case-02. S05 implements protected contacts and bounded native search
with encrypted metadata checks. S06 implements exact native recipient acceptance
and signed maintenance over the existing encrypted financial index, with focused
offline evidence recorded in its support report. S07 implements the receiving
read/public package path with genuine protected original/cold-reopen evidence at
bounded retained offline scope. S08 implements explicit signed request modes,
protected owner persistence and native unapproved intake. Its actual owning/cold
result is recorded in the [S08 report](https://github.com/echo28303/cec-support/blob/codex/w11-w15/reports/CEC-W11-W15/S08/SUMMARY.md).
S09 implements payer duplicate protection; its R2 report supplies bounded offline receiver association evidence. S10 implements compact references and protected unapproved intake. S11 implements encrypted local privacy and qualified public Lock display. S12 integrates the supported ordinary host path; financial scopes remain reused and GUI remains deferred.

| Slice | Required predecessors | Outcome |
| --- | --- | --- |
| S01 | S00 | Implemented: pure exact amounts, parsing, formatting and copy |
| S02 | S00, S01 | Implemented bounded ordinary read; native acquisition demonstrated at offline component scope |
| S03 | S01, S02 | Restricted attachment and CEC advice implemented; bounded offline checks PASS |
| S04 | S01, S02, S03 | Assets/detail, protected local follows and bounded activity implemented; corrected issuer-review confirmation PASS at bounded offline scope |
| S05 | S00 | Implemented protected contact organization, bounded native search and manual same-wallet sync |
| S06 | S05 | Implemented exact protected native acceptance and signed same-destination maintenance; bounded offline evidence |
| S07 | S00, S04, S06 | Original receiving/native API and full package verifier; protected original/cold checks PASS at retained offline scope |
| S08 | S01, S06, S07 | Implemented explicit AnyPayer/restricted signed requests, exact export and unapproved native intake |
| S09 | S02, S08 | Payer exact-original safeguards; R2 internal receiver association/import/cold evidence at bounded offline scope |
| S10 | S06, S07, S08 | Compact authenticated references, bounded supplied resolution and protected unapproved draft intake |
| S11 | S01, S02, S05, S07 | Installation display privacy |
| S12 | S01–S11 | Bounded executed normal host, independent cold child and precise 30-decision foundation handoff |

S09's historical stop before S10 remains in its reports. S10 stops before S11. Retained receiving evidence supplies no new service
protection or financial authority. Missing normal-build capability blocks dependent paths;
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
scope; separately selected S03 closed its restricted observation scope. S04 is
implemented with earlier bounded results retained and corrected issuer-review
confirmation PASS at bounded offline scope; it stops before S05. The remaining
whole-wallet, platform and successor-slice gaps above stay explicit.


## S10 compact sharing and deliberate intake

[`native_share`](../../crates/cec-wallet/src/native_share.rs) owns one canonical
reference: `cecshare:1:{r|f}:<context-sha256>:<root-hex>:<content-sha256>:local:<key>`.
All three hashes/roots use 64 lowercase hex characters; the opaque key contains
1–64 ASCII letters, digits, `_` or `-`. Exact encoder-ready text is **215–278
bytes**. This measures payload bytes, not QR rendering or camera capability.
The domain-separated context digest includes the complete canonical delivery
Context (network/configuration/profile/genesis/purpose/role/generation) and share
purpose. The content hash binds the entire strict `CECSHARE\x01` envelope:
purpose byte, big-endian u32 receiving/request lengths, then exact complete public
receiving and optional signed v3 fixed-request bytes. The caps are derived from
`MAX_PACKAGE_BYTES` and `FIXED_REQUEST_LEN`; no truncation is allowed.

`encode_complete_receiving` and `encode_complete_fixed_request` construct public
DATA, while `verify_complete` authenticates it using independently selected
`ShareExpectations` and trusted time. Generation 2+ requires the complete bounded
S07 lineage. V3 AnyPayer/restricted modes use the S08 verifier unchanged. Historical
v2 is explicitly `UnsupportedLegacyRequest` in this new envelope; its original
reader and retained bytes remain unchanged. The authenticated proposal is still
unapproved and carries no acceptance or financial capability.

`resolve_supplied(reference, locator, bytes, expectations, now)` accepts exactly
one bounded response for the selected opaque local locator, checks exact content
hash/purpose and independent root/context, then invokes the same full verifier.
`None` returns `Unresolved`. Missing/degraded resolution offers deliberate complete
bytes through `verify_complete`; a pending reference can use `resolve_supplied`
with those complete bytes to retain its exact digest binding. There is no URL,
filesystem-path or redirect fetcher, service, secret forwarding or directory.

`NativeNetwork::begin_share_intake` captures the authenticated account/selection
before resolution. Starting another intake invalidates earlier results, including
account A→B→A. `ShareIntake::{route,publish}` recheck native session, CURRENT,
protected selection history, account and current time; route suggestions never
switch/enable a network. `begin_share_intake_with_trust` additionally binds a
restricted request to the actual protected payer. Without it, restricted native
publication refuses. An AnyPayer signature establishes no payer identity.

Opening and publication write nothing. On an explicit host choice,
`save_share_draft` retains exact full envelope bytes and signed request terms in
the existing encrypted NetworkStore. `save_receiving_share_draft` additionally
requires explicit unapproved amount/asset/memo/fee terms. Create returns
`Duplicate` for identical fields or `Existing` for an unfinished different draft.
`Replace` requires an explicitly selected exact parent revision. Exact-operation
replay acknowledges the retained operation without reverting later state; query
`draft` for the current revision. Lifecycle serialization owns commit; uncertainty
requires same-original reopening/reconciliation. No second draft database or
request/trust ledger was added, and protected-store/historical schemas are unchanged.

These are **unapproved intake drafts**. Existing `prepare_batch` cannot consume a
CECSHARE envelope. A later Send adapter must join original bytes to fresh exact S06
accepted-destination/current-policy checks and the existing request original owner;
S10 supplies no preparation, acceptance, quote, reservation, signature, proof,
submission or Paid writer. Earlier S09 duplicate/UNKNOWN semantics remain with
that owner. Lock stays strict; the separate S11 public-only receiving surface is described below.
See the [S10 report](https://github.com/echo28303/cec-support/blob/codex/w11-w15/reports/CEC-W11-W15/S10/SUMMARY.md)
for executed codec/protected-cold scope and binary provenance. Simplification is
reuse of the existing history readers and encrypted draft owner, without another
resolver service, QR framework, financial route or persistence schema.


## S11 installation privacy and locked public receiving

`NativeNetwork::{set_hide_amounts,hide_amounts}` and
`{set_locked_receiving,locked_receiving_enabled}` use the existing encrypted
installation NetworkStore, exact operation intent/CAS and cold reconciliation.
Both start disabled. Optional false/absent fields are omitted, preserving the
original canonical v1 body bytes and initial digest. Locked consent records one
actual authenticated account and selected network/configuration/profile/genesis;
selecting a network clears consent. Failure conceals uncertain state until fresh
same-original reconciliation. These fields are absent from personal records,
same-wallet synchronization, selected-account exports and portable FullWallet
capture/import; a new installation starts disabled. Copying an entire installation
with its credentials is not a portable import or an independent installation.

Ordinary renderer consumers use `OrdinaryBalanceCache` and `NativeAssetCache`
`cached_display` / `publish_display`. The latter checks external CURRENT/selector
revisions immediately before its callback. `native_privacy_display::DisplayValue`
has payload-free `Hidden` and exact `Visible` variants. Hidden ordinary rows,
reservations, asset supply/policy facts and restricted holdings contain no exact
payload, Debug value or copy accessor. Cut, freshness, coverage, public asset
identity/precision and unresolved status remain explicit; missing data stays
missing. Passive asset output omits exact command selection and grants no issuer
review. Existing raw `cached_view` / `publish` remain native owner DATA, and must
not be sent to a renderer as a hidden projection. The host conceals all private
copies on Lock. Existing deliberately opened financial authorization/review paths
retain exact typed asset, amount, CEC fee and destination/copy semantics; these
settings never change a command, quote, reservation or authorization.

`native_locked_receiving::LockedReceiving::capture` requires explicit saved consent
and an acquired S07 `ReceivingDetails`, and calls its genuine current native
`publish` boundary. It retains only a closed public signed package, receiving
root/destination, complete public context, signed lineage/time facts and capture
provenance. There is no private account/Catalog ID, label, balance, request, memo,
path, key, session, custody, provider, worker, approval or private callback in the
manager. Its only shared handle is a nonauthorizing revocation mutex. No new
persistent public cache or receiver service exists.

After actual `NativeWallet::lock`, `publish(expected_public_scope, callback)` can
show this RAM snapshot even after all private owners have been dropped. It checks
signed validity against wall-clock highwater and monotonic elapsed time, exact
public scope and revocation. Expired, backward-clock, disabled, foreign or unknown
snapshots refuse and are cleared. Mutations, including independent selectors in
the same process, revoke captured snapshots before effects; callbacks serialize
against revocation and must not reenter native selectors. Host scope/configuration,
opt-out, suspend or policy-invalidity events call `revoke` immediately. A fresh
process is empty; reopening settings alone never reconstructs a snapshot. A new
capture requires fresh native unlock and original acquisition.

Locked output explicitly says `LastCapturedWhileUnlocked` and `NotChecked` for
services. It cannot observe cross-process private CURRENT or policy changes while
locked; a learned external change or uncheckable host event requires revocation.
It makes no Current/ReadyToReceive, endpoint, protection, offline-delivery or
payment-authority promise. Independently copied public bytes cannot be recalled.
Linux native tests do not qualify GUI/OS screen events, clipboard, notifications,
accessibility, other platforms or production readiness.

Simplification: reuse the encrypted selector, immutable monetary owners and S07
signed publisher; add only two local settings, one display projection helper and
one public RAM owner. No settings database, monetary cache, background watcher,
private authority exception or new financial route was added. Exact evidence and
fixture provenance are in the separate
[S11 report](https://github.com/echo28303/cec-support/blob/codex/w11-w15/reports/CEC-W11-W15/S11/SUMMARY.md).
S12 is not started by this implementation.

## S12 integrated ordinary Linux host

`examples/native_backend_handoff.rs --s12 <selected-private-fixture>` invokes
`tests/support/native_foundation_host.rs` through normal public dependencies.
The remaining example functions are **CONSTRUCTION_ONLY**, including hardware,
FENCE, operational financial runtime and whole-wallet recovery composition.
The S12 report owns the exact normal standalone build and executed binary pins.

The genuine selected Derived receiver supplies authenticated original identity,
public keys and signed policy. One host saves/searches favorite contact metadata,
independently previews and accepts an exact signed recipient, inspects a signed
AnyPayer request, resolves a supplied compact reference, and saves an explicitly
unapproved request draft. A distinct replacement request and later memo edit
survive exact original replay without rollback. Native selected-account/context,
A→B→A, wrong-root and post-Lock publication checks retain their real boundaries.
No renderer DTO constructs trust, readiness or a payment.

Local contact custody now accepts a completed original enrollment as well as the
pre-enrollment initialized index. It still rejects unfinished enrollment, missing
backend and every restore operation, and retains credential, request association,
context/original, key/root, complete encrypted index, lease and CURRENT checks.
It issues no selected operational owner. Close that exclusive contact-index
capability before independently acquiring the receiving observation; reopen local
trust only when the host needs it again.

The independently generated remote public test signer uses the genuine receiver's
public KEM/destination fields for an unserved signed offer. This exercises public
proposal verification and exact acceptance; it proves no second protected owner,
request-creation actor or deliverability. The selected protected receiver remains
**AwaitingProtection**, services **NotChecked**. No chain, provider, new header,
monetary proof or payment runs in S12. S02/S03/S04 and S09 financial evidence is
**REUSED_RECORDED_SCOPE**, never a new balance/asset cut or Paid writer.

Hide Amounts and locked-public consent persist in the original encrypted selector.
S12 exercises settings and exact request inspection; native passive redaction and
financial review evidence remain reused S11/S01. After actual Lock all freshly
publishable private capabilities refuse. Only the opted-in RAM public snapshot
survives teardown, labelled LastCapturedWhileUnlocked/NotChecked. The parent
closes every owner and lease before a distinct child reauthenticates, checks the
same identity, contact acceptance original, draft revision/request association and
local preferences. Cold starts with no public snapshot or live approval.

[The S12 support report](https://github.com/echo28303/cec-support/blob/codex/w11-w15/reports/CEC-W11-W15/S12/SUMMARY.md)
maps all thirty decisions to actual execution, predecessor reuse and limitations.
The outcome is bounded native foundation handoff. GUI, external resolver/camera,
OS Lock integration, issuer execution, live readiness, whole-wallet recovery and
public Paid/fulfillment writing remain deferred or unsupported as stated above.
