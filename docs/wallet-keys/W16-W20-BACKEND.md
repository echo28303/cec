# W16–W20 native Send foundation

Start with the [integrated native Send caller](#s08--direct-managed-send-and-cold-original-lookup)
for the current payment and Activity sequence. The earlier sections describe
the owning APIs and the scope of their original evidence.

## S01: protected unapproved working drafts

The Linux normal native API is `native_network::NativeNetwork`, using
`wallet-accounts-candidate,pndr-local-network-candidate`. It extends the existing
[network/draft owner](W06-W10-BACKEND.md#w06w10-s11-local-network-routing) and
[deliberate authenticated intake](W11-W15-BACKEND.md#s10-compact-sharing-and-deliberate-intake).
The ordinary executable caller is
[`examples/send_drafts.rs`](../../crates/cec-wallet/examples/send_drafts.rs).
This milestone delivers local DATA, without a Tauri interface or financial Send.

Authority is the read-only wallet-design revision
`4a673c87f0e84fb5ffa4fa323fb8faefa9110cbf`, L-W16.04 A, L-W16.06 A,
L-W19.05 A and L-W20.04 A. Original recipient-entry UX O-W16.02 remains
SOURCE_NEEDED; live W16.02 concerns later Send Max and supplies no missing vote.

### Native caller

1. Open the installation's existing authenticated `ProtectedSetup` and
   `NativeNetwork`, then attach a fresh `NativeWallet` method session. Select
   independently configured full network/configuration/profile/genesis descriptors.
   Authenticate source accounts with `AccountRoute::authenticate`. A source may
   have separately authenticated custody, as in the existing network caller;
   the selected `NetworkStore` owns installation-local persistence. Imported
   account routes remain unsupported by that existing allocator contract.
2. Capture a fresh `ViewToken`; call `working_draft(token, account)`. `None` is
   genuine absence. A present view carries exact `id`, `revision`, `parent` and
   fields. Navigation, account changes and cold reopen discover that same current
   draft; they do not create an empty replacement. Reads check account CURRENT,
   method session, selected context and external store revision.
3. When the native caller deliberately submits edited fields, call
   `edit_draft(token, account, id, parent, revision, fields)`. For creation use a
   nonzero ID, `parent=None` and fresh nonzero revision/operation ID. For updates
   retain the exact draft ID and set `parent=Some(current_revision)`, with a fresh
   revision. This is the autosave boundary; there is no background input watcher.
   A second active draft for the same source account and full context refuses,
   including alternate backend descriptors for the same original allocation.
4. `DraftFields` preserves ordered exact `DraftRow` input bytes and `PaymentLeg`
   full recipient/asset identities and integer amounts. `memo` is the optional
   payment-wide message intended for the recipient. `private_note` is the independent
   **private installation-local annotation**. `request_id` and existing `fee`
   DATA remain unapproved; S01 supplies no fee advice or authorized quote.
   Incomplete direct editor fields can be saved; future financial use must pass
   the existing fresh input, policy, funding, authority and exact-review gates.
5. Before reading complete/supplied-resolved signed request bytes, explicitly
   `begin_share_intake`; verify with independently selected `ShareExpectations`
   through `verify_complete` or `resolve_supplied`. There is no network resolver.
   `begin_share_intake_with_trust` is required for actual protected restricted
   payer binding. A source name/link supplies no identity trust or signing grant.
6. `save_share_draft(..., ShareDraftChoice::Create { revision })` creates only an
   unapproved draft, or returns `Duplicate`/`Existing` with the current ID/revision.
   A local annotation does not turn the same incoming terms into a new request;
   duplicate opening leaves that annotation untouched. Resume through
   `working_draft`, or explicitly choose `Replace { id, parent, revision }` bound
   to the exact current revision. Replacement substitutes all draft fields and
   starts with an empty private annotation; the host must present that choice.
   No merging, recipient acceptance, contact save or silent network switch occurs.
7. `discard_draft(token, account, id, current_revision, operation)` removes only
   that exact eligible local unapproved draft. Use a fresh nonzero operation ID
   and retain it across a missing acknowledgement. A new operation with a stale
   parent refuses. The same original operation acknowledges its retained intent
   without deleting a later draft. After discard a new deliberate draft may be
   created. Draft IDs may recur; exact revision and mutation history distinguish
   successive drafts. There is no Cancel/Refund/Release API for financial originals.
8. After uncertain local persistence, close handles and call `open_saved` with
   fresh credentials and the **same original mutation ID**, then attach a fresh
   session. Exact committed replay acknowledges the original while observing the
   latest selected state. Reusing an operation ID for different fields/action
   refuses and conceals the uncertain selector until reauthentication. Never
   reset, silently choose another saved source or retry as a new mutation.

### Verified receiving input in the single-draft editor

Call `begin_share_intake` for the authenticated selection and verify a complete
receiving envelope with `native_share::verify_complete_receiving`. Supply the
independently confirmed contact root, destination and full delivery context.
`ShareIntake::publish` projects the current verified proposal. Recipient trust
acceptance and financial approval have separate native owners.

Use `publish_working_draft` for protected display under Hide Amounts and consult
`DraftView::format` before enabling edit or discard. Only an empty slot or
`DraftFormat::VerifiedReceiving` belongs to this editor. The optional native
receiving metadata retains the destination and delivery generation alongside the
exact signed input bytes. Its absence preserves the original encoding of other
drafts, including batch, Repeat, request and local-app records.

For a deliberate save, prepare `ReceivingDraftEdit` with exact ID, parent,
fresh revision, selected asset, integer amount and separate memo and note. Keep
the opaque receipt from `prepare_receiving_draft_edit` before calling
`edit_receiving_draft`. For confirmed discard, capture `draft_discard_receipt`
before `discard_draft_guarded`. The guarded methods use the same protected CAS.
The host supplies a short non-reentrant workspace check at the native write
boundary. Save also checks policy time there.

After an uncertain acknowledgement, reopen the same authenticated source with
`open_saved_reconciling` and the original receipt. Attach a fresh session, then
call `query_draft_mutation` with the current token and account. Its result
distinguishes retained exact intent from authenticated absence. Read the latest
working slot separately. Reconciliation preserves a successor and never creates
a mutation on absence.

After process loss, `open_saved_recover_draft` requires fresh credentials,
a selected operational account and an independently selected installed network.
It recognizes only an authenticated pending verified-receiving draft edit or
discard for that source. It checks the exact state transition and stored intent
before reconciling under the native writer lease. Retain its returned receipt
and query the outcome as above. If the store has no pending candidate, the
open returns the current snapshot without a recovery receipt. An unrelated
pending operation keeps its own recovery route.

### Protection, compatibility and non-effects

The existing encrypted authenticated `NetworkStore` remains the only draft
store. Exact aggregate CAS, retained intent history, exclusive lease and candidate
reconciliation remain authoritative. New writes and replay durability use the
same native lifecycle lock as publication; Lock prevents late edit/intake/discard.
A→B→A invalidates old tokens; another writer's changed selected history is not a
fresh parent. Returned private fields are host-owned and must be concealed on Lock.

An empty `private_note` is omitted from canonical serialization and defaults on
old input. Existing valid v1 saved bytes and empty-note edit intent hashes remain
unchanged. Authenticated historical bodies containing multiple drafts for one
source/context now refuse without deleting or selecting one of them. There is no
lossy migration or reset. Existing finite limits, including the store's 256 retained
operations, are unchanged; limit exhaustion refuses and requires separate owner
work rather than erasing history.

`DraftFields` serialization is private persistence DATA. Do not export or log it.
Its Debug and `DraftView` Debug are redacted. The existing explicit Quote projection
includes recipient legs, memo, request ID and fee only; private annotations have
no request, delivery, contact-export or synchronization projection. Drafts remain
outside portable backup and personal synchronization, so local reopen is not a
whole-wallet recovery claim.

Draft mutations address only the network-view record. They do not reserve inputs,
create financial originals, approve quotes, prove/sign payments, charge fees or
submit money. Independently retained approved/attempted/Unknown originals remain
with the [financial owner](../../crates/cec-wallet/PNDR-OWNER-API.md). Resuming an
unapproved draft confers no authority over those originals. CECSHARE envelopes
still cannot be consumed by the existing batch preparation path; a later selected
Send adapter must join exact recipient acceptance and fresh financial checks.

Simplification: share and direct edits now use one draft CAS/commit path. No second
journal, resolver, signer, migration framework or draft manager was introduced.
The S01 evidence covers protected draft persistence and intake, including an
independent reopen. [S01 support report](https://github.com/echo28303/cec-support/blob/codex/w16-w20/reports/CEC-W16-W20/S01/SUMMARY.md)

## S02: exact non-spending single-Send planning

`native_send_planning` composes the protected S01 draft with the actual receiving,
registry, fee and ordinary-input owners. It adds no financial engine, persistence
format, signer or background worker. The ordinary caller is
[`examples/send_planning.rs`](../../crates/cec-wallet/examples/send_planning.rs).

### Calling the planner

Use the actual selected operational `NativeWallet`, its method session and
`AccountRoute`, and the exact S01 draft ID/revision. The draft must contain one
positive full-identity payment leg and its original independently checked
`SignedInput`. Use `native_amounts::Denomination` for decimal entry; CEC has
precision zero and token precision comes from the authenticated registry.

Pass deliberate `SendChoices { maximum, fee, deadline }`. These choices and the
result are ephemeral native planning DATA bound to that protected revision;
reopening never imports a persisted Max or fee as permission. The existing draft
fee is unapproved editor DATA. Planning explicitly selects and displays its fee;
S03 must retain and review those exact resulting terms before any financial use.
A Max result does not silently edit the draft or subscribe to its balance.

Two existing ownership routes share one implementation:

- `NativeNetwork::plan_saved_send` takes the already locked `RecipientTrust` and
  independently selected authenticated `ApplicationGenesis`. It restores the
  original checked public view once, then reuses it while its public selection
  remains identical. It requires the genuine operational source allocation and
  authenticates actual accepted recipient policy. Its scope is an **authenticated
  retained owner cut requiring current spending review**, not live readiness.
  It starts no services. Without configured authenticated market observations,
  Suggested is explicitly unavailable.
- `NativeNetwork::plan_send` uses the selected managed `RuntimeClient` and current
  native chain-trust join. `Command::PlanSend` runs on the existing owner and
  acquires advice through the established estimator. It is a read, with no
  financial command ID. This route additionally requires an already running,
  correctly provisioned owner; planning does not start one.

Both return an opaque `NativeSendPlan`, with no serialization or financial
command/approval conversion. Publish through `publish_saved_send_plan` or
`publish_send_plan`; these recheck the same reader/client, source, network token,
protected revision, signed inputs, current policy, cut and clocks. Drift refuses.
A caller must deliberately compute and show a new plan. The published
`SendPlanView` includes source account/draft/revision, currentness, message
**audience** and exact bounded owner DATA. The private annotation stays solely
in the encrypted draft; Debug does not expose the native plan. The recipient
message is projected with its audience even when a financial quote is unavailable.

An authenticated input plan does not require the sender's funded receiving
arrangement to exist. If that protected policy is absent, the planner still
checks actual accepted recipient and ordinary inputs, returns a fixed amount
when selection is proven, and exposes `SenderPolicyUnavailable` with no financial
quote. It never invents a source bundle or bypasses funded completion. A present
corrupt, expired or foreign source policy refuses. This keeps input planning
usable while the existing source protection and S03 quote gates remain intact.

### Amount, fees and expiry

Max uses the same authenticated native eligibility and selection code as an
ordinary send, excluding spent and reserved inputs. It respects the actual
shared input capacity, change/output limits and u64 wire domain. Native Max
subtracts the exact selected CEC fee. Token Max first requires separate eligible
CEC fee inputs and counts those against the same input capacity. An insufficient
or unsupported selection returns no Max, with explicit constraints. Display
`available_at_cut` is never used to manufacture selectable funds. No splitting,
conversion, cross-account borrowing, locks or reservation release occurs. The same
scan supplies aggregate CEC funding to the existing W11 `holding_advice` arithmetic;
CEC fee shortage, principal shortage and input capacity are distinct. Aggregate
funding advice remains separate from the actual selectable Max.

`FeeChoice::{Suggested,Zero,Custom { atoms }}` uses canonical CEC atom strings.
Zero/Custom depend on actual descriptor policy, independently of advice.
Suggested requires fresh owner-authenticated observations and matching resource,
context and amount evidence. Absent, stale or conflicting evidence means Estimate
unavailable. Fees never escalate or change inside a fixed plan; no offer promises
inclusion. The existing amount-independent Transfer resource bound may be reused
for the fixed Max at the same cut without repeating checkpoint probes.

`DeadlineChoice::{Default,ThroughHeight { height },NoExpiration}` follows actual
admission grammar. Default is unavailable until an authenticated calibrated
network rule exists. Custom supports only future inclusive heights on profiles
that admit that wire policy; no wall-clock deadline is invented. Historical NAM2
NoExpiration retains `None`; enabled NAM3 uses explicit `NoExpiration`.
All fee choices and Max also check the existing conservative Transfer resource
bound against authenticated policy capacity. The result exposes that bound,
policy identity and network-admission status. Disabled admission is an explicit
constraint, even when retained-cut input/quote DATA can be calculated.
Suggested with a finite cutoff is unavailable until the estimator's conservative
resource mapper accounts for that body's additional bytes. No consensus rule
changes follow. Recipient, sender and signed-request expiry, provisional quote
expiry and network admission cutoff are separate fields. With no financial
quote, its expiry and sender-policy expiry remain absent; `plan_valid_until` is
bounded by the actual signed recipient/request policies, with no invented quote
window. NoExpiration overrides
none of them, and expiry never cancels an admitted or Unknown original.

Every result retains `RequiresCurrentSpendingReview`. S02 creates no approval,
retained financial original, proof, payment signature, reservation, PNDR delivery
or network dispatch. S03 still owns complete final review, current eligibility,
exact approval and original-command retention. See the paired S02 support report
for executed versus unsupported/unrun modes and exact component provenance.

## S03: exact financial review and original Send

The financial caller composes the same protected draft, managed `plan_send`,
native consent and runtime original owners. A saved-cut plan cannot enter
`review_send`. The actual current owner must return a canonical financial quote,
eligible inputs, funded sender policy and supported network admission; every
unresolved constraint other than the planning-only
`RequiresCurrentSpendingReview` marker refuses. Fresh native chain trust and
same-cut owner revalidation satisfy that marker before exact consent. No DATA
projection can establish these facts or acknowledge a hard refusal away.

1. Acquire a managed `NativeSendPlan`, then call `review_send` with the same
   wallet/session/account, `Arc<RuntimeClient>` and independently selected signed
   recipient input. `NativeSendReview` has no serialization or public constructor.
2. Use `publish_send_review` to display its complete `FinancialReviewView` or
   `render_text()`. The callback only renders/copies DATA; do not reenter wallet
   or client methods while its publication lock is held. The view includes full
   source/context/cut, recipient destination and policy, exact asset and decimal/
   atomic amounts, per-asset debit, independent CEC fee/funding, supported signed
   admission and resource basis, recipient message/audience, all available policy/
   request/quote bounds, coverage and unavailable facts. There is no private-note
   input or Hide Amounts variant.
3. One explicit `approve_send` consumes the displayed review, rechecks the same
   managed fixed plan and protected draft, and uses `NativeWallet::approve` for
   the entire typed original Confirm. No recurring credential prompt is added.
   Drift requires a new display and explicit consent; no silent re-quote occurs.
4. The original ID is fixed by the full source account and protected draft ID/
   revision. Two acquisitions of that revision cannot mint two payments. The
   existing protected runtime codec durably retains the full exact Confirm and
   owning route before returning `NativeApprovedSend`. Changed quote bytes under
   that ID refuse. No second financial journal is introduced.
5. `deliver_once` consumes the approved local handle and returns `SendDispatch`,
   including the original route on every transport outcome. The existing client
   attempt receipt/lock and actor consent/reservation/proof rules remain in force.
   Query that route; do not build a replacement from the draft. A cold managed
   client uses `open_original_with_client`, which loads an existing full-context
   route and never backfills one or derives it from visible network selection.

`SendApprovalFailure` always identifies the chosen original. If
`retention_may_have_completed` is true, preserve it and reopen/query that ID after
reauthentication; a failure may have followed a durable local write. Its optional
retained route carries no dispatch grant. Neither an error nor Lock, quote expiry,
draft replacement/discard, missing reply or restart cancels an original or releases
its inputs. Retained/approved, attempted/Unknown, actor accepted, checkpoint final,
protected and recipient-available remain distinct owner evidence domains.

Protected native NAM owners now use the same current-chain dispatch checks as
protected current DPoS owners. The NAM profile requires a genuinely checked
generic local authorization, fixed genesis validator keys and equal powers,
independent full-context header pin, complete native replay and signed H+1
finality, live clock bounds and the existing durable continuity guard. Missing
trust refuses rather than selecting a historical component fallback. Native
header time establishes freshness without adding an economic clock or staking
state to NAM; its observation omits unavailable staking facts. The selected
ordinary Fixed-NAM verifier remains its
[existing immutable pin](../../artifacts/abci-observer-lock.json); a newly built
observer is not automatically accepted as that verifier.

The isolated S03 fixture uses actual protected setup/provider enrollment, durable
CEC writers and genuine signed fixed-validator NAM checkpoints. It has no staking
epochs or running consensus daemon. The initial two signed headers are twelve
seconds apart; subsequent checkpoints are signed on demand with actual wall
time. This component supplies monetary and H+1 evidence without a daemon cadence
qualification, and does not change global timing or claim five-block epochs.
Its native caller must demonstrate the financial effect and cold original; setup
or component quote success alone is insufficient. After protection publishes
an enrolled store, contact preview and exact acceptance use its managed runtime
and current PNDR authority. The local retained-cut recipient opener cannot reopen
that published store without its service authority; its refusal must be preserved.
The dedicated fixture adapter
selects only its exact owned paths and S28 capacity. It stages original service
inputs on checked tmpfs; original authority, proof/signature, provider protection,
wallet custody, current dispatch and private publication checks stay with the
existing owners. Protected wallet and signer state remain retained.
An enclosing Bubblewrap namespace must supply `--dev /dev`: a root bind alone
leaves inherited device nodes unusable, and the native verifier correctly refuses
when its required `/dev/null` cannot be opened. Diagnose that namespace boundary
against retained public genesis without changing the verifier pin.

The fixture keeps its explicit 1,800-second requested coverage separate from
the original authenticated seven-day funded storage horizon. Sender and recipient
resource/drain projections use their actual funding policies authenticated by
signed enrollment and the same storage horizon used by retained objects; the
response and receiving-policy checks keep the requested coverage. Projection
already charges protection through that
funded storage horizon. This separation neither renews funding nor extends signed
receiving, request or quote terms. Quote expiry cannot cancel an admitted original.

The dedicated cold readback API serves retained packets and signed history in
observe-only mode and rejects submissions. The local proxy forwards exact normal
and `.control` request/reply bytes. The earlier accepted Sync then encountered a
guarded provider Discovery refusal and stopped at
`capacity_funding_or_protection`; retain that refusal as evidence of its actual
scope, without treating it as delivery or finality.

The bounded `s03_reconcile_original_history` adapter instead uses the existing
owning primitives: a fresh locked `selected.open_current` authenticates the
protected owner and matches its actual H2 or H4 state to existing native CURRENT
trust. `advance_recovered_original_history` joins the selected original's native
intent to its retained outbox, verifies the signed H+1/suffix through target H4,
and reconciles exact inclusion, change and reservations. The original
`required_until` must still equal retained funding origin plus 1,800 seconds; it
is never renewed. Old-cut grants are retired even if history advancement fails.
The caller then renews trust against retained signed H5 and starts the normal
actor for original Query and balance reads only.

This path performs no provider Discovery, Confirm, Continue, payment proof,
signing or submission. It changes no generic policy or allowlist and establishes
no delivery claim. Retain the historical Unknown transport receipt separately
from the queried owning outcome, signed history and balances. This describes the
readback contract; successful cold execution must be established separately.

`fixture_guarded_original_disposition` is a diagnostic read of authenticated retained
state, with writable opening explicitly refused. It joins the 16-byte workflow
original through `operation.native_command` to the 32-byte owning intent and send
request, then checks `request.matches_intent`. The request's `local_command` is a
separate durable random release ID selected by ordinary Send; it is not the
workflow original and must not be compared to it. These diagnostic facts alone
establish neither finality nor current service authority.

Simplification: reuse the existing fixed-plan, full-command consent and protected
original codecs. The only new persistent DATA is the existing original request/
route representation; review handles remain RAM-only. S03 execution and cold
qualification are recorded in the S03 support report. The current host uses
[passive original Activity](#s07--activity-passive-observation-and-wallet-lifecycle)
for routine observation.

`RuntimeClient::recorded_response` reads the authenticated historical transport
reply for an exact retained request, without contacting the actor. No receipt
before an attempt returns `None`; a retained attempt with a missing receipt stays
Unknown/guarded. This DATA never establishes current financial finality, renews
terms or permits redelivery. Query the same original for its owning outcome.

## S04 — recipient-first batch editor, local tables and templates

Open the selected `NativeNetwork`, authenticate the original `AccountRoute`
and current wallet session, and open `RecipientTrust`. Call
`begin_batch_editor` with the genesis for that authenticated retained cut.
The editor takes denominations and resource policy from the same retained view
used for saved-cut Send planning. Each distinct recipient resolves through the
native accepted receiving history. An input root, a saved contact name, and a
ticker carry no authority.

### Edit, display, and save

- Begin with one row. Add or remove recipients and asset legs by passing the
  complete proposed rows and separate `BatchTerms` to `preview` or `revise`.
  A row names the full receiving root and asset and contains native exact
  denomination text. Unresolved rows remain editable and block apply.
- Call `publish` to render the preview for its exact source, retained cut,
  protected selection and draft revision. A complete summary exposes groups
  sorted by full root, stable input order within each group, full destination
  and policy identifiers, and per-asset exact totals sorted by full asset ID.
  The two sides of every duplicate root/asset pair are reported.
- An optional selected CEC fee gives conditional single-transaction arithmetic
  of CEC principal plus that fee once. An absent fee leaves CEC funding
  unavailable. Input selection, change, live protection and quotes require
  their financial owners. Transaction count remains unavailable without a real
  plan. The active NAM proof shape and authenticated resource policy can
  report a bound or leave input planning required.
- Supply `Create` or `Replace` with the displayed exact draft ID and parent.
  Create reports an existing draft without writing over it. When a kept shared
  message gains recipients, show `added_audience` and require an explicit
  choice for that preview. Keep the private note in its own installation-local
  field. Reopen with a new editor and `reopen` after saving or restarting.
  A stale saved receiving policy remains unresolved with the original signed
  bytes retained. A signed payment request stays on its ordinary S01 route.
- A preview is ephemeral. A new editor, changed selection or source, and Lock
  revoke its fresh publication and apply. The original `retry` path only
  acknowledges an already selected exact mutation. It preserves successors
  and cannot apply an old proposal. For a pending protected candidate after
  process loss, use the existing `open_saved` exact operation recovery.

S04 keeps the existing canonical draft rows and exact original receiving
bytes. The existing 64 KiB encoded draft limit includes signed objects and
notes. The editor admits up to 64 proposed rows and 4 KiB of private note text
within that limit. These budgets bound private storage and rendering. They are
independent of the proof shape. Working draft discard and the ordinary
one-row S03 planning/review entry points retain their existing ownership.
Multi-row drafts use the [S05 financial handoff](#s05--managed-batch-execution-and-guided-splits).

### Managed Send editor

A live host uses `begin_managed_batch_editor` with the existing selected
managed client. The actor's authenticated Assets observation supplies CEC and
held token denominations. The editor can also resolve the original asset of a
saved leg when it is no longer held. The protected owner checks the exact
accepted receiving history for each distinct recipient. This entry path
accepts complete generation-1 receiving packages and retains the original
envelopes with their independently checked destination and delivery generation.
It uses the same bounded row validation and exact totals as the local editor,
and keeps the caller's complete leg order in the saved revision.

Publish the native preview before preparing the exact `Create` or `Replace`.
The opaque prepared edit binds the recipient policies, asset observation,
source account, draft parent and selector generation. The saved editor limit
includes the envelopes, private text and receiving expectations. A stale
owner head, changed lifecycle or privacy, expired policy, incompatible draft
or fixed batch prevents a new write. Expansion retains the first leg and
private note of the exact ordinary draft and requires absence of its exact
single original under the protected CAS. Reducing an unapproved managed
batch to one leg produces an ordinary receiving draft and returns fee choice
to its normal Review. Fixed signed requests, Repeat and external-app drafts
keep their own routes.

Record the prepared operation receipt before submitting a guarded write.
An authenticated reopen can finish publication of that exact pending
draft-only candidate and query its receipt independently of any later head.
The same protected snapshot blocks generic discard once a batch is fixed.
The financial owner retains batch and child history after terminal disposition.

### Deliberate local CSV and TSV

The trusted picker supplies an already opened regular local file to
`preview_file`, which reads from the beginning, or hands the native owner its immutable bytes once
through `preview_import`. Select CSV or TSV deliberately. Version 1 requires
the three exact fields `recipient_root,asset_id,amount` in that order, with tab
separators for TSV. The root and asset are 64 lowercase hexadecimal digits.
Use 64 zeros for CEC. Context comes from the native selection. An extra context
or private field in the schema is a whole-document refusal.

Use UTF-8 without BOM, LF or CRLF and an optional final newline. Quoting,
multiline cells, repeated or missing headers, incomplete rows and extra
columns are structural refusals. Amounts use the native exact denomination
grammar. For CSV enter decimal values without grouping commas. Fields are
inert text. Render invalid cells as text with controls visibly escaped.
URLs, paths, formulas, ticker aliases and dynamic Max can never resolve as legs.

The parser caps one input at 64 KiB, 64 data rows and 256 bytes per field to
bound reading, preview construction and native resolution. Preview contains
the original file line numbers and all recoverable field and duplicate errors.
`revise` validates the whole edited table again. Apply binds the acquired file
digest and exact edited input to the native draft CAS. Import starts with
empty message and private note and an unselected fee. An explicit replacement
uses those displayed terms unless the user edits them before applying.

For the managed editor, the trusted host provides the selected open file,
then keeps the native composition source from its preview while the user edits.
`revise_composition` keeps that binding through validation and draft save.
The exact encoded draft and receipt retain source provenance for protected
recovery.

### Private templates

`PersonalValue::BatchTemplate` uses the existing personal-record CRUD
and the existing `Template` sync family. Save, update, list and remove with
the native personal-record methods and their causal revisions. A template
stores its authenticated source scope, name and up to 32 ordered full
recipient/asset patterns. A leg carries an optional positive exact atom count
serialized as a decimal string. Amount-less legs require editing before apply.
The existing 16 KiB record and 1 MiB snapshot limits apply. Ordinary legacy
template records remain readable. Native draft application uses the original
derived account route. Imported catalog identities can remain scoped metadata
without acquiring a Send route.

`preview_template` reads the one live exact revision through the protected
owner. It checks source context, recipient policy and authenticated asset
precision. A conflicting, deleted, replaced or foreign revision refuses.
Use the preview's normal edit and draft CAS paths. Template use leaves the
message, installation-private note and fee unset. No financial quote, lock,
original, fresh authorization, or dynamic Max is stored in a template.
Manual same-wallet personal sync and encrypted FullWallet metadata
capture/application carry the same record revisions. Another wallet's
access to a shared account conveys no access to the first wallet's templates.

The managed editor likewise joins the exact protected template revision to
the selected source. Its publish and save paths check the revision again.
The managed Template mutation and recovery calls use the same protected
PersonalRecords owner and exact receipt, with short host admission at
publication.

The [native batch editor example](../../crates/cec-wallet/examples/batch_editor.rs)
shows the protected caller and cold reopen. S04 performs draft editing and
personal metadata operations only. Guided splitting, batch financial execution,
GUI and public activation remain outside S04.

## S05 — managed batch execution and guided splits

Use `NativeNetwork::plan_draft_payment` with the current `NativeWallet`,
`Session`, `AccountRoute`, managed `RuntimeClient`, exact saved draft ID and
revision, ordered signed receiving inputs, and `SendChoices`.
`NativeDraftPaymentPlan::Send` returns the ordinary S03 plan and uses its
existing review and original ID. `NativeDraftPaymentPlan::Batch` returns the
opaque `NativeBatchPlan` for a multi-row draft. Batch legs carry fixed amounts.
Signed fixed requests and Max use the ordinary single-Send route.

For a managed complete receiving draft, `managed_batch_inputs` borrows the
unchanged `CECSHARE` envelopes from the exact working revision. Planning checks
each against the protected metadata and independently configured account
context. This lane selects generation-1 signed receiving bundles and requires
the editor's ordinary recipient message to be empty. The live planner still
establishes current accepted policy, funding and service eligibility.

### Plan and choose the disposition

`publish_batch_plan` revalidates the owner cut and publishes a
`BatchPaymentSummary`. Render the exact source and full network context,
cut, draft and revision, distinct recipients, ordered whole-leg membership,
and per-asset principal. Show each proposed part's quote, expiry, exact CEC
fee, measured inputs and change, and observed service capacity. Display the
checked fee sum and CEC principal plus that sum. Use `BatchTermsStatus` to
label the current reviewed cut, forecast terms that need later review, and
retained originals. An unavailable transaction count or fee stays unavailable.
The displayed recipient roots identify the intended audience. The ordinary
final payment payload carries no message text. Keep the private
note in its encrypted working draft.

The current owner assesses eligible inputs, the real per-asset change,
authenticated resource and admission policy, and sender and recipient service
capacity. With the selected NAM shape each transaction can use up to three
inputs and seven total payout and change outputs. Quote expiry is a service
clock boundary. A supported height cutoff is a separate network admission
term. The S04 row and file bounds govern editing and storage.

Call `select_batch_plan` after publishing the summary. Use `allow_split=false`
for a feasible atomic payment. Obtain explicit split consent before passing
`true` for a capacity-constrained proposal with a supported partition. The
planner chooses deterministic contiguous groups of complete legs and verifies
disjoint eligible inputs at the reviewed cut. A future part is revalidated at
its own cut. S05 supports explicit Zero and Custom fees for the split and can
refuse when funding, policy, service capacity, or a safe partition is
unavailable. Before the first approval, a changed proposal goes through a
new plan and summary. Each child settles independently.

### Review and approve one part

1. Call `review_batch_part` for the next part using the `NativeBatchSelection`.
   Before starting a later part, the backend checks the earlier originals for
   verified finality and established initial protection. Use
   `open_batch_selection` to load the fixed membership after a new cut or a
   restart.
2. Call `publish_batch_review` with the opaque `NativeBatchReview`. The
   callback receives the current whole-batch summary and the complete
   `BatchFinancialReviewView` for this part. Display every ordered recipient
   policy, exact amount and asset, fee, change, admission and service terms,
   quote expiry, and message audience. The callback may copy or render the DATA
   and must return before reentering the native owner. Require a new display
   and consent when those terms drift. The host keeps exact approval amounts
   visible and clears private copies on Lock or source change.
3. On explicit consent, consume that displayed review with
   `approve_batch_part`. The first approval fixes the selected disposition
   and row membership in the protected CAS. The backend associates the exact
   Confirm request hash with the stable child before retaining its protected
   request and full-context route. Success returns the existing
   `NativeApprovedSend`. Consume its `deliver_once` handle for the one
   permitted dispatch attempt.

   Hosts with a revocable workspace use `approve_batch_part_guarded`. The
   callback checks the current workspace immediately before native consent
   and protected retention. Check workspace admission again before consuming
   the release handle. Retirement before release leaves admitted retention
   discoverable through the ordinary Activity owner.

A fixed, never-approved part can use current fee and accepted receiving
terms with the same stable child and assigned legs. Reopen the protected
selection, supply current signed receiving inputs for the remaining legs, and
publish the updated whole summary and exact new review. Earlier parts in the
summary keep their exact retained quote. Refresh requires the matching saved
draft revision. If fixed membership is no longer feasible,
`BatchPartReviewFailure::Unavailable` supplies the current reason and the
unaltered assignment for the partial group. An approved or possibly retained child keeps
its exact request and cannot acquire a replacement.

For a managed complete receiving draft, resuming uses the protected exact
envelopes and leaves the fixed assignment guarded if a remaining recipient's
policy or signed input is no longer current. Earlier signed rows may be read
historically without renewing their eligibility.

### Observe protected originals

Keep the batch's exact source, draft ID and revision and each stable
`NativeBatchReview::original_id` in the trusted host. A `BatchApprovalFailure`
reports the selection and association operation IDs and the original's
retention uncertainty. After process loss, `pending_batch_operation` can
authenticate the exact interrupted batch CAS operation through the existing
custody credential. Use that ID with `open_saved` to reconcile the candidate. An incomplete
request or route after association remains uncertain. Load existing records
through their authenticated owner and preserve the association.

The ordinary fresh-account opening path, `open_saved_recover_draft`, also
recognizes an interrupted fix or association against the exact unchanged batch
revision. It authenticates the independently selected account and full network
context before adopting the existing protected candidate. It does not retain
or dispatch a child from an association alone.

`observe_batch` opens the protected group for the original source and draft
revision, including when the working draft is absent. It uses the original
route, exact request hash, and retained full Confirm to validate each child's
passive Activity evidence, ordered legs, fee and request association.
`BatchObservationView` presents each part's row membership, original ID,
request hash, historical transport status and redacted native Activity when
available. It distinguishes unapproved, association uncertain, retained,
attempted Unknown, pending, conclusively refused, retired and verified. A
refused Query leaves the attempted original unresolved. A recorded pre-forward
refusal can establish that the one attempt did not reach its actor.

Use `working_draft_batch` as the exact local handoff guard even when the
Activity roster is incomplete. A fixed group appears in logical Activity even
before the first child has an associated request. `activity_batch_membership`
resolves the owning draft identity from an authenticated group selection.

Mark the group complete when every assigned part has current owner-verified
signed confirmation, established initial protection, and collected fees at the
same authenticated observation. Recipient retrieval and spendability remain
independent evidence. After reauthenticating the same custody
in a new process, reopen the original managed owner against its signed history
and query the same originals. The observation path performs zero approval,
Confirm, Continue, proof, reservation or submission operations. A later
verified observation leaves the historical Unknown receipt intact.

Explicit Finish captures `batch_finish_receipt` for the exact group, working
revision and ordered retained request hashes. `finish_confirmed_batch_draft`
reobserves those originals, requires complete finality and fee evidence, and
removes only the matching editor revision under the final workspace guard and
protected CAS. The group and children remain available through Activity. A
lost response can be reconciled by the normal fresh-account open or exact
receipt query. Replaying a completed Finish acknowledges the original without
removing a successor draft.

The implementation reuses the ordinary selector, native consent, original
retention and one payment lane. The protected group stores disposition,
membership and original hashes. The isolated signed Fixed-NAM fixture
verified the mixed-asset atomic payment, the explicitly chosen split and
independent cold readback of their original requests. The fixture uses
authenticated signed history to reconcile the sender, including when
recipient discovery is unavailable. See the [native batch entry points](../../crates/cec-wallet/src/native_batch_send.rs)
and [signed fixture caller](../../crates/cec-wallet/examples/send_financial/batch_fixture.rs).

## S06 — native fees and conditional contributions

Use the existing plan and exact review to present an initial fee suggestion or
quote. Suggested fees require qualified estimator observations. Zero and Custom
remain deliberate choices. Once an exact original is retained, its own approved
CEC fee is immutable. Provider service funding has a separate basis.

### Fee and funding details

Reopen the exact original with `open_original_with_client` and pass its route
to `observe_original_fee` on the current selected account. The view carries the
protected request identity, historical IPC response and the latest verified owner
facts. It distinguishes the approved CEC offer, complete input amounts held by
local guards, principal and change, an authenticated network Reserve, and a fee
collected in a named checkpoint. A released uncollected contribution identifies
the authenticated retirement cut and the original uncharged inputs. A transport
timeout or unknown reply keeps its historical status even after the owner
verifies collection. A missing current fact stays unavailable or guarded.
The owner may reconcile an old contribution guard while answering a fee fact
or original query. That reconciliation needs authenticated terminal history
and the original input evidence. It grants no new approval or dispatch.

The fee display follows the installation's Hide Amounts preference.
`observe_batch` joins each assigned constituent to its own original fee detail.
It includes a group approved or collected total when the relevant constituents
establish that total. A collected total requires a coherent owner cut. Linked
additions keep their own original IDs, fees and settlement results. Their target
link never creates a second fee entry on the original payment.

### Check and approve a contribution

1. The trusted native host supplies the public target, its exact Reserve,
   an explicit positive CEC fee and prospective owned inputs, slot, admission
   policy and publication disposition. Call `check_acceleration` for one
   read-only check. The resident owner authenticates the target and current
   evidence, qualifies the selected route and checks disjoint pre-state funding
   without imposing a restriction. Prospective slot evidence is provisional.
   The writer and quorum enforce occupancy and capacity when work is dispatched.
2. An eligible opportunity can yield a cue via `acceleration_suggestion` when
   the owner also has evidence of usefulness. The host calls it at a relevant
   observation boundary. An ordinary Confirm with mandatory publication is
   outside that suggestion. A cue is dismissible for that exact account and
   target. `set_acceleration_suggestions` controls proactive suggestions for the
   installation. Dismissed and disabled cues skip the owner request. Manual
   Check remains available.
3. To proceed, acquire `review_contribution` and display it with
   `publish_contribution_review`. Show the exact account/backend, target,
   Reserve and exclusion, added fee, selected inputs, total, change, slot,
   admission and quote expiry, and whether it certifies only or submits. Show
   that the fee collects only with this target in the same checkpoint. The
   actual authorization view keeps its exact amounts visible.
4. On separate explicit consent use `approve_contribution` for the same
   displayed review. The native owner rechecks the exact current terms. The
   retained original binds the full account and exact typed contribution
   before the approved handle can dispatch. Use the one-use `deliver_once`
   handle. A missing reply is reconciled by querying the same original. A
   deliberate continuation follows the existing owning policy and preserves
   funding, proof, certificate, slot and original request.

When a native fee reply refers to later writer authority, the owner verifies
the necessary signed successor before retaining the receipt. For an already
protected Reserve, query the exact original before an explicit Continue.
The selected owner can read the writer's exact FeeGroup, compare its target
to the retained outbox, and retain a verified Reserve receipt. This readback
has no additional Reserve request or target proof.

The isolated native caller uses `review_reserve_send` to select Reserve-only at
the target's first exact review. That approval permits target funding
restrictions, proof and protection, and network Reserve acquisition. It carries
the same stable draft original identity as ordinary `review_send`. Confirm
remains the default. Once the guarded Reserve-only release finishes, the lane
can accept a separately approved contribution while the target keeps its
funding restrictions. Eligibility and settlement give no assurance of quicker
inclusion.

The wallet selects live trust for this fixture only when the checked local
permit enrolls the fee-enabled DPoS S06 wallet purpose. The profile binds
12-second blocks and five-block epochs. Successor headers authenticate the
owner's current cut. The anchor uses the enrolled staking trust window and
the existing protected continuity guard.

For a stopped, settled fixture after the service window closes, the example's
`guarded-settled-readback` phase opens the retained custody and both original
routes for data only. It matches their candidate proofs, Reserve certificate,
fees and balance cut to the signed settlement. Historical IPC receipts retain
their original status. The guarded reader grants no financial authority.

## S07 — Activity, passive observation and wallet lifecycle

Keep the owning account and protected original route when navigating away
from Send. After explicit unlock in a fresh process, load the original with
`open_original_with_client` and the same authenticated managed account.
On the Activity, reconnect and other relevant availability events, call
`observe_original_activity`. The explicit **Check original status** button
calls `check_original_status`. Both use the same bounded passive read and
coalesce overlapping requests for the exact original in the selected view.
For a background read, acquire a request with `begin_original_activity` on
the wallet thread, call the request's `read` off-thread and return it to
`finish_original_activity` on the wallet thread. Final publication checks the
original account, view generation, session and current privacy policy.
Schedule only while access is active. Each completed read needs a new
qualifying event before another automatic read. Pending and uncertain
results stay in Activity.

Display the primary status and expand the independent evidence as needed.
The original IPC receipt remains historical. Preparation, durable proof
dispatch, actual candidate preparation, initial private protection, exact
admission and signed inclusion have independent owning evidence. The
admission detail requires the retained reply from the exact guarded
submission. Display financial confirmation at its signed cut, with the
verified observation cut and time when available. Amounts and fees in
passive Activity, copy and batch details follow the current Hide Amounts
preference. Render exact amounts during a deliberate financial review.

The new read leaves financial state, reservations and recovery eligibility
untouched. Explicit owner Sync, Query and the existing FeeFacts route retain
their owning reconciliation rules. A confirmed amount or released fee
restriction in Activity comes from completed owning evidence. Batch parents
keep the fixed membership and independent originals. Group completion
requires every assigned part to have verified inclusion and established
initial protection. Contributions retain their own fees and results.

The inspecting recipient calls `observe_incoming_activity` with its own
managed account and the exact transaction. Received comes from the
recipient's authenticated output association. Available additionally needs
the same current public and private scan cut and actual unspent, unlocked
eligibility. The recipient can still show the authenticated Received record
when that cut is guarded. The native detail includes the authenticated
observation checkpoint and the separate ordinary eligibility cut. Logical
Activity publication rechecks the eligibility cut, live actor, trust
generation, and service lifetime. A retired eligibility observation leaves
the original Received record available at its authenticated checkpoint.
Sender Activity carries no recipient import or reading signal.

For native Lock, trusted desktop lifecycle events and final-window close,
revoke access before joining local work. With an asynchronous event, service
`finish_pending_cleanup` and inspect its actual terminal error and unfinished
worker counts. Preserve the exact original and its restrictions through
revocation and restart. A pre-Lock release can settle independently. Enable
draft discard only on unapproved drafts. Keep the same-original review
and explicit continuation boundary for any consequential recovery.
See the [native Activity example](../../crates/cec-wallet/examples/send_financial/activity_fixture.rs)
and [owner API](../../crates/cec-wallet/PNDR-OWNER-API.md#requests-discovery-and-activity).

## S08 — direct managed Send and cold original lookup

1. Open protected custody, attach a current native method session and authenticate
   the selected spending account and full network context. Independently verify
   and explicitly accept the recipient's signed receiving policy. Save or reopen
   the unapproved working draft for that account and context.
2. Pass its exact ID and revision, the accepted signed input, and the selected
   fee and admission choices to `plan_draft_payment`. Use the returned `Send`
   plan with `review_send`. For `Batch`, use the whole summary and per-part
   consent. An oversized whole transaction needs a supported split and explicit
   split selection before any part can be reviewed.
3. Display `publish_send_review` with the full source and recipient identity,
   exact asset and principal, debit, input and change-output counts, CEC fee,
   message audience, signed admission and separate policy, quote and service
   bounds. The callback copies or renders DATA and returns before another owner
   call. Hide Amounts applies to
   passive displays. Exact consent remains visible. Material drift requires a
   new display and approval.
4. Use `approve_send` to retain the exact typed request, stable original ID and
   owning route. Consume its one-use handle with `deliver_once` over the managed
   actor connection. Keep the historical response with the original, including
   spontaneous `Unknown` at the ordinary reply bound. Use that same ID after an
   uncertain result. The durable attempt gate refuses another dispatch.
5. Use `observe_original_activity` or `check_original_status` for live passive
   display. If the owner needs to advance authenticated history, invoke its
   explicitly authorized Sync separately. Show signed inclusion and initial
   private protection as separate owner facts. Keep proof, fee collection and
   spending restrictions tied to their actual original and verified cut.
6. Revoke access and inspect native cleanup before launching a separate process.
   Authenticate the same custody and captured account and route under a current
   managed service selection. Use `open_original_with_client` and the same
   passive Activity API. The passive phase requires zero financial approvals,
   dispatches, proofs and submissions. The retained receipt, exact request,
   verified observations and any remaining restrictions stay with the original.

The selected ordinary profile supports an exact Custom CEC fee and
`NoExpiration` through its historical NAM2 Transfer grammar. Quote, recipient,
request, service and trust bounds still apply. Suggested requires qualified
current observations. Default requires
authenticated calibration. Finite admission depends on the applicable signed
profile. Display unavailable choices as returned. Keep the installation-private
note in the editor. The sender's payment message and audience appear in review.
The ordinary final private payload carries no memo or request reference, so
recipient message delivery remains unqualified.

The native Send sample uses ordinary features in a standalone consumer.
Launch the owned managed fixture with its checked S08 selection. The launcher
starts the frozen consumer in `direct-live`. That phase starts an independent
`direct-cold` process with the same selection and current services.
[Native Send sample](../../crates/cec-wallet/examples/send_financial.rs)

```sh
python3 -B scripts/wallet-w16-w20-s08.py <checked-S08-selection.json>
```
