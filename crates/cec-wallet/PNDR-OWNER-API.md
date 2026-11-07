# PNDR owner API

The default-off `pndr-send-candidate` feature exposes a headless contact-payment
and native-swap API on the existing authenticated owner-local Unix IPC. The
single durable wallet owner retains intent, ordinary and protected reservations,
requests, exact outboxes and replay associations. This document describes
implemented interfaces; it does not record qualification results or network activation.

## Open an enrolled owner

Use [`OwnerRuntimeHandle::start_file` or `start`](src/pndr_owner_runtime.rs) with
`OwnerRuntimeConfig`, schema `cec-pndr-owner-runtime-v3`. Configuration selects an
already enrolled wallet/keyring, expected native network/configuration/profile/
genesis identities, the canonical `profile_directory` with independently selected
`initialization-trust.json`, current `nam-parameters.bin`, `nam-verifier.bin` and
`Cargo.lock`, pinned immutable workers, private service enrollment and
catalog kits, signed contact roots, and the existing authenticated private
transport selection. `own_contact_root_hex` identifies receiving/request
authority; `own_change_root_hex` selects the separately enrolled internal change
arrangement. `services.receive_enrollment` pins the distinct
`endpoint_root/own-receive-enrollment`; incoming discovery uses its protected own
receive original/key material. `services.recipients` maps each selected recovery-locator hex to its independently
pinned `{ enrollment, key_cipher }` outgoing route. The enrollment and key must
match that recipient's authenticated receiving policy. Several legs can use the
same route; distinct scopes retain their own protected memberships. Own receiving,
internal change and outgoing routes have separate purposes. Payment commands do
not accept provider configuration or keys. Removed scalar recipient configuration
and predecessor schemas refuse without conversion.

For current S28 NAM protection, each sender and recipient scope retains its own
authenticated provider pair. Replacement of the sender's pair does not migrate
the recipient's financial archive or writer. The gate requires both exact copies
and distinct signed service keys/failure domains for each scope, with the same
current network, configuration, profile and genesis. Receipt, readback, retention,
coverage and sender ESCAPE checks remain required. DPoS profiles retain their
existing common-pair restriction.

The internal [`OwnerHandoff`](src/pndr_owner_handoff.rs) composition consumes an
already owned wallet and verified view before a service-pair transition. It
retains the same selected financial state, outbox, proof, frames and locks;
authenticates the original-rooted successor arrangement; and reconciles one
genuine owner FENCE before using the existing predecessor/floor activation
checks. It neither restores another original archive nor changes the original
history source. Its durable incomplete marker blocks ordinary runtime opens.
Exact continuation retains the FENCE/session and reconstructs the unchanged
owned local head/pages. Completion writes a separate checked writer-context
file; the normal configuration producer must pin that exact output before
ordinary reopen. The old context remains immutable and cannot revive the old
writer after the marker advances. Missing replies never authorize new proof,
encryption, input release or a replacement payment.

Current replacement discovery may use an explicitly pinned
`current_discovery_worker` while retaining the original kit's worker pin.
The checked configuration producer first initializes the owner-keyring directory
floor from the original signed roster. Selection authenticates that historical
floor, requires fresh same-issuer directory proofs with unchanged service pins
and limits, and durably advances the locked floor before returning authority.
Missing floor custody refuses ordinary reopen; it is never recreated there.
This auxiliary metadata does not select a financial head or change the writer.

Keep launch configuration, authority/backend files, scoped mailbox kits and
client state in owner-private storage outside Git and ordinary logs. Directories
must be owned by the operator with mode 0700; private files use 0600. `PinnedFile`
contains a canonical path and expected SHA256, not secret bytes. Request signing
authority is loaded privately from its pinned file; never put its material in
command arguments, environment dumps or client requests. Native genesis and
worker pins must apply to the actual selected build.

Choose `OpenMode::Unpublished` or `Published` explicitly. Published state opens
through its retained publication authority and writer checks. An opening failure
does not select another mode, create enrollment or reset state. Private release
uses the checked original transport configuration. `OfflineFixture` is an
explicit bounded laboratory release sink, with independently verified signed
history required for financial observations. `stop`/`join` return actor outcome
and work counters, plus closed `terminal_error`, `terminal_stage` and
`terminal_wallet_error` diagnostics when available. A missing class remains
unknown; these reports are not payment evidence. Retained preparation and
payment-discovery failures also emit closed stage/class diagnostics without
private identifiers or payloads.

During the original protection upload or challenged refresh, the serial service
can temporarily block a concurrent current-authority observation. The runtime
returns `Deferred/TransportBusy` only for one attributable current-observation
outage from the authority actually attached to the retained joint head, for the
unchanged selected head during that command's matching network job. It does not
execute the request or read financial results
from an unchecked view. The original job, intent and reservations remain; keep
querying that original command rather than delivering another confirmation.
The separately connected retained-operation release checker is not a substitute
for the head's protected-read diagnostic instance. Neither authority is replaced
or reattached to defer a query.
Missing, foreign or ambiguous diagnostics and stale, fork, protocol or guarded
observations still fail closed. A peer's hard refusal takes precedence over
transport unavailability. Fresh state and release checks remain required after
the job completes; this deferral creates no new deadline or payment authority.

The native publication transport allows 600 seconds for S28 publication and final
ESCAPE's complete finite handler/reply workload. ESCAPE still repeats the fresh coverage and writer checks;
it does not reuse a protection verdict as permission. The whole allowance must
fit the original caller deadline before dispatch, including each actual-write
guard. Other operations on that transport retain 120 seconds. This changes no absolute parent,
HTTP I/O allowance, signed policy, service lifetime, quota or unknown-decision
handling; missing replies retain possible exposure and the original reservations.

At the coordinator-to-provider control boundary, exact S04 roots using I5
capacity share one 120-second response budget across reconciliation phases,
clipped by the original caller deadline. A later phase cannot renew that budget;
standalone selected publication reads also have a finite 120-second budget.
Other exchanges, request ingress and writes retain their 10-second limits, and
native HTTP I/O retains 30 seconds. The existing blocking socket connection is
not covered by a hard wall-clock bound. Missing replies remain uncertain and do
not trigger an automatic resend, new proof, refund or reservation release.

Provider reads reuse authenticated object bytes, receipts and metadata only
within one complete, write-locked audit or ledger call. Every later request
still checks all physical objects, current authority, funding, expiry and
accounting. Requested payload reuse stays within the existing response bound;
corruption in any object still refuses the entire response.

S28 protection evidence retains every physical catalog association, including
separate object IDs for identical ciphertext, within the selected capacity and
response-byte limits. The recipient obligation still permits only its exact
recovery-key and final output-envelope content. Every signed protected-set member
requires authenticated readback; an alias cannot replace a missing member.

`services.archive_codec` is required and selects `s28_local_v1` for the NAM S28
replacement profile, or `dpos_i5_local_v1` for separately authorized I5 profiles,
including S12's healthy-pair NAM binding and S04's separately authenticated
healthy-original-pair swap binding. The codec name alone grants no DPoS
command or replacement authority. The authenticated
pair, capacity, profile and selected workers must agree. J3–J6 and the old
Legacy/S18 monetary archive readers are unsupported.

The complete-workflow preflight accounts for current archive chunks, sets,
retained ancestry and completion margins under the selected finite
[`S28Local` or `DposI5LocalV1` bounds](../cec-core/src/pndr_publication.rs). Actual verified
archives must fit that explicit selection; larger or incomplete archives remain
guarded, without codec fallback or automatic widening. A selected codec does not
grant financial authority, service allowance or network activation.

## Confirm once and reconnect

Linux owner and PNDR sockets keep their canonical configured filesystem paths.
Bind/connect addresses resolve the same socket through a pinned private parent
directory descriptor, so a long worktree path does not exceed `sockaddr_un`.
Parent identity, socket permissions/inode, peer UID and request deadlines remain
checked; no alternative endpoint is selected or serialized.

Open [`RuntimeClient`](src/runtime_client.rs) on the owner socket and a private
client-state directory. [`pndr_api::Command` and `Response`](src/pndr_api.rs) define
the callable DTOs.

1. Call `contact_payment(VerifyContact { ... })` for an explicit owner trust event
   confirming the full independent contact root and authenticated history.
   `Contact` reads the current checked receiving arrangement. A label or
   directory answer does not grant trust; a different root needs a new explicit
   trust decision. Monotonic authenticated history floors remain enforced.
2. Call `contact_payment(Quote { legs, fee, memo, request_id })`, where each
   ordered `PaymentLeg` is `{ root_hex, asset_hex, amount }`. `asset_hex` is the
   complete admitted 32-byte asset identity in lowercase hex; native CEC is all
   zeroes. Amounts and the common fee use canonical decimal atomic strings in
   JSON, positive-u64 note amounts and a zero-or-positive-u64 CEC fee. Exact
   duplicate `(root_hex, asset_hex)` legs refuse before approval; order is retained.
   Show every recipient/asset/amount, `Quote::debits()` per-asset totals, the one
   CEC fee, memo and expiry. Totals add the fee only to CEC. The quote binds the
   complete ordered list, each selected bundle/policy/generation, sender change
   policy, and network/configuration/profile/genesis. Normal validity is at most
   300 seconds and expires earlier with any applicable policy or signed request.
   A signed request is supported only with one leg. Confirm authorizes the exact
   list and fee. A one-recipient payment uses this same collection interface.
3. Generate one stable ID using `new_contact_command_id`, then call
   `retain_contact_confirmation` with that ID and exact quote before delivery.
   Keep the returned `RetainedCommand` association across client restarts.
4. Call `deliver_or_query_contact_payment`. `Accepted` means retained/queued
   work. Query the original retained command until an actual observation is
   available. Reusing an ID with changed quote/payload refuses.

One proof and one transaction carry the ordered recipient outputs followed by
per-asset sender changes. Retained output records include their approved leg
association; indices and append positions become authoritative only through
authenticated settlement. Every real output and required recovery dependency
must have both selected provider copies before release. A missing later output
holds the complete payment; continuation retains the original candidate and
frames. Sender completion validates all changes before one private-state batch
retires inputs and installs change. Recipient discovery/import remains independent:
one recipient can stay offline while another imports after settlement. Incoming
activity exposes one authorized owned leg, with no sibling private material or
invented sender/request identity. Outgoing activity retains the sender's complete
approved list; shared finality does not assert remote retrieval.

Rediscovery still verifies the native association and current eligibility.
Revisiting an identical completed import does not itself advance the private
head, generation or reconciliation cursor, including when its authenticated
spend evidence is already retained. A new spend still commits; conflicting
retained spend evidence refuses.

The client keeps delivery-association DATA; encrypted wallet state remains the
payment authority. Reopen the same client state and load the retained request
with `load`/`load_retained_file`, then use `query_original` or the same
`deliver_or_query_contact_payment` helper. After an attempted delivery, the
helper queries instead of retransmitting. Its attempt marker is written before
IPC dispatch: a local failure may leave an attempted command that never reached
the actor. `Unknown` does not prove non-admission. Preserve that retained command
for explicit reconciliation; the helper supplies no autonomous resend, new ID,
replacement payment or refund.

The maintained isolated native adapter is [`scripts/nam-payments.py`](../../scripts/nam-payments.py).
Its current fresh constructors select only the exact S12 primary/component
roots, with seventeen matched roles and an independently selected S12 policy.
Both roots now contain completed retained evidence. The [lab procedure guide](../cec-lab/README.md#controller-procedures)
owns source-checked syntax, prerequisites and side effects; it supplies no unused
generic run directory. A new run requires separately authorized fresh bindings.
`run` and `resume` can start services, reconcile history and dispatch financial
work; even a receipt-only continuation may run native replay. The restricted
`phase` adapter can invoke owner actions and is not a read-only status command.
Do not rerun a completed S12 command to inspect its result.

Receipt observation uses each owner's incoming namespace. Authenticated history
advancement completes all sender change from the retained outbox. The adapter
passes the existing observation deadline through `start_until`, captured before
startup and shared by import and duplicate discovery; no-parent and individual
transport limits remain unchanged. Keep exact commands, role metadata, captures
and private state outside Git. Unknown results retain their original guards.

An unfinished setup command retains its original worker and context pins.
Changing a worker does not authorize rewriting that command or resetting its
wallet. A diagnosed setup failure before monetary admission may instead use a
separately initialized fresh fixture while retaining the failed state. Monetary
continuation always keeps its original state and exact accepted command.

For a refused original setup before backend creation, authority provisioning,
financial dispatch or receiving/protection work, explicitly call
`pndr_owner_setup::select_pre_enrollment_archive_worker` with the original setup
environment and one corrected immutable archive-worker pin. It verifies the
actual old/new pinned executables and unchanged command/context, preserves the
original `setup-command`, Original binding and wallet head, and atomically retains
one immutable `setup-archive-selection`. Continue that same setup using the
selected pin. A different second selection or progressed enrollment refuses;
this API supplies no reenrollment, signing-history reset or recovery shortcut.

For a diagnosed owner-code correction, the adapter's explicit
`resume --owner-build BUILD_ID` selects one source-bound immutable owner
executable. Its provenance must bind the original runtime and native manifest.
All enrolled service and cryptographic worker pins remain unchanged. The
controller verifies the selected build in memory before launch; a retained
selection record is audit data, never financial or validation authority.
An archive codec change also requires a matched verifier before enrollment:
the verifier identity belongs to durable publication authority and cannot be
substituted through owner selection or edited setup pins.

A diagnosed coordinator-server repair can use the separate
`resume --provider-daemon-build BUILD_ID` selection. It accepts one published
provider role bound to the original runtime, native manifest and retained
provider plan. It changes only the daemon launch; the original owner-side
`provider_worker` client, enrolled verifier, archive worker, keys and grants stay
pinned. The selected daemon runs the exact retained plan and stores. Its audit
selection record grants no monetary or verification authority.

After an authenticated query establishes that the original approval was accepted,
an owner may explicitly call `continue_original_contact_payment(&retained)` once
to resume that same payment, then return to `query_original`. The helper checks
the original retained Confirm body, its SHA256 and delivery receipt, and sends
only `Continue { command_id }`. It does not create another ID, Confirm or quote,
change the fee, or retransmit after an Unknown reply. `contact_payment` refuses
this mutating command; use the explicit retained-command helper.

The actor requires the existing authenticated operation and its retained approval
in the current wallet context. Missing or foreign operations refuse before work
is queued. Continuation respects pause and current signing/service/history gates.
An accepted quote's initial admission expiry does not erase its approval or renew
its expiry: current receiving and request policies are checked before signing.
Prepared inputs remain reserved and are reconstructed exactly. A recorded proof
dispatch without a reconciled outbox refuses another proof. A retained outbox
continues only its exact candidate bytes; a verified completed payment queues no
new work. Querying alone never resumes a payment after an actor restart.

The separately owner-authorized S08 run02 Mint-C recovery is a fixture-only
startup path, absent from ordinary IPC/configuration. Its retrospective decision
binds the original request, complete retained preparation, selected head and
execution/artifact evidence. One selected financial-history transaction appends
and consumes that decision, yielding one process-local, non-cloneable permit.
Reopen never recreates it. Original dispatch, nonce and reservations remain;
failure after consumption exhausts the grant. No candidate existed, so this
prepares the first proof with fresh output randomness while preserving every
retained recipient/amount/key/input obligation. One explicit absolute 7200-second
attempt and 1800-second proof cap remain limited by original signed expiries.
Current archive verification audits the same workflow records; this path requires
an explicitly selected current supplemental auditor alongside the actually
executed original verifier bound into enrollment. Both must accept identical
archive/context bytes and descriptors under one shared verification deadline;
the original verifier identity and token remain unchanged. It cannot authorize another fixture,
command, automatic retry, replacement transaction or history reset.

At each signing or sealing boundary, all distinct recipient and sender contact
floors use one captured time. Every prospective row prepares before the existing
atomic batch commits; a later invalid policy leaves the entire batch unchanged.
Funding aggregates all legs by asset and reserves the complete eligible input
set once. Input/output limits include fee inputs and every change; oversized or
underfunded requests refuse without splitting or partial reservations.

Native checks may finish after the bounded IPC wait. While the owner is idle,
the next identical Status or outgoing Query can retrieve one completed,
previously undelivered observation. It is marked Cached (or remains Guarded),
retains its observed height, and grants no spending authority. This mechanism
does not cache incoming Available results or spending commands. Publication and
write-time fences can still delay the first response.

Status, read-only Discover/Quote/Estimate and original-ID Query/FeeEvidence allow
up to 30 seconds for the actor's reply.
Their client response window is 62 seconds, including one existing queued
service turn. These reads perform fresh authenticated provider checks; the
longer reply allowance does not change framing, queues, financial-command
waits, validation, or the restrictions on reusing a late observation.

An identical Contact read or Quote request can also retrieve one previously
undelivered result while the owner remains idle. Contact matches the exact root;
Quote matches the complete ordered leg list, offered fee, memo and request association and retains its
original quote bytes and expiry. These informational results do not establish
freshness or spending authority; Confirm still checks current policy and the
quote's expiry before admission. VerifyContact and Confirm are not cached or
automatically repeated after an uncertain reply.

A bounded process-local crypto cache may reuse an actually verified NAM
payment for the same verifier, exact bytes, context and genesis. Canonical
profile parsing and current anchor membership still run on every call. This
caches no finality or eligibility verdict: recipient availability still checks
the actual imported note, native position, ownership, current witness, spending,
seals, locks and selected head each time. Retained current envelopes remain
exact-byte delivery data and do not enable old wallet decoding.

After reopening, an explicit identical Confirm can request a guarded continuation
of a proved, unapplied operation from its authenticated bootstrap or
exact private SELECT. An inherited SELECT after a verified successor FENCE can
precede first protection; it must match the owned head, private manifest and
public record, with the exact signed/proof-dispatched pending operation still
unapplied. This does not establish initial protection. It reuses the exact original
outbox, frames and locks, refreshes actual protection, and must pass the ordinary
current-head, native escape and write gates before release. Before initial
protection, an authenticated bounded all-output operation with incomplete delivery
frames may seal only its missing frames under current policy. This requires the
exact selected private/public binding and refuses any authenticated ESCAPE
decision. It never reproves, reseals an existing frame, repeats bootstrap or
rewrites established initial-protection provenance.
An already applied operation remains observational; reopening alone queues no
monetary work.

The initial quote expiry gates first admission. A later begin or continuation
authenticates the exact selected accepted operation and its unchanged quote;
that initial expiry alone does not cancel accepted work. Current recipient and
sender policies, signed request expiry, context, funding and writer checks still
apply. Proof preparation keeps its configured time cap and the actual policy
and request lifetimes. An unaccepted expired quote or changed accepted payload
refuses; continuation never refreshes the quote or creates another command.

Protected-stage reentry is explicit same-operation re-delivery, not proof that
bytes never escaped. A positive authenticated ESCAPE record remains guarded;
an empty lookup is inconclusive and supplies no release permit. The fresh common
release gate still supplies the required authority.

Selection funds each asset independently. A positive token-payment fee requires
real eligible CEC notes; a zero-fee token payment requires no CEC note. For a
CEC payment, amount plus fee is funded once with no duplicate input. One bounded
output collection carries the recipient and every nonzero change note. Both
required provider copies must cover every exact output and required dependency
before the common release gate. Sender completion validates and installs all
expected changes coherently before retiring inputs.

CEC monetary cost and sponsored service admission are separate. A quote reports
the configured covered service policy; the actual finite storage/funding
preflight still runs before proof/release and can defer admission. A cached quote
or request signature never replaces the native proof, durable signing intent,
two-copy recovery protection or release gate.

## Native swap owner operations

S04 adds [`swap_owner::Command`](src/swap_owner.rs) through
`TypedRuntimeCommand::Swap { operation }` to this same owner actor. The exact
[`S04 local selection`](../../docs/swaps/nam-swap-contract.md#selected-s04-local-scope-and-evidence-boundary)
requires four fixed validators at 12,000ms, loopback APIs, original pinned
workers/services and exact `CEC-SWAPS/S04/r1`, optional `p1`, or owner-authorized
`r2` through `r12` in the retained swaps worktree. Earlier runs and their guarded
state remain retained; the owner authorized conditional fresh `r9` through `r12` after
an identified cause or correction, never automatic retries. This interface is implemented; its native/recovery acceptance
journeys are pending execution. It grants no external-chain or public authority.

The original S04 binding requires eight pinned worker roles: provider, archive,
envelope, seal, contact, verifier, current_discovery and escrow. The dedicated
escrow signer/opener ABI is `pndr-s04-escrow-stdio-v1`; runtime `escrow_worker`
must match that original pin. It is separate from `RequestRuntime`/mailbox input;
the S04 adapter sets `requests: null`. Signing uses the existing protected owner
bootstrap/current writer rather than a newly supplied raw authority file. The
[S04 observer lock](../../artifacts/abci-observer-swaps-s04-lock.json) independently
pins the fixed-four helper; standard/S06 observer identities remain separate.

Claim and Refund pay to the owner's own receiving policy. Their
`services.recipients` map therefore includes that original receive route as well
as counterparty routes, using its existing enrollment and receive-key cipher.
The restored S04 owner uses the authenticated `original-inputs/receive-key-cipher`
recovered from its original kit.

| Operation | Required private inputs and result |
| --- | --- |
| `Approve` | Canonical bilateral `agreement_b64`, independently retained `expected_b64`, own `role` and `identity_hex`; current timing and selected native context are checked before retaining `approval_id_hex`. A packet cannot create its own independent approval. |
| `Fund` | Stable 16-byte hex `command_id`, retained `approval_id_hex`, independently verified `claimant_root_hex` and exact CEC `fee`. New funding rechecks current negotiation/exposure policy. |
| `ImportEscrow` | Retained claimant `approval_id_hex`, independently verified `funder_root_hex`, actual `funding_tx_hex` and `frame_b64`. First advance authenticated native history through the Fund and a signed successor using normal discovery; `history_target` alone does not request that advance. Use the original role-1 receive discovery grant/key and pinned current-discovery worker. An empty frame selector discovers the original protected frame; a supplied frame must occur in that authenticated catalog. The checked participant package is joined to actual native funding before retaining a trade. |
| `Claim` | Stable `command_id`, retained `trade_id_hex`, exact `fee`, original `preimage_hex`, and explicit `native_only_test: true`. This selects only the knowingly authorized local native claim. |
| `Refund` | Stable `command_id`, retained `trade_id_hex` and exact `fee`; authenticated prior committed native maturity and retained conflicts still govern eligibility. |
| `Continue` | Only the original `command_id`; the owner authenticates original outcome and preserves exact proof, candidate, frames, fee, reservations and exposure history. It cannot regenerate a missing proof or blindly resubmit an uncertain outbox. |
| `Status` | Optional `trade_id_hex`; read-only owner observation, with no release or new spending authority. |

Use owner-private files/client state for agreement, expectations, handoff and
preimage inputs. Do not put them in command-line arguments, environment dumps,
logs or support artifacts. The following Rust fragments assume those values and
one stable command ID have already been obtained and retained privately:

```rust
use cec_wallet::swap_owner::Command;

let approval = client.retain_swap(Command::Approve {
    agreement_b64, expected_b64, role, identity_hex,
})?;
let approval_reply = client.deliver_once(&approval)?;
// Read approval_id_hex only from the actual checked reply.
let funding = client.retain_swap(Command::Fund {
    command_id, approval_id_hex, claimant_root_hex, fee,
})?;
let observed = client.deliver_or_query_swap(&funding)?;
// On reopen, load the original retained request; ordinary repetition only queries.
let same = client.load(funding.local_request_id())?;
let current = client.query_original(&same)?;
// Explicit operator continuation after an attempted original financial command:
let continued = client.continue_original_swap(&same)?;
```

`retain_swap` accepts all typed operations. Fund/Claim/Refund retain immutable
request bytes under their stable command ID; changed trade/fee/preimage/branch
with that ID refuses. `deliver_or_query_swap` supports only those financial
approvals and performs at most one local delivery attempt. Subsequent calls and
`query_original` use read-only `CommandStatus` for the original financial ID,
including a retained Continue. Approve/ImportEscrow/Status use `deliver_once`;
a missing reply does not automatically repeat them. Keep their original private
request/receipt for diagnosis. `continue_original_swap` requires the exact
original attempted Fund/Claim/Refund and matching retained receipt, then sends
only Continue for that ID. It does not replace the original request or receipt.

Local S04 submission shares the caller's finite I/O allowance across at most
three attempts. Only a decoded prequeue `NotReady` with no DATA permits another
attempt, which receives only the measured unused allowance. Each attempt still
uses the original absolute parent and fresh write authorization. Transport errors
and missing acknowledgements grant no retry.

Original-ID `CommandStatus` reads use the same finite observation waits and
same-ID late-result cache as the equivalent contact-payment query. They do not
authorize delivery or submission. A reported collector error remains an uncertain
payment outcome. The S04 controller records `UNKNOWN` or `PENDING_UNKNOWN` with
a collector error and stops that journey without an absence claim. S04's
availability relay does not finish a failed collector's receipt. Pending states
without an error and final-receipt states continue within the original deadline;
an authenticated checkpoint wins over a retained error. No error grants
permission to release inputs or retry.

Continue first refreshes authenticated native history. An included original is
observed without resubmission. An uncommitted outbox whose durable initial
protection is already established stays guarded. Before initial protection,
Continue may resume only the exact retained signed stage through the existing
proof/frame/lock/publication checks and fresh protection. Expired new funding
refuses before protection preparation; the release boundary rechecks its cutoff.
A transient `Deferred/TRANSPORT_BUSY` query is still in progress. An original
activity marked `guarded` and `needs_attention` stops automated waiting unless
its financial state is already `verified_final`; it supplies no retry authority.

Typed approval, trade/opening, N reservation, participant handoff and monotonic
exposure records live in the existing encrypted wallet/archive. Cross-record
audit requires the original Swap `WorkflowOperation` with its exact retained
quote, selected policies and send request. Existing send requests retain exact
plans; the ordinary workflow, proof worker, outbox and
protection graph retain their original roles. Funding selects one sufficient
principal note plus at most two separate CEC fee notes, even with CEC principal;
unavailable shape refuses rather than silently consolidating. Resolution may
reserve N with no ordinary inputs when its exact fee is zero. C never becomes
an ordinary note or balance. Claim exposure commits before secret-bearing
worker dispatch and remains set across failure or uncertainty. Fresh funding
rechecks current timing at actual protected release and every HTTP write; proof
completion alone supplies no later funding authority. Protective claim/refund
do not inherit the new-funding expiry gate.

Every output uses nonzero native order: funding C is index 0; with no principal
change, fee change is index 1. Claim/refund payout is ordinary index 0. The typed
participant frame is distinct from `Payload`; normal import handles only ordinary
payout/change openings with complete independently bound native verification,
exact output/position/tree/owner/nullifier joins and current selection. Complete
two-copy protection still covers C, participant data, ordinary outputs and owner
recovery dependencies before release. The original opening/rho is reused on
reopen. See the [native swap contract](../../docs/swaps/nam-swap-contract.md)
and [original-kit recovery](PNDR-OWNER-SETUP.md#s04-original-kit-swap-recovery).
VIEW's ordinary-Transfer disclosure remains separate; swap disclosure is a
future integration seam, not an authorization granted by this owner API.

## Shared fee offers and conditional additions

`Estimate { legs, max_age_seconds }` provides ordinary Transfer advice: the current immutable policy ID,
conservative pre-proof byte/work bounds, canonical per-asset amounts and bounded
recent authenticated included-rate/utilization advice. It compares configured
local nodes' exact checkpoint files with the already verified history, deduplicates
identical blocks and refuses stale or foreign evidence. With unavailable evidence
it reports a manual choice. Advisory freshness uses Unix time; signed PNDR service
clocks remain separate. The estimate never changes an offer or guarantees inclusion.
`Quote` and explicit confirmation retain the exact CEC `fee`, including zero.

`EstimateSupply { request, max_age_seconds }` uses the same estimator with the
current signed supply kind: zero controls have no monetary proof or fake note
work; funded controls, mint and burn use their actual one-proof class plus issuer
authorization. `EstimateContribution` authenticates the public target/Reserve
and estimates the complete target-plus-addition group, including the unchanged
target once, conditional evidence and the addition's own work. Its suggested fee
is only the additional offer after subtracting the target's retained offer;
zero advice means no addition is needed, not a fee-zero contribution. Both responses
bind the exact supplied request; neither approves or increases its fee. Current
DPoS PlanSummary advice uses the same estimator with its kind-derived linked
claim/funding proof count. These bounds remain advice, not eligibility or finality.

Every `SupplyRequest` (`register`, `mint`, `burn`, `rotate`) has a mandatory canonical
atomic-decimal `fee` string. Positive offers select independently owned eligible CEC
inputs and protected CEC change in the same signed/proved operation. Zero-fee controls
remain inputless and proof-free; zero-fee mint remains genuine inputless issuance.
The current three-input/seven-output bound includes funding and change; oversize or
unfunded requests refuse without splitting or accepting token deficits as CEC fees.

`Reserve { command_id, quote }` explicitly approves the same payment with Reserve-only
publication. Its immutable workflow and send request retain that mode before proof.
After complete ordinary protection it obtains a genuine Reserve certificate without
an unconditional Publish promise. `FeeEvidence { command_id }` reads the retained public
Reserve/group bytes. These certificates are evidence of obligations, separately from
signed native history and finality. Ordinary `Confirm` retains its existing publication
path.

`Contribute { command_id, request }` takes only public `target_b64`, `reserve_b64`,
a `slot` from 0 through 7, the contributor's sorted distinct owned `funding` nullifiers,
an exact positive decimal `fee`, and explicit `certify_only`. The owner authenticates
the exact Transfer target's live Reserve eligibility, selects only its own CEC and
binds the whole approval into its ordinary encrypted workflow/intent/outbox. It protects
any real change and the sender archive before requesting distinct conditional quorum
authorization. `certify_only` retains that obligation without submitting its group;
it creates no cancellation or expiry right. Exact continuations reuse the original
candidate, proof, command, frames, offer and slot; uncertainty keeps funding locked.

A contribution collects only with its target in the same native checkpoint. Ordinary
Query/Continue reconciles an authenticated terminal target result: an uncollected
addition becomes `retired_uncollected`, retains its private history/tombstone and
releases only its own funding guards. No potential change is imported. The still-unspent
original funding can then fund a separately approved operation. Pending or absent
responses never establish terminality. If a worker result was lost before outbox
retention, authenticated target terminality can retire the retained intent only
when its original funding is still unspent. The dispatch history remains and no
missing candidate identity or collection result is invented. Recovery binds both
the terminal target and any invalidating winner to the recorded observation cut.
Guarded archive copies preserve their old locks
until normal authenticated reconciliation; restoring DATA never appoints a writer.
Current group receipt bytes have explicit target-first framing and are verified by the
same evaluator; a conditional certificate is never read as ordinary Publish.

## Requests, discovery and activity

Use `retain_payment_request` with one stable creation ID, intended payer contact,
full `asset_hex`, fixed positive amount, memo and expiry; deliver/query that retained command as
above. Creation and private delivery are asynchronous. Requests allow at most
604,800 seconds of lifetime, bounded further by the authenticated receiving
arrangement. Request memos are at most 256 UTF-8 bytes without control characters;
ordinary payment memos allow at most 512 bytes. The requester signature binds
the intended payer, current context, complete asset ID, amount, memo, receiving arrangement and
expiry. It authorizes no payment or debit.

Call `discover_contact_payments(32)` to queue or observe discovery. The current
owner adapter accepts only limit 32 for its complete bounded batch; `Activity`
still accepts page limits from 1 through 32. Inspect the actual
`RuntimeResponse.status`: `Accepted` is
background admission. Combined request/payment discovery remains `Accepted`
until an actual completed `Observed` response carries `Response::Discovery`
counts. A newly discovered request can become inspectable before the combined
job finishes; `Quote`/`Confirm` may refuse as busy while that job is in flight.
Consume the discovery completion before quoting. Repeating this nonfinancial
command observes completion without changing the spending command; a missing
reply never authorizes a new payment ID. `InspectRequest` reads a discovered
request; `DismissRequest` retains dismissal. Approval is the explicit `Quote`
with `request_id`, followed by
stable-ID confirmation. Repeated approval retains the same association and does
not create another spend. An expired, foreign or altered request refuses.

Payment discovery authenticates the complete bounded catalogs and two-copy
object equality before selecting the current `PNDRNAME` envelope family. Shared recovery
capsules, archive chunks and other opaque objects remain retained outside payment
intake. Recognized NAM output objects still require strict supported framing, HPKE,
final-payload association and native checks; malformed or unauthentic frames cannot fall
back to opaque nonpayment data. This selection neither deletes recovery
dependencies nor relaxes their protection obligations.

Read `Activity` in pages of at most 32, passing `next_after` back unchanged.
Cursors distinguish outgoing command activity from incoming owned-note activity;
incoming items have no invented local spending command. Their `root_hex` is the
receiver's own root. `sender_identity: unverified` remains explicit: HPKE opening,
a memo or an associated signed request does not authenticate a payment sender's
contact identity. Activity also reports financial state, delivery, current and
initial protection, freshness and verified height separately.

`Sent` requires verified financial finality and established initial durable
protection; it does not mean the recipient opened the payment. `Available`
requires authenticated recipient ownership and eligibility. Postdispatch
uncertainty remains `CheckingPayment`; later protection degradation does not
undo verified finality. Outgoing approved requests can report `Paid` from their
exact retained operation's verified finality. The current final private payload
contains no memo/request reference: incoming requests remain pending rather than
inferring `Paid` from equal asset/amount. Owner-local memo and request association
remain bound to the exact sender command. Request approval, mailbox receipts and
successful decryption alone establish neither credit nor spendability.

## Privacy and scope

Owner IPC is a private interface authenticated to the workstation UID. Its
amounts, contacts, activity and exact command/request associations are intended
owner data, not public API fields. That UID and owner-private files are the local
trust boundary; this does not isolate mutually untrusted applications using the
same UID. Late Status/Discover/Contact/Quote observations stay within one actor,
bind their exact read request, are consumed once and are invalidated by other
commands or worker changes. They carry no new confirmation or spending authority.

Discovery works without notifications. An optional notifier can use
[`generic_notification`](src/pndr_api.rs), whose entire payload is
`Wallet activity available`; keep amounts, contacts, memos, request/transaction
IDs, handles and derived identifiers out of notification/default telemetry.

Ordinary creation and intake use one 2048-byte padded final envelope per ordinary
output. Its plaintext is `cec_nam::private::Payload`: exact completed
transaction ID, ordered output index, owned opening and recipient/delivery-key/
recovery-key/generation/purpose associations. No paired action/nullifier-derived
rho, separate reference, predecessor frame or fallback reader remains. The
purpose-separated X-Wing keys and signed receiving arrangement bind a canonical
32-byte NAM owner. Padding does not hide provider access, equality or timing;
the accepted [D09 observer model](https://github.com/echo28303/cec-support/blob/e2eb4240cfac9eab8f03cfcf505fc2a1fadca927/programs/CEC-PNDR/decisions/D09-S24-METADATA.md)
uses no PIR. S04's protected C instead uses the distinct typed `PNDRS04E`
participant frame and `ParticipantPackage`; it is never decoded as a note memo.

The current public NAM payment contains context/kind, offered CEC fee, root,
ordered commitments/nullifiers and the joined proof. It contains no private
asset/amount/owner/opening or recipient/change envelope. Certificates and native
checkpoints establish their own public authentication/finality boundaries.
A Swap statement additionally exposes its native predicate fields, C/N and branch;
a claim intentionally makes the exact preimage public. Its asset, principal,
beneficiaries and original opening remain private participant/owner data.
Owner-local activity carries asset and exact amount; outgoing activity includes
the known offered fee, while incoming activity leaves that sender fee unknown.
Generic notifications stay constant.

Providers see scoped credentials, selected records/handles, ciphertext lengths
and equality, timing, volume and replica/migration associations. Receipt aliases
and batched reads can reveal historical service/namespace associations; batching
does not hide record selection. Signed directory issuer/service pins, generations,
renewal and writer-handoff/FENCE metadata remain visible to the relevant services.
Co-hosted validators/providers can correlate their views. Keep original kits,
bootstrap capabilities, selected arrangements, handoff/readiness records and raw
helper captures private; they are not support/public exports. Closed stage/class
and duration diagnostics still reveal workflow timing.

Tor is optional and Off by default for new enrollment. Off exposes address/timing
to a remote carrier and makes no anonymity claim. Explicit private routing keeps
its authenticated selected route and refuses failures without direct, DNS,
redirect or public-lookup fallback. The current local setup/restore adapters
refuse unsupported Tor selections before dispatch; they do not implement a Tor
enrollment/recovery carrier. The local S30 directory-renewal/helper path uses
signed metadata and authenticated private Unix IPC, not an Internet fallback.

The 2048-byte policy applies to final output envelopes, not every archive,
recovery/control object, batch response or carrier. Encryption does not establish
IP hiding, provider-query privacy, global timing resistance, physical provider
independence, secure erasure, malicious-provider completeness, global latest-history
detection or lifetime availability. An authenticated missing-dependency refusal
does not detect every withheld newer suffix. Original-kit custody, required
retained data and public history/service dependencies still matter.

This payment entry point remains headless and consumes enrolled software-backed
authority. Reopening metadata alone does not demonstrate complete cold recovery.
The [streamlined S31 review](https://github.com/echo28303/cec-support/blob/e2eb4240cfac9eab8f03cfcf505fc2a1fadca927/reports/CEC-PNDR/S31/SUMMARY.md)
records its selected evidence. Before public testnet exposure, review the actual
integrated wallet/API/explorer/native-asset exports and selected carrier
DNS/redirect/egress failures. New external routes, exports, schemas, capabilities
or transport modes trigger that review earlier. S31 does not qualify future
NAM/Tauri integrations, production anonymity or public activation.
