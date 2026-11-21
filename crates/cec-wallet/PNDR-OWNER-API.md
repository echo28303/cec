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

For a W03 derived account, use
[`AllocatedAccount::start`](src/wallet_accounts.rs) with the live retained catalog,
original allocation, independently selected context/backend and setup request.
The Linux `wallet-accounts-candidate` feature supplies an ephemeral expected leaf
only to the internal startup check. Under the existing setup lease and actual
publication-aware financial writer, startup verifies the immutable association,
exact retained financial seed/owner and saved-kit readiness before starting the
same backend/actor. The setup lease uses the selected account directory from the
original request; `owner_root` may be an enclosing service scope, while the
wallet/keyring/public-pages paths must remain exact children of that account.
Neither root nor leaf is serialized in `OwnerRuntimeConfig` or
IPC. Ordinary `start`/`start_file` refuse derived bindings they cannot validate.
Each selected handle keeps its account/context; another selection cannot redirect
its pending approval, original operation, inputs, fee or change. See
[the binding and retry contract](../../docs/wallet-keys/ACCOUNTS.md).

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
Legacy and historical PNDR S18 monetary archive readers are unsupported.
Swaps S18-P2 selects `dpos_i5_local_v1` through its separate current binding;
its slice name does not select the retired archive reader.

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

Status, read-only Discover/Quote/Estimate/FeeEvidence and contact
PreviewContact/AcceptContact/VerifyContact allow up to 30 seconds for the actor's
reply and 62 seconds for the client, including one existing queued service turn.
Contact review and acceptance authenticate current provider data and can publish
protected private state synchronously. Original-ID Query/CommandStatus use their
separate 180-second actor and 362-second client windows. These response windows
preserve framing, queues, financial-command waits, validation, current authority,
service expiry and the restrictions on reusing a late observation. An Unknown
contact acceptance retains its exact attempted request; it is not a rejection or
permission to create a replacement acceptance.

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
`r2` through `r16` in the retained swaps worktree. Earlier runs and their guarded
state remain retained; the owner authorized conditional fresh `r9` through `r16` after
an identified cause or correction, never automatic retries. This interface is
implemented, and R15 passed the selected same-run native wallet/recovery acceptance.
It grants no external-chain or public authority.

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
Selected finalized Claim/Refund payout receipts use the same disclosure API
below. VIEW's control, spent-status, snapshots/grants and reusable account views
retain their Transfer-only origin boundary.

### Selected local current-NAM external connection

The distinct `swaps-s06-local-v1` profile admits only the selected S06/r3 root,
original worker pins and four-validator native context with 12-second blocks
and five-block epochs. The unused 240-block S06/r1 initialization remains frozen.
The completed S05 route
and its frozen executable/history remain retained at their original pins. Shared native funding,
participant import, proof, reservations, protection and exact continuation keep
using the existing owner journal. S04's `native_only_test: true` Claim remains
confined to S04. In S05/S06, `ProtectiveClaim { command_id, trade_id_hex, fee }`
derives its preimage from independently fetched matching external calldata and
retained provenance. It has the same stable-ID query/continuation lifecycle as
Claim. An explicit S05/S06 Claim with `native_only_test: false` must match that
observed preimage; a coordinator-supplied preimage alone grants no authority.
A reverted external transaction or expired quote does not revoke protective
native resolution, and retained public knowledge needs no new external RPC.

`OwnerRuntimeConfig.swap_external` optionally pins a private JSON selection at
`wallet_directory.parent()/swap-external-selection.json`. It selects a loopback
RPC socket, `cec_swap_base::nam::SelectedLocalPolicy`, emergency ETH reserve and
`signer_key: PinnedFile` for the owner's separate raw32 private file
`swap-external-key`. Deployment genesis, token/code, escrow/code and policy pins
come from this selection independently of incoming terms. S06 requires
`route: NativeEth` or `DirectToken { expected_decimals: 6|18 }`; missing route
or precision refuses. Its version-2 journal does not convert old S05 history. Each native trade's
external encrypted journal/keyring is isolated beneath that same wallet parent
in `swap-external/<trade-id>` and `<trade-id>-keyring`. Before any external
financial preparation or signing, the existing encrypted native owner store
retains a dependency bound to the exact trade, approval, owner/role, selection
hash and paths. A registered trade requires both registered external directories;
losing both cannot select fresh initialization. Incomplete or missing retained
state refuses without reset. Explicit S08 activation can bind replacement paths
while preserving the complete original chain, independent checkpoint and selection
provenance. This dependency is not another financial journal: native recovery
alone does not reconstruct the external journal/keyring or signing factor.
The [protected composition](PNDR-OWNER-SETUP.md#s08-funded-swap-checkpoint)
retains those separate factors.

`External { trade_id_hex, operation }` executes inside the sole owner actor:

| `operation` tag | Inputs and checked behavior |
| --- | --- |
| `prepare` | `action`, `gas_limit`, `max_fee_per_gas`, `max_priority_fee_per_gas`, optional `preimage_hex`; returns the durable original `attempt_id_hex`. `Claim` independently discovers and verifies actual external backing before durable exposure. |
| `sign`, `submit` | Original `attempt_id_hex`; signing and body writes recheck action authority. Native-sensitive funding and abort observations first refresh original authenticated native history within the existing parent deadline; opening an owner or setting history_target alone does not advance its selected cut. Funding requires actual descriptor-bound native proof, C/N, original candidate/application/output placement, current unspentness and signed timing. |
| `query` | Original `attempt_id_hex`; reconciles its canonical charge without retransmission. |
| `continue_original` | Original `attempt_id_hex`; explicit lookup-first continuation may transmit only the retained exact original signed bytes. |
| `track_funding` | `transaction_id_hex`; verifies the independently fetched exact external funding. |
| `verify_delivery` | `transaction_id_hex` and `action` (`Fund`, `Claim`, `Refund`, `Withdraw`); token operations verify exact recipient/escrow deltas. ETH Claim/Refund report unpaid credit (`delivered: false`); only exact canonical Withdrawn/zero-credit/gas-adjusted delivery reports `delivered: true`. |
| `observe` | Independently scans matching pending/mined secret calldata, including failed/reverted attempts, and retains public knowledge before identity refusal. No secret is returned. |
| `abort` | Observes the original descriptor-bound native funding proof, exact C/N and current consumption, plus actual checked canonical external escrow/backing. Returns native-only-funded or both-funded-without-locally-known-exposure, original refund thresholds and maturity flags. Exposure requires protective resolution; consumed native funding is already resolved. Unknown or invalid external identity remains refusal. No proof, reservation, refund or financial submission is created. |
| `status` | Reconciled per-action actual/reserved fee accounting and residual token allowance; ETH additionally returns authenticated `eth_credit` state, beneficiary and backing. Amounts are decimal strings. |

Automatic funding discovery begins at the external journal's creation height.
When the original Fund predates that journal, call `track_funding` with its
public transaction ID before preparing Claim. This ID is a locator, not
authority: the owner independently fetches and verifies the original transaction,
receipt, event, canonical ancestry, selected identities, exact terms and current
backing. Claim preparation and release still recheck that retained funding.
The S05 fixture explicitly tracks Bob's original Fund in Alice's owner before
the first secret-bearing preparation.

Wei fee fields and the selected emergency reserve preserve `u128` exactly: serialization uses canonical decimal
strings; decoding also accepts exact JSON `u64` numbers. Floats, negatives,
leading-zero/string aliases and overflow refuse.

External action enum values are `ResetAllowance`, `Approve`, `Fund`,
`RevokeAllowance`, `Claim`, `Refund`, `Withdraw`. Native ETH refuses allowance
actions; tokens refuse Withdraw. Withdraw always pays the fixed terminal
beneficiary, never a command-selected destination. Its fee class is derived from
authenticated state: claim-credit uses the native contributor external_withdrawal
budget; refund-credit shares the external contributor external_refund budget
with Refund and failures. Fund gas excludes principal; pending principal remains
in real-balance reservations. Requests and replies remain private.
Abort's native maturity uses only authenticated prior committed native time;
its external maturity uses the checked canonical EVM time. Neither wall time
nor external maturity establishes native refund eligibility. A diagnostic
no-locally-known-exposure result does not establish global absence of disclosure
or promise that both refunds can succeed; actual dispatch retains each original
owner's fee, reservation, maturity and fresh authorization checks.

Every external reply includes retained `attempt_ids_hex`, accounting and monotonic
`possibly_exposed`; these JSON diagnostics are never portable native funding
authority. A lost reply queries the original attempt; a fresh preparation cannot
replace an unresolved attempt. External operations use `deliver_once`, then an
explicit new query/status request. The native funding capability is opaque,
nonserializable and borrowed from the actual authenticated owner view across
external funding writes. External intent, exact signed bytes, nonce/fee groups
and exposure use the existing encrypted external journal, with aggregate signed
fee limits and unresolved reservations preserved.

The current Bitcoin backend uses the same owner commands and external-history
registration. Its closed selection is
`{"backend":"bitcoin","policy":SelectedLocalPolicy,"signer_key":PinnedFile}`,
where policy is `cec_swap_btc::nam::SelectedLocalPolicy`. Core paths, version,
hashes, loopback port, original wallet/datadir/anchor, canonical script, branch
keys and separate branch fee reserves are independently selected. Existing EVM
selection JSON and action tags retain their existing meaning.

| Bitcoin `operation` tag | Exact inputs and behavior |
| --- | --- |
| `prepare_bitcoin` | Typed `action`: `Fund { inputs, change_script, fee_sats }`, `Claim { fee_coin, fee_sats }` or `Refund { fee_coin, fee_sats }`; a coin contains full parent transaction and vout. Returns durable original `attempt_id_hex`. |
| `sign_bitcoin` | Original `attempt_id_hex` and optional Claim-only `preimage_hex`; independently validates the owner's branch signer and both SIGHASH_ALL signatures. |
| `replace_bitcoin` | Original `attempt_id_hex`, greater `fee_sats`; same two inputs, branch, principal and destinations. Funding replacement refuses. |
| Shared operations | `submit`, `query`, `continue_original`, `track_funding`, `verify_delivery` (`Fund`, `Claim`, `Refund`), `observe`, `abort`, `status` retain original-attempt semantics. Bitcoin refuses EVM `prepare`/`sign`, allowance actions and Withdraw. |

Approval atomically reserves the complete script, hashlock and own fee coin
against a second approval. Every exact BTC input remains assigned to its original
approval before signature or transmission, including through reorg/UNKNOWN and
RBF. Missing original scope/history dependencies refuse native funding or new
external risk. A retained Bitcoin journal can be observed without its missing
signing key; further signatures still require that exact independently pinned
key. No timeout releases reservations or selects other inputs.

Bitcoin Claim/Refund input zero is the principal HTLC, input one the acting
owner's confirmed P2WPKH fee coin. Output zero delivers the entire principal;
optional output one returns nondust fee change, even when both output scripts or
amounts match. Delivery identifies exact txid:vout and wtxid with checked block
evidence. `possibly_exposed` and observed preimages never rewind. Every actual
secret-bearing write still checks the signed reveal cutoff; read-only query and
protective native Claim remain separate. Abort is diagnostic and never refunds.

### S18-P2 current protected owner

The distinct `SwapsS18Local` descriptor and exact S18-P2 permit compose the
existing protected owner with real native financial handover and local Bitcoin
Core. Alice, Bob and Carol retain independent protected p/q/r accounts;
validator3 has the separately protected fourth account/service binding needed
for its own approved Adopt/RequestExit. It is an operator, not another swap
participant, and no swap actor supplies validator signing or reward custody.
The exact profile, paths, capacity and single-run limits are maintained in the
[S18 integration contract](../../docs/swaps/s18-integration.md#s18-p2-exact-local-profile-and-custody).

S18 preserves `HistoricalNam2` Swap semantics and normal current authorization,
proof, reservation and original-operation rules. Its original Fund may be held
at the actual Reserve-before-Publish boundary while the independently approved
power change and all-old/all-target handover complete. The hold and financial
status interfaces cannot create a candidate, report, ACK or readiness grant.
New Fund, external Claim and native ProtectiveClaim still require their own
normal explicit approvals. In particular, restored Start and public-secret
observation do not approve the first native ProtectiveClaim. S18 enrolls no
automatic monitor; the historical S08 monitor API below retains its own scope.

Source-denied return composes the existing FullWallet-v3/Current Catalog,
original-kit restore, successor FENCE and protected recovered capability. The
managed destination calls `NativeRecoveredWallet::recovered_start_preview`,
current-factor `approve_recovered_start` and
`start_recovered_with_native_ready`. The native-ready handoff checks the exact
original controller selection, boot and work parent. Neither the handoff socket
nor status grants Start, spending or a later Claim. Fresh native/financial
readiness, original signing history and current writer checks remain at use.
The [setup contract](PNDR-OWNER-SETUP.md#s18-p2-saved-material-return) describes
saved-material and isolated Core inputs.

Selected receipt export uses the same sensitive native approval for original
and recovered sessions. Managed transport accepts an exact **Sensitive** grant
only after session/client/configuration, command digest, generation, original
deadline and one-use checks; it never mints or downgrades the grant. Missing,
ordinary, stale, changed-command or replayed grants refuse. The current factor
ceremony reads the original pending allowance without renewing it.

`CompiledDisclosureCli` pins the normal wallet CLI executable. After native
approval and guarded source reselection, it sends one canonical approved record
over a private inherited socket to `disclosure-export --coordinator-fd 0`.
The child receives DATA, not the session, grant, wallet or an alternative export
authority. Selector/digest/destination and pinned destination-parent identity
must match; the normal private no-clobber/durable file writer owns publication.
A declined export releases no record to that child. The normal independent
verifier uses the explicit S18 local reader and exact permit, as described in
[selected payment disclosure](#selected-payment-disclosure).

### Bounded current-owner monitor

S08 adds `MonitorEnroll { policy }`, `MonitorSet { trade_id_hex, mode }`,
`MonitorTick { trade_id_hex }` and `MonitorStatus { trade_id_hex }` to this same
serialized owner command path. [`swap_monitor::Policy`](src/swap_monitor.rs)
binds the original trade/approval, role, native context, terms/backend,
beneficiary, exact fee, one stable command and finite time/height/tick bounds.
Enrollment also retains the existing derivation's actual native command ID.
The immutable encrypted enrollment and its joined current-state index preserve
enabled/paused/revoked state, due time and bounded backoff. Revocation is terminal;
pausing does not release obligations.

A due tick performs fresh original observation/reconciliation and may issue
only the enrolled native `ProtectiveClaim`. It persists intent before dispatch;
an existing operation is queried with its original ID, retaining uncertainty
without another proof. Manual Claim shares that command, fee and reservation
boundary. New Fund, first external disclosure, external retransmission, RBF,
general refunds and onward payments require explicit owner requests. The
intentional protected native Continue guard remains unchanged.

The caller schedules bounded ticks using the returned next due time. A tick
uses the resident owner rather than reopening the wallet. Public BTC and EVM
observation can open authenticated retained history without the external signing
key; missing/mismatching signing material still refuses new signatures.
Unchanged adapter payloads do not append identical journal snapshots. Fresh
authority/ancestry/reorg checks remain necessary; source failure preserves
UNKNOWN, reservations and monotonic public knowledge. Status exposes no keys or
preimage. See [funded checkpoint recovery](PNDR-OWNER-SETUP.md#s08-funded-swap-checkpoint)
for independent receipt selection and explicit activation.

The separately authorized S08-C1 path adds
`MonitorSucceed { trade_id_hex, grant }` (`op: "monitor_succeed"`). It selects a
new retained successor for the exact original enrollment; it does not edit or
reenroll the old policy. [`SuccessorGrant`](src/swap_monitor.rs) binds its original
policy/progress/native command, C/N, exact fee note/nullifier, current recovered
authority and selected local supplement, including boot and finite Unix/monotonic
deadlines. Original tick usage and height/tick ceilings remain. Exact replay is
idempotent; crossed, conflicting, missing or rolled-back associations refuse.
Normal status supplies the actual authority and original-operation bindings for
this selection without revealing a signer or preimage.
It also derives `monitor.first_reveal_before_unix` from the authenticated retained
trade; successor authority never extends this signed first-exposure limit.

Before issuance the owner freshly reconciles the original workflow, request,
outbox, escrow winner and fee note. Existing work is queried under its original
identity; uncertainty grants no reconstruction, new proof or release permission.
After an automatic admission stops before proof dispatch, the selected fixture
may explicitly Continue the exact retained request only after fresh reconciliation
proves no dispatch, outbox or escrow winner. Ordinary Continue still verifies the
original intent, locks and inputs; an issued monitor receipt alone is insufficient.
The grant permits only automatic ProtectiveClaim and observation/reconciliation.
It authorizes no external write, Fund, Refund or ordinary transfer. The C1 fixture
separately authorizes only the exact Claim payout's 39-CEC onward payment plus
fee 1. Completion after the original policy's expiry requires this additional
owner authorization; recovery and ordinary enrollment never create it.

The separately authorized S08-C2 path adds metadata-only
`MonitorPublicKnowledge { trade_id_hex }` and
`MonitorComplete { trade_id_hex, grant }`. The first checks the original
external adapter/journal evidence and retains its association with the exact
trade, terms/native context, condition, digest, C/N and admitted Claim. It
accepts no caller-supplied secret or public flag. The second enrolls separate
completion authority for that same request, binding the checked fact,
request/intent, C1 grant/progress, recovered writer epoch and prospective C2
supplement. Neither command admits a new financial operation or changes C1's
expired records, tick usage, fee note or request policies.

Status exposes `public_preimage_eligibility`, checked saved-policy lifetimes,
original reservation validity and completion lineage without exposing the
preimage. Public knowledge and actual dispatch remain separate durable facts.
Proof validation, preparation and release share the same checked decision:
new disclosure still observes the signed cutoff; authenticated already-public
evidence does not introduce that disclosure. Current policies, services,
authority, native C/N and original-command guards still apply. See the
[S08 contract](../../docs/swaps/nam-swap-contract.md#s08-current-owner-monitoring-and-funded-recovery)
for the bounded C2 controller and audit/reopen rules.

The separately authorized C2R fixture uses metadata-only
`MonitorRecoveryCheck { trade_id_hex, completion, prior_completion_digest }`
to validate recovery of the exact marked original without an outbox or prior
candidate. It returns the checked original binding, prospective recovery
completion, current original reservations, policies and service authority;
it does not consume proof authority or schedule financial work.
Dedicated fixture startup can then atomically consume a Claim-only recovery
grant and return one nonclone RAM permit. Exact-original Continue transfers
that permit into proof preparation. The original dispatch/exposure records and
C1/C2 rows remain retained. Ordinary reopen and consumed history produce no
permit; administrative recovery and ordinary Swap continuation stay separate.

A separately authorized, single `SwapClaimStartupReissue` may replace a permit
lost before Continue. It binds the exact predecessor, new owner decision and
failure evidence, current head and a new prospective completion clock; it never
overwrites the predecessor consumed row or recreates a permit on reopen.
Successful guarded startup proceeds to the exact original Continue directly.
The fixture's separate consumption query opens the writer without an actor,
recovery parameter or financial command and validates the retained original
preparation, native inputs and locks as observations only.

The selected S05 original protected-Claim continuation uses the optional private
`OwnerRuntimeConfig.swap_claim_continuation: PinnedFile`. It names only the
retained Bob Claim in the selected r1, after a fresh authenticated original query
and healthy query-actor exit. The selection binds the original request/receipt,
native context, trade, candidate/proof/frames, failed readiness capture and
original absolute parent. An exclusive durable marker is consumed before
queueing that existing protected outbox into `RetainedReady`; missing outbox,
proof or protection refuses. Fresh protection, original ESCAPE reconciliation,
locks and native body-write guards remain required. This does not authorize a
new proof or transaction, and ordinary protected Swap continuation stays guarded.
Generic contact-payment continuation rejects Swap operations. Query and final
actor reports must distinguish observation from completed release; missing replies
or actor failure keep the original outcome uncertain.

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

To queue or observe discovery through a managed client, retain the exact
`ContactPayment::Discover` request with limit 32, preview and approve it in
the active native session, and deliver it with its exact grant. The convenience
`discover_contact_payments(32)` call serves the unmanaged owner route.
The current owner adapter accepts only limit 32 for its complete bounded batch.
`Activity`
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

### Passive native Activity

`ObserveOriginal` checks the exact existing original ID and complete saved
request hash. It returns the protected owner's checked Activity and optional
fee facts together with an authenticated public observation cut and exact
inclusion when established. A retained admission reply and proof dispatch each
have their own evidence. This command does not perform the retirement and
continuation bookkeeping that explicit Query and FeeFacts can perform. It
cannot produce a financial grant or use the generic late-result cache.

`IncomingActivity` is a read of the inspecting owner's authenticated imports for
one transaction. Each output joins the retained recipient note to the exact
signed output and its index. Current availability additionally requires the
owner's matched public and private scans, witness and unspent, unlocked
eligibility. The native host rechecks its independently current signed cut and
the selected account and privacy generation before publication. When current
eligibility cannot be established, the native view can still show the earlier
authenticated receipt. The owner wire response stays inside the trusted host.
Use the [native caller contract](../../docs/wallet-keys/W16-W20-BACKEND.md#s07--activity-passive-observation-and-wallet-lifecycle)
for the redacted display boundary and Lock handling.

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

## Selected payment disclosure

With `pndr-send-candidate`, the existing owner actor supports direct
`DisclosurePreview { selector }` and
`DisclosureExport { selector, preview_digest }` private reads. They use the
same peer-UID, socket, strict typed-frame, queue and finite reply checks as the
other owner-local operations. They do not use retained financial commands or
late-observation responses. The CLI never reopens the encrypted wallet beside
the owner, and the daemon never receives a destination path.

Select exactly one original outgoing workflow output or authenticated imported
incoming transaction output. Outgoing workflow IDs are 16 bytes; incoming
transaction IDs are 32 bytes. Output indices are zero based. All IDs below use
lowercase hex. `--include-change` defaults to `false`; selecting change requires
explicit `true` and yields a `change` preview role. Recipient selection never
implicitly exports siblings or change. Native CEC and admitted NAM assets use
the actual 32-byte asset ID and integer atomic amount. Unsupported origins,
missing openings or mismatched authenticated associations refuse. Historical
export does not require the note to remain currently spendable.

S18-P1 additionally supports the native Swap Claim or Refund's ordinary payout
at output index **0**, with `--include-change false`. Outgoing selection resolves
the exact retained resolution workflow and its audited outbox; incoming selection
resolves the exact imported payout association. Both preview and export require
inclusion through an authenticated cut **F = R - 1** with its signed successor
**R**. Pending proofs, prepared workflows and acknowledgements cannot export.
Swap Fund (including ordinary change), protected escrow C, other Swap indexes
and unsupported origins refuse. Ordinary Transfer selection keeps its existing
behavior, including explicitly selected change.

The private preview adds `origin` (`transfer`, `swap_claim`, `swap_refund`) and
Swap `cut_height`/`anchor_height`. Its CLI labels Swap support as a selected
historical payout receipt with current spendability unestablished. The 274-byte
receipt grammar is unchanged: its transaction ID binds the exact candidate;
independent verification derives the origin again. Control/nullifier proofs,
snapshots/grants and reusable account scanning remain Transfer-only. No escrow
opening, private trade, preimage, key or sibling output is exported. A Claim's
preimage may already be in its public transaction; receipt privacy does not hide
that public linkage. See the [S18 integration map](../../docs/swaps/s18-integration.md).

```sh
cec-wallet disclosure-preview --socket /ABS/PRIVATE/owner.sock \
  --source outgoing --id WORKFLOW_ID_HEX --output-index 0
cec-wallet disclosure-preview --socket /ABS/PRIVATE/owner.sock \
  --source incoming --id TRANSACTION_ID_HEX --output-index 0
cec-wallet disclosure-export --socket /ABS/PRIVATE/owner.sock \
  --source outgoing --id WORKFLOW_ID_HEX --output-index 0 \
  --preview-digest PREVIEW_DIGEST_HEX --out /ABS/PRIVATE/selected.cecvsp
```

Copy `preview_digest` from the matching preview. Export resolves the retained
record again and compares a domain-separated digest of the exact canonical
record, source/output/change intent and owner network/configuration context.
A changed selector, role, opening or relevant context refuses the previous
digest. An unrelated history advance does not change the immutable selection.
The preview identifies the transaction/output, asset, exact decimal atomic
amount, commitment, owner field and context. It contains neither raw rho nor the
encoded opening. Its fixed disclosure notice includes `asset`, `amount`,
`owner` and `rho`: **the exported file reveals the complete opening**. There
is no field-redaction option, and the digest is local selection data rather
than a viewing credential or proof of ownership.

The client decodes the complete current canonical record and exclusively
creates exactly one 274-byte binary CECVSP01 file. The absolute destination's
existing parent must be owned by the current UID with mode 0700. The new file
has mode 0600; existing files and final-component symlinks refuse without
replacement. Complete writing, file sync and directory sync must succeed before
the CLI reports `SELECTED_DISCLOSURE_EXPORTED`. A failed partial creation is
removed only when it still matches the client's own inode and private parent.
The ordinary output contains status/path information, never opening bytes.
Keep the file private and transfer it only to its intended recipient.

Owner export success establishes only that the selected disclosure was
exported. Independent authenticated verification additionally needs separately
selected public trust/profile/genesis/helper pins and signed public history;
see [disclosure usage](../../docs/disclosure/CONTRACT.md) for the standalone
verifier's actual invocation and claim limits. The file alone is not a succinct
consensus proof. Neither export nor authenticated receipt verification proves
sender identity, owner-secret knowledge, current unspent status, balance,
complete holdings, clean provenance, future freshness or a scoped viewing key.

For CEC-VIEW development, launch Codex from the configured
`privacy_coin/cec` root and target the retained
`privacy_coin/cec_subagents/viewing-keys/cec` and sibling `cec-support`
worktrees. New chain tests select the maintained fast profile with **5 blocks
per epoch**. Publish only the selected slice's source/support feature commits;
canonical adoption and activation require separate selection. The
[current disclosure entry point](../../docs/disclosure/CONTRACT.md#current-usage-and-handoff)
consolidates supported receipt/control/snapshot modes, independent expectations,
private audit-key transfer and the S08 candidate boundary.

## Explicit one-note owner-control disclosure (CEC-VIEW S04)

The owner exposes a separate off-chain proof job. It never creates or updates a
monetary intent, reservation, policy generation, signing record, recovery state,
financial response or network payment. Its actual NAM secret must match the
selected opening; a payer's knowledge of its recipient opening is insufficient.
Historical spent/reserved incoming notes and explicitly selected own change remain
eligible. This is knowledge at proof generation, not proof of ownership at a past
height, legal identity, exclusivity or current spendability.

```sh
cec-wallet control-preview --socket ABS --source incoming --id TRANSACTION_HEX --output-index 0 --mode control-only --challenge CHALLENGE_HEX
cec-wallet control-generate --socket ABS --source incoming --id TRANSACTION_HEX --output-index 0 --mode control-only --challenge CHALLENGE_HEX --preview-digest PREVIEW_HEX --out NEW_PRIVATE_ATTACHMENT
```

`--challenge` and `--preview-digest` are exactly 32 lowercase hex bytes. Outgoing
selection uses a 16-byte workflow ID; incoming uses a 32-byte transaction ID.
`--include-change true` is required for change. `--mode nullifier` explicitly opts
in to disclosing the exact selected note nullifier. Preview warns that this can
link the note to its spend, potentially indefinitely; the historical cut does not
revoke that capability. A receipt-only or control-only digest cannot authorize
the nullifier mode. The independently verifying party chooses the challenge and
manages its reuse; a matching challenge alone is not a freshness clock.

Preview binds the canonical record, owner selection/role, proof identity, mode,
challenge, actual accepted location and the authenticated F/stateF/R/anchor, with
R=F+1. The owner obtains engine identity from its loaded ApplicationGenesis and
freezes the cut. Start and collection recheck the exact selection and authenticated
prefix; a later unrelated valid head advance does not change the requested cut.
Missing successor, wrong owner, changed selection/context/prefix and stale consent
refuse. Preview and job lifetime are 120 seconds; the process holds one pending or
completed disclosure job. Expiry, cancellation or unreachable replies discard its
private result. Inflight proof threads finish safely but their cancelled results
cannot be collected or enter financial/late-observation caches.

The typed private transport uses `control_preview {request}`, `control_start
{request,preview_digest,token}`, `control_collect {token}` and `control_cancel
{token}`. `request` contains only selector, mode (`control_only` or `nullifier`) and
32-byte challenge. The client generates the private random collection token and
cancels on failure; socket delivery failures also schedule cancellation. Start
returns only Pending, then bounded collection returns one strict attachment and
consumes it. Tokens and attachment bytes never appear in ordinary status. These
commands are rejected by RuntimeClient retain/load financial persistence.

Proving uses the existing bounded actor proof pool with an explicitly separate
Disclosure ticket scope and process-local state. The worker receives one selected
record, immutable public binding and a zeroizing owned NAM field secret; it never
receives a wallet, seed or spending witness. Owned witness and private response
buffers are cleared on drop. Field temporaries, backend allocations and compiler
copies cannot be comprehensively erased; this is best-effort memory clearing.

Only the client opens `--out`. It writes the strict separate attachment using
exclusive no-follow mode0600 creation, full synchronization and an owner-private
0700 parent; existing files and symlinks refuse. The daemon receives no output
path. Export the unchanged selected record separately with `disclosure-export`.
Independent `cec-disclosure verify` combines that exact record and attachment with
public authenticated history and its independently expected challenge. See
`docs/disclosure/CONTRACT.md` for proof formats, verifier syntax and spent-at-F
claim limits. S04 adds no snapshot, balance, continuous viewing or recovery grant.

### Selected snapshot v1 (S05)

`snapshot-preview` freezes one nonempty explicit inventory at historical cut F,
using authenticated `state_hash_at(F)` and signed `native_block_hash_at(F+1)`.
It resolves selectors once, sorts actual transaction/output identities and
refuses aliases/duplicates, missing records, wrong assets or creation heights.
All selected outputs must be ordinary Transfer outputs. Unrelated later head
advance keeps the approved F/R unchanged; changed records or prefix refuse.

```text
cec-wallet snapshot-preview --socket /ABS/owner.sock \
  --selectors incoming:TX_HEX32:0:false,incoming:TX_HEX32:1:true \
  --assets ASSET_HEX32[,ASSET_HEX32] --creation-start L --creation-end U \
  --cut F --mode receipt-only|control-only|nullifier \
  [--challenge AUDITOR_HEX32] \
  [--coverage selected-records|owner-asserted-snapshot]
cec-wallet snapshot-generate (same options) --preview-digest CONSENT_HEX32 \
  --out /ABS/PRIVATE_DIRECTORY/NEW_SNAPSHOT.bin
```

Selectors are comma-separated `incoming:TX_HEX32:INDEX:INCLUDE_CHANGE` or
`outgoing:WORKFLOW_HEX16:INDEX:INCLUDE_CHANGE`; the boolean is exactly `true`
or `false`. Asset IDs form an exact set (CLI sorts; duplicates refuse). Bounds
are 1–4 rows, 1–4 assets, 1,625 manifest bytes and 18,473 complete bundle bytes.
Capacity refusal occurs before the proof job; there is no truncation or paging.
Require `1 <= L <= U <= F` and available signed successor R=F+1. There is no
whole-wallet enumeration or zero-holdings statement.

Proof modes require the independently issued base challenge. Receipt-only
forbids challenge and owner assertion, permits a retained foreign-recipient
opening, and calls no owner-secret prover. Control/NF modes require the actual
owner secret for every row. Nullifier mode needs its own explicit consent and
warns that spending remains linkable indefinitely. All modes disclose the full
asset/amount/owner/rho opening; control-only checks no spent status.

The preview includes the manifest digest M and a distinct consent digest binding
M, base challenge, mode and assertion. Pass only the approved consent digest to
generate; deliver M separately to the verifier as the expected inventory.
`OwnerAssertedSnapshot` means **owner asserted, completeness not independently
verified**, and is allowed only in control/NF modes. Role labels remain exporter
assertions. Selected output totals are not income or complete wallet holdings;
unspent-at-cut is not available-to-spend.

One process-local 120-second job uses the bounded proof workers and exact
`Snapshot` ticket/result routing, distinct from one-note `Disclosure` jobs and
financial tickets. The owner rechecks the entire selection/prefix before start
and delivery. Cancellation, expiry, unreachable replies or one failed row
produce no success bundle. Private replies do not enter retained financial or
late-observation caches. No reservations, policy generation, intent/outbox,
protection/recovery state or financial sends change. The client validates the
complete strict binary bundle and creates one exclusive no-follow mode0600
file in a private directory; existing files and symlinks refuse.

The controlled owner component harness uses the shared production command and
completion dispatcher, frozen-row equality checks, plans/jobs/worker routing and
private IPC with controlled record/history data, nonempty synthetic financial
sentinels and real S04 proofs. This is owner-boundary component evidence; the full
protected-owner journey remains S07 and is not claimed by this harness.


### Encrypted snapshot delivery (S06)

```text
cec-wallet snapshot-generate-encrypted (same snapshot options) \
  --preview-digest CONSENT_HEX32 --out /ABS/PRIVATE_EXPORTS/NEW.grant \
  --audit-key-out /ABS/SEPARATE_PRIVATE_KEYS/NEW.key
```

Reuse the approved snapshot preview; encryption adds no actor command or proof
lifecycle. Both new absolute destinations are preflighted before owner work.
Their existing canonical owned directories must be exact mode0700, different
and non-nested; existing targets, aliases, symlinks and FIFOs refuse. The client
collects/validates in zeroizing memory, generates a fresh independent age X25519
identity, then publishes ciphertext first and key second as exclusive durable
mode0600 files. No wallet database/key loader or intermediate plaintext file is
used. Ordinary success identifies only the two paths and completed status.

The grant is `CECVAG01` plus raw age ciphertext; authenticated plaintext repeats
the tag, then a u32 LE bundle length and exact canonical S05 bytes. Maximums:
32768 grant bytes,18485 plaintext bytes,18473 bundle bytes and256 key-file bytes.
The key is exactly one canonical native X25519 identity line plus LF. It opens all
approved fields; it is independent of spending/delivery/recovery/wrapping keys.
Two-file publication is not atomic: crash/failure can leave private partial output.
Only still-identical owned creations are cleaned up; uncertain leftovers are
reported by path. Never reuse an uncertain output/key. A later attempt requires
a fresh preview/collection, new paths and a fresh key; no financial rollback,
reservation release, cached plaintext or automatic reproving is introduced.

Transfer ciphertext/public verification inputs separately from the key, delivered
through a separately controlled confidential channel. Confirm approved M/mode
independently; proof modes use the auditor's challenge. Standalone
`cec-disclosure verify-grant --grant FILE --audit-key-file ABS` uses the same
independent history/expectation arguments and full verifier as `verify-snapshot`,
after complete authenticated decryption. It needs no owner credentials or socket.
The verified report is sensitive plaintext; failed authentication, framing, scope,
context, proof or history produces no success report or partial totals.

Copied keys/ciphertexts/reports can be retained indefinitely and cannot be revoked.
The interval/cut is no key expiry, and wallet recovery cannot reconstruct this key.
Fresh export keys do not erase disclosed nullifier linkage. Public framing, size,
filenames and transfer metadata remain exposed. Encryption establishes no sender
authorship, recipient exclusivity, complete holdings or stronger monetary claim.
See [disclosure contract](../../docs/disclosure/CONTRACT.md#s06-encrypted-fixed-snapshot)
for complete standalone syntax, all three modes and lifecycle limits. The narrow
[S07 protected-owner integration](../../docs/disclosure/CONTRACT.md#s07-protected-owner-integration)
uses the actual snapshot CLI at two authenticated cuts of the same incoming rows,
before and after a genuine spend. It preserves separate approved M and preview
consent, frozen R=F+1 owner targets, fresh export keys and per-action financial
nonmutation. S08 merges the explicitly pinned DPoS safeguards and freshly verifies
those retained receipts/grants with the final candidate in a separate private
output scope. Original generation remains S07 evidence. See the current entry
point for the recheck command and pinned handoff location; neither S08 nor the
original journey completes wider DPoS qualification or authorizes canonical adoption.
