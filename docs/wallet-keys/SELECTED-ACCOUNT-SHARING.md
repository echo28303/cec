# W04/W05 selected account sharing

This Linux native backend shares one original account between independent
wallets. The receiving wallet keeps its own protected root, Catalog, derived
accounts and allocation history. Import establishes inactive custody.
[S08 writer admission](#s08-shared-spending-writer) is a separate operation
available only for a validated Spending origin.

The [current native handoff](GUI-HANDOFF.md) exposes ordinary-library opaque
`SharedWriterEndpoint/Relationship/Coordinator/Restore/Runtime` composition in
[`native_shared_host`](../../crates/cec-wallet/src/native_shared_host.rs).
The existing S08 readiness/FENCE engine and exact development admission remain
unchanged. Public Rust accessibility grants no new run, writer or production scope.

| Kind | Authority retained |
| --- | --- |
| Selected spending | One terminal financial leaf, original owner and full native context, and the checked original kit and card. |
| Selected viewing | The existing W03 delivery keys, signed READ/DISCOVER scopes and original public trust. |
| FullWallet | The owning root and Catalog plus the authorized original/imported factors and exact personal-record snapshot actually captured. |

Personal records belong to each private original wallet. Sharing Household does
not share labels, contacts, annotations, notes, templates, presentation preferences
or their master metadata key. The selected spending/viewing grammars carry no new
personal snapshot. Metadata never supplies verified-destination status, writer
authority or fresh payment approval; those remain owning live decisions.

The selected spending transport is `CECW06SE` version 1, using an independent
age X25519 recipient. The authority body has no master root, ancestor seed,
Catalog key/checkpoint, sibling record or source local key. The finite supported
kit has exactly eight original roles, a same-owner sender and receive
arrangement, one selected public owner in the historical binding and no
optional request or replacement bootstrap. Other arrangements refuse. Required
signed helper, owner and endpoint path strings are disclosed as inert history;
no incoming path selects a file, executable or network connection. The native
host supplies the pinned checker and private tmpfs workspace.

`NativeWallet::selected_spending_preview` authenticates the original allocation,
request, context and selected saved records under vault → Catalog → setup
leases. Its exact action binds the original identity, authority digest, request,
recipient, receiver custody, source generation and save destination. Export
requires fresh CURRENT authentication and a one-use sensitive admission. Only
bounded encrypted output can finish after admission. The existing protected
[view export](ACCOUNT-VIEW.md) continues to carry its narrower rights.

`ProtectedSetup::import_recipient` makes the independent destination identity
under its chosen local protection. The native host independently supplies the
expected owner, network/configuration/profile/genesis, authority digest and
original recovery floor where required, and approves the exact destination,
origin and request. Age encryption supplies integrity and recipient privacy;
it does not establish the sender. A digest taken from the same carrier is not
independent approval. S07 supplies peer verification through the paired
exchange described below.

Import authenticates the actual saved file through EOF and validates the original
factors. It reserves the exact operation under destination protection before
publishing protected material and the Catalog receipt. Reopen requires both.
The Catalog checks global request identity, generation and the full original
identity tuple. Imported origins consume no derived index. Exact validated
re-presentations return the original receipt, while changed authority, request
rebinding, derived collisions and view-to-spend replacement refuse. A pending
operation must be reconciled by exact request; it does not grant authority to
start a replacement. A missing protected record leaves the import unusable.

[Origin-aware FullWallet recovery](RECOVERY-PACKAGE.md) preserves authorized
imports with their original receipt and scope. A real derived row may remain
known uncovered when it has no checked original factor. Missing imported
material remains uncovered as well. Later accounts remain Unknown, and live
services, archives and verified public history remain separate obligations.


## S07 paired selected sharing

The [native ceremony](GUI-HANDOFF.md#selected-sharing-and-current-writer-readiness) uses two
trusted display scans and one [protected carrier](RECOVERY-PACKAGE.md#w04w05-s07-paired-exchange-format).
For both selected kinds, the original protected inner format and the outer
carrier use the receiver's same fresh per-request age identity. The distinct
format tags separate their purposes. Source-derived expectations commit the
original identity/context and exact authority. Spending also binds the original
recovery floor. Viewing binds the exact offered delivery and READ/DISCOVER
inventory.

The receiver adapter privately checks the opaque request token against its
actual import custody and Catalog scope. It passes the same token through the
source transfer and destination approvals. The S06 import transaction uses the
authenticated local Catalog scope and preserves its original validation,
pending reservation, protected material, receipt and custody-held freshness
floor. The receiver's own root, private derived accounts and allocation
receipts stay in place.

An admitted S07 request accepts only the original QR2 and exact saved carrier
bytes on reconciliation. The selected import receipt remains the original
Catalog result. The separate exchange receipt records the exact inactive
acceptance locally.

## S08 shared spending writer

Initial sensitive enrollment associates one original derived spending account
with one existing Spending import under independent wallet custody. Both sides
retain the relationship under their own protected records. It binds the
original native identity, material, the import receipt through the receiving
custody commitment, and the host's authenticated coordinator. Reopening the
old S07 receipt supplies entitlement evidence. The relationship is established
by its own exact initial authorization.

Normal selected-account readiness invokes coordination for the already enrolled
relationship. The source actor stops admitting work and checks its retained
payment commands, protection and input locks before admitting a transition.
Unresolved money or unavailable authority leaves readiness guarded. Payment
confirmation stays bound to its exact quote and ordinary approval. Each
handoff commits its destination and staged predecessor through the signed same-pair PNDR
FENCE request. A lost reply retains the original intent and successor, and
continuation reconciles that operation against both providers.

The destination opens its original Spending receipt, reconstructs the current
private state and verifies authenticated native history. It wraps the inner
archive opening key under its own operation-bound local custody. The exact
signed FENCE, restored state and persisted local epoch are required for
writable use. Returning to the source uses a guarded continuation of the
original derived account and allocation. Viewing and FullWallet exchanges
remain inactive.

The implementation targets the bounded Linux native host and signed S08
profile. Its execution report records which handoff, payment and interruption
cases have been verified. Physical-device transport and writable root and
Catalog recovery are outside this slice.


## W06–W10 S09 recovered installation

A recovered Derived account remains Derived while its new installation obtains
its own checked custody commitment. The host acquires its endpoint through
`RecoveredMasterWallet::shared_writer_endpoint`, explicitly enrolls the exact
relationship on both endpoints, and reopens that relationship on later use.
Matching roots, metadata membership and a spending-import receipt do not enroll
an installation. The existing writer protocol coordinates a recovered holder
and a recovered destination using the same exact signed operations and sole
financial actor. The recovered destination still requires its explicit local
Start policy and current complete-inventory checkpoint.

The holder's pre-cleanup census and final writer-locked check reject pending or
unknown work. Reply loss retains the original operation for reconciliation;
unavailable providers, local Busy or stale selections do not free the writer.
Account handoffs do not allocate Catalog accounts, change import receipts or
copy personal records. Current-owner cold use reopens the retained operation
without another enrollment or FENCE. See [the backend contract](W06-W10-BACKEND.md)
and the scoped S09 report for actual supported Linux/password evidence; hardware,
remote-device transport, imported-account general recovery and S10 are separate.


S09-R2's separately selected receiver route retains the
[protected endpoint adjunct](RECOVERY-PACKAGE.md#s09-r2-receiver-endpoint-adjunct)
before an accepted recovery or shared destination advertises its cold
prerequisites. It binds the original account and provider arrangement, rather
than granting a writer from endpoint enrollment alone. Reopening an existing
relationship still authenticates the current exact operation/epoch and both
providers. The adjunct neither replaces FENCE nor authorizes a new enrollment,
allocation or payment during cold use. Historical S09 endpoints retain their
original bytes and evidence scope.
