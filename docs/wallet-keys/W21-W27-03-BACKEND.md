# W21–W27.03 native backend

See the [integrated native caller](#s16-integrated-normal-host), the
[feature and decision matrix](W21-W27-03-EVIDENCE.md), and the
[Tauri handoff](GUI-HANDOFF.md#w21w2703-s16-tauri-host-boundary).

## S00 account capabilities

The trusted Linux caller opens a protected original Derived allocation through
`ProtectedSetup`, authenticates its `AccountRoute` and independently selects an
installed `NetworkConfiguration`. Release and visibility fields in that setup
govern local selection. The full network, configuration, profile and genesis
tuple is checked at publication. An installed tuple supplies no independent
chain evidence.

Attach the current `NativeWallet` session to `NativeNetwork`, take its
`ViewToken` and call `publish_account_capabilities(&wallet, &token, &account, present)`.
Use the callback to hand off the display fields. The native owner checks the
source wallet and account, selected tuple, session and custody CURRENT. For a
saved selector it holds the authenticated revision lease through publication.
An old token stays invalid after returning to the same selection. Provide a
fresh native view after an external selection change, reauthenticate after
CURRENT changes and conceal private display copies on Lock or context change.
The presentation callback must avoid native reentry. Simple, Advanced and Expert
can choose what to display from the same bound view.

| Fact | Meaning and scope |
| --- | --- |
| Selection | Current protected saved selection, or a fixed read-only selection while no saved selector exists. The view exposes the installed label and kind. Account identity, full tuple, publication token and session remain native. |
| Derived allocation | Last verified against the original protected Catalog allocation receipt, with the receipt’s allocation revision and local verification time. Publication checks the same custody CURRENT. The cut describes local allocation and has no chain height. |
| Draft read | Current saved local draft scope, even if the account has no draft. Fixed selectors and a different retained backend for the same source report distinct unavailable reasons. Draft contents use the separate protected reader. |
| Balances, assets and Send originals | A methods-only session lacks that read owner. A matching selected owner requires its own observation. The capability view publishes no balance amounts and makes no completeness, current tip, protection or original outcome claim. |
| Receiving | Partial. The account allocation is verified. Original policy, protection and services require the separate receiving reader. `acquire_receiving_read_only` requires current credentials and the actual enrolled original. |
| Send review and effect | A methods-only session lacks the selected owner. The operational path requires its own current plan and exact review, then fresh exact approval and native admission. The view grants no command or signing access. |
| Imported accounts and activation | Imported spending, viewing-only, recovery-only, recovered and shared-writer roles use separate owners and are outside this original Derived adapter. Public activation is disabled in S00. |

The read samples local authenticated state. It leaves retained originals, fees,
locks and protection obligations with their existing owners. It performs no
operational Sync, repair, provider query, proof, signing, enrollment, dispatch
or service launch. Hosts use those separate owning paths deliberately and
preserve any unresolved originals through Lock and selection changes.

The ordinary external [native host example](../../crates/cec-wallet/examples/native_backend_handoff.rs)
executes `--s00 <fresh-fixture-dir>` with protected custody and a saved selector.
The example uses the normal Linux
`wallet-accounts-candidate,pndr-local-network-candidate` closure. A standalone
manifest isolates the normal dependency graph from workspace dev dependencies.

## S01 logical Activity

Activity uses the selected protected original Derived account and its existing
native financial owner. The trusted host holds the wallet session, the
authenticated `AccountRoute`, the current saved network selector, the full
network, configuration, profile and genesis tuple, and the matching managed
client. The S00 account-capability read can identify a methods-only session.
Activity checks operational authority at acquisition. Imported, viewing-only,
recovery-only, recovered and shared-writer accounts use their own native owners.
The public Rust methods use the normal Linux
`wallet-accounts-candidate,pndr-local-network-candidate` build. [Native Activity implementation](../../crates/cec-wallet/src/native_logical_activity.rs)

### Acquiring and displaying a bounded window

1. Attach the unlocked native session to `NativeNetwork`. Call
   `acquire_logical_activity(wallet, session, account, client, personal)`
   with the matching managed `Arc<RuntimeClient>` and optional authenticated
   `PersonalRecords`. Keep the returned `NativeActivityWindow` and subsequent
   cursor handles inside the trusted host.
2. Call `publish_logical_activity_page(wallet, session, account, client, personal, window, filter, limit, cursor, present)`
   for the current query. Use a limit from 1 through 32 and `None` for the
   first page. Treat the page and its coverage as one result.
   Reuse the captured window for filter and search changes and start a new
   page sequence for the changed filter. Use `next` for the same filter within
   that window. The native cursor is omitted from the serialized page.
   A changed owner head or personal revision requires a new acquisition.
   An empty filtered page describes its captured window.
3. Use `publish_logical_activity_detail(wallet, session, account, client, personal, window, key, present)`
   with the same bindings and the native operation key from the window. A
   child or attached contribution is accessible by its own key in the parent
   detail. Display captured observations as of their cuts. When the user checks
   again, read the same exact original through its passive owner or acquire
   a fresh window.

`NativeActivityFilter` accepts direction, kind, status, exact account and
full context, exact asset ID, local retention dates and text up to 256 bytes
without control characters.
The `Sent` direction includes outgoing originals at any stage. Use the row's
separate status for the result. Date bounds apply to rows with a recorded local
retention time. Account and context filters are limited to the already
authorized selection. Text matches technical references, exact asset references
including `CEC`, visible friendly labels and advisory contact names for an
unambiguous scoped match. A child can match the complete filter on its own terms, returning the parent once. Keep note text out of search. Hide Amounts excludes
concealed fields from matches before display.

The native adapter enumerates references with the owner's bounded
`PassiveActivity`, then uses exact `ObserveOriginal` and `IncomingActivity`
reads for financial detail. Keep those owner responses in the trusted host.
Legacy `Activity`, `Query` and `FeeFacts` can reconcile contribution state.
Invoke those separate owner actions deliberately.

After reauthentication of a stopped owner, call `open_retained_activity_owner`
on `NativeWallet` with that owner's independently authenticated application
genesis. Pass the opaque owner to
`acquire_retained_activity(wallet, session, account, client, personal, owner)`.
This path authenticates the retained store and signed checkpoint locally. It
uses the matching managed client to open the original route and request records.
Show the returned freshness with the retained observation. A current cut also
requires independent chain trust. The stopped reader reports partial incoming
coverage. Recipient receipt and current eligibility come from the selected live
recipient owner. [Stopped owner implementation](../../crates/cec-wallet/src/native_retained_activity.rs)

Rows sort by local route retention time descending with missing times last,
then by authenticated inclusion or receive height descending with missing
heights last, then by immutable operation key. The order describes the acquired
window. Name the basis beside the date. A height orders checkpoint evidence
without supplying a date. Keep observation time separate from initiation and
settlement. The split parent uses the earliest recorded child retention time.
A new observation or expired quote supplies no settlement time.

Acquisition reads up to 32 owner pages of up to 32 references under one
authenticated head. It checks a bounded local route index for pre-actor intents,
joins the captured relationships and sorts the window before display pagination.
Coverage gives the enumeration checkpoint, whether the scan reached its bound
with a remaining owner cursor, and gaps in exact originals or incoming evidence.
A fresh acquisition replaces the window. An unsupported family or missing
original has its own unavailable reason.

### Display fields and owning evidence

Show one row for an atomic payment and expand the ordered intended payment legs
under that row. Keep split parent and constituent identities distinct. A saved
group supplies association and order. Each assigned original supplies its own
fee, settlement and protection. Group completion requires verified finality and
established initial protection for every assigned part. A conditional fee
contribution has its own exact original and immutable fee. Its retained request
supplies the target transaction identity. Attach the unique matching payment
or Reserve-only original in the captured window. Keep the contribution
inspectable with its exact target reference when the owning row is outside the
window or ambiguous. The target's approved fee stays on its own original. Wallet change, proofs, progress observations and exact retries do
not add financial rows. [Batch and fee contracts](W16-W20-BACKEND.md#s05--managed-batch-execution-and-guided-splits)

Present independently observed transport, preparation, initial protection,
submission and signed inclusion as separate fields. A retained transport reply
describes what was returned for that exact request. It can remain `Unknown`
when later owner evidence confirms the original. A prepared transaction ID
identifies the candidate. Signed inclusion establishes confirmation at the
checkpoint. Owner observation time uses the local clock. A profile that retains
signed consensus time supplies it at the exact inclusion height under
`authenticated_settlement_time`. The field is absent when the selected profile
or retained evidence lacks that time. Current protection health and
recoverability need their own checked evidence. Preserve verified historical facts even when current evidence is
unavailable. [Passive original contract](W16-W20-BACKEND.md#s07--activity-passive-observation-and-wallet-lifecycle)

| Field | Display meaning |
| --- | --- |
| Account, context and operation | Native authenticated account and configured network tuple. `original_id` and the full request hash identify an approved outgoing command. A local split uses its saved group identity, with exact independent children. |
| Asset, recipient and amount | Exact asset IDs and canonical decimal strings of atomic units. Format names and precision using the independently authenticated registry for the same context when available. The outgoing leg carries the approved recipient root and intended amount. An incoming leg carries only the inspecting account's authenticated import. |
| Approved fee and deadline | The immutable approved request provides `approved_cec`, any `approved_quote_valid_until_local_unix` and the retained admission policy when present. Quote expiry follows its local or service clock. A signed cutoff follows the supported candidate grammar and the retained network policy's basis. An explicit legacy contribution choice supplies no new signed deadline. |
| Funding, reserve, collection and retirement | Funding shows owner-checked restricted input totals, principal and change by asset when available. A network Reserve appears as a separate observed fact. Collection includes a checked fee amount and checkpoint. Uncollected release has its own checked cut. Keep PNDR service funding separate. |
| Recipient receipt and availability | `Received` requires the inspecting owner's authenticated output at its exact index. `AvailableAtCut` requires matched public/private scans and unspent, unlocked eligibility at acquisition. Keep earlier authenticated receipt when current eligibility is unavailable. Sender identity, incoming request `Paid` and sender-visible recipient reading stay unverified. |
| Local label and note | Optional wallet-personal metadata bound to the immutable operation, allocation, wallet and full account context. Use it for local display. Recipient identity, payment messages and settlement come from their own sources. |

Apply Hide Amounts at the native display boundary, including expanded detail
and any display-derived search or copy. The ordinary detail supplies amounts,
fees and free-text metadata to serialization only when the current privacy
setting exposes them. Identifiers and asset references are also private wallet
display data. Keep those results in the active unlocked view. Conceal copied
lists, detail, results and in-progress annotation edits on Lock, close, OS
revocation or selection/context change. The native publication boundary
revalidates the active scope, custody CURRENT, captured financial head and
optional PersonalRecords snapshot before releasing display data.
An A→B→A selection requires a fresh acquisition, even if it ends on the same
account and network. The presentation callback renders or copies DATA and
returns before any native reentry.

### Private annotations and actions

Use `edit_activity_annotation(wallet, session, account, client, personal, window, key, edit)`
with the current native window and exact operation key. The edit contains the
request ID, expected revision and optional record. Open the authenticated
`PersonalRecords` handle with `NativeWallet::open_personal_records`. If first
initialization advances custody CURRENT, reacquire invalidated handles before
starting the Activity window. `ActivityAnnotationText` accepts an optional
nonblank friendly label up to 256 bytes without control characters and a note
up to 4,096 bytes without NUL. Hide Amounts also conceals these free-text fields.
Show an absent annotation, a removed record and a conflict as separate states.
Existing annotations decode with the label absent. The protected encoding
omits an absent label and preserves their original revision identity.

Use the same request ID, expected revision and edit bytes after an uncertain
reply. Exact replay acknowledges the original mutation revision and returns the
current annotation state. Fresh writes compare the expected revision against
the authenticated current head. Reacquire the window after an edit. Reacquire
the protected wallet, selected view and original association after restart.
A pending personal candidate can block the annotated read. Acquire the
financial window with `personal = None`, then pass the authenticated
`PersonalRecords` and the exact previous edit to the same metadata writer.
If a separate process no longer has the edit, `recover_activity_annotation`
can use the existing encrypted pending successor. It verifies the exact
operation and protected account and reconstructs the mutation whose successor
matches the saved candidate. Reacquire Activity after reconciliation.
Removal commits a terminal metadata tombstone for that operation's annotation.
Earlier backups or synced copies can retain the text. Independent wallets sharing
account authority have their own personal scope. Existing same-wallet personal
sync and recovery flows require their own native actions. [Protected Activity annotations](../../crates/cec-wallet/src/native_activity_annotations.rs)

The user can inspect the original, copy a permitted display identifier and
explicitly check the same original's passive status when the operation exposes
that action. Offer removal for private metadata only. Approved originals keep
their fee, restrictions and delivery obligations through uncertain outcomes and
restart. Deliberate reconciliation,
continuation, additional fees and protection repair use their own native owners
and approvals. Receipt sharing and export belong to S02. Repeat belongs to
S13. [Pinned Activity decisions](https://github.com/echo28303/cec-wallet-design/blob/4203b4ca1ca4133800f72afa5e62548e147a9026/docs/archive/2026-11-13/REGISTER.md#w21--activity-transaction-details-receipts-and-exports)

Current outgoing support covers ordinary payments, guided splits, Reserve-only
originals and conditional contributions including certify-only requests.
Staking, swaps and supply report unavailable owner coverage. Operator activity
and provider service management each retain their owning paths. Use recipient
Activity for the currently inspecting wallet's own import observations.
An incoming transaction row contains only that owner's output indexes. The row
uses `AvailableAtCut` when every included output qualifies at the checked cut.
[Recipient and sender owner reads](../../crates/cec-wallet/PNDR-OWNER-API.md#passive-native-activity)

The normal `send_financial` example provides `w21-activity` and
`w21-activity-cold` phases for authenticated stopped-owner readback against
the selected isolated fixture. [Native Activity example](../../crates/cec-wallet/examples/send_financial/logical_activity_fixture.rs)

## Native feature owners

| Slice | Current owner and boundary |
| --- | --- |
| S02 Receipts and export | `native_secret_output` and the [disclosure contract](../disclosure/CONTRACT.md) own scoped consent and proof strength. Selected native Transfer and canonical Swap payout disclosure have different support. Deliberate exact local history export remains separate. |
| S03 Service routes and privacy | `NativeNetwork` owns protected public-history route selection. `private_network` supplies the enrolled onion transport, and `native_privacy_display` continues to own local masking. |
| S04 Protection | The managed PNDR owner checks the selected original through the sender archive and independently enrolled providers. Its local maintenance worker owns exact-copy repair. |
| S05 Staking reads | [Native staking](#s05-staking-reads) joins current signed public pools and block funding to the stopped selected account at the same verified cut. |
| S06 Manual staking actions | `dpos_owner` and `pndr_owner_backend` own selected local actions. A8 membership and B04 recovery/action evidence are independently scoped. Unstake all needs an exact eligible cut and separate native approval per original. |
| S07 External swap custody | [Protected external accounts and paired recovery](#s07-external-swap-custody-and-recovery) keep the selected BTC regtest and local EVM accounts and original journals in the native owner's scope. |
| S08 Quotes | [Native fixed swap quotes](#s08-fixed-swap-quotes) verify direct offers and support deliberate discovery from one independently enrolled disposable source. Public discovery is unavailable. |
| S09 Swap actions | [Native swap actions and originals](#s09-native-swap-actions-and-originals) bind the selected protected account to one local Bitcoin and CEC swap owner. The [S18 integration](../swaps/s18-integration.md) preserves the amended cooperative window and the failed original window fit. Use the passive timeline for rendering. |
| S10 Node | [Optional local node](#s10-optional-local-node) gives the native host explicit controls for a private fixture through the existing guarded lifecycle. Non-signing release availability, production resources and closed-wallet policy are separate. |
| S11 Signer | [Independent local signer](#s11-independent-local-signer) uses the existing guard and bounded local owner. Imported signer activation is unavailable. |
| S12 Operator | The live registry and `cec-node` health own selected local evidence. Registration, edits and critical actions require their own authority and exact approval. S00 starts no operator role. |
| S13 Repeat | `native_activity`, protected drafts and `native_send_planning` supply prerequisites. Manual Repeat still needs an eligible completed outgoing original and a fresh unapproved draft. Recurring schedules were removed in W26.01. |
| S14 App grants | [Scoped local apps](#s14-scoped-local-apps) use the selected protected account, explicit app grants and the ordinary draft store. The dedicated Unix endpoint is off until the host enables it. |
| S15 Home and Wallets/Assets | `native_network`, `native_catalog`, `native_balances` and `native_assets` own selected scope and exact display data. W27.01–.03 cover navigation, payment-first Home and unified Wallets/Assets. Later W27.04 A confirms contextual Send, Receive, Drafts and exact Review. |
| S16 Integrated host | The [ordinary Send host](#s16-integrated-normal-host) composes the selected reads, durable export and draft boundary. The S16 report records scope, live and retained evidence and cold verification. |

Historical [W11–W15 S12 evidence](https://github.com/echo28303/cec-support/blob/8ad52a378d7870a123713ed982a0a3bf97ad4f11/reports/CEC-W11-W15/S12/SUMMARY.md)
covers selected protected Derived receiving, unapproved drafts and cold reauthentication.
Historical [W16–W20 S08 evidence](https://github.com/echo28303/cec-support/blob/8ad52a378d7870a123713ed982a0a3bf97ad4f11/reports/CEC-W16-W20/S08/SUMMARY.md)
covers a selected isolated direct Send and independent cold original readback. Use the
[W11–W15](W11-W15-BACKEND.md) and [W16–W20](W16-W20-BACKEND.md) contracts for those
owning calls and scope limits. The
[pinned design decisions](https://github.com/echo28303/cec-wallet-design/blob/4203b4ca1ca4133800f72afa5e62548e147a9026/docs/decisions/W27-NAVIGATION.md)
set the S00 cutoff.

## S02 local history and selected receipts

Use the trusted Linux host with the selected operational account unlocked and
its financial owner stopped. Keep the same `NativeWallet`, session,
`AccountRoute`, managed client, Activity window and optional `PersonalRecords`
for the whole flow. Acquire the window using `acquire_retained_activity`.
Stop and reacquire if an active financial writer prevents export. Exports
require visible amounts. If Hide Amounts is on, the user can deliberately
turn it off and acquire a new window before reviewing an export.

1. For history, call `preview_history_export` with a
   `NativeHistoryExportScope`, `NativeHistoryExportFormat::Csv` or `Json`,
   and the absolute path to a new local file. An optional Activity key scopes
   the export to that operation and its descendants. Typed direction, kind,
   status, asset and local retention dates can narrow the selection. Free-text
   Activity search can match private display metadata and is unavailable as
   an export selector.
2. For a plain receipt, call `preview_plain_receipt` with one Activity key,
   an approved recipient leg index or authenticated incoming output index,
   the intended audience and a new local path. An eligible outgoing payment
   needs verified inclusion. The summary identifies the exact atomic amount,
   full asset and wallet network context, inclusion height and observed cut.
   It includes signed settlement time and initial protection when supported.
   Outgoing details name the approved recipient root. The intended audience
   appears only in the review.
3. For a CEC-VIEW file, call `preview_retained_cec_view_receipt` with the
   matching stopped owner and a separately selected `VerifiedReplay`. The
   replay binds the authenticated initial state, profile and signed successor
   R=F+1. The stopped owner may be at F when the public replay already holds R.
   Missing compatible history or a missing eligible opening returns
   `VerifiableReceiptUnavailable`. A plain summary requires its own selection
   and approval.
4. Present the callback's exact details, destination, length, SHA-256 and
   warnings. Keep the opaque action and its attempt ID in trusted native
   memory. Drop the action to cancel. A new review replaces a pending review
   in the same Activity window. After explicit acceptance, use
   `NativeWallet::authorize_sensitive` with the enrolled factor and the
   action's `authorization_preview()`, then pass the action and that grant to
   `save_activity_export`. The review callback must avoid native reentry.
   Clear private display copies on Lock or selection change.

### Saved history format

Version 1 has a shared allowlisted record model. JSON contains `metadata` and
`rows`. CSV uses the same ordered fields plus `metadata_json` in a leading
`metadata` record. The fixed header lists every field. Both include the wallet,
account and full installed context, requested scope, record and logical
operation counts, known date ranges, history cut and explicit coverage gaps.
Filtering uses the local retention date per operation. Rows without that date
are excluded by date filters and counted. The asset filter narrows amount legs.
An operation's CEC fee remains attached to that original.

An operation or child owns its approved and collected fee, fee status, and
available reservation and restriction evidence. A split group records
association. Each selected child keeps its own original and group identifiers.
Principal appears in leg rows keyed by their activity and recipient/output
index. A contribution keeps its own fee and target transaction. Treat
`amount_role` as the accounting meaning of a leg. A Reserve-only intent is
different from a confirmed payment. Local retention and observation times have
separate fields from authenticated inclusion height and signed settlement time.
Absent quantities and times are JSON null or empty CSV cells. Unknown collection
has an explicit fee state. A finite capture can be partial even when each selected
record is complete.

IDs are full lowercase hex. Atomic quantities and wide integers are decimal
strings. CSV is UTF-8 with CRLF records and quoted cells. A reversible leading
apostrophe protects a cell starting outside ASCII letters or digits. One
leading apostrophe is removed when decoding those escaped CSV cells. Import
quantities and identifiers into spreadsheets as **text** to preserve every
digit. JSON preserves their exact strings. Both formats omit personal
annotations, contact data, messages, recipient roots, opening material,
credentials, raw commands, proofs and private paths.

### Receipt scope and publication

Plain receipts are self-reported summaries. CEC-VIEW uses the existing
`CECVSP01` selected-output carrier, including the complete opening and its
sensitive owner and rho fields. Show that release in the native review. The
stopped Activity adapter authenticates the selected source, asset, amount,
transaction and output against the guarded disclosure owner and checked replay.
The existing verifier admits ordinary Transfer and qualified native Swap
Claim/Refund payout index zero. The Activity adapter needs a genuine selected
leg with available owner evidence. Outgoing Swap Activity currently lacks that
projection. Swap Fund, change, nonzero Swap payout indexes, control and broader
grants are outside this path. Only the selected historical output is disclosed.
The file carries no claim about human identity, sender or reader
acknowledgment, current spent status, or future spendability. Use the separate
`cec-disclosure verify` with independently pinned trust to verify a saved file.
[CEC-VIEW record and verifier](../disclosure/CONTRACT.md#standalone-authenticated-verifier)

The destination must have an owner-private mode 0700 parent. Native code
checks every path component without following symlinks, binds the parent
identity, and refuses occupied destinations. Staging uses a mode 0600 anonymous
Linux file where the filesystem supports it. Final no-clobber publication and
sync hold the selected wallet's CURRENT, session, network and optional
personal revision, as well as the stopped financial writer lock. A change to
the captured head, selection or parent requires another review. Revocation
before publication discards the staged file. Failure after linking returns
`PersistenceUncertain`. Keep the original attempt, path, expected digest and
length, reconcile the existing file privately, and require a fresh review for
any subsequent save. Never overwrite the original file. Consider whether the
local folder is shared or synced before saving. Share the file separately and
deliberately.

An interactive host can use `save_activity_export_guarded` to order the short
native file link against workspace retirement while the stopped-owner checks
are held. Keep its original attempt descriptor private. A fresh
`preview_activity_export_readback` and exact sensitive approval authorize
`readback_activity_export` for that same descriptor under the selected owner.
The caller receives the digest, length and readback outcome. The readback
never republishes the file.

The ordinary external `send_financial --phase w21-history-export` consumer
exercises this stopped-owner handoff. Export reuses Activity, the guarded
selected-output reader and the native sensitive approval. There is no separate
financial ledger, signing, financial dispatch or upload. Service profiles and
provider routing belong to S03.

## S03 selected service profiles

The Linux trusted host opens the protected network view before issuing fresh
wallet and account handles on first use. It attaches the selected operational
Derived account session and binds an independently provisioned `ServiceRoutes`
catalog once with `NativeNetwork::bind_service_routes`. A catalog supplies the
qualified direct default and the explicitly available alternatives. No default
service is compiled in. Each candidate originates in independently pinned
native configuration. Installed network names only describe the local selector.

`service_route` reports the full context, requested purpose, operation, transport,
and enrolled key and original binding when available. `Qualified` means the
current catalog and original enrollment authorize the route, with a safe local
SOCKS socket path for Tor. The socket or server can still fail at request time.
Ask for a `review_service_route` and show its exact choice before calling
`select_service_route` with a fresh local operation ID after confirmation. The
protected snapshot saves the account, full context and exact route and mode.
The selected financial owner must be stopped for the preference write. If
persistence is uncertain, reopen and reconcile the same operation ID with
`NativeNetwork::open_saved`. A missing or expired saved route keeps its selected
mode and reports unavailability. Explicitly choosing direct is a new action.

The selected operation is `PublicHistory::GetCheckpoint`. The host calls
`HistoryCheckpoint::authenticate` with independently verified application
genesis, the selected native replay cut and signed successor, then passes that
proof to `read_service_checkpoint`. The network request carries the operation,
public height and, in direct mode, a fresh random challenge. The native wallet
matches the returned block, commit and replay fields to that independent cut
before `publish_service_checkpoint` can show the verified height. A later
revision, CURRENT change or Lock retires the result. This read checks a
historical cut and confers no current-tip, payment or recovery status.

- Direct uses the exact enrolled numeric socket. Its independently pinned
  directory key signs the original public-history enrollment, including the
  full engine context, service key, socket and expiry. On `POST /v0` the
  client sends `cec-checkpoint-challenge` as 64 lowercase hex characters. The
  service uses `HistoryRoute::direct_response_message` to sign the exact
  response digest and returns the Ed25519 signature as 128 lowercase hex
  characters in `cec-checkpoint-signature`. The service proof binds the
  enrollment, endpoint, operation, height and nonce. The public request and
  response use HTTP with application authentication and are visible on the
  direct path. This role requires a challenge-capable responder. The existing
  ordinary node listener serves checkpoint DATA and lacks that response header.
- Tor-required checks the original signed manifest against the separately
  enrolled directory and history role. The exact v3 onion key must match the
  signed service key. The selected SOCKS Unix socket, exact onion and port
  carry the request. The existing finite same-route connector retry budget
  remains in effect with current authorization before each attempt and onion
  CONNECT. Failure yields unavailability. There is no direct connection, DNS
  lookup, redirect, discovery or automatic alternate from this path.
- Directory enrollment renewal, recipient discovery, own receiving, internal
  change, PNDR delivery, provider and recovery, and financial submission use
  their existing independent policy owners. The S03 selector reports those
  purposes unavailable for remote operation. Legacy managed startup and local
  TCP history repair refuse while this account has saved Tor-required policy.
  Local IPC and separately managed validator or historical destination
  custody retain their own scope. Original commands keep their own routes
  and obligations. The new selector never runs an original continuation,
  provider write, proof, payment, reservation release or renewal.

Remote responses remain evidence for local verification. Viewing/spending
keys, plaintext notes, account inventory, balances and proof witnesses stay
with the local owners. The renderer gets the bounded route projection and
verified cut only. Direct exposes IP and timing. Tor improves the path's
metadata exposure and the service still sees a public selector and timing.
The normal external caller is `send_financial --phase w21-service-routing`.

## S04 original protection

Use `NativeNetwork::begin_original_protection` with the current protected
Derived `NativeWallet`, session, `AccountRoute`, managed `RuntimeClient` and
retained `OriginalCommandRoute`. Start a passive check with
`start_original_protection_observation` and collect through
`collect_original_protection` using the same opaque query. A pending reply is
work in progress. A completed reply is bounded to this original and evidence
cut. Account coverage includes the one inspected obligation and reports
incomplete enumeration. Clear the projection and query when the account,
wallet, network, protected revision or session changes.

Protected requires fresh challenges of both required members, the original
ciphertext and unexpired funded retention, the checked local sender archive
and its recovery dependencies, and the current native writer and publication.
Capacity denotes the original admitted allocation with its existing safeguards.
Reduced redundancy requires a signed exact absence and a complete checked
surviving copy. A failed or incomplete check gives Verification unavailable.
An established local retention expiry can require attention. No eligible
obligation is a separate result. Keep payment finality, a recipient's verified
import, and complete personal backup readiness on their respective surfaces.

For the enrolled local copy maintenance lane, an eligible result enables
`start_original_protection_repair` on the same query, followed by collection.
The native caller may invoke it automatically while the selected session is
active. The owner schedules from a fresh signed observation and durably records
the exact original allocation. The worker may reinstall only the original
recipient ciphertext in that same provider's existing funded association.
It authenticates the selected owner, the current writer and the maintenance
credential before dispatch. The provider preserves its grant, receipt, expiry
and accounting. A fresh challenge to the restored member and a separate full
ordinary protection read establish the new Protected cut. Uncertain replies
keep the same exact intent for reconciliation before any attempt.

The display includes the last verified time, two recent repair outcomes and
one notice per meaningful checked transition. Ordinary transport delay is
quiet. Treat a previous verification time as historical when a fresh check is
unavailable. Lock revokes the query and cancels follow-on work before the
owner joins its workers. The managed route supports the enrolled S28 local
fixture. A saved Tor-required policy refuses this lane before direct dispatch.
New provider trust, fee renewal, external provider repair and W22.04 funding
remain outside the admitted maintenance operation.

The normal Linux example is `send_financial --phase w21-protection-repair`.

## S05 staking reads

The Linux native host uses `NativeNetwork::staking_selection(&self) ->
Result<StakingSelection>` and `NativeNetwork::publish_staking<T>(&self,
&StakingSelection, &NativeWallet, &Session, &ApplicationGenesis,
StakingAccount<'_>, &StakingPublicQuery, StakingDetail, Instant,
impl FnOnce(&StakingView) -> T) -> Result<T>`. Authenticate the installed account route and provision
native chain trust before collection. Use `StakingAccount::Selected(&route)`
for the protected original account, `PublicOnly` for pools, or `ViewingOnly`
to report the current private view-scope limitation.

The public view uses the signed successor's independently verified state. The
default pool order is full stable ID. An explicit sort and page size of 1–32
control the census. Registered population and active voting power have separate
coverage. Advanced and Expert can inspect the accepted and effective commission
schedule, the selected authority and exact block reward allocations. Block
funding distinguishes subsidy from collected fees. Mixed funding has one
combined per-pool allocation and no authenticated per-pool source split.

For the selected inactive S01 profile, the stopped original owner's
authenticated joint head and existing inventory audit borrow the signed replay.
The public and private state height, hash, commitment root, block and full
context must agree. The owner retains the stopped head lease through publication.
Private display covers confirmed claims with exact ledger valuation, shares or
quanta, origin and applicable reservation, entry and maturity facts. Simple
displays confirmed restricted value, pending entries, locks and coverage.
The supported retained-frontier inventory can also publish held, reserved and
available amounts of locally known ordinary CEC. These come from the same
audited unspent-note enumeration, with retained staking funding reservations
included. These values establish neither external discovery nor claim
spendability.

Account reward totals, unmaterialized reserve and adoption rights, and other
private profiles remain unqualified. An adopted commission share can carry its
original materialization provenance. The selected delegation's account reward
is Unknown. Spendable CEC remains with the ordinary balance owner.

A finalized serious-evidence verdict can establish a pool event and public
penalty. Account impact requires verified position attribution. The current
selected read supplies an Unknown account impact and no account alert.
Observation-only missing participation is outside the serious-evidence source.

Keep the callback short and avoid reentering native authority. At publication
the native host checks protected CURRENT, the selected network revision,
the session, the deadline, the stopped head and the current signed cut. Clear
private display on Lock or selection changes. Acquire again after a change or refusal.
Hide Amounts removes the private position payload and public financial values
and falls back to ID ordering for a financial sort. Staking results carry no
financial command or approval. For the ordinary fixture caller see
[`staking_read`](../../crates/cec-wallet/examples/staking_read.rs).

## S06 staking actions

The Linux host opens `NativeWallet::open_local_staking` for the admitted
protected Derived owner. The action adapter also requires the original
`AccountRoute`, the attached `NativeNetwork` selection, the admitted local
S01 profile and the current independently signed staking cut. Sync the owner to
that cut with `sync_stake_history`. A new cut, different account, changed
protected CURRENT, or switching away and back invalidates outstanding review.

For delegation, supply the selected pool, exact positive principal, fee and
admission policy to `preview_delegation`. The owner checks and displays the
actual eligible CEC funding selected for that review. S01 admits at most one
activation per pool in a cohort. Another confirmed entry in that cohort can
realize to a restricted residual. Read the signed result and owning claim
class before enabling Exit.

Use `preview_exit` with an owned Active Delegation claim and either
`ExitAmount::All` or `ExitAmount::Atoms`.
The owner refuses partial amounts that cannot be represented exactly at the
reviewed cut by the protocol's share and exposure arithmetic. The review shows
the protocol units and any remainder, with CEC amounts rendered as exact
integers or quanta. Future settlement uses the effective cut's rules.

Present the exact data from `publish_action_review` before collecting an
explicit approval. `approve_action` checks the cut and owner funding again.
`dispatch_action` reserves that immutable plan once and returns its original
identity. Keep the ID supplied by the preview across response loss. Use
`run_stake_stage` for deliberate proof, candidate check, submit and
confirmation steps on that same original. Submit reports the native transport
observation. `publish_stake_original` observes the retained plan and its
authenticated confirmation independently of that reply. A missing reply or an
uncertain submission supplies no replacement authority. A retained native
readiness deferral with an unexpired admission policy can qualify for a fresh
`preview_stake_continuation` review. The owner checks the original before its
single same-candidate continuation. The original fee stays bound to those bytes.
Entry and exit realization, where eligible, use
`preview_stake_realization` and a separate exact review and approval.
The selected local account's Advanced view emits an opaque native
`position_selection` only for a checked claim transition. Hosts can use this
with `preview_position_exit` or `preview_position_realization` so commitment
identity stays out of the renderer. These methods recheck ownership, the
publication's network token and signed cut, and the existing quote rules.

`preview_unstake_all` requires the complete owning claim inventory at one
checked cut. It includes eligible claims from every pool, plus exclusions and
checked value and fee totals. `accept_unstake_all` keeps the reviewed scope
in the protected owner. `preview_unstake_child` selects the next claim in
deterministic pool and claim order and refreshes its value and funding. It
requires a separate review, approval and original. An unresolved child stops
progress. `observe_unstake_all` reads durable membership and per-original
progress after a cold reopen. Group completion means every listed exit request
is confirmed. The owning inventory separately reports effective or realized
exits, maturity and any remaining evidence hold.

`publish_stake_roster` acquires a complete bounded census of the current
protected owner's applicable durable originals and groups. It validates the
group manifest and child-plan backlinks and publishes at the selected signed
cut, subject to Hide Amounts. The original phase and retained transport result
are independent of signed inclusion and native confirmation. The next-stage
projection never offers a new proof after proof start or a second Submit after
the original submission intent. An eligible, unconsumed NotReady deferral
requires the existing exact continuation review.

The host example is `staking_actions` with
`wallet-accounts-candidate,pndr-local-network-candidate`. Its fixture driver
selects the signed local profile and records independent history. The action
surface grants no viewing-only or recovery-only signing, extra reward action,
early withdrawal, or public activation. The S01 retained monetary store
records exit reservation debits in its existing authenticated index,
with the same ordering and replay checks used for other retained debits.

## S07 external swap custody and recovery

The Linux native host selects an original protected Derived allocation and the
current installed CEC network. It can enroll one Bitcoin regtest account and
one local native-ETH EVM account. Review both chain identities in
`prepare_external_swap_enrollment` before calling
`enroll_external_swap_accounts` with the enrolled password. The exact CEC
allocation and selected context authorize custody. Independent OS-generated
secp256k1 keys supply the external signatures. Bitcoin binds the regtest
genesis and the account's compressed P2WPKH address and script. EVM binds
local chain 31337, genesis, account address, escrow address and the runtime
code commitment. Use independently configured local identity pins.

The selected keys are in a versioned encrypted record. Its key is derived
from the protected installation's vault encryption key, which stays outside
FullWallet. CURRENT selects the record digest. The vault writer and native
selection lease serialize changes. The successful enrollment revokes the
session. Freshly open the same protected source and call
`external_swap_accounts` for its current identities. Retain the reviewed
continuation pin to resolve a durable pending CURRENT for the same attempt.
Lock revokes review and key access. Unprotect refuses while an enrolled or
pending external custody record exists.

`prepare_external_swap_originals` checks one pre-Fund journal per backend
against independently retained bilateral terms, local chain policy, participant
role and exact journal checkpoint. The writer leases pin those originals.
`retain_external_swap_originals` selects the checked encrypted record through
CURRENT and requires a fresh open. Keep the reviewed original selection pin
to resolve the same retention attempt after interrupted selection.
`external_swap_originals` reads the selected pair using independent journal
expectations. The sealed state carries the original
entries and wrapping identity. An owned native-contributor preimage must
match the signed hashlock. Missing owned material appears in coverage.

| Owner role | Native authority and equipment | External authority and evidence |
| --- | --- | --- |
| Native contributor | Controls the native refund owner. Retain the owned preimage, native original and required PNDR/protection material when they exist. Native maturity uses canonical CEC history. | Controls the external claim beneficiary. Bitcoin needs the exact witness script, outpoint and fee policy. EVM needs the pinned escrow, sending account, nonce and gas. |
| External contributor | Controls the native claim owner. Claim needs verified admissible preimage disclosure and the native original, protection and reservation evidence. | Controls the external refund beneficiary. Bitcoin readiness depends on CLTV and chain median time past. EVM readiness depends on canonical escrow state and block time plus current nonce, gas and fees. |

The native backup review binds the exact saved FullWallet v3, its Catalog
generation and digest, the protected account and original revisions, both
journal heads and the companion recipient. Save both files and the separate
recovery factors. FullWallet carries its existing native coverage. The
`CEC-W21-EXTERNAL-SWAP-COMPANION-v1` file supplies the external keys and
original journals. Neither file alone satisfies the paired import.
Reconciliation verifies the same approved companion bytes and destination
parent after a lost reply. It never creates a replacement file.

`open_external_swap_backup` independently verifies both saved files, derives
the selected native public owner from the saved root and Catalog, checks the
external keys and reopens the original journals in memory. It returns a
historical inactive readback. Persist the external receipt and expected policy,
terms and journal checkpoints independently from the saved files. Coverage
lists the selected native recovery factor and native swap checkpoint when
unavailable, plus independent Bitcoin history and maturity, EVM history,
nonce and gas, and current native authority and review. FullWallet with only
a recovered root and Catalog leaves the Derived account's independent
financial original factor uncovered.

`stage_external_swap_backup` uses the same paired verification and an
independently selected destination password to store the captured native and
external records in the existing inactive restore owner. The destination
seals external data under its own protection. Reopen with
`RestoreOpening::open_password` and `reopen_parked_external_swap` using the
expected destination revision and original receipts. That readback needs
the destination and independent checks even if both backup files are gone.
Use `stage_external_swap_for_existing_restore` if native staging completed
before the first external write. If the external ciphertext is already
durable, `resume_staged_external_swap_backup` reconciles the original
selection against the same saved pair and operation.
Keep the staged owner inactive and retain the saved pair for future loss.

The selected journals end before Fund. The retained tests and recovery API
cover that stage. BTC and EVM funded workflows, public ETH/Base and Bitcoin
routing, and money-moving Claim or Refund remain unavailable. Reopening a
backup issues no signer grant, actor, FENCE, transaction or financial proof.
Status monitoring follows the open, permitted native session.

The focused qualification launcher is
[`cec-wallet-w21-s07-verify.py`](../../scripts/cec-wallet-w21-s07-verify.py).
It uses the existing signed setup-only profile to produce a genuine saved
Native Derived recovery factor. Bitcoin Core and Anvil use independently
pinned loopback identities. Separate Linux namespaces check the saved pair
and then reopen the protected destination with both backup files and
their factors absent.

## S08 fixed swap quotes

The Linux native host calls `NativeWallet::open_swap_quote_context` for the
current protected Derived allocation and its S07 external custody. It supplies
the current session, installed network, exact account route and password.
The host also supplies the full independently checked native context from its
installation. Every review must match it, including bootstrap, policy, proof
and engine genesis. The quote context retains the checked custody revision
and public identities.
It carries no external signer or financial authority.

For a direct offer, call `preview_direct` with the selected route, canonical
atomic pay amount and independently pinned `SwapQuotePolicy`. Supply the
signed advertisement and, if available privately, its whole-fill
`nam_offer::Acceptance`. Acceptance authenticates the same advertisement and
the bilateral current-NAM Terms. A verified issuer cancellation refuses that
offer. Without private Terms, the preview is indicative and has no complete fee
review. The complete path checks independently reviewed Terms and local policy,
including exact contributor role and native and external beneficiaries. Select
these expectations from trusted native context and separately reviewed data.
An incoming offer or a reply cannot appoint its own trust root.

Call `publish_preview` with the opaque review for a current visible projection.
For a native contributor the pay field is CEC atoms and the receive field is
external atoms. The external contributor pays the external quantity and
receives CEC. Both are base-10 strings and form the exact atomic-unit ratio.
The selected pairs use CEC and Bitcoin regtest or native ETH on the pinned
local deployment. The projection carries full identities and the signed
expiry, last-new-exposure and reveal cutoffs. Current liquidity, offer-owner
availability, chain eligibility and future liveness remain unverified. Review includes those
missing dependencies, the cross-chain link through a future shared hashlock,
and the need to meet verified claim windows or recover with additional fees.

A complete quote shows all seven signed ceilings by payer, denomination and
purpose. Funding, claim and refund expenses require their respective fee assets
when incurred. Actual costs and estimates stay unknown without observations.
Bitcoin has no separate withdrawal operation. The local ETH refund ceiling
covers its refund-credit withdrawal, and the separate withdrawal ceiling
covers claim credit. The local ETH policy reserve appears outside signed fees.
A service charge is unknown. The caller must not sum unlike units or treat a
ceiling as money already paid.

### Local source lookup

The default source selection is unavailable. The host can install one
disposable local source with an independently selected signed enrollment on
a private Linux network namespace with only loopback. The enrollment binds
the exact numeric endpoint, source signing key, quote purpose, route, direction,
validity window and fixture retention policy. No public source is qualified.
This lookup does not use a PublicHistory or PNDR route.

`prepare_find` renders the exact source and disclosure and returns an opaque
one-use review. Call `approve_find` only after a deliberate user approval.
Desktop callers use `approve_find_scoped` to order both network admissions
and final publication against retirement of the approving workspace.
The client first sends a fresh challenge and authenticates the live source on
the same socket before releasing selectors. The selector contains the public
route and asset identities, contributor direction, exact pay atoms and the
challenge. Numeric loopback TCP uses no DNS, proxy, redirect or fallback.
The source observes local socket addresses, ports, timing, byte counts and
the disclosed request fields. The source retains no requests or logs. The verification host records request
lengths, digests and outcomes in private evidence. The signed reply binds the exact request and enrollment and
expires independently of the quote. The native host rechecks the same private
Terms and custody after receipt. A signed absence produces no quote.

Selection, CURRENT, Lock, Hide Amounts, source replacement, cancellation,
expiry and a superseding review revoke display or lookup approval. Clear old
values in the renderer on those changes and use a fresh preview for changed
terms, price or fees. The review and Find-approval handles carry no spending
authority. S09 owns explicit financial approval and fresh checks at its selected local scope.
Continue to preserve any existing original and its locks during uncertainty.

The [native quote handoff example](../../crates/cec-wallet/examples/native_swap_quote_handoff.rs)
uses the `wallet-accounts-candidate,pndr-local-network-candidate` features.
The [S08 verifier](../../scripts/cec-wallet-w21-s08-verify.py) runs the
selected binary by SHA-256 in a disposable namespace. It checks socket
destinations, the allowed request fields and the protected fixture inventory.


## S09 native swap actions and originals

The selected Linux Derived account uses the S07 Bitcoin signer and the existing
resident swap owner. The authenticated local permit and the installed Bitcoin
policy identify the native history, the Bitcoin regtest chain and its Core
process, the participant role, the escrow policy and the selected Bitcoin
funding and fee inputs. The managed runtime opens the original encrypted S07
signer record when signing is needed. Recovery of a whole funded trade on
another device requires additional authority and history.

1. Authenticate the protected account, attach its network selection and open
   the S08 quote context. Start the selected owner with
   `NativeWallet::start_native_bitcoin_swaps`. Obtain `NativeSwapActions` from
   the returned runtime and the same wallet, account and network selection.
2. Verify a complete and current fixed quote. The native owner must also hold
   the completed private offer and its whole-fill association. Show
   `preview_terms` and approve the exact handle to retain the bilateral Terms.
   A host that keeps previews between event turns can use
   `preview_terms_owned` and `preview_fund_owned` with the opaque quote and
   quote-context handles. The owner rechecks their native scope and freshness.
   Then use `preview_fund` with that approval and the signed recipient and fee.
   This rechecks the CEC note selection and actual selected Bitcoin funding and
   fee inputs. It shows the deadline and the duties assumed by funding.
3. For each new action, call `publish_preview` and keep the opaque handle
   associated with the values actually displayed. Call `approve` after the
   deliberate action and current native factor, and deliver the returned
   one-use action. The owner verifies the same funds, destination, Terms, fee
   and receiving policy before retaining the operation. Fund records its trade
   and workflow atomically. The selected note set is checked again at
   reservation.
4. `preview_import_escrow` checks the exact protected handoff through the
   existing owner on approval and delivery. `preview_bitcoin_action` reviews
   the selected funding, signing or submission step against the original.
   The Bitcoin owner checks and binds the actual inputs, fee, destination,
   candidate and signed policy. `preview_claim` requires authenticated public
   Bitcoin preimage evidence and the native Fund. `preview_refund` requires
   verified CEC consensus time and authenticated Bitcoin history that rules out
   unresolved exposure. Review each new resolution, with its own exact target
   and fee, using the current native factor.

Use `timeline` for ongoing reads while the wallet is open, connected and
permitted. The typed CEC cut, signed successor, protection and separately
checked output eligibility are distinct from the Bitcoin tip, MTP,
confirmation and miner fees. A retained public preimage is data that stays
known after reorganization. The Bitcoin `claim` projection reports the
same retained transaction only when its current canonical block and depth,
exact payout and actual fee are verified. The timeline retains unknown and
partial coverage, including when Core is unavailable. Historical protection describes the confirmed
publication obligation of that transaction. The recipient's current
spendability is checked separately.

The CEC cut may be cached. When a new action requires fresher CEC history,
explicitly call `sync` and observe `sync_status` until authenticated history
and the private scan cover the required cut. Refresh the action review once
the required cut is available.

The selected ordinary desktop bounds opening with its startup timeout.
Its separate resident observation and local release cutoff comes from the
authenticated original provider grants and the selected service duration.
Discovery and history turns stay inside that cutoff. Bitcoin Sign and
Submit report the candidate transaction, and the authenticated timeline
reports the retained Bitcoin attempt ID and candidate together.

For the installed isolated GUI selection,
`start_native_bitcoin_swaps_with_gui_ready` can provide the exact protected
external-contributor owner with validator readiness at release. The
callback runs after the wallet's first guard and before loopback connect.
The owner rechecks authorization at the actual write. Approval, original
bytes, write guards and parent deadlines stay with the native owner.

On cold open, `roster` discovers authenticated offers, trades and retained
native originals from the selected owner and its protected client journal.
An original carries the request hash and recorded transport state. A roster
cursor indicates another page. `timeline` supplies retained Bitcoin attempt
handles for the discovered trade. If a reply was missing, query that original
with `query_original` before preparing another financial action. The resident
matches the immutable request hash to its workflow and returns the signed
evidence it has. Keep a missing or unknown original guarded. Use
`preview_reconcile` for its exact continuation. The owning adapter preserves
the proof, inputs, fees, deadlines and dispatch history. For a selected local
Claim with an already protected candidate, the owner checks current signed
history and the original consumption lock. An authenticated submission
acknowledgment supplies observation. An eligible retained candidate can enter
the owner's protection and release checks with the same bytes.
Bitcoin attempt queries,
status reconciliation and observation that retains a public preimage require
an explicit owning action through `preview_external_observation`.

Lock, account and network changes and CURRENT revoke access. The host can
retire the specific swap lane with `stop_native_bitcoin_swaps` before a
presentation-scope change. It retires outstanding swap consent, joins the
owner and keeps the protected wallet session open for a deliberate restart.
Minimized windows may still read if the wallet stays open and permitted. Show known
funded duties and deadlines before deliberate close. Deadline clocks keep
running while the wallet is offline, and timely cooperation is required.
Public routes, automatic resolution and background monitoring are unavailable.

## S10 optional local node

`native_local_node::availability` is a read-only capability check. The
ordinary wallet has no node-selection constructor or lifecycle controls. On
Linux x86-64 the release-facing availability is
`NonSigningNodeUnavailable`. The existing ordinary node requires an
enrolled writer, an enrolled transport identity and a guard running the
selected native validator. The public replay observer can authenticate
history on its own. It has no synchronized ABCI service mode.

The Linux `s10-local-node-test` feature links the guarded lifecycle seam
only for a fresh S01 test fixture, with a separately pinned installation
manifest and independent synthetic validator and writer identities. No
wallet seed or keys are passed to those roles. The ordinary linked
`local_node_lifecycle` example calls the same protected host interface.
The fixture profile authenticates a 12-second interval and five-block
epochs.

- `select_local_test_node` joins the separately selected local installation
  to the wallet's authenticated original Catalog allocation and installed
  network. It only sets the in-memory selection. A default wallet opening
  has no selected operator.
- `local_test_node_status` samples the selected owner. It returns the native
  lifecycle step, signer and financial observations, committed writer and
  guard cuts, freshness and resource facts when available.
- `preview_local_test_node` checks the selected phase and pins the node
  identity and wallet selection revision. For Enable it runs the exact
  ordinary node's preflight. The host shows that review and obtains one
  `authorize_sensitive` grant through the already enrolled local factor.
  `apply_local_test_node` consumes the grant and holds CURRENT and the
  network revision through the selected native owner's action. The wallet's
  interaction lock is available for revocation during startup and drain.
  The native owner checks cancellation during startup. A newer status
  sample can be Busy while an action holds the owner.
- Start and Resume use fixed, ordinary guarded node roles. Stop closes
  admission, joins the financial drain, stops and checks the native guard,
  and finally joins ABCI with the selected node. Lock and Close invoke the
  same guarded cleanup for the test owner's running service. After an
  uncertain stop, inspect the original authenticated state manually.
- Remove deletes only the selected disposable cache after the owner checks
  its stopped boundary and exact cache identity. The node's consensus,
  financial and writer state have separate custody. Wallet custody is
  disjoint from the operator root. The isolated test peers must also be
  stopped, and the selected writer must report zero pending payments and
  reservations at its final barrier.

The controller uses real `GetHealth` and `GetMetrics` from the selected
ordinary node. The fixture harness independently verifies signed history
and the before/after stopped cut. Resource values are host samples. A
configured free-disk floor is a runtime setting. Production resource
ceilings and W29.02 background behavior remain unselected.


## S11 independent local signer

The isolated Linux host uses `native_local_node::signer_test_service` through
the existing `s10-local-node-test` feature. The trusted installer independently
pins the fresh S01 installation manifest and passes the opaque
`SignerSelection`. It selects the exact original role, native configuration,
consensus public key, executable and private custody. It authenticates
12-second blocks and five-block epochs. Ordinary Open, Send, Stake, Swap,
Backup and Restore leave the optional operator slot empty. Release operator
availability remains as described in S10.

1. Use `preview_local_test_signer_setup` for the exact protected Derived account
   and current installed network. The existing native preflight verifies the
   selected installation. Obtain a fresh local sensitive grant for the
   review and pass it to `apply_local_test_signer_setup`. Setup enrolls the
   selection in the current host only.
2. Review and approve Enable, Start, Stop and Resume separately through
   `preview_local_test_signer` and `apply_local_test_signer`. Reviews bind
   CURRENT, the installed network revision and the owner generation. Lock
   revokes fresh actions before joining the incumbent through the existing
   safe stop path. An uncertain stop requires guarded original-state
   reconciliation.
3. Read `local_test_signer_status` for the enrolled signer and a fresh current
   observation when available. The host queries the selected guard through
   its private owner socket and authenticates the peer process. It returns the
   selected network and public key, native H/R/S, journal sequence and tip
   digest, native committed block and app hash, process incarnation and
   freshness. The current sample is distinct from the historical Stop receipt,
   verified public commit history and financial readiness. The status command
   leaves the catch-up epoch and signing journal untouched.

Stop uses the S10 order with financial drain, guard exit and private-state
inspection while ABCI is still alive, then application close. The stopped
journal must extend the held live tip. Resume accepts only the same original
selected custody and stopped files. The native guard checks the complete
private journal and its signatures through EOF under lock before signing.
Private H/R/S alone cannot establish completeness. Stopping leaves existing
validator duties and previously recorded votes in force.

### Signer backup and recovery

A future complete backup needs an independently protected validator key,
FilePV last-sign state, all guard records through the source cut, original
identity and binding, lock and directory identity metadata, exact network,
genesis, role, profile, configuration and executable pins, verified signed
chain history, and any held handover, rotation or terminal obligations.
Independent verification would need an authenticated reference for the exact
source cut and prior private history. Public replay cannot supply an
unobserved private vote. Ordinary FullWallet and its companions carry wallet
custody only.

`signer_recovery()` returns **Unavailable**. A stopped file copy carries no
management lease. The current adapter has no portable signer backup or
activation command. Active restore, transfer, rotation and failover require
complete original private history and enforced exclusive retirement across
possible locations. Local locks protect the selected filesystem. Cross-host
retirement and exceptional custody recovery require separate assurance.

## S12 local Operator

The protected Derived Linux host can select a fresh S12 installation with
`SignerSelection::read_operator` under `s10-local-node-test`. The S12 selection
has its own manifest and isolated S01 authorization. The profile binds a
12-second block interval and five-block epochs. It uses independently enrolled
consensus, financial and original pool administrator keys. The enrolled wallet
factor authenticates local approval. The administrator signs the canonical
protocol candidate with its own key.

The native Register and Edit review exposes a Metadata edit for the verified
original administrator of an existing pool in this profile. The review binds
the pool, administrator, sequence, metadata, signed cut and terms. Its canonical
control has a fee of zero atoms and carries no monetary inputs or outputs.
Metadata becomes effective at the included ledger position. The operator
keeps the approval and exact original under protected custody and uses the
selected ordinary node for submission. The writer must complete the
authenticated financial handover and present a current compatible cut before
the host can sign and dispatch. Local admission can leave the original
unknown. Display inclusion and effect only from the independently authenticated
signed successor and its checked ledger receipt. Commission edits, registration,
financial enrollment, bond adjustments, retirement and key rotation are
unavailable through this operator.

Read `local_test_operator_health` to sample the selected node and guard.
The summary retains the source, cut and freshness for node lifecycle and
sync, the guard's signing history, writer readiness, verified public registry
and local resource facts. Treat crossed, stale and missing observations as
such. A successful block observation does not establish a ready financial
writer. The initial participation policy is observation-only. Samples grant
neither penalty clearance nor a promise of duty coverage.

Use `preview_local_operator_stop`, fresh local sensitive approval and
`apply_local_operator_stop` for an explicit S12 Stop. This review fixes the
current owned guard incarnation and public and private cuts. If the cut changes
while approval is pending, return to a fresh review. The owner records the
exact original before quiescing admission, joining the financial drain,
stopping and checking the guard, then joining ABCI. It retains a protected
receipt after the barriers. The receipt separately reports whether financial
duties are clear. A completed drain can retain an original reservation in
durable custody. A failed or uncertain stop remains guarded.
Use `local_operator_stop_original` under the original protected account to
query the same ID, including from a cold host that never opens the signer.
The receipt is historical and grants no activation authority. Resume still
requires the incumbent selected owner with its original verified private state.
Local Stop leaves protocol duties and existing obligations in force.

Remote administration and active signer recovery, transfer and replacement
are unavailable. Routine Open and readings leave the optional capability inert.
The release-facing non-signing full node remains unavailable. Public admission,
background policies and OS notification delivery remain outside this scope.

## S13 manual Repeat payment

An authenticated outgoing Activity detail may offer **Repeat payment**.
The native window resolves an exact owner-indexed ordinary Payment with one
recipient leg, verified inclusion and a later verified block. Pending,
unknown and incomplete originals and children of a split are ineligible.
Acquiring and publishing Activity are passive.

After the owner selects Repeat, call `prepare_repeat_payment` with the
current Activity window and key. The wallet reads the accepted signed
receiving policy and exact asset at the same authenticated owner cut. An
expired, conflicting, missing or unsupported policy returns
`ReceiverUpdateRequired`. The saved draft uses the receiving inputs supported
by ordinary Send. Later receiving generations require the existing
authenticated history route before they can be used as ordinary signed inputs.

Call `commit_repeat_payment_guarded` with the opaque candidate and retain its
`receipt()` and `identity()` for recovery. The commit fences the protected wallet, selected
account and network, Activity cut, receiver validity and draft revision. It
creates one unapproved ordinary draft only in an empty slot. `DraftOccupied`
keeps the existing draft available for explicit editing or discard. If the
reply is lost, query the exact identity with `repeat_payment_result`. After
an uncertain local publication, reopen the protected selector using the same
candidate receipt. Cold draft recovery authenticates the original commit
intent and protected draft-only change. A missing or edited revision never
results in another draft by itself.

The new draft starts with the historical receiver, full asset ID and exact
atomic amount. Its verified provenance retains the original Activity key and
historical quote leg with a complete currently verified receiving envelope.
Its payment message and private note are empty, and its fee and deadline
await a new selection. The action creates no financial original or payment
job. Use the exact working-draft Send operations for fresh funding and terms
and a separate explicit approval. A legacy Repeat without this binding can be
inspected and the original can be reconciled. It requires fresh verified
composition before it can lead to Review.
The approved revision has its own durable original. Reconcile any uncertain
delivery against that original. The wallet has no recurring payment
schedules, reminders, periodic drafts or unattended transfers.

## S14 scoped local apps

The trusted Linux host opens the protected original Derived account, authenticates
its `AccountRoute` and attaches the live `NativeWallet` session to a saved
`NativeNetwork` selector. An ordinary open leaves the integration off. The host
may call `bind_local_apps` with that selection and an absolute private Unix socket
path in a fresh directory. The returned `LocalAppEndpoint` belongs to that host
process and selection. Drop it on disable, account or network change, Lock and
close. An ordinary cold reopen retains durable grants and requires a fresh endpoint
before serving peers. [Native local app API](../../crates/cec-wallet/src/native_network/local_apps.rs)

In Connected Apps, use `preview_local_app_enrollment` for a particular Ed25519
public key, display label and selected account and network. The owner selects
each permission independently. `Ready` reports local readiness. `DraftStatus`
looks up the requesting app's own submitted request ID. `CreateDraft` proposes
an unapproved Send draft. Display the exact enrollment with its key fingerprint.
The app signs `enrollment_challenge()` with its own private key. The owner
authorizes `authorization_preview()` using a fresh current enrolled factor.
`apply_local_app_grant` consumes that exact approval and verifies the enrollment
proof. Use `local_app_grants` to list the selected account's grants and
`preview_local_app_revocation` plus fresh owner authorization to revoke the exact
generation. Revocation requires the owner's approval alone.

Poll `LocalAppEndpoint::accept`, read `hello()` and authenticate the signed request
with `LocalAppChallenge::authenticate` outside the host lock. Use
`challenge_local_app` and `finish_local_app` with the same live endpoint and
native selection. The app signature binds the exact canonical request to a
fresh challenge, endpoint, wallet selection, app key and grant generation. The
final guarded publication rechecks the live session, custody CURRENT, selected
revision and grant. The final reply uses one nonblocking write while lifecycle,
grant and selected state leases hold. Keep peer reads and waits outside the
owner lock. Lock, Hide Amounts and a changed selection deny pending exchanges.
The protocol contains only the three granted operations and their bounded replies.
[Local app wire protocol](../../crates/cec-wallet/src/native_network/local_apps/wire.rs)

`CreateDraft` checks the exact current signed receiver proposal against the
selected network context and keeps its receiver bytes, asset ID and atomic amount.
The ordinary draft store owns the empty-slot compare-and-swap and retains the
source label, key fingerprint, grant generation and exact request identity.
`DraftOccupied` preserves the existing draft. A reused request ID with different
terms returns `RequestConflict`. After a lost response, an authorized app can
retry the exact request or query its own request status with the corresponding
permission. The selected store returns the same draft ID and revision. App
permission is checked under the grant lease through the durable candidate write
under the ordinary store's lock. If selection is uncertain, the owner uses
`NativeNetwork::pending_local_app_draft` with authenticated protected custody to
identify the exact admitted candidate, then reconciles that revision through
`NativeNetwork::open_saved`. The
app receives `DraftAccepted` only after the ordinary store selects and syncs the
draft and a fresh grant check permits the reply.

The protected grant registry persists over ordinary close and reopen. Its
independent fence lives in a private installation directory beside the wallet,
outside the wallet directory and saved-wallet recovery set. Their authenticated
lineage, epoch and exact registry digest must agree. Revocation fences the exact
durable selected view and syncs the external fence before publishing the registry.
It can proceed while a draft candidate awaits reconciliation. An already
admitted draft remains available to the owner. An exchange that reaches its final
disclosure or draft admission after revocation is refused. Restoring older
in-wallet grant files does not replace the independent fence. Missing or
mismatched continuity denies app access until fresh owner enrollment. Recovery
files carry no app authority. The trust model assumes the independently
retained installation fence remains current. Physical and cross-host rollback
resistance are outside this scope. [Grant registry and fence](../../crates/cec-wallet/src/native_network/local_apps/grants.rs)

The ordinary Drafts view shows the retained app source. The revoked marker
covers an original grant that is revoked or can no longer be verified. The
wallet owner can review, edit or discard the unapproved draft. A payment still
requires a fresh ordinary `plan_send`, exact review and explicit approval through
the native Send owner.

## S15 Home and Wallets/Assets

One `native_network::presentation::PresentationOwner` belongs to the active
native host selection. Call `select` with the attached `NativeNetwork`,
protected `NativeWallet` and session, an authenticated Catalog `AccountRoute`,
and an optional full asset ID for detail. Pass its opaque `PresentationToken`
to every acquisition and publication. A failed selection clears private
presentation. Selecting another wallet, account, network or detail retires the
earlier token. Clear the owner on Lock or Close and reacquire after reopening
or after a protected selection or privacy change. Catalog wallet and account
identifiers are installation-scoped. The network choice and the canonical
network, configuration, profile and genesis identify the operating context.
The key derivation namespace stays with Catalog allocation.

`acquire_assets` uses the enrolled managed wallet's existing asset reader.
`acquire_retained_assets` uses the ordinary stopped owner's guarded read-only
wallet, exact joint head and an independently verified signed replay with a
successor. It uses the same asset collector. A protected methods-only
selection publishes its identity and capability reasons with the owning read
unavailable. The original Derived route currently supplies the owning
private balance. Imported viewing accounts supply the coverage of their own
viewing routes.

```rust,ignore
use cec_wallet::native_network::presentation::PresentationOwner;

let mut pages = PresentationOwner::default();
let token = pages.select(&network, &wallet, &session, &account, Some([0; 32]))?;
pages.acquire_retained_assets(&token, &network, &wallet, &session, &account, &reader, &replay)?;
let encoded = pages.publish_home(&token, &network, &wallet, &session, &account, None,
    |home| serde_json::to_vec(&home))??;
```

The ordinary host reproduction extends `send_financial`. With the retained
S13 R3 inputs and a pinned ordinary host binary, run
`python3 crates/cec-wallet/examples/support/home_assets.py <new-run-dir> --binary <host> --sha256 <host-sha256>`.
It opens a disposable custody copy and starts a separate cold process.

`publish_home` emits available ordinary amounts at their verified balance
cut, local enumeration and discovery coverage, independent Send and Receive
requirements and a compact separately sourced Activity preview. Send
continues through current planning and the existing separate exact Review.
Receive continues through native authenticated receiving details. Home
suggestions are optional, with a maximum of one. The owner-action list has its
own verification coverage. A current S04 exact-original protection observation
can supply a verified elapsed protection-assurance term. It covers that original. A
stopped owner without that observation reports that the duty census is
unavailable. Neither path escalates routine pending or unknown payments.

`publish_wallets_assets` exposes the scoped CEC, held and deliberately
followed list. An unresolved ID carries its identity with unknown precision
and amounts. Available means ordinary held atoms minus reserved atoms at the
named cut. Unknown discovery and last-verified freshness limit the claim.
The breakdown keeps staking quanta and carry separate from payment atoms and
labels coverage for each restriction family. The asset detail accepts a
bounded page from `acquire_retained_asset_activity` with its own signed
checkpoint. The live legacy asset Activity command can reconcile originals.
Use passive logical Activity for a live owner and the stopped asset-detail
reader for the independently bound filtered page.

The Wallets/Assets management entries route deliberate owner actions to the
existing owners. Protected setup creation and initial allocation use
`ProtectedSetup::create` and `allocate_initial_catalog`. Catalog management
uses `NativeCatalog` and its current command/review rules. Reopen uses
`NativeWallet::begin_open` and the selected credential method. Protected
exchange import uses `preview_exchange_import` and `import_exchange`. Backup,
restore and protection management use the existing native recovery, portable
opening and method-review contracts. The presentation owner does not hold
their approval handles.

Publication callbacks receive renderer-safe DATA only after native checks.
The host callback must stay short and avoid reentering native owners.
Hide Amounts strips exact amounts and fees before publication, including
nested asset, restriction and history values. On any failed publication or
lifecycle event, the host conceals its previous private copy and waits for a
new protected selection. The native reader paths never create payment
originals or open optional services.

## S16 integrated normal host

The ordinary [`send_financial` example][s16-host] is the native caller. The
normal build uses `wallet-accounts-candidate,pndr-local-network-candidate`.
Use the [S16 report][s16-result] for the actual binary, locks, profile,
permit and result of each selected run.

| Native host mode | Evidence owner and fixture driver |
| --- | --- |
| `w21-integrated-handoff`, `w21-integrated-handoff-cold`, `w21-integrated-revoked` | Checked copies of the selected stopped R3 owner, distinct cold processes and the native app endpoint. Use the [retained-owner driver][s16-retained] with `--integrated`. |
| `w21-managed-balance` | Current authenticated chain and protected private-scan cut. Use the [managed fixture driver][s16-managed] for the independently pinned local roles. |
| `w21-integrated-protection` | Enrolled local provider and exact original protection. Use the [protection driver][s16-protection] for the independently pinned stopped copy and selected provider roles. |

1. Authenticate and open the protected wallet, native session and Catalog
   account under the installed `NativeNetwork`. Keep selected network
   identity and the native selection revision distinct from the chain's
   signed network, configuration, profile and genesis. Use
   `PresentationOwner::select` for each scope. A stale or revoked selection
   retires its private data even when it returns to the same account.
2. For managed balances, call `PresentationOwner::acquire_assets` on the
   selected managed `RuntimeClient`. The asset and balance owners check the
   current authenticated public chain against the installed genesis and the
   exact owning private scan and accounting cut. Publication also checks
   that source and cut. For a stopped owner, use `acquire_retained_assets`
   with its guarded reader and independent signed replay. Render the reader,
   cut, coverage and latest acquisition alongside the values. The display
   calls both results `LastVerifiedAtCut`. A successful managed sample
   establishes live acquisition and coherence at its published cut, while
   a stopped sample describes its retained cut. Full wallet discovery and
   later spending eligibility require their own observations.
3. Acquire logical Activity independently with `acquire_logical_activity`
   or `acquire_retained_activity`. Join a bounded compact window to Home
   through `ActivityPresentation`. Detail uses the original key and
   `publish_logical_activity_detail` under the same Activity owner. Retained
   asset-filtered detail uses `acquire_retained_asset_activity` with its
   own checkpoint. Financial inclusion, fee collection, private delivery,
   current protection and recipient availability each retain their own
   evidence and uncertainty.
4. For original protection, use the enrolled owner through
   `begin_original_protection`, `start_original_protection_observation`
   and `collect_original_protection`. Pass the native result via
   `ActivityPresentation::with_protection`. A current exact original with
   established initial protection can yield
   `SelectedAssuranceTermElapsed`. This means the selected protection
   assurance elapsed at the authenticated cut. Current copies, allocation
   retention, recovery and capacity need their own observations. Home
   renders `OriginalProtectionAssuranceElapsed` with
   `SelectedOriginalProtectionOnly` coverage and one optional
   `InspectProtection` route. Keep verified duties visible independently
   of the suggestion. Home consumes the checked observation and issues
   no provider query, repair, fee or renewal.
5. A deliberate export uses the existing `preview_history_export`,
   `authorize_sensitive` and `save_activity_export` flow. Its preview pins
   the selected original or window, format, path, exact bytes and
   coverage. A lost response calls for checking the same attempted file
   and authorization state. Local history carries no selected-output
   proof and default history output excludes private annotations. Follow
   the separate CEC-VIEW route for verifiable disclosure.
6. The ordinary native draft slot owns an unapproved draft. Manual Repeat
   starts from an eligible completed outgoing Activity original. Connected
   Apps requires the owner-enabled local endpoint, its current narrow grant
   and proof of app identity. An occupied slot keeps the preceding draft.
   Resolve an uncertain draft write using its original request and revision.
   The financial boundary uses a fresh `plan_send` or `plan_saved_send`,
   `review_send` and current explicit `approve_send` for a distinct durable
   original. Only the returned native authority may make the corresponding
   delivery. Reconcile uncertain delivery against that original, regardless
   of route changes or a lost reply.

W27.04 A confirms the contextual Send and Receive workspaces. Use the
ordinary single-recipient composer and qualified Add recipient/Add asset
batching within Send, with unapproved Drafts and a separate exact Review.
After approval, show original progress through Activity. Receive first
acquires authenticated receiving details and offers deliberate payment
request creation through the existing signed-request owner. Use the current
[design record][s16-navigation] and the [GUI contract][s16-gui] for routing.

[s16-host]: ../../crates/cec-wallet/examples/send_financial.rs
[s16-retained]: ../../crates/cec-wallet/examples/support/home_assets.py
[s16-managed]: ../../scripts/wallet-w21-w27-s16-managed.py
[s16-protection]: ../../crates/cec-wallet/examples/support/integrated_protection.py
[s16-result]: https://github.com/echo28303/cec-support/blob/codex/w21-w27-foundation/reports/CEC-W21-W27-03/S16/SUMMARY.md
[s16-navigation]: https://github.com/echo28303/cec-wallet-design/blob/7c30ec5a7016a24235b0728794cb41f5425205cd/docs/decisions/W27-NAVIGATION.md#w2704--confirmed-a-contextual-sendreceive-drafts-and-separate-review
[s16-gui]: GUI-HANDOFF.md#w21w2703-s16-tauri-host-boundary
