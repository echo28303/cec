# W03 GUI backend handoff

S10 adds the Linux complete-set and destination-hardware previews described in
[Catalog continuity](CATALOG-CONTINUITY.md#s10-complete-linux-hardware-recovery-set).
The native host must register lifecycle before prompts. The selected Linux
adapter authenticates logind and XFCE screensaver signals and revokes openings,
Catalog and recovered-owner authority before cleanup. A source-denied child
receives only a bounded, inherited anonymous revocation pipe from the pinned
native host; lost relay/EOF revokes too. Resume/unlock never reauthenticates,
minimize/app switch do not lock, and default timers remain off. App/last-window
close still uses the trusted native lifecycle callback.

Actual OS-event delivery and physical factor outcomes are reported separately
from policy tests. Windows/macOS implementation and qualification are deferred
by owner direction; no new graphical wallet or cross-desktop support is claimed.

The [S09 Catalog and original-master boundary](CATALOG-CONTINUITY.md) extends
the Linux native backend with authenticated Catalog coordination and protected
adoption. Historical low-level checkpoint/import and W03 selection APIs below
retain their stated limits. Package validation, current metadata, financial
recovery and explicit recovered Start remain separate gates.

S09 development integration, reviewed 2026-11-08 against source
`d188c9760db4cc6b5842d8acea22d00963b9e940` and support
`0e7a43070b7642e08412ec2ea4ce107de3f30b92`. This is a caller contract for the
existing backend, not a GUI implementation, permanent enrollment freeze or
consumer-wallet qualification. The [authority inventory](README.md#current-authority-inventory)
and linked format contracts remain authoritative for their detailed encodings.

The trusted coordinator selects one account. The existing owner actor retains
financial mutation, reservations, proofs, durable intent/outbox and recovery
guards. A UI mode (Simple/Advanced/Expert), catalog row, imported package, displayed
balance or cached response confers no authority. W03 supplies no second financial
engine, generic wallet facade, Tauri command or HTTP/JSON bridge for its libraries.

W04/W05 S01A/S01B adds trusted Rust [local custody](LOCAL-CUSTODY.md): real
password OR slots, explicit unprotected mode, exact transitions, selected
financial initialization, original recovery, service protection and protected
owner/storage consumers. `initialize` remains pre-recovery;
`enroll → protect → save_recovery` reaches checked material before `start`.
`SelectedOwner` contains only selected account authority. Actual same-account
restore and password reopening retain original signed authority and guards.
S02 now supplies the native unlock/action boundary described in
[LOCAL-CUSTODY](LOCAL-CUSTODY.md#s02-native-interaction-and-exact-actions); no visual
GUI or ordinary secret getter is added. Runtime and recovery evidence remain scoped to the selected
local fixture in the S01B support summary.

## Callable surfaces and build boundaries

The names below are actual Rust methods/types, not proposed transport endpoints.
Unless noted, wallet methods return `cec_wallet::Result<T>` (`WalletError`).
Client methods use `runtime_client::Result<T>` (`ClientError`); catalog methods
use `cec_wallet_catalog::Result<T>` (`cec_wallet_catalog::Error`). Consumer viewing
and observation retain their module-specific errors.

| Surface | Availability and entrypoints | Required selection and result |
| --- | --- | --- |
| Derivation | Standalone `cec-wallet-keys`; [library](../../crates/cec-wallet-keys/src/lib.rs), [contract](DERIVATION.md). `RootSecret::derive_nam_account_seed(DerivationPath) -> NamAccountSeed`; leaf `borrow_for_nam() -> &[u8; 32]`. | Trusted high-entropy `[u8; 32]` root; `DevV1`, namespace `[u8; 32]`, account `u32`, `FinancialSeed`. No RNG, storage, CLI or network namespace assignment in this crate. |
| Private catalog | Linux local filesystem; standalone `cec-wallet-catalog`. [Catalog](../../crates/cec-wallet-catalog/src/store.rs) `create_new/open`, `execute(&Command) -> Result<Receipt>`, `identity/accounts/lookup_request/coverage`, `checkpoint`. | Independent `StorageKey`, expected `Scope`, optional independent `Expectation` floor and private path. `Command` binds scope, request ID, expected generation and [Action](../../crates/cec-wallet-catalog/src/model.rs). No financial authority or backend opening. |
| Selected setup and startup | Linux + `wallet-accounts-candidate` (includes `pndr-send-candidate`); [AllocatedAccount](../../crates/cec-wallet/src/wallet_accounts.rs), [setup contract](ACCOUNTS.md). `authenticate`, `create`, `query`, `protect`, `reconcile_dependencies`, `start`. Library only. | Live Catalog + root + exact original allocation receipt/path produce a leaf-only handle. Setup additionally needs `AccountBinding`, exact `CreateWallet`, `SetupEnvironment` and service settings. Returns `SetupStatus`, `ProtectedEnrollment`, or `OwnerRuntimeHandle`; ordinary unselected startup refuses derived/restored bindings. |
| Ordinary receiving/payment | Existing Unix IPC and [RuntimeClient](../../crates/cec-wallet/src/runtime_client.rs); contact operations require `pndr-send-candidate`. [pndr_api](../../crates/cec-wallet/src/pndr_api.rs), [owner API](../../crates/cec-wallet/PNDR-OWNER-API.md). | Already admitted selected owner, original client state/socket, checked contact history, exact context/asset/quote and separate approval. Typed `pndr_api::Response` or `RuntimeResponse`; no W03-specific send engine. |
| Fixed disclosures | `pndr-send-candidate` owner IPC/client and CLI; portable `cec-disclosure` receipt/control/snapshot/grant verification. [Contract](../disclosure/CONTRACT.md). | Exact selector, preview approval, challenge, mode, independent genesis/history and original cut. Sensitive explicit disclosure, not a reusable account credential or ordinary status. |
| Reusable account view | Owner `account_view::{preview,export}`: Linux + `wallet-accounts-candidate`. Consumer [account_view](../../crates/cec-disclosure/src/account_view.rs), `Observer`, `ObservationCache`: Linux; no W03 Cargo gate in `cec-disclosure`. | Original account/setup/service association, approved recipient/content and pinned helpers; `Preview`, protected bytes, `ValidatedAccountView`. Independent observer additionally supplies trusted provider mapping, signed histories and separate cache key. See [package](ACCOUNT-VIEW.md) and [observation](OBSERVATION.md). |
| Protected recovery | Linux + `wallet-accounts-candidate`; [wallet_recovery_package](../../crates/cec-wallet/src/wallet_recovery_package.rs) and [selected restore](../../crates/cec-wallet/src/wallet_recovery_package/restore.rs). Library only. | Root/catalog/key and original selected factors, independent expectations, approved recipient/content and pinned checker. Inactive `ValidatedRecoveryPackage`; explicit account selection/guarded restore returns `RestoredAccount`. See [package](RECOVERY-PACKAGE.md) and [restore](RESTORE.md). |
| Exposure response | Same Linux/W03 gate; [wallet_replacement](../../crates/cec-wallet/src/wallet_replacement.rs), [contract](REPLACEMENT.md). Library only. | Authenticated source, declared exposure/namespaces/obligations, protected parent or independent new root, setup and checked saved factors. Preparation/readiness, separate `ApprovedPayment`, exact retained operation, then partial `Progress`. |
| Staking / swaps | `TypedRuntimeCommand::Staking`: `pndr-local-network-candidate`; `Swap`: `pndr-send-candidate`. [DPoS](../../crates/cec-wallet/src/dpos_owner.rs), [swaps](../../crates/cec-wallet/src/swap_owner.rs). | Actual owner additionally requires DposS06Local/configured staking context or SwapsS04Local descriptor; Claim requires `native_only_test: true`. These are typed, development-scoped positions and operations, not ordinary liquid notes or general GUI activation. |

See the actual [Cargo features](../../crates/cec-wallet/Cargo.toml) and
[module gates](../../crates/cec-wallet/src/lib.rs). A local-network feature does
not admit arbitrary roots, identities or profiles. Portable bytes and vectors
do not establish Windows/macOS runtime or transport support. Native W03 helpers
such as `wallet_w03_s07_adapter.rs` are closed development fixtures, not public
GUI methods. No new launch root or runtime admission is supplied by this document.

### Catalog and account composition

`Scope { wallet_id: [u8;32], root_ref: [u8;32] }` is private metadata, not a root
fingerprint or proof of custody. `Expectation` carries scope, generation `u64`
and digest. `Action` supports `Allocate`, `Rename`, `SetArchived`,
`DeclareDependencies`, `DeclareBackend`. Archiving is reversible; no removal or
index-reuse action exists. Backend references and dependency IDs are opaque,
not filesystem paths, credentials or authority to retire old material.

`AllocatedAccount::authenticate(&Catalog, &RootSecret, Scope, &Receipt,
DerivationPath) -> Result<AllocatedAccount>` checks the original live allocation.
A serialized receipt or imported snapshot cannot substitute for that Catalog.
The handle retains only the terminal financial leaf; root custody stays with
trusted creation/recovery coordination. `AccountBinding` joins the declared
backend to `AccountContext { network, configuration, profile, genesis }` (four
32-byte IDs), independently of the derivation namespace. `create/query/protect`
retain the exact setup request and context; `start(..., OwnerRuntimeConfig)`
passes the selected account to the sole actor. No sibling/root authority enters
ordinary actor configuration or IPC. Acquisition order is Catalog → setup →
financial writer.

`Coverage.metadata` is `MetadataFreshness::{NeverCaptured,
CatalogMetadataChecked, MetadataOlder}`. `Coverage.known` is
`KnownCoverage::{NeverCaptured, CompleteForKnownDeclarations,
MissingKnownAccountsOrDependencies { accounts, dependencies }}`. These are Rust
enums, not a newly defined GUI wire schema. `Enrollment::Unenrolled`,
`MaterialStatus::Pending`, `IndependentMaterialStatus::Unknown` and
`FullRecoveryStatus::FullRecoveryExportNotImplemented` describe S02's metadata
checkpoint subsystem. They do not say S03 setup or S06 recovery is absent.
Labels can stale metadata without losing known path coverage; new accounts or
changed factor declarations can invalidate coverage. `ImportedSnapshot` has
read-only enumeration and original allocation lookup, no writable promotion;
`LaterAccounts::Unknown` and `later_account_count() == None` remain explicit.

`SetupState` has `AwaitingServiceProtection`, `SaveRecoveryKit`, `CheckSavedKit`,
`ReadyToReceive`, `ServiceUnavailable`, `MissingRecoveryFactor`,
`RecoveryNeedsAttention`; it is not serialized by a GUI binding. A retained
ReadyToReceive stage is not a fresh availability challenge.
`SetupStatus.service_protection_verified` covers only challenges completed by
that protection call. Missing independent factors remain necessary even when
the financial leaf is available.

## Existing transport, exact payment and status

[runtime_ipc](../../crates/cec-wallet/src/runtime_ipc.rs) defines
`RuntimeRequest { schema, command }`, schema `cec-wallet-runtime-ipc-v1`.
`TypedRuntimeCommand` uses the `command` discriminator and snake_case variants.
It includes `status`, `sync`, `received_spendability`, `pause`, `resume`, `stop`,
`command_status`, plus gated contact payment, staking, swap and explicit
disclosure/control/snapshot operations. The Unix socket's private-path/peer checks
remain required; possession of JSON alone does not admit an owner.

The [CLI parser](../../crates/cec-wallet/src/cli.rs) implements this grammar
(capitalized words are caller-selected paths, not literal arguments):

```text
cec-wallet runtime-command --socket ABS --state PRIVATE_DIR --request PRIVATE_JSON --out NEW_PRIVATE_JSON
cec-wallet runtime-command --socket ABS --state PRIVATE_DIR --query-retained PRIVATE_JSON --out NEW_PRIVATE_JSON
```

`--request` and `--query-retained` are mutually exclusive. The result is written
to a private `OperatorResult` file; stdout says `PRIVATE_RUNTIME_RESPONSE_WRITTEN`.
Exit 1 means Refused, 2 Unknown, other statuses 0. Exit zero does not establish
financial completion. This command does not start a daemon. There is no catalog,
W03 setup, package recovery or replacement CLI in this parser. The implemented
`disclosure-preview/export`, `control-preview/generate`,
`snapshot-preview/generate/generate-encrypted` families have their own exact
parser flags; use their maintained [contract](../disclosure/CONTRACT.md).
Local `dpos-*-journey`/`dpos-owner` commands are development fixtures.

`RuntimeClient::open(socket: &Path, state: &Path) -> Result<Self>` opens retained
client data for an already admitted daemon. `contact_payment(Command)` handles
contact inspection/verification, quotes/estimates, activity and request inspection.
It refuses financial Confirm/Supply/Contribute/Reserve/Continue/CreateRequest and
Discover; use the retained-command methods or `discover_contact_payments(32)`.
For a managed S02 session, VerifyContact and Discover also require the retained
exact-command approval path; the read convenience methods do not supply consent.
The Discover DTO validates 1–32, but the current owner handler executes exactly
`MAX_ACTIVITY == 32`; it is not arbitrary-page discovery. Receiving bundles
come from protected setup; `VerifyContact` is an explicit trust event, not
proof of funds or authorization to pay a received request.

For an ordinary payment:

1. Inspect the checked contact and get a quote. The quote binds ordered exact
   legs, source/destination bundle and policy generations, network/config/profile/
   genesis, memo, optional request, fee, expiry and service allowance. An estimate
   is advice; W03 chooses neither fees nor display denominations.
2. Separately approve that exact quote. Call
   `retain_contact_confirmation(command_id: String, quote: pndr_api::Quote)
   -> Result<RetainedCommand>` before dispatch. The local ID and request hash
   bind the saved approval; changed bytes under the same ID refuse.
3. `deliver_or_query_contact_payment(&RetainedCommand) -> Result<RuntimeResponse>`
   dispatches once or queries the original attempted command. `deliver_once`
   durably records an attempted/unknown receipt before IPC. Missing replies do
   not prove absence or authorize another proof/payment.
4. `query_original(&RetainedCommand)` reconciles the exact retained request.
   `continue_original_contact_payment(&RetainedCommand)` validates that original
   approval/attempt and asks the actor to continue the accepted operation with
   live authority checks. Preserve candidate/proof bytes, reservations and
   obligations throughout UNKNOWN/OutcomeUncertain.

Swap uses `retain_swap`, `deliver_or_query_swap`, `continue_original_swap`.
Its original lookup currently routes through CommandStatus/contact Query and
may return `contact_payment: Operation`, not `swap`. Staking original lookup
uses its typed preparation/confirmation lookup or Status; its dedicated
confirmation continuation does not repeat Prepare/Prove/Submit. Retained
submission corrections are separately selected capabilities, not general retries.

There is no ordinary-payment cancel/refund command. Before dispatch a UI may
decline approval; afterward dismissing a screen changes no durable authority.
`pause/resume/stop/sync` client methods return retained commands requiring
delivery. Pause/Stop preserve monetary locks and durable deferrals. A stopped
acknowledgment and the owner handle's stop/join cleanup result are distinct.
Control/Snapshot job cancellation concerns those explicit proof/export jobs,
not an uncertain payment.

### Exact values and response meanings

In [pndr_api](../../crates/cec-wallet/src/pndr_api.rs), `PaymentLeg.amount` and
fee are Rust `u64`, supply amounts are `u128`; their JSON is canonical unsigned
decimal **strings**. Optional fee is string-or-null. JSON numbers, leading zeros,
signs, exponents and overflow refuse. Thus a note amount appears as `"37"` and
a fee as `"1"`; an unavailable incoming fee is `null`, never invented zero.
Asset and context IDs retain their exact validated hex/byte representation.
This contract does not apply to every count or height. Staking/swap DTOs still
use numeric integer JSON; a future JavaScript boundary needs lossless parsing
and exact integer projection before exposing them. No such adapter exists here.

| Type / wire spelling | Meaning the caller must preserve |
| --- | --- |
| `ResponseStatus`: `accepted`, `observed`, `deferred`, `unknown`, `refused`, `stopped` | Queue admission, observation, deferred work, uncertain reply, refusal and stop acknowledgment are different outcomes. Accepted is not financial completion. |
| `StatusPayload` | `generation: u64`, `verified_height: u64`, `private_scan_height: u64`, `pending_commands: u32`, `paused: bool`, `sync_phase`, `seed_only_guard: bool`, `contradiction_guard: bool`, and optional `requested_target_height` / `untrusted_target_height` (`u64`). The latter is an unsigned hint, not evidence. |
| `SyncPhase`: `cached`, `catching_up`, `verified_target`, `guarded` | VerifiedTarget means the captured requested target was verified/scanned, not the latest network tip. This PNDR owner currently emits Cached or Guarded from Status; enum membership does not imply every phase is emitted by every handler. |
| `FinancialState` | `intent_retained`, `preparing`, `outcome_uncertain`, `verified_final`, `retired_uncollected`, `owned_awaiting_eligibility`, `available`, `owned_reserved`, `received_spent`. Preserve actual state and cut; a timeout is not failure/refund and a received note is not automatically eligible. |
| Delivery / protection | `DeliveryState`: `not_dispatched`, `protected`, `retrieved`, `unknown`. `ProtectionState`: `not_established`, `protected`, `needs_attention`. `InitialProtection`: `not_established`, `established`. Current protection can degrade without undoing authenticated finality. |
| `Freshness`: `current`, `cached`, `guarded` | Outgoing observations can be cached; retained/lost-read responses remain data. New financial work reacquires authority. `sent` requires verified finality plus initial protection, but does not prove the recipient opened the output. |
| `ReceivedSpendabilityPayload` | Separate account-bound observation: `spendable()` requires authenticated inclusion, nonzero owned outputs and all owned outputs witness-verified at coherent scan/verified heights. It grants no future reservation or spend authority. |

Payment `Command` uses `operation`, `Response` uses `result`, and `RequestState`
uses `state`, with snake_case variants. Pending/dismissed/approved/paid request
states remain distinct; signed requests authenticate the issuer, not the eventual
payment sender (`SenderIdentity::Unverified`). Preserve unknown and unavailable
values instead of displaying empty/zero/failed.

## Viewing, recovery and replacement composition

Fixed CEC-VIEW grants bind selected records, original mode/challenge/cut and
independent audit key. Receipt verification needs genuine signed history,
including successor R=F+1. A control-only proof leaves spent status NotChecked.
Keep fixed grants separate from reusable delivery-key access and later observation.

Owner `account_view::preview(...) -> Result<cec_disclosure::account_view::Preview>`
requires the authenticated allocated account, live Catalog, binding, original
setup/environment/service settings, history trust, recipient and pinned helpers.
`export` takes the same selection plus approved Preview and absent private
destination, reauthenticates it and writes only protected bytes.
Consumer `account_view::import(ciphertext: &[u8], identity: &Identity,
expected: &ImportExpectations, helpers: &PinnedHelpers)
-> Result<ValidatedAccountView, account_view::Error>` requires independently
expected owner, native context and content digest. Encryption alone authenticates
no owner. Explicit replacement checks the prior digest; it never unions authority.

The package contains the two original delivery seeds and exact signed object
READ/catalog DISCOVER scopes. Delivery-key possession is key-wide decryption,
including future reuse; a copied key/plaintext cannot be remotely revoked.
No financial leaf, contact issuer, writer/recovery/ESCAPE credential or validator
secret is included. `read_scopes()` intentionally exposes viewer bearer material
to the authorized reader; it is not a public status projection.

`Observer::create/reopen/request/accept_poll/observe/replace` uses an independent
`CacheKey`, `ObservationCache`, pinned reader/helpers, expected package and
`Histories` (`BTreeMap<u64, VerifiedReplay>`). It opens no owner wallet. Its
[CLI](../../crates/cec-disclosure/src/bin/cec-account-observer.rs) accepts
`cec-account-observer create|poll|reopen|observe|replace PRIVATE_CONFIG` (one
operation and one path). Configuration supplies pins, independent trust, private
paths, finite deadline and bounded read limits; it is not a public GUI DTO.
The separate [cec-disclosure verifier](../../crates/cec-disclosure/src/bin/cec-disclosure.rs)
handles fixed disclosure verification, not owner activation.

Observer reports expose receipt/proof/later cuts separately, decimal-string note
amounts and explicit gaps. `ObjectStatus` is OutsideCurrentFrameSize,
GetUnavailable, MalformedFrame, OpeningUnresolved, ReceiptPending or VerifiedReceipt.
Reader `Outcome` is Complete, Unavailable, Refused, Incomplete, KnownRollback,
KnownFork or Limit. `SpentStatus::{NotChecked, Unspent { cut_height },
Spent { cut_height, height, transaction_index, transaction }}` projects to
`UNKNOWN`, `UNSPENT_AT_CUT`, `SPENT_AT_CUT`; absent proof is UNKNOWN. Report
`status: VERIFIED` does not remove incomplete scopes or mean an available balance.
Ordinary Transfer evidence is not genesis, issuance, staking or swap-origin
completeness. Neither a missing stopped-store row nor a quiet catalog proves
complete unspent history. Stake/escrow entitlements remain typed positions.

Recovery `CaptureGuard::acquire` holds the current Catalog/selected source guards.
`capture` takes zeroizing root/key/checkpoint buffers, `IntendedCapture`, recipient,
guard and checker, returning `RecoveryCapture` with `RecoveryPreview`.
`export_saved` requires exact preview approval, recipient/opening identity,
independent expectations/checker/destination and guard; `check_saved` authenticates
the actual saved file and rechecks current source before returning
`CheckedSavedRecovery`. Factor coverage is not future provider availability.
Limits are 16 selected account factors, 63 MiB plaintext and 64 MiB ciphertext;
these do not reduce the catalog's separate allocation capacity.

`import_file` returns an inactive `ValidatedRecoveryPackage`. Its summary and
`coverage_against` distinguish metadata equality and uncovered current paths;
later account count remains unknown. Selecting factors does not attenuate the
contained root's authority. `select_account(path, &AccountExpectation)` requires
the exact captured allocation/account/owner/context/trust/digests. Then
`SelectedRecoveryAccount::{restore,resume}` consumes an independently selected
`TrustedRestoreExecution`, including original pins, paths and absolute deadline,
through the existing engine: retained guard, original obligations, authenticated
history/archive, successor FENCE and disk reopen. W03 S07 routes remain finite
development paths, not arbitrary destination support.

`materialize_originals` only stages the selected original factors for trusted
coordination. `adopt(&RestoredAccount)` reuses the exact same account/material
and prior destination/report without another FENCE or freshness claim.
`bind_existing` authenticates originals and completes ordinary start/stop after
process restart. `RestoredAccount::start(config, deadline)` always performs fresh
identity/current-authority checks. None recovers a writable shared Catalog,
discovers later accounts, restores the whole wallet or restarts validator signing.
Archives, original providers/horizons, authenticated history and compatible
software remain dependencies. Audit/viewer keys and private signing history are
separate obligations. The standalone kit still has an unencrypted software
credential; S06's approved outer package protects the entire selected aggregate.

Replacement `Assessment::declare` takes authenticated `SourceAccount`,
`Exposure::{ViewingMaterial, FinancialLeaf, FinancialRoot, UnknownWider}`,
assessor, protected-parent declaration, namespaces and obligations. Viewing
exposure needs a distinct receiving account; leaf exposure can use a new account
under a separately protected parent; root/unknown wider exposure needs independent
root authority. `prepare_same_root` requires a live Catalog and protected parent.
`prepare_independent` generates fresh OS entropy and calls a trusted durable
custody callback; those secret bytes must never cross a GUI/log/status boundary.
`PreparedReplacement::authenticate_existing` verifies retained preparation
provenance rather than relabeling old authority.

`create/query/protect/ready` compose original setup plus `CheckedSavedRecovery`.
`ReadyReplacement::verify_contact` and source verification bind exact current
contacts; `VerifiedDestination::approve` compares the entire independently
approved quote. `ApprovedPayment::retain/load` preserves original association;
`RetainedReplacementPayment` uses the ordinary client for dispatch/query/continue.
`verify_received_scope` joins original workflow/outbox/proof and selected receipt
eligibility, producing `VerifiedReceiptScope` with exact `u128` asset totals,
`u64` fee/inclusion height and authenticated cut.

`Progress` preserves separate financial/delivery/protection/freshness fields,
declared inventory provenance, namespaces and unresolved obligations. `Readiness`
has AssessmentRequired, PreparingReplacement, ReadyForExactApproval,
OriginalPendingOrUncertain, ReceiptVerificationPending, SelectedOrdinaryScopeVerified.
Even the last state is PARTIAL: `whole_wallet_complete()` and
`whole_root_complete()` both return false. Initial protection stays in the
underlying ActivityItem; do not infer it from current protection alone.
Caller-declared inventory is not an authenticated complete balance. Old receiving
destinations, copied viewing material, other assets/accounts, bonds, reservations,
recovery factors and unassessed responsibilities survive one selected payment.

## Ordinary projections, trust and actionable failures

S09 traced the ordinary status, received-spendability, contact/payment/activity,
staking and swap producers and their IPC/client validation. No traced ordinary
producer copies financial root/leaf, storage/recovery key, bearer credential,
privileged secret path or proof witness into its projection. This is a bounded
source review, not a universal claim about every internal Rust value.

`RuntimeResponse` and payment DTOs serialize explicit data and have no Debug
derive. Payment replies receive `Response::valid_for` checks against the exact
command. Nested `staking`/`swap` are `Option<serde_json::Value>`: generic IPC
validates placement/object shape, not every nested field. Producers enforce their
descriptor/owner/approval checks; dedicated lookup/continuation helpers validate
their exact schemas/identities. DPoS `plans[].submission_reply` includes retained
native transport data and is informational, not inclusion, refusal or release
authority. A later GUI should project reviewed fields, not blindly forward this
raw nested payload or treat JSON shape as authenticated financial evidence.

The same response union also carries deliberately approved sensitive disclosure,
control and snapshot exports, restricted to their exact commands. They are not
ordinary/public status data and cannot enter generic financial retention.
Viewer `read_scopes`, protected export buffers and recovery custody callbacks
likewise belong only to separately authorized sensitive operations.

`RootSecret`, `NamAccountSeed`, `AllocatedAccount`, `ValidatedAccountView`, recovery
capture/package/selected handles and `StorageKey` have no ordinary secret
serialization/Debug interface. Preview/summary identifiers, asset amounts and
contact metadata remain privacy-sensitive even without secret authority.
Catalog metadata Serde is private internal data. `SetupStatus.directory`,
`OwnerRestoreReport` paths and trusted worker/configuration paths are necessary
in-process composition data, not automatic GUI responses; do not serialize them
wholesale or remove them from the trusted engine.

| Caller problem | Existing classes and required response |
| --- | --- |
| Malformed/unsupported/bounded input | Catalog `Invalid/Unsupported/Limit`, wallet `Request/Artifact/Limit`, view `Length/Encoding`, runtime `INVALID_FRAME/RESPONSE_BOUND`. Correct the selected input; never reinterpret formats or silently truncate. |
| Wrong scope, authority or protected path | Catalog `Authentication/Permissions`, wallet `Network/Permissions`, client `Context/PrivatePath/PrivateFile`, view `Expectation/NativeValidation`, IPC `UNAUTHORIZED_PEER/WRONG_LANE`. Reestablish independent intended context; do not accept package-supplied trust. |
| Unavailable, stale or conflicting evidence | Catalog `Stale/Conflict`, view `StalePreview/PriorIdentity/Helper`, observer `History/Conflict/Unavailable`, wallet `NotSynchronized/History`, IPC `HISTORY_NOT_READY`, reader outcomes above. Preserve previous facts and explicit gaps; no zero balance or new authority. |
| Guarded or incomplete recovery | Wallet `RecoveryGuarded/JournalRollback`, setup states above, IPC `AUTHORITY_GUARDED`. Recover required original factors/history through the selected engine; preserve guard and locks. |
| Durable-state contention or uncertainty | Catalog `Busy/Lock/Uncertain/Poisoned`, cache `Busy/Conflict/Uncertain/Invalidated`, wallet `Busy/PersistenceUncertain`, client `Busy/AlreadyAttempted/UnknownQueryOriginal`. After uncertain publication, reopen and reconcile exact originals; never delete/reset/reallocate. |
| Operation refusal/defer | IPC `INSUFFICIENT_VALUE/CONSOLIDATION_REQUIRED/CAPACITY_DEFERRED/TRANSPORT_BUSY/ACTOR_UNAVAILABLE`, client `Deferred/RuntimeRefused`, wallet `TerminalOperation/UnknownOperation`. Inspect the exact response and durable operation; refusal of this call does not erase a prior uncertain attempt. |

These are mappings of real variants, not a new catch-all error enum. Wallet
`RecoveryGuarded` intentionally aggregates several lower-level refusal causes;
the caller must not invent a more specific diagnosis. Runtime `ResponseCode`
serializes SCREAMING_SNAKE_CASE; other libraries retain their own content-free
error display codes. Preserve both operation identity and actual status/code.

## Decision and readiness map

Historical evidence below is reused at its original source/cut, not rerun or
relabelled as execution of S09 bytes. The pinned
[W03 reports](https://github.com/echo28303/cec-support/tree/0e7a43070b7642e08412ec2ea4ce107de3f30b92/reports/CEC-W03)
contain per-slice scope and failures/continuations.

| Approved decision | Implemented / demonstrated | Remaining limit |
| --- | --- | --- |
| W03.01 A — protected root, hardened branches | `cec-wallet-keys`, Catalog and selected account adapter; S01 independent vectors/API checks and S03 derived native owner/sole actor. | Development-v1, trusted root custody. Consumer unlock/protection and external cryptographic review are pending; no permanent namespace or enrollment authorization. |
| W03.02 A — hybrid purpose/lifecycle keys | Financial derivation plus existing independent delivery/contact/provider/recovery/audit/validator authorities; S03 setup and S06/S07 factor preservation. | Root alone cannot restore independent factors or private signing history. No multi-device spending or validator recovery authorization. |
| W03.03 A — versioned derivation/discovery before enrollment | Fixed DevV1 bytes/vectors, durable exact allocation and read-only checkpoints; S02 persistence/retry/coverage checks. | Unsupported versions refuse; no migration/reset. Permanent network IDs, reviewed cryptography and enrollment freeze remain pending. Old captures do not discover later accounts. |
| W03.04 **B** — fixed grants plus reusable account view | CEC-VIEW fixed grants; S04 protected original scopes and independent import; S05 genuine independent observer/original-proof/later-spent evidence. | Selected ordinary Transfer coverage, key-wide decryption and explicit cuts. No all-origin completeness, universal revocation or general available-balance API. |
| W03.05 A — guided scoped replacement | S08 assessment/preparation, checked destination recovery, separate exact approval and selected receipt verification; 43 focused checks and one native independent-root P/Q case. | Wallet/root response **PARTIAL**; no automatic sweep/archive, recovery of ownership, or universal old-key revocation. |
| W03.06 A — protected portable recovery, no raw-secret UI | S06 saved-file authentication/source-denied inactive import; S07 original-device-denied selected restores, ordinary reopens and exact lost-reply continuation. | Supported local development routes only; external archive/services/history remain required. No writable catalog recovery, whole-wallet completeness, raw-root/spending export UI or consumer hardware policy. |

S01–S08 are implemented staged foundations, not a consumer-ready wallet. DevV1
source and vectors remain stable; freeze decisions must preserve the exact
committed byte contract or introduce a reviewed new version. W04/W05 S01A/S01B
local password, selected owner and original recovery custody are implemented.
S02 native unlock/action grants and the S03 Linux USB HID factor adapter are
implemented. Physical support is qualified only for the recorded owner-selected Linux USB
HID/libfido2 route and its Client PIN/UP/UV policy; platform
passkeys, recovery/discovery UX and GUI design remain pending. Cross-platform transport, public activation, permanent enrollment
and real-fund use are not qualified/authorized by S09.

At the selected support baseline:

- [S08](https://github.com/echo28303/cec-support/blob/88d98d0f580932c12158207d054c5da84bfe6e87/reports/CEC-W03/S08/SUMMARY.md)
  used source `ddd9d1f37db27fcf8894f24447a4710703f1a327`: 37 CEC + 37 NAM01,
  fee 1; original reply loss reconciled without another proof. Inclusion H28,
  financial F30/signed R31; P 962 CEC/663 NAM01/900 NAM02, Q 67 CEC/37 NAM01.
  Recipient and change outputs were eligible. Original bonds, old destinations,
  other assets/factors and unknown obligations remain; wallet/root stays PARTIAL.
- [VIEW S08](https://github.com/echo28303/cec-support/blob/0e7a43070b7642e08412ec2ea4ce107de3f30b92/reports/CEC-VIEW/S08/SUMMARY.md)
  fixed-disclosure acceptance remains at its original cuts. Its old wider DPoS
  IN_PROGRESS statement is historical, superseded for current status by S06.
- [DPoS S06](https://github.com/echo28303/cec-support/blob/0e7a43070b7642e08412ec2ea4ce107de3f30b92/reports/CEC-DPoS/S06/SUMMARY.md)
  is PASS at isolated DEVELOPMENT scope: lifecycle, original-kit recovery,
  exact payout spend, stopped replay/accounting at F3753/signed 3754. This grants
  no public validator activation or all-origin viewing.
- [Swaps S04](https://github.com/echo28303/cec-support/blob/0e7a43070b7642e08412ec2ea4ce107de3f30b92/reports/CEC-SWAPS/S04/SUMMARY.md)
  is IN_PROGRESS: R13 Claim, original payout spend and same-FENCE restore
  completed; mature Refund, its original payout spend and final eight-effect
  replay are missing at this checkpoint. No statement here predicts an active
  sibling run or completes that campaign.

S09 reconciles the already-merged exact swap restore routes and shared signed
discovery/successor-FENCE checks without widening W03 admission. Provider source
retains request-local authenticated read/audit reuse, bounded parallel audits,
64-object/64 MiB aggregate GET (8 MiB each; 67,132,496 framed bytes), and separate
bounded publication-certificate batches. Fresh audits, authorization, receipts,
WAL, two-copy protection and uncertainty remain required. Any later execution
must select matching immutable provider/source-including worker provenance;
current source alone does not update a frozen executable. S09 documentation
verification starts no services, renews no historical deadline and makes no
new throughput, payment or recovery claim.

S01B recovery retains the existing archive boundary: owner-local Pause policy,
client receipts, optional annotations and observation caches are not added to the
financial recovery archive. Source Pause survives normal password reopen; a
reconstructed owner with no policy sidecar starts with the existing unpaused
default. S02 requires fresh recovered-owner authentication and an exact explicit native
Start displaying that actual policy, with ordinary Pause available first. Original
commands, UNKNOWN and current floors remain unchanged.


## Native factor handoff through S03

Use `native_session::NativeWallet` as the application owner. Call `begin_open`
before presenting a factor prompt and register its OpeningLifecycle immediately.
The consuming NativeOpening methods perform authentication and atomic publication;
raw synchronous factories are crate-private. Raw SelectedOwner
construction and consumers are crate-private. The host selects the actual
account/context, starts the owner explicitly, and receives only opaque native
session/preview/action/consumer handles plus reviewed private projections.
Ordinary payments approve the full current command once under a live session;
sensitive outputs use their native destination-bound preview and fresh CURRENT
factor. `WireAuthorization` is opaque, has no public Serde implementation and
cannot authorize a changed action or destination. Do not bridge a raw RuntimeResponse
union wholesale to a renderer; fixed outputs stay in their native consumers.

Native factor adapters must complete the same original challenge/session/config
binding after actual enrolled-method verification. Cancellation, unavailable
hardware and failed authentication must leave another valid session intact.
The gate rechecks CURRENT and interactive generation after asynchronous work;
late success cannot undo Lock. Do not create a recently-authenticated timer,
replace exact approval with factor success, expose prospective factor bytes, or
use a renderer boolean to call the authenticated native path. The S03 hardware path performs real enrollment/verification; unsupported
profiles and portable recovery scope refuse before credential creation.

Bind native lifecycle notifications to `NativeLifecycle::notify` immediately,
including while a factor prompt is open; service `finish_pending_cleanup` and
respect cleanup status. Multiple wallet windows are counted natively. Default
session timers remain absent. The current tests exercise the adapter and native
Linux processes; actual OS event/clipboard subscriptions require their own
observed evidence. A trusted secret sink must be finite, nonblocking, avoid gate
reentry, close reveal on revoke and conditionally clean only its own clipboard
content. Native output/Observer/annotation close methods free ephemeral handles
without deleting retained private evidence.

Normal reopen uses original client records and query-first continuation. It
never treats missing replies, locked windows or failed prompts as cancellation,
refund or authority for replacement IDs. Recovery remains existing-vault dependent;
only fresh authenticated recovered selection plus actual-policy preview and
explicit Start admits new interaction. Pause is a separate operational choice.


### S04 adapter seam and S03 limits

The native security-key provider is
[`native_hardware`](../../crates/cec-wallet/src/native_hardware.rs); the session
adapter owns enrollment and assertion lifetimes. Use backend-owned hardware
opening/action methods, not a renderer-supplied credential result. Register the
original opening lifecycle before the native prompt; later operations use the
existing wallet lifecycle/session/action. Each sensitive action obtains a new
ceremony and actual CURRENT authentication. Generic password entrypoints cannot
be used to replay a hardware-opening result as later fresh authentication.

Hardware method descriptions name local-vault scope. The fixed native development
RP is `cec-wallet-local.dev.invalid`, with dedicated non-discoverable ES256,
ordinary hmac-secret, USB HID, touch and existing Client PIN verification. The PIN
belongs only in the trusted hidden native terminal prompt. Errors distinguish
absence, unsupported capability, PIN prerequisite/rejection/block, cancellation,
deadline, I/O, wrong credential/context and uncertain enrollment (with redacted
stage/cause and optional scalar provider status), and distinguish local PIN
input refusal from authenticator PIN status, without exposing
PINs, credential IDs, provider outputs or keys. Never automatically retry PINs or
an uncertain registration. A pending candidate resumes only its original saved
descriptor, mutation and generation, with fresh CURRENT and candidate verification.

See [local custody](LOCAL-CUSTODY.md#s03-native-local-security-key) for wrapping,
readback and cancellation ownership, and the support S03 report for the observed
device/library/firmware and actual physical evidence. Local removal affects the
selected slot only. It does not delete device credentials or revoke copied vaults.
This seam does not qualify browser origins, synced/platform passkeys, portable
recovery, NFC, hardware transaction signing or another desktop. S04 must define
its own real provider and origin binding while preserving these native gates.


S03 physical qualification passed on the owner-selected USB key identified in
[local custody](LOCAL-CUSTODY.md#s03-native-local-security-key), including actual
financial custody through `initialize_hardware`, independent-process key-only
reopening and exact saved-candidate continuation. The initial failed key attempt
and all interrupted results remain retained; they are not relabeled as successes.
The coordinator exposes local method scope and typed errors, keeps transient
factor material inside one owned operation, and requires a new ceremony for
later sensitive actions. Native host event subscriptions, NFC, other desktops,
synced/platform passkeys and portable recovery are not qualified by this result.

### S04 trusted development passkey adapter

The dedicated [passkey provider](../../crates/cec-wallet/src/native_passkey.rs)
and [packaged broker](../../crates/cec-wallet/passkey-broker/) extend the same
native opening/action boundary. This is a trusted Chrome/GPM ceremony component,
separate from ordinary wallet rendering. Its transient PRF output is encrypted
directly to Rust; ordinary application DTOs cannot construct passkey material or
receive the launch capability. Use native passkey opening and exact-action APIs,
with the original lifecycle registered before prompts. Each later sensitive
action freshly authenticates actual CURRENT. Do not expose the Rust credential
union, broker file access or general loopback HTTP access to an ordinary renderer.

[The S04 custody contract](LOCAL-CUSTODY.md#s04-development-passkey-boundary)
describes direct passkey-only creation/Protect, independent OR methods, exact
receipt/candidate continuation, cancellation cleanup and scoped removal. The RP
is disposable-development `localhost`, with one native-retained exact loopback
origin per ceremony. It is not an exclusive production RP. Owner account
readiness belongs in provider-owned UI before a finite action; a browser support
Boolean does not establish GPM readiness, PRF capability or financial custody.

Whole S04 qualification remains incomplete until the support S04 report records
real GPM saved-candidate decryption, separate-process selected financial reopening
and a fresh exact action. Component checks, virtual authenticators and retained
S03 hardware evidence cannot supply that claim. Portable package enrollment,
destination recovery and S05 remain outside this local adapter.

S04's first intended GPM registration was cancelled at initial provider PIN setup;
no usable receipt or custody selection exists, and provider creation remains
UNKNOWN. Keep that original intent and profile private. Redacted stage/cause
diagnostics added afterward cannot reconstruct its original native cause. A new
independent enrollment requires explicit authority rather than automatic retry.
Later owner-authorized GPM03 established saved-candidate decryption and genuine
selected financial reopening. Consult the support S04 report for each remaining
check and its actual scope before building on this adapter.

The subsequent USB/NFC-key browser-PRF result is retained separately and does not
qualify GPM. Its successful password removal at an expected-cancel check remains
committed; a fixture assertion cannot roll it back. The later GPM03 case used
fresh private custody after USB-key removal and owner confirmation of GPM. Its
intended provider Cancel also returned success and committed password removal.
Continue its exact selected state; do not repeat creation or that mutation.
Use the CEC page's Cancel before Continue to demonstrate broker cancellation
without racing immediate provider completion. Preserve each failed observation.

For the real provider-cancellation check, approve the initial opening, return to
the native terminal for readiness, then Continue and cancel the next Google PIN
prompt. The following fresh assertion for the same exact action must succeed
within its original deadline. Preserve typed cancellation ambiguity and record
the owner's actual UI observation separately; either closed cancellation label
is valid refusal evidence, while unexpected success must be reconciled.


S04's local Linux Chrome157/GPM route is qualified at the scope recorded in the
support S04 report: actual saved readback, separate-process genuine financial
reopening, fresh exact authority, cancellation/refusal, local removal and the
one exact interrupted AddPasskey continuation. The controlled signed-out profile
proved refusal when the enrolled GPM credential was not offered; it did not test
a provider outage. All owned processes stopped; failed/UNKNOWN history and the
private GPM profile remain retained. S05 can use this tested local method contract;
portable enrollment/destination decryption remain separate work.


### S05 portable provider composition

Portable package enrollment is an explicit separate choice. The native
coordinator may select an eligible existing credential with
`native_hardware::PackageHardwareDescriptor::reuse` or
`native_passkey::PackagePasskeyDescriptor::reuse`, supplying the frozen package ID
and package slot ID. This copies required public identity and creates fresh
package derivation inputs; it does not register another credential or transfer a
local vault slot. The wire tags `CECPHW01` and `CECPPK01` and exact input/HKDF domains
are fixed in [the custody contract](LOCAL-CUSTODY.md#s05-explicit-portable-provider-methods).
Local-only descriptors and material retain their refusal at the package boundary.

The crate-private `PackageHardwareWorker::authenticate` and
`PackagePasskeyWorker::authenticate` obtain fresh opaque material for the exact
package protection-context commitment, operation and original deadline. A trusted
browser profile additionally binds `CeremonyPurpose::PackageDerive` or
`PackageOpen`; the owned broker authenticates those explicit purposes in its
encrypted PRF return. The UI names portable package use. PIN/password entry stays
in private native/provider UI. An ordinary renderer receives no PRF, KEK, package
key, root or material-construction API. Opening prompts still require the original
OpeningLifecycle; source actions require NativeLifecycle and fresh exact CURRENT
authorization, with None/None timers and unchanged 120-second admission bounds.

A newly derived key is not saved-file checked status. Retire enrollment material,
read the actual saved package descriptors and obtain fresh material for complete
authentication and semantic validation. Keep a retained interrupted candidate's
package ID, capture, method set and destination; another ceremony needs its own
fresh exact admission when the original expires. Show bounded inventory, coverage,
dependencies and inactive result only. The S05 handle does not expose restore/start,
financial writer, FENCE, allocation or Catalog promotion.

The [S05 report](https://github.com/echo28303/cec-support/blob/main/reports/CEC-W04-W05/S05/SUMMARY.md)
records genuine password, GPM and second-YubiKey saved-file/source-denied inactive
imports of one captured aggregate. These passed independently of component tests
and JavaScript vectors. Same-host source denial does not qualify cross-desktop
recovery. GPM used its online provider; local method removal does not revoke
existing package copies.


When provider access is required by the source-denied GPM route, the native host
may use `BrowserProfile::with_package_proxy` only after binding a package purpose.
It selects a nonzero 127.0.0.1 proxy inside the private network namespace; the
owned broker remains direct on its loopback origin. The host's upstream proxy
must deny host/private services and permit only intended public HTTPS provider
access. A proxy flag alone is not a source-denial result. No proxy option broadens
local-vault ceremonies or allows arbitrary Chrome flags.

The Linux isolated importer pins Chrome's dynamically loaded NSS soft-token,
crypto and root-certificate modules, including their runtime dependencies, as
individual public files. An `ldd` scan of Chrome alone is insufficient for TLS.
Its browser HOME is private bounded tmpfs, separate from the recovery checker's
empty plaintext workspace. The owned nested display and filtered Secret Service
proxy are explicit provider surfaces; host display/process aliases and direct
host networking remain denied.
The provider proxy also permits the exact production GPM enclave hostname
`enclave.ua5v.com`, as identified by Chromium's enclave constants. Its parent,
siblings and subdomains gain no exception; public-IP checks still apply.

## S06 native selected sharing

Render the original identity, native context, factor inventory, recipient and
saved path from `SelectedSpendingAction` before the exact CURRENT export. The
receiver supplies its independently protected public recipient and native
destination binding. Keep the approval and expected authority digest on the
trusted native side. The selected spending file contains no source root or
Catalog and is never a portable full-wallet backup. Use the existing protected
account-view preview/export for viewing.

Present `ImportedSpending` and `ImportedViewing` as inactive, with original
identity and receipt. Do not offer start, writer or implicit view-to-spend
upgrade. When backing up a destination with imports, display the composed
preview and its covered and uncovered inventory before approval. Unknown later
accounts remain Unknown. See [selected sharing](SELECTED-ACCOUNT-SHARING.md)
and [recovery formats](RECOVERY-PACKAGE.md).

## S07 paired device exchange

The trusted native host owns both display and scanner inputs. The user scans
QR1 directly from the intended receiver's display and QR2 directly from the
intended source's display. Keep scanner input and exact action approval on the
trusted side of the renderer boundary. A carrier-supplied QR, a relayed image
or a renderer's match flag cannot authorize a peer. This ceremony assumes
trusted endpoints and supplies no distance-bounding guarantee.

1. On the receiver, call `create_exchange_request` in a protected session with
   CURRENT and one `ExchangeKind`. Display `PairingRequest::to_qr()`.
2. On the source, pass the scanned QR1, native-selected source and private
   output path to `preview_exchange_export`. Display `exchange_export_scope`
   with the intended peer and `exchange_export_destination`. With Password
   CURRENT, use
   `confirm_exchange_export`. Hardware and Passkey use the existing native
   exact action ceremony and pass the resulting grant to `export_exchange`.
3. Display the returned `PairingConfirmation::to_qr()` only after the saved
   output succeeds. This records local publication. Delivery is unknown.
4. On the receiver, pass scanned QR2 and the selected saved file to
   `preview_exchange_import` in the active session. Display
   `exchange_import_scope` as the source's authenticated offered scope
   pending inner validation. Use `confirm_exchange_import` with Password
   CURRENT and the installation-pinned checkers. Hardware and Passkey use
   their existing native exact action ceremony and pass the grant to
   `import_exchange`.
5. Present the returned `ExchangeResult` as local inactive acceptance. Its
   `ExchangeReceipt` binds the request, kind, carrier digest and local result.
   The private payload is inactive selected spending, inactive selected viewing
   or an opaque FullWallet import. Read it through `exchange_result_payload`
   while the session remains current. After a selected import advances CURRENT,
   reopen the receiver and reconcile the original receipt to show private details.

Use `preview_exchange_resend` / `resend_exchange` on the source and
`preview_exchange_reconcile` / `confirm_exchange_import` on the receiver for
exact admitted operations. If an admitted selected import has an uncertain
S06 vault candidate, `resume_exchange_import_vault` checks the exact saved
carrier and selects only that candidate before opening a fresh session.
A completed FullWallet can reopen from retained
custody through `preview_exchange_reopen` and fresh confirmation. Conceal
previews when the native lifecycle revokes the session.

The backend supplies bounded QR text. Camera UI, mobile or other desktop
integration, returned acknowledgements and writer handoff are outside this
surface. See the [QR and carrier format](RECOVERY-PACKAGE.md#w04w05-s07-paired-exchange-format)
and [custody rules](LOCAL-CUSTODY.md#s07-paired-exchange-custody).

## S08 shared-account readiness

A native host establishes a protected relationship for the selected Spending
import through exact enrollment approvals on both wallets. Ordinary Start on
the destination then asks the native coordinator for readiness before a quote.
The coordinator selects an exact retained operation or stages an authenticated
destination and asks the current holder's actor to quiesce. The source refuses
while monetary commands, worker results, reservations or publication remain
unresolved. The destination starts through the same financial runtime after
guarded restoration under the committed writer epoch. Payment approval still
binds the exact ordinary command and quote.

The local coordinator accepts authenticated native handles for its current
holder and destination. A transport between independent hosts must preserve
this admission boundary and deliver the exact protected operation through
restart. A provider or holder that cannot be reached leaves the account guarded.
The initial relationship remains account scoped. Lock and session revocation
conceal runtime projections and preserve any admitted durable operation.

See [selected-account sharing](SELECTED-ACCOUNT-SHARING.md#s08-shared-spending-writer).
