# Native wallet backend handoff

The [S16 Tauri host boundary](#w21w2703-s16-tauri-host-boundary) ties the
selected payment-first Linux caller to the previous native owner contracts
and [feature/decision evidence](W21-W27-03-EVIDENCE.md).

Current B04 progress, 2026-11-14 UTC: **FULL SELECTED local financial/recovery
backend PASS**, F47/authenticated H48 and actual 0062 close. This normal Rust
caller demonstrates source-denied recovery, payout, independent recipient
receive/onward and recovered spendability/disclosure. **4 backend + 4 additional
testnet outcomes remain; D04 OPEN.** It does not qualify the graphical wallet,
whole W04/W05/AT40/T02 release, public consensus or activation.

This is the maintained caller contract for the current wallet backend. An external
trusted Rust host uses `native_session::NativeWallet`, `native_catalog::NativeCatalog`
and their specific opaque sharing/recovered-master adapters. The renderer requests
choices and displays reviewed projections; the host owns independent trust,
credentials, exact approval, sessions, lifecycle, sensitive files and native handles.
The selected existing owner actor remains the sole financial engine.

W04/W05 S11 supplied the original normal-build host construction; W06–W10 S11
supplied local network selection/routing. W06–W10 S15 extends that same ordinary
[Rust example](../../crates/cec-wallet/examples/native_backend_handoff.rs) and
[host integration test](../../crates/cec-wallet/tests/native_host.rs) with the
foundation actually delivered. The example's `main` is inert: compiling it checks
types and ownership, and running it prints a description only. Its hardware,
service/FENCE, restore and financial functions are **CONSTRUCTION_ONLY** in S15.
Earlier execution remains **REUSED_RECORDED_SCOPE**, never refreshed by compilation.
The [W04/W05 S11 report](https://github.com/echo28303/cec-support/blob/codex/wallet-w04-w05/reports/CEC-W04-W05/S11/SUMMARY.md)
retains that older host result; its S08–S10 ignored journey/peer selectors remain
development fixtures, not application APIs.

The [W06–W10 decision/evidence map](W06-W10-BACKEND.md) owns the 30 decisions and
next-plan boundary. S15 hands off the foundation only: whole-wallet recovery and
all-platform closure remain **PARTIAL**, public activation **DISABLED**, and
W06–W10 S13/S14 **DEFERRED / CONDITIONAL_NOT_READY / NOT_STARTED**. There is no GUI,
HTTP/Tauri/JSON command service or new financial engine in this handoff.

S11 adds the missing normal-build composition. It does not add a graphical wallet,
HTTP/Tauri/JSON command layer or arbitrary runtime admission. The ordinary library
consumer is [native_backend_handoff.rs](../../crates/cec-wallet/examples/native_backend_handoff.rs),
with a focused password/custody check in [native_host.rs](../../crates/cec-wallet/tests/native_host.rs); S08–S10
ignored journey/peer selectors remain development fixtures, not application APIs.
See the [S11 report](https://github.com/echo28303/cec-support/blob/codex/wallet-w04-w05/reports/CEC-W04-W05/S11/SUMMARY.md)
for the actual new checks. Construction checks establish callable types, ownership
and gates only. Those newly composed hardware/provider/FENCE/financial branches
were construction-only at the S11 handoff; subsequent B04 evidence establishes
its distinct admitted local path. Historical native evidence keeps its scope.
Overall W04/W05 and all-platform integrated closure remain **PARTIAL**.

Authoritative details stay in the [authority inventory](README.md#current-authority-inventory),
[derivation](DERIVATION.md), [accounts](ACCOUNTS.md), [local custody](LOCAL-CUSTODY.md),
[Catalog continuity](CATALOG-CONTINUITY.md), [recovery package](RECOVERY-PACKAGE.md),
[selected sharing](SELECTED-ACCOUNT-SHARING.md), [restore](RESTORE.md),
[account view](ACCOUNT-VIEW.md), [observation](OBSERVATION.md),
[replacement](REPLACEMENT.md) and [current format registry](../current-data-formats.md).
Those contracts own byte encodings and recovery dependencies; this handoff does not
introduce a migration, fallback reader or replacement format.

## W21–W27.03 S00 account capability read

Use the [S00 native contract](W21-W27-03-BACKEND.md) for the protected selected
Derived account and full configured network context. The ordinary host example
executes `--s00` and publishes the allowlisted facts through the attached
session and selection gate. Monetary and operational evidence keep their
separate native owners.

## W21–W27.03 S01 logical Activity

Use the selected account's native operational owner to acquire Activity. Keep
native cursor and operation references in the trusted host. Display coverage
alongside results and keep exact original status, fees and protection evidence
available in detail. The host applies lifecycle events immediately and conceals
private copies on Lock, close or selection change. Reacquire after unlock or a
binding change. [S01 Activity caller contract](W21-W27-03-BACKEND.md#s01-logical-activity)

For an incoming payment, display each owned output's index, amount, asset and
received height from the native detail. A verified availability cut qualifies
only the outputs marked `Available`. Publish the page or detail again through
the native window for a subsequent observation. Native publication checks the
owner head, chain trust and service lifetime and can reduce an earlier
eligibility observation to `Received`. Reacquire the selected snapshot after
Sync or import. Obtain account totals separately from the ordinary balance owner.

## W21–W27.03 S02 local exports and receipts

Open the selected operational wallet with visible amounts and acquire retained
Activity while the financial owner is stopped. The trusted host keeps the
Activity window and file picker paths, and calls the native history or selected
receipt preview. Show the precise scope, coverage, disclosed fields and new
local target before requesting one fresh sensitive approval. Cancel by dropping
the action and conceal private copies on Lock or selection change. Only a
successful native save establishes a completed local output. Reconcile an
uncertain result against its original path and digest before starting another
save. History is for local bookkeeping. A plain receipt is self-reported.
A selected-output CEC-VIEW file discloses the complete opening and is verified
with independently selected signed history. [S02 caller and file contract](W21-W27-03-BACKEND.md#s02-local-history-and-selected-receipts)

An interactive file publisher can bracket the final no-clobber link with its
workspace gate. The native custody and stopped financial selection remain
checked through the link. Keep the exact original descriptor for fresh
authorized readback after an uncertain acknowledgement.

## W21–W27.03 S03 service routes

Open or reconcile the protected `NativeNetwork`, issue the fresh selected
wallet session and `AccountRoute`, and attach the session. Then call
`bind_service_routes` with the installed native catalog. The renderer may
choose a displayed candidate ID. The trusted host owns dependency pins,
enrolled keys, full chain trust, endpoints and the SOCKS path.

Display `service_route` for the requested purpose. Show the exact transport
and service identity from `review_service_route` before saving a deliberate
choice with `select_service_route`. Preserve the selected mode and show the
reason when the service is unavailable. For a checked history read, hold the
native result and render the verified cut only through
`publish_service_checkpoint`. Retire route views and pending choices on Lock,
account, network or protected revision changes. Inspect original operations
through their existing owners. [S03 API and supported operations](W21-W27-03-BACKEND.md#s03-selected-service-profiles)

The ordinary installed desktop's Connection & Protection Health workspace
provides a native workspace guard to the checkpoint read. The selected
installation derives the expected historical cut from its pinned history
manifest, helper and signed successor. On an interrupted preference write,
fresh installed unlock recovers the exact protected candidate under the
stopped-writer lease. It validates the original selector operation, selected
account and configuration, predecessor and candidate before publishing.
Catalog reachability is independent of this local reconciliation.

## W21–W27.03 S04 protection and repair

Use the protected native original route from Activity. Begin, start and
collect the same native protection query. Show its copy coverage, evidence
time, recovery and retention checks, allowed action and recent repair
outcomes. The selected account summary covers that inspected operation only.
Keep last verified time visible as history when a current check is unavailable.

Schedule the native repair only on a current Eligible result. Collect the
result through the same query. Surface verified degradation or restoration
notices once and keep ordinary timeouts quiet. Discard on Lock or context
change. Show payment confirmation, recipient availability and wallet backups
through their own owners. [S04 native caller and eligibility contract](W21-W27-03-BACKEND.md#s04-original-protection)

For the inspection-only desktop workspace, bind the managed original with
`begin_original_protection_guarded`. The host supplies a lock-free
lifecycle guard which also fences native observation work when the workspace
is retired. Start and collect the same native query. Scope its display and
Activity link to that original and leave the separately authorized
maintenance path with its existing owner.

## B06 current chain trust join

The trusted native host can provision exact independent pin expectations through
`NativeTrustInput`/`NativeWallet::provision_chain_trust`, obtain checked current
observations and renew/rebootstrap the sealed continuity handle. Production uses
SystemClock plus private monotonic elapsed time. Custody unlock/reopen, backup
assertions and renderer reports never recreate chain permission. Recovered-master
adapters share the retained-guard gate and cannot select Create. Exact consent,
account/session/CURRENT and the existing timer policy remain unchanged.

An already active managed installation may recover a concretely expired
chain observation through ordinary explicit acquisition. The installed owner
revalidates the exact admission and selected terms, checks the issuer-signed
pin envelope, and replays into the original guard with the installed
checkpoint and any renewal funding successor. It rechecks the live account,
session, workspace, route and signed service deadline before returning. A
fresh coherent native Sync and private scan govern current availability.
Ephemeral chain grants, queued work and current presentations retire across
the change. The protected draft and exact original records remain with the
same owner. The active Direct binding tracks authenticated selection and
transport preference operations. A protected draft revision leaves this
binding in place, and selecting a network or transport again changes its
owning operation identity.

The [B06 contract](../dpos-b06-operational-trust.md) records the normal-host
signed-history evidence, genuine admitted local financial caller and actual saved-kit
recovered Start. B06 passes at this local scope; whole X01 and other wallet permissions
retain their independent admission and completion requirements.

B06-F1 implementation follow-up (2026-11-13 UTC): the separately checked
`cec-network-dpos-b06-f1-local-v1` permit now selects the current-DPoS local
financial loader, original protected writer and authenticated recovered/FENCE
route. It retains the approved current economics; bare component descriptors,
trust alone and backups grant no provider or writer permission. Use the normal
`NativeWallet` preview/approval and managed client/actor path. Trust is checked
after waits before new financial effects; renewal does not revive an old approval.
`RuntimeClient::query_original` for Prove/Submit uses an exact `LookupPlan`, whose
single-original response has `freshness: retained`. It exposes the retained proof,
Submit intent and receipt/UNKNOWN without granting fresh spending authority.
A durable Submit intent forbids another Submit of that original; retain its locks
and reconcile by original ID. Recovered Start additionally requires its retained
FENCE/writer epoch, independent continuity, fresh trust and ordinary consent.
The one F1 original has completed genuine normal Prepare, proof and protection,
and actual actor dispatch/worker expiry controls. The original now has genuine local acceptance, deliberate reply loss and real
expiry observation with UNKNOWN retained. Scripted H12 inclusion/signed H13 and
source confirmation passed. Actual recovered Start under H14/F13, missing-trust and
use-time expiry refusals, refresh-revoked consent and archived original barriers also
passed. B06 is PASS; 5 backend + 4 testnet remain. D04 stays OPEN. The completion-only
join keeps the same Authority read-only before opening; a backup/completion marker
cannot create live trust. Exact reconstructed keyring and private page-root checks
remain mandatory.
For B06, archived candidate eligibility/UNKNOWN and the consumed same-original
continuation slot survive the normal financial archive. Missing restored barriers
refuse; missing local sidecars never authorize another Submit. The explicit
original-only correction requires fresh exact native consent and preserves the
original UNKNOWN. It is not a general retry API.

## Native ownership, methods and lifecycle

The separately checked [B04 local owner route](../dpos-b04-owner-recovery.md)
adds current claim-family admission and complete saved-material recovery wiring
without widening B06/S06/S09 or bare-component permissions. Its genuine funded
entry, authorized twenty-slot Move/exit lineage, inactive-pool handover, complete
source-denied saved-material recovery and exact uncertain-original reconciliation
have passed. The recovered production-SystemClock caller confirmed the mature
payout through the original provider pair and retained current-writer FENCE.
Recipient onward spending and final whole-case close remain pending. Recovered
Start checks the complete selected private closure and exact inactive original
annotations; retained uncertainty creates no new continuation or signing authority.

The table notation **L** means Linux + `wallet-accounts-candidate`, which includes
`pndr-send-candidate`; **N** additionally requires `pndr-local-network-candidate`.
See the actual [features](../../crates/cec-wallet/Cargo.toml) and
[module gates](../../crates/cec-wallet/src/lib.rs). Public Rust methods below are
native APIs, never renderer endpoints. Unless specified otherwise they return
`cec_wallet::Result<T>` / `WalletError`. Client errors are `ClientError`; Catalog,
view and observer libraries retain their own error types.
These are declaration gates. The selected S15 consumer build enables both wallet
accounts and local-network candidates; smaller test-harness feature combinations
have inherited compilation gaps and are not qualified by this handoff.

### S15 local host composition and lifetime

Use the public owners directly in the normal Linux build with
`wallet-accounts-candidate,pndr-local-network-candidate`, without
`local-fault-tests`. The representative local path is:

1. `NativeSetup::begin` retains the original `SetupIntent::create` before effects.
   `create_root` and `allocate_initial` produce actual protected custody and its
   original Catalog Allocate receipt. Root/allocation alone reports `Custody`
   with `context_pending = true`; it cannot report `Receiving`. Register the
   setup lifecycle before this work and preserve deliberate pause/original IDs.
2. Release that `ProtectedSetup` lease before `NativeOpening::open_methods`.
   Initialize/open personal records and copy records through `NativeWallet`.
   Each first-store initialization can advance authenticated CURRENT; reacquire
   handles invalidated by that transition. Record an exact-parent personal
   mutation and use `NativeSetup::postpone` for the actual S03 Postponed fact.
   Neither a note nor Postponed establishes a verified saved copy.
3. Close the method session before reacquiring custody for
   `NativeNetwork::open`. Its first-store initialization can also advance CURRENT.
   Reacquire setup through `acquire_custody` and authenticate the initial derived
   `AccountRoute` against the original receipt. Drop custody before a fresh
   method-only opening, reopen existing personal/copy records, refresh setup's
   owning copy observation, and `attach_native` the network owner. Do not hold
   nested live custody locks or blindly refresh an old capability.
4. Select an independently configured full-context local network and retain the
   account-bound draft/revision. Synthetic installed descriptors are DATA for
   this local route, not chain trust, receiving readiness or financial admission.
   Use fresh view tokens and the final publication gate. Original financial
   routes, when separately admitted, keep their account/client/state/socket
   binding regardless of visible selection; no root-only operational route is
   supplied to make an example executable.
5. On Lock, conceal host-owned private views immediately. Notify **every** held
   native wallet/opening lifecycle, including separate account sessions, and
   call each setup `lifecycle_handle().lock()`. `NativeNetwork` has no independent
   lock endpoint: its attached installation session is its lifecycle owner.
   That owner must receive the event. Old personal/copy/setup views, network
   publication tokens and new actions must refuse. Sample native CURRENT at
   acquisition/publication boundaries; pure cached display cannot watch files.
6. Keep ownership through `NativeWallet::close` / pending stop/join cleanup.
   Drop setup/network/record owners only after revocation and required cleanup.
   A fresh process authenticates the same protected files and verifies the
   original setup/root/account/allocation and saved revisions/references. It
   recreates live native sessions; it does not deserialize an old capability,
   restore approval, activate a writer or resume financial work.

The fresh S15 case establishes local encrypted-custody restart and event fanout,
not source-denied financial restoration. S04 revisions, S05/S08/S10 inactive
restore/sync and S06/S09 financial/recovered joins retain their separate recorded
evidence and limits. In the restore construction, hold the actual `StagedRestore`
until every promoted recovered owner and child is closed; returning a promoted
owner while dropping its stage invalidates the composition. The host owns native
paths, credentials and cleanup, while the renderer receives only the existing
allowlisted projections. Exact consent remains owned by the operation below.

| Public surface and implementation | Gate | Independent host input | Capability and effects | Admission, lifecycle and continuation |
| --- | --- | --- | --- | --- |
| `NativeWallet::begin_open`; `NativeOpening::{open,open_methods,open_recovery,open_recovered}` in [native_session_open](../../crates/cec-wallet/src/native_session_open.rs) | L | Exact private directory/vault identity; selected account, setup request/environment where required; current password or explicit unprotected credential | Opening, then opaque wallet/session. Method-only and inactive recovery openings have narrower scope than selected financial custody. | Register `OpeningLifecycle` before prompting. Consuming opening authenticates and publishes atomically against revocation. No raw selected-owner construction. |
| `NativeOpening::{create_hardware,initialize_hardware,open_hardware,open_methods_hardware,open_recovery_hardware,open_recovered_hardware}` and corresponding passkey methods | L | Explicit supported method/slot, independent account/context and native provider selection | Native-owned factor operation and opaque wallet/session; actual saved readback where the operation requires it | Use backend-owned ceremonies; no renderer-supplied factor result. Interrupted method/create APIs resume the exact saved descriptor/candidate/generation with their own fresh admission. |
| `NativeWallet::{preview_command,approve,runtime_client,start}` in [native_session](../../crates/cec-wallet/src/native_session.rs) | L; selected runtime can require N | Exact selected configuration, command/quote and original client socket/state | One-use `ActionPreview` / `WireAuthorization`, managed client and explicit owner start | Ordinary exact consent uses the live session. It does not impose an extra arbitrary factor ceremony. Changed terms/context/command cannot reuse a grant. |
| `NativeWallet::{preview_method,change_method,resume_method,authorize_sensitive,confirm_unprotected_sensitive}`; native hardware/passkey variants | L | Exact method mutation, current local credential, selected slot/context | Opaque preview/grant; durable exact method candidate/selection | Sensitive actions require their exact fresh CURRENT admission. Authenticated internal CURRENT successors may preserve the original live session and retire old grants; no blind refresh. Stale/foreign transitions and revocation refuse. |
| `NativeWallet::{prepare_public_history_repair,repair_public_history}` in [native_session_repair](../../crates/cec-wallet/src/native_session_repair.rs) | L | Selected verified reconstructible public history and exact repair intent | `PublicHistoryRepairPlan` and actual repair outcome | Exact fresh sensitive admission; missing private factors, disagreement or uncertain money cannot become automatic repair/reset. |
| `NativeWallet::{lifecycle_handle,lifecycle,interaction_status,finish_pending_cleanup,lock,close}` | L | Native event/window ownership and selected cleanup owner | Immediate interaction revocation plus explicit stop/join status | Conceal projections before waiting for cleanup. Retain the handle through pending cleanup; abrupt process termination is not healthy close. |
| `NativeDesktopLifecycle::{subscribe_opening,subscribe_session,subscribe_catalog}` in [native_desktop_lifecycle](../../crates/cec-wallet/src/native_desktop_lifecycle.rs) | L; selected logind/XFCE dependencies | Original opening/session/Catalog lifecycle handle; authenticated native OS services | Owned subscription; startup/drop and observed event routes have separate meanings | Attach before the first prompt and retain through all opaque stages. App/last-window close still needs host notifications. Raw authority subscription stays crate-private. |

Supported local methods are independent **password OR passkey OR security key**;
password fallback is optional. Password bytes must be nonempty and at most 1024
bytes; short passwords are supported, with no invented minimum-strength gate.
Explicit unprotected mode has no authentication-based locking claim and never
becomes a fallback after protected authentication fails. Unsupported methods,
missing providers and wrong scope refuse truthfully. Local/package enrollment
are separate choices; removing a local slot neither removes a device credential
nor revokes a copied vault/package.

The USB route uses the recorded development RP `cec-wallet-local.dev.invalid`,
non-discoverable ES256, hmac-secret, USB HID, touch and existing Client PIN policy.
PIN entry belongs only to hidden native UI. Do not automatically retry PINs or
uncertain enrollment. The Chrome/GPM route uses the owned broker, disposable
`localhost` RP and one retained exact loopback origin per ceremony; encrypted PRF
output goes directly to Rust. It is not an exclusive production RP or evidence of
offline GPM. See the [factor contract](LOCAL-CUSTODY.md#s03-native-local-security-key)
and [passkey contract](LOCAL-CUSTODY.md#s04-development-passkey-boundary).

Default idle/absolute timers are `None`. Minimize and application switch do not
lock; unlock/wake do not authenticate. Manual lock, native lock/session/power
revocation and last-window close invalidate interaction before cleanup. Pending
prompts or successful late workers cannot revive a revoked generation. A local
method failure preserves only other still-valid sessions/alternatives; a later
lock always wins. The selected Linux subscription has actual startup/drop
evidence, while successful physical lock/sleep delivery remains deferred.
Windows/macOS and other desktop adapters are not qualified by Linux source.
The source-denied route's inherited anonymous lifecycle pipe is native-launcher
bound; EOF/loss revokes and does not authorize replacement processes.

## Selected sharing and current writer readiness

Sharing preserves the receiving wallet's own root/private accounts. Root-free
spending imports and bounded original viewing scope remain inactive until their
separate required admission. A viewing import never upgrades to spending. Detailed
carrier and factor rules are in [selected sharing](SELECTED-ACCOUNT-SHARING.md).

| Public surface and implementation | Gate | Independent host input | Capability and effects | Admission, lifecycle and continuation |
| --- | --- | --- | --- | --- |
| `NativeWallet::{selected_spending_preview,export_selected_spending}` in [native_session_selected_spending](../../crates/cec-wallet/src/native_session_selected_spending.rs) | L | Selected original account/request, recipient and native destination binding, checked factors, retention floor and private saved path | `SelectedSpendingAction`, bounded factor inventory and encrypted root-free selected file | Display exact scope/recipient/destination; fresh CURRENT export consumes the exact sensitive action. No source root/Catalog is transferred. |
| `ProtectedSetup::{import_spending_saved,import_viewing_saved,reopen_imported_spending,reopen_imported_viewing}` | L | Receiver credential/custody, exact independent approval/identity/authority digest, saved carrier and pinned checkers/helpers | `ImportedSpending` / `ImportedViewing`, original receipt and inactive status | Match independent expected context; successful decryption/import does not confer writer authority. Retained uncertain imports reconcile their original candidate. |
| `NativeWallet::{create_exchange_request,preview_exchange_export,confirm_exchange_export,export_exchange,preview_exchange_import,confirm_exchange_import,import_exchange}` in [native_session_exchange](../../crates/cec-wallet/src/native_session_exchange.rs) | L | Direct intended-peer QR1/QR2 scans, one `ExchangeKind`, native source/destination and pinned checkers | Pairing request/confirmation, exact preview and `ExchangeResult`/receipt; local inactive acceptance | Trusted host owns display/scanner. Carrier-supplied QR or a renderer match flag cannot authorize the peer. Saved export is not delivery. Exact resend/reconcile/reopen/resume methods preserve original identity and CURRENT. |
| `NativeWallet::{shared_writer_source,shared_writer_import}` in [native_shared_host](../../crates/cec-wallet/src/native_shared_host.rs) | N | Source current credential/request/checker, or receiver `ProtectedSetup` plus credential and independent spending expectation/checker | Opaque `SharedWriterEndpoint`; no leaf, factor or record-key getter | Source capture is bound to the selected live scope and CURRENT generation. Imported endpoint must match the wallet's method-only session/custody. |
| `SharedWriterRelationship::{pair,reopen}`; `NativeWallet::{preview_shared_enrollment,enroll_shared_relationship}` | N | Both authenticated endpoints and independent coordinator verification key; each side's exact sensitive grant | Opaque relationship; durable account-scoped enrollment on each side | Separate exact enrollment approval on both wallets. Reopen authenticates the original retained relationship; no implicit peer trust or writer grant. |
| `SharedWriterHolder::new`; `SharedWriterRestore::{imported,original}`; `SharedWriterCoordinator::new`; `SharedWriterRuntime::configure` | N | Held authenticated peer/session + dispatch signer; restore request/checkers; native prepare/configure closures; independent worker/profile/transport settings | Opaque holder, pending restore and coordinator; borrowed configuration capability fills retained owner layout/pins and applies existing checks | Internal pending/owner/record types remain private. Prepare receives coordinator-selected operation/predecessor generation. It cannot substitute another owner or bypass exact S08 destination/profile checks. Runtime configuration paths stay native-only. |
| `NativeWallet::{select_shared_writer,start_shared_writer}` | N | Enrolled endpoint/relationship, coordinator and bounded deadline | Installs selected coordination; existing sole actor starts only after actual readiness | Source actor quiesces only without unresolved monetary/worker/reservation/publication work. Retained operation reconciliation, authenticated writer epoch/FENCE and fresh runtime checks remain required. Unreachable/guarded holder/provider remains guarded. Ordinary commands/client/lifecycle/close continue through `NativeWallet`. |

The recovered original-side host adds
`RecoveredMasterWallet::{shared_writer_endpoint,preview_shared_enrollment,
authorize_shared_enrollment,enroll_shared_relationship,select_shared_writer,
recovered_shared_start_preview,start_shared_writer,stop_shared_writer,
shared_writer_observation}`. `SharedWriterHolder::recovered` carries the actual
recovered holder; `SharedWriterCoordinator::recovered` prepares the recovered
destination without a recursive destination mutex callback. Acquire local
credentials when required by the existing native action; no password or standing
sensitive grant is stored in the relationship. Initial enrollment is separate
from normal automatic coordination, and recovered Start policy remains explicit.
Retain the promoting `StagedRestore` for the promoted owner's full lifetime. Use
owning configuration's actual socket for clients; the initial recovered owner
requires `root/r`. Signed self-contact policies must be available before quoting.
Current writer acquisition verifies the full current certificate and exact held
authority through both providers; the migration-anchor projection remains a
separate financial-release check, not a prerequisite for another technical FENCE.

`SharedWriterEndpoint::retained_handoff` and cached `SharedWriterStatus` are hints
for the last local cut. Render them without I/O; fresh readiness/reconciliation
must use the owning APIs. `NativeWallet::reconcile_shared_handoff` reconciles the
exact retained source operation without a new dispatch. A timeout, Busy, stale
owner or unavailable provider is guarded, never evidence of writer release.
The source stops admission and checks its full owning census before cleanup and
again at final handoff admission. Lock/authority loss refuses new admission and
late publication while retaining already durable effects.

The shared coordinator has closed **S08 and W06–W10 S09 development** routes. It does not supply
a general authenticated transport between independent production hosts. An added
transport must preserve the same native endpoint/relationship/dispatch boundary
and exact protected operation through restart. Native locks conceal projections
without erasing any admitted durable transfer or unknown monetary request.
Camera/physical QR and mobile UX remain unrun.

## Catalog, complete recovery set and original-master owner

Do not collapse these stages: local opening → saved package/complete-set
verification → original-master/Catalog recovery → covered original account
Restore/FENCE → explicit recovered policy/Start → contact/quote/payment.
Each establishes distinct authority. Original-master recovery retains the original
root, current Catalog metadata and allocator lineage; it does not substitute a
fresh root or manufacture an allocation receipt. Older selected-account restoration
and existing-vault recovery retain their narrower contracts.

| Public surface and implementation | Gate | Independent host input | Capability and effects | Admission, lifecycle and continuation |
| --- | --- | --- | --- | --- |
| `NativeCatalog::begin_opening`; `CatalogOpening::{open_source,open_source_resume,open_recovered,begin_recovery,resume_recovery_staging}` in [native_catalog](../../crates/cec-wallet/src/native_catalog.rs) and [opening](../../crates/cec-wallet/src/native_catalog_opening.rs) | L | Exact directory/vault identity/current method and provider endpoints; recovery additionally needs validated inactive master material, companion, opening identity and destination protection | `CatalogOpening`/`CatalogLifecycle`, then opaque Catalog/session; staged original-master custody | Subscribe lifecycle before a prompt. Endpoints select transport, not signing trust. Source-denied recovery uses independently authenticated saved material, rather than requiring the lost source vault. |
| `CatalogOpening::{open_source_hardware,open_recovered_hardware}`; `NativeCatalog::{recover_with_key,save_companion_with_key}` in [native_catalog_recovery_set](../../crates/cec-wallet/src/native_catalog_recovery_set.rs) | L | Exact opening or preview, enrolled local slot, native hint; companion additionally needs independently native-owned recipient identity | Existing Catalog/session or exact recovery/companion effects | Each wrapper owns a fresh CURRENT hardware assertion and retires it. Original lifecycle, grant/current-head checks and retained operation remain required; no reusable factor result escapes. |
| `NativeCatalog::{preview_enrollment,enroll,preview_peer_enrollment,enroll_peer,preview_companion,save_companion,preview_recovery,recover,resume_recovery}` | L | Independent providers/network/capabilities, exact peer/recovery inputs, intended private destination and current credential | Exact actions; retained enrollment/companion/adoption/recovery operations | Fresh scoped sensitive approval for standing authority. Preserve original journal intent through uncertainty; resume/reconcile exact originals, never reset or regenerate authority. |
| `NativeCatalog::{inventory,refresh,current_snapshot,apply,execute,execute_import,reconcile}` | L | Live session; exact command/request/generation or import receipt | Scoped inventory/expectation, authenticated `Current`, exact receipt/pending command | `Current` is native authenticated context, not a renderer projection. Current metadata and Catalog writer admission do not grant a financial writer. `Stale/Conflict/Uncertain` keep their actual meanings. |
| `NativeWallet::{prepare_composed_recovery,resume_composed_recovery,export_composed_recovery}` in [native_session_portable](../../crates/cec-wallet/src/native_session_portable.rs) | L | Independent intended capture, package methods/recipient, pinned checker/helpers and exact saved destination | `PortableRecoveryAction`, covered/uncovered preview and protected FullWallet package | Explicit package enrollment; exact CURRENT export plus real saved-file readback. Local credential reuse derives fresh package inputs. Package coverage does not imply future provider availability or later-account completeness. |
| `PortableOpening::open_hardware_package` in [native_catalog_recovery_set](../../crates/cec-wallet/src/native_catalog_recovery_set.rs) | L | `begin_portable_open(package_id)`, selected saved package/slot, independent `IntendedCapture`/`RecoveryPreview`, checker/helpers and native device hint | Opaque `InactiveImport`; fresh hardware factor and plaintext remain Rust-owned | Attach opening lifecycle first; authenticate the exact saved method/context and semantic capture. Import is inactive and does not enroll destination custody. |
| `NativeCatalog::{prepare_hardware_recovery_set,resume_hardware_recovery_set,export_hardware_recovery_set}` and `prepare_hardware_recovery_set_with_key` / `resume_hardware_recovery_set_with_key` / `export_hardware_recovery_set_with_key` | L | Exact FullWallet/companion/opening files, independent set/root/enrollment/scope/recipient/component expectations, local current method, separate native companion identity and explicit set/slot selection | `HardwareRecoverySetAction` then `VerifiedRecoverySet`; encrypted retained plan/candidate and actual saved opening record | Exact sensitive export binds all three components and current Catalog head. `with_key` owns fresh local CURRENT assertions; the complete-set assertion/readback remains distinct. Resume uses original independently captured expectations, never candidate-supplied trust. |
| `CatalogOpening::{prepare_saved_hardware_recovery,prepare_hardware_recovery}`; `HardwareRecoveryDestination::confirm` | L | Inactive package, exact saved companion/opening record and independent `RecoverySetExpectation`, saved package method, private destination/identity/slot/operation/provider endpoints | Opaque destination-protection preview; confirmation performs fresh local derivation/readback and returns Catalog/session | Prefer saved-opening composition to keep companion identity inside Rust. Lower-level native composition accepts an already independently authenticated identity. Package access does not authorize local enrollment or later Catalog/financial FENCE. Explicit confirmation cannot originate from a renderer success flag. |
| `CatalogOpening::{preview_owner_restore,preview_owner_restore_hardware}` in [native_catalog_owner](../../crates/cec-wallet/src/native_catalog_owner.rs); `MasterOwnerSelection` | L | Independently checked original-master destination/ID, path/intended/checker/helpers, authenticated `catalog_current`, original operation and exact `OwnerRestoreRequest` | `MasterOwnerRestore`, native exact authorization preview; no provider/FENCE effects during preview | Existing opening lifecycle is bound through every opaque stage. Selected original factors and current Catalog row/lineage are checked; raw master/key/owner construction remains private. |
| `MasterOwnerRestore::{restore,restore_hardware,confirm_unprotected_restore}`; `RecoveredMasterOwner::{open,open_hardware}` | L | Fresh actual local credential or deliberately unprotected confirmation; exact original restore action | Admitted durable inactive owner, then `RecoveredMasterWallet`; Restore can commit custody/history/FENCE | Exact action/request/Catalog cut and original factors remain bound. Authenticated internal CURRENT transition preserves only the original live session. Publication after slow work is under authority: revocation drops late returned handles but does not undo durable effects. Open reauthenticates destination custody. |
| `RecoveredMasterWallet::{configure_runtime,recovered_start_preview,recovered_start_policy,approve_recovered_start,approve_recovered_start_hardware,confirm_unprotected_recovered_start,start_recovered}` | L; selected development runtime requires its actual N configuration | Independent config/genesis/deadline; explicit `pause_first`; fresh local credential for exact Start | `MasterStart`, selected `RecoveredPolicy`, exact one-use grant and sole owner start | Display actual Pause policy and `local_pause_was_not_restored`; its generation stays internally bound and rechecks at Start. No archived Pause sidecar or implicit startup. Unprotected confirmation is unavailable for protected custody. |
| `RecoveredMasterWallet::{preview_command,approve,client,lifecycle_handle,lock,close}` | L | Exact ordinary command, original socket/private client state and native events | Existing exact grants, managed `RuntimeClient`, lifecycle/cleanup ownership | Same ordinary-command and UNKNOWN rules as original owners. Revoke/conceal before join; retain cleanup ownership. No raw `NativeRecoveredWallet`, `RecoveredOwner`, `StartAdmission` or record-key export. |

The recovered-original-owner runtime remains closed to the exact **S09/S10/S05B**
development destination roots, coordinator sockets, original factors, participant/
worker/profile/transport bindings, `DposI5LocalV1` codec and existing finite bounds.
The wrapper does not admit arbitrary paths or production configuration. It grants
no new run/deadline. Source constants and [Catalog continuity](CATALOG-CONTINUITY.md)
own those exact bindings. Saved-format contracts remain separate: FullWallet,
continuity companion, `CECS10CO` v1 companion-opening record with a separately
salted `CECSHW01` method, and package `CECPHW01` / `CECPPK01` methods. Reusing an
eligible credential registers no replacement key and does not reuse local DEK,
salts or method context.

The selected complete-set source starts from already saved FullWallet/companion
files. Current S02 metadata-bearing FullWallet v3 is explicitly refused by its
financial adoption adapter until that composition is selected; inactive validation
and same-original-wallet personal-record application remain available. Historical
S09/S10 financial results retain their pinned body formats and scope.
`export_composed_recovery` also accepts a native method-acquisition callback:
password material is externally composable, but hardware/passkey package creation
workers remain crate-private. External provider-acquisition adapters for that source
callback are still missing; the saved-hardware opening method above does not supply
them. Shared-writer factories likewise expose the existing credential/custody inputs,
without new hardware/passkey prompt wrappers. Original-master recovery exposes
password/unprotected and dedicated hardware wrappers; an external passkey prompt
bridge for this specific recovered-master flow remains unavailable. Existing local
passkey opening and historical S04/S05 qualification retain their own scope.

Owner-local Pause, client receipts, optional annotations and observation caches
are outside the financial recovery archive. Normal local reopen preserves existing
policy. Reconstructed owners show their actual local policy, which may be the
existing unpaused default; explicit recovered Start can choose Pause first.
Original requests, reservations and unknown effects remain independent obligations.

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

`RetainedCommand::command()` exposes the original immutable typed intent for
native exact preview after retain/load. It confers no authority and contains
private payment terms; do not serialize it to a renderer.

For an ordinary payment:

1. Inspect the checked contact and get a quote. The quote binds ordered exact
   legs, source/destination bundle and policy generations, network/config/profile/
   genesis, memo, optional request, fee, expiry and service allowance. An estimate
   is advice; W03 chooses neither fees nor display denominations.
2. Separately approve that exact quote. Call
   `retain_contact_confirmation(command_id: String, quote: pndr_api::Quote)
   -> Result<RetainedCommand>` before dispatch. The local ID and request hash
   bind the saved approval; changed bytes under the same ID refuse.
3. Under a managed native session, preview the retained exact command through
   `NativeWallet::preview_command`, approve it through `approve`, then call
   `RuntimeClient::deliver_once_authorized`. The client durably records an
   attempted/unknown receipt before IPC. The existing unmanaged
   `deliver_or_query_contact_payment` convenience path dispatches once or queries
   the original attempted command; it does not grant managed authority. Missing
   replies do not prove absence or authorize another proof/payment.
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

### W11–W15 S02 ordinary balance caller

Use `NativeNetwork::ordinary_balance_cache` only for an actually selected operational
account, retain one cache per held scope, call `acquire` explicitly, and use `publish`
for the final CURRENT/selection/session check. `cached_view` is I/O-free historical
DATA at its original cut; the host must conceal copies on Lock. No cache value is
spending authority. Exact per-asset ordinary holdings/reserved inputs/available-at-cut
omit restricted families and keep discovery Unknown; an empty local ordinary cut
is not zero whole-wallet holdings. See the [Funds contract](W11-W15-BACKEND.md#funds).
S02's bounded offline owning/native component checks passed in the
[S02 follow-up](https://github.com/echo28303/cec-support/blob/codex/w11-w15/reports/CEC-W11-W15/S02/FOLLOWUP-01.md).
The exact fresh component worker route, B03 keyed history and actual enrolled
Catalog-derived owner/store reached the public factory/acquire/publish path.
Its finalized read reused case-04's F11/H12 and original clock after a fixture-only
append correction; historical failures remain retained. Method-only DATA checks
keep their separate scope. Live wall-clock, whole-wallet and GUI qualification
remain outside this result.
S03 is separately selected below; GUI integration remains unselected.

### W11–W15 S08 signed request caller

Use the explicit v3 `CreateFixedRequest` / `InspectFixedRequest` /
`ExportFixedRequest` actor commands through the current native session, exact
command preview/approval and ordinary protected owner runtime. The actor selects
the actual authenticated native receiving original for this account/network.
Current creation supports the original protected generation1 owner route; expose
unsupported custody as unavailable.
Select `FixedPayerRule::AnyPayer` or `RestrictedPayer { root_hex }`; do not encode
wildcards in v2's required payer field. Retain the original command ID and terms
for every retry. Export deliberately exposes the exact complete signed request,
including memo, to its holder; there is no public AnyPayer mailbox destination.
Worker operation 6 is request-specific and cannot sign another purpose.

For deliberately opened incoming bytes, call `NativeWallet::inspect_fixed_request`
with independently selected recipient root/destination/full context and complete
S07 package. The native payer is authenticated from protected custody. Publish the
opaque result through its guarded `publish`; its `payment_proposal()` is only an
unapproved exact payment leg. S06 first-use/changed-destination acceptance remains
an explicit different action, followed by a separate normal financial review if
later selected. Parsing, issuer signatures, expiry or a matching amount never
mean Approved, Paid, sender identity, receiver fulfillment or universal one-time
use. W11–W15 S09 adds payer-local duplicate tracking; S09-R1 adds private construction/component evidence, and S09-R2 demonstrates genuine native recipient association/import and cold verification at bounded offline scope. Receiver evidence remains internal and read-only; no GUI Paid writer is exposed.

Original creation, dispatch and signed output live in the existing encrypted
workflow. A lost signer response is `SigningUnknown` and forbids another signature;
completed export/cold lookup returns the exact retained bytes. For an undispatched
Pending original, use `retry_original_fixed_request_authorized` with fresh exact
native preview/approval after querying it. Preserve the original client record,
command ID, terms and expiry. Expiry does not
clear existing money, reservations, approvals or request history. Native Lock,
CURRENT and context changes prevent stale publication. Preserve the original v2
commands, signature bytes and payer-specific encrypted delivery unchanged.
The [backend contract](W11-W15-BACKEND.md#requests) records source owners and
qualification limits. The normal protected owner signing/IPC/native proposal and
independent cold-reopen path passed at bounded local scope. No QR/resolver, GUI,
automatic transport or payment is added. Its S08 stop boundary is historical. S09 adds incoming proposal import and original-command lookup through the same encrypted owner; no receiver Paid writer is implemented. The historical S09 stop before S10 is preserved in its reports; the selected S10 caller is described below.

### Linux GUI S04 fixed-request caller

For the S04 protected issuer, preview and approve the exact `CreateFixedRequest` with its reviewed receiving bundle ID, CEC amount, payer rule, requester memo and expiry. The purpose-bound permit selects the portable worker and service term. `FixedRequestHistory` pages the issuer's protected originals. Join the creation command to the actor's observation and check the original terms before offering export or an eligible same-command retry. A retained result can supply its original signature to `encode_complete_fixed_request` along with the verified receiving history.

For a managed payer, `begin_managed_share_intake` derives the payer from the selected protected enrollment while the managed actor owns the financial store. The caller supplies the independently intended recipient, destination and delivery generation. Publish the verified proposal before asking to save. `prepare_fixed_request_draft` and `save_fixed_request_draft` preserve the complete envelope, payer and expected recipient metadata under the working revision. Duplicate intake preserves its private note. A fresh authenticated opening can recognize an exact interrupted request save or discard.

First-use recipient acceptance and import of the signed request precede payment Review. The payer's protected original is bound to its account, issuer and signed request identity across revisions. Check its stored content and exact command on reopen. The recipient can independently verify a request-bound note using the protected imported output and issued original. This read-only check grants no fulfillment-status write. [Desktop caller and verification](https://github.com/echo28303/cec-tauri/blob/codex/tauri-gui-s04/docs/DEVELOPMENT.md#signed-payment-requests-on-the-s04-fixture)

### W11–W15 S07 receiving caller

Use `NativeWallet::acquire_receiving_read_only(session, current, network, account)`
with the actual authenticated account and current credentials. A method-only native
session grants lifecycle, while the read separately authenticates original enrolled
custody, real Catalog allocation, exact context and receiving signature. It returns
no financial/runtime owner. `acquire_receiving` remains available when an actual
operational owner is already selected. Missing/uninitialized, restored/shared and
viewing-only receiving routes refuse rather than manufacture enrollment.

`NativeNetwork::open_read_only` keeps a fixed host-selected context in RAM without
creating saved network state. Existing/partial saved state refuses, later
initialization revokes the fixed view, and persistence/drafts/follows/routes refuse.
Both modes use the existing native account/current/session publication checks.
Retain opaque `ReceivingDetails` in native RAM; `publish` rechecks these bindings,
selection revision and original source identities under its setup lease. Do not
reenter native authority from its closure. `cached_view` does no I/O and requires
the host's normal lifecycle/current sampling; discard it on refusal.

The view reports **original enrolled policy**, original setup/kit stages, retained
original protection and current policy-time classification separately. Completed
setup is a historical/local fact, not present receipt readiness. Services remain
`NotChecked` and the protected receiver endpoint dependency `NotEstablished`.
Do not display a green Ready/online guarantee from these fields. Acquisition may
check the actual saved kit with its pinned isolated worker; rendering never does.
No secrets, recovery records, private paths, worker details or grants enter the
public view/export.

For deliberate full-package import, call `ReceivingPackage::verify` with the
independent intended contact, complete expected delivery context, destination and
trusted time. It returns only public proposal DATA. Generation 1 uses unchanged
signed bundle bytes; later generations carry all bounded signed ancestors. S06
exact acceptance is a separate explicit act using the original records; import
never chooses a network, accepts a payee or opens a payment draft. S08 requests and S10 compact supplied-resolution intake have separate callers described here; S11 qualified locked public display is implemented; the S12 integrated caller below preserves its LastCapturedWhileUnlocked/NotChecked limits.

The authorized original S10 w10b receiving read and independent cold process
passed through this normal library path with original files mounted read-only.
Actual saved-kit semantic verification, missing/corrupt dependencies, current policy
validity, selection revocation and Lock preserve their separate results. This is
bounded protected owning/offline evidence, not current provider or financial-profile
qualification. FullWallet v3/receiver adjunct and W10 gaps remain unchanged. Initial
S07 PARTIAL/BLOCKED history and its later closure remain preserved in its report.
The separately authorized S08 request path is described above. W11–W15 S09 adds durable v2/v3 payer originals and explicit query/reimport reconciliation after expiry. S09-R1 implements private request-to-output construction; S09-R2 passes genuine protected request-bound NAM payment, authenticated inclusion, recipient import, refusal/replay and independent cold verification at bounded offline scope. The verifier remains internal/read-only; no receiver Paid writer is exposed. See [backend requests](W11-W15-BACKEND.md#requests). The historical S09 stop before S10 is preserved in its reports; the selected S10 caller is described below.

### W11–W15 S03 restricted observations and CEC advice

S03 extends the same `OrdinaryBalances` response and `OrdinaryBalanceView` with an
optional `restrictions` attachment. Continue using the public S02 factory,
`acquire`, `cached_view` and `publish`; there is no second cache or authority.
The ordinary asset rows still exclude restrictions. Attachment absence means not
acquired. Inspect `staking_claims` and each named family's coverage independently;
a verified empty covered inventory differs from Unsupported. Discovery stays
Unknown. `known_cec_subtotal` is only a same-cut ordinary-plus-supported-claims
subtotal, never complete wallet wealth or available spending value.

The internal resident `WalletV2::balances_with_restrictions` joins ordinary notes
and the existing validated DPoS owner audit under one captured/rechecked account,
context, selection and private-generation cut. The supported typed staking result
excludes spent claims, retains lock status and uses the actual monetary accountant.
Treat class as a restriction label, never permission inferred from a maturity time.
Swaps, vesting, unadopted rights and other families remain Unsupported. Signed
offers and expected payouts are not funded escrow or ordinary notes. Do not add
reservations again or count proposed change, old spent claims and realized payouts
twice. All monetary atoms/quanta/carry values are canonical decimal strings; CEC
payment precision remains zero. Sum exact quanta before normalizing carry.

`holding_advice::transfer_fee_advice` is a DATA projection for future Send review.
The native caller must independently select wallet/cut/NAM-context/policy and exact
Transfer intent, acquire the actual owning `FeeEstimate`, and capture/recheck its
complete `estimate_cut` against the balance cut. Do not manufacture this binding
from sample height or renderer fields. Pass an optional exact selected fee; absent
policy, observation or fee stays unknown. Only same-account eligible ordinary CEC
funds principal-plus-fee arithmetic; no token conversion, other-account funding,
reserved input, restricted backing or speculative payout is included. Explicit
zero-offer support gives no inclusion promise; zero shortfall still requires
spending review and all existing effect guards. No result establishes receiving
readiness or authorizes an operation.

Network metadata via unlocked `NativeNetwork::cached_view` remains independently
usable during unrelated observation gaps, under its existing session/Lock gate.
Conceal cached private values and advice after Lock or a hard selection/context
contradiction. The attachment follows S02's original-cut last-success policy and
I/O-free cached rendering. S03's ten normal no-fault DATA checks and fresh H20 genuine owning collector pass.
The exact result also passes managed IPC and native cache/publication attachment
checks at method-only scope. Reuse S02's unchanged operational factory/current
trust/public acquire evidence at its recorded scope; this adds no live service or
wall-clock freshness qualification.
See the [Restrictions contract](W11-W15-BACKEND.md#restrictions).

### W11–W15 S04 asset/detail caller

S04 implements the native asset read and protected local follow APIs. Earlier
bounded results remain retained; corrected issuer-review confirmation is pending
fresh case-02 execution. Use the normal Linux
`wallet-accounts-candidate,pndr-local-network-candidate` library, with
[`assets`](../../crates/cec-wallet/src/assets.rs) for display DATA and
[`native_assets`](../../crates/cec-wallet/src/native_assets.rs) for owning publication.
This slice stops before S05; no GUI or issuer financial workflow is qualified.

1. Acquire local follows through `NativeNetwork::followed_assets`; deliberate
   `set_asset_follow(token, original_operation, full_asset_id, followed)` uses the
   existing protected local NetworkStore and exact-original CAS. Keep the operation
   ID across uncertain writes; reconcile the original through fresh authentication,
   rather than recreating initialized state. `cached_followed_assets(token)` is
   RAM-only. Session, selected full context and revisions remain mandatory.
2. Construct `NativeNetwork::asset_cache(wallet, session, account, detail)` for the
   actual operational `AccountRoute`, and retain the opaque `NativeAssetCache` in
   native code. Explicit `acquire` uses the exact managed client and the new
   `TypedRuntimeCommand::Assets { selection }` / `RuntimeClient::assets` read.
   The owning collector joins one verified live registry to one ordinary/restricted
   cut; `AssetSnapshot` retains that context, balance coverage, rows and optional
   detail. `cached_view` performs no collector work or CURRENT polling. Final
   `publish` repeats the native checks. Changed account/context/detail/follow
   revision, external or local A→B→A and Lock conceal late responses; host-owned
   copies must also be concealed on Lock. Decoded JSON cannot construct this cache.
3. Present CEC, actually held assets including reserved ordinary value, and explicit
   follows. An unfollow cannot hide CEC or holdings. Unknown follows remain clearly
   unresolved without precision, issuer or invented zero; admitted unheld local
   zero depends on this complete owning cut. Discovery stays Unknown. Inspect full
   IDs; use CEC's protocol label and the generic `asset:<full ID>` fallback when
   friendly metadata is absent. Following grants no brand/issuer/recipient trust.
   Native CEC and token supply facts have separate representations, all monetary
   values use canonical exact strings, lifetime issuance controls cap headroom,
   and IssuerManaged has no policy cap. No price feed or external enrichment runs.
4. For detail activity, use `NativeAssetCache::activity(..., after, limit)` with the
   explicit selected detail. It calls `RuntimeClient::asset_activity`, scans one
   bounded production Activity page and rechecks native scope/current trust before
   publication. Retain the page's scanned count, original `next_after` and bounded
   coverage even when no matches appear. Each association keeps the entire original
   multiasset `ActivityItem`, original IDs, supply/contribution fields and unknown
   incoming fee. CEC fee associations never become token amounts. Its separate
   acquisition provenance cannot be presented as the balance cut, full history,
   sender identity or an activity-derived balance.
5. Display typed advisory prerequisites. `AssetRow::issuer_management` reports
   `RequiresExactRequest` for tokens and CEC not applicable. The existing
   `NativeWallet::preview_command` accepts ordinary `Supply` commands, so the
   original `NoQualifiedHostReviewRoute` conclusion was incorrect and is
   superseded. `NativeNetwork::asset_issuer_cache(wallet, session, account, request)`
   binds the full asset ID and exact existing `SupplyRequest` to acquisition.
   `AssetSnapshot::issuer_advice` can be `CanOpenExistingReview` only after the
   owning exact-request/profile/current-issuer checker and genuine protected
   purpose/public-key presence succeed at that cut. The shared at-registry check
   reuses the acquisition's verified registry. This is navigation advice only;
   exact approval, current admission, funding and burn-note ownership remain with
   the existing financial owner. Register admission authority is separate and this
   factory refuses Register. Wrong request/profile, missing or wrong-purpose/current
   issuer key, viewing-only origin, stale trust, lost session and Lock confer no
   enabled hook. `cached_view` masks a prior positive as
   `RequiresCurrentProtectedOwner`; explicit `publish` rechecks live chain/cut,
   session and CURRENT before presenting a positive. Corrected positive/refusal
   confirmation passed in fresh case-02; no supply command or signing probe is dispatched.
   `AssetSnapshot::transfer_fee_advice` delegates S03 with exact intent, selected
   fee and the same acquisition/policy context; otherwise `fee_prerequisite`
   returns `RequiresExactIntentAndFeeSelection`. Only eligible ordinary CEC funds
   fees. `receive_cec` is `OpenReceivingDetails` navigation to the S07 native
   receiving acquisition, without
   a current receiving-readiness or automatic funding promise.

Follows are installation-local, bound to custody plus complete runtime context,
with at most 128 records across eight contexts. They share the existing 256-operation,
768-KiB-body/1-MiB-record NetworkStore bounds; the asset read has at most 385 rows,
one detail and 128-KiB private IPC responses. Exhaustion refuses without eviction
or truncation. Preserve drafts, selection and original routes. Optional empty
follows omit their field so old canonical bytes remain valid. Required cold reopen
means fresh child reauthentication of the same encrypted saved preference.
That check passed in the normal external consumer; a source handle does not prove it.

A fresh portable recovery has no inferred follows. PersonalSync carries only its
selected `PersonalSnapshot` families; Appearance remains the personal Preference
field. FullWallet capture's own-only and origin-aware paths construct
`wire::CurrentPayload` from derived custody, imported factors and
`personal_snapshot()`, without the NetworkStore body. The
[asset contract](W11-W15-BACKEND.md#assets) links these owning source paths and
records the local-only recovery boundary. Reads create no financial intent,
reservation, proof, signature, submission or automatic refresh; follow mutations
write protected visibility metadata only. At the earlier implementation cut, the
eleven normal consumer checks, protected cold child, H0 owning registry/authority
join and fresh B03 operational public factory/acquire passed. The latter authenticates
12-second/five-block epochs, H10 ownership with an independent H11 pin, one genesis
owner proof and zero transaction proofs/intents. The Activity wrapper's empty-page
transport check is separate DATA evidence, not complete authenticated history.
Those results do not qualify the corrected issuer-review positive; fresh case-02
confirmation remains pending. See the [S04 report](https://github.com/echo28303/cec-support/blob/codex/w11-w15/reports/CEC-W11-W15/S04/SUMMARY.md)
for actual selectors, failures/corrections, scope and publication.

### W11–W15 S01 pure amount caller

Use public `cec_wallet::native_amounts` for exact display/input/copy and canonical
string monetary projection; the [amount contract](W11-W15-BACKEND.md#amounts)
documents its grammar and native registry/context preconditions. Authenticate the
registry and select the expected context in the native owner before denomination
selection. Default copy contains ungrouped denominated units; explicit asset copy
uses CEC or the full token ID. Neither projection nor decoding grants spending or
private publication authority. Keep Lock concealment and exact consent with the
existing host. S01 is a pure library/component result: portfolio acquisition,
family adapters, GUI, clipboard, speech/accessibility and broader export remain
later work. Stop before S02.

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

<a id="s03-saved-copy-caller"></a>

## W06–W10 S03 saved-copy caller

Use the ordinary library's existing `prepare_composed_recovery`,
`resume_composed_recovery` and exact sensitive export admission. Open the
session-bound `CopyRecords` with `open_copy_records` before preparing an export;
first-store initialization changes custody configuration, so reacquire any older
personal-record capability afterward. `NativeOpening::resume_copy_records`
reconciles only a retained first-store initialization with the normal opening
lifecycle registered before credentials are acquired.

1. Register the actual owning preview using `register_saved_copy` with fresh
   original operation/copy IDs and a private label. This is Prepared only.
2. `export_saved_copy_composed` uses that exact frozen action, selected native
   destination and approved package methods. Its hash means Saved, not opened.
3. Explicit `verify_saved_copy` supplies the package credential. The
   `verify_saved_copy_with` acquisition closure receives a bounded session check;
   check it before and after any native factor acquisition. Successful owning
   file opening persists an opaque receipt; failures retain successful history.
4. For another selected local file, `register_copy_location` creates an unchecked
   location. It needs its own verify call. Labels never dispatch network requests.
5. Use a fresh operation for a genuinely new verification observation. A lost
   bookkeeping reply uses `reconcile_copy_records` with the exact original ID;
   it must not acquire material, reseal or manufacture another timestamp.
   After a Prepared reply is lost, `resume_registered_saved_copy` authenticates
   the registered original and returns its same destination for a fresh exact
   review. Use the same exact Create request as preparation when the source
   includes its own Derived original. A present file requires exact readback.
   A consumed seal with no retained candidate stays guarded.
   If export landed and Saved bookkeeping is uncertain, use
   `reconcile_exported_saved_copy` with the registered copy and fresh current
   source authentication. It reads the frozen candidate and exact registered
   bytes and selects the same Saved operation. Missing or changed bytes refuse.
6. `copy_list` reads cached facts only. `refresh_copy_records` explicitly acquires
   protected records and surfaces failures while retaining historical facts.
   `record_copy_observation` explicitly joins owning copy records into S01;
   `recovery_inventory` remains pure. Never feed a serialized display DTO back
   as evidence. `postpone_copy_verification` is durable advisory, not an admission
   gate and not a substitute for verification.

Display `latest`, latest operation/time/failure and `last_success` separately.
A guarded pending selection exposes its original operation/copy reference;
reconcile that exact original instead of showing its unselected success as Verified.
`Verified` means the recorded local opening observation, not current file/service
availability, independent location survival, complete recovery or financial
restoration. Preserve original local Unix-millisecond clock basis across reopen.
Expose the copy projection's Unsupported complete-set/financial adoption,
Unknown services and all other gaps in Simple mode. These are limits of saved-copy
verification, not a denial of S05B's separate supported v3 recovery path.
Conceal/discard copied private views on revocation.
No path, opening material, root, raw package or trust object belongs in renderer
serialization. See the [backend contract](W06-W10-BACKEND.md#s03-explicit-saved-copies).

`retain_saved_copy_expectations` exports the private native trust record from an
actual successful verification history to a private location outside installed
source custody. Retain the returned digest independently of the package and
record. Exporting the record does not refresh the verification observation.
At restore, `RestoreExpectations::read_selected` checks the private record
against that independently selected digest. The selected record supplies the
password slot when exactly one password method is enrolled.

<a id="s04-bounded-backup-policy-caller"></a>

## W06–W10 S04 bounded backup-policy caller

Use [native_backup_policy](../../crates/cec-wallet/src/native_backup_policy.rs)
with an actual live `Session`. Initialize/open `CopyRecords` and personal records
before policy use. `open_backup_policy` takes native CURRENT custody and returns
an opaque session-bound `BackupPolicy`. First initialization adopts only its own
authenticated CURRENT successor. Reacquire previously issued copy/personal handles
before effectful use after that generation change; their owning guards remain
strict. Reopening an initialized policy does not repeat initialization. An interrupted first
initialization uses `NativeOpening::resume_backup_policy`, registered through the
normal opening lifecycle before acquiring credentials. Missing/corrupt initialized
policy data never becomes an empty enabled policy.

1. Prepare, save and genuinely verify an S03 base with the supported single
   Password method. Its current full-root Catalog/personal cut and independent
   expectations must match policy enrollment. The bounded source path supports
   imported factors and explicit uncovered derived material; own-original factors
   require review. Wallet-wide notes are the only admitted personal class.
2. Call `preview_backup_policy` with original request/policy IDs, that base copy,
   native-selected destination directory, password and pinned checker/helpers.
   Read `BackupPolicyEnrollment::native_consent() -> &BackupPolicyConsent` to
   show the full derived rows/backend contexts, imported origins/full contexts,
   destination and finite limits from that same exact source cut, alongside its
   sensitive authorization preview, root-bearing nature, uncovered dependencies,
   Password relation and disable action. The consent description is deliberately
   non-serialized with redacted Debug and stays in trusted native UI; ordinary
   safe DTOs still exclude paths and private context fingerprints.
   Obtain fresh CURRENT approval for that preview, then pass its grant to
   `enroll_backup_policy`. Changed authority/reenable uses a new exact approval;
   old manual `RecoveryExport` approval does not enroll this policy. Terms bind
   the original custody generation: method/CURRENT changes across reopen require
   review and fresh sensitive approval rather than adopting the new method.
3. Schedule one `backup_host_turn` on the host's existing worker. Missing inputs
   yield `AwaitingFactor`; unchanged source needs no factor, root capture,
   credential KDF, crypto helper or new package. `backup_host_turn_with` offers a
   checked, deadline-bounded package-password acquisition closure. Supply native
   CURRENT and `BackupPasswords { sealing, opening }` only for the bounded call;
   both package passwords must match the approved relation. Check lifecycle
   before and after acquisition. Do not infer unattended or hardware support.
4. A changed admitted cut retains a unique immutable original, plan and child
   file under the approved directory identity. A successful saved-only opening
   returns `VerifiedPendingSelection`. Invoke a later turn, or explicitly call
   `reconcile_backup_policy` with that original, to select the matching durable
   S03 receipt. Preserve `pending_original`, `pending_write`,
   `newer_source_pending: Option<bool>`, `source_refresh: ObservationState`,
   `latest` and the verified predecessor separately. Unknown source refresh does
   not mean no newer content or an empty/current source. Receipt reconciliation
   rechecks original ciphertext identity and keeps the original verification
   time; it does not recapture current source or reseal. For an exact pending
   protected non-selection bookkeeping operation, use
   `reconcile_backup_policy_operation`. It refuses arbitrary incoming policy
   bytes; selection candidates must use the saved-file checks in
   `reconcile_backup_policy`.
5. `disable_backup_policy` uses the live session without requesting a factor.
   Disable ordered before the consumed-seal marker denies new work. A marker
   already committed permits bounded ciphertext finishing only. Lock/revocation
   denies late private results; retained effects need explicit current-session
   reconciliation and never reactivate policy. Disabled historical receipt
   bookkeeping is distinct from authorizing further output or factor acquisition.
6. `backup_policy_view` is a safe cached projection. Explicitly use
   `record_backup_policy_observation` to attach owning facts to S01; pure
   `recovery_inventory` must not start a host turn, unlock, refresh providers or
   acquire files. Retain Unsupported financial adoption/complete-set, Unknown
   services and other gaps in Simple mode. Do not send native paths, private
   scopes/context fingerprints, credentials or package bytes to a renderer.

Scope/factor changes require `NeedsReview`; observation uncertainty is
`SourceUnavailable`, not Unchanged. Capacity returns `CapacityDeferred`. Policy
limits are four originals, 16 revisions, 64 operations and 16 MiB; unchanged S03
limits are four captures/32 locations/256 operations/64 MiB with 8 MiB expectations.
Both stores reserve outstanding bookkeeping tails. One required base in an empty
copy store leaves at most three new automatic captures, fewer with pending/manual
copies or other exhausted bounds. No pruning, calendar retention, sync/cloud
upload or financial Restore/FENCE is performed by this policy. Its
`financial_adoption`/`complete_set` projection remains Unsupported; separate
S05B recovery does not turn a policy receipt into financial acceptance. See the
[backend scope](W06-W10-BACKEND.md#s04-authorized-automatic-revisions).

<a id="s02-personal-record-caller"></a>

## W06–W10 S02 personal-record caller

The ordinary-library native APIs are
`NativeWallet::{open_personal_records,personal_records,mutate_personal_records,
preview_personal_application,apply_personal_records,record_personal_application}`.
Open the opaque `PersonalRecords` capability with current master authentication
once per live session. Subsequent edits need that session, exact mutation request
and selected parent revision; they do not prompt for a password per label edit.
Register `NativeOpening` lifecycle before authentication; use its explicit
`resume_personal_records` only for retained first-store initialization.

`PersonalMutation` is closed typed input. Display uses `PersonalRecordsView`,
`PersonalRecordView`, `PersonalValueView` and flattened context/account fields;
never serialize raw custody, package or receipt structures. Exact monetary
template amounts are decimal integers in the display. `PersonalApplication`
exposes its exact `authorization_preview`; use ordinary `approve`, then apply
that exact action. Only a real saved-file `InactiveImport` can supply the source.
Opening remains inactive; same-wallet application needs independently authenticated
destination custody and does not grant a financial writer or Catalog authority.

Conflicts return `PERSONAL_RECORD_CONFLICT`; uncertainty retains the original
request/candidate. Reopen and reconcile that original rather than inventing a new
mutation or resetting the store. Lock wins over late publication, even if an
original metadata write became durable. Conceal/discard already-copied private
DTOs on revocation. Contacts/templates remain advisory data; create a later
payment through owning destination/context validation and fresh exact consent.
See the [S02 backend contract](W06-W10-BACKEND.md#s02-protected-personal-records-and-backup-composition).


### W11–W15 S06 exact recipient caller

Use `NativeWallet::open_recipient_trust(session, current, worker, sha256)` only
with an already initialized selected protected owner. This is an offline local
trust capability over its real encrypted wallet index. It does not start a daemon,
open a payment route, prove current chain readiness or promote a method-only session
to a financial owner. Keep the pinned worker's actual source/binary provenance.

Capture the current `NativeNetwork` token, then call `recipient_contact_preview`
with a fresh acceptance ID and the exact signed full history. Display the native
`recipient_contact_display` result, including complete owner/context/root/destination
and the policy, generation, key and expiry facts. Display signature validity and
`Unaccepted`, `CurrentAccepted` or `RequiresNewAcceptance` separately. Other errors
retain their guarded meaning; they are not absence. `ContactConflicted` and
`ContactExpired` are hard native refusals. `ContactUnavailable` leaves the current
observation unknown and is preserved as Deferred plus `CONTACT_UNAVAILABLE` over
IPC; it does not erase earlier acceptance. `RuntimeClient::contact_payment` retains
these distinct error reasons. No independent comparison is recorded automatically.
Accept only after the user explicitly approves this exact action via `approve` and
`accept_recipient_contact`. Imported names, favorites and digests cannot supply
that approval. Independent comparison remains optional.

The opaque action fixes all signed bytes and selected owner/session/network/cut.
Never build an approval from a renderer `ContactReview`. A changed identity or
destination needs a new native preview and exact acceptance. Use
`maintain_recipient_contact` for genuine continuous same-destination successors;
it cannot introduce a new payee. `recipient_acceptance_original` reconciles the
retained exact original without selecting an old policy. Lock or selection changes
invalidate private publication and pending work, including A→B→A.

For an already admitted managed runtime, typed `PreviewContact` returns DATA and
`AcceptContact` requires an exact native runtime grant. Retain/deliver/query that
original through the existing client machinery. `contact_payment` excludes this
effect from its read helper. The historical `VerifyContact` route only maintains
an already exactly accepted destination. Old root+label records are preserved but
do not become destination acceptance. No contact action authorizes a payment.

### W11–W15 S05 contact organization caller

Use the same authenticated `PersonalRecords` capability and deliberate
`mutate_personal_records` calls for save/edit/delete. A Contact retains its original
`recipient`/`identity` and adds `additional_destinations: Vec<ContactDestination>`,
`favorite` and `private_note`. Supply empty/false/empty defaults for a single old-shape
contact. Each additional destination holds its own `recipient` and full
`ImportedIdentity`; the primary cannot be retargeted or switched to another value
family. Refuse more than eight total destinations or duplicate full identities.
Names (256 bytes), notes (4096 bytes) and new local edits are control-safe. These
are private display fields, never recipient acceptance, policy approval or consent
to pay. S06 trust validation is still required independently for every destination.

`NativeWallet::search_contacts(session, records, query, favorites_only, limit)`
reads the current protected selection and returns a private `Vec<PersonalRecordView>`.
Use 1..32 results and a control-safe query of at most 256 bytes. Matching is Unicode
lowercase substring over name/private note, with an empty query matching all;
rows are ordered by record ID. Contact views expose the same original recipient
and context plus `ContactDestinationView { recipient, context }`, favorite and note.
No raw receipt, key or acceptance token is exposed. A matching conflict returns
`conflicted=true`, zero revision and no selected value; inspect all alternatives
through the existing sync detail boundary. Deleted records, including deletion
conflicts, are excluded. Search returns no count of unmatched records.

Keep explicit user saving separate from one-off payment/quote/recipient lookup,
bundle preview and reading imported metadata. Remove with the existing parent-bound
tombstone; deletion does not block a recipient or erase financial/trust history.
Normal encrypted reopen and same-wallet manual sync preserve all Contact fields,
revisions/conflicts and exact-original retries. Personal v2 old default bytes are
unchanged; enriched records flow through the same six sync families and FullWallet
v3 selected personal codec. S04 asset follows remain outside both. Do not maintain
a second address book/search index or infer cross-wallet sharing from a common
financial account. Conceal copied private results on Lock/session/current changes
and reacquire using a new live capability; Debug is intentionally redacted.


<a id="s08-personal-sync-caller"></a>

## W06–W10 S08 personal-sync caller

Start with an independently authenticated original `PersonalRecords` capability.
Call `NativeWallet::preview_personal_sync`, approve its exact
`authorization_preview` through the ordinary native consent path, then call
`enable_personal_sync`. The returned opaque `personal_sync::PersonalSync` belongs
to that live custody/lifecycle; backup opening and Known Access do not enable it.
The metadata-only S05A route is `StagedRestore::open_personal_sync(current, confirm)`.
Its native callback receives exact `StagedPersonalSyncConsent` (scope, captured cut,
six categories) after destination authentication. Return consent only for that
shown purpose. It promotes no financial writer or Catalog allocator; captured
progress/conflict count and mutable sync acquisition remain distinct.

Use `export_file(bundle_id, path)` for a new manual encrypted file and
`retry_export` for that same retained original. Export retains encrypted bytes
and selects their exact fact in the same bounded namespace as imported facts
(128 total). Retry reconciles both; a selected fact with missing original bytes
refuses rather than regenerating encryption. Keep original bundle IDs after
uncertainty; do not substitute another ID to evade a retained result.
`preview_file(path)` authenticates a file without selecting it. Inspect its
content-free summary/conflict count and deliberately call `apply(&preview)` for
the precise destination cut. A foreign endpoint or changed cut refuses. File
publication/readback, destination application and remote receipt are separate
facts. No automatic delivery or network service is included.

`acquire` explicitly loads authorized current records/conflict details using
flattened `PersonalConflictView` heads (`PersonalRecordView`), with no raw owning
receipt/account structures in the native projection.
`cached` is pure display of that acquired cut; it does no I/O, helper, KDF or
persistence and cannot independently discover an external CURRENT change. Forward
lifecycle changes and conceal copied content after Lock. `mutate` keeps existing
exact-parent semantics. `resolve(PersonalResolution)` binds the full sorted
current competing-head set and intended permitted result; stale head sets refuse.
A conflicted record has no silently selected value/revision. Show the explicit
conflict and acquire alternatives through the private detail boundary before use.
Deletion remains terminal: even a retained competing edit cannot resurrect its ID.

Only WalletLabel, Contact, Annotation, Note, Category and Template synchronize.
Preferences stay local and remain in backups; no security/enrollment/financial
policy is transported. Contacts/templates supply advisory data, never destination
verification or approval. Fresh payment validation/consent remains mandatory.
The same-wallet group secret proves no unique device identity or remote revocation.
See the [backend contract](W06-W10-BACKEND.md#s08-manual-personal-record-synchronization)
and [finite formats](../current-data-formats.md).

<a id="s01-native-recovery-inventory-caller"></a>

## W06–W10 S01 native recovery inventory caller

On Linux with `wallet-accounts-candidate,pndr-local-network-candidate`, use the
existing `NativeOpening` lifecycle and live `Session`:

```rust,ignore
let mut observation = wallet.observe_recovery(&session, current, evidence)?;
let private_view = wallet.recovery_inventory(&session, &observation)?;
// Only an explicitly requested acquisition supplies a new credential:
let refresh_result = wallet.refresh_recovery(&session, next_current, &mut observation);
// Surface an acquisition error; the prior evidence remains accessible if live.
let updated_view = wallet.recovery_inventory(&session, &observation)?;
```

`evidence` is optional `native_session::RecoveryEvidence::{Capture,CheckedSaved,
Portable}` over existing opaque owning results, never `RecoveryPreview`, editable
Catalog inventory, replacement declarations or ready/verified flags. Its exact
scope must match authenticated custody. `observe_recovery` opens the guarded local
Catalog and may resync its existing durable bytes; it does not contact providers,
adopt selected metadata, reconcile or open a financial owner. Use
`ProtectedSetup::allocate_initial_catalog` only as an explicit original metadata
allocation step, never from display or as refresh recovery.

`recovery_inventory` is the deterministic effect-free display operation. It
checks the originating authority/session and final publication gate. The host
must conceal/discard copied private fields immediately on revocation; visible
account/network switching cannot rebind the observation. `RecoveryAccountRef`
is private to this observation and must not be used for cross-observation joins
or financial dispatch. Native `Instant` cuts are available on the Rust DTO;
serialization deliberately does not export those process-local clock values and
is not a wire/caching/authentication format.

The view separates selected recorded financial/viewing factors, unknown current
factors/context, audit gaps, service dependencies, saved-copy verification,
metadata freshness, pending originals, exposure and unestablished usability.
Always expose every gap/action in Simple mode. `whole_wallet_complete` is false;
`later_inventory_unknown` stays true. Missing personal-record coverage, unsupported external
swap closure and validator history are explicit, with validator applicability
unknown. Imported viewing never implies spending. A portable import opened from
exchange bytes does not prove a saved file was verified; only the owning saved
file validator's successful readback sets that fact. No restore is inferred.

Refresh returns collector failures without replacing legitimate facts by an empty
inventory. Show `Unavailable`/`Guarded` alongside the original cut. Retained local
Catalog data is not a current provider/financial observation. Known allocation or
import pending requests stay original; missing financial enumeration leaves
reservations unknown. `declare_recovery_exposure` records only a labeled user
declaration and cannot clear exposure or authorize any action. Suggested routes
must go through their existing independent review/check flows; later-feature
routes are unavailable here. This projection has no command/continuation method.

The output is an explicit private allowlist, not native runtime JSON or whole
Catalog/package/trust objects. Do not turn it into a public diagnostic export.
Focused genuine evidence is `--test recovery_inventory`; component comparison
fixtures are explicitly labeled and do not claim genuine package import,
financial restoration, real OS lock/sleep or cross-platform qualification.

## Other W03 composition and safe projections

The pure `cec-wallet-keys::RootSecret`/`DerivationPath`/`NamAccountSeed` primitives
and private `cec-wallet-catalog::Catalog` remain native setup/recovery tools.
`AllocatedAccount::authenticate` checks the live Catalog, root, scope and original
allocation receipt; the resulting ordinary account retains only a terminal leaf.
`AccountBinding` binds network/configuration/profile/genesis separately from the
derivation namespace. Acquisition stays Catalog → setup → financial writer.
Archiving is reversible metadata; there is no index reuse/removal action.
Imported snapshots enumerate/read original allocations without writable promotion;
later account count remains unknown. Metadata freshness, known coverage, enrollment,
material readiness and actual service availability are different states. Historical
checkpoint `FullRecoveryExportNotImplemented` labels describe that subsystem,
not the later protected package or master recovery APIs.

| Selected W03 surface | Current composition and limit |
| --- | --- |
| Setup `AllocatedAccount::{create,query,protect,start}` | [ACCOUNTS](ACCOUNTS.md) owns exact request/context/service input. `SetupStatus` and protection readiness are scoped; missing independent factors remain required and retained readiness is not a new provider challenge. |
| Fixed disclosures and reusable account view | [Disclosure](../disclosure/CONTRACT.md), [account view](ACCOUNT-VIEW.md) and [observation](OBSERVATION.md) keep exact recipient/content/challenge/cut and independent signed history/helper trust. Control-only proof leaves spent status NotChecked; viewing/key decryption does not imply all-origin completeness or available balance. Native preview/export/observer handles stay session-bound. |
| Older selected package restore | [RECOVERY-PACKAGE](RECOVERY-PACKAGE.md) and [RESTORE](RESTORE.md) own capture guards, approved saved readback, independent account/factor expectations and `SelectedRecoveryAccount::{restore,resume}`. Imported/validated packages are inactive. These selected routes alone do not recover writable Catalog or discover later accounts; the original-master route above is separate. |
| Exposure response | [REPLACEMENT](REPLACEMENT.md) composes assessment, checked replacement custody, exact quote/approval, original retained payment and selected receipt verification. `Progress` and readiness preserve provenance/obligations. Even verified selected scope remains PARTIAL; `whole_wallet_complete()` / `whole_root_complete()` remain false. No automatic sweep, root-wide revocation, refund or cancellation follows. |
| Staking/swaps | `TypedRuntimeCommand::Staking` requires N and an explicitly checked selected DposS06Local or B06-F1 local context; `Swap` requires `pndr-send-candidate` and its actual SwapsS04Local descriptor. They are development positions/operations with exact continuation and recovery rules, not ordinary liquid notes or general activation. [DPoS](../../crates/cec-wallet/src/dpos_owner.rs) / [swap owner](../../crates/cec-wallet/src/swap_owner.rs) own current semantics. |

No ordinary projection may include financial root/leaf, wrapping/storage/recovery
keys, credential-derived output, plaintext recovery material, bearer viewer scopes,
private witnesses or native operational paths. Opaque secret/custody handles stay
native-owned and are not serialized. `SetupStatus.directory`, restore-report paths
and worker/configuration data serve in-process composition; do not serialize the
whole struct just because some fields appear harmless. Preview identifiers,
contacts and amounts remain privacy-sensitive.

`NativeWallet` uses live-session display/destination accessors for private previews.
`MasterStart` policy is projected through `recovered_start_policy` only while live.
Revocation conceals projections immediately. Sensitive snapshot/disclosure/control,
recovery export and reveal results use their exact grants and native sinks; they
are not ordinary status. [native_secret_output](../../crates/cec-wallet/src/native_secret_output.rs)
requires finite nonblocking `NativeSecretSink` ownership, no gate reentry and reveal
closure on revoke. Clipboard cleanup conditionally clears only the host's own
content and remains best effort; physical OS clipboard delivery is unqualified.

Ordinary `RuntimeResponse`/payment replies have explicit data and exact
`Response::valid_for` checks. Nested staking/swap `serde_json::Value` receives
generic placement/object checks, not universal semantic validation. Project
reviewed fields after their dedicated schema/identity checks; never forward the
raw union or nested payload automatically. DPoS retained `submission_reply` is
informational transport data, not inclusion, refusal, release or finality evidence.

## Actionable failures and original-operation ownership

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

<a id="decision-evidence-and-deferred-qualification"></a>

## W03–W05 historical decision evidence and deferred qualification

Historical reports below are reused at their recorded source/artifact/input scope;
W04/W05 S11 or W06–W10 S15 construction checks do not refresh those results. W04/W05 links are
pinned to support `28f3fccf7578bf9b701734acaffa5c1b40f5ff92`, corresponding to the
reviewed S10 source `bffd4f852391c228c34ceb67324980399c0e440b`. W03 S09's earlier caller
baseline was source `d188c9760db4cc6b5842d8acea22d00963b9e940`, support
`0e7a43070b7642e08412ec2ea4ce107de3f30b92`. Preserve these as historical identities.

| W04/W05 decision | Reused implementation/native evidence | Limit the host must display/preserve |
| --- | --- | --- |
| W04.01 protected custody/transfer | [S01A](https://github.com/echo28303/cec-support/blob/28f3fccf7578bf9b701734acaffa5c1b40f5ff92/reports/CEC-W04-W05/S01A/SUMMARY.md) initialization; [S01B](https://github.com/echo28303/cec-support/blob/28f3fccf7578bf9b701734acaffa5c1b40f5ff92/reports/CEC-W04-W05/S01B/SUMMARY.md) protected owner/recovery; [S06](https://github.com/echo28303/cec-support/blob/28f3fccf7578bf9b701734acaffa5c1b40f5ff92/reports/CEC-W04-W05/S06/SUMMARY.md) independent roots/root-free selected imports | Initialization, decrypted material, inactive import, current Catalog and financial writer are separate. Own uncovered accounts and foreign origins remain visible. |
| W04.01 exchange/sequential use | [S07](https://github.com/echo28303/cec-support/blob/28f3fccf7578bf9b701734acaffa5c1b40f5ff92/reports/CEC-W04-W05/S07/SUMMARY.md) PNG QR/native-process exchange; [S08](https://github.com/echo28303/cec-support/blob/28f3fccf7578bf9b701734acaffa5c1b40f5ff92/reports/CEC-W04-W05/S08/SUMMARY.md) two genuine self-payments, A→B→A, stale-writer refusal and exact lost-reply reconciliation | Physical scanning/camera unrun; S07 acceptance inactive. S08 R5 is a separate retained guarded monetary request. |
| W04.02/.03/.03a native authority/exact approval/lifecycle | [S02](https://github.com/echo28303/cec-support/blob/28f3fccf7578bf9b701734acaffa5c1b40f5ff92/reports/CEC-W04-W05/S02/SUMMARY.md) IPC/dispatch/publication gates, exact reservation/Lock/reopen and timers off; [S10](https://github.com/echo28303/cec-support/blob/28f3fccf7578bf9b701734acaffa5c1b40f5ff92/reports/CEC-W04-W05/S10/SUMMARY.md) CURRENT/revocation fixes and subscription startup | Physical event delivery deferred. Ordinary exact consent differs from sensitive authentication. Revocation cannot erase obligations or revive late results. |
| W04.04/.05/.06 method changes/output/repair | S01/S02 method replacement retains other slots/identity; native controlled sinks and one verified reconstructible public-history repair | Local removal cannot revoke copied keys. OS clipboard unrun. Private disagreement, missing factors and uncertain money do not permit repair/reset. W03 root response stays PARTIAL. |
| W05.01/.02/.04 local/package methods/readback | [S03](https://github.com/echo28303/cec-support/blob/28f3fccf7578bf9b701734acaffa5c1b40f5ff92/reports/CEC-W04-W05/S03/SUMMARY.md) second-key USB; [S04](https://github.com/echo28303/cec-support/blob/28f3fccf7578bf9b701734acaffa5c1b40f5ff92/reports/CEC-W04-W05/S04/SUMMARY.md) controlled Linux Chrome/GPM; [S05](https://github.com/echo28303/cec-support/blob/28f3fccf7578bf9b701734acaffa5c1b40f5ff92/reports/CEC-W04-W05/S05/SUMMARY.md) password/GPM/key saved-file source-denied inactive imports | Only recorded method/environment/scope qualifies. Local/package enrollment differ. Optional fallback remains optional; no inferred offline GPM, production RP or cross-desktop support. |
| W05.03 hardware signing | Dedicated hardware signing is distinct from factor-assisted software custody | Dedicated in-device CEC signing/proving remains unqualified and outside this seam. |
| W05.05 portability/current recovery | [S09](https://github.com/echo28303/cec-support/blob/28f3fccf7578bf9b701734acaffa5c1b40f5ff92/reports/CEC-W04-W05/S09/SUMMARY.md) Linux original-master recovery, allocation7, covered-owner quote/cold reopen; S10 hardware complete-set readback, destination custody, Catalog and Restore/FENCE/Start | S10 contact UNKNOWN; quote/healthy close/cold reopen incomplete. Windows/macOS and cross-desktop recovery deferred. S09 does not complete distinct S10 state. |
| W05.06 failed authentication | S03 actual absence/Escape; S04 cancellation/unavailable selected credential/final-method refusal/surviving alternate access; S02/S10 late-result checks | Preserve only still-valid state; later lock wins. Unknown causes cannot be relabeled cancellation, nonexecution or rollback. |

W03's [pinned reports](https://github.com/echo28303/cec-support/tree/0e7a43070b7642e08412ec2ea4ce107de3f30b92/reports/CEC-W03)
retain the distinct decisions: W03.01 protected DevV1 root/hardened financial
branches; W03.02 independent purpose/lifecycle authorities; W03.03 fixed versioned
derivation/allocation/discovery; W03.04 **B** fixed grants plus reusable account
view; W03.05 guided scoped replacement; W03.06 protected portable recovery without
raw-secret UI. Local protection, Catalog and master recovery now have the later
W04/W05 surfaces above. Permanent namespace/enrollment freeze, external crypto
review, all-origin viewing/balance, copied-key revocation and whole-root response
are not implied. Root alone still cannot recover independent factors or private
validator signing history.

W03 S08's native independent-root P/Q case remains historical: source
`ddd9d1f37db27fcf8894f24447a4710703f1a327`, support
`88d98d0f580932c12158207d054c5da84bfe6e87`; 37 CEC + 37 NAM01, fee 1, inclusion H28,
financial F30/signed R31 and eligible recipient/change outputs. Its selected
success and exact lost-reply reconciliation did not discharge other assets,
bonds, old destinations, factors or unknown obligations. Related VIEW, DPoS and
swap reports retain their own cuts and qualification; this document does not
predict or complete an independent campaign.

The retained **W04/W05 S10** tail is exactly **`unknown / QUERY_COMMAND / no_payload`**.
The stopped receipt audit passed: the original encrypted receipt authenticated
and all **253 destination file contents were unchanged**. That cannot prove
VerifyContact never executed or diagnose IPC failure, timeout, invalid reply or
managed-call failure. Completed original-owner/FENCE state remains retained.
Its original process ended under SIGTERM (-15); quote, healthy close and financial
cold reopen are **NOT_RUN**. Original S10 native outcome remains **PARTIAL / FAIL**,
and its allowance expired. There is no runnable W04/W05 S11 query/retry/renewal procedure.
Preserve its request/receipt, saved set, destination custody, original immutable
worker/proof identities, private failures and completed durable recovery.
S09 R1/R2, S08 R5 and first-key enrollment uncertainty remain separate and retained.

| Deferred work | Required later evidence/authority |
| --- | --- |
| S10 original contact UNKNOWN | Diagnose/reconcile the exact original request through a currently valid supported path. Preserve unknown receipt, original identity and obligations; no inferred nonexecution or replacement request. |
| S10 quote, healthy close, cold reopen | New specifically authorized bounded work with valid current admission. Expired continuation/deadline is ineligible; historical S09 success does not complete S10. |
| Linux lock/sleep | Observed real events through the selected subscription while a factor is genuinely pending, with revocation and late-result behavior. Injected enums/startup alone cannot qualify delivery. |
| Windows/macOS/cross-desktop | Actual factor, filesystem, process, lifecycle and IPC adapters plus source-denied complete-set restore/protected reopening on every claimed desktop. Portable bytes do not establish interoperability. |
| Camera/mobile/other providers/dedicated hardware signing | Their separate supported scope and qualification; current unrun/unsupported states remain. |
| W03 whole-wallet/root compromise response | Separate authenticated coverage and outstanding obligations. A selected payment, protected transfer or method removal cannot remotely revoke copied keys/backups. |

Further native qualification must follow the [test-efficiency runbook](../test-efficiency.md),
retain fresh locked audits/current authority/corruption/accounting/response/WAL
safeguards and verify matching immutable worker/source provenance. A source commit
does not update a frozen executable or historical proof binding. No production
activation, public validator operation, real-fund use or arbitrary new run is
authorized by this handoff.

<a id="s05a-restore-wallet-caller"></a>

## W06–W10 S05A Restore wallet caller

Use [RestoreOpening](../../crates/cec-wallet/src/native_restore_staging.rs) before
prompts and register its lifecycle endpoint, including the inherited desktop
relay where selected. `begin_inspection` takes no destination. Supply
independently retained `RestoreExpectations` and the package credential to
`prepare_saved`. Inspect publishes captured rows and performs no destination
operation. Use a trusted picker and `select_destination` on that same preview
before showing the exact native capture/destination/password-slot consent.
Confirm independently enrolled destination protection with `confirm_password`.
The host must conceal previously copied personal DTOs when revoked. Keep
native consent and expectation bytes inside the trusted native boundary.

Cold reopen uses `begin_existing` and `open_password` with destination protection
and compatible installed validators. The selected marker supplies lookup claims
that protected Vault opening authenticates. Bind a separately configured network,
configuration, profile and genesis using `with_context` when the trusted host
selects that context. Exact candidate resume reuses the original saved input and
expectations via `prepare_saved` and `resume_password`. Retain the operation
before staging and compare it through `require_original_operation` when
reconciling a lost reply. `source_identity` reads back the authenticated original
and ciphertext identity for that same staged job.
`progress` is pure; `personal_records` is an intentional S02 allowlisted view.
`set_paused` and `declare_possible_exposure` persist local job facts;
`recheck_saved` performs one explicit unchanged local acquisition while unpaused.
The latest acquisition result never erases already authenticated capture facts.

Show captured metadata/material separately from unknown current dependencies,
later inventory, obligations and exposure. Every row remains financially unusable
and activation pending. No recovered S04 policy, monitoring, sweep or implicit
continuation is enabled. See the [backend boundary](W06-W10-BACKEND.md#s05a-inactive-v3-destination-custody).
S05A is not S05 financial completion. S05B supplies the supported composition
below; S06 retains explicit financial continuation review.

<a id="s05b-supported-account-recovery"></a>

## W06–W10 S05B supported account recovery

Register both restore and Catalog lifecycles before prompting. Use the authenticated
`StagedRestore` with `CatalogOpening::begin_staged_recovery`, a separately selected
continuity companion/opener, current destination credential and enrolled service
transports. Confirm the existing exact `preview_recovery`/`recover` action separately.
`resume_staged_recovery` selects only an original initial local candidate;
`open_staged_catalog` reopens selected custody. Resume a signed RECOVER through its
existing original-request journal. A lost reply never authorizes another transition.

`preview_staged_owner_restore` takes the intended Derived path, pinned validators,
current Catalog decision and transports, original owner operation and exact restore
request. It obtains original capture expectations from protected staged custody,
rechecks current provider authority at admission and returns `MasterOwnerRestore`.
Fresh destination authentication admits the existing Restore/FENCE engine.
`RecoveredMasterOwner::{recovery_report,configure_runtime,recovery_readiness,open}`
provide native execution inputs, explicit current input/inventory evidence and the
ordinary recovered wallet. Keep execution paths out of renderer DTOs.

Start remains a separate exact policy choice. Its checkpoint includes actual
current history, supported encrypted workflow/reservation inventory and policy
generation. The backend checks the same admitted cut before constructing an actor.
Unknown, incomplete, unreviewed nonempty and unsupported work prevents startup,
including cold/direct owner entry. Display flags cannot authorize this boundary.
The supported clean account can obtain an ordinary nonzero quote; no continuation,
monitor, replacement, reservation release or S04 policy activation is implied.

`read_staged_progress` explicitly loads retained progress; `refresh_staged_progress`
explicitly acquires current provider evidence and returns a new Catalog session.
`progress` remains pure. Show each missing sibling and shared gap, captured and
last authenticated/attempted cuts, restore-job pause and suspected exposure.
`SelectionRetained` describes historical FENCE/history progress; obtain fresh
`recovery_readiness` and exact Start before use. Whole-wallet coverage can remain
partial while the separately supported account is ready. ImportedViewing remains
viewing-only and unsupported complete-set/imported-spending routes stay guarded.

The Linux S11 adapter binds the Catalog lifecycle to the authenticated parent
before collecting a credential. `open_staged_catalog` can select an interrupted
progress candidate only after the native Vault authenticates its identity and
validates that the exact update changes progress alone. When recovering Catalog,
`recovery_status` distinguishes the original awaiting consent, a signed pending
original, and a selected child that needs a fresh Current check.
`refresh_staged_writer_progress` joins current account labels and the exact
challenged writer cut to the same retained observation.

If owner preparation was interrupted before its local Vault selection,
`open_staged_catalog_with_owner_recovery` accepts the independently installed
original identity. Its candidate must append precisely the covered account's
bound owner record. Other candidate types and changed fields stay guarded.
Warm original account recovery checks the installed receiver endpoint artifact
and independent archive opener through `ReceiverRestoreTrust`. The original
kit checker remains part of the durable Restore binding. Receiver archive
opening is confined to the S11 protected workspace. The completed cold
route reads the same adjunct under destination protection.

Release Catalog's promoted child lease before the account preview opens that
same Vault. Reacquire current authority across native Restore/FENCE admission
and use `MasterOwnerRestore::reopen_original` for a retained operation. Reopen
requires the original operation, allocation path and selected destination in
protected custody. A new application process still acquires current provenance,
funding and obligation readiness and reviews its own exact Start.

## S06 recovered original review caller

For supported pending contact payments, use
`RecoveredMasterWallet::recovered_observation_preview`, approve the distinct Start
action, then `start_recovered`. This opens the sole owner with observation-only
admission enforced before scheduler work. Ordinary `recovered_start_preview`
still requires an empty or authenticated completed supported inventory.

Load the same location-bound `RuntimeClient` and `RetainedCommand` created at the
destination. `query_original` observes the exact command.
`review_original_contact_payment` acquires fresh owning evidence; display only
`recovered_operation_view` and `recovered_operation_acquisition`. Keep the evidence
cut, verified height, pending siblings, restrictions and last acquisition failure
visible in Simple mode. Failed refresh does not turn last authenticated facts
into fresh facts. Unsupported/missing records and incomplete inventory stay
guarded; UNKNOWN never means absent, failed or safe to resend.

After an explicit native choice, call `approve_recovered_operation` and
`continue_recovered_operation` with that opaque review and the same client/original.
Generic `preview_command` cannot approve the specialized continuation. The
managed join revalidates the attempted original and the backend revalidates the
exact selected cut under its writer lease. One approval covers only the selected
existing workflow and its required finalization. Poll/query the same original
after reply loss. Do not repeat Confirm, refresh its quote, move retained client
files or infer permission from a persisted review record. A terminal original
returns observation without another effect.

`configure_runtime` preserves a caller-selected later history fetch target while
using the saved authenticated restore height as its minimum. A requested target
is DATA: only the existing downloader, signed replay and current/private-floor
checks establish a later verified height. Completed Restore reopens its original
Selection and FENCE; it does not make that historical height a permanent cap.
Keep a real transport UNKNOWN distinct from refusal. Query/review the exact
retained original before showing its owning stage; an ACK or quote alone does
not establish an input reservation or a completed payment.

The view exposes exact integer strings, intended recipient/asset/context,
observed financial state, eligible effect and opaque evidence cut. It excludes
paths, private inputs/witnesses, proof bytes, grants and master identifiers.
Lock/revocation denies new admission and late private output; the host conceals
copied views. It does not undo durable effects, release reservations, clear
exposure, unpause the parent restore job or restore S04 policy. Selected support
is request-unlinked ordinary contact Payment; staking/swaps and other unsupported
families remain guarded rather than silently omitted.

The restricted command-to-effect map is:

| Command | Recovered observation admission |
| --- | --- |
| Status, exact supported CommandStatus / contact Query, contact Activity, RecoveredOperationReview | Read-only owning observations; unknown families remain guarded |
| RecoveredOperationContinue | Ordinary effect, requiring fresh exact native consent and backend revalidation; authenticated terminal original returns observation |
| ReceivedSpendability | Read-only, restricted to the original selected by the live approved workflow; cold review uses terminal evidence and recovery readiness |
| Quote, Confirm, generic contact Continue, Sync and unrelated controls | Denied in observation mode |
| Staking and swap commands, including generic queries | Unsupported here; no verified side-effect-safe adapter is selected |

S06-R2 distinguishes an authenticated retained workflow (`intent_retained`) from
an authenticated native intent and input locks (`preparing`). Query the exact
original after UNKNOWN; neither state authorizes repeating Confirm. An explicitly
reviewed Continue can prepare that same original before proof. The R2 fixture
exercised this preparation, held its real reservation and cold-reviewed it with
zero automatic proof/network work. Its genuine proof/payment/terminal acceptance
remains BLOCKED; see support `reports/CEC-W06-W10/S06/FOLLOWUP-01.md`.

Recovered runtime configuration removes inherited foreign recipient routes and
derives its one self-route from authenticated destination enrollment and receive
ciphertext. The original payment's locator must match; a different or missing
recipient dependency remains guarded. This does not qualify arbitrary recipient,
staking, swap or request-linked continuation.

S06-R4 retains this same review/approval/Continue contract and one stable original;
it adds no automatic monetary admission. Its recovered self-recipient enrollment,
ciphertext/locator, endpoints and capacity are validated before Confirm, and the
effectful owner freshly revalidates them on Continue. An explicitly approved
preparatory hold is counted separately. UNKNOWN preserves the exact protected
request/receipt/terms and encrypted reservation; failed cold or Confirm phases
cannot be replayed to create or refresh an original. Only the exact owning
original can be queried or freshly approved for continuation. Completion-reply
loss follows durable completion; repeated taps and destination-only cold opening
must recognize the same terminal transaction without another proof or fee.
The finite bootstrap signer carrier and three conditional pre-payment roots are
harness authority, not caller capabilities. See the separate S06 FOLLOWUP-03
result; earlier failed/UNKNOWN history and unsupported siblings remain visible.

The original Confirm runtime reconciles UNKNOWN through typed `query_original`,
validating that operation against the protected original attempt. It must close
before opening a fresh observation-only runtime for recovered-operation review.
Trying that recovered-only review in the ordinary runtime is a guarded refusal,
not permission to re-Confirm. R4 demonstrated this distinction on one retained
original; its later signed-checkpoint fixture defect leaves monetary acceptance
BLOCKED (FOLLOWUP-03), despite genuine proof and zero-effect observation.

S06-R5 preserves the same review/Continue API and source-denied observation flow.
The finite native fixture now certifies the exact candidate and validates its
complete ordered checkpoint proposal before signing. Candidate admission,
certification, signature, authenticated replay and terminal publication are
separate facts. A timeout preserves the same original and locks; an identical
retry reconciles retained stages without another proof or signed height. Native
fee evidence uses finalized payment/fee-consumption/reward records, with subsidy
separate. The wallet still independently owns output eligibility and terminal
locks. See support `reports/CEC-W06-W10/S06/FOLLOWUP-04.md` for actual acceptance;
whole-wallet coverage stays PARTIAL; that R5 selection did not include S07.

For R5, avoid serially polling both original Query and full review: both acquire
a complete recovered checkpoint audit. Use ordinary Status only as a readiness
hint during an already approved tail, then acquire the owning native review.
Keep UNKNOWN/request bytes and locks intact. A fresh Terminal review requires
no new approval or Continue; exact-original queries recover the completed
transaction. Response-delivery waits for recovered Review/Continue and ID Query/
CommandStatus are 180s/362s; these do not renew any approval or financial horizon.

The selected R5 normal-library consumer demonstrated the completed-original
query/reply-loss/repeated-query path and a separate healthy cold terminal opening,
with zero additional effect jobs. This qualifies the bounded self-payment path;
whole-wallet recovery and unsupported families remain incomplete.


## Known Access local evidence

Use the ordinary `cec_wallet::native_session` APIs, with normal
`wallet-accounts-candidate,pndr-local-network-candidate` features. The executable
caller is [native_known_access](../../crates/cec-wallet/tests/native_known_access.rs).

1. Under an authenticated `Session`, call `acquire_known_access` with CURRENT,
   pinned `ExchangeCheckers` and optionally the prior opaque observation from
   this same session. This is the explicit bounded filesystem/KDF/offline-helper
   boundary. A failed credential check refuses the request before reading
   records or returning any prior facts. Existing owning crypto validators
   may use temporary private validation scratch. The read leaves retained
   wallet and exchange state unchanged and performs no import,
   reconciliation, resend, Catalog inventory, cleanup, provider request or
   financial work.
2. Call `authorize_known_access_publication` immediately before publishing the
   acquired/cached frontend facts. This explicitly samples CURRENT and lifecycle.
   A stale CURRENT refuses and invalidates cached publication. Hosts must notify
   the existing lifecycle endpoint on Lock/configuration changes and conceal any
   previously returned frontend data. Pure rendering cannot detect an unobserved
   external filesystem change: sample this gate again before publishing cached
   facts after such a change. No new host watcher is supplied.
3. `known_access_view` and `known_access_detail` perform only in-memory
   lifecycle/session checks under the authority mutex. Repeated rendering does
   no I/O, helper launch, KDF, clock-source sampling or mutation. Detail returns
   original request/capture/generation references and bounded actual account
   owner/context, never native record structs.
   Do not treat returned references as grants or stable peer identities.

The safe view carries fixed role, direction, bounded account origin/context,
installation-scoped opaque references, evidence stage and coverage flags.
Raw QR/carriers, opening identities, destination tokens, credentials, native
paths, trust objects, personal contents and public root identifiers are absent.
Keep `limitations`, completeness, failed-refresh, limit and omitted/uncovered
scope fields visible even in Simple mode. There are no role or device controls.
`observed` is an acquisition cut, not a guessed historical sharing timestamp.
Serialization omits monotonic clock values; the host must retain/display cut
freshness explicitly rather than labeling cached data current.

A missing result without a prior fact remains pending: material may already
have been installed. A refresh that loses a known original preserves its last
authenticated facts at their original cut and marks coverage unavailable. That
retention is authorized only inside the same live session, never across Lock.
Cold open requires fresh authorization and acquisition. Standalone backups and
imports have no inferred pairing attribution. Sender and receiver observations
remain independent even if a test can inspect both.

The adjacent normal-library caller
[spending_known_access](../../crates/cec-wallet/tests/spending_known_access.rs)
exercises genuine SelectedSpending import, owning material reopening, and a
receiver-only cold process. Its independently prepared original comes from
[the S07-R1 fixture](../../crates/cec-wallet/src/wallet_w06_w10_s07r1_fixture.rs),
compiled separately with `local-fault-tests`. The consumer itself uses only the
normal features above. A real pinned archive worker is required; the viewing-only
caller's intentionally unused archive placeholder cannot validate spending.
The receiver-only namespace also needs the public `ldd`/loader libraries and
`bwrap` used by the owning checker, plus private tmpfs `/tmp`, `/dev/shm` and
validation scratch. These are offline validation dependencies. Source custody,
source credentials, separate source kit files and service sockets stay absent.

[The bounded launcher](../../scripts/wallet-w06-w10-s07r1.py) selects only the
exact purpose-bound `.local/w7r1` logical route in an absent owner-only tmpfs
output. It reuses unfunded setup, two genuinely signed bootstrap blocks with
authenticated 12000-ms cadence/five-block epochs, original enrollment/protection
and saved-kit readback. It finishes the signer and stops setup services before
starting the consumer in a separate process namespace. Select current immutable
roles and the separately built normal consumer before invoking it; `--check-only`
verifies source/role/isolation inputs without starting setup. Failed outputs are
retained, and a possibly admitted operation must retain/reconcile its original.
This fixture grants no payment, Restore/FENCE, writer handoff or S08 execution.

## W06–W10 S10 setup composition

Create, saved FullWallet Restore and Add from another device are distinct selected
purposes. Keep their original setup identity, destination protection, allocation
or import lineage and complete immutable network/configuration/profile/genesis
context. Recognition is advice only: it cannot choose a role, authenticate a
sender or establish its own trust anchor. A label edit belongs to the existing
Catalog/personal owner and cannot replace committed allocation bytes.

The setup coordinator composes the existing custody and native owners. Custody,
original recovery enrollment/protection, receiving readiness, portable-copy choice,
inactive material and later financial readiness are separate facts. Completing
local setup grants no writer or financial authority. Restore retains the actual
`StagedRestore` lifecycle owner; Add preserves the independent receiver root and
imports through the paired exchange owner without allocating a derived account.
A current FullWallet does not implicitly contain the separately protected
`PNDRW09EV1` / `CECRXE01` receiver endpoint adjunct.

Persist intent before dependent effects and reconcile the original owning request
when a reply or setup-record publication is lost. An unavailable query or a
missing initialized record cannot restart Create. There is no cross-store atomic
commit guarantee. Setup pause is durable and distinct from financial Pause/Resume;
a host turn cannot clear it, unlock custody or replay sensitive consent. Recheck
current access and lifecycle before publishing private results. Cached progress
is a pure view of authenticated facts at their recorded cut; explicit acquisition
owns I/O and may report unavailable dependencies without converting them to zero.

Portable FullWallet-copy verification may be explicitly Postponed. S03 owns saved
and verified facts; the setup surface cannot invent those facts or impose a new
ordinary receiving/spending prerequisite. Setup `Saved`/`Verified` advice means
at least one owning saved/verified copy observation at its original capture,
not verified coverage of the latest wallet. Use S03's per-copy view for exact
capture, generation, personal scope, failure and last-success facts. Mandatory original kit/card semantic
CheckKit, PNDR protection, current history, factors, endpoint evidence and writer
safeguards retain their own gates. Use the actual receiving sink only after those
owning checks. An optional next-action suggestion dispatches nothing and grants
no public enrollment, acquisition, swap or payment authority. Visible network
switching is W06–W10 S11, a separate owner joined in S15 above.

The S10 report in support `reports/CEC-W06-W10/S10/SUMMARY.md` records actual
fresh integration, reused component evidence and any incomplete acceptance.

### Password Create in the ordinary Linux desktop

The installer selects the exact local path, password slot, installation digest
and authenticated `AccountContext`. `NativeSetup::begin_password_create`
persists the inert intent with those bindings. `open_password_create` requires
the same path, slot, installation and full tuple even before network
initialization. `created_route_ids` supplies the
stable command and backend IDs for the installed `CreateWallet` and
`AccountBinding`. Only `create_root` can create custody. An attempted original
uses `open_created_root` with current authentication and its retained marker.
`SetupProgress::initial_allocated` reflects the original owning receipt;
`context_pending` reflects the owning initialization record.

Bind setup to the native desktop subscription before the first operation and
register the exact `begin_created_wallet_opening` lifecycle before a wallet
credential prompt. `attach_created_wallet` authenticates the enclosed initial
allocation, network selection and original request, and opens the wallet,
account route and optional-copy owners. It starts zero actors or services.
Handle desktop revocation and renderer retirement on both lifecycles.

`save_recovery` checks the selected saved kit and card before publishing their
owning completion. `acquire_created_receiving` verifies the actual original
account, mandatory checks and current authenticated policy before retaining
the Receiving stage. The returned `ReceivingDetails` uses the ordinary scoped
Receive publication. Earlier receiving observations omit the signed package
and its bundle metadata. Local completion and policy validity remain separate
from service availability, endpoint evidence and writer rights. A completed
cold opening reads its exact saved original without rerunning protection.

### Managed payments from the installed Derived wallet

For an admitted isolated managed installation, keep the `NativeSetup`,
`NativeWallet`, `Session`, `NativeNetwork` and `AccountRoute` returned by the
ordinary setup and opening path. Continue to authenticate installed setup
through its independent installer digest and signed checkpoint history.
The [operational installation contract](GUI-S27-OPERATIONAL-INSTALLATION.md)
requires the distinct `InstalledSetup::load_operational` entry with an
independently selected instance and issuer. The older
[managed installation contract](GUI-S18-MANAGED-INSTALLATION.md) retains its
recorded purpose and placement.

For a V2 installation, call `InstalledSetup::review_managed_start` with
the installed setup and current wallet, session, network and account route.
Present that exact review and retain its native handle for the active
Health workspace. After explicit Start consent, pass the same scope and
review to `InstalledSetup::start_managed_reviewed` with the host's
revocation check. Native admission rechecks completed setup, current
custody, Direct policy and the reviewed receiver evidence or service term
before enabling the managed client. A failed post-Start currentness check
revokes the wallet and joins the runtime.

In an operational installation, show the reviewed initial or successor term,
the provider funding facts and the authorization fingerprint. The native
application authenticates the current signed cut and its ancestry at Start.
Independently joined cold services reproject only the needed temporary worker
inputs. Keep the durable `runtime-client` command and receipt records with the
original protected owner.

Start grants access to the ordinary scoped acquisition path. Use the managed
client with native Sync, receiving discovery, balance, review and Activity
owners. Publish balances only with the required signed and private cut.
Lock or Close through the existing native lifecycle. A cold reopen follows
the same installed selector and later explicit Start. Query any retained
outgoing original through its existing Activity or original-lookup owner.

For an installed renewed connection, Receive may separately review and retain
the [public receiving successor](GUI-S18-MANAGED-INSTALLATION.md#issue-the-installed-owners-public-receiving-successor).
`acquire_receiving` and `acquire_receiving_read_only` select the authenticated
retained policy. Publish its metadata through the normal native Receiving
view and wrap its exact history with `encode_complete_receiving` for deliberate
Copy. An independent caller can check the copied envelope against the trusted
exact predecessor using `verify_complete_receiving_successor` before any
separate payment review.

### Local password replacement for an installed Derived wallet

Use the attached `NativeSetup`, `NativeWallet` and current `Session` from
the original installed Create. `check_created_password_change` qualifies the
completed receiving-stage owner and the original `INSTALLED_PASSWORD_SLOT`.
The trusted host authenticates CURRENT with `authenticate_created_password`,
collects the new password and confirmation in native dialogs, and assigns a
fresh native original ID. `preview_created_password_change` stages that exact
slot replacement. Use `method_display` for native review and `cancel_method`
on cancellation. After express consent, `change_created_password` checks that
same installed owner and review and reauthenticates CURRENT through
the native method owner. The desktop admission callback runs after the exact
one-use grant is consumed. An expired or otherwise refused prospective review
discards the staged password. Once admitted, the desktop retires the owner
even if it can no longer publish the reply. A failure with the authenticated
predecessor still selected and no pending candidate has no replacement effect.
An unverified selection or retained candidate needs guarded reconciliation.

The vault verifies the candidate with the proposed password and selects it
durably before the change returns success. The old wallet and setup sessions
are retired. A fresh ordinary opening authenticates the newly selected CURRENT
and verifies the same installed intent, original allocation and account. The
setup anchor binds the retained intent and underlying original, so a legitimate
change in configuration generation does not require a new setup or allocation.
The vault replacement leaves original recovery and copy records in their
existing scopes. Fresh receiving and copy observations continue to use their
own verification rules. Independent backup packages retain their own passwords
and verification cuts.

For a lost successful reply, open the same installation normally with the new
password. A pre-selection interrupted candidate guards normal opening. The
trusted method continuation accepts only the retained exact mutation,
predecessor generation and original proposed bytes after current credential
verification. The installed desktop does not expose a raw continuation action.
Neither opening nor replacement grants an owner runtime or financial approval.

### Backup from the ordinary installed Derived wallet

At normal Unlock, collect an explicit local recovery observation from the
authenticated custody and attach the existing `CreatedWallet.copies`. Render
the retained inventory and copy facts through their pure display APIs. The
source is the selected installed original, with separate histories for setup
protection, copy verification and current receiving policy.

`check_created_backup` binds the completed native setup, current selected
session and its exact retained Create route. The owner must be stopped.
A retained runtime, writer or incomplete cleanup requires deliberate native
Close and joined cleanup before fresh Unlock. This check needs no current
receiving or chain observation. Use the same original `CreateWallet` as
`Some(&request)` in preparation, export, exact readback and registered-copy
resume. The composed owner authenticates its original allocation and existing
checked kit/card, then independently validates the captured bytes with pinned
offline checkers. A genuinely never-created personal store contributes its
authenticated empty snapshot. Existing personal stores supply their exact
captured revision and refuse missing or corrupt initialized data.

`prepare_composed_saved_copy` holds an exact native preview in memory. After
user consent, `register_saved_copy` durably retains its encrypted continuation
and Prepared record before export. Cancelling the review drops the private
preview without writing its continuation. Pass the independently selected
checker/workspace and scope helpers through the saved-copy flow. Derived kit
checking requires a private tmpfs workspace and an offline archive executable
that supports original-factor checking. A Saved row records the original
capture. Its successful verification and any later failed observation remain
distinct, and restoring the captured material uses the independent inactive
staging path.

### Financial recovery of one installed account

The S25 isolated profile selects the original installed account, two Catalog
providers, the original factor checker, and distinct reduced receiver and
archive workers. It uses the DPoS S06 local chain with 12-second blocks and
five-block epochs. The installed wallet takes its original payment deadline
from the authenticated installer selection. Recovery checks the exact
original kit and its retained service scope.

The compatible profile carries a 1,800-second original action term. The
separate 2,400-second evaluation profile uses a fresh genesis and a closed
marker in the signed S25 binding. Run18 used that marked 2,400-second
installation. The existing managed installation, funding, and provider
contracts require the exact matching term and fresh evidence before the
first payment. The signed chain observation retains its independent
500-second window.

Recovered Start has its own opening deadline. The admitted actor uses the
unchanged original kit term for ongoing work and local submission, bounded
by both verified provider grants and the current clock. Each history or
discovery operation remains limited within that term. The chain observation
has its own signed validity and must be current at the financial cut. The
Run18 recovered selection carried forward the original absolute action
deadline. [S26 Linux plan and evidence](https://github.com/echo28303/cec-tauri/blob/codex/tauri-gui-s26/docs/WALLET-IMPLEMENTATION-PLAN.md)

The independent S25 funding helper keeps its protected payer term at 3,600
seconds. The signed initial-funding mandate limits this exact payment's
service requirement to the authenticated recipient term through proof and
protection. That recipient term is 1,800 seconds in the compatible
unmarked profile and 2,400 seconds in the marked Run18 installation.
A stopped payer can authorize Continue for the same approved original only
after its owning audit proves the exact Prepared reservation and confirms
absence of proof dispatch, outbox, and possible exposure.

Before a funded capture, stop and join the installed owner. The completed
Create route can open the original Catalog for explicit enrollment or check
both original provider decisions. Release this Catalog owner before opening
another exclusive user of its Vault. A Catalog enrollment that changes
CURRENT retires the selected wallet presentation. After fresh Unlock, save
and check the encrypted companion with its independently protected opener.
The verified FullWallet v3 package, independent restore record, backup
password, and Catalog material have separate custody requirements.

Stage the original account through the destination's own protected wallet.
Native Catalog RECOVER and account Restore/FENCE require distinct reviews
and current paired authority. The supported recovered owner checks the
original account, signed replay and private cut, obligation census, and sole
writer before a separately authorized Start. The selected CEC payment then
requires independent recipient acceptance and exact native financial review.
On reply loss or cold reopen, use the retained payment original and its
durable result. Native authorization for additional effects always requires
an independently admitted operation.

This contract covers the selected local Derived account and the surviving
authenticated services needed for its recovery. Other account types and
broader deployment have their own contracts.

## W06–W10 S11 network view and routing

Use normal `wallet-accounts-candidate,pndr-local-network-candidate` features on
Linux. `native_network` is the trusted native caller; descriptors, account handles,
passwords, input trust and runtime endpoints never come from renderer JSON.

1. Select independent `InstalledNetwork` descriptors and a qualified
   `ReleaseDefault`; construct `NetworkConfiguration`. Open the installation's
   authenticated allocated custody and `NativeNetwork::open`. Then open a fresh
   `NativeWallet::begin_open(...).open_methods(...)` session and `attach_native`.
   This local method session starts no actor and supplies no financial readiness.
2. Authenticate each account's actual custody with `AccountRoute::authenticate`.
   Save those opaque handles in native code; no synthetic root/receipt dictionary
   replaces the Catalog check. Initial derived allocations are supported; imports
   remain explicitly unsupported. A separate account custody is allowed but must
   be authenticated independently. The installation session owns saved private
   drafts; the specific account session owns its approvals.
3. Explicitly `enable_testnet` when appropriate, then `select(operation, id)`.
   Retain the operation ID across uncertain writes. No service readiness or
   financial callback is called. `cached_view` exposes convenient choices and
   unavailable selection, including in Simple mode; it does no I/O. Account facts
   remain loading until explicitly acquired by their existing owner.
   Retrying a completed operation acknowledges its original intent and preserves
   later selected state; use a new operation ID for a new deliberate selection.
4. Capture a fresh `token` before asynchronous acquisition. Publish only through
   `publish(token, ...)`; its closure must not reenter native authority. Tokens
   cannot be reused after A→B→A, draft edits, config/visibility changes or Lock.
   Call `sample_current` before presenting cached facts, and deliver lifecycle
   events to the installation session and all open account sessions. A pure cache
   cannot detect an external CURRENT change that the host has not sampled.
5. `edit_draft(token, account, id, parent, revision, fields)` is an explicit edit.
   Keep every original row on mismatches. `inspect_inputs` yields bounded advice;
   only an explicit route selection followed by fresh validation can proceed.
   `prepare_batch` joins exact stored input bytes/payment terms and complete batch
   validation to the owning account wallet/session. Obtain ordinary
   `NativeWallet::approve` for its preview; `approve_batch` rechecks validation,
   context, revision, token, session and expiry, then consumes this local approval.
   `PreparedBatch::quote_request` is DATA for the existing quote flow, not a
   payment grant. No batch method dispatches even one row.
6. Retain/open original routes through `retain_original`/`open_original` with
   their exact account, state directory and socket. Route handles own their
   original clients independently of visible selection. Never copy request files,
   derive an endpoint from a page or backfill an old missing route. Offline S11
   retention is NOT_DISPATCHED DATA. Managed-original adapters retain their
   existing pre-IPC session/grant checks and query-versus-Continue distinction.
7. After local write uncertainty, close and use `open_saved` with fresh custody
   authentication and the exact original operation ID. Then attach a fresh native
   session. No live consent survives; no alternate empty store or regenerated
   account is a continuation. Unsupported/missing/corrupt state remains guarded.

The [backend contract](W06-W10-BACKEND.md#w06w10-s11-local-network-routing)
defines installed-descriptor trust, input restrictions, lifecycle scope and
local-only recovery limits. Debug/status omit private draft bodies, contexts,
endpoints and credentials. Host-owned acquired private values must be concealed
on Lock. Existing setup jobs keep their own immutable purpose/context; network
selection never advances or resumes them. S11 actual results are recorded only
in support `reports/CEC-W06-W10/S11/SUMMARY.md`.


## W06–W10 S12 pre-genesis development DATA

Use the [pre-genesis draft](PREGENESIS-RECEIVING.md#development-model-and-exact-format)
for the Linux `wallet-accounts-candidate` static development API and exact bytes.
A trusted normal-library consumer constructs independent synthetic
`DevelopmentExpectations`; `DevelopmentDescription::decode` yields untrusted DATA,
and `validate` checks the complete expected binding. A consistent result reports
non-enrollable, control/launch/financial status unestablished. Display it only as a
development description; no ReadyToReceive, enrollment receipt, launch-recognized
state, installed network or account route follows. No setup/submission hook exists.

Future UI must preserve brief explicit authorization and decline, the original
request/consent/destination and purpose-limited association, with no allocation
promise or automatic switch/unlock/spend. The draft defines the future transcript,
operator visibility, protected-material exclusions, independent enrollment versus
launch expectations and required recovery survivors. Its G1–G7 register leaves
permanent decisions OPEN and public execution DISABLED. S13 control/trust/delivery
and S14 launch/allocation remain conditional; S12 implements neither. Existing
ordinary receiving, S11 full-context and saved-kit/protection guards remain owned
by their existing callers. Whole-wallet recovery remains PARTIAL.

## S15 supported coverage and next-plan boundary

The [backend map](W06-W10-BACKEND.md) records current finite capacities and their
exhaustion behavior. Treat limits as limits: preserve incomplete Known Access
enumeration, pending copy-policy work, exact original records and unavailable
results. Encoded S11 aggregate size can exhaust before raw draft-body size.
Do not add silent truncation, pruning, a reset-to-empty fallback or retention
deletion. Counts/revisions/heights keep their checked native integer widths;
payment amounts/fees use the exact units and wire rules above, never floating
point or an unchecked JavaScript-number conversion.

Recovery coverage has distinct exclusions:

- `PNDRW09EV1` / `CECRXE01` receiver endpoint evidence is a separately required
  protected adjunct. FullWallet v3 does not implicitly carry it, and static
  evidence cannot replace current provider/history/writer checks.
- S11 drafts, selection and original-route records are local-only. The S15 child
  reopens that same installation; it does not prove portable recovery of them.
- S08 is bounded manual encrypted-file sync of six personal families, not an
  automatic delivery service. Appearance/preferences/local security, approvals
  and financial writer authority are not synchronized.
- S04 retains one approved destination and its supported password relation,
  finite captured revisions and still-available credential requirement. There
  is no unattended unlock, deletion schedule or cloud retention manager.
- Missing imported factors, uncovered sibling accounts, validator private signing
  history, external-chain/swap recovery and physical factor/platform delivery
  remain separate gaps. Password/Linux evidence is not all-factor/all-platform
  qualification. Imported S11 account routes remain unsupported.

The existing [G1–G7 register](PREGENESIS-RECEIVING.md#prerequisite-and-decision-register)
owns the permanent receiving/control/enrollment/launch/delivery decisions and
their actual owners. W06–W10 S13/S14 remain **DEFERRED / CONDITIONAL_NOT_READY /
NOT_STARTED**; W10.04–W10.06's approved intent is unmet operational behavior.
The backend decision table names missing interfaces/evidence and reentry triggers.
Only a separately selected task after the relevant reviewed prerequisites can
resume them. No placeholder receipt, development DATA, commit or handoff supplies
approval. Inheritance stays owner-deferred; device retirement remains removed;
W11+ product implementation and a GUI are not selected.

Cross-branch DPoS/swaps/platform results mentioned here are inherited last-known
evidence at their cited cuts, not current closure. The original S15 target/main refresh
observed newer DPoS B06 work without importing it into that slice. The subsequent
owner-authorized main integration includes both implementations; the B06 section
above and its owning contract retain their separate evidence and admission scope. Preserve original failed
outers, w6s3/w6s5 and contact/control UNKNOWNs, reservations and closed allowances.
No main merge, testnet/mainnet readiness, public enrollment or activation follows.

## 2026-11-14 UTC — bounded B04 normal-caller continuation progress

The separately admitted [B04 local case](../dpos-b04-owner-recovery.md) has actual
source-denied FullWallet recovery and mature payout confirmation. **0048** also
passed same-original normal approved Continue: retained proof, exact payout
input, **500,037,998,869 atoms + fee 7**, actual durable receipt and
**H45/authenticated H46** inclusion with healthy child close. Its direct reply
was UNKNOWN and remains distinct from the later receipt/inclusion evidence.
The host must retain original/Continue identities and reconcile actual owning
state; missing replies do not appoint another payment.

**0049 recipient is running**, not PASS. Bob intake/onward, final accounting,
whole-case close/publication and handback remain pending; **5 + 4, D04 OPEN**.
This normal Rust caller evidence does not establish graphical-wallet or wider
W04/W05 acceptance, public-native consensus or activation.

0049 subsequently passed the healthy sender final Query for the same H45/pin46
TX, then failed Bob wallet.start before runtime-client/Discover on publication
Permissions/EXACT_BINDING. Imported original kit material has no writer authority;
retained committed original state and signed credentials remain. The narrow
original-route diagnosis has not executed a repair. Ordered runtime is STOPPED,
root-owned; Bob intake/onward and final accounting/close/publication/handback
remain pending. The 0048 PASS is preserved; **5 + 4, D04 OPEN**.

0050's checked Bob-only coordinator passed inventory and exited normally, but
wallet Start still failed before runtime-client/Discover: pending DATA finish
reached an operational guard while ReadOnlyOpen. Clean activation must continue
to refuse pending history. The exact history-finish join is under design/review,
not implemented/executed; prior monetary PASS results and sender Query cache
stand. Runtime STOPPED/root-owned, no onward or final handback. **5 + 4;
D04 OPEN.** Detailed scope remains in [B04](../dpos-b04-owner-recovery.md).

Roles 42 now carry the exact recipient history-finish correction, with static GO
including post-wait parent CAS, three corrected focused PASS cases and compatible
caller builds. The original setup-test failure/origins remain recorded; **0051
has not started** and runtime joining/intake/onward remain pending. Actual
selection has 20 role entries (two callers, 18 noncallers), not 21; aliases are
not executed-worker counts, store_test is provenance-only and engine/guard
NOT_RUN. No GUI/backend acceptance or handback follows. **5 + 4; D04 OPEN**.

0051 reached exact history publication/selection and actual Start/original
Discover delivery, then failed at parent cutoff before intake completion/healthy
close. Missing timing markers cannot establish pre-Start; empty Activity/Deferred
TRANSPORT_BUSY do not establish a DTO-shape cause. Preserve original Discover and
legitimate commits without financial redelivery. Approved stopped-endpoint cleanup
completed; runtime STOPPED/root-owned. Later Bob readback/coordinator correction
not executed; intake/onward/accounting/close/publication/handback pending.
**5 + 4; D04 OPEN.**

0052 passed Bob's same-original Discover observation, Sync/import and
spendability, three healthy normal closes, exact payout→H45/auth46→Bob note
CM/NF/amount. It did not redeliver Discover or erase 0051 FAIL. Scoped Activity
reply-class/coordinator-lifetime fixes have current positive evidence; broader
GUI acceptance remains separate. Onward/F47-H48/accounting/close/publication/
handback remain pending under finite same-case bounds. **5 + 4; D04 OPEN**.
See [B04](../dpos-b04-owner-recovery.md).

0053 retained the original protected onward Quote result but failed its generic
no-command-ID query collector before Confirm/proof/Submit; contacts closed
healthily, the Quote child did not. Proposed SDK same-receipt historical DATA
observation adds no IPC/re-Quote/currentness refresh and is not built/executed.
Preserve the original; ciphertext metadata is not a Quote-validity result.
0052 PASS stands, onward/final accounting/close/publication/handback pending.
**5 + 4; D04 OPEN.** See [B04](../dpos-b04-owner-recovery.md).

0054 passed same-original historical Quote observation and first Confirm with
healthy closes, exact Bob received note→H47/auth48 onward amount 500,037,998,862
plus fee 7/no change. The SDK observation adds no IPC/re-Quote/currentness renewal;
normal Confirm's fresh checks remain. 0053 FAIL is preserved separately.
Recovered intake/disclosure/accounting/close/publication/handback remain pending;
no broader GUI or final backend acceptance. **5 + 4; D04 OPEN**.
See [B04](../dpos-b04-owner-recovery.md).

0055 failed before normal child/first recovered Discover: collector selected
current rather than original historical receipt roster. Accepted H47/auth48
remains; no new header/action. Existing historical-tag resolver correction has
static GO/test PASS, private build running, genuine continuation pending. No
roster trials or relaxed certificate checks. Recovered intake/disclosure/final
accounting/close/publication/handback remain pending. **5 + 4; D04 OPEN**.

0056 passed historical receipt resolution and normal recovered Discover,
healthy close, with ONE exact incoming onward TX/root/NATIVE/amount Activity
match. Intermediate UNKNOWN replies are retained, not conclusive predicate
failure; no further reply-window change. Activity does not replace required
Sync/spendability/disclosure/status/final accounting/whole close. Those and
publication/handback remain pending; **5 + 4, D04 OPEN**.
[B04](../dpos-b04-owner-recovery.md) retains actual timing/receipt scopes.

## B04 selected backend closure — 2026-11-14 UTC

**FULL SELECTED B04 local-backend PASS**, normal Rust caller/actor, F47/auth H48.
Source-denied FullWallet recovery, original UNKNOWN attachment without resubmit,
mature payout, Bob receive/onward and recovered spendability/dedicated disclosure
all passed. The dedicated disclosure API projects validated TX/index/asset/
amount/commitment/context, not private openings or fake runtime records.

Preserve 0061 FAIL: Query finality did not retire Bob's aggregate pending=1.
Existing native-approved Sync at SAME F47 performs checked inclusion/atomic local
completion; SAME saved Status query then reports generation 8/F47/private47/pending=0.
Corrected 0062 PASS, 175.158811989 s/Rust 1 PASS includes actual Driver::finish/successful
wait, healthy closes and zero owned jobs/sockets. No original redelivery,
re-Quote/proof/Submit/header or guard relaxation. Final accountant retains four
live claims and carry 218, with Entry residual unbonded rather than added to Held.

**4 backend + 4 additional testnet outcomes remain; D04 OPEN.** This does not close
GUI/all-platform W04/W05, public Comet/native consensus, whole AT40/T02 release or
activation. Exact final financial/clock/lifecycle scope and retained failure
history are in [B04](../dpos-b04-owner-recovery.md#final-selected-result). Source/support
codex/dpos SHAs/readback and overall handback are supplied externally; no further
runtime invocation is required.


## W11–W15 S10 compact share caller

The normal Rust [`share_intake` example](../../crates/cec-wallet/examples/share_intake.rs)
composes authenticated share bytes, protected method-session intake, encrypted
unapproved drafts and a fresh-process reopen without a financial actor.
[`native_share`](../../crates/cec-wallet/src/native_share.rs) provides strict
215–278-byte `cecshare:1` encoder-ready text, complete receiving/v3 request
fallback and bounded `local:<opaque-key>` supplied resolution. It performs no
fetch, redirects, contact acceptance or network selection. Independently supply
intended recipient, full delivery Context, destination, payer and trusted time;
never populate these expectations from the code or resolver response.

Capture `NativeNetwork::begin_share_intake(wallet, session, account)` before
requesting resolution. Retain the opaque `ShareIntake`; use its `route` to suggest
installed contexts and `publish` to show unapproved authenticated DATA. Account or
network A→B→A, CURRENT, Lock and expiry invalidate late results. Every new intake
supersedes the earlier one. Restricted native requests additionally require
`begin_share_intake_with_trust` with the genuine protected payer. Imported identity
always needs separate exact S06 acceptance before any future Send action.

Opening is read-only. Explicitly select `save_share_draft` for a fixed request, or
`save_receiving_share_draft` with separately selected amount/asset/memo/fee. Handle
`Existing` by presenting resume/explicit replacement; never replace it implicitly.
`Replace` requires exact draft ID/parent/revision, and exact-operation replay never
rewinds a later draft. Reopen the same encrypted NetworkStore to recover full
original bytes. These envelopes are deliberately unsupported by existing
`prepare_batch`; no approval or financial route is created by saving them.

The [backend contract](W11-W15-BACKEND.md#s10-compact-sharing-and-deliberate-intake)
and [S10 report](https://github.com/echo28303/cec-support/blob/codex/w11-w15/reports/CEC-W11-W15/S10/SUMMARY.md)
state actual test/binary scope. This caller does not qualify a camera, OS handler,
GUI, public resolver, service availability, payment or receiver Paid writer.
Historical v2 readers/originals remain unchanged; the new share envelope explicitly
refuses v2 requests. Ordinary Lock remains strict; S11 installation privacy is described below.


## W11–W15 S11 privacy caller contract

1. Open/attach the normal protected `NativeNetwork`. Use `set_hide_amounts` for
   installation-local ordinary display privacy; retain the exact operation ID for
   retry. Use cache `publish_display` for presentation/copy and `cached_display`
   for repeated RAM rendering. Never serialize a raw native view under a hidden
   CSS layer. Hidden values have no exact payload/copy; preserve coverage and
   last-verified cut instead of substituting zero. Financial reviews still use
   their current native owner and show exact asset/amount/fee/destination.
2. Offer a separate disabled-by-default locked-receiving choice for the current
   authenticated account and full network/configuration/profile/genesis.
   `set_locked_receiving` saves that exact scope; changing networks clears it.
   Sync/import/portable restore cannot enable either local setting.
3. While unlocked, acquire genuine S07 receiving details and call
   `LockedReceiving::capture`. It returns the public scope for a dedicated public
   surface. After actual native Lock, hide/destroy all private renderer data and
   handles; only the separate public manager may publish this allowlisted snapshot.
   Never retain custody/session/worker/provider to keep it available.
4. Call `LockedReceiving::revoke` on opt-out, account/network/configuration change,
   policy invalidity, suspend or uncheckable host event. Same-process selector
   mutations also revoke automatically, including A→B→A. Cross-process private
   changes are not polled while locked. Use only the qualified last-captured facts
   (`LastCapturedWhileUnlocked`, services `NotChecked`), never Current or Ready.
   Wrong scope, expiry, clock rollback or revoked consent suppresses the snapshot.
   The public callback must not reenter native selectors.
5. A cold process has no snapshot. Reauthenticate, reopen installation settings,
   acquire the original policy and deliberately capture anew. No public disk cache
   or background renewal exists; previously copied public data cannot be erased.

The `installation_privacy` example supplies the bounded Linux normal-host caller.
Its fresh protected receiving fixture reports `AwaitingProtection`, with no
provider/financial action or readiness claim. The test-only producer uses a
separately identified source/profile and is not a production receiver enrollment
API. See the maintained [backend contract](W11-W15-BACKEND.md#s11-installation-privacy-and-locked-public-receiving)
and [S11 evidence](https://github.com/echo28303/cec-support/blob/codex/w11-w15/reports/CEC-W11-W15/S11/SUMMARY.md).
GUI/OS events, notifications/accessibility, live services and whole-wallet recovery
retain their existing qualification gaps. S12 remains outside this slice.

## W11–W15 S12 foundation consumer

The ordinary `native_backend_handoff` example now has an explicit `--s12` path;
its other functions remain construction-only. The [maintained S12 contract](W11-W15-BACKEND.md#s12-integrated-ordinary-linux-host)
and [30-decision report](https://github.com/echo28303/cec-support/blob/codex/w11-w15/reports/CEC-W11-W15/S12/SUMMARY.md)
separate actual host/cold invocation from earlier monetary and display evidence.

Compose native owners in order: authenticate the genuine selected account/network;
save optional contact metadata; independently review and accept signed recipient
facts; inspect request/share as unapproved DATA; deliberately save/replace its
protected draft; acquire receiving details after closing the exclusive local
contact-index capability; opt in to public Lock exposure; conceal private views,
Lock, close owners, then cold reauthenticate. `open_recipient_trust` supports a
completed original enrollment, while unfinished and restore operations refuse.
Neither that capability nor an accepted contact authorizes spending.

S12's own signed receiver is genuine protected custody with AwaitingProtection,
NotChecked services and no current endpoint guarantee. Its independently signed
remote test offer is public proposal evidence, not protected remote request
creation. The additional grouped destination is advisory, with no independent
acceptance claim. The protected share draft remains unapproved and the existing
`prepare_batch` CECSHARE refusal remains in force. Exact request inspection remains
visible under Hide Amounts; passive monetary redaction uses the S11 publisher.

A fresh cold child verifies saved records after all parent leases close. It
inherits no session, approval, private capability or public snapshot. S09-R2's
internal native receiver proof/import correlation is reused at its offline scope;
a public GUI Paid/fulfillment writer remains absent. No GUI or next-roadmap work
is authorized by this foundation handoff.

## W16–W20 S01 protected Send draft caller

Use the existing normal `NativeNetwork` owner and the
[S01 contract](W16-W20-BACKEND.md#s01-protected-unapproved-working-drafts).
`working_draft(token, account)` discovers the current unapproved draft or `None`.
Deliberate edited-field submissions autosave through `edit_draft` with exact
ID/parent/revision. One draft occupies each source-account/full-context slot in
this installation; separately authenticated account custody remains supported.

Label `memo` as the payment-wide message intended for the recipient and
`private_note` as private to this installation. Keep returned fields inside the trusted native host
and conceal them on Lock. Signed intake Create yields Saved, Duplicate or Existing;
a note-only edit still permits Duplicate without losing the note. Offer resume,
or explicit replacement/discard bound to the displayed current revision.
Replacement starts an empty private annotation. `discard_draft(token, account,
id, current_revision, operation)` removes only unapproved local DATA. Retain its
operation ID across uncertainty, and reauthenticate the same saved source to
reconcile. Exact replay never deletes a newer draft.

The callable normal [`send_drafts` example](../../crates/cec-wallet/examples/send_drafts.rs)
executes protected save/edit/intake/discard and independent cold children. Build
it as a standalone consumer of the production library when proving a no-fault
feature graph; ordinary Cargo example builds may unify the wallet's development
features. S01 grants no quote, financial approval, reservation, proof, payment
signature, dispatch or external application signing authority. Its caller is a
native draft foundation. Use the integrated sequence below for Send.

## W16–W20 S02 single-Send planning caller

Use `native_send_planning::SendChoices` and `NativeNetwork::{plan_saved_send,
plan_send}` over the exact protected draft revision. The opaque result can only
be published through its matching `publish_*_send_plan` revalidation method.
The saved route requires an actual selected operational account and locked
recipient owner but starts no financial service; label it as planning at the
retained authenticated cut requiring current spending review. The managed route
additionally checks current native chain trust and an already provisioned owner.

For a protected `DraftFormat::VerifiedReceiving` draft, get the input from
`DraftView::signed_receiving_input` using the authenticated account route.
Keep the input in Rust. `verify_receiving_envelope` returns the complete
ordered signed history for separate exact recipient acceptance. Planning and
Review reauthenticate the protected envelope against its saved destination,
delivery generation, row root and the selected account context. The current
owner must return the same signed policy before the plan is published.
A different accepted policy requires explicit revalidation of the intended
recipient and, when needed, an edit to the protected draft. The ordinary
verified-receiving payment requires an empty recipient message. Preserve
any saved text until the user deliberately edits it.

[`W16-W20-BACKEND.md`](W16-W20-BACKEND.md#s02-exact-non-spending-single-send-planning)
documents the full caller, exact native/token Max, explicit fee choices,
profile-dependent admission grammar, separate expiry facts and unavailable
states. [`examples/send_planning.rs`](../../crates/cec-wallet/examples/send_planning.rs)
is the normal-feature caller. Its component fixture is non-spending evidence,
with genuine protected custody, accepted policy and native ordinary notes; it
is not live payment or GUI qualification.

A missing sender receiving policy is a distinct `SenderPolicyUnavailable`
constraint: actual eligible-input Max can still be shown, while the financial
quote and its expiry stay absent. Do not synthesize a source bundle or treat this
as spending readiness.

Show exact amount/precision/asset and CEC fee, source/draft revision, Max cut,
policy generation, independent expiry facts and constraints. Keep the private
annotation in its encrypted draft. Unsupported Default/Custom/Suggested choices
must display their actual reason; do not substitute Zero, NoExpiration or a
larger Max. Choices/results are ephemeral; cold reopen needs a deliberate fresh
calculation. No planning DATA can replace S03 final financial review or native
authorization. Existing originals and Unknown locks remain under their original
owners.

## W16–W20 S03 exact financial consent caller

Use the managed plan and `NativeNetwork::{review_send,publish_send_review,
approve_send}` in the [S03 contract](W16-W20-BACKEND.md#s03-exact-financial-review-and-original-send).
The complete immutable view is DATA; retain the opaque native review for the
explicit approval. Render callbacks only copy/display DATA and must not reenter
the native owner. Required exact approval amounts and CEC costs stay visible even
when ordinary displays use Hide Amounts. The local private note has no review or
IPC field; the payment message explicitly identifies its recipient audience.

Record `NativeSendReview::original_id()` before approval. Consume one displayed
review once, then transition to its retained original rather than acquiring a new
Send. Duplicate acquisitions of the same protected revision share that original
ID; changing its retained quote refuses. `SendApprovalFailure` preserves the ID
and any returned route, including the possibility of completed retention before
a failure. Reauthenticate and discover that exact original with
`open_original_with_client`; never reconstruct it from editor fields.

For the single-payment workspace backed by a `VerifiedReceiving` draft, use
`working_draft_payment_original` before publishing an editable draft and
before edit, discard, planning or approval. The native lookup derives the
exact original from the protected working head and authenticated account.
An owning route keeps that head in Activity. A partial or unreadable exact
record keeps it guarded. Bounded Activity coverage alone cannot prove
absence. An unrelated or successor head keeps its own identity. The
ordinary managed route for this draft format uses the operational account's
`runtime-client` directory. The native draft CAS checks the immutable
assignment and partial local records while holding the protected store lease.
Managed approval pins this same protected revision through assignment retention.

`NativeApprovedSend::deliver_once` returns the original along with the actual
`RuntimeResponse` or transport error. Use `query_with_client` for read-only
reconciliation. `ResponseStatus::Accepted` means actor acceptance only. For an
authenticated `contact_payment::Response::Operation`, inspect the separate
`financial`, `delivery`, `protection` and `initial_protection` dimensions: label
`VerifiedFinal` as checkpoint confirmed, and show recipient `Available` only from
that recipient's own verified eligibility. Do not infer receipt by a person from
the legacy `display` field or introduce read receipts. Attempted/Unknown keeps
the original and reservations. Use the integrated passive Activity sequence
below for routine observation.

`OriginalCommandRoute::delivery_evidence` reads protected local attempt
evidence for this exact route. It distinguishes retention before any attempt,
a delivery lock with no authenticated attempt receipt, and an authenticated
attempt receipt. Show these independently of historical transport, the actor's
current observation and signed settlement. Cold Activity discovers the
retained original through the native roster before opening its route for
Check. A cold retained handle carries no one-use delivery grant.

To finish after a confirmed payment, use the deliberate
`finish_confirmed_receiving_draft` operation from the exact Activity original.
It reobserves the owning current signed inclusion, subsequent observation,
collected fee and established initial protection. It discards only the matching
protected working revision through the existing draft CAS and receipt. The
payment and its Activity record survive. Keep pending or uncertain originals
guarded. Activity discovery, Check and Sync do not discard the draft.

The isolated S03 fixture separates its explicit 1,800-second requested coverage
from the original authenticated seven-day funded storage horizon used for
resource/drain projection and object retention. Neither horizon is renewed by
review, retry or readback; signed receiving/request/quote bounds remain separate,
and quote expiry cannot cancel an admitted original.

Its cold readback API is observe-only, and the proxy forwards exact normal and
`.control` request/reply bytes. Preserve the earlier accepted Sync's guarded
provider Discovery refusal and `capacity_funding_or_protection` stop. The bounded
`s03_reconcile_original_history` adapter uses fresh locked protected-owner opening,
matches actual H2/H4 to existing native CURRENT trust, and invokes the existing
history owner for signed H+1/suffix verification, the exact original's outbox
inclusion, change and reservation reconciliation through H4. It checks the
original funding origin plus 1,800 seconds without renewal and retires old-cut
grants even when advancement fails. Renew trust with retained signed H5 before
starting the normal actor for original Query and balances only.

This readback path performs no provider Discovery, Confirm, Continue, payment
proof, signing or submission and changes no generic policy or allowlist. Keep the
historical Unknown transport receipt separate from the queried original, signed
history and owning balances. This is the caller contract, not a claim of passed
cold readback or delivery. The guarded S03 diagnostic joins the workflow original
via its native intent ID; a send request's distinct random `local_command` release
ID must not be substituted for that original or used to infer financial completion.

## W16–W20 S04 batch composition caller

Use the existing Send draft surface for Add recipient and Add asset. Begin a
native editor for the authenticated source and publish its complete preview.
Keep original file line numbers on import errors. Show per-asset totals, the
optional selected CEC fee and its conditional single-transaction funding
arithmetic. Display an unavailable transaction count and preserve the
distinction between this summary and an ordinary financial review.

Present the exact draft revision before offering Replace. If the preview
expands a kept message's audience, display the newly included recipients and
obtain the user's explicit choice for that preview. Keep the private note on
the local editor surface. Clear rendered preview copies on source switch and
Lock. Template CRUD uses the existing private records, and template use enters
the same draft preview. See the native table and template contract in
[W16–W20 main backend notes](W16-W20-BACKEND.md#s04--recipient-first-batch-editor-local-tables-and-templates).

## W16–W20 S05 batch payment caller

1. Start with the exact saved draft revision and call
   `NativeNetwork::plan_draft_payment`. Route its `Send` variant to the
   existing S03 review and original. For its `Batch` variant, display the
   whole `BatchPaymentSummary` through `publish_batch_plan` before calling
   `select_batch_plan`. Offer an atomic transaction when it fits. Offer a
   guided split for a supported capacity-constrained plan and obtain separate
   opt-in. Show complete part membership, exact recipient assets and amounts,
   each fee and the aggregate CEC funding. A split can finish in part.
2. For each child, use `review_batch_part` and `publish_batch_review`. Show
   the updated whole summary and the child's complete `BatchFinancialReviewView`
   before asking the user to approve that child. Keep exact values visible even
   with Hide Amounts. Show the full message audience and keep the installation
   private note inside the editor. Publication callbacks only copy or render
   DATA. Clear private copies on Lock or source change.
3. Call `approve_batch_part` only for that displayed child, then consume
   `NativeApprovedSend::deliver_once`. Remember the stable original ID and the
   protected batch's source, draft ID and revision. On an interruption use the
   reported operation IDs and original route to reconcile what was retained.
   Reopen fixed membership with `open_batch_selection` before later reviews.
   Changed terms on an unapproved child require the refreshed whole summary
   and fresh approval of that exact child. Each child has its own one-use
   dispatch handle.
4. Use `observe_batch` for mixed and cold results, including after a draft
   disappears. Show an unapproved part, uncertain association, retained
   original, historical attempt result and owning financial status according
   to the returned fields. Unknown remains unresolved. A verified part can
   stay visible while another is unresolved. Advance only after earlier
   originals have owner-verified finality and initial protection. Mark the
   group complete only when every assigned part has both. Recipient retrieval
   and spendability have their own evidence.

The [S05 backend contract](W16-W20-BACKEND.md#s05--managed-batch-execution-and-guided-splits)
defines the native entry points and observation requirements.

### Linux GUI S05 managed caller

When the account already has a managed writer, obtain its editor with
`begin_managed_batch_editor`. Publish verified rows and registry amounts in
the active Send workspace. Keep original complete receiving envelopes in the
protected draft, together with the independently supplied expectations.
`managed_batch_inputs` supplies the checked inputs for financial planning.
Capture the operation receipt before `save_managed_batch_draft`. If a reply
is lost, query or reopen the same selected owner and revision.

Use `approve_batch_part_guarded` to admit the displayed Review at the native
write boundary. Separately admit delivery of its retained original. The
protected working-revision lookup `working_draft_batch` guards edits even
when the current Activity page has incomplete coverage. A selected Activity
group can be resolved with `activity_batch_membership` and observed after the
working slot has changed. Refresh the remaining part under the same fixed
assignment and require its own current consent.

On Finish, capture `batch_finish_receipt` and call
`finish_confirmed_batch_draft` with the current workspace admission check.
The owner authenticates membership, child request hashes, signed confirmation,
initial protection and fee collection before the exact draft CAS. The group
remains available for cold Activity readback.

## W16–W20 S08 integrated native Send caller

From the protected unapproved draft, call `plan_draft_payment` with the
authenticated spending account, current saved revision, accepted recipient
policy, fee and admission choices. The `Send` variant enters `review_send`,
`publish_send_review`, and one explicit `approve_send`. Keep the opaque review
native and render exact consent even under Hide Amounts. The payment message
has a declared recipient audience. The installation-private note stays in the
editor. Recipient message carriage remains unqualified for the ordinary
final payload.

Use the resulting `deliver_once` handle on the ordinary managed connection.
Keep the exact original ID and historical receipt through navigation, a lost
reply or a new session. Render Activity with `observe_original_activity`
and the explicit Check action with `check_original_status`. Both are passive.
Explicit owner Sync has its own authorization and may advance verified history
and reconcile restrictions. Show the actual stage, verified cut and time
when available. Sender confirmation and initial protection have distinct
evidence. Received and Available come from the recipient's own evidence.

On Lock or final close, clear private render copies, revoke access and inspect
native cleanup. On explicit reopen in a new process, authenticate the same
custody under the current service selection and call `open_original_with_client`
for that exact retained ID and captured route. Continue passive observation of
the original. Leave any remaining restrictions under the owner that enforces them.

See the [direct sample, invocation and capability limits](W16-W20-BACKEND.md#s08--direct-managed-send-and-cold-original-lookup).

## W21–W27.03 S05 staking

Use the protected Linux native selection and publish through
`NativeNetwork::publish_staking`. Render only the callback result in the
current wallet view. Discard it on Lock, account or network changes, or loss of
current trust. Obtain a fresh `StakingSelection` for the next acquisition.
The public census is available without selecting private inventory. Viewing
credentials currently receive a typed private coverage gap.

In Simple, present the signed cut, pool and position status, confirmed
restricted value and reward scope. Advanced and Expert may open exact pool
allocation, commission and owning claim details. Use the provided decimal
strings for amounts and let the native view sort and page. Show unavailable
fields and incomplete coverage. A pool reward is a public accounting fact.
The current private reward attribution is Unknown. Render a finalized
serious-evidence verdict at its verified pool scope and keep unknown account
impact explicit. The passive view supplies no approval or staking action.
[Native staking contract](W21-W27-03-BACKEND.md#s05-staking-reads).

## W21–W27.03 S06 staking actions

Enable Delegate, Exit and Unstake all from the current protected account
capability. The owner explicitly chooses the pool and exact CEC principal for
Delegate. Exit uses one authenticated Active Delegation claim and displays the
reviewed value, protocol units, any retained stake, and exact separate fee.
Show the exact native review even with Hide Amounts enabled. Clear pending
review on Lock, a selection change, or a newer authenticated cut.

Unstake all shows every eligible claim in the selected account, including
multiple claims at one pool, plus the current exclusions and total. After
scope consent, collect exact native approval for each original as it comes up.
Show fresh value and funding in each child review. Keep the native group ID
and each prepared original ID when the reply may be lost. After a cold reopen,
`publish_stake_roster` discovers the selected owner's retained groups and
originals without a caller-supplied ID. Read the roster at the signed cut after
explicit Sync if the private scan is behind. A resource-bound refusal supplies
no evidence of absence. Show retained transport, signed inclusion and owner
confirmation independently. An Unknown child stops the guide and leaves the
independently confirmed children visible. There is no financial Cancel control
after approval.

Advanced staking inventory can supply one opaque `position_selection` for a
checked eligible claim. Keep it in the native workspace and pass it to the
typed `preview_position_exit` or `preview_position_realization` method. A new
cut, account, network, trust generation or workspace requires a fresh selection.
The optional ordinary CEC totals describe verified local unspent notes at the
same cut. Show their reservations separately from restricted staking claims.

Present confirmed Request, effective exit, realization, maturity, settlement
and spendable payout only with their respective evidence. Disable actions in
viewing-only and unqualified contexts. Pool accrual has no extra Claim or
Reinvest control in the selected lane.
[Native action contract and ordinary host](W21-W27-03-BACKEND.md#s06-staking-actions).

## W21–W27.03 S07 external swap accounts

Show the Bitcoin regtest and local EVM account identities within the current
protected Derived wallet. Present the exact chain scope during enrollment.
Close the review on Lock or selection change. On successful enrollment,
reopen the protected wallet before showing the current account view.
Viewing and selected CEC spending exports do not carry external keys.

The backup screen must ask the owner to keep the FullWallet v3 file and the
bound external companion together, with their factors and independently
retained expected identities. Show each account and original by its
chain, role and checkpoint. Present missing owned material and independent
chain, fee or native requirements as gaps. Keep the last checked inactive
restore distinct from current custody and financial eligibility. Use the
existing Hide Amounts policy when displaying transaction values.

Keep recovery transaction controls disabled for an inactive restore. When a
future funded route independently qualifies a new Claim or Refund, render its
exact destination, amount, fee and deadline for a fresh approval. Preserve
original reconciliation obligations across Lock and close. The monitor only
runs while the wallet is open, connected and allowed to inspect the original.
[Native custody and paired recovery contract](W21-W27-03-BACKEND.md#s07-external-swap-custody-and-recovery).

## W21–W27.03 S08 fixed swap quote review

Use the selected protected Derived account with
`NativeWallet::open_swap_quote_context`. Let the user choose the direction
and enter an exact amount to pay. Render the receive amount from the checked
quote and keep both quantities as atomic strings. Use their exact ratio and
the explicit asset units for display. Show the source and peer, full route
identities, expiry and timing details. Keep public discovery unavailable.

For a shared offer, call `preview_direct` then `publish_preview`. Mark a
signed advertisement as indicative and ask for private signed Terms when
they are absent. Show a complete quote only after the backend authenticates
the exact bilateral Terms. In the complete review show each signed ceiling,
payer, fee asset and purpose, including refund and funding costs. Keep
actual costs, estimates and source charges unknown where unobserved.
Display funding and availability as unverified. Show the unmet dependencies,
the pair linkage risk, and the timing and refund conditions carried by the
review.

For the installed disposable source, render `prepare_find` disclosure before
the user approves the exact lookup. Include the source signing identity and
endpoint, fields, local connection metadata and fixture retention policy.
Send the one-use handle to `approve_find_scoped` only on the deliberate
action. Bind it to the workspace that displayed the disclosure.
Render a current verified response through `publish_preview`. A signed
absence or failed verification provides no quote.

Clear previous amount and cost displays on Lock, Hide Amounts, selection
changes, source changes and expiry. Open a new review for changed terms or
fees. The quote screen provides no commitment or automatic negotiation.
An S09 action needs its own current approval. Keep any pending original
with its current recovery obligations.
[Native quote contract](W21-W27-03-BACKEND.md#s08-fixed-swap-quotes).


## W21–W27.03 S09 local swap actions

Keep the signed S08 quote visible through the separate Terms and Fund
reviews. Forward native previews and one-use replies through the trusted
host. Show the pay and receive amounts, action destination, fee asset and
payer, exact fee or ceiling, and current deadline before asking for
approval. Show that the local Bitcoin regtest and CEC route requires timely
participant response. Each new Claim or Refund gets its own review.

Use the native `timeline` in the open wallet. Display CEC and Bitcoin cuts
separately. Keep submitted, confirmed, protected and spendable evidence
distinct. An elapsed deadline alone supplies no refund eligibility. A
recipient witness count may cover change and does not establish that a
particular principal is currently spendable. For a missing source or
unchecked stage, display Unknown and keep the last authenticated original
where it is still within the current view scope.

For a fresh action review, call the protected owner's explicit `sync` when
the verified CEC history or private scan is behind. Use `sync_status` and the
updated timeline to establish the signed cut.

Before Lock or close, surface known funded duties and signed deadlines.
Clear private values and stop refresh when the wallet locks, closes or loses
selection. On reopen discover handles through `roster` and query its exact
original before offering a new action. Explicit reconciliation acts on that
original under the existing approval. Preserve Unknown until the owner has
checked the actual outcome.
[Native S09 caller contract](W21-W27-03-BACKEND.md#s09-native-swap-actions-and-originals).

## W21–W27.03 S10 local node controls

Keep the first screen focused on payments. An explicit Operator panel can read
`native_local_node::availability()`. On supported Linux the current release
reports **Unavailable** for a non-signing full node. The existing guarded
service requires independently enrolled consensus and financial writer roles.
On other hosts display the unsupported-host reason.

The isolated S10 development host has a separate compile-time selection.
It displays the selected network and installation identity, role digests and
sampled resources in each action review. It asks the native wallet for fresh
local authentication and sends the exact review and one-use grant to the
owning adapter. Keep Enable, Start, Stop, Resume and Remove distinct. Render
writer height, native sync, signer observation and financial readiness
independently with their sample age. Show Unknown when an observation expires
or a stop could not be confirmed. Lock clears the view and invokes the native
host's guarded cleanup path for this test fixture.

An action can occupy the selected owner while Start synchronizes or Stop
drains. While a status read is Busy, display the action already in progress.
Use that action's result and the owner's next status sample.

Remove is offered only when the owner can confirm the stopped disposable
cache selection. A stopped listener alone does not establish this state.
[Native S10 caller contract](W21-W27-03-BACKEND.md#s10-optional-local-node).


## W21–W27.03 S11 independent local signer

In the isolated Linux development host, use the Operator panel to review the
installer-selected signer and its public identity before setup. Ask for fresh
local authentication and exact consent for setup and each later lifecycle
action. Keep Enable, Start, Stop and Resume distinct. A changed selection or
Lock invalidates prior consent and conceals the signer view. When the native
owner is Busy, use the current action's result and acquire a new sample.

Render **Signing ready** only for a current verified sample. Label the
committed native cut, the signer's private H/R/S and journal cut, the
incarnation and observation age. Show **Unknown** for unavailable or expired
observations and **Guarded** for a native custody refusal. Label stopped
receipts as historical. Report node synchronization and financial readiness
separately. Local Stop can leave consensus duties in force.

Show **Unavailable** for signer recovery and transfer. Keep file selection,
process arguments, private signer material and consensus signing messages
outside the renderer. Ordinary wallet and backup screens have no signer
activation affordance. The current signer controls are confined to the
isolated host. [Native S11 contract](W21-W27-03-BACKEND.md#s11-independent-local-signer)

## W21–W27.03 S12 Operator

The explicitly selected development Operator can display the verified pool
inventory and show Edit public metadata for the eligible original administrator.
Show the pool and administrator, exact proposed metadata, sequence, zero-atom
fee and activation at inclusion. Ask for a fresh exact approval. Keep the
original reference through an uncertain reply and read its signed ledger
result. Show unavailable fields and actions without offering an executable
control.

Use the native health summary and its expandable source, time and cut evidence.
Show Unknown or Guarded when the corresponding source says so. Show financial
readiness independently from synchronization and signing. Keep process paths,
credentials and private signing messages outside the renderer.

Present local Stop as its own reviewed critical action with fresh local
authentication. Show the exact reviewed guard cut and that validator duties
can continue after the service stops. A completed Stop can retain financial
duties. Show that receipt field separately from the process state.
If the reply is lost, reopen and look up
the same original. A historical Stop receipt does not authorize Resume or
protocol exit. [Native S12 contract](W21-W27-03-BACKEND.md#s12-local-operator)

The S12 Linux desktop uses the guarded variants of signer setup and
lifecycle apply, Metadata apply, and operator Stop. The supplied workspace
current check fences admission and result publication in addition to the
wallet session and account checks. New critical Stop reviews bind the owned
writer's committed height, state, durable sequence, incarnation and
lifecycle epoch to the current guard cut. Stop verifies those facts again
at admission and before drain. Once begun, the native owner completes its
ordered shutdown and retains the durable result even when the desktop
workspace retires. The original read route supports both the new and
historical review records from a fresh protected observation session.
The ordinary native callers retain the existing entry points.

## W21–W27.03 S13 Repeat payment

Offer **Repeat payment** on an Activity detail when the native
`repeat_available()` method allows it. Call native preparation and draft
commit only after the owner presses the action. Leave the historical payment
in Activity and open the resulting draft in ordinary Send. On **Needs current
recipient information**, route the owner to the current trusted receiving
flow. On **Draft occupied**, offer to open the working draft and let the owner
choose whether to discard it. Invalidate the action on a changed account,
network, Activity window, Lock or Hide Amounts.

Keep the opaque candidate and its exact mutation receipt before calling
`commit_repeat_payment_guarded` with the host's short workspace admission.
If an acknowledgement is lost, recover the same revision before considering
any new action. For `DraftFormat::VerifiedRepeat`, use the existing
receiving-envelope and exact working-draft guards. In Send, show the copied
receiver, asset and exact amount with the fee and deadline awaiting selection.
Only display an Activity reference carried by the authenticated draft.
When an older Repeat lacks that binding, preserve its saved data for inspection.
An explicit discard follows exact-parent and original-absence checks.
Present the ordinary current exact review and require a separate approval.
Reconcile any uncertain payment against its own durable original.
[Native S13 contract](W21-W27-03-BACKEND.md#s13-manual-repeat-payment)

## W21–W27.03 S14 Connected Apps

Place **Connected Apps** in Settings for the selected protected local account.
Show the app label, key fingerprint, account and network, exact granted
permissions and revoked state from `local_app_grants`. Offer each permission
separately as **Read readiness**, **Read own draft status** and **Create
unapproved drafts**. Enrollment requires proof that the app holds the displayed
Ed25519 key and fresh owner authentication of the exact preview. Revoke uses a
fresh owner approval for the selected grant generation. Refresh the list after
the native revocation result. Show **Unavailable** when grant continuity cannot
be verified and require explicit enrollment before restoring app access.

Keep the listener off on ordinary Open. When the owner enables integration, the
trusted host owns the private Unix endpoint and its current native session.
Close the endpoint on disable, Lock, account or network changes and wallet
close. Hide Amounts denies app exchanges. Grants remain durable across ordinary
reopen, and the host enables a fresh endpoint before serving new requests.
Discard stale replies after Lock or a selection change. Keep peer waits and app
credentials outside renderer and owner lifecycle locks.

Open accepted drafts in ordinary Send or Drafts. Use the native `app_source`
projection for **Requested by [app]** and **Requested by [app] (permission
revoked)**. Revocation leaves the prior draft under the owner's control. On
**Draft occupied**, keep the current draft available for the owner. On **Needs
current recipient information**, use the ordinary recipient flow. Recover an
uncertain write by its original draft revision. A lost reply preserves the
selected draft and its receipt. The owner may review, edit or discard a draft.
Sending requires the ordinary exact Send review and a separate owner approval.
A host that admits a single authenticated denomination can use
`bind_local_apps_for_asset`. The ordinary Linux desktop uses this for its
installed CEC denomination. The host can interrupt the accepted stream and
join its peer helper during lifecycle cleanup. Use
`finish_local_app_with_change` to refresh ordinary Send when its draft
advanced, including after a lost peer reply. Installed and stopped protected
opens reconcile admitted app candidates through the saved native store
before exposing the owner draft.

[Native S14 contract](W21-W27-03-BACKEND.md#s14-scoped-local-apps)

## S15 payment-first native presentation

Host one `native_network::presentation::PresentationOwner` beside the active
protected wallet session. The native host explicitly selects its authenticated
Catalog account, network and optional asset detail and keeps the returned
`PresentationToken` in native code. Replace the selection when changing scope.
Clear the old screen before selecting, and discard its DATA when the session
locks, closes or refuses publication. Use the native network choices for the
network selector and the existing protected wallet and Catalog openings for
wallet and account selection.

`publish_home` and `publish_wallets_assets` are allowlisted rendering
boundaries. Render exact amounts as their atomic strings with the acquired
precision. Show Last Verified with its balance cut and coverage. Activity has
its own checkpoint and coverage even when heights happen to match. Preserve
Unknown, unavailable and hidden values through formatting, serialization and
copy. Use the separate native Send exact Review for consent, and the native
receiving owner for receiving details. Follow changes are visibility edits.

`Navigation::payment_wallet` supplies Home, Wallets/Assets, Send, Receive and
Activity under Main, Staking and dedicated Swaps under Features, and Settings
and Help even without a private session. An operator host can expose its
deliberately enabled and qualified Node or Validator routes separately. Drafts
are part of Send. The S15 host supplies native presentation data for W27.01–.03. Later
W27.04 A establishes the Send and Receive workspace routing below.

## W21–W27.03 S16 Tauri host boundary

The Linux native host owns the protected wallet, interactive session, Catalog
allocation, installed network, owner connections, and opaque read/review
handles. Attach one `PresentationOwner` to the selected scope. Expose only
specific presentation results and deliberate user actions across the process
boundary. Copy callback data while the native publication gate is held and
keep callbacks short. Native authorization, wallet credentials, recovery and
opening material, app private keys, journal and transport authority,
arbitrary paths and raw runtime commands stay outside the webview.
Keep recipient roots and private annotations out of compact Home and asset
previews and default history exports. The exact Review and explicitly
scoped Activity detail use their own allowlists and current owner checks.

On Lock, Close, an account/network switch, CURRENT revocation or changed
privacy scope, discard affected private data and retire stale approvals.
A detail change retires the previous presentation token. On app disable,
Lock, Close or an account/network switch, close the affected app listener.
Use a native generation to discard late results already in flight.
Protected data stays hidden while reacquiring after a change, including
A→B→A. Keep an existing draft and any approved original in their own
native stores. An expired, stale, methods-only or unsupported route renders
its exact reason and coverage. Preserve unknown values and skip clipboard
publication when masked. Keep exact financial quantities in the separate
explicit Review.

| Surface | Typed native owner and display | Authorized input and action |
| --- | --- | --- |
| Home | `PresentationOwner::publish_home`. Render selected labels and context, checked balance source and cut, known available atomic quantities, compact Activity with independent coverage, verified duties with their own coverage, and at most one optional suggestion. | Native selection, then explicit owner acquisition. Home can open Send, Receive or relevant original detail. Passive presentation starts no services, transactions, proofs, repair or renewal. |
| Wallets/Assets and detail | `publish_wallets_assets` shows scoped CEC, held and followed IDs, exact precision, ordinary held/reserved/available, separate restrictions and independently sourced detail. Show Last Verified and discovery coverage. A methods-only session may show authorized identity and reasons. | Use Catalog/setup/import/restore owners for deliberate management. Follow changes affect visibility. Viewing data requires the scoped viewing owner, and spending requires the separately authenticated spending owner. |
| Activity and original detail | `acquire_logical_activity` or `acquire_retained_activity` then `publish_logical_activity_page` and `publish_logical_activity_detail`. Render the bounded operation-first view and exact allowed fields. Verified receipt, fee and protection remain separate. | Queries and original selection are passive. Private annotation actions follow native CAS. An uncertain request retains its original ID and outcome. A repeat requires completed eligible history, current receiving policy and native draft scope. |
| Export/receipts | `preview_history_export`, `preview_plain_receipt` or `preview_retained_cec_view_receipt` show the selected scope, path, digest, length and warning. Supply evidence strength and coverage to the owner. | Use a trusted save picker and deliberate review. Keep the opaque action and `authorize_sensitive` grant native for `save_activity_export`. Cancel by dropping the candidate. Treat default history as sensitive local data with selected-output proof available only through the separately qualified CEC-VIEW route. |
| Retention/protection | `collect_original_protection` belongs to the selected enrolled original and supplies checked status to `ActivityPresentation::with_protection`. Render elapsed selected assurance with the original, verified cut and bounded census. Keep current copies, provider retention, recovery and capacity unknown when unverified. | Details can consume the already acquired native result. Provider observation and qualified same-original repair use their independent owner action route and required authority. |
| Send/Drafts and Review | `NativeNetwork::working_draft`, `plan_saved_send`, `review_send`, `publish_send_review`. Render draft and its app source or native provenance. Exact Review shows current recipient, full asset ID, amount, CEC fee, message audience and binding conditions. | W27.04 A keeps Drafts inside Send with Add recipient/Add asset for qualified batches. A deliberate current `approve_send` retains one distinct original before any delivery. Original progress and reconciliation belong in Activity. |
| Receive and Requests | `NativeWallet::acquire_receiving` or `acquire_receiving_read_only` and `ReceivingDetails::publish` supply authorized receiving facts and exact acquisition status. | Show authenticated details first. Use the scoped `CreateFixedRequest` command and exact native approval for optional creation within Receive. The renderer receives only the selected approved receiving data. [Signed request caller](#w11w15-s08-signed-request-caller) |
| Connected Apps | `local_app_grants` reports the visible scopes and state. The native app source display follows its unapproved draft across a lost response or revocation. | Settings uses deliberate enrollment/revocation with fresh exact owner authentication. Keep the local endpoint default-off. Its protocol accepts authenticated bounded read/status and unapproved draft requests. |
| Staking | `publish_staking` shows qualified exact pool/position facts and unsupported scope. | Selected native Deposit/Exit/Unstake all use per-original exact review. Keep signed inclusion and realization independent. Mature redemption remains outside demonstrated S06 scope. |
| Swaps | Native signed quote and passive timeline owners expose qualified fixed Terms, separate chain evidence, deadlines and owed original state. | Find/import and every Fund/Claim/Refund or explicit owning reconciliation use their native route. Public sources and broad release routes are unavailable. Maintain access to owed original state when new choices are unavailable. |
| Node/Validator | `native_local_node::availability`, owners for registry, health and separate signer observations. Ordinary non-signing node is unavailable. | Only a deliberately selected qualified operator role can offer its exact guarded lifecycle. S12 Metadata edit and critical local Stop have their local scope. Registration, commission, active signer recovery and remote critical administration are unavailable. |
| Settings and Help | Always accessible. Show local policy and capability status the current session can disclose. | Credential recovery, account management and optional owners keep their existing routes. W27.05 feature layout and W27.06 system/recovery layout still require selected product decisions. |

Linux is the first adapter scope. Windows and macOS owners must qualify
protected file publication and custody, IPC peer authentication, endpoint
teardown, process/child cleanup, and Lock behavior before advertising
equivalent native capability. Mobile owners must select and qualify
lifecycle, storage/custody and permitted routes for their platforms. Desktop
and mobile validation covers keyboard/focus, screen readers, small views,
offline/locked flow and error/reopen handling. A Tauri implementation and
these platform and accessibility runs are `NOT_RUN` in S16.

[Selected feature, profile and decision evidence](W21-W27-03-EVIDENCE.md) ·
[Ordinary native caller](W21-W27-03-BACKEND.md#s16-integrated-normal-host)
