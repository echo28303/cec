# PNDR owner setup and original-kit restore API

This describes the current **Linux headless, owner-private software** API in [`pndr_owner_setup`](src/pndr_owner_setup.rs), [`pndr_recovery_kit`](src/pndr_recovery_kit.rs) and [`pndr_owner_restore`](src/pndr_owner_restore.rs). It is an implementation guide, not S26 gate evidence or public network admission. The existing [owner runtime](PNDR-OWNER-API.md) remains the sole wallet actor for ordinary payments and selected native swaps after setup or restore.

The current ordinary payment setup uses direct authenticated NAM genesis and
32-byte NAM owner commitments in signed receiving bundles. Bundle grammar 2
(`PNDRS08B`, format marker 4) binds purpose-separated delivery/recovery keys;
payment requests use grammar 2 with the full asset ID. Predecessor receiving
addresses, private note/reference pairs and old wallet state are unsupported.
The maintained setup/protection/archive records support ordinary mixed payments.
S09 demonstrated NAM original-kit recovery at its retained source/format identity of CEC and two token assets
with one original provider copy unavailable, an authenticated successor FENCE,
required delivery import and restored-wallet disk reopen. The recovered notes
funded an onward mixed payment whose exact command, proof and frames survived
publication uncertainty. Final owner views, accounting and independent signed
replay agree. This bounded local result does not establish public admission,
physical provider independence or recovery across an expired original directory
roster.

The explicit S12 local fixture selects a healthy original provider pair with
`DposI5LocalV1` service capacity and a separately authenticated
`nam-s12-local-v1` NAM initialization. Its original kit uses
`NamS12HistorySourceV1` (`cec-pndr-original-nam-s12-history-source-v1`), with
identical original role files and independently pinned history helper. The
wrapper's binding must equal the original initialization permit's binding,
including the exact run or preflight root and `restored/bob` destination. This
shares the maintained same-pair archive/FENCE/reopen engine; it does not select
P10/P11's empty-money rules, S28 replacement, or restricted DPoS commands. Its
ordinary owner performs full mixed-asset native/private audit, later-delivery
import and actual note eligibility checks.
[S12 acceptance](https://github.com/echo28303/cec-support/blob/e2eb4240cfac9eab8f03cfcf505fc2a1fadca927/reports/CEC-NAM/S12/SUMMARY.md)
passed earlier-kit restore, guarded same-destination continuation, ordinary
reopen and recovered-note spending with that healthy pair. S09's one-copy-loss
result remains historical mechanism evidence at its original formats.

## S18-P2 saved-material return

The current closed S18 binding selects `SwapsS18Local`, its own native permit
and `DposI5LocalV1` archive/service capacity. It preserves four native signing
slots and independent protected Alice/Bob/Carol custody. The fourth protected
owner/service binding is validator3's independent operator account for the
selected DPoS action; it is not a swap participant or a source of the three
swap actors' principal/fee stock. Exact root/profile/worker bindings and all
operational ceilings live in the
[S18 integration contract](../../docs/swaps/s18-integration.md#s18-p2-exact-local-profile-and-custody),
not in an alternate setup format or an S06 permit.

[`swaps_s18_master`](src/swaps_s18_master.rs) uses the existing native
FullWallet-v3 composed export, independently retained intended/approval/expected
ciphertext records and a separately encrypted current Catalog continuity
companion/factor. The actual original-kit/card and covered account are checked
before loss. [`swaps_s18_recovery`](src/swaps_s18_recovery.rs) separately captures
the exact current funded trade, complete native/external checkpoint, external
journal, original policy/selection, signing factor and reservations/exposure
under the owning writer exclusions. It permits absent monitor rows; no dummy
monitor enrollment or automatic Claim authority is added.

Saved-file checking and inactive import expose no actor, FENCE or signing
capability. Explicit promotion uses `RestoreOpening` and
`NativeCatalog::begin_opening().begin_staged_recovery`, challenged current
Catalog authority and separately approved Catalog RECOVER. NativeOwnerRestore
then owns original-account selection, the genuine successor FENCE, complete
native/private reconciliation and disk reopen. Only the resulting opaque
`RecoveredOwner` may attach the checked external checkpoint. Reopen retains
the same destination/operation and completed FENCE; it cannot reset the external
journal, recreate a signer or fall back to source-private state. Native FENCE
does not revoke an independently copied Bitcoin key globally.

The recovery child receives saved packages/companion/factors and independently
expected checkpoints, reachable original services and selected public metadata.
The [maintained isolation view](../../scripts/swaps_s18_isolation.py) hides old
private owners, keyrings, source fixture factors, provider-private inputs and
old external signing state, with direct/proc/fd denial probes. Private PID/proc
isolation is retained. Exact q service sockets and Alice's public receiving
route are exposed individually; no source wallet or provider database is copied.
A marker or prepared directory alone does not demonstrate source denial.

[`CurrentCoreProcess`](../cec-swap-btc/src/core_process.rs) supplies the original
still-running local Core identity
across that private-PID boundary through exactly three inherited kernel proc
**file** descriptors: `cmdline`, `stat` and the no-follow `exe` link handle. They
must belong to one PID in the same procfs instance; ordinary files, directories,
copied proc snapshots, partial/crossed handles and changed/expired processes
refuse. The typed checker rereads process lifetime/start identity, startup
arguments, current executable link and independently pinned executable bytes.
The selected Core policy, RPC network/version/anchor, datadir/wallet descriptor,
relay/dust policy and local transport checks remain mandatory. These handles
convey no signer, provider authority, alternate process selection or cached
verified flag. They are sealed CLOEXEC before unrelated helper execution;
bootstrap closes every unrelated inherited descriptor and drops capabilities
before native recovery code.

A successful restore supplies custody, not implicit Start or Claim consent.
The current recovered session separately authenticates and approves Start;
public-secret observation/status alone remains read-only, and the first native
ProtectiveClaim needs fresh explicit owner approval through the normal owner
API. See [S18 managed-owner handoff](PNDR-OWNER-API.md#s18-p2-current-protected-owner).
Current focused kernel/Rust and normal compiled-CLI transport checks are PASS
at their pre-live scope. The actual S18-P2 r1 composition remains **NOT_RUN**;
these interfaces do not establish public readiness or whole-product recovery.

## S08 funded-swap checkpoint

[`swap_recovery`](src/swap_recovery.rs) composes the original software kit/card
with one current trade, complete external encrypted journal/head/wrapping
identity, the exact external signing factor, original selection provenance and
the enrolled monitor policy. It uses the existing owner and external writer
leases through saved-file validation. A selected trade label does not reduce
the authority of its copied private key or native kit; capture refuses known
uncovered shared-signer obligations. This route requires no new Catalog/root.

Capture, inactive import and activation are separate operations. Capture checks
independent intended identities, publishes an encrypted owner-private file
without replacement, reopens it through authenticated EOF and rechecks its
guarded sources. Its separate immutable receipt commits to the canonical
contents, actual ciphertext, owner/trade/role, external sequence/head and native
checkpoint. Retain and select that latest expectation independently before loss.
Finding a receipt beside an old package does not establish freshness. Later
signing invalidates current checkpoint coverage until another checked capture;
rolling back every independent expectation cannot be detected by this format.

Import authenticates bounded typed contents and the independently supplied
receipt without opening an actor, contacting providers, signing or fencing.
Explicit [`swap_recovery_activation`](src/swap_recovery_activation.rs) selects
runtime capabilities independently, materializes the original kit, uses genuine
native recovery/current FENCE and normal disk reopen, then rejoins the complete
original external history. Relocation retains original approval, terms, C/N,
signer, monetary policy, chain/deployment identities and all original attempts;
it records a checked current runtime association rather than rewriting history.
An incomplete installation stays guarded. Ordinary missing-history refusal
continues outside this operation.

Imported active records remain disclosure-uncertain. Missing current external
history forbids dependent new external signing or reservation release; valid
original native protective rights can still be established from authenticated
native state and a genuinely observed matching public preimage. A native FENCE
or filesystem lock does not revoke an external key copied to another device.
The selected takeover stops the original owner and denies its private sources.
Providers, native history and the checked Core/EVM service remain declared
dependencies rather than client-package contents. Every original signed cutoff,
fee ceiling and finite run/service bound remains in force.

The S08 fixture uses its distinct strict four-validator profile, authenticated
12-second blocks and five-block epochs. Its current selected journey and focused
external components establish their own evidence; S04–S07 results below retain
their historical scopes. Public activation and S09 remain separate.

## S04 original-kit swap recovery

The implemented S04 route selects `SwapsS04HistorySourceV1`, schema
`cec-pndr-original-swaps-s04-history-source-v1`, history profile
`swaps-s04-local-v1`, descriptor `cec-network-swaps-s04-local-v1` and permit
`cec-swaps-s04-local-network-authorization-v1`. It reuses the original healthy
provider pair with `DposI5LocalV1` capacity and the maintained audited encrypted
archive/FENCE/reopen path. This profile grants neither DPoS operations nor S28
provider replacement. The [exact S04 binding](../cec-core/src/pndr_swaps_s04_binding.rs)
pins exact roots `CEC-SWAPS/S04/r1`, optional `p1`, and owner-authorized `r2`
through `r16` under the retained swaps
worktree, Alice `w/p`/endpoint `p`, Bob `w/q`/endpoint `q`, Carol `w/r`/endpoint
`r`, native state `native` and only that root's `restored/bob` destination.
Four fixed native validators run at 12,000ms over loopback. Full root strings,
original worker/owner pins, signed service capacity and native context must
agree; a path match, alternate profile or copied kit alone cannot select it.
Fixed membership does not remove epoch financial handover. The controller
maintains it through the original operators and their guarded signing histories,
using the existing authenticated four-party completion procedure. A restored
wallet's successor FENCE remains a separate authorization boundary.
The original map requires all eight worker pins: provider, archive, envelope,
seal, contact, verifier, current_discovery and escrow. The dedicated escrow
signer/opener uses ABI `pndr-s04-escrow-stdio-v1`; runtime `escrow_worker` must
match it independently of `RequestRuntime`/mailbox configuration (`requests:
null` in the S04 adapter). Its signing authority is recovered through the
existing protected owner bootstrap/current writer, without a new raw authority
file. The [dedicated observer lock](../../artifacts/abci-observer-swaps-s04-lock.json)
pins the S04 fixed-four helper; standard and S06 locks remain distinct.

Save and independently check Bob's original kit/card **before any swap**.
Later retained approvals, escrow openings and exact command history are protected
in the same original encrypted wallet archive; they do not require another kit
or a parallel swap wallet. The archive retains original canonical bilateral
agreement and independent expectations/role/identity/native context, exact intent
and rho, C/N, branch/output/fee plan, typed N reservation, private handoff,
ordinary locks, proof dispatch, exact candidate/frames, preimage and monotonic
exposure where held. Publication/export and restored-runtime closure audits join
these dependencies, including the original Swap `WorkflowOperation` and exact
retained quotes/selected policies, and refuse missing, foreign, orphan or
contradictory records. Runtime context comes from authenticated native initialization/history, not an
archive's own claimed context. Reopening never regenerates rho or reconstructs
private signing history from public replay.

The selected loss case makes Bob's original device inaccessible after protected
funding. Restore accepts the pre-swap kit/card and generic originally pinned
artifacts with the original funded services and authenticated history. It accepts
no counterparty/matcher recovery answer, latest trade list, working lost wallet
or expected private financial result. The same destination must finish genuine
history reconciliation, successor-writer FENCE, required incoming delivery import,
complete financial audit and disk reopen before ordinary runtime use. An incomplete
restore remains guarded with retained uncertainty and any genuine takeover intact.
The current software kit remains spending-equivalent under its declared service
and history dependencies; keys without retained data cannot recreate a funded
escrow opening or missing private signing history.

Checked restoration verifies the original agreement/signatures and independent
approval without inventing a past clock. New funding still obeys current timing;
already funded protective resolution may use the original authenticated approval
after quote expiry. Actual protected funding release and each HTTP write
recheck current new-funding cutoffs; an earlier proof completion does not extend
them. Protective claim/refund do not acquire a funding-expiry rule. A mature
refund additionally requires the original C/N and
authenticated **prior committed native time**. Maturity, FENCE, timeout or device
loss cannot erase a prior claim/exposure obligation or release uncertain locks.
Resolution N is a protected reservation in the same store, including a zero-fee
resolution with no ordinary inputs; C is never an ordinary spendable note. A
refund payout becomes ordinary only through actual native association/import,
then the normal owner may spend that exact original payout.

S04 R15 demonstrated original-kit restoration, guarded same-FENCE resume, actual
stale-service-writer refusal, the original mature refund, and its exact payout's
disk reopen and onward spend in one fresh local run. Claimant device-loss,
provider replacement, external-chain execution and viewing-key swap disclosure
remain outside the selected journey. See the [swap contract](../../docs/swaps/nam-swap-contract.md)
and [owner commands](PNDR-OWNER-API.md#native-swap-owner-operations).

## Derived account entry

With Linux `wallet-accounts-candidate`, use the authenticated
[`AllocatedAccount`](src/wallet_accounts.rs) methods documented in
[W03 ACCOUNTS](../../docs/wallet-keys/ACCOUNTS.md). Its backend/context and original
catalog Allocate request are bound to the full existing setup request. The strict
`derived-account-binding` is durable before `setup-command` and independently
generated identity. Only bytes 0..32 become the typed leaf; delivery/contact and
recovery authorities remain independent. Reentry checks exact setup/native seed
before the identity-ready shortcut, using original publication services when the
wallet is published. Missing services refuse that published check.

Legacy prepare/create/query/protect/archive-selection and ordinary runtime start
refuse derived bindings. Derived mode cannot adopt legacy keys or partial standalone
setup. Exact original retry retains all independent factors and finishes missing
catalog declarations without allocating another index or changing backend. The
catalog and setup stores are staged, not atomic; backend metadata alone is not Ready.
Actual Create/Protect/SaveKit/CheckKit stages below are unchanged. The saved software
kit is spending-equivalent and not encrypted as a whole by its internal manifest.
This development integration selects no consumer unlock policy or aggregate recovery.

## Original account-view export

The default-off Linux [W03 S04 adapter](../../docs/wallet-keys/ACCOUNT-VIEW.md)
provides `account_view::preview` and `account_view::export` for one authenticated
S03 `AllocatedAccount`. It takes the existing catalog lease before an
**existing-only** setup lease, rechecks the exact original request and selected
leaf, and validates the retained original delivery/read arrangement. It never
calls setup query/reconciliation, financial opening, recovery helpers or provider
connections. Retained `ReadyToReceive` supplies local original readiness only.

Approval binds complete canonical content and an independently supplied age
recipient. The separate package-only importer needs independently approved public
owner/native context/content digest and independently pinned native validators.
Only receive/change delivery seeds and original signed object READ/catalog
DISCOVER are released. No setup container, contact signer, root/financial leaf,
recovery backend/kit, journal/writer or local identity metadata is exported.
The format and key-wide authority limits are in the maintained account-view guide.

## Before the user flow

An operator adapter configures the authenticated local coordinator, two protected provider roles, finite sponsored service allowance, original service enrollment/recovery bootstrap, pinned workers and original public-history source. `create_wallet` does **not** provision service funding or accept provider grants from the user. Native CEC balance is unrelated to the allowance; a zero-balance recipient can proceed when the service is funded and available. Capacity, horizon and funding failures are service availability problems. The current isolated adapter is [`current_local`](../../experiments/pndr-mailbox/src/bin/s17_coordinator/current_local.rs). The S12 fixture uses three owners and the healthy original two-copy pair, with distinct sender and owned receiving namespaces. `ServiceSettings.receive_enrollment` pins the owner's `own-receive-enrollment`; outgoing recipient enrollment is a separate association. This is a local carrier without a claim of independent physical providers. Select the authenticated history route and immutable roles before protection and the first kit; use the [lab guide](../cec-lab/README.md#controller-procedures) for its fixed-root limitations.

Pin the selected provider/discovery and restore workers to the **`s17-coordinator` executable** implementing their exact requests. [`PndrOwnerServices::discover`](src/pndr_owner_services.rs) uses `PNDRS17D` version 1, role 3 for original catalogs, or `PNDRS30PLAN` version 1, role 4 when an original replacement bootstrap is selected. It accepts only exit 0, empty stderr and `S17_MAILBOX_DRIVER PASS` on stdout. The older `s12h-provider` binary does not implement these contracts; selecting it closes discovery before history import. Bind the actual executable hash, not a compatible-looking filename.

The NAM recovery daemon can reuse an already protected recovery-key ciphertext
without uploading it again. If setup retained multiple physical aliases, it
authenticates every alias's current signed protection and exact fresh readback
before selecting one logical key for the unchanged client. It retains the signed
catalog and physical data and refuses a projection that would hide another
required object. Monetary-note deduplication remains a separate import check.

Supply `SetupEnvironment` with trusted `ApplicationGenesis`, the selected history helper, engine genesis, history blocks, original height and exact archive-worker pin. Give `CreateWallet` a nonzero stable `command_id`, an owner-private absolute `directory` and `TransportMode`. `TransportMode::Off` is the default. This local carrier refuses an explicit `Tor` selection; it never falls back to direct transport from a failed Tor route. A later deliberate mode change requires a separately supported carrier and trust decision. Normal/loopback operation does not hide the client's network address or establish production network privacy.

Private input/output paths must meet the module's ownership, no-symlink and mode checks (0700 directories, 0600 files). Keep secret kits, recovery backends, owner authorities, wallets and runtime captures outside Git, normal JSON/status, argv, environment and logs. Use distinct, already prepared owner-private parents for one-time output files and workspaces. A checksum does not encrypt a secret file.

## User actions

| User action | Current API and state |
|---|---|
| **Create wallet** | `create_wallet(&CreateWallet, &SetupEnvironment)` creates or resumes the original native wallet, local/recovery backend, delivery keys and owner contact authorities. It durably binds the exact setup command. A new identity returns `AwaitingServiceProtection`; repeating the identical command queries the retained transition, while a changed command/context refuses. Identity creation does not return a receiving bundle or claim protection. |
| **Save recovery kit** | Once the configured operator adapter has supplied the finite funded service setup, call `protect_wallet(&CreateWallet, &SetupEnvironment, ServiceSettings, history_trust_path)`. It verifies actual enrollment, native publication and challenged protection receipts, then returns `ProtectedEnrollment`. Its `status()` initially reports `SaveRecoveryKit`. Save `recovery_card()` (`KitTrust`) independently as the original public trust card, and call `save_recovery_kit(output_path)` to create the secret `KitArtifact { path }` on separately retained protected storage. The first export advances status to `CheckSavedKit`. A new output path may re-export the same identity; replay with a changed retained protection context refuses. |
| **Check saved kit** | Have the user reselect that saved file and call `ProtectedEnrollment::check_saved_kit(kit_path)`. The code decrypts and semantically verifies the actual saved copy against the original trust, then retains the checked enrollment context and returns the signed `receive-bundle` path. Direct `SoftwareRecoveryKitV1::self_check(&KitCheckRequest)` returns a bounded `KitCheckReport`; it does not contact providers, acquire a writer or send a payment. |
| **Ready to receive** | After protection and saved-kit read-back, `ProtectedEnrollment::status()` reports durable `ReadyToReceive` and `service_protection_verified: true` for that handle's successful provider challenge. `check_saved_kit` returns the bundle path. This is not ongoing service liveness. Later ordinary receipt requires no recipient acceptance. `query_status(&CreateWallet, &SetupEnvironment)` reads the same durable completed stage after reopen as `ReadyToReceive` with `service_protection_verified: false`; it performs no provider challenge. |
| **Restore** | Call `pndr_owner_restore::restore(OwnerRestoreRequest)` into an **absent** private destination. On success, `OwnerRestoreReport` gives the restored indexed wallet, keyring, successor `writer_context`, public pages, history cache, verified height, available-note count and `disk_reopened`. On failure retain the guarded partial destination and diagnose the missing dependency; do not silently create a new identity. |

`query_status` can also report `MissingRecoveryFactor` for an absent software backend and `RecoveryNeedsAttention` for inconsistent retained identity, protection or kit-stage records. An identical `create_wallet` after reopen reports the retained stage with `service_protection_verified: false`. The enum includes `ServiceUnavailable`, but the current local status query does not infer provider unavailability from the absence of a fresh challenge. None of these statuses silently replaces a lost factor or identity.

The retained kit-stage markers bind the protection context, not a particular export path or ciphertext. If the user exports an additional file after an earlier successful check, `ReadyToReceive` remains valid for the completed enrollment and original checked copy. Check **each new copy** explicitly before relying on its custody; readiness does not attest every exported file or guarantee future availability.

Select and start the original authenticated history route before protection and
the first kit export. The kit fixes that route and the required software roles;
a later controller hint cannot replace them. The unused predecessor history-only
route-switch API has been removed.

The S09 local adapter permits an explicit provider/discovery client correction
before any protection context or kit export exists. Selection binds the original
runtime, native manifest, provider plan and original worker pins, retaining the
archive/verifier pins and all existing keys, grants and state. It creates a new
build-specific history-trust input and retains a failed preparatory input. Later
loads must reproduce the exact accepted selection; this cannot change an exported
kit's roles or reopen selection after protection.

## Retained factors and restore inputs

`SoftwareRecoveryKitV1` is the software factor API; its current package and manifest use version 2. It bundles the unencrypted-at-rest software recovery credential, original `KitTrust`, authenticated manifest and original role files: `enrollment`, `receive-discovery`, `change-discovery`, `receive-key-cipher`, `change-key-cipher`, `owner-bootstrap`, `history-trust` and `service-recovery`. `request-bootstrap` is optional; the retained S09 NAM replacement route requires the preauthorized original `replacement-bootstrap`. The S12 healthy-original-pair route forbids that optional role. Other supported profiles retain their own role requirements. Version-1 packages are unsupported by this reader; retain their matched historical software. The complete saved kit is **spending-equivalent** when its declared services and authenticated history are available. File permissions and its encrypted manifest do not encrypt the credential or full kit. Keep it beyond the original device-loss boundary, preferably on protected user-controlled offline storage; two folders on one host are not independent custody.

For replacement recovery, replacement enrollment and finite funded capacity must exist before the first kit export. That export fixes the presence and exact bytes of replacement authority; re-export cannot add it to an earlier kit. The current local adapter protects the owner's own incoming catalogs separately from its onward delivery route. In current NAM, Bob's original bootstrap grants maintenance for his archive and incoming catalogs; Alice's receiving and retained sender-archive scopes carry discovery authority only. Bob's recovery cannot migrate Alice's archive or obtain her writer, recovery or maintenance credentials. NAM S28 allows independently selected archive and recipient provider pairs, with exact signed enrollment and two distinct authenticated services, keys and failure domains required within each scope.

When replacement is enrolled, restore authenticates every selected scope against the original enrollment and signed directory, checks the complete migrated associations and two copies, replays genuine native history, and obtains an actual owner FENCE before attaching the selected authority. The ordinary runtime pins the same original bootstrap through `ServiceSettings.replacement_bootstrap`; fresh selected catalog evidence still owns protection and release. A directory, migration result, or kit checksum alone grants no writer authority.

For a retained NAM payment, the verified original bootstrap can bind the approved
sender policy to its current selected arrangement. This binding requires the
exact original sender locator and references, unchanged recipient association,
and the same command, candidate and local state. Fresh signed selected references,
coverage and release evidence remain required. The mapping grants no recipient
migration or DPoS authority.

Original-only replacement restore currently requires the saved original directory roster to remain fresh. It has no retained directory floor with which to adopt a renewed roster, so expiry refuses recovery even if storage retention is still funded. The [ordinary owner's directory renewal](PNDR-OWNER-API.md) uses an already retained floor and current reader; that path does not establish original-only recovery across roster renewal. Supporting that capability requires an explicit renewal/floor policy and representative original-only recovery evidence.

`KitTrust` fixes the original 160-byte network/config/profile/genesis/vault identity, receive/change contact roots, finite required-until and transport choice. `ProtectedEnrollment::recovery_card()` exposes that public trust value for independent retention; it contains no software recovery credential. The caller must save the card separately from the secret kit and verify its origin. Supply it as the expected `KitCheckRequest.trust` on self-check/restore. `SoftwareRecoveryKitV1::read_identity` extracts unauthenticated DATA from a supplied kit; trusting that value alone cannot detect substitution of another complete kit. The saved kit is original bootstrap, not a per-payment list; later deposits do not require re-export after each payment.

`OwnerRestoreRequest` supplies the original kit/check request, absent destination, declared recovery coordinator endpoint, pinned archive-verifier/envelope/provider/history workers, generic engine genesis bytes, clock, selected archive codec and finite timeout. The retained S09 replacement route uses `NamHistorySourceV1` and current S12 same-pair recovery uses `NamS12HistorySourceV1` in the kit's `history-trust`: it binds the original authenticated NAM initialization, finite local permit, history-helper pin, worker roles and original service scopes, as well as the loopback public-history endpoint and engine-genesis digest. Endpoint-only predecessor inputs are unsupported. That endpoint must retain discoverable **exact authenticated transcripts** needed by native replay, including later history. The declared coordinator/providers must supply the complete discoverable signed chain and a correct surviving funded copy. Generic genesis and helper binaries are separately supplied and verified against original trust/pins. Missing history or provider obligations cannot be replaced by decryption alone.

The retained-history service accepts only `cec-retained-checkpoint-history-v3`. The required `checkpoint_format` explicitly selects the current native CometBFT `cometbft_result_v1` or `cometbft_rpc_v1` file contract. Each row binds exact block/commit lengths and SHA-256 digests and requires the committed height's replay metadata: `state_hash_hex`, `root_hex`, `tree_size`, and `engine_block_hash_hex`. Supply those fields from authenticated committed evidence for that height; a final-tip summary cannot populate earlier rows. V1/v2 manifests are unsupported and are never converted. Checkpoint responses use only CECCHK1 binary framing with original raw files; old JSON checkpoint clients are unsupported.

The service only serves pinned historical bytes and a bounded archive tip; it does not establish native authenticity, consensus, inclusion or global latest state. The normal downstream native verifier must authenticate the transcript. The original kit's `history-trust` endpoint must remain reachable after device loss and supply the later exact corpus needed for late deposits and current eligibility; the original kit contains no latest-history answer.

`cec-retained-history` accepts either `--socket PATH` or `--address LOOPBACK_IP:PORT`, with the same pinned manifest and finite lifetime. Preserve every previously served block/commit byte when extending a corpus before loss. A live CometBFT head commit can change from a seen certificate to a canonical certificate after the next block; another valid certificate is not an exact replacement for the transcript already bound into an archive.

Restore accepts no old working wallet, current local unlock/keyring, latest head/object list/cursor, incoming payment ID or private expected financial answer. It materializes only authenticated original inputs, checks provider history and exact native public bytes, reconciles later notes and locks, obtains the current successor writer generation through the provider fence, then reopens the restored wallet from disk. The report is not a proof of global Byzantine latest truth or physical replica independence. Login-only and unsupported factors refuse; losing every actual recovery route is unrecoverable by login or a new seed. A changed contact/root requires an explicit trust reset/new identity, which does not recover old funds.

For a supported guarded continuation, call `pndr_owner_restore::resume(OwnerRestoreRequest)` on the **same private destination**, with the original kit/card and a **new absent** `kit.workspace` for fresh checking. It reauthenticates the kit, exact materialized original file set and engine bytes. Current NAM supports the authenticated imported-but-guarded phase and retained post-FENCE continuation through history reconciliation, delivery import and disk reopen. Post-FENCE resume authenticates the saved FENCE and complete selected signed chain, requiring the same successor generation/session and verifier/epoch pin; later private or history publications in that same writer epoch do not require another takeover. It uses the maintained publication-aware opener to reconcile durable intent/archive state. It never repeats an existing FENCE, initializes another wallet/archive over retained state, resets state or accepts a lost-device path or latest target. Unsupported partial states remain guarded and require diagnosis.

`restore_to_fence` and the current NAM `resume_to_fence` provide a controlled stop after the genuine FENCE with the runtime guard still present. They do not report a disk-reopened or financially ready owner; `resume` completes the same destination through the remaining checks.

Resume replays the exact retained public-history prefix before fetching a newer suffix, so a later valid commit signature set cannot replace the transcript bound by its pending publication.

An early failure with exactly `original-inputs` and `engine-genesis.json` in the destination also has a narrow continuation. Fresh kit checking must reproduce the exact original file set and engine bytes before rebind and history setup. Any history cache, restored archive or writer context excludes this early path; later states must satisfy their own authenticated resume checks.

An incomplete destination retains `pndr-restore-incomplete` inside the `OwnerRestoreReport.keyring` directory. The sole owner runtime refuses that destination even if a genuine FENCE and publication marker were already persisted. Only successful history reconciliation, required delivery import and disk reopen remove the guard. Missing authenticated dependencies preserve the partial state and any authentic takeover; they do not authorize rollback, unlock, replacement payment, or usable credit. Resume also compares the exact original input filename set, so an optional authority cannot be injected after loss.

The retained S09 replacement coordinator at `recovery/q` uses exact service authority material derived from the authenticated original kit and bootstrap. S12 uses the healthy original coordinator at `q`, with its distinct original `own-receive-enrollment`; its imported receiving scope also verifies the original signed `q/ra/config` and `q/rb/config` namespace, funding and READ grants. These seed-free service configurations are declared restore inputs, without provider databases, signing/master keys or the lost wallet/local unlock key. Restore retrieves catalogs and ciphertext through authenticated service calls. The selected endpoints and their retained grants/data must survive independently of the lost device.

The current NAM stale-writer check, shared by retained S09 replacement and
S12/S04/S06 original-pair recovery, sends the saved original signed WRITER
capability in a fresh, zero-body authority-only request to the surviving original
service and requires its exact anonymous denial. For S04/S06, the saved capability
may precede later original-device publications: the check authenticates the full
signed same-epoch chain through the FENCE's immediate predecessor, including
both provider record chains and native ancestry. Fresh authenticated current-state
checks before and after bind the probe to the retained FENCE and unchanged head.
Historical completed-publication retries remain supported; their header acceptance
is not evidence of current writer authority. This service check does not revoke a
copied spending key at consensus.

Login authenticates an account or service; local unlock accesses current-device authority; kit decryption recovers covered original secrets; spending further requires verified native eligibility, complete financial state and a conforming current writer. Neither successful login nor kit read-back grants a live spending permit. The kit's recovery route and local unlock route are alternatives, not two-factor security. A provider fence cannot revoke a copied spending key at consensus.

## Handoff to the ordinary owner actor

Setup closes its temporary wallet before `ProtectedEnrollment` is returned. An operator supplies the ordinary [`OwnerRuntimeConfig`](src/pndr_owner_runtime.rs) with schema `cec-pndr-owner-runtime-v3`, expected current NAM context, canonical `profile_directory` with independently selected
initialization pins/current proof material, private wallet/keyring directories, original and recovery backend, signed contact roots, enrollment and writer-context pins, service endpoint, separately pinned own-receive enrollment, a bounded
`services.recipients` map of selected recovery locators to outgoing enrollment/key
pins, history source/pins, codec, release selection and owner socket. Call `OwnerRuntimeHandle::start` or `start_file` with an explicit `OpenMode`; startup authenticates the selected state and starts the existing sole actor. These are configuration DATA, never a replacement authority or a second financial database.

After restore, construct configuration from `OwnerRestoreReport` paths, using `restored_indexed_directory`, restored keyring, successor writer context, public pages and history cache, plus the original trusted context and service pins. Pin actual authenticated enrollment files; a per-recipient receive workspace is not an enrollment file. Current NAM keeps the exact original default recipient association pinned and joins it to the authenticated selected sender only for the original bootstrap's bound locator. Use `OpenMode::Published` for the publication-aware restored state. The runtime still checks the selected native head and writer; inserting report paths in configuration does not grant a lease. The operator must preserve private materialized inputs and required remote/history service availability. `OwnerRestoreReport` does not itself start the actor or produce a ready-to-spend assertion.

Later ordinary NAM advancement retrieves public suffix data from the original
kit's history endpoint into the bound restored cache under the existing phase
deadline. Retained transcripts remain exact; the normal native verifier must
authenticate the requested prefix before inclusion, change or lock reconciliation.

## W03 S06 offline composition

`SoftwareRecoveryKitV1::self_check_expected` adds independent expected NAM owner,
native context and original setup association to the unchanged original-kit
checks. Both recovered delivery roles must match; the returned nonsecret material
hashes use the existing W03 dependency domain and include original provider refs.
It opens no wallet and contacts no provider. The [S06 outer package](../../docs/wallet-keys/RECOVERY-PACKAGE.md)
preserves exact v2 kit/card bytes, protects the whole embedded backend credential,
and validates actual saved ciphertext before exposing checked factor coverage.
Original enrollment/history/software pins remain unchanged; the new offline
checker executable is a separate independently selected pin. S06 import is not
materialization, restore, FENCE or current writer authorization.
