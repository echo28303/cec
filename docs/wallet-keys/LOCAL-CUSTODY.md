# Local custody — W04/W05 implementation

The current native caller map and evidence limits are maintained in
[GUI-HANDOFF](GUI-HANDOFF.md). S11 supplies ordinary-library master-recovery
and shared-writer composition; it does not repeat the historical native runs
below. Physical Linux lifecycle, Windows/macOS and the unfinished S10 financial
tail are owner-deferred; overall W04/W05 remains PARTIAL.

S01A supplies the versioned local vault and selected financial initialization.
S01B continues the same account through original software recovery enrollment,
real service protection, checked encrypted recovery material, owner operation and
same-account guarded restore. S02 supplies the mandatory native session/action boundary over these trusted
Rust custody primitives. S03 adds the narrow native security-key method described below. No visual GUI
or public activation is included. Existing Catalog,
financial journal, archive and portable view encodings retain their contracts.
Historical file-only wallets remain separate; missing state never selects them.

[S09 Catalog continuity](CATALOG-CONTINUITY.md) adds a dedicated original-master
adoption boundary with destination-owned wrapping and record protection. It
preserves the original root and independent Catalog key without fabricating
`ProtectedSetup` initialization or weakening `SelectedOwner` issuance.

## Trusted APIs and ownership

S10 Linux recovery reuses an explicitly selected eligible portable hardware
credential through `PackageHardwareDescriptor::reuse_for_local`. It preserves
the public credential/RP identity while creating fresh `CECHW001` vault/slot and
HMAC/HKDF salts. The destination reserves the exact operation and descriptor
before asserting; it creates a new DEK and retires initial keys before saved
readback. An interrupted initial candidate resumes its exact ciphertext,
original root/writer/request and record keys. It never creates a replacement
credential or falls back to a password. See the
[complete recovery-set contract](CATALOG-CONTINUITY.md#s10-complete-linux-hardware-recovery-set).

[`protected_setup`](../../crates/cec-wallet/src/protected_setup.rs) exposes only
Rust backend composition; no CLI/RPC, serializer or root/key getter is added:

- `ProtectedSetup::create(directory, vault_id, Protection, allocation_id,
  namespace, label)` generates independent random root/catalog material and
  durably saves the exact intended Allocate command before Catalog exists.
  The caller retains the opaque expected vault id and original location.
- `open(directory, vault_id, Credential)` authenticates the actual retained
  selection. Password inputs are exact bytes. Blank is refused; 1–1024 bytes,
  including a one-character password, whitespace and Unicode, use the same KDF.
  No trimming, normalization, truncation or strength/complexity gate is applied.
- `initialize(credential, &AccountBinding, &CreateWallet, &SetupEnvironment)`
  authenticates the current credential again and performs actual allocation,
  selected derivation, setup custody and genuine financial bootstrap/reopen.
  The selected setup directory is `directory/account`; the master root/catalog
  have no global operating network. Account context binds the selected backend.
- `change_method(mutation_id, expected_generation, current, MethodChange)` adds,
  replaces or removes an independent password slot, or explicitly changes mode.
  `resume_method` reconciles the same mutation, generation, current credential
  and exact candidate input. A last-slot removal refuses; use a tested
  replacement or explicit Unprotect. No unlocked handle alone authorizes change.
- `resume_initialization(directory, vault_id, credential)` authenticates and
  selects only the CURRENT-derived next initialization payload candidate.
  It cannot continue a password/mode change. Ordinary `open` + `initialize`
  handles an already selected result after a lost reply.

The initialization-only result remains `State::RecoveryEnrollmentRequired` with
actual wallet id, head, private generation and verified height. There is no
`identity-ready`, plaintext `setup-secrets`, recovery credential, original kit or
owner actor at that boundary. This status contains no secrets and is not a new GUI wire format.

The vault is a private owning module. Its bounded payload codec is private to
trusted setup: roots/keys are not made Clone/Debug/Serialize API types. Root bytes
construct existing `RootSecret` transiently; `AllocatedAccount::authenticate`
authenticates the real original allocation and retains only its terminal leaf.
The ordinary actor receives neither this vault nor root/catalog/password keys.

## Version 1 vault and methods

[`local_vault`](../../crates/cec-wallet/src/local_vault.rs) owns a stable `LOCK`
and one selected `CURRENT`. `CANDIDATE` is a guarded exact operation, never an
opening fallback. Files are written mode 0600 and read through the existing
owner-private, bounded, no-follow primitive. The stable lock additionally retains
its single-link inode identity. Selection uses file sync, rename and directory
sync. Lock inode replacement,
changed selection, stale generation, missing selection with retained artifacts,
unsupported encoding, truncation, trailing bytes and duplicate slots refuse.

The fixed binary envelope begins `CECVLT01`. It authenticates the intended local
purpose, vault id (32 bytes), key epoch (16 bytes), generation/base (`u64` little
endian), mutation id (32 bytes), exact operation commitment, explicit mode, all
slots, payload and selected configuration. XChaCha20Poly1305 **0.10.1** uses fresh
24-byte nonces and 16-byte tags. An independent random 32-byte DEK encrypts the
payload. Each password independently wraps that same DEK: alternatives are OR
methods, with no password-derived financial root or password verifier hash.
Slot AAD binds stable vault/epoch, slot id, mechanism, KDF version/costs and salt;
changing configuration generation does not require surviving passwords.
A separate DEK-authenticated configuration tag covers the complete selected slot
set, preventing silent deletion/substitution of slots.

Password mechanism 1 remains Argon2id v19. S03 adds mechanism 2/version 1,
with an explicitly bounded native hardware descriptor; password slot bytes and
`CECVLT01` retain their original meaning. Pinned RustCrypto
**argon2 0.5.3**, default features disabled, uses its raw
`hash_password_into_with_memory` API with `zeroize` enabled. Parameters are fixed
before any costly derivation: **65536 KiB, 3 passes, 4 lanes, 16-byte random salt,
32-byte output**, the memory-constrained candidate in
[RFC 9106 section 4](https://www.rfc-editor.org/rfc/rfc9106.html#section-4).
Password-only historical envelopes were limited to 68000 bytes. The extended
envelope bound is 77520 bytes: eight descriptors (at most 1278 bytes each),
wrapping metadata, the 65536-byte payload and fixed overhead; unknown
mechanisms/versions and edited/excessive cost profiles refuse before allocating
KDF work. The fixed binary codec has no recursive container or arbitrary records.
The private setup codec further limits setup requests and aggregate lengths.

A direct isolated workstation measurement of the production parameter profile in
the unoptimized Rust test build took **1595 ms**, with **67108864 workspace bytes**
and process VmHWM **89400 KiB**. This is a debug observation, not release/UI
latency or cross-device qualification; the profile was not weakened for tests.
Argon2 blocks are explicitly owned in `Zeroizing<Vec<Block>>`, because the
library's allocating convenience API does not wipe that workspace. The feature
also wipes library hash temporaries. KEK/DEK/payload buffers and private decoded
setup keys are zeroized on drop; AEAD buffers reserve tag space before copying
plaintext. Age owns zeroizing `StaticSecret` and `SecretString` lifetimes.
Compiler/register copies, swap, dumps and a compromised process are not erased
by these measures. Errors and routine diagnostics do not contain credentials.

Each enrolled candidate is read back and actually decrypted using its password
before atomic selection. Every protected mutation fresh-verifies a current
selected method under the owned lease. An exact interrupted candidate must also
preserve the current key/epoch, unaffected slots and payload except for its
explicit operation. Pending candidates block normal opening and protection-status
claims. Routine method changes preserve root/catalog/financial identity.

Explicit Unprotect fresh-verifies the current factor and selects mode 0 with a
clear local DEK in the same envelope. Its encrypted-looking payload provides no
local confidentiality. Protect first tests a real password, rotates DEK and epoch,
then replaces the clear selection. No selected clear key, transition backup or
candidate residue remains after success. Snapshots, copied keys and old exports
are not erased/revoked; compromise response remains a separate operation.

## Exact initialization and lock order

The order is **vault → Catalog → setup → financial writer**. The vault lease
remains held; payload updates do not reacquire it from inside later locks.

1. Root, independent catalog key/scope, location and exact allocation command are
   encrypted/durable before Catalog creation. `NeverCreated → Creating → Selected`
   distinguishes a not-yet-issued empty Catalog create from retained state.
   An existing partial directory always opens/refuses; it is never reset.
2. Actual `Catalog::execute` executes or reconciles the same original Allocate
   command. Its original receipt/path and authenticated expectation are retained
   before setup material. A lost allocation reply performs no second allocation.
3. Actual allocation authentication derives one leaf. The existing pure
   `pndr_owner_setup::generate_setup_secrets` creates all **224 bytes**, shared
   with legacy setup: financial seed, receive/change seeds and both contact
   issuer pairs. Exact backend association, request bytes, wrapping identity and
   independent random financial wallet id are encrypted/durable before use.
4. `MaterialReady → Preparing` permits only recognized pre-head directory
   prefixes. Stable setup/writer locks and exact `custody-v1` bindings are created
   deliberately; missing established locks are not manufactured. Enrollment
   preparation authenticates the same supplied identity/context and uses the
   already protected wallet id, never a replacement random id on retry.
5. The S00 opener authenticates enrollment and creates/validates the exact initial
   selector under its writer lease. The vault then durably records `HeadCreated`
   **before** native bootstrap is allowed. Missing selectors after this checkpoint
   are loss and refuse. There is no broad missing-state repair or filename waiver.
6. Shared `pndr_owner_setup::initialize_financial` invokes the actual
   `create_or_resume_fresh_enrollment_with_identity`, real `incremental::bootstrap`
   and `VerifiedIncremental::restore`, checks seed/selected identity and computes
   actual `pndr_recovery::joint_enrollment`. The exact Original/head/generation are
   durably bound in the vault while the financial writer remains owned.
   `Initialized` retries require their exact retained values.

The distinct pre-recovery request encoding permits genuine height-zero bootstrap;
legacy full-owner setup retains its nonzero-height/recovery requirements.
The archive-worker pin is retained as future intent, not executed or claimed
verified here. A pending initialization payload has a typed exact continuation
with immutable root/catalog/allocation and permitted next-phase checks. A first
vault creation interrupted before any CURRENT exists remains guarded; it never
regenerates dependent material or silently becomes legacy/unprotected.

S00's existing `financial_custody::{prepare_initialization,open_joint_head}`,
indexed engine, archive/intent identity reader and decryption-before-effects
ordering remain. The narrow bound-wallet-id preparation is internal to this new
custody path. Current selection/ciphertext/context authentication precedes opener
durability retries, publication reconciliation and authority attachment.
Decryption still does not manufacture replay, finality or spending authority.

## Persistent inventory and explicit consumers

New-format ownership is independent of protection mode. Opaque `custody-v1`
markers bind the vault root, setup and keyring; the retained `vault-v1` directory
also prevents missing-marker downgrade. The authenticated payload binds expected
vault id/location and exact selected setup. Legacy paths refuse recognized new
artifacts before effects, even with an injected valid `identity.txt`.
Whole-directory replay without independent current evidence remains undetectable;
Catalog and financial anti-rewind/current-selection mechanisms remain separate.

| Material | Custody and scope |
| --- | --- |
| Root, independent Catalog key, allocation and setup intent | Vault payload only. Actual original receipt/path, backend association, full 224-byte selected aggregate, financial age identity, wallet id and immutable initialization head remain authenticated. |
| Independent operational material | Random selected-record key, separate recovery-file key, separate annotation age identity, cache key and exact original 234-byte software credential are committed before their dependent files/effects. They do not derive from a password or a record label. |
| Owner authority/client/operator records | Selected XChaCha20Poly1305 envelopes bind vault/account/context, exact logical path, closed purpose and size. Canonical inner request hashes and signed authority bytes remain unchanged. Existing authority-stage installation, stable lock, output inode reservation and UNKNOWN-before-effects rules apply. No per-request KDF or master-payload rewrite. |
| Saved original kit/card and captures | Entire unchanged inner software kit and card are encrypted under separate purposes of the independent recovery-file key. Semantic readback decrypts the actual saved ciphertext. Private worker/service/capture/reconstruction files stay in verified tmpfs or bounded pipes. Ordinary storage receives only encrypted account/artifact/diagnostic records and admitted public metadata. |
| Full owner/restore/handoff | Explicit in-process selected capabilities carry selected leaf/recovery/wrapping/record authority. The actor never receives root, Catalog key, password, vault DEK, whole vault or its lease. Current signed authority, floors, financial writer and restore guards are checked independently on open. |
| Optional annotations | Separate supplied identity; no `identity.txt`. Existing opt-in, financial separation, writer inode, uncertain replace and removal semantics remain. Unknown financial commands cannot acquire annotations. |
| Original account view and observer cache | The original validated delivery-only projection/export format reads the protected aggregate and authenticated service inputs. Independently retained cache keys reach actual Observer/ObservationCache validation and reconstruction. No financial leaf/root is emitted. |
| Public/minimal metadata | Opaque format/slot/mode identifiers, salts/costs/nonces, generations/commitments/hashes/locks, financial selectors and public history. Unprotected mode explicitly exposes the local vault DEK; its authority, identity, missing-state and financial checks remain the same. |
| Legacy and unselected consumers | File-only routes still refuse managed state, including valid injected disk identities. Legacy reconstruction retains its own disk identity only outside managed ancestry. W03 whole-root multi-account package continuity, hardware and new portable recovery factors are not added here. |

## Selected owner sequence and recovery dependency

After `initialize`, `ProtectedSetup::enroll` authenticates the same allocation and
exact setup intent. Nonzero original history is required for this full-owner
continuation. Independent operational keys are durable before the real worker
generates a credential; that exact credential is durable before delivery factors,
owner-authority records or `identity-ready`. Each retained factor is actually
recovered and checked against Original, context, role, owner and original seed.
The same existing setup/enrollment and protection engines serve both explicit
custody modes; no parallel financial engine or compatibility converter is added.

`selected_owner` reauthenticates vault/Catalog and issues `SelectedOwner`.
`protect` performs the actual current service challenges and publication;
`save_recovery` saves and semantically checks the actual encrypted kit/card.
`protection_status` distinguishes the saved-kit step and checked readiness.
`start` rechecks saved material and supplies only selected capabilities to the
existing owner. The immutable initial head is not used as a freeze on legitimate
later private generations. Published reopening still checks current signed
history/authority and authenticates selected encrypted initialization under its
real writer before effects.

`runtime_client` uses encrypted context, requests, attempted receipts and private
outputs. Pause has no financial command ID. A retained attempted request cannot
be delivered again, even after close/password reopen or loss of its receipt;
financial UNKNOWN queries keep their original command ID. The current owner
returns `Refused/RuntimeRefused` with that same ID for an unrecorded command;
this informational refusal does not rewrite the retained UNKNOWN receipt.

Pause/Resume policy is encrypted, durable owner-local state in
`keyring/export-jobs-v1/records`. A Pause remains in effect across normal
same-account password reopen of that retained keyring. These sidecars do not
select a financial head and are outside the existing native recovery archive
and original kit/card. A reconstructed keyring with no local policy uses the
existing unpaused default; password reopen preserves that reconstructed policy
state. Recovery does not restore the source account's local Pause setting.
Financial identity, reservations, signing history, recovery guards and signed
history floors remain subject to their existing archive and recovery checks.

Recovery requires **the existing authenticated vault, its original authenticated
Catalog/receipt, the saved encrypted original kit/card, matching native/helper
pins, public genesis/profile and genuine signed history, and the original current
service arrangement**. The protected artifact is location/account scoped. This
is not loss-of-vault, password-free, new-factor or freely relocatable recovery.
`recovery_custody` does not read the original financial wallet/keyring.
`prepare_restore_records` durably selects one exact destination before creating
its managed marker. Its independent destination record key and restored association
remain in that same vault. Reopening also requires the retained destination,
encrypted financial files, public replay inputs, current signed recovery/service
authority, restore/FENCE records and stable lock inode. Loss of a selected
destination or stable lock is guarded.

`SelectedOwner::restore` performs actual saved-file decryption, original semantic
checks, signed discovery/history and the existing FENCE protocol. Actual target
reconstruction and its explicit encrypted-journal resume run in the pinned native
verifier child. It sees only bounded selected input, exact public helper/genesis
files, a private tmpfs workspace and the new encrypted reconstruction subtree.
The original account/keyring, master vault, private provider stores and private
source archive directories are absent. The coordinator retains selected vault
custody; it independently reopens/audits the encrypted child result before
ordinary activation. No supplied reconstruction reads or writes `identity.txt`. A completed guarded
import resumes by freshly authenticating the original archive and reopening all
retained encrypted DATA with supplied identity and complete audits; it does not
restart the low-level import journal or confer writer authority.

The verifier's isolated tmpfs has an 18 GiB ceiling. The unchanged restore
maintenance check reserves at least 17,933,074,432 bytes for emergency completion
before writing its encrypted journal; the earlier 512 MiB ceiling could not
admit even this minimal account. Pages are allocated on write, and the archive
input remains capped at 64 MiB. Larger obligations still refuse when their
authenticated space requirement exceeds available capacity.

The completed restore issues a private durable association, not an editable
`OwnerRestoreReport` capability. `configure_restored` selects its exact paths;
`selected_recovered_owner` issues it again after password reopen. The retained
FENCE, current services, actual encrypted financial identity, incomplete guards
and stable runtime lock inode are checked again. Missing/unreadable selected
records cannot manufacture a replacement owner, delivery or takeover.

`open_current`, annotation methods, original view export and Observer methods
provide bounded local consumers under the same selected account. They preserve
actual storage engines and codecs. The application reaches these consumers through S02 opaque session/action
handles; raw selected constructors and consumers are crate-private. No CLI/RPC
secret getter or master authority is transferred into actors.

## Historical S01A/S01B evidence

Focused real password/OR/mode/tamper/refusal and interrupted payload/selection
checks accompany one genuine offline native-genesis integration. The latter uses
fresh synthetic current NAM genesis and authenticated empty history at height 0,
not a structural head or fabricated `CompletedReplay`. Actual selected metadata,
leaf, Original, exact allocation, writer exclusion, close/password reopen, correct
injected-disk-key refusal and same-identity protection round trips are checked.
The immutable native helper is the original executable required by
`artifacts/abci-observer-lock.json`, SHA256
`339586ba735a69e781ff08882cded4779832d66cd61219497a4db27cc127418d`;
its six source pins match source `256ef9c9499fa6ad8a8559067d3736d3e288e66c`
and retained build provenance. Current helper source differences are not relabeled
as that binary's source. No provider/validator, live chain or payment was run.

The S01B implementation adds a bounded representative integration through a
fresh authenticated 12000 ms / five-block-epoch profile, genuine two-block signed
history, original worker enrollment, two protection domains, saved encrypted
material, retained Pause/UNKNOWN behavior, source-denied child reconstruction,
exact interrupted FENCE resume, restored owner operation and password reopen.
Its selected helpers and source-including workers are rebuilt/pinned before
execution. Current S01B execution results and limitations belong to the support
`reports/CEC-W04-W05/S01B/SUMMARY.md`; the height-zero S01A evidence above remains
its original narrower claim. No KDF benchmark is repeated merely for S01B.


## S02 native interaction and exact actions

[`native_session::NativeWallet`](../../crates/cec-wallet/src/native_session.rs)
is the application boundary. `begin_open` creates a cancellable native opening
before any prompt/KDF. Its consuming `open` authenticates CURRENT and the selected
account, then drops `ProtectedSetup` before returning a `Session`. The host routes
Lock/close notifications to its `OpeningLifecycle` even while authentication is
pending; completion atomically attaches the selected gate or refuses late success.
After completion that same endpoint revokes the exact resulting wallet. The coordinator
retains selected operational custody only. `open_methods` permits method
management before enrollment and cannot issue owner/client/view capabilities.
`open_recovery` is a separate, inactive recovery dialogue. `open_recovered`
authenticates the durable completed association; a report cannot start an actor.
Session, preview, grant and selected-consumer handles have no ordinary secret
serialization or Debug implementation. Native transport encodes a separate
private ephemeral envelope; `RuntimeRequest`, stable IDs, request hashes and
receipt formats are unchanged.

Idle and maximum-session timers default to **None/None**. The trusted
`NativeLifecycle` adapter handles manual/screen lock, session switch, sleep,
hibernation, last-window close and restart. Minimize, app switch and a mere
screen-unlock notification grant no new authority. Multiple-window counting is
native. `lifecycle_handle().notify(...)` can revoke while a factor callback is
pending; the host must service `finish_pending_cleanup` to join and release its
remaining handles. `lifecycle` performs that cleanup synchronously. Revocation
conceals native outputs first; managed actors durably defer and automatically
stop/join. `InteractionStatus.cleanup_pending/cleanup_failed` reports incomplete
cleanup without exposing account data or claiming key erasure. Explicit close
and Drop use the same path. These are native adapter hooks; actual desktop event
subscriptions and OS clipboard operation are not qualified by the harness.

A session is bound to the selected vault/account/context, random process
identity, interactive generation and CURRENT configuration. Its bounded native
CURRENT matcher detects external selection changes, CANDIDATE and missing or
replaced stable locks without another KDF. Financial progress and job-policy
counters are separate. A failed/cancelled factor leaves another still-valid
session and all existing original jobs intact; late callbacks cannot undo Lock.

Ordinary exact confirmation uses `preview_command` and `approve`, then
`RuntimeClient::deliver_once_authorized`. The preview binds the entire canonical
command, original ID and full quote. It does not require a fresh factor for each
payment. Sensitive generic runtime previews refuse: use the destination-bound
account-view, recovery, fixed disclosure/control/snapshot or native audit-output
methods. Their opaque preview needs `authorize_sensitive` with a fresh CURRENT
method, or explicit `confirm_unprotected_sensitive` in genuine unprotected mode.
One-use pending actions have a 120-second processing allowance and a 32-entry
bound. Admitted work does not obtain a reusable recently-authenticated window.
Private Control/Snapshot collection tokens are generation/kind/original-bound,
expire, and retire on terminal collection/cancellation; completed exports do not
permanently exhaust a live session.

Direct IPC, actor dispatch before any cache, backend admission after current
checks, and final private response publication enforce the same authority.
Managed late-response caching is disabled. Lock and exact admission are ordered
under one short native mutex; prompts, network waits and proofs run outside it.
Private channel delivery and each nonblocking IPC write quantum share the revoke
boundary. Receipt persistence survives a lost/locked reply, but its final private
projection is withheld. Stop remains a public minimal emergency control.

Pause remains the existing durable operational policy, separate from Lock.
Lock neither writes Pause nor releases inputs. UNKNOWN-before-dispatch, durable
workflow admission and actual reservation remain distinct. Original bytes, IDs,
receipts, locks, signing history, signed floors and FENCE/incomplete guards remain
retained. Query only the original after reopen; continuation needs a new exact
approval for that original route and cannot resend Confirm or replace terms.

`preview_method` holds prospective password bytes in bounded wiping storage
behind a random action reference; previews expose no password-derived guess
oracle. `change_method` fresh-authenticates the exact native selection and uses
the existing candidate readback/selection engine. Another enrolled password can
replace a forgotten one without changing root/account identity or other slots.
A successful change retires interaction; reopen authenticates the new CURRENT.
`resume_method` continues only its in-memory admitted original;
`resume_interrupted_method` after restart additionally requires an actual retained
candidate or matching selected result, fresh CURRENT authentication and exact
original mutation/bytes. An absent attempt cannot become a new mutation.

Selected Observer and annotation objects stay inside the coordinator behind
opaque handles. Every operation and projection checks the session. Their explicit
close methods free ephemeral slots and never delete retained evidence. Account
view export reprojects actual content and binds recipient, generation and an
owned destination. Recovery export reencrypts only the original saved kit/card
under existing scoped purposes and checks the actual saved files. It remains
existing-vault and location dependent, not a portable/loss-of-vault recovery route.
Recovery admission binds the complete original request, saved source bytes,
workers, context, deadline and destination. Master custody drops before the
unchanged source-denied restore/FENCE worker; completion retires old interaction.

A recovered owner keeps the engine's absent-Pause **unpaused** default. A fresh
opening's `open_recovered`, actual gated policy display, fresh action authentication and an
explicit `start_recovered` are required. The native preview states that local
Pause was not restored; `pause_first` writes only the existing ordinary Pause
policy before Start. No report auto-start, archive extension or acknowledgement
ledger is added.

Fixed snapshots use the existing independent age audit key and canonical bounded
encoding. `audit_output` sends it directly to a trusted native reveal/copy sink;
no plaintext key getter/result DTO exists. Reveal closes on revoke. Clipboard
cleanup is conditional on still owning the content and is best effort.
`close_audit_outputs` dismisses native outputs without locking;
`forget_snapshot_key` drops only a selected ephemeral key after the host has
handled its intended use. Both preserve encrypted exports. A new copy/reveal
needs another exact fresh-authenticated action. Root/spending keys and arbitrary
files are not selectable outputs.

## S02 bounded public history repair

`prepare_public_history_repair` captures an opaque checkpoint from actual
selected authenticated state. `repair_public_history` reopens that exact state
and permits only a missing public `commit-H.json` beside its unchanged retained
block. Existing cache/body exclusion, finite download budgets and Linux
no-clobber publication apply. A durable per-height marker is written before fetch,
so failure/restart cannot silently renew the automatic allowance. Native/common
replay must reproduce the original context/head/root/native anchor. Full replay
is bounded to 2048 blocks; larger histories remain guarded for an explicit
diagnostic decision. This path never advances a private financial head.

Conflicting, corrupt, symlinked/hard-linked originals refuse without replacement.
Private Observer evidence, vault/Catalog/keys, notes, UNKNOWN/receipts,
reservations, authority/signing history and incomplete restores are not public
caches and are never reset. The repair has Linux publication semantics; it is
not a cross-platform qualification.

Current S02 checks, predecessor reuse, native-run limits and exact publication
identities are recorded in the support `reports/CEC-W04-W05/S02/SUMMARY.md`.
S03 composes its native factor with these exact-action and factor-completion
seams. S02 evidence does not qualify the new physical provider.


## S03 native local security key

[`native_hardware`](../../crates/cec-wallet/src/native_hardware.rs) implements one
Linux USB HID route through the installed libfido2 ABI. Its development-only RP
is `cec-wallet-local.dev.invalid`. This is local vault unlocking: the token does
not hold CEC financial keys or sign CEC transactions. Portable recovery methods,
synced/platform passkeys, other transports and other desktops are separate work.
The qualified development route is the owner-selected Yubico `YubiKey FIDO+CCID`,
AAGUID `d7781e5d-e353-46aa-afe2-3ca49f13332a`, over USB HID on Linux Mint 22.3,
kernel `7.0.0-42-generic`, with libfido2 `1.14.0-1build3`. Actual getInfo
firmwareVersion is `329476` (`0x050704`). Enrollment/readback, key-only financial
custody, new-process reopening, fresh actions, refusal/cancellation, removal and
exact interrupted AddHardware continuation passed on that route. NFC is only
advertised, not qualified. The first key's uncertain registration remains
retained and unqualified. Exact evidence and attempt identities belong to support
`reports/CEC-W04-W05/S03/SUMMARY.md`; other models/platforms receive no claim.

The selected credential is non-discoverable ES256 with ordinary CTAP2
`hmac-secret`, required presence and signed user verification through an existing
Client PIN. Discovery/getInfo is read-only and bounded. Enrollment refuses an
unsupported extension/algorithm, absent configured PIN or unsupported route.
The trusted native terminal reads the PIN with echo disabled; never pass it in
chat, arguments, environment, application DTOs or logs. No automatic PIN retry,
PIN configuration, token reset or device credential deletion is provided.
Inherited provider debug logging is refused before access.

The versioned descriptor binds vault/slot identity, local scope, mechanism,
derivation, fixed RP, USB HID, non-discoverable ES256, UP/UV policy, credential ID,
public key, random user handle and persistent hmac/KDF salts. Locked descriptors
are untrusted hints until actual envelope/configuration authentication. Credential
IDs and descriptors have explicit bounds and no ordinary Debug/Serde projection.
The 32-byte real extension output passes through HKDF-SHA-256 with domain
`CEC/native-hardware/local-unlock/KEK/v1` and canonical descriptor context before
wrapping the existing independent random DEK. A fresh challenge binds each
ceremony and exact operation; it is not the reproducible wrapping-key input.
Public signatures and device-success flags never supply the wrapping key.

Hardware is an independent OR method. Direct hardware-only creation and explicit
Protect need no temporary password. Password additions/replacements retain their
exact-byte behavior; final-slot removal refuses and explicit Unprotect is still
the deliberate clear-local-key transition. Removal changes only this vault's
slot/configuration. It does not delete the token credential or revoke copied old
vaults/backups. Local scope confers no portable-package recovery authority.

Enrollment wraps and persists an unselected candidate, clears initial factor
material and obtains a new assertion through the actual saved descriptor. Only
actual candidate decryption, payload/DEK/other-slot continuity and exact original
mutation checks allow selection. Protect deliberately rotates DEK/epoch. A
pending or uncertain attempt is retained; it cannot be replaced by a fresh
credential, password fallback, clear mode or a replacement mutation.

Provider work owns its device handle on one native worker outside gate/UI locks.
Cancellation revokes authority immediately. Finite I/O and stop/join precede
handle or secret release; concurrent access to `fido_dev_cancel` is avoided.
Initial prompts use the original `OpeningLifecycle`; later prompts use the
existing `NativeLifecycle`, session and action. A new sensitive action needs a
new ceremony and actual CURRENT unwrap, followed by the existing configuration,
lifecycle and one-use grant checks. Factor material is transient and restricted
to its exact owned operation, never cached in a session or actor. S02 session
timers remain None/None and the action allowance remains 120 seconds.


The native host calls `NativeWallet::begin_open` before prompting, then consumes
that original opening with `create_hardware`, `initialize_hardware`,
`open_hardware`, `open_methods_hardware`, `open_recovered_hardware` or
`open_recovery_hardware`. `initialize_hardware` invokes the real existing
financial constructor and returns its `RecoveryEnrollmentRequired` status plus
a method-only native session; it does not claim operational enrollment or start
an actor. Initial creation returns no factor material. Raw provider workers are
crate-private; public descriptor inspection conveys no authentication authority.

Later `preview_hardware_method` binds local scope, slot, original mutation and
Add/Protect intent before registration. `change_hardware_method` authenticates
CURRENT through another existing method; `change_hardware_method_with_key`
uses a fresh current-key assertion. `change_method_hardware` performs a fresh
key ceremony for ordinary method-management changes, and
`authorize_sensitive_hardware` authorizes only its original sensitive preview.
Generic credential methods refuse hardware-result replay.

A successful registration saves a public descriptor receipt before its first
secret assertion. Unknown creation retains the intent without automatic retry.
Known registered/pre-candidate and saved-candidate continuations are separate
native entrypoints (`resume_registered_hardware_*` and
`resume_interrupted_hardware_method*`), with exact retained identity and fresh
CURRENT authentication. An explicit continuation has its own bounded
120-second authentication phase; it does not renew a pending action or generate
another credential. Registered creation refuses any existing payload/candidate
before generating initial roots. A durable candidate never becomes an ordinary
opening fallback.

Cancellation before commit admission preserves CURRENT. Once the exact mutation
has passed its final commit check, reconcile that original durable outcome;
revocation still prevents native capability or grant publication. No cancellation
path rolls back an admitted configuration, erases uncertainty or alters jobs.


Enrollment errors retain uncertainty separately from redacted stage/cause and
an optional scalar provider status. PIN rejection/blocking, cancellation,
deadline, I/O timeout and response-validation causes never authorize automatic
credential replacement. Diagnostics added after a lost cause cannot establish
that cause retroactively. An intent without a usable original registration
receipt remains guarded; it is not authority for another makeCredential call.


The maintained ignored physical selector is
`protected_setup::native_hardware_tests::physical_hardware_financial_custody`,
compiled with `wallet-accounts-candidate,pndr-local-network-candidate`. It uses
one fresh private fixture and three independent processes. Each native check
names its purpose and expected prompts. USB absence and matching reconnection
are checked before admitting the test action; an Enter press cannot substitute
for actual absence. Financial inspection shares its exact authenticated opening,
so internal inspection does not add another factor ceremony. Later sensitive
actions still need fresh assertions.

The fixture's comparison metadata retains its original version and permits only
an atomic advisory method-generation update with unchanged financial identity.
It is not wallet authority. Failed attempts and exact continuation callers/source
remain private under `.local/s03-build/`; expired attempt-specific controller
modes are not maintained as a recovery framework.


The native PIN prompt states that each ceremony needs PIN entry. Local empty,
invalid-UTF8 or overlong input has a typed `PinInput` cause before any PIN
submission. An authenticator assertion's PIN prerequisite preserves its scalar
status separately. Neither an empty entry nor a device error changes mode or
selects a different credential. A failed assertion retains a known descriptor
for exact continuation; only a definitely pre-creation failure can abandon an
empty enrollment reservation.

## S04 development passkey boundary

S04 adds one browser-mediated local method through
[`native_passkey`](../../crates/cec-wallet/src/native_passkey.rs) and the
[packaged ceremony broker](../../crates/cec-wallet/passkey-broker/).
**Real Chrome/Google Password Manager qualification remains incomplete.**
Implementation and component results must not be read as proof of a usable
provider account, credential, PRF output or selected financial custody. The
support S04 report records the actual executed scope and remaining prerequisite.

The selected route is Google Chrome with Google Password Manager on Linux.
Chrome, its task-owned profile/provider and the immutable broker join the trusted
authentication boundary. The broker briefly receives WebAuthn PRF output and
seals exactly 32 bytes directly to Rust. Rust derives the purpose-separated
wrapping KEK and retains the independent DEK, financial material and native
session/action authority. Neither a successful signature nor HPKE Base alone
certifies the separately returned PRF. Actual vault decryption and this trusted
channel are both necessary. Ordinary wallet rendering receives no broker launch
capability, factor result, account credentials or reusable authentication flag.

The development RP is `localhost`. Each attempt binds a native-owned exact
`http://localhost:<port>` origin, peer, Host and required POST Origin, without a
wildcard callback policy. The ephemeral port, challenge and receiver do not
change the persistent method derivation. Localhost is shared with other local
applications; this is disposable development enrollment, with no production
application-exclusive RP, cross-desktop decryption or portable recovery claim.
It neither relocates the location-bound vault nor reinterprets S03 credentials.
The broker owns both `127.0.0.1` and `::1` on the same port before launch, even
when the OS resolver returns only one family. Chromium's
[localhost resolver](https://chromium.googlesource.com/chromium/src/+/HEAD/net/dns/host_resolver_manager.h)
can supply both families; an unowned alternative must never receive the
bootstrap. Failure to bind either family refuses the route.

The controlled profile is distinct from ordinary browsing. No personal profile
is copied, no unrelated running Chrome is reused, and no DevTools, automation
endpoint or virtual authenticator is part of the real route. Account readiness
must precede admission of a finite wallet action. The owner signs in and verifies
only in provider-owned UI; CEC does not create accounts, configure/reset provider
PINs or change account sync/recovery policy. Browser/provider unavailability
never selects another method or converts custody to clear mode.

Each launch uses a private exclusive bootstrap file, mode 0600 under an
unpredictable mode-0700 native directory. Chrome's argv carries its nonsecret
locator only. The file contains one-use submission authority, public routing and
a public ephemeral receiver key; it contains no PRF, private receiver key, KEK or
DEK. The bound page immediately removes its bootstrap fragment and acknowledges
receipt so Rust can unlink the file. Failure cleanup also unlinks it. This
provides no forensic browser-history or JavaScript-memory erasure guarantee.
Immutable packaged code uses restrictive CSP, no-store and no-referrer, with no
third-party scripts, frames, service workers or credential Web Storage.

The fixed return suite is RFC 9180 HPKE Base, DHKEM(P-256, HKDF-SHA256),
HKDF-SHA256 and AES-128-GCM (`0010/0001/0001`), using locked Rust `hpke 0.12.0`
and packaged `@hpke/core 1.10.1`. Canonical AAD binds the original parent
mutation/action, attempt, challenge, deadline, exact origin/RP, vault/slot,
configuration/generation, purpose, credential, raw PRF input and framed exact
assertion hash. Public registration receipts and encrypted assertion-secret
completions are separate phases. Native code independently validates bounded
clientData, authenticator data, ES256 COSE keys/signatures, UP/UV, credential/user
binding and backup-state semantics. Missing or malformed PRF never supplies a
wrapping key. Mutable BS/counters do not change descriptor/KDF/configuration
identity; an available authenticated prior nonzero counter is checked for an
anomaly rather than silently rewritten.

A distinct `CECPK001` descriptor and vault mechanism 3/version 1 bind local scope,
RP/origin policy, credential/public key, random user handle and persistent PRF
seed/KDF salt. The raw versioned PRF input uses
`CEC/S04/passkey/local-unlock/v1`; WebAuthn performs its specified transformation
once. Rust HKDF uses `CEC/S04/passkey/local-unlock/KEK/v1`. S03 `CECHW001`, its
hmac-secret interpretation, password bytes and Argon2id parameters retain their
existing meanings. The closed internal factor cases share the existing vault
mutation engine rather than introducing a provider registry or second vault.

The original enrollment intent precedes registration. A known public receipt
must be durable before any PRF evaluation. Unknown creation retains uncertainty;
it is never authority to register a replacement. Candidate publication discards
initial factor material and freshly authenticates the descriptor read from the
actual saved candidate before selection. Exact continuation retains original
credential, mutation, generation, candidate bytes, payload and unaffected slots.
Add preserves DEK/epoch; explicit Protect intentionally rotates them.

Native hosts call `NativeWallet::begin_open` and register its original
`OpeningLifecycle` before passkey prompts. `NativeOpening::create_passkey`,
`initialize_passkey` and `open_methods_passkey` supply the direct creation,
genuine financial constructor and method-only reopening paths. Later
`preview_passkey_method`, `change_passkey_method`,
`change_passkey_method_with_passkey`, `change_method_passkey` and
`authorize_sensitive_passkey` use the original wallet lifecycle/session/action.
Each later sensitive action obtains a new ceremony and genuinely authenticates
CURRENT; an opening result cannot be replayed through public generic credentials.
Registered and saved-candidate continuations use `resume_registered_passkey_*`
and `resume_interrupted_passkey_method*`, with their retained exact originals.
`resume_created_passkey` reconciles the exact original direct-create candidate
or selected lost reply, including its allocation, namespace, label and location;
it never regenerates root or financial material. Fresh hardware CURRENT can
enroll a passkey through `change_passkey_method_with_key`; fresh passkey CURRENT
can enroll hardware through `change_hardware_method_with_passkey`. Their exact
registered/candidate continuations retain the same cross-factor authentication.

Cancellation immediately retires new secret/selection/session/grant authority.
Bounded owned cleanup may retain a completed public registration receipt for the
same admitted original, but never accepts a late secret as authority. Successful
method mutation retires old interaction; pre-mutation failure preserves another
valid session. Session timers remain None/None and the original 120-second action
deadline is not renewed between prompts. Local removal deletes only a selected
vault slot, preserving alternatives; it does not delete the provider credential
or revoke copied backups. Final-method removal refuses unless the existing
explicit Unprotect transition is selected. Local enrollment confers no portable
package or destination recovery authority. S05 remains separate.

The first intended GPM registration was cancelled at an initial provider PIN
setup prompt; its named provider identity was not established. No usable receipt, CANDIDATE, CURRENT, root or financial account was saved.
Its original native cause and provider-side creation remain UNKNOWN; the owner's
prompt/cancellation observation is separate. That retained intent cannot authorize
another credential. The support S04 report records the exact stopped attempt.
The later explicitly authorized GPM03 case established genuine GPM saved-candidate
decryption, direct passkey-only creation, password OR access and separate-process
selected financial reopening. Named provider identity was independently confirmed
by the owner in Chrome's save dialog. Its intended provider cancellation returned
success and committed password removal before the fixture assertion failed.
Preserve that FAIL and continue only the exact selected custody; do not recreate
the credential or repeat the completed mutation. Remaining checks are recorded
separately in the support report.

Subsequent registration diagnostics preserve a closed stage/cause alongside
uncertainty, including ambiguous denial/cancellation, deadline, unavailable and
malformed results. An unknown provider result stays unknown. These prospective
errors neither reconstruct the lost original cause nor authorize re-enrollment.
Known public receipts still survive revoked cleanup.

Owned Chrome cleanup confirms the unreaped leader and its process group stopped
before removing only that launch's matching hostname/PID `SingletonLock` symlink.
Foreign locks, regular files and provider/profile data remain untouched. Preflight
still refuses arbitrary existing profile ownership; cleanup does not become a
credential reset or a general stale-lock repair path.

`CollectedClientData` is an extensible WebAuthn dictionary, including Chrome's
GREASE fields. Native parsing tolerates unknown keys/reordering after bounded,
duplicate-aware object validation (4096 bytes, depth8, 32 entries per container,
128 values). Required context fields remain exact, and the original raw bytes
remain covered by signature/hash/AAD. This does not make broker completion DTOs
extensible; their closed phase schemas remain unchanged. See
[WebAuthn collected client data](https://www.w3.org/TR/webauthn-3/#dictdef-collectedclientdata).

A later operator-confirmed USB/NFC-key run demonstrated the browser-PRF and
financial-constructor path, but does not qualify GPM. Its expected cancellation
was actually approved, so the original temporary-password removal completed
before the assertion stopped the fixture; it is not repeated or rolled back.
The genuine fixture now pauses for an Enter-only operator readiness message
before admitting that cancellation action. Stage labels alone never establish
provider identity; correlate the actual provider choice and bounded observations.

For an unambiguous broker cancellation check, click Cancel on the trusted CEC
ceremony page before Continue. This establishes CEC ceremony cancellation, not
a provider-owned denial. A later fresh authentication for the same original action
retains its original deadline; test evidence must distinguish actual authenticated
final-slot refusal from an action that merely expired.

The real cancellation check can also click Continue and cancel Google's PIN
prompt. Cancellation is a refusal before mutation; accept the closed native
`Cancelled` or `DeniedOrCancelled` outcomes, then verify CURRENT and the original
session/action remain unchanged. The CEC page sends cancellation and a failure
completion concurrently, so its native error label alone does not identify which
UI the owner cancelled. Record that observation separately. An unexpected valid
assertion still fails a cancellation check and requires outcome reconciliation.


S04 local qualification completed on 2026-11-10 for Linux Mint22.3,
kernel7.0.0-42-generic/x86_64, official Chrome157.0.8103.50 and owner-confirmed
Google Password Manager in the dedicated controlled profile. Actual PRF output
unwrapped the saved candidate, then a separate process reopened genuine selected
financial custody in `RecoveryEnrollmentRequired` state. Direct passkey-only
creation, password OR access, fresh exact actions, session-preserving cancellation,
authenticated final-slot refusal, one interrupted AddPasskey/exact candidate
continuation and scoped local removal preserving the original passkey passed.
A separate signed-out-profile check observed only phone/security-key options and
no enrolled GPM credential; ambiguous native `DeniedOrCancelled` preserved CURRENT
and the valid session. This is controlled credential unavailability, not a claim
of provider service outage. No phone/security-key alternative was selected.

The earlier GPM01 UNKNOWN intent, USB-route result and failed GPM03 observations
remain retained. Completed password removal was reconciled rather than repeated;
passing continuation does not relabel those failures. The S04 support report
records exact callers, source identities, commands and limits. Chrome/profile
isolation, trusted broker code and actual unwrap are part of this development
qualification; no native-only GPM API, external audit, exclusive production RP,
actual sync destination, portable recovery or OS-event subscription claim follows.
That S04 session stopped with private provider state retained; later S05 evidence
is recorded below. Its stop instruction is historical.


## S05 explicit portable provider methods

S05 adds separate package descriptors and opaque materials in
[`native_hardware_package.rs`](../../crates/cec-wallet/src/native_hardware_package.rs)
and [`native_passkey_package.rs`](../../crates/cec-wallet/src/native_passkey_package.rs),
reexported from their native provider modules. This implementation boundary does
not itself qualify a physical method, saved-file opening or source-denied import;
those results must be recorded separately in the S05 report.

`PackageHardwareDescriptor::reuse(&HardwareDescriptor, package_id, slot_id)` and
`PackagePasskeyDescriptor::reuse(&PasskeyDescriptor, package_id, slot_id)` explicitly
select an eligible existing credential. Package IDs are 32 bytes and package slot
IDs are 16 bytes, both nonzero. Only the credential ID, public key, user handle and
immutable eligibility semantics are copied. No local slot, hmac/PRF seed, KDF salt,
KEK or previous assertion is reused. No new credential is created by this path.
The public descriptors have bounded canonical `encode/decode`, `package_id` and
`slot_id` methods and no Debug/Serde projection. Local `CECHW001`/`CECPK001` bytes
and package descriptor bytes reject each other's scope.

| Package method | Descriptor and fixed derivation |
| --- | --- |
| Native USB security key | `CECPHW01`, profile bytes `[2,1,1,1,1,1,1,1]`. Fresh seed and HKDF salt, each 32 bytes. hmac-secret input is SHA256 of the exact ASCII `CEC/S05/hardware/portable-package/input/v1` followed by package ID, slot ID and seed. |
| Trusted browser passkey | `CECPPK01`, profile bytes `[2,1,1,1,1,1,1]` plus immutable backup-eligibility byte. Fresh seed and HKDF salt, each 32 bytes. Raw WebAuthn PRF input is exact ASCII `CEC/S05/passkey/portable-package/input/v1` followed by package ID, slot ID and seed; Chrome performs its specified transformation once. |

The package descriptors retain the existing RP/policy, bounded credential identity
and verified ES256 point. HKDF-SHA256 extracts from the fresh exact 32-byte provider
result with the new descriptor's salt. Its info is exact ASCII
`CEC/S05/hardware/portable-package/KEK/v1` or
`CEC/S05/passkey/portable-package/KEK/v1`, followed by the complete canonical
package descriptor and 32-byte package protection-context commitment. These are
closed versioned methods, with no algorithm negotiation or local-material fallback.

The crate-private `PackageHardwareWorker::authenticate` and
`PackagePasskeyWorker::authenticate` take the package descriptor, exact operation,
original deadline, device/browser selection and protection-context commitment.
They reuse the existing independently verified assertion boundary. The passkey
profile requires `with_context(generation, commitment, PackageDerive | PackageOpen)`;
the broker's explicit purposes are `package-derive` and `package-open`. Existing
local passkey worker entrypoints refuse those purposes. The same native signature,
UP/UV, PIN, counter, owned dual-loopback broker, encrypted PRF return and bounded
clientData checks remain in force. No local material can construct
`PackageHardwareMaterial` or `PackagePasskeyMaterial`; their native-only `key_for`
checks exact descriptor, operation, context, cancellation and deadline. Retirement
drops the ephemeral key.

This avoids a second provider/verification engine and unnecessary registration.
Existing 120-second bounds and lifecycle ownership remain required; a successful
local vault opening is not package authorization. Local slot removal leaves the
provider credential and old package bytes unchanged. The development localhost
GPM route may require provider network access; no offline GPM, cross-desktop,
production-exclusive RP or writable recovery claim follows. The package format,
full-root scope and inactive import contract are in [RECOVERY-PACKAGE](RECOVERY-PACKAGE.md).


For a source-denied package browser process, `BrowserProfile::with_package_proxy`
accepts only an exact nonzero `127.0.0.1` endpoint and an already bound
`PackageDerive`/`PackageOpen` context. The owned launch fixes a single HTTP proxy,
explicit localhost/127.0.0.1/::1 broker bypass and disabled QUIC, with no DIRECT or
PAC fallback. Native verification rechecks those exact child arguments. The host
must separately own the private network namespace and TCP-to-Unix bridge, and
restrict the upstream proxy to intended public HTTPS provider endpoints while
refusing private, loopback and metadata destinations. This option alone does not
establish network isolation or source denial. It is unavailable to local vault
ceremonies; no proxy profile or credential database is copied into recovery output.

S05 same-host Linux qualification passed on 2026-11-10. One authentic retained
S01B capture contained one Catalog account and its original factor, with no known
uncovered row and unknown later accounts. Password, the qualified GPM credential
and the qualified second YubiKey each freshly opened the same saved file under
separate-process source denial and returned an inactive handle. A deliberate
post-publication interruption resumed exactly the original candidate under fresh
CURRENT admission. Source files and inodes remained unchanged. GPM required its
online enclave/provider route; no offline or cross-desktop GPM claim follows.
The [S05 report](https://github.com/echo28303/cec-support/blob/main/reports/CEC-W04-W05/S05/SUMMARY.md)
retains failures and exact execution identities. That S05 session exercised no actor,
financial writer, FENCE, allocation or writable recovery; later slices have their
own evidence and authority.

## S06 inactive imported custody

`ProtectedSetup` generates the receiving age identity independently and keeps
it under the selected local protection. A separate vault-held key protects
imported material. It is not derived from the Catalog key carried by FullWallet
backups. Catalog receipts contain public identity/context and exact operation
bindings; the native protected record contains the original authority. An
authenticated row alone supplies no usable material.

A protected pending import reserves the exact request before material
publication. Reopen reconciles the original material and receipt, then advances
the custody-held Catalog freshness floor. A completed exact duplicate returns
the original receipt without another row, blob or generation. Missing material
guards inactive reopen; a backup lists unavailable imports as uncovered. See
[selected sharing](SELECTED-ACCOUNT-SHARING.md) for the limits and continuation.


## S07 paired exchange custody

The receiver generates a fresh age X25519 identity and opaque destination token
per request. Before displaying QR1, native code protects the private identity
and its mapping to the actual receiving custody and Catalog scope in
owner-private scratch. The scratch record key lives only for the native
interaction. Once admitted, the original request, QR2, carrier and private
receiving mapping are retained under wallet-held record protection before
inner validation can publish imported material.

One pairing is live per native coordinator. Live admission uses a monotonic
ten-minute limit independent of the one-use sensitive action's 120-second
lifetime. Duplicate scans do not extend either deadline. Expiry drops the transient
receiving key or frozen source body. Session timers remain None/None. Lock, restart and the existing revoking lifecycle events
invalidate unadmitted pairings and conceal their private preview. A saved
transcript cannot restore a session or grant.

The source binds the capture, expectations and private output location in
one exact sensitive action. It records admission and retains the original
encrypted carrier before no-clobber publication. Exact saved-file readback
precedes the protected local publication receipt.
A missing candidate after admission is guarded. The admitted source
continuation revalidates current source custody and resends those same
bytes. Receiver continuation reauthenticates CURRENT and binds the retained
original before reconciling its result. Expiry or lost replies leave pending
reservations in force. The receiver retains the per-request key while the
retained operation or opaque FullWallet result relies on it.

See the [native ceremony](GUI-HANDOFF.md#selected-sharing-and-current-writer-readiness) and
[protected carrier format](RECOVERY-PACKAGE.md#w04w05-s07-paired-exchange-format).

## S08 shared-account destination custody

The destination reopens the original Spending receipt and checks the protected
material and recovery floor through its own vault and Catalog. An independent
local wrapping identity is retained under a key derived from the destination's
nonportable import custody, independently of its Catalog key. The restored
operation uses a separate scoped record key bound to the actual relationship
and exact operation. The original protected vault,
root, Catalog key, sibling accounts and allocation records stay local to
their respective wallets.

The static selected kit supplies the original software backend and the eight
account-specific recovery roles. The immutable current archive still has the
encryption identity of the selected financial ciphertext. After validating the
signed FENCE and reconstructing and auditing that archive, native code seals
the archive opening key to the destination wrapping identity in its selected
protected record. This preserves the signed native head and encrypted archive
bytes. The runtime opens the original ciphertext through that recovered key.
The reconstruction worker receives the selected destination, checked original
factors and immutable worker inputs in a private namespace. Source vault and
source-local keys stay with the source. Plaintext scratch uses checked tmpfs.

Only a complete matching operation issues the private runtime capability.
Reopening checks the destination's retained certificate, original account
binding, disk selection and admitted epoch. The ordinary runtime still
requires current dual-provider authority. A lock, restart or uncertain reply
preserves reservations, Catalog origin and the retained epoch. A historical
epoch refuses writable use. See the [shared spending contract](SELECTED-ACCOUNT-SHARING.md#s08-shared-spending-writer).

An interrupted S08 restore before archive import can reopen the exact custody
marker, unchanged selected engine genesis and empty history cache. The original
signed operation and current providers are checked again. Financial keyring or
other unexpected partial state follows its guarded continuation rules.
Later handoffs retain separate operation-bound destination directories and
record keys, preserving previous operational state and Catalog allocations.


## Known Access observation

S07 adds no persistent index, database, label store or record format. Exact
`.exchange-*` names discover candidates; only the existing purpose/custody-bound
protected readers and typed transcript/import validators authenticate them.
Seen markers are replay bookkeeping and cannot establish completed sharing.
Observation never calls `limit_seen_window` or mutating Catalog inventory.

An explicit acquisition scans at most 512 directory entries per census, returns
at most 32 exchange rows, and limits protected original reads to 256 MiB and
64 account summaries per row (extra accounts are counted). Each owning parser
retains its own format cap. A second bounded metadata census detects concurrent
changes; it does not reread/decrypt originals. Unknown exchange families,
corrupt/foreign/missing records, exhausted work or failed validation expose
incomplete coverage; unrelated valid rows do not hide that gap. There is no
pagination claim: a reached limit is explicit and larger history requires a
future bounded traversal extension. Original records remain authority, not the
in-memory projection. Prior facts retain their original cut on unavailable
refresh only while the same session remains authorized.

Full local rollback or deletion cannot be detected without an independent
anchor. An empty retained domain is not proof no copies were made, nor does a
restore promise complete exchange history. A transient receive key is never
persisted solely for this overview. No old wallet, signer or campaign is opened
by observation. Known Access does not change current v3/CECW07F2 carriers or
historical v2 handling.
