# W04/W05 S05 portable protected recovery

The [S09 continuity companion and adoption path](CATALOG-CONTINUITY.md) can
compose these saved formats with independently current metadata and enrolled
recovery authority. Ordinary package imports remain inactive; a pre-S09 package
does not gain writable authority automatically.

S10's [complete hardware set](CATALOG-CONTINUITY.md#s10-complete-linux-hardware-recovery-set)
keeps the FullWallet and companion formats unchanged and protects the companion's
independent age identity in a separately salted, typed envelope. Password-free
recovery requires all three saved files, independently trusted expectations,
the selected live security key and retained provider/history dependencies.
The authenticator's existing PIN/touch remains required. Local custody uses its
own fresh context and actual saved readback; opening a portable package grants
neither destination enrollment nor financial recovery authority.

The Linux `wallet-accounts-candidate` backend adds
[`wallet_recovery_package::portable`](../../crates/cec-wallet/src/wallet_recovery_package/portable.rs).
Its format is separate from the W03 age format below. `InactiveImport` exposes
bounded summaries and the captured account inventory, with unknown later-account
count. It has no `select_account`, restore, actor, writer, FENCE or allocation API.
A captured checkpoint establishes captured identity, never current allocator
freshness. The [current native handoff](GUI-HANDOFF.md) composes S09/S10 writable
recovery through opaque Rust capabilities. Cross-desktop qualification remains
owner-deferred; the retained S10 financial tail is incomplete.
Same-host Linux qualification passed for password, the qualified GPM credential
and the qualified second YubiKey, each freshly opening the same saved package in
a separate source-denied process. The [support S05 summary](https://github.com/echo28303/cec-support/blob/main/reports/CEC-W04-W05/S05/SUMMARY.md)
records exact callers, interruption/continuation and retained failures. GPM used
its online provider; password and hardware imports had no provider network route.

Native protected capture retains vault, one authenticated Catalog and canonical
setup leases through source rechecks. It captures the actual whole financial
root, independent Catalog key, every checkpoint row and original allocation
receipts. Selected saved original kit bytes remain unchanged `CECS26KIT` v2;
the authenticated 233-byte native card is explicitly converted to the strict
JSON trust representation. Source ciphertext identities, inodes, configuration
generation and Catalog identity are checked again. Original source request bytes
are parsed only after vault authentication and checked against original
allocation, association, leaf, native context and saved records. Capture does not
load a current active genesis or reinterpret old proof-artifact bindings. No
source writer or account allocation is required. Known uncovered rows, included original factors,
excluded audit factors and unknown later accounts remain explicit.

The package is whole-root authority even when only one original kit is included.
It excludes Pause policy and unrelated host/validator secrets. Operational
recovery still requires the protected archive/JointDescriptor, original service
scope and horizon, matching software/profile, and authenticated public history.
Included original backend material suffices for the inactive original-kit check;
source wrapping keys, local root/Catalog files and the old age identity are not
package-opening prerequisites.

## Closed S05 version 1

`PortablePlan` carries public opening metadata only. Its canonical context starts
with `CECW05FC` and big-endian u16 version 1, then package ID32, body nonce24,
u8 method count (1..3), and slots sorted by distinct slot ID16. At most one of
each method kind is accepted. Each slot contains kind u8 (password=1,
passkey=2, native hardware=3), slot ID16, wrapping nonce24, descriptor length u16
and descriptor bytes. Context is bounded to 16 KiB; descriptors to 4 KiB.
Password descriptors contain Argon2 salt16 and HKDF salt32. Provider descriptors
have separate `CECPPK01` / `CECPHW01` scopes; local descriptors cannot substitute.

A fresh independent random package key32 encrypts the body with
XChaCha20-Poly1305. The body uses `CECW05RB` and u16 version1, followed by the
context commitment and the existing bounded root/Catalog/original-factor body
fields documented below. The commitment is SHA-256 over
`CEC-S05-FULLWALLET-CONTEXT-v1` + NUL, context length u64 and exact context.
The content commitment similarly uses `CEC-S05-CONTENT-v1` + NUL, body length
u64 and body. Randomized context inside the body avoids a stable cross-package
plaintext digest. No age recipient or identity is synthesized.

Each explicitly enrolled method independently wraps the same key as an OR
alternative. Its wrapping AAD is `CEC-S05-KEY-WRAP-v1` + NUL, context length u32,
exact context, content commitment32 and slot ID16. Each wrapper is 48 bytes.
The complete header is `CECW05RP` + u16 version1, context length u32, context,
content commitment32 and ordered wrappers. That entire header authenticates the
body encryption. All lengths above are big-endian. Unknown versions, duplicate
slots/kinds, invalid bounds and any noncanonical framing refuse. Body integrity
covers authenticated EOF, including truncation and trailing-data refusal.
Outer/body limits remain 64/63 MiB; original factors retain the W03 bounds below.
This is bounded in-memory I/O.

Password bytes are exact, nonempty, 1..1024 bytes, with unchanged Argon2id
v0x13, 65536 KiB, three passes, four lanes and output32. Its zeroized workspace
feeds HKDF-SHA256 with fresh HKDF salt and info
`CEC-S05-PASSWORD-KEK-v1` + NUL, context commitment32 and slot ID16.
Provider methods require fresh explicitly package-bound PRF/hmac-secret outputs;
local enrollment, local KEKs and cached successful assertions confer no package
authority. The qualified GPM route remains development localhost and may depend
on Google access; hardware/passkey provider execution is a separate measured
claim from component cryptography.

## Native save and independently intended inactive opening

The native coordinator freezes exact source identity, context, destination and
coverage under protected continuation custody before provider effects. Fresh
CURRENT authorization consumes an exact one-use action; provider output must
arrive before its original 120-second deadline and live lifecycle check.
Already admitted bounded encrypted I/O can finish after Lock without publishing
a session. New ceremonies require fresh admission for the original operation.
Default session timers remain None/None.

`PortableCandidate` preserves exact ciphertext before private no-clobber
publication. Existing descriptor/inode, mode0600, single-link, canonical private
parent and directory-sync checks apply. A retained unchecked candidate is not
checked recovery coverage. Continuation selects the original operation and
candidate; changed source/methods/destination refuse. An ambiguous seal without
a retained candidate refuses re-encryption under the original key/nonce.

`portable::import_file` requires an independently retained plan,
`IntendedCapture`, approval and independently selected public checker. It freshly
unwraps the actual saved slot, authenticates all bytes, checks exact commitments,
then runs the shared Catalog/root/owner/context and original-kit validator.
It syncs/rechecks the exact saved file before returning `INACTIVE_IMPORT`.
Neither package self-description nor successful encryption supplies intended
identity. `NativeWallet::begin_portable_open(package_id)` creates the same
`OpeningLifecycle` before prompts, with the original 120-second bound and
None/None session timers. `PortableOpening::finish` performs work outside gate
locks, rejects revoked/late or foreign-package completion and publishes no
interactive session. The cryptographic function itself creates no session.
Each advertised method needs a real separate-process source-denied saved open;
component tests and local unlock evidence cannot establish this claim.

# W04/W05 S06 origin-aware FullWallet recovery

`NativeWallet::prepare_composed_recovery` captures the authenticated local root
and Catalog, plus authorized imported spending and viewing material. The host
can select a checked own original; a real derived row without a selected
original factor remains known uncovered. The checkpoint retains every accepted
allocation and import receipt, including imports whose protected material is
unavailable. Included imported spending is checked with its own terminal leaf,
original identity/context and exact factors. Included viewing is revalidated
with the original view codec and pinned helpers, and supplies no financial
recovery. A captured import never becomes a descendant of the backup root.

The explicitly selected current body is `CECW05RB` version 3. It carries the
same root/Catalog fields with bounded origin-specific factors and a mandatory
bounded personal-record snapshot, allowing zero own factors when it contains
valid imported material. The schema-3 intended record binds the independently
authenticated root, Catalog and exact personal snapshot; the approval binds the
same body and coverage. An included import or a RootRef cannot authenticate the
backup root. The S05 `CECW05RP` version-1 protector and method contexts remain
unchanged. Current `portable::import_file_with_imports` validates v3 with
independently selected original and view checkers. The distinct active v1 purpose
retains its original positive-factor requirement and cannot acquire personal
coverage. Version 2 refuses without conversion or promotion of a checkpoint.
Native composed capture checks its 16-import bound before opening material.

Personal records are included by default, even when the authenticated cut is
empty. Capture, intended preview, exact approval, source recheck, saved bytes and
owning validation bind the same scope/history/counts/digest. The current nested
personal snapshot is explicit v2: backup preserves unresolved alternatives,
resolutions, tombstones, causal ancestry and original handled import/export
bundle receipts,
including local-only Preferences. Old nested v1 refuses without migration; outer
FullWallet v3, schema-3 approvals and CECW07F2 remain unchanged. Local live sync
consent is not restored from the backup. All existing required financial recovery
material and validators remain required. Native local record
ciphertext is path-bound; the portable body carries canonical snapshot content
under the existing package encryption, never local record keys, paths or slots.

Actual saved-file opening returns an inactive authenticated snapshot. The native
`preview_personal_application`/`apply_personal_records` adapter requires separately
authenticated custody of the same original wallet and exact destination/snapshot
consent. It rewraps under that destination's protection and atomically refuses
conflicting or stale imports before destructive writes. This exact recovery
application does not implicitly perform the separately consented S08 causal sync
merge. A local newer value or tombstone cannot be rewound by an old backup. Application does not install a
Catalog writer, financial owner, provider authority or FENCE result. The existing
complete-set/original-master and selected portable financial adapters explicitly
refuse metadata-bearing bodies until their separate composition is selected.
No cold-master financial restoration is established by metadata application.

`export_composed_recovery` and `resume_composed_recovery` use the same fresh
CURRENT admission and exact encrypted continuation. Recipient and protected
local import-record keys are not backup fields; viewing material is confined to
its own independently wrapped view envelope inside the encrypted backup.
The result is still `INACTIVE_IMPORT`. Later accounts remain Unknown. Service
horizons, live archives and authenticated public history remain external, and a
backup supplies no actor, writer, FENCE, restore/start or allocator permission.
See [selected sharing](SELECTED-ACCOUNT-SHARING.md) for the import boundary.

# W04/W05 S07 paired exchange format

The Linux native host exchanges one protected FullWallet, selected spending or
selected viewing file. The two independent display scans authenticate the
intended peers. The saved carrier is untrusted until matched against QR2 from
the intended source display.

Both QR messages use ASCII `CEC-S07:` followed by canonical unpadded Base64url.
The absolute limits are 512 decoded bytes and 704 encoded bytes including the
prefix. The only kind bytes are 1 (FullWallet), 2 (selected spending) and 3
(selected viewing). Fields appear in the order shown, with unsigned 64-bit
integers in big-endian order.

| Message | Exact length | Fields |
| --- | --- | --- |
| QR1 | 143 decoded bytes, 199 ASCII bytes | `CECS07R1`, kind, 32-byte random request ID, 62-byte canonical age X25519 recipient, 32-byte opaque destination token, expiry in Unix seconds. |
| QR2 | 145 decoded bytes, 202 ASCII bytes | `CECS07C1`, kind, 32-byte request commitment, 32-byte source commitment, 32-byte expectation commitment, saved carrier length, saved carrier SHA-256. |

The request commitment is SHA-256 of canonical decoded QR1 under the request
domain. The source and expectation commitments include that request commitment
under distinct domains. The former also binds the source capture and
generation, and the latter binds the exact typed expectations. The public QR
messages contain no private key, opening secret, stable wallet/account
identifier or coverage inventory.

The carrier starts with `CECS07A1` and an age file encrypted to the fresh QR1
recipient. Its authenticated plaintext starts with `CECS07E1`, exact decoded
QR1, 32-byte source capture, big-endian u64 generation and big-endian u32
lengths for expectations and the inner package. The exact typed expectations
and one protected inner package follow. FullWallet adds its raw 32-byte
package-only password followed by 65,536 authenticated zero bytes. The fixed
zero suffix overwrites the complete plaintext staging buffer of the pinned
age writer before it is released. The receiver requires the exact zero suffix
and reads the password into zeroizing storage.
The receiver matches saved length and SHA-256 before
opening those same bytes and verifies the repeated bindings and authenticated
EOF. No incoming field selects a filesystem path, executable or network
endpoint.

The carrier's fixed plaintext framing is 199 bytes. Inner ciphertext keeps its
own format limit.

| Kind | Expectation limit (bytes) | Inner limit (bytes) | Outer limit (bytes) |
| --- | ---: | ---: | ---: |
| FullWallet | 8,388,608 | 67,108,864 | 75,582,239 |
| Selected spending | 344 | 3,215,872 | 3,217,751 |
| Selected viewing | 2,330 | 65,536 | 68,633 |

The outer limit adds the fixed framing, expectation budget, kind-specific inner
and opening limits, 8-byte file tag, 512-byte age header budget, 16-byte nonce
and 16-byte tag per started 64-KiB plaintext chunk.

FullWallet expectations contain `CECW07F2` and three little-endian u32
length-prefixed fields. These hold the 158-byte single-Password `PortablePlan`,
canonical `IntendedRecord` and canonical `ApprovalRecord`. The 8-MiB cap
covers the complete encoded inventory. For example, 4,096 uncovered import
receipts can use more than 6 MiB for their byte arrays alone. A capture exceeding
the cap refuses before approval. It retains every covered and uncovered row
when it fits.

FullWallet uses the unchanged S05 Password protector and Argon2id parameters.
Its package-only password is 32 fresh random bytes held in zeroizing native
buffers and transported solely within outer encryption. The source freezes the
approved inner body because a new Catalog capture uses a fresh checkpoint
ciphertext. Source revalidation checks the original custody and expected
inventory. Retry publishes only the retained carrier. The receiver validates
the original expected root binding for v3, imported origins, personal snapshot and coverage with
installation-pinned checkers. It retains a separate opaque inactive result
that can reopen under fresh local approval while preserving its own root and
Catalog. Later accounts remain Unknown.

See [native custody](LOCAL-CUSTODY.md#s07-paired-exchange-custody) and the
[trusted host handoff](GUI-HANDOFF.md#selected-sharing-and-current-writer-readiness).

# W03 S06 protected portable recovery composition

This section documents retained W03 financial-factor bytes and their explicit
readers. The old `capture`/`export_saved` producers are test-only fixtures; normal
native callers produce FullWallet v3 with the personal snapshot by default.
Reading a retained v1 package supplies no personal-record coverage or current
whole-wallet claim. `NativeWallet` selected `RecoveryExportAction` is a separate
path-bound kit/card rewrap with no root/Catalog/FullWallet body.

The Linux `wallet-accounts-candidate` owner API in
[`wallet_recovery_package`](../../crates/cec-wallet/src/wallet_recovery_package.rs)
protects the original W03 root, independently usable authenticated catalog
checkpoint, and exact original software kits/cards for an explicit account
manifest. It returns an inactive validated package. It does not restore, open a
financial wallet, contact providers, FENCE, determine spendability or start an
actor. The separately invoked [S07 selected-account adapter](RESTORE.md) composes
this inactive package with the existing guarded engine and ordinary runtime.

[S08 replacement preparation](REPLACEMENT.md) captures the new destination's
actual independent root/Catalog and selected factors, checks the saved encrypted
export with its separately retained opening identity, then combines that factor
coverage with normal setup/protection readiness. The physical Q role may be
derivation account zero in its own Catalog. A saved-factor check does not run
restoration/FENCE or promise future provider availability.

The root retains authority over every supported descendant, including accounts
absent from the selected manifest. Selecting fewer factors does not attenuate
root authority. A package and its opening factor are spending-equivalent secrets;
an opaque catalog RootRef does not authenticate the root.

## Trusted capture and independent import

`CaptureGuard::acquire` borrows an already-open `Catalog`, takes the original
noncreating setup leases in canonical selected-path order, and retains them
through saved-file checking. It captures identities of `original-kit`,
`recovery-card.json`, `derived-account-binding`, `setup-command`, `original` and
`identity-ready`. It never opens a wallet/keyring/native store. Catalog identity,
selected file contents, private modes and the named setup-lock inode are checked
again before coverage returns. Acquisition order is catalog then setup; no
financial acquisition occurs.

`capture` accepts owning zeroizing root/key arrays at the trusted custody
boundary and the original encrypted checkpoint. Neither RootSecret nor
StorageKey gains a getter, serialization, Debug or Clone. No root enters runtime
IPC or actors. The existing S01 financial derivation and NAM terminal mapping are
unchanged. Zeroizing owned buffers is not a forensic-erasure guarantee.

The caller supplies `IntendedCapture`: an exact catalog identity and, for each
selected account, its original Allocate receipt, current authenticated row,
independently intended NAM owner/native context, original setup association,
original `KitTrust`, and exact kit/card digests. These expectations come from
trusted custody independently of the file being imported. Successful age
decryption alone cannot identify the intended wallet: anyone with the recipient
can encrypt an attacker-selected bundle.

`ImportedSnapshot::from_bytes` reuses the catalog envelope, canonical model and
complete accepted-command replay, returning the same read-only snapshot as file
import. Exact capture equality is required in addition to the catalog's ordinary
freshness-floor comparison. `allocation_receipt` verifies the selected original
allocation, including request/precondition/history. Imported metadata has no
mutable Catalog conversion, allocation or writer API.

`SoftwareRecoveryKitV1::self_check_expected` runs the existing original-kit
validator and compares **both** recovered delivery grants with independently
expected network/configuration/profile/genesis and the root/path-derived NAM
owner. It returns authenticated nonsecret role/material identities. The existing
`self_check` and restore/materialize APIs retain their original contracts.

The material join reuses `CEC-W03-CHECKED-MATERIAL` version1 with the original
setup association, original role labels and exact authenticated bytes: delivery
ciphers, contact public roots, recovery public key and own/outgoing provider
references. Every captured non-audit declaration must match an actual checked factor,
including its version. The preview also lists all authenticated original factors
not yet declared by that catalog stage; these are preserved without mutating
metadata. In the retained P/Q catalog, five delivery/contact/recovery references
are declared; the original kits additionally authenticate three provider references
per account. The association's original destination/request remains
identity data; import does not recalculate it from a new directory. Audit
dependencies are explicitly omitted and never claimed recovered.

## Exact development-v1 encoding

All integers are unsigned big-endian. There is no compression, arbitrary path,
command, worker pin, plugin, archive extraction or optional unknown tag. The
public outer file is ASCII `CECW03RE` (8 bytes), followed by an age X25519 stream.
Every field below, including root, catalog key and entire original kits, is
inside that stream. The plaintext is:

| Order | Field | Encoding/bound |
| --- | --- | --- |
| 1 | Purpose/version | ASCII `CECW03RC`, u16 version1 |
| 2 | Recipient commitment | 32 bytes; SHA-256 of ASCII `CEC-W03-RECOVERY-RECIPIENT-v1` + NUL + age recipient string |
| 3 | Catalog Scope | wallet ID32, opaque RootRef32 |
| 4 | Captured identity | generation u64, semantic digest32 |
| 5 | Original custody | financial root32, independent catalog StorageKey32 |
| 6 | Original checkpoint | u32 length + exact encrypted checkpoint, 1..8,388,663 bytes |
| 7 | Selected factors | u16 count, 1..16 |
| 8 | Each selected factor | derivation version u16=1, namespace32, index u32, purpose u16=1; original association32; kit blob; card blob |
| 9 | End | Exact EOF, no trailing plaintext or ciphertext |

Kit/card blobs each have a u32 byte length: kit1..3,145,728; card1..4,096.
Factors are strictly increasing by the 40 encoded path bytes, with no duplicate
path. Unknown derivation/purpose/version and zero association refuse. Counts,
lengths, remaining-input arithmetic and total limits are checked before
allocation or native checking. Total plaintext is at most 63 MiB (66,060,288
bytes); complete outer ciphertext is at most 64 MiB (67,108,864 bytes).
These bounds retain the catalog's 4,096-account capability; unselected known rows
are explicitly uncovered rather than silently dropped. Empty/unenrolled-only
captures are unsupported by this enrolled-account development adapter.

The card preserves the exact original UTF-8 JSON bytes. Its closed fields are
`original` (160 bytes in lowercase hex), `receive_root`/`change_root` (32-byte
lowercase hex), `required_until` (u64) and `transport` (`off`/`tor`). Duplicate or
unknown fields, malformed lengths/hex and unsupported kit transport/profile
refuse. This S06 adapter accepts `off` only; a syntactically known `tor` tag
is refused and does not enable a route the current restore adapter lacks.

Original `CECS26KIT` encoding remains v2 despite the `SoftwareRecoveryKitV1`
API name. Mandatory roles are Enrollment, ReceiveDiscovery, ChangeDiscovery,
ReceiveKeyCipher, ChangeKeyCipher, OwnerBootstrap, HistoryTrust and
ServiceRecovery. Supported original RequestBootstrap/ReplacementBootstrap are
preserved when present. The original kit's software backend seed/MAC is not
protected by its encrypted manifest alone; S06 encrypts the complete original
kit. Inner 256 KiB role limits and all original trust/capability checks remain.

The independent Python reference
[`recovery_package_reference.py`](../../crates/cec-wallet/tests/recovery_package_reference.py)
specifies a conspicuously synthetic vector and independent framing decoder.
Framing interoperability does not authenticate synthetic checkpoint/kit factors.

## Saved-file status, retry and coverage

`RecoveryCapture::preview` commits exact canonical plaintext SHA-256, recipient,
catalog identity, per-account kit/card digests, original roles, exclusions and
known uncovered rows. `export_saved` requires that approved preview and the
matching independently retained opening identity. It encrypts to a caller-selected
private no-clobber path with synchronized temporary write, Linux
`renameat2(RENAME_NOREPLACE)` and directory sync. Parent descriptors, canonical
paths, owner-only modes, single-link regular files and inode checks prevent
symlink/destination substitution from receiving checked status.

The implementation **reopens the actual selected file**, performs bounded age
decryption through authenticated EOF, checks the full canonical digest and every
catalog/kit/account again, then rechecks current guarded source identities and
resyncs the same selected bytes. Only this path constructs `CheckedSavedRecovery`.
Publication success, an in-memory candidate, a serialized flag or a metadata
receipt cannot construct it. Its result describes the saved factors at that
validation time, not a durable promise of future freshness.

An existing destination is never overwritten. Exact retries decrypt/validate its
original randomized ciphertext against the same approval and recipient.
`check_saved` repeats actual-file and current-source validation after restart.
Uncertain/failed publication yields no checked status and does not invalidate an
older accepted immutable handle. Interrupted temporary ciphertext may remain
private diagnostics; it is not selected or checked coverage.

`ValidatedRecoveryPackage` keeps exact recovery bytes private and exposes only
read-only catalog and factor summaries. `coverage_against` compares a current
authenticated catalog and independently supplied current factor projection with
the saved account paths, native context, backend, dependencies/versions, owner,
association, trust and kit/card digests. Label/archive-only edits make metadata
different while preserving captured factors. New accounts or changed required
material are uncovered. An old-only import reports later-account count **Unknown**.
Independent freshness is still required to detect whole-directory rollback/clones.

S02 metadata receipts keep their original meaning: independent material Unknown,
full recovery not implemented by that API. A deliberate checkpoint may update
that existing receipt without changing semantic catalog generation/digest. S06
adds no receipt database, exported catalog action or self-referential ciphertext
digest inside its own plaintext.

## Factors and external obligations

Included are the original root, original catalog factor/ciphertext, exact
original kits/cards, independent backend credential, recovered delivery/contact
authority, original enrollments/scopes and original history trust. Included
capabilities are not a claim of current service availability or horizon validity.

The protected remote archive/JointDescriptor (including local wrapping identity
and native state), providers, public genesis and authenticated signed history,
and compatible pinned recovery software/profile remain external dependencies.
Independent audit/viewer keys, S04 recipient and S05 cache identity, provider
issuer/operator secrets, validator signing keys/guards and arbitrary runtime
trees are excluded. No wallet recovery package authorizes validator signing.

The current witness helper is independently pinned from S06 checking source;
original kit/enrollment/history pins are not rewritten. The explicit worker root
is this retained source worktree's `.local/w03-s06`. Only original record open,
recovery-public-key and delivery recovery operations (5/6/8) are permitted there,
with all request paths inside that same root. Fresh owner-private scratch is
removed once child checks return, including refused imports. Plaintext may exist
transiently in memory and this protected scratch; forensic erasure is not claimed.

The retained development adapter and `scripts/wallet-w03-s06.py isolated-import`
exercise separate package-only import using Linux namespaces, individual pinned
file mounts and a fresh PID-namespace procfs for descriptor-pinned helper exec.
Host process roots, original fixture/catalog/financial/provider files and network
access are denied. The only output is inactive validation evidence.

W04/W05 consumer password/passkey/keychain/hardware/KDF policies remain open. S06
uses a caller-controlled independently retained development age identity.

## Selected-account restoration

The [S07 adapter](RESTORE.md) now selects an authenticated captured account and
materializes only its exact original factors for the existing guarded engine.
Import itself remains inactive. The original S06 encoding, saved-file checks,
independent intended trust and read-only Catalog boundary are unchanged.
Actual archive/history recovery, FENCE/currentness, recovered seed/owner/context,
normal disk reopen and per-account coverage have their separate S07 checks.
No S06 or earlier retained deadline or service horizon is renewed.

Simplification: one protected composition around the unchanged catalog and kit
validators, with a private bounded codec; no projected second catalog, persistent
receipt service, mutable imported catalog, generic archive or recovery engine.


## W06–W10 S03 owning saved-copy observations

The ordinary native saved-copy caller is documented in
[GUI-HANDOFF](GUI-HANDOFF.md#s03-saved-copy-caller). It reuses the current v3 body,
`CECW05RP` protector, original schema-3 expectations and every existing financial
and personal validator. Local copy records are outside the portable body; the
receipt cannot be recursively included in the package whose ciphertext it hashes.

`import_file` and `import_file_with_imports` retain one selected private descriptor
across full authentication/validation and recheck that descriptor, name, parent,
exact bytes/length and private-file rules. Only this owning path mints a saved-file
receipt. `import_bytes`, enrollment inventory, export hash and local unlock
success cannot do so. The receipt records only the method/slot exercised by the
successful opening; other enrolled methods remain untested. It grants no restore,
financial writer, enrollment or current service authority.

Per-location receipt storage joins that result to independently retained original
capture expectations under original-master custody. Another path requires its
own owning check. Original historical local wall time and last successful receipt
survive reopen and failed later checks. Uncertain copy-record selection reconciles
only its original encrypted candidate; it does not repeat package encryption or
claim a new opening. Saved ciphertext and consumed seal markers remain immutable.

Current v3 original-master/complete-set and selected financial adoption refusals
remain in force. A supported complete-set route still requires its exact
`RecoverySetExpectation`, matching FullWallet/continuity companion/protected
opener, scope/root/enrollment and independent component identities. S03 neither
omits personal records nor downgrades to obtain a financial pass. Provider/history
retention, trust and opening dependencies remain separate; rehearsal is NOT_RUN.

## W06–W10 S04 authorized revisions

S04 reuses FullWallet v3, schema-3 independent expectations, `CECW07F2`,
`CECW05RP` protection and S03 owning saved-file opening without changing their
formats or validators. The separate local `backup-policy-v1` record supplies
standing consent and exact revision lineage; it is not a portable recovery field,
credential or old one-use `RecoveryExport` grant. Package import cannot enable it.

The [native caller](GUI-HANDOFF.md#s04-bounded-backup-policy-caller) enrolls from a
verified current S03 base using a separate exact sensitive CURRENT preview and
approval. `BackupPolicyEnrollment::native_consent()` supplies a non-serialized,
Debug-redacted `BackupPolicyConsent` with full derived rows/backend contexts,
imported origins/full contexts, destination and finite limits from that exact
cut. These private native consent facts stay out of ordinary safe display DTOs.
Terms bind original custody generation; method/CURRENT changes across reopen
require review and fresh sensitive policy approval. Initialization adopts only
its own authenticated CURRENT successor under normal owning capability guards.
The bounded path supports imported-factor FullWallet capture, explicit
uncovered derived rows and wallet-wide personal notes only. Its scope includes
the actual root-bearing Catalog and every current origin/context; a restrictive
manifest cannot attenuate that root. Own-original factors, expanded scope or
changed included factors require review. One approved directory identity and one
Password credential relation govern immutable `backup-<package-id>.cecrp`
revisions. Invocation credentials are not retained for unattended operation;
hardware/passkey automation is not established.

An unchanged authenticated source observation performs no root capture,
credential KDF or helper work. New work retains its original source cut, plan,
package, destination and consumed-seal history before effects. A saved-only
opening creates its S03 receipt; `VerifiedPendingSelection` is an explicit boundary
before a later exact policy selection. Already saved historical revisions retain
their independent expectations and original verification time while a newer cut
remains pending. `newer_source_pending: Option<bool>` with
`source_refresh: ObservationState` distinguishes known later content from an
unknown source observation; unavailable does not become empty/current coverage.
Missing replies do not authorize a new package or reseal. Exact pending protected
non-selection bookkeeping uses `reconcile_backup_policy_operation`, never
arbitrary incoming policy bytes; receipt-selection candidates retain
`reconcile_backup_policy` and its actual saved-file checks.
Disable serializes against the consumed-seal admission marker: after admission,
only bounded existing ciphertext finishing may continue, and lifecycle checks
still deny late private results/live selection. Explicit historical reconciliation
never reenables consent.

The policy has four originals/16 policy revisions/64 operations/16 MiB plaintext;
S03 retains four captures/32 locations/256 operations/8 MiB expectations/64 MiB
plaintext. Both stores reserve remaining bookkeeping tails. One required base
capture in an empty copy store leaves at most three new automatic captures,
possibly fewer with pending/manual work or other limits. No deletion or pruning
is implemented. The later retention intent is latest three verified revisions,
daily points for 30 days and monthly points for 12 months, preserving pinned and
only-required copies; these finite bounds do not supply that horizon.

The existing Unsupported current-v3 financial adoption/complete-set paths,
Unknown services, independent opening/trust/history dependencies and unestablished
restoration/rehearsal remain unchanged. A verified revision is a saved local
opening observation, not financial recovery, independent survival or live service
completeness. See the [backend contract](W06-W10-BACKEND.md#s04-authorized-automatic-revisions).

## W06–W10 S05A destination custody

FullWallet v3, mandatory personal snapshot, schema-3 approvals and CECW07F2 are
unchanged. The [inactive restore path](../../crates/cec-wallet/src/native_restore_staging.rs)
consumes actual saved-file validation against independently retained capture,
plan, approval and ciphertext identity. A native trust codec only transports that
independent expectation; it does not authenticate its origin.

The existing recovery boundary now has a narrowly typed inactive v3 owner that
places the original root/Catalog key and complete captured body under fresh
explicit password protection. Destination-only reopen revalidates the captured
Catalog with the original key, root binding, imported rights/full contexts and
personal revision/tombstone data. There is no source installation or package
credential dependency after local selection. The captured metadata remains
immutable; known uncovered siblings and unknown later scope remain explicit.
S08 adds `StagedRestore::open_personal_sync` with current destination unlock and
exact `StagedPersonalSyncConsent` for six allowed families. It rewraps a separate
mutable personal store using captured account evidence, without changing the
original capture or restore progress. The nested protected inactive Vault payload
is schema 2 with a required initialization fact; schema 1 refuses without fallback,
migration or reset. No live sync consent is recovered from a backup.

S05A custody alone grants no financial master adoption. The legacy
`ValidatedMasterMaterial` personal guard and `stage_adoption` Current requirements
remain. S05B adds the explicit composition below; S06 separately reviews continuation.
No local verification receipts or enabled policies are installed. Exposure is
unassessed or persistent user-declared possible exposure; recovery clears neither
copied keys nor obligations. See [local schema](../current-data-formats.md#s05a-inactive-v3-restore-staging).

## W06–W10 S05B supported Derived continuation

`CatalogOpening::{begin_staged_recovery,resume_staged_recovery}` authenticate the
selected S05A destination and a separately protected continuity companion. The
fixed `recovered-master` child retains the same root, Catalog key and complete v3
body, installs the verified personal snapshot, and records its original parent
association. The original staged custody remains available. The owning Catalog
protocol still requires fresh challenged enrolled-provider agreement and separate
exact RECOVER consent. Capture-time metadata cannot allocate accounts.

Derived-only composed source capture uses its existing authenticated original
continuation key when import custody is absent. Sources with import custody keep
that existing key. Plan resume selects the same owning key before full capture
revalidation; it never enrolls a dummy import or guesses between decryptors.

`preview_staged_owner_restore` selects original factors and independently retained
capture expectations from destination protection. It reacquires enrolled Catalog
authority before preview and before Restore/FENCE, and refuses a changed head.
Original operations and the recovered archive-opening identity survive technical
recovery and cold reopen. Destination wrapping has its own identity. Imported
spending and unsupported complete-set paths remain guarded; viewing stays viewing.

`RecoveredMasterOwner::recovery_readiness` explicitly opens the actual current
financial owner, checks complete supported obligations and reservations, and
counts eligible native inputs through the owning eligibility checks. Recovered
Start separately authenticates the exact current policy and carries its opaque
history/inventory checkpoint to the backend before actor startup. Unreviewed
nonempty, unknown or unsupported work refuses while originals remain retained.
This slice dispatches no financial continuation. A quote remains readiness evidence.

Explicit Catalog progress acquisition persists captured-row outcomes and separate
last authenticated/attempted cuts in the existing promoted Vault. Pure staged
display uses cached evidence. Retained FENCE/history selection is historical
progress; the financial readiness/Start surface reacquires current evidence.
Restore-job pause and suspected exposure retain their parent owner and independent
meaning. See [caller contract](GUI-HANDOFF.md#s05b-supported-account-recovery).

W06–W10 S06 separately supports restricted observation and explicitly reviewed
continuation of an original ordinary contact payment. The positive route depends
on authentic destination-local client request/attempt records surviving at their
original location and socket. FullWallet does not reconstruct those approvals;
missing originals remain a guarded dependency. Its owning census distinguishes
completed supported history from unfinished obligations without deleting either.
No portable format, captured policy, factor coverage or restore-job exposure
semantics change. See [S06 caller contract](GUI-HANDOFF.md#s06-recovered-original-review-caller).


## S09-R2 receiver endpoint adjunct

The explicitly selected DPoS R2 recovery route adds destination-owned protected
`receiver-endpoint-evidence` beside the owning recovery/shared selection. It does
not change FullWallet-v3, personal metadata-v2, schema-3 approvals, CECW07F2, or the
eight-role selected-spending kit. A legacy FullWallet does not itself contain this
adjunct. Native initial recovery must acquire it while the original service
arrangement is available; completed selections with a missing adjunct refuse.
No historical installation or capture is converted by this route.

Acquisition validates the original account's full network/config/proof-profile/
genesis identity, the original kit and enrollment, both original provider config
commitments and all signed grants. The finite private `PNDRW09EV1` representation
contains the legitimately recovered service-recovery material, exact enrollment,
two `PNDRW09CF1` archive projections and the own-receive enrollment plus two
`PNDRW09RF1` receive projections. Archive projections retain the signed base,
enrollment and journal READ/RECOVERY; receive projections retain their one-PUT
base, enrollment and journal READ. They omit unrestricted journal WRITER,
receive-journal RECOVERY, provider seeds and unrelated state. Bounded object PUT/funding material already held by the
account remains private. The representation is not public configuration.

The endpoint evidence is at most 65,536 bytes, each config at most 16,384 and
each signed base at most 8,192, with canonical framing and no trailing data.
The protected `CECRXE01` record retains independent original/kit/enrollment and
reduced-evidence commitments. Reopening checks these commitments and revalidates
the retained signed structures; it never reacquires missing authority from a
source filesystem. Ordinary readers reject undecided candidates. Installation
reconciliation owns the exact original pending bytes. Static evidence establishes
no present writer, provider availability, remaining funding or payment consent.
Current dual-provider agreement, history/audit/input checks, FENCE exclusion and
transport UID/socket/inode/deadline limits remain separate requirements.

The native owner passes explicit bounded evidence through transport, archive
protection and the pinned archive subprocess. Worker plaintext belongs only in
bounded private scratch. A renderer receives no scoped grants. C-only cold use
must authenticate its own custody and keep its real staging lifecycle guard until
all owners close. See the scoped S09 `FOLLOWUP-02.md` for execution results and
limits; implementing this route alone does not establish cold acceptance.
