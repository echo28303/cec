# W03 S06 protected portable recovery composition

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
