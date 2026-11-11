# W03 S02 private account catalog

[`cec-wallet-catalog`](../../crates/cec-wallet-catalog/src/lib.rs) implements a
metadata catalog, separate from the pure [S01 derivation](DERIVATION.md) and from
all financial stores. It accepts no root, leaf seed, credentials, notes, balances,
reservations, signing history or owner runtime. It opens no referenced material.
An allocation is **Unenrolled**; independent material remains **Pending** and its
custody **Unknown**. A metadata checkpoint is not an S06 wallet recovery package.

The [S09 continuity path](CATALOG-CONTINUITY.md) adds authenticated cross-device
serialization and original-master recovery above these local semantics.
Enrolled stores refuse direct new semantic mutations; inactive checkpoints
retain their read-only contract.
The selected local ciphertext may differ from the provider payload only for
authenticated local checked-capture bookkeeping. Refresh retains the greatest
valid capture generation and refuses conflicting equal-generation receipts;
the semantic body and authoritative head remain exact.

## Trusted boundary and API

`Scope { wallet_id: [u8;32], root_ref: [u8;32] }` is immutable private metadata.
Both values are opaque identifiers, not paths, root fingerprints, lookup
permissions or proof of secret identity. The caller supplies the expected scope
from its own trusted record on every open/import. S02 authenticates that metadata
association; it cannot verify absent root bytes or discover duplicate roots.

`StorageKey::from_bytes([u8;32])` takes an **independent developer storage key**
from trusted code. It must not be a financial root or account leaf. The caller
retains it separately; this crate has no key-file, password/KDF, keychain, factor,
raw-secret CLI, root-generation or consumer-unlock interface. Losing the key can
make metadata unreadable. Financial derivation alone cannot rebuild this catalog
or independent operational material. W04.01/product protection remains open.

The main calls are:

- `Catalog::create_new(path, key, scope)`: only a genuinely new wallet/root
  association under trusted caller custody, with an absent directory. Existing
  empty or partial installations refuse. A new ID for an already-used root does
  not satisfy this precondition; this is never an old-import recovery workaround.
- `Catalog::open(path, key, scope, expected)`: retained writable lifecycle,
  requiring the original stable lock and selected file. No implicit creation.
- `execute(&Command) -> Receipt`: checked allocation, rename, archive/unarchive,
  declared dependency replacement or initial backend declaration.
- `identity`, `accounts`, `lookup_request`, `coverage`: borrowed/private queries
  check the retained lock/selection. Explicit rows include empty/archived accounts.
- `checkpoint(destination)`: encrypted, synced, reopened, checked metadata and a
  second durable receipt write. Destination parent must already be owner-private.
- `ImportedSnapshot::read(path, &key, scope, expected)`: read-only checkpoint
  enumeration, identity and explicit later-account uncertainty. No mutation,
  promotion, backend attachment or namespace-allocation API exists.
- `ImportedSnapshot::from_bytes(bytes, &key, scope, expected)`: the same bounded
  checkpoint authentication, canonical decoding, exact accepted-history replay
  and independent expectation checks for a nested recovery-package checkpoint.
  It returns the same inactive read-only type and performs no filesystem access.
  `read` retains its private-file checks and delegates to this validation path.
  Aggregate readers can use `MAX_CHECKPOINT_CIPHERTEXT_BYTES` (8,388,663) to reject
  a nested length before allocating; the constant does not replace validation.
- `ImportedSnapshot::allocation_receipt(path)`: the exact original accepted
  Allocate command/result from the fully replay-validated checkpoint. This
  supports offline joins to intended account paths without opening a live catalog.
  It proves the metadata association, not the identity of supplied root bytes.

Private structs have no `Debug`/`Display`; errors are content-free codes. Public
metadata fields/Serde are intended for authorized internal callers, who can copy
them and must keep them private. Keys are neither serializable nor clonable.
Key arrays and raw codec/decryption buffers zeroize on normal drop/unwind. Parsed
metadata allocations, caller/compiler/register/cipher-internal copies and aborts
are outside that guarantee. This is not protection against a compromised process.

## Canonical body and limits

Format 1 uses strict compact JSON as emitted by the typed Rust schema: declared
struct field order, exact numeric forms, UTF-8 labels unchanged, no whitespace or
trailing bytes, unknown/duplicate fields or unsupported tags. Decode re-encodes
and compares exact bytes. Objects are typed structs, never arbitrary maps. Arrays
are ordered records; account order is allocation order, requests acceptance order,
cursors sorted by `(version, namespace)`, and dependency order is command order.

| Body field | Meaning |
| --- | --- |
| `schema` | Numeric 1 only. |
| `scope` | Immutable wallet ID and root reference, independently expected. |
| `generation` | Checked u64, initially 0; each accepted new request increments once. |
| `accounts` | Path, exact label, archive bool, `Unenrolled`, `Pending`, declared dependencies and optional backend. |
| `cursors` | Version, 32-byte namespace, u64 next index (0 through 2^32). |
| `requests` | Exact accepted command, original result generation and immutable result path. No eviction. |

The account path is exactly S01 `{version, network_namespace, account_index,
purpose}`. Numeric version 1 is checked through `DerivationVersion::try_from`;
purpose must be 1 before constructing `Purpose::FinancialSeed`. Every 32-byte
namespace pattern remains valid; no real mainnet/testnet IDs or automatic pairing
are assigned. Different namespaces can each allocate index 0. Wallet/root scope
separates associations; no additional random account UUID is introduced.

Each dependency has a closed role (`Delivery`, `Contact`, `Recovery`, `Provider`,
`Audit`), opaque 32-byte identity and nonzero u64 version. Duplicate role/identity
pairs refuse. A backend declaration has opaque identity/version and separate
32-byte genesis/configuration/profile bindings. It is absent initially and can
only be set once (or restated identically); changing it refuses. Declaration is
not independent authentication, enrollment or permission to open a backend.
S03 must authenticate the actual operating context before supplying it. Replacing
dependency declarations records current known requirements only; it does not
authorize deleting or retiring any credential or operational history.

Development resource bounds: 4,096 accounts, 256 version/namespace cursors,
16,384 retained requests, 64 dependency references per account and 256 UTF-8 bytes
per label. Plaintext is at most 8,388,608 bytes; ciphertext including envelope is
at most 8,388,663 bytes. The serialized-byte limit may bind before row counts.
These are explicit development codec limits, not permanent product/account caps.

Validation replays the bounded accepted command history into a fresh *in-memory
validation projection* and requires exact equality of all saved rows, cursors,
receipts and generation. This is not repair or a writable recovery fallback.
Duplicate IDs/tuples, unsupported versions/purposes, cursor rollback, missing
receipts, impossible preconditions or inconsistent metadata refuse. No invalid
selected state is rewritten. This intentionally reuses the required receipts
instead of introducing another integrity manifest or database.

## Exact commands, retry and durability

`Command` contains scope, a wallet-scoped 32-byte request ID, original
`expected_generation` and the complete action. Allocate includes version,
namespace and initial label; the other actions include the immutable path and
their exact payload. Canonical command bytes preserve every field. Two fresh IDs
with the same label are two allocations; labels are never deduplication keys.

Under the stable lease, request lookup precedes current-generation checks. An
identical committed command returns its original receipt even after a rename,
archive, declaration, another allocation or reopen. It does not reapply changes,
increment generation or encrypt again. Any changed field under that ID conflicts.
A fresh request must match the current generation. Its row, advanced cursor and
receipt are one selected snapshot, returned only after durable publication.
Rename/archive/unarchive never change identity or free an index. Index
`u32::MAX` advances to explicit exhausted cursor `2^32`; it cannot wrap. No delete,
gap heuristic, cursor repair or receipt eviction exists. Generation exhaustion
also refuses. Current finite limits are normally reached before integer limits.

The supported implementation is **Linux, owner-private local filesystem with
atomic rename/hard-link selection, advisory File locks and working fsync**.
Windows/macOS/mobile, remote filesystems and hardware power-loss qualification
are not established. Symlink ancestors and `..` paths refuse; the catalog and
checkpoint parent directories must be exact owner mode 0700, regular files 0600.
Readers reuse `cec_swap_core::private_io::{open_private,read_private}` with exact
mode/ancestor/size policy added locally. No existing swap or wallet API is changed.

The dedicated empty `writer.lock` is opened read-write/no-follow and held with
[`File::try_lock`](https://doc.rust-lang.org/std/fs/struct.File.html#method.try_lock).
WouldBlock maps to Busy; other lock errors remain distinct. Its inode is never
renamed/unlinked by publication. Queries/mutations check directory and lock inode
identity and the selected ciphertext digest; a changed selection invalidates the
handle. Advisory locks coordinate cooperating processes, not malicious same-user
code. The caller must retain custody of the directory and its ancestors.

Each mutation builds and validates a candidate in memory, encrypts it with a fresh
fallible OS nonce, writes a random same-directory 0600 temporary, syncs the file,
renames over `catalog.enc`, then syncs the directory. Initial selection/checkpoints
use atomic no-clobber hard-link publication followed by directory sync, temporary
unlink and another directory sync. Temporaries contain ciphertext only. A
pre-selection failure leaves the prior state usable; leftover ciphertext is
retained and never used as a substitute selected state or scavenged automatically.

Any uncertain selection/sync result invalidates the handle (`Uncertain`, then
`Poisoned`). Drop, reopen and reconcile the **original request ID**, never assume
failure means an unused index or retry with a different ID. Every writable reopen
authenticates/validates the selected bytes and re-syncs that file and its parent
before exposing any usable catalog/receipt. This is unconditional: a process
cannot recover another process's in-memory uncertainty flag. Re-sync failure
refuses reconciliation. Missing lock/selection never initializes a replacement.

## Exact encrypted envelope

The pinned [RustCrypto XChaCha20Poly1305 0.10.1](https://docs.rs/chacha20poly1305/0.10.1/chacha20poly1305/)
uses the independent 32-byte key and a fresh 24-byte nonce filled by fallible
`rand_core 0.6.4 OsRng::try_fill_bytes`. Failure has no fallback and precedes
publication. Pinned existing `zeroize 1.9.0`, `libc 0.2.189`, SHA-256 and Serde
are reused; the dependency graph has no wallet/node/proof/provider/financial store.

| Offset | Length | Value |
| --- | --- | --- |
| 0 | 8 | ASCII `CECW03C2` |
| 8 | 2 | Envelope format 1, u16 big-endian |
| 10 | 1 | Kind 1 live catalog, 2 metadata checkpoint |
| 11 | 24 | OS nonce |
| 35 | 4 | Ciphertext-plus-tag length, u32 big-endian |
| 39 | declared length | Encrypted plaintext followed by 16-byte authentication tag |

AAD is `ASCII("CEC-W03-CATALOG-AEAD") || 00 || header[0..39] ||
expected_wallet_id[32] || expected_root_ref[32]`. It binds the entire header,
format, kind and independently expected scope. No private identity/label/network
mapping appears in the public header. Exact length/EOF and authentication are
mandatory. Live plaintext is `{body,checked}`; checkpoint plaintext is only `body`.
A renamed checkpoint cannot open as a live store; live ciphertext cannot import
as a checkpoint. No compatibility/fallback reader or embedded writable flag exists.

## Checked capture and honest coverage

Semantic identity is scope, generation and
`SHA256(ASCII("CEC-W03-CATALOG-BODY-v1") || 00 || canonical_body)`.
Randomized ciphertext identity is different. The last checked capture and its
bounded account/dependency/backend projection are outside the semantic body,
generation and digest. Recording a receipt cannot stale itself.

`checkpoint` holds the lease, captures the current body, durably writes a new
checkpoint destination, reopens/decrypts/validates it, compares its exact canonical
payload and re-syncs the saved file/parent. An existing destination may only retry
the same verified body; conflicts are preserved. Only then is an internal checked
capture constructed. The current selection/body is rechecked before a second
durable live write records the receipt, preserving current metadata. Older or
same-generation-conflicting completion refuses; no capture can overwrite body or
downgrade a newer receipt. The receipt's historical identity/projection is also
checked against retained accepted commands on reopen.

Failed saved-file readback cannot improve coverage. If receipt publication fails,
the saved checkpoint remains; uncertainty requires reopen and same-operation
reconciliation. An exact same-body destination retry can finish receipt recording.
No caller boolean or asserted generation can manufacture a checked receipt.

| Query fact | Interpretation |
| --- | --- |
| Metadata `NeverCaptured` | No saved/read-back-checked capture receipt. |
| `CatalogMetadataChecked` | Same semantic generation/body as checked capture. |
| `MetadataOlder` | Current metadata advanced, including labels/archive state. |
| Known `CompleteForKnownDeclarations` | Every current path and declared dependency/backend/version was captured. |
| `MissingKnownAccountsOrDependencies` | Actual counts from comparison with the retained projection; includes later accounts or changed versions. |
| Independent material `Unknown` | Referenced secrets/history were neither read nor validated. Empty declarations stay unknown/pending. |
| `FullRecoveryExportNotImplemented` | No complete protected wallet recovery, receiving readiness, balance or spendability claim. |

Archived/empty accounts are included explicitly. There is no balance discovery or
gap stop. An old-only `ImportedSnapshot` reports later account existence
`Unknown` and count `None`, including namespaces absent from its capture. Even an
empty checkpoint cannot become writable. No override, empty-store workaround or
latestness service is supplied.

An optional independently retained `Expectation` is a **floor** for the same
scope: older generations refuse, equal generations require equal semantic digest,
and newer generations are accepted. It must not be derived from the untrusted
snapshot being checked. It is not a proof of globally latest state. Entire older
valid directory replay and independently writable clones cannot be detected from
self-stored metadata alone. S02 adds no sidecar pseudo-anchor. Nonreuse covers the
supported retained catalog lifecycle and guarded imports; monetary signing and
recovery protections remain independently required and unchanged.

## Verification and S03 consumer

The focused command is `cargo test -p cec-wallet-catalog --locked`; tests use real
encrypted files and synthetic metadata/independent keys. They cover lifecycle and
S01 derivation integration, retries/conflicts/exhaustion, a real child killed after
file+directory publication but before reply, cross-process Busy/release, a focused
pre-selection failure, uncertain selection and unconditional re-sync refusal,
private envelope/codec boundaries, actual checkpoint readback/coverage and guarded
imports. Fault hooks exist only in the unit-test binary. This is not a broad
crash matrix, native payment acceptance or power-loss hardware claim.

S03 consumes the durable `Receipt.path` and original command/result generation
through the [implemented derived-account bridge](ACCOUNTS.md). Root custody stays
with trusted coordination; the catalog format and metadata meanings are unchanged.
Complete recovery, consumer unlocking, permanent namespaces, multiple-device
spending, reusable viewing and latestness remain later work.

Simplification: one encrypted selected snapshot and the already-required request
receipts; no database, event service, financial ledger, new general filesystem
framework, key sidecar or invented successful backend. Existing financial engines
and S01 bytes are unchanged.

## Implemented S03 consumer

The [derived-account bridge](ACCOUNTS.md) authenticates the original Allocate
receipt through this live catalog before deriving a leaf. It validates the actual
backend/context and records deterministic backend/identity/protected dependency
commands with their original accepted preconditions on retry. It preserves unrelated
references. Catalog Unenrolled/Pending and Unknown custody remain unchanged; real
Create/Protect/SaveKit/CheckKit/Ready stages belong to the existing owner runtime.
No new catalog format, writable imported snapshot or generic ready command is added.
