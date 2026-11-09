# Current financial custody interface — W04/W05 S00

S00 separates caller custody of the independent age wrapping identity from the
current financial store. It does not implement a password/passkey vault, session
locking, full local encryption, recovery-factor enrollment or hardware support.
The [authority inventory](README.md#current-authority-inventory) and
[selected-account contract](ACCOUNTS.md) still govern financial authority.

## Actual trusted entrypoints

[`financial_custody`](../../crates/cec-wallet/src/financial_custody.rs) is a Rust
backend composition API, without CLI/RPC, serialized key input or secret getter:

- `prepare_initialization(wallet, keyring, &seed, &Context, engine_genesis,
  &age::x25519::Identity) -> wallet_id` creates or exactly retries the existing
  purpose-bound `enrollment.age` and independent `llwr-wallet-id`. The caller
  must durably retain its wrapping identity **before** committing this state.
- `open_joint_head(wallet, keyring, Context, wallet_id, &Identity,
  create_initial, Option<Arc<Authority>>) -> OpenedJointHead` authenticates the
  exact retained initial or selected financial ciphertext under the head's
  writer lease. `create_initial` permits only the existing fresh-selector
  contract. The supplied path never reads, creates or falls back to
  `identity.txt`, even if a valid disk identity exists.

The head flows into the existing `IndexedStore::stage_joint_fresh` or
`IndexedStore::open_joint` / `WalletStore::open_joint`; there is no second
serializer or financial engine. `pndr_import_history` shares the existing
initialization encoding and one enrollment/replay implementation between
`create_or_resume_fresh_enrollment` (disk wrapper) and
`create_or_resume_fresh_enrollment_with_identity` (trusted internal adapter).
The latter is the S01 setup integration point; current owner setup still calls
the explicit disk wrapper. Other legacy creation/reopening/restore factories
remain file-backed until deliberately integrated.

## Authentication and effects

[`OpenedJointHead::open_custodied`](../../crates/cec-abci/src/joint_head.rs) is the
narrow cross-crate composition boundary. Its trusted wallet authenticator is
mandatory for supplied material. `cec-abci` now uses the already pinned age
0.12.1 type to retain that material; no dependency version changes are required.

1. Validate private locations, original writer lock and publication mode. Acquire
   the existing sole writer lease; decode the exact retained selection against
   the independently expected context and wallet id. Missing existing selection
   remains loss; creation cannot reset retained objects/history.
2. Expose only read-only `OpeningSelection` DATA during authentication, with the
   exact selector checked before and after. Compare retained `llwr-wallet-id`
   under the same lease. No unlocked preflight selects a different object later.
3. For initialization, authenticate the retained purpose-tagged `enrollment.age`
   and its network/configuration/genesis/profile. Exact initialization retry
   additionally compares the full original seed/context/engine bytes. If a stage
   exists, validate its original selection, wallet, context and generation.
   For a selected current store, validate its rooted descriptor and exact anchor
   commitment, manifest hash/length, authenticated encrypted envelope, context,
   wallet and generation. Both routes reuse the indexed engine's real age
   decoder and manifest parser. Complete page/record audits retain their existing
   indexed/financial boundaries; pre-open decryption is not replay authority.
4. Only after authentication and selection recheck may the opener install the
   initial selector, retry durability, resume the original pending private
   publication or attach the original current authority. Existing publication,
   history-intent, guard, exact reconciliation and anti-rewind checks remain.
5. Indexed staging/opening, intent authentication and archive verification all use
   the retained supplied material through `with_identity_reader`. Disk-backed
   heads instead reopen the private file and compare the retained inode/device;
   no failure switches from supplied mode to disk mode.

The borrowed caller identity remains caller-owned. Opening retains one age
identity clone for the head; the indexed engine parses its own owned identity
for its existing lifetime/export needs. Age's identity wraps x25519-dalek's
`StaticSecret` with enabled zeroize-on-drop; temporary encodings use age
`SecretString`. Plaintext enrollment, key-reader and archive buffers use
`Zeroizing`. This limits lifetimes on success, refusal and drop; it is not a
promise to erase compiler copies, swap, crash dumps or a compromised process.

No on-disk/wire encoding, financial derivation or replay constructor changes.
No persistent custody-mode marker, migration, replacement key, timeout, automatic
recovery or writer bypass was added. The unused retained-file getter was removed;
initialization encoding and decryption/manifest parsing are shared rather than
duplicated. Current disk wrappers are still needed by their callers.

## Custody inventory and S01 obligations

All paths below describe formats and code, not collected owner runtime material.
Private permissions are not encryption. Retain exact originals during S01.

| Material / owner | Current write → read entrypoint and opening credential | Durable identity / plaintext status / S01 integration |
| --- | --- | --- |
| Financial root / selected leaf; trusted account coordinator | `RootSecret::derive_nam_account_seed` → `AllocatedAccount::authenticate`, derived setup and selected startup; trusted root input | Original live allocation receipt, DevV1 path and setup binding. Root stays outside the ordinary actor; setup currently persists the selected leaf in plaintext `setup-secrets`. S01 must custody the root and protect that file without deriving wrapping material from the root. |
| Catalog key and metadata; Catalog caller | `Catalog::create_new/open`, `execute/checkpoint`; independent `StorageKey` | Encrypted catalog/checkpoints bind `Scope`, exact original requests, generation/digest and stable writer lock. Key is already caller-supplied, not stored by Catalog. Reuse this boundary in S01. |
| Financial wrapping identity; trusted custody or explicit development wrapper | S00 `prepare_initialization/open_joint_head`; disk `secret_store::prepare_initial`, `initial_plaintext`, joint/indexed open, intent/archive readers | Supplied route has no plaintext key file. Disk wrappers retain plaintext `identity.txt`, inode and private-path checks. Exact ciphertext/context/selection authenticates supplied material. S01 supplies the protected identity to this seam. |
| Fresh financial initialization; same backend | `prepare_initial[_with_identity]` → initial plaintext/joint/indexed staging; same independent age identity | `enrollment.age` is encrypted purpose-bound original seed/context; `llwr-wallet-id`, selector and initialization-stage descriptor are private plaintext identity/selection data. Preserve partial-initialization refusal and exact retry; no key/ciphertext recreation on loss. |
| Setup financial/delivery/contact secrets; setup coordinator | `pndr_owner_setup::prepare_identity_locked` → `read`, `check_identity_locked`, setup, owner runtime and recovery/export readers; private-file access | `setup-secrets` is 224 plaintext bytes: financial, receive/change seeds and two contact issuer pairs. Exact setup command, native context and derived/restored associations remain binding. S01 must protect the aggregate and adapt its readers. |
| Original recovery credential and role factors; owner/recovery worker | `SoftwareBackend::enroll/write_owner_private_new/read_owner_private`, `pndr_owner_setup`, `SoftwareRecoveryKitV1` | `recovery-backend` and standalone CECS26KIT v2 software credential are plaintext spending-equivalent material. Role ciphertexts/archives need original credentials, enrollment, trust, history and service horizons. S01 protects custody without replacing association/FENCE/history guards. Outer W03 recovery packages are separately age-encrypted. |
| Selected authority records; owner/services | `private_authority_store::accept` → `read_selected`; signed-record validation, stable installation lock | Owner-private plaintext transport/authority metadata, exact staged/selected bytes and durable floor. A wrapping key does not replace signatures, interruption refusal or the original writer association. Review sensitive fields for S01 protection. |
| Client context, exact requests/receipts and operator results; RuntimeClient/operator | `RuntimeClient::open`, retained-command dispatch/query and private result writers; private-file access | `context.json` and retained JSON are plaintext privacy-sensitive records. Preserve socket/UID context, exact request identity, attempted/UNKNOWN receipts and financial locks. S01 protects storage without reissuing commands. |
| Optional display history; optional-history backend | `secret_store::EncryptedStore::create/open/save`; its own disk age identity | `annotations.age` is encrypted optional display history with a separate plaintext keyring identity. S00 does not refactor it or claim it as financial acceptance. S01 must integrate its custody separately. |
| Viewer/cache/export material; separately authorized view/export caller | `account_view`, account observer `ObservationCache`, fixed grant and saved recovery-package APIs; independent age recipient/cache keys | Protected packages/cache are encrypted, caller key custody remains separate; exported scopes/decrypted results are sensitive. Preserve view/spend/export separation and original expected scope/cut. Portable factor enrollment remains later work. |

## Evidence and next step

Focused tests use fresh disposable directories and real age/current indexed
storage: supplied creation, exact retry, encrypted row/metadata staging,
close/reopen without `identity.txt`, competing-writer refusal, wrong material
with and without a valid disk key, ignored unusable disk path, foreign context/id,
tampered stage/manifest and missing ciphertext. Joint-head regressions cover the
authentication lease, refusal before initial install, post-auth selector change
and disk inode/permission/symlink refusal. Existing affected wrapper and selected
account regressions are recorded with results in the support S00 summary.

This is **unselected initialization** evidence: `InitializationRequired` survives,
and `WalletStore::open_joint` refuses activation. The selected-current manifest
branch and actual enrolled publication/archive continuation are implemented and
reviewed, but not exercised with an active-wallet fixture in S00. Native payment,
provider/validator campaigns and consumer vault/hardware qualification are
`NOT_RUN`. No `CompletedReplay` is manufactured for testing.

S01 should introduce trusted protected custody and route selected setup through
`create_or_resume_fresh_enrollment_with_identity`; ordinary current opening can
compose `open_joint_head` with the existing indexed/financial engine. Then adapt
remaining file-only startup, history recovery/restore, optional history and
inventory readers explicitly. Preserve Catalog → setup → financial-writer order,
the leaf-only actor, exact retained operations and recovery guards. S00 adds no
automatic fallback or claim that these consumer integrations already exist.
