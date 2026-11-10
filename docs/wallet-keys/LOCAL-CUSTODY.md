# Local custody — W04/W05 S01A

S01A implements a new local vault and **selected financial initialization before
recovery enrollment**. It preserves the S00 supplied-material storage seam and
existing Catalog/financial encodings. It does not provide a running owner,
ReadyToReceive, spendability, payment, hardware/passkey enrollment, portable
recovery or session/action grants. **S01B is mandatory before S02.** Historical
wallets remain unchanged; there is no conversion or missing-state reset.

## Trusted APIs and ownership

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

The only successful account state is `State::RecoveryEnrollmentRequired` with
actual wallet id, head, private generation and verified height. There is no
`identity-ready`, plaintext `setup-secrets`, recovery credential, original kit or
owner actor. This status contains no secrets and is not a new GUI wire format.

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

Only password mechanism 1, Argon2id v19, is admitted. Pinned RustCrypto
**argon2 0.5.3**, default features disabled, uses its raw
`hash_password_into_with_memory` API with `zeroize` enabled. Parameters are fixed
before any costly derivation: **65536 KiB, 3 passes, 4 lanes, 16-byte random salt,
32-byte output**, the memory-constrained candidate in
[RFC 9106 section 4](https://www.rfc-editor.org/rfc/rfc9106.html#section-4).
Limits are 8 slots, 65536 payload bytes and 68000 complete envelope bytes; unknown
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

## Persistent inventory and unsupported consumers

New-format ownership is independent of protection mode. Opaque `custody-v1`
markers bind the vault root, setup and keyring; the retained `vault-v1` directory
also prevents missing-marker downgrade. The authenticated payload binds expected
vault id/location and exact selected setup. Legacy paths refuse recognized new
artifacts before effects, even with an injected valid `identity.txt`.
Whole-directory replay without independent current evidence remains undetectable;
Catalog and financial anti-rewind/current-selection mechanisms remain separate.

| Material | S01A treatment / explicit S01B obligation |
| --- | --- |
| Root and independent catalog key | Encrypted in vault before Catalog exists. Existing Catalog envelopes/commands/freshness stay unchanged. No plaintext root/catalog-key file. |
| Original allocation/path, setup request, aggregate, age identity, Original/head | Encrypted in vault, checked against actual Catalog and financial state. No plaintext alternate setup credential or initialization record. |
| Public/minimal local metadata | Format/id/epoch/mode, opaque slot ids, salts/costs/nonces, generations/commitments/hashes and locks; existing financial wallet id/context/selector/stage descriptors; public history pages. No labels, account inventory, contacts or secret keys in these headers. Unprotected mode explicitly also stores clear DEK. |
| Recovery backend, archive handoff, standalone kit | **Not created.** `pndr_recovery_kit::{export,checked,materialize}`, owner restore and archive destinations refuse new-format sources/destinations. S01B must protect worker credential handoff and preserve actual Original/trust/factors. |
| Full setup/startup/restore/handoff | **Unsupported for new format.** Setup lock/read boundaries, owner `start_file/start_inner`, restore entry/shared I/O and handoff begin/finish refuse before workers, directory creation or FENCE. S01B must adapt real selected startup/restore and readiness without reusing the master root in the actor. |
| Authorities and client/operator records | **Unsupported.** Authority-store root, client context/read/write/binary-output boundaries refuse new-format paths. S01B protects exact records, staged installation, receipts/UNKNOWN, locks and result handling. |
| Optional annotations | **Unsupported.** Separate optional-history source/destination guards and disk EncryptedStore refuse. S01B must custody its independent identity and sensitive projections. |
| Viewer/cache/export and portable recovery | Existing selected setup capture guards refuse new-format sources. S01B must adapt sensitive local readers/writers and independently custodied export/cache keys; view/spend/export scope and original cut remain separate. |
| Legacy development routes | Retain their own plaintext setup/key/recovery files and existing inode/private-path/retry guards in isolated old-format destinations. They are not protected-wallet claims or fallbacks. |

## Evidence and required next slice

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

S01B must integrate the listed guarded consumers through protected custody,
verify worker/credential enrollment and actual saved recovery, complete full
owner setup/startup and restore, and protect remaining client/authority/history/
viewer records. Preserve S01A original commands/material/Original, explicit mode,
lock order, current financial/replay checks and uncertainty. Demonstrate genuine
protected ready-owner close/reopen and relevant recovery/retained-operation
integration before overall S01 completion. S02 remains unauthorized here.
