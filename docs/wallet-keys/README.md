# Wallet keys: W03 authority and derivation

The maintained [GUI backend handoff](GUI-HANDOFF.md) maps the implemented
S01–S08 libraries, actual CLI/IPC boundaries, statuses, permissions and remaining
product gaps after S09 integration. Its decision/readiness map is the current
W03 status reference. The stage notes below identify which slice introduced each
capability; they do not limit the current tree to the S00 parent.

The [W06–W10 backend contract](W06-W10-BACKEND.md) maps the next consumers,
purpose-specific record scopes, reuse decisions and remaining integration joins.

The [W11–W15 backend contract](W11-W15-BACKEND.md) records the thirty live
choices, actual API owners, remaining scope and S00 normal-consumer preflight.

W04/W05 [S09 Catalog continuity](CATALOG-CONTINUITY.md) adds a separate
authenticated allocator lineage and original-master adoption path. An S09-capable
saved package plus its independently protected continuity material and current
providers can recover later metadata and continue allocation. Operational factor
coverage, financial recovery, current account ownership and explicit recovered
Start remain separate. Historical W03 checkpoint/import APIs retain their stated
inactive semantics.

S00 inspected source `154e4d76406c04e69995e724cb78662ec5eef7d1` on
`codex/wallet-w03`, with support parent
`95ae125c330e9fd69de3aaaf562e5e7f48bc5c2f`. This is a development baseline,
not main adoption, runtime qualification or public enrollment. Links below name
the actual source; symbols distinguish existing behavior from proposed work.
No root/account hierarchy or portable account-view runtime exists at this parent.

S01 adds only the independent [development-v1 derivation library and exact
contract](DERIVATION.md), with synthetic vectors and focused API checks. It does
not connect that hierarchy to existing wallets or change operational authority.
The source S00 predecessor is `52c151f3904aa75d3e1acdd2ea32127fbb9c1232`;
the support S00 predecessor is `dab78ceb6456c93b9248ebb0cbd8a8b8b0541a6f`.

S02 adds the independent [private account catalog](CATALOG.md), continuing source
`a3ce085aada3489f454e444e1aee321d31ad98ea` and support
`eec6bbbc3a0cab57c317f981ee2e44d8caf19f4b`. It durably records exact S01 paths,
allocation retries and declared metadata dependencies, with checked metadata
checkpoints. It accepts no root or leaf seed and enrolls no owner. Existing
financial/runtime authorities and derivation bytes remain unchanged.

S03 implements the Linux headless [derived-account bridge](ACCOUNTS.md), using
those unchanged S01 paths and S02 receipts to enter real setup and the sole owner
actor. Root custody stays with trusted coordination. The ordinary account receives
one leaf, while delivery/contact/recovery/provider material remains independent.
Catalog metadata and actual setup readiness remain separate.

S04 implements the [portable reusable account-view package](ACCOUNT-VIEW.md):
authenticated original selection, explicit recipient/content preview, protected
export and independent strict import. It adds no observer, financial opener or
service access. Both original delivery generations and exact signed object
READ/catalog DISCOVER scopes are the only exported credentials.

S05 implements the [independent observer](OBSERVATION.md): bounded authenticated
reads, private encrypted evidence/cache, original proofs and later spent observation.
Its independent cache secret authenticates local snapshot selection; the package
recipient identity decrypts approved exports. Both remain outside wallet derivation.

S06 implements [protected portable recovery composition](RECOVERY-PACKAGE.md):
the original financial root, authenticated catalog plus independent key, and exact
original selected kits/cards under caller-controlled age protection. Independent
intended-account trust and actual saved-file readback produce inactive checked
factor coverage.

S07 adds [selected-account restoration](RESTORE.md): genuine P-before-Q creation,
protected-package selection into the original guarded engine, account-bound
restored startup and explicit per-account reuse across old/latest captures.
Execution evidence and limits are recorded separately in the S07 support report.

S08 adds [scoped exposure response](REPLACEMENT.md): declared scope, independent
or protected-parent account preparation, checked saved recovery factors and
separately approved exact ordinary payments. Old authority, remaining assets and
unassessed responsibilities remain visible; selected receipt verification never
claims whole-wallet or root completion.

## Current authority inventory

“Independent” means independent of the financial seed, not a second factor.
Private filenames below describe source contracts; S00 did not read their contents.

| Material | Origin and concrete holder/caller | Authority | Export/recovery dependency and replacement limit |
| --- | --- | --- | --- |
| Scoped replacement preparation (S08) | [`wallet_replacement`](../../crates/cec-wallet/src/wallet_replacement.rs) authenticates source scope, generates independent development root/Catalog custody where required, and joins setup plus checked saved recovery factors to the replacement. | Preparation can allocate and prepare receiving authority. Only separate exact ordinary approval enters the existing account actor. Retained preparation and command associations do not become monetary journals. | Old keys/destinations, copied viewing material, remaining funds and unassessed obligations persist. No imported allocator, automatic sweep/archive, universal revocation or whole-root completion claim. See [replacement contract](REPLACEMENT.md). |
| S06 protected recovery package and independent opening identity | Trusted root/catalog custody and original selected kit/card files enter [`wallet_recovery_package`](../../crates/cec-wallet/src/wallet_recovery_package.rs); a separately retained caller-controlled age X25519 identity opens the entire encrypted aggregate. | Spending-equivalent root and original owner recovery factors. Selected manifest rows limit factor coverage, never root authority. Import is immutable and inactive, with no financial writer, restore or FENCE. | Independent intended Scope/allocation/owner/native/card trust plus approved content/recipient are required. Actual saved-file authentication and current source recheck precede checked factor coverage. Remote archive/providers/history/software remain external; audit/viewer factors are explicitly omitted. W04/W05 consumer protection remains open. |
| W03 development root and financial leaf (S01/S03) | Trusted in-process 32-byte root input to [`RootSecret`](../../crates/cec-wallet-keys/src/lib.rs); secret-only HKDF-SHA-256 network/account/purpose stages return `NamAccountSeed`. The S03 `AllocatedAccount` authenticates a live catalog allocation and transiently borrows the root to derive only that leaf; it retains no common root. | Root reaches every descendant; private ephemeral network/account branches never become public handles. Only the financial leaf exposes an explicit `borrow_for_nam` borrow. Nonsecret `DerivationPath` binds version, stable namespace, account index and financial purpose. | Trusted creation/recovery retains root custody; S03 setup and the ordinary actor receive only the selected leaf, with exact setup/native seed checks. First-use RootRef is a trusted caller association, not a root fingerprint. Root loss/compromise and later account coverage require separate handling. No existing operational credential becomes derivable and no seed-only recovery claim follows. |
| W03 catalog metadata and developer storage key (S02) | Trusted caller supplies independent `StorageKey` and opaque wallet/root `Scope` to [`Catalog`](../../crates/cec-wallet-catalog/src/store.rs); the separate crate retains encrypted metadata under a stable local lease. No financial root/leaf or actual credential is accepted. | Metadata mutation and checked allocation receipts only. All rows remain Unenrolled with Pending material and Unknown custody. Declared references/backend bindings grant no authority to fetch material, enroll an owner or spend. | Caller retains the independent key separately; it is not generated or saved beside ciphertext. Checked metadata covers known paths/declarations, not independent secrets/history or complete recovery. Old imports are read-only with UNKNOWN later accounts/count; no writable promotion. W04 consumer protection remains open. |
| Financial seed and NAM secret | [`prepare_identity_locked`](../../crates/cec-wallet/src/pndr_owner_setup.rs) preserves standalone random financial identity; derived mode supplies the exact typed leaf at 0..32, while receive at 32..64 and change at 64..96 remain independently generated. [`nam_spending_secret`](../../crates/cec-wallet/src/lib.rs) hashes the financial seed with its current domain and counter, rejecting noncanonical/zero Fp; `nam_owner_from_seed` computes the owner. [`WalletStore::seed_copy`](../../crates/cec-wallet/src/wallet_store.rs) exposes a private copy to [`WalletV2::nam_secret`](../../crates/cec-wallet/src/wallet_v2.rs). | Spending/proof authority. The terminal mapping takes no network/account arguments. [`note::owner`, `nullifier_hash`, `Opening::nullifier`](../../crates/cec-nam/src/note.rs) preserve the existing owner/secret/commitment relation. A delivery reader must never receive this secret to compute nullifiers. | Retained in the encrypted wallet metadata and the protected recovery archive, with the original setup identity retained separately. S03 feeds the selected account leaf into this unchanged mapping; an existing standalone seed is never relabeled or reinterpreted as a root. A sibling account cannot repair common-root exposure. |
| Retained owner/runtime | [`OwnerRuntimeHandle::start` and its startup helpers](../../crates/cec-wallet/src/pndr_owner_runtime.rs) reopen the original wallet/keyring and pass `WalletV2` plus authenticated `VerifiedIncremental` to [`PndrOwnerBackend`](../../crates/cec-wallet/src/pndr_owner_backend.rs), owned by [`RuntimeActor`](../../crates/cec-wallet/src/runtime_actor.rs). | Sole ordinary monetary actor: approvals, reservations, exact outbox, import, proof work and recovery guards remain here. The actor has account spending authority today, not a wallet-wide W03 root. | Preserve the same durable locks, intents, generations, signing/operation history and authenticated head. Timeout or missing response does not release inputs or authorize a replacement payment. S03 selected startup checks the exact account leaf under this real writer before actor dispatch. Ordinary unselected entrypoints refuse derived bindings; existing handles and operations stay account-bound. |
| Receive/change delivery seeds and `DeliveryGrant` | The two independent setup seeds become purpose/role/generation-bound keys through `create_wallet`, [`PinnedArchiveWorker::protect_delivery_key` / `recover_delivery_key`](../../crates/cec-wallet/src/pndr_recovery.rs) and [`DeliveryKey::from_seed`](../../experiments/pndr-private/src/nd1.rs). [`DeliveryGrant`](../../crates/cec-wallet/src/pndr_envelope.rs) holds a seed, `Context` and `Association`; [`pndr_enroll_delivery`](../../crates/cec-wallet/src/pndr_note_import.rs) retains generation records in the private wallet. | Open exact delivery ciphertext. [`pndr_nd1::Context`, `check_association`, `check_seal_key`](../../crates/cec-crypto/src/pndr_nd1.rs) bind network/config/profile/genesis, purpose, role, generation, owner and distinct delivery/recovery key IDs. `DeliveryGrant::new` alone is not authenticated receipt evidence. | Original receive/change key ciphertexts and the recovery backend recover these seeds. S04 exports the original receive/change delivery seeds and authenticated READ/DISCOVER scopes; S05 observes them independently. Changing generation does not erase copied keys or grant access to undisclosed generations. These existing independent seeds are not reconstructible from the financial seed. |
| Receive/change contact issuers | Two independent [`ContactIssuer::generate`](../../crates/cec-crypto/src/pndr_contacts.rs) RedPallas scalars plus public keys append 128 bytes to make the 224-byte setup identity. `create_wallet` protects them in `owner-authorities`; `contact_issuers` restores exact scalar/public pairs. `receiving_bundle` signs with them; [`pndr_request_worker::sign_and_seal`](../../crates/cec-wallet/src/pndr_request_worker.rs) receives private issuer material through the pinned worker input. | Contact/bundle/payment-request authentication, not NAM spending. Contact signing material is excluded from a viewer. [`pndr_contact_store::ContactData`](../../crates/cec-wallet/src/pndr_contact_store.rs) instead retains observed history, high-water and conflict data; it is not the issuer secret. | Recovery requires the original protected authority record and backend/archive. Lost or conflicting material does not generate a substitute issuer. Preserve contact history/floors and authenticated updates; copying or relabeling an account cannot revoke issued contacts. |
| Provider READ/DISCOVER | [`laboratory::provision_domain`](../../experiments/pndr-mailbox/src/laboratory.rs) provisions random scope/grant identities, signed through `Store::provision_journal_service`. [`Store::provision_inner_all`](../../experiments/pndr-mailbox/src/store.rs) generates or accepts a separately provisioned service signing seed. [`catalog::Enrollment::new`](../../experiments/pndr-mailbox/src/catalog.rs) verifies DISCOVER and object READ against the service pin, namespace, catalog and generation. Holders are original discovery/enrollment records; reader consumers verify catalogs and GET receipts. | Catalog enumeration and object retrieval within authenticated limits. Object READ is right **2**; `authorize_catalog_access` refuses authentic credentials of the wrong type. Decryption additionally needs the selected delivery seed. | Original kits retain receive/change discovery and service enrollment records. Provider pins, configuration, generation, capacity and retention remain necessary; a financial root neither issues provider capabilities nor guarantees service availability. Scoped updates are explicit; old copies cannot be remotely erased. |
| Writer, recovery, ESCAPE and maintenance permissions | Separately provisioned signed journal credentials in [`journal::LaneFields`, `Capability12`, `request`](../../experiments/pndr-mailbox/src/journal.rs), retained by owner/service recovery bootstraps and used by publication/restore. Journal READ=1, WRITER=2, RECOVERY=3 belong to a different grammar from object READ=2. | Journal PREPARE/SELECT require WRITER; FENCE requires RECOVERY. [`publication_escape`](../../experiments/pndr-mailbox/src/publication.rs) requires WRITER; maintenance/migration has separate authenticated authority. These rights are not viewer credentials. | Keep original bootstrap, funded scopes and authenticated successor FENCE/history. [`publication_migration_binding`](../../experiments/pndr-mailbox/src/publication.rs) exposes historical DATA, not a current writer. A viewer, directory entry, kit checksum or copied `writer_context` cannot acquire writer authority or migrate another owner's scope. |
| Fixed CEC-VIEW audit key | [`grant::encrypt_snapshot`](../../crates/cec-disclosure/src/grant.rs) generates a fresh independent age X25519 identity per export; [`runtime_client::snapshot_generate_encrypted`](../../crates/cec-wallet/src/runtime_client.rs) publishes separate private grant/key files. `decrypt_snapshot` and the standalone verifier consume them. | Decrypt one fixed selected snapshot. It is neither an account FVK nor delivery, spending, contact or recovery authority. Encryption itself does not authenticate the exporter or receipt. | Preserve the key and original ciphertext separately; wallet recovery cannot regenerate this independent key. Original manifest, mode, challenge and cut remain binding. Copying keys/plaintext defeats attempted remote revocation. Keep this format unchanged when adding account viewing. |
| Local vault, wrapping and wallet identity (W04/W05 S01A/S01B) | [`secret_store::prepare_initial`](../../crates/cec-wallet/src/secret_store.rs) independently generates the age wrapping identity in `identity.txt` and random `llwr-wallet-id`; `initial_wallet_identity` feeds the joint head. `EncryptedStore` keeps its explicit disk route. The [local custody contract](LOCAL-CUSTODY.md) now protects root/catalog/full setup/wrapping material with password OR slots or explicit unprotected mode, and supplies age identity to actual selected financial initialization/reopen without `identity.txt`. | Local data access and identity binding, not a password or hardware-factor policy. Development wrappers retain a plaintext identity in an owner-private keyring; the explicit supplied route authenticates retained ciphertext under the writer lease before opener effects. S01A initialization returns RecoveryEnrollmentRequired; explicit S01B selected capabilities continue original recovery, protected service/owner operation and actual guarded restore. S02 unlock/action grants remain separate. | [`JointDescriptor::encode` / `decode`](../../crates/cec-wallet/src/pndr_recovery.rs) carry the retained local identity through the protected archive. Preserve anti-rewind/head checks; missing identity/history cannot be silently replaced. S01A/S01B local custody uses selected supplied identities and scoped record keys; full-original recovery still depends on the existing authenticated vault and declared services/history. Later session grants remain pending. |
| Original recovery backend and kit | [`SoftwareBackend::enroll`](../../experiments/pndr-private/src/authority_vault.rs) independently generates an X-Wing seed and MAC. `write_owner_private_new` stores both in the software credential. [`SoftwareRecoveryKitV1`](../../crates/cec-wallet/src/pndr_recovery_kit.rs) packages that credential, original trust and role files; the API name is V1, current `CECS26KIT`/manifest format is v2. | Spending-equivalent original recovery when required services/history survive; the standalone kit's software credential is **unencrypted at rest**, even though its manifest is encrypted. This is not two-factor secrecy. | Preserve original credential, encrypted archive, key/authority records, authenticated role files and independent trust. Seed-only restoration cannot reconstruct these independent materials. S06 protects the complete selected original kits/cards, root and catalog/key in an outer aggregate. S07 explicitly selects one captured account for guarded restoration; import alone stays inactive. Restoring a kit never authorizes validator signing. |
| Optional NAM admission/issuer authority | [`NamAuthorityData`, `nam_provision_authority`, `nam_authority_seed`](../../crates/cec-wallet/src/pndr_send_store.rs) retain explicitly supplied Ed25519 seeds by exact purpose/public key, consumed by `pndr_send`/`PndrOwnerBackend`. Local [`supply_authority_seed`](../../crates/cec-wallet/src/nam_payments_native.rs) and [`authority_seed`](../../crates/cec-wallet/src/nam_fees_native.rs) derive fixture authority from retained setup material under fixture-specific domains; S12 explicitly aliases `issuer_k0` to `admission`, sharing that seed/key. | Only the explicitly enrolled admission/issuer operation. This local fixture derivation is not the future W03 hierarchy; absent authority remains unsupported. | Full retained state includes authority rows/sequences where provisioned. Purpose/public-key consistency and nonreplacement checks remain. S01 must not silently claim these operational roles are available from every account leaf. |
| Validator identity and private signing history | [`ProvisionedIdentity::provision`](../../crates/cec-store/src/identity.rs) independently generates an Ed25519 signing seed and continuity nonce. [`DurableWriter`](../../crates/cec-store/src/writer.rs) retains the key, continuity guard and approved/signed history. [`cec-lab`](../../crates/cec-lab/src/lib.rs) separately generates transport keys/metrics credentials and accepts the distinct Comet public key. | CEC voting/registration, transport and engine signing have their own identities and contexts; none is granted by a wallet seed, viewing export or recovery kit. `DurableWriter::sign` reads durable approved intent and persists its signed vote before returning. | `open_nam_with_limits` binds the original key/initialization/guard and replays retained batches; missing used storage refuses. Preserve the original private history and engine signer protections. Public replay and wallet recovery cannot reconstruct private signing decisions or authorize voting with a recovered key. |

No actual seed, key, credential, wallet state or retained fixture is part of this
document.

## Implemented derivation and later setup boundary

**[`crates/cec-wallet-keys/src/lib.rs`](../../crates/cec-wallet-keys/src/lib.rs)**
implements the [exact development-v1 contract](DERIVATION.md): HKDF-SHA-256
Extract+Expand at each secret-only network, account and purpose stage. Its
production dependencies are pinned HKDF/SHA-2/zeroize, with no CEC wallet, crypto,
NAM, runtime, provider or database dependency. The existing `crates/*` workspace
membership needs no change. Independent fixed vectors cover root/network/account
separation and financial production purpose plus a test-only alternate domain.

`RootSecret`, `DerivationPath` and `NamAccountSeed` expose the pure typed seam.
Supported version/purpose and array/integer types exclude alternate encodings;
unsupported numeric versions refuse. Owned secret buffers zeroize on drop, with
the documented KDF temporary-state and authorized-caller-copy limitations.
The financial leaf is exactly the existing 32-byte terminal seed input, not a
new scalar mapping. NAM owner/nullifier relations remain unchanged.

The root stays in trusted setup/recovery coordination, outside ordinary account
actors. S03's leaf-taking adapter in `pndr_owner_setup.rs` reuses
`pndr_import_history::create_or_resume_fresh_enrollment` and the existing
enrollment/protection sequence, retaining independent operational material.
It does not overload the 224-byte identity or reinterpret existing stores.
The pure S01 crate itself has no enrollment or export implementation.

## Implemented catalog and S03 setup handoff

[`cec-wallet-catalog`](../../crates/cec-wallet-catalog/src/lib.rs) implements
[`CATALOG.md`](CATALOG.md): one strict bounded encrypted metadata snapshot,
independent of financial stores. `Scope` binds independently expected opaque
wallet/root metadata; it does not verify secret identity. `StorageKey` is an
independent trusted developer key, never the financial root or derived leaf.
No key-file, root custody or consumer unlocking policy is introduced.

`Catalog::create_new` requires a genuinely new wallet/root association and an
absent directory. `open` resumes the retained locked store without implicit
creation. `execute(&Command)` commits account/cursor/exact receipt together and
returns `Receipt.path`, the unchanged S01 `DerivationPath`, only after durable
publication. Exact retries precede generation checks and preserve their original
result after later metadata changes. Rename/archive never change identity or
reclaim an index. Uncertain publication requires reopen and reconciliation of the
original request; writable reopen validates and re-syncs selection and parent.

`accounts`, `lookup_request`, `identity` and `coverage` query explicit private
records, including archived/empty accounts. `DeclareDependencies` records bounded
role/opaque-ID/version declarations only. `DeclareBackend` records a separate
opaque backend and genesis/configuration/profile context once, allowing identical
restatement; changing it refuses. Dependency replacement grants no permission to
retire credentials/history. S03 authenticates actual context and validates
independent material; the S02 metadata subsystem provides no successful enrollment
state.

`checkpoint` saves encrypted metadata, reopens/authenticates/validates the actual
saved bytes, then durably records checked coverage outside the semantic body
generation/digest. Freshness and known path/dependency coverage are separate:
labels/archive can make metadata older, while a new account/reference version
can leave known coverage incomplete. Independent material remains Unknown and
full recovery export is unimplemented **by this metadata-checkpoint subsystem**,
including when declarations are empty. S06's protected package has its own checked
factor coverage; it does not relabel S02's enums.
`ImportedSnapshot::read` exposes captured rows without allocation or promotion;
later-account existence/count remain UNKNOWN even for absent namespaces.
An independently retained `Expectation` supplies a freshness floor. Without one,
whole-directory rollback or independently writable clones cannot be detected
from self-stored metadata. See the catalog contract for exact format, bounds,
Linux/local-filesystem scope and protection/durability limitations.

## Account-view package and independent observer

S04 implements step1; [S05](OBSERVATION.md) implements the separate bounded
reader, encrypted cache and original-proof/later-history composition in steps2–4.

1. Use [`account_view::preview` / `export`](../../crates/cec-wallet/src/account_view.rs)
   on the authenticated S03 selection, then the independent
   [`cec-disclosure::account_view::import`](../../crates/cec-disclosure/src/account_view.rs)
   with trusted owner/native context/content digest, recipient identity and pinned
   native validators. The typed projection includes original receive/change
   delivery seeds and four READ/DISCOVER scopes; no journal, recovery, signing
   or financial authority. The [format contract](ACCOUNT-VIEW.md) defines the
   exact original scope, key-wide limits and explicit replacement semantics.
2. Verify catalogs through [`catalog::Verifier`](../../experiments/pndr-mailbox/src/catalog.rs)
   and object bytes/receipts through [`protocol::verify_get`](../../experiments/pndr-mailbox/src/protocol.rs).
   Keep limits, exact receipt equality and scope/context checks. Then use
   `ValidatedAccountView::open_delivery` with the approved package and pinned
   native crypto helper. Request binding, full EOF,
   successful worker exit and exact payload association are still required.
3. For supported ordinary Transfer outputs, map the authenticated payload's NAM
   context, transaction, output index and opening to `SelectedOutputDisclosureV1`.
   [`check_candidate`](../../crates/cec-disclosure/src/lib.rs) proves association
   only; `verify_receipt` needs independently selected `ApplicationGenesis` and
   genuine `VerifiedReplay`, including signed successor R=F+1. Decryption or a
   provider receipt alone is not monetary inclusion or finality.
4. Use the authenticated encrypted observer snapshot and complete-prefix floors,
   never `WalletStore`, financial intake or
   writer acquisition. Missing verified nullifier evidence yields **UNKNOWN**
   spent status; no balance/spendability inference follows. Existing
   [`control::verify`](../../crates/cec-disclosure/src/control.rs) alone creates
   `VerifiedNullifier` from a verified proof, and
   [`verify_control`](../../crates/cec-disclosure/src/composed.rs) joins it to the
   authenticated selected receipt/spend cut. Control-only remains `NotChecked`.
   `observe_later_spent` consumes the opaque original composition and genuine
   later history; it preserves the original proof cut and full spend-index join.

The implemented [`account_reader`](../../experiments/pndr-mailbox/src/account_reader.rs)
uses only HEAD/PAGE/GET from exported signed scopes and independent provider
mapping. Its pinned helper authenticates complete prefixes from zero and exact
catalog-to-GET receipt equality. The original owner reader keeps its exact-root
checks. [`account_observer`](../../crates/cec-disclosure/src/account_observer.rs)
reconstructs genuine receipts and original/later control results on cache reopen;
failed sources and unresolved objects preserve previous facts with explicit gaps.

The ordinary owner route is unsuitable: [`PndrOwnerServices::discover`](../../crates/cec-wallet/src/pndr_owner_services.rs)
uses the original recovery backend to recover the delivery key. Its
`import_discovered` enrolls it, performs intake/prepare/commit and checks eligibility
in `WalletV2`; [`pndr_open` / `pndr_prepare_delivery`](../../crates/cec-wallet/src/pndr_note_import.rs)
call `nam_secret` for ownership/nullifiers. Disabling send commands on that actor
would not remove its recovery or spending authority.

Keep [fixed CEC-VIEW grants](../disclosure/CONTRACT.md) as their own format. Current
receipt verification supports original ordinary Transfer outputs only, with
SelectedRecords coverage. Genesis, issuance, staking and swap-origin viewing,
complete account history and automatic discovery of undisclosed activity are not
provided by these primitives. An offline owner cannot prove control/nullifiers
for notes it has never observed. Unsupported/unknown is never zero, unspent,
spendable or complete.

## Recovery boundary and actual surviving dependencies

Current recovery needs more than the financial seed: independent delivery seeds,
contact issuers, software backend seed/MAC, local wrapping identity/wallet ID,
original enrollments/capabilities and retained authenticated private/public history.
Fixed audit keys remain independent exports with separate custody. The kit's
`KitFileRole` fixes enrollment, receive/change discovery, receive/change key
ciphertexts, owner bootstrap, history trust and service recovery; optional request
and replacement bootstraps obey the chosen profile's requirements. An old export
cannot gain replacement authority by later re-export or an untrusted directory.

[`KitTrust`](../../crates/cec-wallet/src/pndr_recovery_kit.rs) must come from an
independently trusted original expectation or trusted custody of the original kit.
`SoftwareRecoveryKitV1::read_identity` reads identity DATA, not self-authenticating
trust. `self_check` validates the original package, not current availability or
latest writer state. Original history/engine genesis, helper/worker pins, service
enrollment and required horizon remain distinct authenticated inputs.

[`pndr_owner_restore::restore`](../../crates/cec-wallet/src/pndr_owner_restore.rs)
and [`pndr_sender_restore`](../../crates/cec-wallet/src/pndr_sender_restore.rs) own
the current restore engine. Preserve absent private destinations or explicitly
supported same-destination guarded continuation, authenticated archive/public
replay, native/private joins, original obligations, successor FENCE, writer
attachment, delivery import, eligibility checks and disk reopen. A partial restore
remains guarded; an unavailable/expired service or missing history cannot be
converted into a new identity, zero balance or released locks. Runtime
`check_restore_guard` rechecks while holding the actual wallet writer. The
[setup guide](../../crates/cec-wallet/PNDR-OWNER-SETUP.md) records the original-only
replacement directory-freshness limitation; ordinary renewal does not establish
original-only recovery across an expired roster.

The existing restore runtime is also development/path-bound: `restore_mode`
requires supported destination/coordinator roots and exact archive codec/profile,
and refuses a Tor selection. The outer package does not make those adapters
portable. Later portability needs an explicit trust/transport integration while
preserving these guards and the same restore engine.

**Correction to the starter map and former format prose:** S01 corrects the stale
Orchard-vault sentence in
[`CURRENT-FORMATS.md`](../../crates/cec-wallet/CURRENT-FORMATS.md).
`SoftwareBackend::enroll` generates independent X-Wing/MAC secrets;
`joint_enrollment` serializes network/config/profile/genesis plus the random
`Selection.wallet` (`llwr-wallet-id`) as the 160-byte original identity. Tracked
Rust source has no `SpendingKey`/`FullViewingKey` consumer beyond the reexports in
[`cec-crypto::lib`](../../crates/cec-crypto/src/lib.rs). Orchard still supplies
RedPallas contact signing and canonical tree carriers through
[`pndr_contacts`](../../crates/cec-crypto/src/pndr_contacts.rs) and
[`nam_tree`](../../crates/cec-crypto/src/nam_tree.rs), and remains in the private
worker's transitive dependency graph. Preserve these actual dependencies and all
historical software/evidence. Do not revive removed `wallet_setup`, Orchard
monetary addresses or old monetary readers. S00 corrected this inventory; S01
also corrects that sentence, without deleting runtime dependencies or formats.

The implemented [S06 protected composition](RECOVERY-PACKAGE.md) reuses the
original catalog and kit checkers, joins both delivery recipients to the derived
owner, preserves exact original factors, and returns an immutable inactive import.
Its independently retained development age identity opens the whole aggregate.
Captured factor coverage remains distinct from provider/archive/history availability,
current authority and S07 restore. Later accounts are unknown to an old-only import.

## Integration ownership and coordination triggers

`cec-wallet-keys` is implemented in S01 and `cec-wallet-catalog` in S02.
The S03 setup/runtime adapter, S04 portable package, S05 observer and S06 protected
recovery composition are implemented. S07's owner-authorized retained continuation
completed both restores, ordinary reopens, onward lost-reply reconciliation and
authenticated accounting. Its original incomplete run remains preserved in the
S07 support report. S08 adds the scoped replacement composition and exact-payment
boundary; its separate report records actual native evidence and limits.
Current paths are inspection references, not blanket edit permission.

| Boundary | New location / merge-sensitive adapters | Actual consumers and invariant | Coordinate when |
| --- | --- | --- | --- |
| Setup/financial | Implemented `crates/cec-wallet-keys` and S03 `wallet_accounts.rs`, with narrow `pndr_owner_setup.rs` / `pndr_owner_runtime.rs` seams | Setup supplies one financial leaf to the unchanged NAM terminal relation; the existing actor keeps account authority, reservations and outbox. Independent credentials survive exact retries. | Preserve the binding-before-identity order, byte-exact native leaf check and original request/context. No master root in IPC/status/actor configuration. |
| Catalog/setup handoff | Implemented `crates/cec-wallet-catalog` and `cec-wallet/src/wallet_accounts.rs`, with narrow owner setup/runtime adapters | Live catalog lookup authenticates the original Allocate receipt. A strict versioned association precedes independent identity; real setup and selected runtime check exact leaf/context. Checked role references extend metadata coverage without claiming custody. | Preserve catalog → setup → financial acquisition order, original setup/catalog requests and independent factors. No root/sibling/config secret authority enters the ordinary actor. |
| Reader/disclosure | Implemented owner `account_view.rs`, portable `cec-disclosure::account_view`, native crypto/scope/reader helpers and `cec-disclosure::account_observer` | The original package has independently approved owner/context/content trust. S05 supplies separately trusted transport and authenticated history. Fixed grants keep cut/mode/challenge; no financial import, writer or root. | Preserve strict package validation and original reader guards. Retain the carried provider audit/read reuse and coordinate shared parser changes. |
| Recovery | S06 outer `wallet_recovery_package.rs` and S07 `wallet_recovery_package/restore.rs`; existing kit/restore/runtime modules | Protected aggregate preserves original material and checks saved-file coverage. Import stays inactive; explicit selected restore retains FENCE/guard/current-authority checks. Later accounts change coverage; adoption alone does not refresh readiness. | Preserve selected-account and exact original-factor joins, current format and separate imported Catalog boundary; never convert retained kits silently. |
| Contact/escrow | Merged `pndr_owner_setup.rs`, `pndr_contact_store.rs`, `pndr_request_worker.rs`, `pndr_escrow.rs` and `swap_owner.rs` | Contact issuer and delivery seeds have different authority. Escrow sealing/opening uses pinned workers, independent participant approval and exact native context. A typed escrow/nullifier lock is not an ordinary available note; contact authentication is not funding/claim eligibility. | Recheck actual overlapping edits before changing contact material, worker ABI, owner configuration or recovery role records. Swaps S04's incomplete native acceptance is separate from the presence of these modules. |
| Validator operations | Existing `crates/cec-store/src/{identity,writer}.rs`, `tools/engine-guard`, node signer/startup and private signing history; no W03 validator module | Validator signing authority and prior sign decisions remain separate from wallet recovery and account viewing. Public replay cannot reconstruct missing private signing history. | Any key replacement/recovery or signer API change needs the specific validator owner and supported recovery procedure; account restore alone never restarts voting. |

S09 reconciles the already-merged source at `d188c9760db4cc6b5842d8acea22d00963b9e940`.
At support `0e7a43070b7642e08412ec2ea4ce107de3f30b92`, DPoS S06 is PASS at isolated
development scope (F3753/signed 3754); swaps S04 is IN_PROGRESS. The
[handoff](GUI-HANDOFF.md) records these distinct evidence cuts. Shared filenames
across worktrees are not global locks; coordinate actual overlapping edits.

## Approved requirements, open choices and handoff

The approved W03 requirements are: one protected root with hardened network and
account separation (independent roots for experimental wallets); a reviewed hybrid
architecture retaining independent operational credentials; a versioned derivation
and discovery contract before durable genesis enrollment; fixed grants plus a
distinct reusable portable account-view export; guided replacement through
explicitly authorized ordinary operations; and protected portable complete
recovery materials without a separate raw-root/spending-key export UI.

Each wallet is an independent recovery unit; account authority is separate and
funds/change remain with the funding account. Shortfall does not authorize another
account's spending. Individual approval remains the default; advanced UI controls
grant no authority. Labels do not change key identity; archiving is reversible,
and removal has separate recovery/obligation checks. Root exposure requires a new
independent root, not a sibling account; replacement provides no ownership override,
universal remote revocation, automatic fund movement or guaranteed rescue.

W04.01 remains unanswered. W04/W05/later work must resolve local storage/unlock
protection, password/passkey/OS-keychain policy, mnemonic/hardware/authenticator
roles, recovery/discovery UX, multiple-device spending, full viewing fields and
all-origin completeness, privacy-service defaults, genesis distribution/enrollment
and GUI design. S00/S01/S02 choose none of these through hidden defaults;
the S02 supplied-key adapter is a development boundary only.

**S09 handoff boundary:** the [current caller contract](GUI-HANDOFF.md) preserves
the [S08 replacement contract](REPLACEMENT.md), exact financial approval,
original-operation handling and PARTIAL wallet/root progress. GUI implementation,
writable Catalog recovery, consumer custody and W04/W05 decisions remain later
work. S03–S08 retained contexts, deadlines and uncertain operations remain separate
historical evidence; integration does not renew them.

Simplification: reuse the existing terminal NAM relation, actor, catalog/receipt
verifiers and restore engine. Add only missing derivation, reader and package
boundaries when authorized; no duplicate ledger, actor, permission system or
coordination service. S01 needs no runtime deletion, generic KDF menu, public branch
handles, production viewer-purpose placeholder or new parser. It removes the
stale Orchard-vault sentence and superseded proposed-S01 guidance.
S02 uses one selected ciphertext and the already-required request receipts rather
than a database, financial ledger, event service, general filesystem framework,
key sidecar or invented successful backend. S03 adds one immutable derived association and staged exact follow-ups, reusing
the current setup stages and sole actor. Superseded next-S03 guidance is replaced
with its concrete successor handoff. S04 reuses the native parsers and bounded
helper transport, adding one canonical allowlist and no observer database,
revision registry, financial opener or owner recovery-container export.

S05 reuses the native catalog/GET, receipt, control and complete spend-index
verifiers, one encrypted snapshot and explicit finite polls. It adds no financial
engine, new circuit, background scheduler, compatibility reader or scanner database.

S06 reuses the original checkpoint and kit validators with one protected envelope,
no mutable imported catalog, receipt database, arbitrary archive or restore engine.
