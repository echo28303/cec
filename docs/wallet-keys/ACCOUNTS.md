# W03 S03 derived accounts through the owner runtime

The Linux-only, default-off `wallet-accounts-candidate` feature connects the
[S02 retained catalog](CATALOG.md) and unchanged [S01 derivation](DERIVATION.md)
to the existing [owner setup](../../crates/cec-wallet/PNDR-OWNER-SETUP.md) and
[sole financial actor](../../crates/cec-wallet/PNDR-OWNER-API.md).
It supplies no root vault, consumer unlock policy, second ledger or actor.

[S08 scoped replacement](REPLACEMENT.md) reuses this authenticated allocation,
setup and runtime boundary. Physical fixture roles and derivation account indices
are distinct: independent P/Q Catalogs can each allocate account zero. Preparing
the destination creates no financial approval; movement requires a separately
approved exact ordinary quote. Imported recovery snapshots remain read-only.

## Trusted selection

[`AllocatedAccount::authenticate`](../../crates/cec-wallet/src/wallet_accounts.rs)
accepts a live `Catalog`, borrowed `RootSecret`, independently selected `Scope`,
original allocation `Receipt`, and independently expected `DerivationPath`.
It checks the exact retained `lookup_request` result, requires `Action::Allocate`,
checks scope/version/namespace/path and the current corresponding row, then
derives only that financial leaf. A receipt, current account struct, arbitrary
path or imported checkpoint is not an allocation capability. Rename/archive and
later declarations do not rewrite the original command or invalidate its identity.

The resulting handle retains the allocation and terminal `NamAccountSeed`, never
the root or sibling intermediates. It has no Debug, serialization or raw-seed
export. `owner()` returns the unchanged NAM public owner for fresh authenticated
genesis, before any independent setup identity is generated. The finite local
native initializer also borrows this authenticated leaf internally for genuine
genesis owner proofs; no secret enters its output/configuration.

`Scope.root_ref` remains opaque. First use relies on trusted caller root custody;
it cannot prove that a supplied root is the intended one, detect duplicate roots,
or establish latestness. Reentry checks the candidate leaf against retained setup
and the actual native wallet. There is no public root fingerprint or root-storage
facility. The independent catalog storage key is not a financial leaf.

## Binding and public API

`AccountBinding` contains a stable `BackendReference` and explicit
`AccountContext {network, configuration, profile, genesis}`. A derivation namespace
is not a native network ID. The application chooses this association and resolves
the canonical private `CreateWallet.directory` itself; `opaque_id` is never a
path, URI, executable or fetch permission. Backend genesis/configuration/profile
must equal the actual application genesis and runtime expectations. No permanent
mainnet/testnet namespace is assigned.

The account methods are `create`, `query`, `protect`, `reconcile_dependencies`
and `start`. Each authenticates the original allocation through the live catalog
again. They accept the independently selected binding, original `CreateWallet`
and `SetupEnvironment`. Create/query/material checks accept optional original
`ServiceSettings`: published wallet reentry requires them for the maintained
publication-aware opener; absence refuses instead of falling back to an
unpublished wallet. `protect` consumes the real service settings and history trust.
`start` accepts ordinary `OwnerRuntimeConfig`; internal deadline/readiness-hook
variants serve the existing native controller. No secret field is added to the
serializable config, IPC, status or command line.

The setup ID is a separately selected nonzero 16-byte `CreateWallet.command_id`.
It is retained alongside the full 32-byte catalog allocation request ID, never
truncated or regenerated. Association hashing uses SHA-256 and fixed field order:

1. `CEC-W03-ACCOUNT-ASSOCIATION`, NUL, version u16be=1; wallet ID32,
   root reference32, original allocation request32; S01 version u16be,
   namespace32, index u32be, purpose u16be; backend opaque ID32/version u64be;
   native network32/config32/profile32/genesis32; expected financial owner32;
   setup ID16; destination byte length u32be and exact absolute OS path bytes.
2. `CEC-W03-BOUND-SETUP`, NUL, version u16be=1; hash from step 1; SHA-256 of
   the existing complete setup request encoding. That request retains transport,
   native context, engine/worker digests, original height and exact original
   setup/history/engine/worker paths.

The private `derived-account-binding` record is exactly
`CEC-W03-SETUP` followed by byte version 1, association32, expected owner32,
and complete setup request SHA-25632. Exact length/version/content are required;
there is no old-format conversion, automatic adoption or reset. Labels, archive
state and the current whole-catalog generation are not financial identity.

## Durable ordering and exact retry

Acquisition order is **catalog lease → setup lease → financial writer**.
Setup/actor code never reacquires the catalog. Startup checks occur within its
real opened writer before handing the same wallet to the existing backend/actor;
there is no separate financial opener that races actor creation.
The selected setup directory is passed transiently from the original request.
Runtime `owner_root` scopes services and may enclose that account directory;
it does not select the account. The setup lease and identity checks use the exact
selected directory, while wallet/keyring/public-pages paths must match its
children. An enclosing service scope cannot redirect financial state to a sibling.

Create first checks allocation/context/destination without choosing credentials.
It records the intended immutable catalog backend, then writes the derived
binding under the setup lease **before** the existing setup command and any
independent identity. Binding-only interruption can complete only that exact
request. Legacy setup/create/query/protect/archive-selection/runtime entrypoints
refuse a derived binding; derived setup refuses legacy identity or a standalone
partial legacy setup command. Missing binding/secrets with downstream evidence
does not authorize regeneration.

The existing 224-byte setup identity holds the exact typed financial leaf in
`[0..32]`. Receive/change seeds `[32..96]` and both contact secret/public pairs
`[96..224]` keep their independent generation and interpretation. Reentry checks
the binding, byte-exact setup seed, expected owner, and actual retained native
seed under its lease **before** the identity-ready shortcut. Published checks
reuse original publication authority without manufacturing a fresh protection
challenge. Legacy standalone identities retain their original bytes.

Catalog and owner files are not one atomic transaction. Backend-only metadata
can therefore precede completed setup. After real identity work, create declares
checked identity dependencies; after real service enrollment, call
`reconcile_dependencies` with original service settings for provider references.
Failure after identity completion preserves all factors and is retried on the
same association. Follow-up IDs hash `CEC-W03-ACCOUNT-COMMAND`, NUL, u16be=1,
association32, role byte length u16be, then `backend`, `identity-dependencies`
or `protected-dependencies`. Accepted requests reuse their original full payload
and original generation. An unaccepted request uses the current generation under
the retained catalog lease. An accepted dependency retry preserves later metadata
and refuses missing/changed required declarations; it never silently undoes an
archive, replaces a backend, allocates another index or retires credentials.

## Actual readiness and independent material

Create returns the actual awaiting-protection stage, not a receiving bundle.
Protect retains existing native history, original trust, worker, finite funding,
capacity, enrollment and challenged service checks. SaveKit exports the existing
software kit and separately retained original trust card. CheckKit reselects and
semantically checks the actual saved file against that independently chosen trust
before ReadyToReceive and the signed receiving bundle. Reopened status preserves
the durable stage with `service_protection_verified=false`; only a fresh successful
protection call supplies its own challenge result.

Dependency references come from checked retained delivery ciphers, contact
records, original recovery material and authenticated provider/context identities.
Receive/change roles remain distinct. References have stable role-specific opaque
IDs/version 1, never secret bytes or executable paths. The bridge creates no Audit
reference without an actual grant and preserves unrelated declared dependencies.
Adding real references makes an older metadata checkpoint incomplete; a later
checked metadata capture covers those known declarations. Catalog rows still say
Unenrolled/Pending, independent custody stays Unknown, and complete wallet recovery
is not asserted by catalog metadata. The separate [S06 composition](RECOVERY-PACKAGE.md)
checks captured original factors; runtime setup readiness remains a separate fact.

The software setup secret file and whole software kit are spending-equivalent.
The kit is not encrypted as a whole by its encrypted internal manifest. This
development path chooses no W04 password/passkey/keychain/hardware policy and
does not choose consumer common-root custody. The separate S06 composition wraps
the original root/catalog/kit factors in age protection and requires independent
intended-account trust; its imported package remains inactive.

## Account-bound operations and portable account viewing

Each selected runtime holds one account/context for its lifetime. Startup checks
the independently expected destination and original context, requires saved-kit
readiness and compares the selected leaf under the actual publication-aware
wallet writer before actor start. Existing reservations, history/recovery guards,
approval/outbox, exact pending operation query and reconciliation are unchanged.
Selecting another account cannot retarget an existing handle or approval.
Change and CEC fees remain with the funding account; shortfall grants no sibling
inputs. Archive and rename are metadata, not authority revocation or input release.

The [S04 account-view adapter](ACCOUNT-VIEW.md) uses these selection/binding APIs
and the existing setup lease to project authenticated original delivery and
object READ/catalog DISCOVER authority. Preview/export never opens the financial
store, recovery backend or provider and never reconciles catalog metadata. Fixed
VIEW grants remain unchanged. Continuous observation, original-kit restore into
a new catalog, aggregate recovery, multi-device spending, GUI policy and public
activation remain outside this adapter.

Simplification: reuse S01/S02 bytes, the setup lease/request/stages and existing
publication-aware actor. Only one derived association record and deterministic
catalog follow-ups are added; there is no general coordinator journal, registry,
new financial database, compatibility migration or second readiness state machine.

The finite S03 controller can select a diagnosed same-r2 owner correction with
`run --owner-build <immutable-build-id>`. The supplemental build binds the retained
runtime, native manifest, original controller and exact corrected source set.
Only the owner test executable changes; service pins, genesis, original deadline,
setup factors and payment state remain retained. Original manifests and failed
captures are preserved. This is a bounded local continuation facility, not a
wallet migration or replacement payment path.

## Restored derived accounts

The [S07 selected-account result](RESTORE.md) is the separate supported startup
path after total original-device loss. It authenticates the captured allocation,
original factors and actual recovered seed/owner/context, then uses the same
sole actor and ordinary currentness checks. It does not recreate S03 setup
commands/secrets or promote imported Catalog metadata. Original derived startup
continues to refuse restored indexed directories.
