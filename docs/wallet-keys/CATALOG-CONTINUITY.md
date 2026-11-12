# Catalog continuity and original-master recovery

The current external trusted Rust host uses the public `NativeCatalog` and
`CatalogOpening` APIs plus opaque `MasterOwnerRestore`, `RecoveredMasterOwner`
and `RecoveredMasterWallet` in
[`native_catalog_owner`](../../crates/cec-wallet/src/native_catalog_owner.rs).
See [GUI-HANDOFF](GUI-HANDOFF.md) for actual methods, independent inputs,
lifecycle ownership, safe projections and construction versus runtime evidence.
Raw master custody, record keys and financial owner construction stay private.

The Catalog authority is separate from per-account financial authority. The
Linux native path in [`native_catalog`](../../crates/cec-wallet/src/native_catalog.rs)
coordinates the same master's metadata. An account still needs its own current
financial writer, authenticated history and protected operational factors.

## Enrollment and durable selection

Enrollment binds the original protected root and independent Catalog key to
the immutable scope and existing DevV1 derivation. Its private HKDF commitment
does not expose a root fingerprint. The original protected master retains the
signed enrollment, device signing identity and independent recovery identity.
A provider root pointer refuses a different enrollment for that same binding.
Captured legacy material is never automatically enrolled as a new master.

[`pndr_catalog_authority`](../../crates/cec-core/src/pndr_catalog_authority.rs)
defines domain-separated enrollment, mutation, handoff, recovery, durable
decision and challenged-observation bytes. Provider zero compares the exact
predecessor, epoch, writer authorization and successor under its existing Store
write lock. A synchronous WAL batch selects the signed decision and complete
encrypted payload together. Provider one retains authentic provider-zero
decisions; it cannot select a competing successor. Current use requires fresh
challenged agreement from both providers and a complete prefix extending the
retained floor. An earlier observation never replaces the final atomic compare.

This uses the existing trusted primary/two-provider availability model. It adds
no consensus rule, timeout takeover or offline concurrent allocator. The
enrolled funded service horizon still applies. Both provider services and their
retained selected payloads must survive recovery. Losing every independent copy
is outside this promise. Retention is bounded, fails closed at capacity and
never evicts receipts or reuses indexes.

All semantic commands use this lineage: allocation, rename, archive,
dependencies, backend declarations and origin-aware imports. The original
namespace/index/purpose derivation, complete command replay and exact receipts
remain unchanged. Local saved-capture receipt bookkeeping does not advance the
semantic head. `Catalog::execute` and `execute_import` refuse new semantic
mutations after enrollment; a historical exact receipt remains observation.
Current adoption preserves the newest authenticated local checked-capture
receipt. This bookkeeping can produce a different local envelope for the same
semantic body; it neither changes the provider-selected payload nor authorizes
a mutation. Initial enrollment retains its exact original ciphertext before
dispatch, including across an interrupted local checkpoint.

## Same-master use and uncertainty

Initial sharing approves an exact standing peer relationship with fresh native
authentication. A one-use S07 exchange receipt does not establish that
relationship. Ordinary create/edit retrieves current metadata and, when needed,
performs the exact authenticated handoff before its own command. A handoff and
its following allocation are distinct decisions. Account ownership does not
move with Catalog ownership.

Create `CatalogOpening` before prompting and attach its lifecycle handle to the
same lock/session/sleep/window events as other native openings. A late factor
or provider response cannot revive a revoked interaction. Pending exact work
survives revocation; private projections require a live session when returned.

Before dispatch, protected native records and Catalog staging retain the
original operation, command, predecessor, candidate ciphertext and successor.
Restart queries the original operation before any exact redispatch. Changed
payloads conflict; uncertain outcomes retain their guard. Replica repair copies
the missing original signed decisions and ciphertexts, then challenges both
providers again. It does not generate replacement commands.

[`lineage.rs`](../../crates/cec-wallet-catalog/src/lineage.rs) authenticates the
entire selected body before local adoption. A remotely committed mutation is
materialized from its exact staged bytes. Stale-directory writes refuse;
adopting current state requires an authenticated new transition. Interrupted
destination installation completes only its original authenticated selection.

## Source-unavailable recovery

S02 adds mandatory personal records to current FullWallet v3. Its inactive
saved-file validator and metadata-only same-wallet application support that
snapshot; the legacy original-master/complete-set financial adoption adapter
refuses metadata-bearing input. The explicit S05B staged-password composition
preserves that snapshot through supported Derived recovery. The historical
S09/S10 results below retain their pinned formats and scope. No metadata is
silently dropped or converted, and opening grants no Catalog or financial writer.

S05A additionally stages the original v3 master and captured snapshot into a fresh
protected destination through the [inactive API](../../crates/cec-wallet/src/native_restore_staging.rs).
It reuses original-master Vault custody without a Current decision, because that
new type exposes no writer/allocator or financial conversion. The captured
snapshot stays read-only, and every row remains activation pending. The existing
writer-capable Current/companion/adoption guards are unchanged. S05B retains the
current-continuity and genuine financial restoration boundary below; S06 retains
continuation review. No historical evidence is reinterpreted.

An S09 recovery set comprises an actual saved protected FullWallet package,
independently protected continuity companion, enrolled recovery authorization
and available current providers. Save it after genuine lineage enrollment.
The package preserves its captured root, Catalog key, receipts and operational
factors; current providers retain complete later encrypted Catalog contents.
An old hash or minimum generation alone cannot reconstruct later rows.

[`protected_master_recovery`](../../crates/cec-wallet/src/protected_master_recovery.rs)
adopts the original root and Catalog key into destination-owned protection.
It stages exact destination custody before recovery dispatch and authenticates
the selected successor before making a Catalog writable. It does not invoke
`ProtectedSetup::create`, manufacture a setup request or replace generated root
fields. Ordinary portable decoding continues to return `InactiveImport`.

Current metadata preserves Derived, ImportedSpending and ImportedViewing
origins, receipt history, archived rows, declarations and high-water marks.
Later inventory may be known while its operational factors remain uncovered.
An imported leaf or viewing scope never becomes a descendant of the master.

For a covered Derived owner, the supplied-identity adapter uses the genuine
original-kit recovery/FENCE engine and authenticated current history. Its
destination records and wrapping identity belong to the recovered master.
The original archive opening is learned only from its cryptographically recovered
descriptor bound to the current signed native publication. It is retained under
destination wrapping before FENCE and reused for financial services and disk
reopening; it is distinct from the new local wrapping identity.
An exact native Restore action and fresh destination authentication precede
financial recovery; Catalog recovery approval does not authorize that FENCE.
`recovered_start_preview` and `start_recovered` require the actual local policy
generation and explicit `pause_first` choice on first use and reopening. A
package does not restore Pause or start background authority.
The recovered runtime verifies the exact admitted S09, S10 or S05B authorization purpose and retained
FENCE successor epoch. Recovery keeps its authenticated public history cache in
the same private destination boundary before ordinary startup.

Package authentication, current metadata, factor coverage, financial writer
admission, history, observed spendability, a usable quote and Catalog writability
are separate results. A quote is not evidence of a new settlement. Native
verification results belong in the historical S09/S10 support reports. S11 adds
caller composition; platform portability remains deferred and public activation
remains unauthorized.

### S05B currentness and original recovery

The staged v3 route uses the existing independently encrypted companion and
challenged complete provider prefix/floor selection. Its protected child carries
the original parent intent, root/key/body and personal commitment. Parent CURRENT
and pause checks accompany child configuration checks, including direct cold
openings. A new local writable root is never constructed.

`CatalogOpening::open_staged_catalog` reuses a live authenticated parent without
recursively opening its held Vault lock. `preview_staged_owner_restore` accepts
explicit provider transports, reacquires their enrolled current decision at both
preview and exact Restore admission, and refuses a changed predecessor. Catalog
RECOVER, account Restore/FENCE and policy Start retain separate admissions.

`NativeCatalog::{read_staged_progress,refresh_staged_progress}` distinguish retained
observations from explicit current acquisition. Refresh returns a new session
after its protected progress mutation. Transport unavailability preserves the
last authenticated cut and owner selection with a shared gap. Missing account
factors remain independent gaps. Progress mutation resumes only its original
candidate through `CatalogOpening::resume_staged_progress`.

## S10 complete Linux hardware recovery set

The selected Linux route adds `wallet_recovery_set` and a separate exact native
`HardwareRecoverySetAction`. The saved set contains the existing FullWallet,
existing encrypted continuity companion, and the new hardware-protected companion
opener. Independently retained expectations bind the set ID, original root,
enrollment identity, Catalog scope, exact component hashes/lengths and companion
recipient. The candidate cannot supply its own expected trust. Current provider
agreement, original covered financial factors and authenticated history remain
required; later missing operational factors remain uncovered.

The native source freezes its encrypted plan before a ceremony, consumes a new
full-set sensitive grant, retains a seal-attempt marker and exact ciphertext, then
publishes without replacement. Completion requires a fresh saved-file assertion
after the initial key and opening identity have been dropped. A failed or changed
continuation preserves the original files. The source-side encrypted plan is
continuation state, not a required recovery input.

Destination protection has its own explicit native preview. Reusing the eligible
credential creates fresh local salts, vault/slot context and DEK without registering
another credential. Saved-candidate readback and cold opening use actual assertions.
Catalog recovery, financial Restore/FENCE, and recovered Start remain distinct
admissions. The fresh S10 fixture uses its own exact roots, purpose and worker pins;
no S09 R1/R2 or S08 R5 guard or deadline is renewed.

Windows and macOS are deferred by the owner because native targets are unavailable.
This implementation does not qualify cross-desktop W05.05. Actual Linux results and
remaining physical-event coverage belong in `reports/CEC-W04-W05/S10/SUMMARY.md`
in the matching support worktree.
That retained attempt completed Restore/FENCE and explicit Start. Its authenticated
contact receipt remains `unknown / QUERY_COMMAND / no_payload`; quote, healthy
close and financial cold reopen are NOT_RUN and its allowance expired. S11 neither
reopens it nor repeats its completed stopped-state receipt audit.

## Simplification

The implementation reuses canonical Catalog replay, encrypted payloads,
protected records, Vault publication and the original financial recovery engine.
It adds only a Catalog-specific decision domain and original-master adoption;
there is no second metadata database or general coordination service.
