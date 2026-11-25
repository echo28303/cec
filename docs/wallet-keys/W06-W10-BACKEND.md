# W06–W10 backend integration and record scopes

The S15 foundation handoff reconciles the delivered S01–S11 native adapters and
S12's development-only description. The inspected predecessor is source
`dd91a8ae9165e4ade3966c58c148387dc7987f1a`, support
`c496990e41cdfb288169548a0d7d3a822001f5ad`; these identify the reused evidence
cut, not a claim that every product decision is complete. The maintained
[native caller contract](GUI-HANDOFF.md) owns current methods, native/renderer
boundaries, lifecycle and exact effects. W04/W05 S11 is the older
[host-construction handoff][w04-s11]; W06–W10 S11 is local network routing.

The [30-decision map](#original-decision-coverage) below is the primary coverage
register. **S13 and S14 remain DEFERRED / CONDITIONAL_NOT_READY / NOT_STARTED**.
Whole-wallet recovery remains **PARTIAL**, and public activation is **DISABLED**.
S15's [ordinary example and lifetime contract](GUI-HANDOFF.md#s15-local-host-composition-and-lifetime)
are construction evidence for its unexecuted service-backed flows. Its fresh
local custody/lifecycle/restart check passed, including the separately executed
fresh authenticated child; the exact selectors and scope are in [S15's report][s15]; it cannot establish financial restoration or receiving
readiness. No historical private wallet is reopened for this handoff.

S09 connects protected Linux/password recovered Derived custody to the existing
writer coordinator and native lifecycle. S09-R2 is **PASS at its selected
Linux/password scope**: recovered C2 → spending import B3 → recovered C4,
exact lost-reply reconciliation, current readiness/quote, required-provider
refusal/restoration and source-denied C-only cold reopening. Its receiver-owned
`PNDRW09EV1` / `CECRXE01` endpoint evidence remains a separately required local
adjunct, not part of FullWallet v3. See support
`reports/CEC-W06-W10/S09/FOLLOWUP-02.md`. Earlier `SUMMARY.md` and `FOLLOWUP-01.md`
retain their PARTIAL/BLOCKED outcomes and historical UNKNOWNs. Whole-wallet
recovery remains **PARTIAL**; this result grants no public activation.

## Reuse map and implementation ownership

The trusted native host owns selection, credentials, lifecycle and exact consent.
`NativeWallet`, `NativeCatalog` and their opaque adapters retain authority; the
existing owner actor remains the sole financial engine. The named owners retain
each boundary; a deferred gap is work only after its explicit reentry trigger is
selected.

| Consumer | Existing owner / source | Reused evidence and exact remaining work |
| --- | --- | --- |
| S01 recovery coverage | [NativeCatalog::inventory](../../crates/cec-wallet/src/native_catalog.rs), [complete recovery-set adapters](../../crates/cec-wallet/src/native_catalog_recovery_set.rs), [wallet_recovery_package](../../crates/cec-wallet/src/wallet_recovery_package.rs), [wallet_replacement::InventoryEntry/InventoryProvenance](../../crates/cec-wallet/src/wallet_replacement.rs) | S01 implements [NativeWallet recovery inventory](../../crates/cec-wallet/src/native_recovery_inventory.rs) over authenticated local custody/Catalog and opaque capture/package results. [W04/W05 S06][w04-s06] and [S09][w04-s09] retain their original financial/Catalog scopes. Replacement caller declarations are not authenticated coverage; service/financial readiness remains unestablished without its owner. |
| S02 personal records; S08 synchronization | [personal records](../../crates/cec-wallet/src/personal_records.rs), [native adapter](../../crates/cec-wallet/src/native_personal_records.rs), [master custody](../../crates/cec-wallet/src/protected_personal_records.rs) | S02 supplies protected records and current FullWallet composition. S08 adds bounded causal conflicts/resolutions, terminal tombstones and an explicitly consented encrypted-file route for authenticated same-original custody, including metadata-only inactive staging. Catalog remains the account-label owner; no financial writer is activated. |
| S03 saved copies; S04 revisions | [NativeWallet::{prepare_composed_recovery,resume_composed_recovery,export_composed_recovery}](../../crates/cec-wallet/src/native_session_portable.rs), [recovery package](RECOVERY-PACKAGE.md) | [S05][w04-s05]/[S06][w04-s06] demonstrate protected saved-file opening and inactive imports within their method/input scope. S03 implements explicit per-location saved/opened observations and private durable copy records; financial restoration remains separate; S05A adds inactive v3 destination custody below. S04 implements the narrow [standing revision policy](#s04-authorized-automatic-revisions) and lineage. One-use export approval is not standing policy. |
| S05 original-master/per-account restore | [CatalogOpening::preview_owner_restore, MasterOwnerSelection and recovered stages](../../crates/cec-wallet/src/native_catalog_owner.rs), [restore](RESTORE.md), [Catalog continuity](CATALOG-CONTINUITY.md) | [S09][w04-s09] executed original-master recovery, allocation 7, covered Derived-owner Restore/FENCE, explicit Start, quote and cold reopen. S05 owns resumable job/per-account progress, uncovered dependencies and deliberate pause; imported-account financial activation is not established by that result. |
| S06 original pending operations | [RuntimeClient / RetainedCommand](../../crates/cec-wallet/src/runtime_client.rs), [original-operation semantics](GUI-HANDOFF.md#actionable-failures-and-original-operation-ownership) | Existing retain/load/query_original and specific continue_original_contact_payment/continue_original_swap/staking continuations own request identity and effects. S06 owns a scoped review/eligible-action projection, using original journals rather than a new financial journal. Historical W04/W05 S08 lost-reply evidence retains its original scope. |
| S07 fixed-role exchange / Known Access | [native_session_exchange](../../crates/cec-wallet/src/native_session_exchange.rs), [paired_exchange](../../crates/cec-wallet/src/paired_exchange.rs), [protected exchange records](../../crates/cec-wallet/src/native_exchange_records.rs) | [S07][w04-s07] executed all three inactive exchange kinds and interrupted reconciliation. Adopt the protocol; S07 adds the bounded authenticated Known Access projection described below. |
| S09 writer/recovery composition | [SharedWriterCoordinator and opaque host adapters](../../crates/cec-wallet/src/native_shared_host.rs), [native_shared_writer](../../crates/cec-wallet/src/native_shared_writer.rs), [protected_shared_owner](../../crates/cec-wallet/src/protected_shared_owner.rs) | [S08][w04-s08] executed A→B→A and two genuine self-payments; W04/W05 S11 exposes normal-library construction. Adopt existing writer exclusion and exact FENCE; S09 connects genuine recovered custody to the same holder/destination protocol and normal host; its focused report owns actual execution evidence. |
| S10 Create/Restore/Add; S11 network routing | [AccountBinding/AccountContext and AllocatedAccount](../../crates/cec-wallet/src/wallet_accounts.rs), [accounts](ACCOUNTS.md), [NativeWallet opening](../../crates/cec-wallet/src/native_session_open.rs) | S10 delivers stable setup progress and postponed portable-copy verification at its Linux/password scope. W06–W10 S11 delivers local visible switching among independently configured network DATA while retained operations keep their original routes; imported account routes and public-network qualification remain unestablished. |
| S12 development contract; conditional S13–S14 enrollment/launch; final S15 handoff | [Pre-genesis draft and gates](PREGENESIS-RECEIVING.md), [DevV1 derivation](DERIVATION.md), [P8 trust](../dpos-s07-p8-client-trust.md), [P9 continuity](../dpos-s07-p9-client-continuity.md), [normal-library example](../../crates/cec-wallet/examples/native_backend_handoff.rs) | S12 adds only a bounded static development description and consistency validator; control/enrollment/launch/readiness remain unestablished. S13–S14 need the draft’s explicit G1–G7 prerequisites, including real destination control, independent trust and delivery/recovery composition. S15 maps the delivered foundation and its local host composition. S13/S14 remain DEFERRED / CONDITIONAL_NOT_READY / NOT_STARTED; constructing service-backed example flows is not executing them. |

## Original decision coverage

These are the original 30 IDs and choice labels, including literal `null` where
no letter was recorded. Product confirmation is intent, not an implementation or
test result. `REUSED_RECORDED_SCOPE` refers to the immutable support cut linked
below; `CONSTRUCTION_ONLY` means an ordinary callable example, not fresh service
execution. `IMPLEMENTATION_GAP`, `OWNER_DEFERRED`, `REMOVED_BY_OWNER`,
`CONDITIONAL_NOT_READY` and `NOT_SELECTED` retain their distinct meanings. Fresh
S15 execution is `FRESH_EXECUTED` only for the local composed path and exact
selectors in [its report][s15]; no table row inherits a broader PASS.

| ID | Choice | Approved intent | Actual native path | Evidence kind / reference | Precise remaining gap; owner and reentry trigger |
| --- | --- | --- | --- | --- | --- |
| W06.01 | A | Device-loss recovery with tested service redundancy and explicit surviving opening material/data | `RestoreOpening` → `StagedRestore` → Catalog recovery → recovered owner; S09 receiver adjunct | REUSED_RECORDED_SCOPE: [S05B][s05b], [S09-R2][s09r2] | Complete-set, all-factor/platform and external/signing-history recovery absent; wallet recovery implementer/reviewer **unassigned**, reopen only for separately selected recovery scope and surviving dependencies. |
| W06.02 | A | Include financial material and ordinary personal records by default | FullWallet v3 capture; `open_personal_records`; inactive v3 staging | REUSED_RECORDED_SCOPE: [S02][s02], [S05A][s05a], [S08][s08] | FullWallet does not contain separately required PNDRW09EV1/CECRXE01, S11 local records, external history or validator signing history; recovery-format implementer **unassigned**, trigger an approved complete-set contract. |
| W06.03 | A | Portable encrypted files at user-selected locations; no initial online-backup manager | `prepare/resume/export_composed_recovery`, `register_copy_location` | REUSED_RECORDED_SCOPE: [S03][s03] | Each location needs its own read/open; independent physical survival not established. Host integration owner **unassigned**, trigger selected destination/platform qualification; online management NOT_SELECTED. |
| W06.04 | A | Verify actual saved bytes and recovery conditions; rehearsal optional | `verify_saved_copy[_with]`, owning saved validator and copy observations | REUSED_RECORDED_SCOPE: [S03][s03], [S04][s04] | Saved/opened is not financially restored or rehearsed; recovery qualification owner **unassigned**, trigger a separately selected rehearsal with complete dependencies. |
| W06.05 | A | Automatic revisions only within approved scope/destination/protection | `preview/enroll_backup_policy`, explicit `backup_host_turn[_with]`, exact reconciliation | REUSED_RECORDED_SCOPE: [S04][s04] | One directory/password relation, wallet-wide notes and bounded captures only; no own-original financial factors, retention engine or unattended unlock. Backup implementer **unassigned**, trigger explicit expanded policy/retention design; capacity is deferred, never pruned. |
| W06.06 | `null` | Actionable summary and full coverage/copy/method/dependency/verification detail in Simple mode | `observe/refresh_recovery`, pure `recovery_inventory`, copy/policy owning observations | REUSED_RECORDED_SCOPE: [S01][s01], [S03][s03], [S04][s04] | Inventory does not prove every financial reservation or unseen copy; host owner **unassigned**, trigger selected renderer integration with CURRENT/publication/lifecycle sampling. |
| W07.01 | A | Goal-based recognition/validation; distinguish Restore, Add, account import and evidence | `SetupIntent::{restore,add}`, `RestoreOpening`, purpose-specific imports | REUSED_RECORDED_SCOPE: [S05A][s05a], [S10][s10] | No generic format guessing or all-format GUI; host/format owner **unassigned**, trigger explicitly selected additional purpose/format and its genuine validator. |
| W07.02 | A | Independent accounts usable only after own checks; unfinished siblings remain guarded | staged per-account progress, `recovery_readiness`, separate Start | REUSED_RECORDED_SCOPE: [S05B][s05b] | Covered Derived A only; B's missing factors and common dependencies persist. Recovery owner **unassigned**, trigger separately selected imported/additional-account recovery with actual material/current authority. |
| W07.03 | A | Preserve exposure assessment separately from restored access and scoped response | `StagedRestore::declare_possible_exposure`, recovery inventory, existing replacement owner | REUSED_RECORDED_SCOPE: [S01][s01], [S05A][s05a], [S05B][s05b]; IMPLEMENTATION_GAP / NOT_SELECTED for complete replacement join | Automatic exposure detection and restored-to-replacement composition unqualified; recovery/replacement owner **unassigned**, trigger selected scoped response. Recovery cannot revoke copied keys or clear exposure. |
| W07.04 | A | Bounded retries/approved fallback preserve verified progress | `recheck_saved`, `resume_saved`, exact Catalog/restore reconciliation and pause | REUSED_RECORDED_SCOPE: [S05A][s05a], [S05B][s05b]; IMPLEMENTATION_GAP for automatic fallback | Local bounded recheck and owning exact retry exist; no general automatic retry/fallback host policy. Restore host owner **unassigned**, trigger selected retry classifier/budget and already-approved-source integration; no new authority/cost. |
| W07.05 | A | Reconcile old/pending work; explicit review before eligible financial continuation | recovered observation Start, `review_original_contact_payment`, review/grant and exact continuation/query | REUSED_RECORDED_SCOPE: [S06-R5][s06r5]; CONSTRUCTION_ONLY: S15 example | Contact path only; staking/swaps/request-linked work remains guarded. Owning financial implementer **unassigned**, trigger selected family-specific continuation with preserved originals/UNKNOWN; no automatic dispatch. |
| W07.06 | `null` | Defer emergency/inheritance planning | Ordinary recovery/sharing only; no dedicated API | OWNER_DEFERRED | Todd owns selection; reopen only on explicit dedicated inheritance authorization. No beneficiary directory, death detection or social/threshold transfer. |
| W08.01 | `null` | Automatic coordination of authorized devices without active-device switch | `SharedWriterCoordinator`, recovered endpoint/holder, existing FENCE and sole actor | REUSED_RECORDED_SCOPE: [S09-R2][s09r2]; CONSTRUCTION_ONLY: ordinary example | Selected Linux/password C2→B3→C4 only; remote/all-factor/general imported recovery unqualified. Writer owner **unassigned**, trigger separately selected supported-route qualification; file locks cannot replace fencing. |
| W08.02 | `null` | Nearby guided pairing; protected import alternative; remote live pairing deferred | intended-peer `PairingRequest` / native exchange, `NativeSetup::add_*`, protected inactive import | REUSED_RECORDED_SCOPE: [S07][s07], [S07-R1][s07r1], [S10][s10] | Native file/QR-message evidence is not camera/platform qualification. Host/platform owner **unassigned**, trigger selected physical transport; remote enrollment NOT_SELECTED. |
| W08.03 | `null` | Fixed viewer/spender/FullWallet roles; account sharing excludes parent root | purpose-specific SelectedViewing/SelectedSpending/FullWallet export/import and exact role checks | REUSED_RECORDED_SCOPE: [S07][s07], [S07-R1][s07r1] | Imports inactive; viewing cannot spend, FullWallet root capability is broader than included coverage. Writer activation needs its own selected owner path; writer owner **unassigned**. |
| W08.04 | `null` | Remove device retirement and renamed equivalents | No Known Access retirement/removal/revocation action; internal Lock/FENCE retained | REMOVED_BY_OWNER | No implementation follow-up. Todd would need to explicitly revise the product decision; list deletion cannot revoke copied authority. |
| W08.05 | `null` | Same-wallet private labels/contacts/annotations/notes/categories/templates; shared-account wallets stay private | `PersonalSync` over authenticated same-original custody; six-family manual encrypted files | REUSED_RECORDED_SCOPE: [S08][s08] | Catalog account labels are not synced; Preferences/security/roles/approvals stay excluded. Metadata owner **unassigned**, trigger selected account-label join or transport design; no automatic service/delivery or writer transfer. |
| W08.06 | `null` | Read-only Known Access for recorded pairing/sharing | `acquire_known_access`, publication authorization, pure overview/detail | REUSED_RECORDED_SCOPE: [S07][s07], [S07-R1][s07r1] | Incomplete local exchange knowledge; source delivery unknown, receiver acceptance inactive. Host owner **unassigned**, trigger selected host integration; no liveness, monitoring, exhaustive copies or revocation claim. |
| W09.01 | `null` | Create, Restore, Add entry points | `SetupIntent::{create,restore,add}`, `NativeSetup`, `SetupRestore` | REUSED_RECORDED_SCOPE: [S10][s10] | Linux/password selected; broader host/platform flows unqualified. Host owner **unassigned**, trigger selected renderer/platform integration while retaining interrupted original. |
| W09.02 | A | Guided protection/identity/receiving with retained progress | `create_root`, `allocate_initial`, `advance_create`, `protect/save_recovery/receiving` | REUSED_RECORDED_SCOPE: [S10][s10]; FRESH_EXECUTED: [S15][s15], local composition only | After root/allocation, actual stage is `Custody` with `context_pending=true`; `ContextPending` precedes creation. Neither is receiving-ready. Host owner **unassigned**, trigger service-backed host composition only with actual final tuple/kit/PNDR gates; S15 runs no services. |
| W09.03 | C | Explicit Postponed portable verification permits ordinary receive/spend with reminders/safeguards | `postpone_copy_verification`, `NativeSetup::postpone/refresh_copies`; receive owner independent | REUSED_RECORDED_SCOPE: [S03][s03], [S10][s10]; FRESH_EXECUTED: [S15][s15], local Postponed persistence only | Postponed is not Verified; reminders need host presentation. Host owner **unassigned**, trigger selected UI; mandatory original kit/card, PNDR and writer protection remain required. |
| W09.04 | `null` | Defaults with optional private names; labels independent of identity | `resupply_creation_label`, personal WalletLabel and Catalog metadata owner | REUSED_RECORDED_SCOPE: [S02][s02], [S08][s08], [S10][s10] | Catalog account labels remain outside S08 transport. Metadata/host owner **unassigned**, trigger selected account-label sync/host presentation, without identity recreation. |
| W09.05 | A_WITH_OWNER_ADDITION | Home with optional action, including qualified native-asset atomic swaps | `NativeSetup::progress` currently suggests `PrepareReceiving` / `ReviewInactiveDependencies`; existing swap owner is separate | REUSED_RECORDED_SCOPE: [S10][s10] for advice; NOT_SELECTED for live acquisition | Optional swap suggestion interface is missing, and public network/pair/runtime availability is unqualified; setup/swaps/release owner **unassigned**, trigger selected capability-advice interface plus separate qualification and explicit action consent. No automatic trade/tutorial/payment. |
| W09.06 | A | Resume safe authorized setup after access checks, preserving pauses/identity | `NativeSetup::open/acquire_custody/advance_create`, exact retained candidates | REUSED_RECORDED_SCOPE: [S10][s10]; FRESH_EXECUTED: [S15][s15], local restart only | Host scheduling/other factors unqualified; host owner **unassigned**, trigger selected integration with fresh authentication and actual owner lifetimes. No financial Resume or replayed sensitive grant. |
| W10.01 | `null` | Mainnet production default; testnet opt-in; qualified testnet release default | `NetworkConfiguration`, `ReleaseDefault`, `enable_testnet/select` | REUSED_RECORDED_SCOPE: [S11][s11], configured DATA only | No public mainnet/testnet qualification; release owner **unassigned**, trigger separately qualified installed release descriptors. Host-supplied qualification DATA is not launch trust. |
| W10.02 | `null` | Immediate visible switch preserving network drafts/approvals/original operations | `NativeNetwork` selection/generation, `AccountRoute`, immutable `OriginalCommandRoute` | REUSED_RECORDED_SCOPE: [S11][s11], NOT_DISPATCHED originals/query-only authority; FRESH_EXECUTED: [S15][s15], local draft/selection/Lock/reopen only | Imported/other account routes guarded; no new financial multi-network acceptance. Network/financial owner **unassigned**, trigger selected adapter with genuine owning context; switching never retargets an original. |
| W10.03 | A | Reject wrong network; explicit supported route; reject whole mixed batch | `inspect_inputs/prepare_batch/approve_batch`, signed-input owning validators | REUSED_RECORDED_SCOPE: [S11][s11], local preparation only | Bare keys/unsupported outer encodings and rotated bundles without retained history refuse. Input/host owner **unassigned**, trigger selected encoding/history adapter and genuine validation; no silent switch/conversion/split. |
| W10.04 | A | Versioned pre-genesis receiving package plus authenticated launch, stable identity | `pregenesis_development::DevelopmentDescription` is non-enrollable DATA only | REUSED_RECORDED_SCOPE: [S12][s12] DATA; CONDITIONAL_NOT_READY: S13/S14 | Operational behavior unmet. Existing [G1–G5 owners/triggers](PREGENESIS-RECEIVING.md#prerequisite-and-decision-register) govern permanent derivation/control/trust/delivery; S13/S14 DEFERRED / NOT_STARTED. |
| W10.05 | OWNER_REVISED_CONFIRMED | Brief authorization then direct stable destination enrollment and narrow private participation association | No enrollment request/receipt path; S12 description only | IMPLEMENTATION_GAP / CONDITIONAL_NOT_READY: [S12][s12] | Operational behavior unmet; [G1–G3/G5–G7 register](PREGENESIS-RECEIVING.md#prerequisite-and-decision-register) owns policy, implementer assignment and genuine acceptance. S13 DEFERRED / NOT_STARTED; no eligibility/amount/Sybil rule inferred. |
| W10.06 | A | Authenticate intended launch and discover allocation during authorized operation | No launch observer/allocation/private-delivery composition | IMPLEMENTATION_GAP / CONDITIONAL_NOT_READY: [S12][s12] | Operational behavior unmet; [G4/G5/G7 register](PREGENESIS-RECEIVING.md#prerequisite-and-decision-register) owns authenticated association/current allocation/no-claim-fee recovery and activation. S14 DEFERRED / NOT_STARTED; no switch/spend or not-found=zero. |

## S15 next-plan boundary

The existing [PREGENESIS G1–G7 register](PREGENESIS-RECEIVING.md#prerequisite-and-decision-register)
is the sole maintained pre-genesis policy/closure register. Its open owners and
intentionally undecided policy remain unchanged. The decision table identifies
other missing interfaces/evidence and explicitly unassigned implementation roles;
none is a new assignment or authorization. Todd must separately select a reentry
scope before work on those gaps. No future slice, GUI/interview, campaign, review
appointment, reward/eligibility rule or public activation is scheduled by S15.

Reused cross-branch DPoS and swaps reports below are **inherited last-known
evidence**, not fresh current closure checks. The two S10 failed outers, S07/R1
failed cold cuts, S09 failed outers, S06-R5 selected PASS/outer FAIL, historical
w6s3/w6s5 reservations and later contact/control UNKNOWNs retain their original
meaning. A fresh local custody child cannot resolve them. Whole-wallet recovery
stays PARTIAL. Preserve original bytes, locks, signing history and closed allowances.

Current source-checked operational capacities are finite, without tuning or pruning:

- S03 copy records: four captures, 32 locations, 256 operations, 8 MiB per
  expectation bundle and 64 MiB aggregate plaintext. S04: one exact private
  directory/password relation, four originals, 16 policy revisions, 64 operations,
  128 KiB terms, 1 MiB frozen association and 16 MiB aggregate plaintext; bounded
  calls retain the 120-second deadline. One empty-store base leaves at most three
  new captures, often fewer. Completion/disable tails are reserved. Exhaustion is
  `CapacityDeferred`; no automatic retention deletion or unattended unlock exists.
- S07 Known Access: 512 census entries, 32 rows, 256 MiB cumulative original reads,
  64 account summaries per row. Bounded summaries expose omitted coverage; scan/read
  failures preserve the last cut/gap and grant no repair or exhaustive-copy claim.
- S08: 128 record IDs, 512 events, 4096 text bytes, 16 KiB per value, 1 MiB snapshot,
  128 combined bundle facts and a 1,052,672-byte carrier. Manual encrypted files only;
  exhaustion/missing ancestry refuses without evicting branches, facts or tombstones.
- S10: 16 KiB local references and 64 retained revisions. S11: eight contexts,
  16 drafts, seven rows per draft, 64 KiB encoded draft fields, 768 KiB raw body,
  1 MiB encoded aggregate and 256 local mutations. Exhaustion refuses without
  truncation/reset; S11 selection/drafts/routes are local-only, outside FullWallet
  and S08. Missing initialized/corrupt state refuses. Cold reopening restores DATA,
  never a grant, readiness or authenticated network.

Simplification: keep one caller contract, this one decision map and one S15 report;
reuse the owning stores, validators and predecessor evidence. No parallel facade,
financial engine, persistence format, fallback/migration or evidence catalogue is
needed. PNDRW09EV1/CECRXE01 remains a separately required receiver adjunct rather
than an implicit FullWallet v3 field. No all-wallet, all-factor/platform,
external-chain, validator-signing-history, testnet-ready or mainnet-ready claim follows.

## Identity and validation boundaries

Reuse the actual types, never a new universal envelope:

- `cec_wallet_catalog::Scope { wallet_id, root_ref }` is a private opaque Catalog
  association, not proof of root custody or a public wallet fingerprint.
  `Account`, original Allocate `Receipt` and `DerivationPath` identify genuine
  derived ancestry. `ImportedIdentity { owner, network, configuration, profile,
  genesis }`, `ImportedOrigin::{Spending,Viewing}` and `ImportReceipt` preserve
  foreign origins without allocating an index or inventing root ancestry.
- `wallet_accounts::AccountBinding` contains a `BackendReference` plus
  `AccountContext { network, configuration, profile, genesis }`.
  `AllocatedAccount::check_binding` checks the independently selected setup
  context and Catalog backend. An opaque backend ID never resolves a path or
  grants fetch permission. The backend reference alone lacks the full tuple.
- `cec_wallet_keys::DerivationPath` separately binds `version`,
  `network_namespace`, `account_index` and `purpose`. Runtime configuration,
  profile and genesis are not seed-derivation inputs. DevV1 assigns no permanent
  namespace. Independent credentials and validator signing history remain outside
  derivable financial leaves.
- Catalog `Expectation` binds scope/generation/semantic digest; use authenticated
  `NativeCatalog::current_snapshot` when current authority is required. Package
  `IntendedCapture`, original receipts and `RetainedCommand` references retain
  their own exact checks. A reference can supply context only when its owning
  validator authenticates the referenced values at use, not merely its label/hash.

Each later family must bind its applicable purpose/version, authorized origin and
scope, and exact original capture/revision/operation references from creation.
Authenticated parents can supply these values without duplicate serialization.
The table specifies required meaning, not new field names or storage formats.

| Family / consumer | Applicable binding and owning validation boundary |
| --- | --- |
| Recovery inventory/snapshot · S01 | Catalog Scope/Expectation; every derived allocation or imported identity/origin and full account context; actual derivation association; capture/revision/evidence cut and explicit included/missing/unknown dependencies. Validate through Catalog inventory and the owning recovery capture, not a row count/root/saved flag. A derived projection need not become another persistent store. |
| Protected personal records · S02 | Authorized private wallet/origin, record purpose/type/ID/revision; account-specific contacts/templates/notes retain exact account/context and address provenance. Wallet-wide records bind their contained scopes. Metadata access never supplies spending consent or an approved recipient. |
| Backup/copy facts · S03 | Exact package purpose/version, captured origins/accounts/contexts, frozen source/capture, destination/copy reference, actual opening method, independent expectations and verification cut/rehearsal scope. Existing export/readback owns validation. Saved, read back, opened, restored and current remain separate facts. |
| Revision policy/revisions · S04 | Exact authorized policy/scope, destinations/methods/coverage, revision lineage and frozen capture with each account context. The new policy must be validated at admission; expanding a one-use export's scope requires fresh exact consent. |
| Restore job/stages · S05 | Stable restore identity/purpose, original package/capture, source origin, expected account/context, destination protection and continuity/floor references. Existing recovered stages validate each transition. Opening, Catalog recovery, account FENCE and explicit actual-policy Start remain distinct; resume the original job. |
| Original-operation review/continuation · S06 | Retained command/request, immutable terms/candidate digest, exact account/context, current observation cut, reservations/restrictions and eligible action. RuntimeClient and the existing owner journal remain authoritative. Query is distinct from continuation; UNKNOWN preserves locks and originals. |
| Exchange/Known Access · S07 | Intended peer/relationship, fixed role, selected origins/accounts/contexts, original request/export/import/receipt references, private local label and observation provenance. Existing exchange checks own acceptance; a projection cannot promote requested or imported-inactive state to current writer authority. |
| Personal-record sync/conflicts · S08 | Independently authenticated same-wallet relationship, allowed record scope, revision/deletion/conflict lineage and per-record context/peers. Metadata authorization is separate from an account-sharing relationship. Synchronization grants neither financial consent nor writer authority. |
| Writer/recovery composition · S09 | Existing relationship, account/context, exact original request, FENCE/successor and pending obligations; separate Catalog continuity references when allocation is involved. Existing coordinator/journals validate authority; no second handoff record or manual active-device selector is required. |
| Create/Restore/Add · S10 | Stable setup identity/purpose, original wallet/account/origin, applicable derivation, independently expected runtime tuple and retained stages. Record portable-copy verification explicitly, including postponed state. Resume the original setup without regenerating a root on uncertainty. Financial protection/readiness remains required. |
| Network view/drafts · S11 | Independently recognized configured network and explicit route; each draft/approval/operation retains its original account/full context. Switching the visible view cannot mutate, dispatch or retarget unfinished work. No payload-directed network installation or destination conversion; mixed batches retain their original scopes until explicitly corrected. |
| Pre-genesis receiving · S12 development DATA | [Draft contract](PREGENESIS-RECEIVING.md): development-only purpose/version and stable intended-network/derivation/enrollment domain, destination commitment and original recovery/delivery dependencies. Represent the pre-launch stage explicitly, without a fabricated/zero final genesis, circular derivation, DevV1 promotion or public root fingerprint. |
| Enrollment request/receipt · conditional S13 | Program/version, intended domain, exact destination commitment/original request, narrow consent and independently authenticated enrollment authority/acceptance. A receipt establishes neither allocation nor eligibility/launch authority. Public enrollment remains disabled. |
| Launch/allocation observation · conditional S14 | Authenticate an explicit link from the intended domain to the actual network/configuration/profile/genesis; retain original enrollment/destination references and allocation/retrieval cut. Reports/self-signed descriptions cannot appoint a trust root. Missing evidence is not authenticated zero/absence; observation grants no spending consent. |

Wallet-wide containers authenticate their own scope and each contained context;
they need not share one genesis. Same-wallet association stays private and
independently authenticated, without becoming a public cross-network identifier.
Independent wallets sharing an account do not gain each other's personal records.

Local decryption, Catalog authority, account writer authority and financial
continuation are independent decisions. Restore remains inactive until the
relevant current authority is established. Preserve Catalog → setup → financial
writer acquisition order, existing reservations, durable intent and anti-rewind
checks. Lock/revocation wins over late results; opaque live capabilities stay
native and lifecycle-bound. Renderer projections exclude keys, witnesses,
plaintext backups, bearer grants and operational paths. Keep accepted, observed,
deferred, unknown, refused and stopped meanings, and distinguish inclusion,
finality, delivery, protection, eligibility, spendability and freshness.

## S07 and S09 adoption decisions

**S07 — existing exchange adopted; bounded Known Access implemented.**
`NativeWallet::{acquire_known_access,authorize_known_access_publication,
known_access_view,known_access_detail}` expose the normal-library read-only
caller over the owning protected exchange originals. See the
[caller contract](GUI-HANDOFF.md#known-access-local-evidence) and
[custody limits](LOCAL-CUSTODY.md#known-access-observation).
The three fixed roles retain direction, original request, capture, local
observation cut, actual account origin and full native context. A row is an
exchange, not a device; labels do not establish identity. Source publication
remains delivery-unknown; destination completion establishes exact local inactive
acceptance only. Original-root capability in a FullWallet capture is separate
from its included/uncovered operational coverage and receiver root adoption.
No synchronization, writer activation, retirement or revocation is provided.
Historical W04/W05 FullWallet evidence is v2, not current-v3 qualification.
The original support S07 report remains PARTIAL at its recorded cut. The
[S07-R1 follow-up](https://github.com/echo28303/cec-support/blob/codex/w06-w10/reports/CEC-W06-W10/S07/FOLLOWUP-01.md)
closes its missing genuine spending import/projection and receiver-only cold
reopening, using one fresh unfunded original and the same retained import through
the cold dependency correction. Combined selected S07 evidence passes at its
Linux/native scope. This does not qualify payments, whole-wallet recovery,
physical QR scanning, other platforms or writer activation.

**S09 — recovered-account/native-host composition of the existing protocol.**
`RecoveredMasterWallet::shared_writer_endpoint` binds the actual restored
Derived account, original material/full context and new destination custody.
It does not construct a `SelectedOwner` or inherit the former installation's
relationship. `preview_shared_enrollment`, fresh local
`authorize_shared_enrollment` and `enroll_shared_relationship` approve the exact
C/B relationship separately on C and the existing spending import B.
`SharedWriterRelationship::reopen` then authenticates that retained enrollment.

The closed `SharedWriterHolder::recovered` adapter supplies the real recovered
holder. `SharedWriterCoordinator::recovered` prepares a recovered destination
through its own owner; its request callback supplies operational inputs without
reentering the destination mutex. `select_shared_writer` configures ordinary
account use, and `recovered_shared_start_preview` coordinates/reconciles its
exact operation before the separate recovered Start policy/approval. Normal use
has no active-device selection ceremony. `start_shared_writer` runs the existing
sole actor only after the owning history/writer/complete-inventory checkpoint.
Local authentication, deliberate Pause and financial consent remain independent.
No financial Continue is part of readiness.

`runtime_actor::snapshot_handoff_lane` checks the owning complete census before
cleanup; `shared_writer_source` checks it again after current-history refresh at
handoff admission. Unknown/incomplete domains, original reservations and pending
work refuse without being cleared. Source runtime extraction uses a bounded
peer try-lock and releases the peer mutex before actor shutdown or callbacks;
source and destination lifecycle authorities are checked before dispatch.
Existing `Operation`, `DeviceFenceRequest` and `PendingSharedOwner::restore`
retain the exact predecessor, destination and successor across reply loss.
`reconcile_shared_handoff` queries the retained original without dispatching
another FENCE. `retained_handoff` and `shared_writer_observation` are safe local
hints, never provider currentness or writer grants.

Supported execution is bounded Linux/password on the closed S09 routes. Viewing,
metadata-only/inactive FullWallet and recovery-only custody do not become
financial writers. The original S08 route and unsupported hardware/passkey,
remote transport and imported-account general recovery keep their separate
limits. Catalog allocation authority, metadata v2, FullWallet v3 and original
import/allocation receipts remain separate from account handoffs. See the
[scoped S09 report](https://github.com/echo28303/cec-support/blob/codex/w06-w10/reports/CEC-W06-W10/S09/SUMMARY.md)
for actual execution and missing evidence; the APIs alone do not establish PASS.

S09-R1 adds a current-C-only supplement over the retained return operation.
`SharedWriterRuntime::recovery_readiness` reuses the recovered-owner checkpoint
and eligible-input counting logic for an admitted current shared owner, without
starting a runtime or granting Start. The normal Contact read returns
`ContactAbsent` only after a successful owning read finds no explicit trust row;
existing rows still require authenticated current policies, and read errors
remain errors. This removes the caller's unsafe inference from a generic refusal
to contact absence. Exact retained VerifyContact originals and uncertainty remain
separate from payment consent. The appended support report
`reports/CEC-W06-W10/S09/FOLLOWUP-01.md` owns fresh execution results; the original
summary and failed attempts remain historical evidence.
At the S09-R1 cut, the cold process could not authenticate its endpoint without
source kit/provider configurations; those dependencies were kept outside the
namespace. The original failure remains unchanged. The later
[S09-R2 receiver-owned route](#s09-r2-receiver-owned-static-endpoint-authority)
closes that selected dependency with its own evidence; no R1 failure becomes PASS.

## Dependencies, inherited limits and next boundary

- **Wide staking status — ALREADY_ADOPTED.** Candidate
  `454b0e6a6a522e977a865e564827de39788a1f25` is included, and the actual
  [consumer](../../crates/cec-wallet/src/dpos_owner.rs) uses
  `private_quantity::deserialize` for only `claims[].units` and
  `claims[].exposures[].basis`. The corresponding
  [runtime_actor](../../crates/cec-wallet/src/runtime_actor.rs)
  `late_staking_status_preserves_production_wide_quantities_and_refuses_invalid_data`
  regression and [S10-P2 DATA/component evidence][dpos-wide] are present.
  S06 may consume the existing behavior; no unapplied port remains. Preserve
  u64/canonical larger-string rules and neighboring schemas. This is not monetary
  or complete-recovery qualification; S00 reruns no Rust check.
- **DPoS current-status correction.** [P4/F1/F2 completion][dpos-p4] records
  bounded PASS: three actual nodes reopened at F=2, fresh C3/signed H4, strict
  S2/S3 replay and final private-checkpoint comparisons. Earlier failures remain
  historical. Whole S07–S11/testnet qualification is not established by that
  result, and its consumed allowances supply no wallet authority.
- **External-swap recovery remains a separate closure.** Use complete encrypted
  external append history, original signer/selection, native kit, applicable
  monitor terms and independent current checkpoint expectations, preserving exact
  native/BTC/EVM contexts and original finance. Current
  [swap_recovery](../../crates/cec-wallet/src/swap_recovery.rs) and
  [swap_monitor](../../crates/cec-wallet/src/swap_monitor.rs) do not make baseline
  FullWallet a complete external recovery set. Historical extension/current-format
  distinctions remain binding. The [inspected S08 publication][swaps-s08] reports
  a separately owned r4 start, with Claim/Onward unclaimed at that cut; publication
  to main did not assert completion. S00 borrows no process/state/permit authority.
- **Qualification stays scoped.** W04/W05 S11 handoff PASS coexists with overall
  PARTIAL. Distinct S10 remains `unknown / QUERY_COMMAND / no_payload`; quote,
  healthy close and financial cold reopen are incomplete, its allowance expired.
  Linux physical lifecycle, Windows/macOS and cross-desktop evidence remain
  owner-deferred. Preserve S09 R1/R2, S08 R5 and enrollment uncertainty.
- **Conditional work stays conditional.** W07.06 inheritance is deferred;
  W08.04 retirement is removed; W09.03 permits postponed portable-copy
  verification. Permanent namespace/version, unfunded destination control,
  launch trust and allocation/delivery/recovery require reviewed contracts;
  Todd retains later eligibility/metrics/amount decisions. Public enrollment is
  disabled. S13/S14 remain DEFERRED / CONDITIONAL_NOT_READY / NOT_STARTED;
  [G1–G7](PREGENESIS-RECEIVING.md#prerequisite-and-decision-register) retain their
  existing owners and closure evidence. W11+ balance/fiat/formatting/transaction UX
  is outside this plan.

## S01 recovery inventory

`NativeWallet::{observe_recovery,refresh_recovery,recovery_inventory}` in
[native_recovery_inventory](../../crates/cec-wallet/src/native_recovery_inventory.rs)
provides the ordinary-library caller path. Acquisition explicitly reauthenticates
custody and opens the existing guarded encrypted Catalog. It preserves original
allocation/import receipts and Catalog scope/generation/digest internally.
`NativeCatalog::inventory` remains a separate provider/adoption/persistence
operation; displaying this view never calls it.

`RecoveryEvidence` accepts only opaque `RecoveryCapture`, `CheckedSavedRecovery`
or portable `InactiveImport`. Public previews, replacement declarations and
serialized flags cannot construct a trusted observation. Every capture joins the
private original Catalog scope. Derived rows compare original allocation, full
path/namespace, root-derived owner, backend and required dependencies. Available
protected source context also compares network/configuration/profile/genesis and
association. When that source context is absent, recorded captured factors can
remain included while `context_established=false` and `current_factors=Unknown`.
Imported rows join the complete original receipt; viewing remains viewing.
Metadata-only rename/archive does not remove unchanged financial coverage.

The opaque in-memory `RecoveryObservation` retains distinct Catalog/capture cuts.
`recovery_inventory` performs pure projection under the original live session and
final publication gate. A Catalog refresh failure returns its error and preserves
last legitimate rows, cut, selected-copy facts and obligations with unavailable or
guarded status. Authentication/session failures remain refusals. The host must
conceal/discard copied projections on revocation; the library cannot retract a
DTO already copied by its trusted caller.

The explicit display allowlist contains observation-local account references,
labels, bounded states/reasons/actions and exact saved-package identity where
established. It excludes context/receipt objects, root fingerprints, trust-card
internals, bearer scopes, native paths, plaintext packages, keys and witnesses.
All material gaps remain available in Simple mode. S02 adds the distinct personal
facts below. Complete external-swap closure and private validator signing history are unsupported;
validator applicability, services and current financial usability remain
unestablished. Catalog/setup pending originals are preserved, while complete native Catalog-journal and financial operation/reservation enumeration are explicitly unestablished. Exposure starts
unassessed; an explicit user declaration is labeled and retained through refresh.
Next actions are advisory and grant no continuation or signing authority.

`ProtectedSetup::allocate_initial_catalog` extracts the existing retained initial
allocation stage for normal callers without running financial initialization.
Initialization reuses that stage; the duplicate test-only allocation
implementation was removed. `Catalog::recovery_allocation` only borrows the
existing authenticated original receipt. S01 adds no inventory database,
financial journal, backup service, renderer bridge, package format or timer.

The focused ordinary-library test exercises real encrypted custody/Catalog
allocation, wrong authentication/scope, pure display, unavailable refresh and
revocation. Synthetic component joins cover mixed derived/imported-viewing scope,
exact substitutions and unchanged metadata versus changed dependencies; they do
not establish a genuine financial package or restore. See the S01 support report
for executed commands and the genuine view-only saved-package validation boundary.

S03 extends these observations below. S07/S09 joins, W04/W05 overall PARTIAL, S10 UNKNOWN/expired
allowance, physical-platform deferrals and public activation limits remain as
recorded above.

## S02 protected personal records and backup composition

`NativeWallet::open_personal_records` authenticates master custody once and issues
an opaque capability bound to that original live session. Routine
`personal_records` and `mutate_personal_records` require the same session, current
custody, actual private files and final publication checks. First use anchors
initialized state in protected custody; `NativeOpening::resume_personal_records`
reconciles only retained initialization, with the opening lifecycle registered
before authentication. Missing initialized files, corruption and wrong purpose
refuse. Lock denies late results; a durable original is retained for exact retry.

The closed schema contains a private wallet display label, parsed contact
destination/context with advisory provenance, activity annotation, scoped or
wallet-wide user note, category, payment template and appearance preference
(`System`, `Light`, `Dark`). Catalog remains the sole account-label owner; an unset
wallet display label uses the host default. Stable record IDs and their applicable
account/origin/context do not retarget on edit. Notes are text, not monetary note
openings. Contacts and templates never supply verification, credentials, roles,
standing consent or payment approval. A later payment validates its destination
and full context afresh and retains its own exact terms and approval.

S08 replaces the ordered revision prefix with bounded per-record causal history.
Local edits still require an exact selected parent and immutable target. Concurrent
allowed edits retain all alternatives, with no automatic winner; independent
records still merge. A deliberate resolution binds the exact observed heads.
Replayed consumed branches do not reopen the conflict. Deletion is terminal for
the stable ID, including delete-versus-concurrent-edit conflicts; deliberate
recreation needs a fresh ID. Unknown ancestry and unavailable authenticated
account evidence refuse/defer without guessed parents or fabricated Catalog rows.

Exact whole-backup application remains a separate approved recovery action; it
must extend the selected history rather than invoking sync merge implicitly.
Snapshot, count and text bounds are in the [format registry](../current-data-formats.md).
Overflow preserves the selected complete state; no history is silently evicted.
Deletion does not erase older encrypted backups or guarantee forensic erasure.

The store derives its dedicated key inside authenticated master custody using
`CEC-W06-PERSONAL-LOCAL-RECORD-v1`; it reuses the protected envelope, private setup
lock and candidate/atomic selection pattern. A selected account key or shared
Household account conveys no personal-store capability. Wallet scope and contained
account contexts stay inside authenticated bytes. Complete copied-history rollback
has no independent freshness anchor in this local design.

Current FullWallet v3 includes a portable canonical snapshot by default. Capture,
preview/intended records, exact approval, source recheck and saved-file validation
bind the same private original scope, complete causal history/counts and digest. Empty is an
explicit authenticated snapshot. Local path-bound record ciphertext and keys never
enter the portable body. Existing original/imported financial validators remain
required. SelectedSpending and SelectedViewing contain no snapshot or master key.
The [recovery contract](RECOVERY-PACKAGE.md) records current consumer refusals and
the coordinated format change; historical bytes remain unchanged.

`preview_personal_application` accepts only an actual owning saved-file
`InactiveImport` and independently authenticated same-original-wallet destination.
Its ordinary exact approval binds the snapshot, saved ciphertext identity and
destination cut. `apply_personal_records` validates the whole snapshot before
publication and protects it under destination custody. `AppliedPersonalRecords`
is opaque owning evidence with an explicit safe display projection; it is not
financial restoration or a writable Catalog/owner. Cold-master recovery/FENCE
and financial activation remain outside S02.

Recovery display now separates local personal summary, frozen capture, actual
saved verification, inactive opening and an explicitly recorded native application.
`record_personal_application` accepts only that session's opaque application
result. A later edit shows an unmatched metadata cut while preserving unchanged
financial coverage and the earlier verified copy. Failed acquisition preserves
the last facts/cuts with a gap. Display remains pure and returns no record content,
paths, receipts, trust cards, credentials or raw packages. Direct private record
reads return only explicit selected metadata fields; Debug and errors conceal
content. The trusted host must discard/conceal copied content on revocation.


## S08 manual personal-record synchronization

`NativeWallet::{preview_personal_sync,enable_personal_sync}` use authenticated
original-master personal custody and exact native opt-in. A separately unlocked
S05A staged destination uses `StagedRestore::open_personal_sync` and exact
`StagedPersonalSyncConsent` over its retained original root/Catalog scope. Its
captured Catalog supplies reference evidence only; unavailable new accounts remain
dependencies. The mutable local
personal store is independently rewrapped at the destination. Original capture,
restore progress and all financial authority remain owned by their existing paths.
A saved-file opening, Known Access row, matching account ID or shared Household
account alone cannot enroll. Each cold session requires fresh local consent.

`PersonalSync` is the one manual-file endpoint over `PersonalStore`.
`export_file` retains original encrypted bytes, then selects their exact
ID/digest fact through the protected candidate/selection before saved-file
publication/readback. Imported and exported facts share the snapshot's existing
128-fact namespace. `retry_export` reconciles those exact bytes and fact after
uncertainty or later edits; a selected fact with missing original bytes refuses
rather than generating a replacement nonce. No second journal/manifest is added. `preview_file` authenticates the whole bounded file, all included history
and immutable scopes, then binds the actual destination cut. `apply` selects that
exact candidate or reconciles its original. A stale preview refuses; opening a
file alone changes no metadata. Independent records merge while concurrent
alternatives remain explicit. `resolve` binds all observed heads. `acquire`
intentionally reads protected state; `cached` only projects the acquired cut with
a pure lifecycle check. The host samples CURRENT at acquisition/publication and
conceals copied details after Lock; cached rendering does not poll external files.

The allowlist is WalletLabel, Contact, Annotation, Note, Category and Template.
Every Preference ancestor, deletion and resolution stays local/backup-only.
Catalog account labels, security settings, credentials, access roles, standing
approvals, W10 enrollment, financial/signing material and native paths are absent
from this carrier. FullWallet backup includes the complete v2 personal history,
including unresolved alternatives, resolved ancestry, tombstones and local
Preferences. Strict backup application remains distinct from causal merge.

The transport key is purpose-separated HKDF-SHA256 inside authenticated root and
Catalog-key custody, with original scope bound to the derivation. It is neither a
local path key nor a financial account key/password. File authentication proves
membership in the same-wallet secret group; it provides no device identity,
remote receipt, exclusive ownership, revocation or rollback anchor. A successful
export proves a saved local file. The [format registry](../current-data-formats.md)
owns crypto domains and finite limits. Complete rollback of all local protected
history remains outside detection without an independent freshness source.

This reuses one personal-record engine and the existing protected candidate/
selection primitive. It removes the obsolete whole-prefix representation without
adding fallback, automatic migration, a watcher, hosted service or parallel
financial journal. New metadata does not rewrite frozen financial terms,
reservations, recipient validation or payment consent. S09 supplies its separately
authenticated recovered-writer composition; public activation remains unselected.

## S03 explicit saved copies

The [native copy adapter](../../crates/cec-wallet/src/native_saved_copies.rs)
composes the existing prepare/resume/export path with one bounded
[protected copy store](../../crates/cec-wallet/src/protected_copy_records.rs).
S03 added no backup encryption scheme, portable format, financial journal,
automatic revision policy, database, upload service or pruning; S04 below adds
the separately authorized local revision policy.

Open `CopyRecords` once with `open_copy_records` under original master custody.
Register the owning `PortableRecoveryAction` with `register_saved_copy`, then
call `export_saved_copy_composed`. Prepared and Saved establish no successful
opening. Explicit `verify_saved_copy` (or its checked acquisition closure variant)
opens that stored native path with the selected package credential through the
actual owning saved-file validator. Original protected plan/intended/schema-3
approval bytes supply expectations, including every account/origin/context and
the personal cut. No new source capture is taken when verifying an old copy.
The source DEK, local enrollment, hash alone and in-memory import are insufficient.

The opaque saved-only receipt binds authenticated EOF, ciphertext hash/length,
body version, capture summary, original descriptor/path/parent and the actual
exercised method/slot. Enrolled descriptors are displayed separately. Successful
observation time is original local `SystemTime` Unix milliseconds, not trusted
network time, revision order, a process `Instant` or the time of reopening.
Reopening retains historical observation, never a fresh availability probe.

Each copy has an immutable native location and original operation; each later
attempt has its own operation/cut/outcome. A second location starts Prepared and
requires its own read/open, even for equal bytes. Neither labels nor filenames
establish independent survival; hard links are refused by existing private I/O.
Later missing/changed files preserve last successful history alongside the new
failure. Failed successors do not replace the last successful selection.
The initialization anchor, exact candidate, selection, lock and custody guards
reuse existing local persistence. Explicit `reconcile_copy_records` selects only
the retained original, without resealing or refreshing its successful timestamp.
Unknown writes never grant authority to discard a candidate or repeat encryption.

`reconcile_exported_saved_copy` joins an already-landed export to its exact
frozen plan and protected candidate under fresh source authentication. It
selects the original Saved observation without another package enrollment,
encryption or file publish. `retain_saved_copy_expectations` derives the native
restore record from an actual successful verification for the selected copy.
The record's digest must be retained independently for trusted restore input.

`copy_list` is a pure cached projection. Only explicit `refresh_copy_records`
reacquires protected copy data; failure preserves the prior facts with a gap.
`record_copy_observation` attaches same-session owning records to S01, including
saved capture identity and separate metadata coverage. All essential gaps remain
available in Simple mode. Views allowlist labels, opaque references, cuts, method
facts and status; paths, credentials, raw packages/trust records and keys stay
native. Revocation denies late publication and leaves durable originals intact.

`postpone_copy_verification` persists explicit advisory postponement. It creates
no Verified record and is not consulted by receiving, quote, send, owner start or
setup admission. Current financial-factor/history/custody checks still govern.
The current copy view still reports `financial_adoption` and `complete_set` as
`Unsupported`, service availability `Unknown`, and restored false: verification
receipts do not establish financial recovery or rehearsal. The separate
[S05B supported-account path](#s05b-staged-v3-supported-account-recovery) has
bounded covered-Derived Linux/password recovery evidence; it does not upgrade
a copy receipt or establish complete-set recovery. Whole-wallet remains PARTIAL.
Required trust/opening material, continuity-companion/protected-opener joins and
provider/history dependencies retain their existing owning contracts; a metadata
opening cannot replace them. Full local custody/history rollback has no external
anchor. S04 policy was outside S03 and is described below; S05 financial
orchestration is recorded separately in S05A/S05B below.

## S04 authorized automatic revisions

The [native policy adapter](../../crates/cec-wallet/src/native_backup_policy.rs)
joins a protected standing policy to the existing FullWallet capture, immutable
publication and S03 saved-only validator. Its explicit `backup_host_turn` and
`backup_host_turn_with` are normal-library calls scheduled by the trusted host;
there is no background loop, autonomous prompt, provider refresh or backup service.
The [caller sequence](GUI-HANDOFF.md#w06w10-s04-bounded-backup-policy-caller) preserves
manual export's separate one-use CURRENT authorization.

Enrollment starts from an actual verified S03 base at the exact current Catalog
and personal cut. `preview_backup_policy` reopens that saved base with the native
password and binds its independent expectations, approval parent, full-root
scope, exact destination directory identity and one password slot/relation.
`BackupPolicyEnrollment::native_consent()` returns a `&BackupPolicyConsent`
from that same exact source cut: complete derived rows/backend contexts, imported
origins/full contexts, native destination and finite limits. This deliberately
non-serialized native description has redacted Debug; it is separate from the
safe display DTO, which excludes paths and private context fingerprints.
`enroll_backup_policy` consumes the separate sensitive CURRENT approval. Replay
is exact; changed authority or reenable needs a fresh preview/approval. Protection
is not identified by its Password label alone: a master-private salted verifier
checks the sealing and opening passwords against the enrolled relation. General
passwords and root custody are not retained for automation. Terms also bind the
original `custody_generation`; a method/CURRENT configuration change across
reopen requires review and fresh sensitive approval, never silent adoption.
Policy initialization adopts only its own authenticated CURRENT successor;
existing capabilities retain their normal owning guards.

The first bounded path includes authenticated imported factors and the entire
root-bearing Catalog, including uncovered derived rows and all current contexts.
A manifest cannot attenuate root derivation authority. Original own-account
factors are unsupported and require review rather than silent omission. Personal
scope permits wallet-wide notes only, including their retained history; another
class/account context, new origin, expanded roster/context, changed included
factor or changed destination/protection requires `NeedsReview` or owning refusal.
The policy binds uncovered coverage explicitly; the root does not recreate
independent material. It authorizes one private directory and immutable
`backup-<package-id>.cecrp` children, not arbitrary output paths.

A root-free source capability reads authenticated Catalog, included-factor file
bindings and personal snapshot commitments. Unchanged host activity does not
capture roots, run credential KDFs/helpers or allocate packages. Policy/copy
bookkeeping is excluded from the change key. Unavailable observations remain
`SourceUnavailable`; missing current credentials or package passwords remain
`AwaitingFactor`. Password inputs exist for a bounded invocation, not unattended
operation. This path establishes no hardware/passkey or automatic-touch support.

Each admitted revision retains one exact source/plan/package/destination original
before effects. A turn saves and genuinely opens that location, then returns
`VerifiedPendingSelection`; a later turn or `reconcile_backup_policy` joins its
matching S03 receipt to the policy/destination parent. These are separate durable
writes, not one transaction. Restart reconciles the original bytes and historical
verification time. Already saved historical work can be checked against its own
cut while newer content remains pending; source changes before an unfinished
capture's required recheck still refuse. No timeout authorizes resealing.
`reconcile_backup_policy_operation` reconciles only the exact pending protected
non-selection bookkeeping operation. It never accepts arbitrary incoming policy
bytes; receipt-selection candidates still require `reconcile_backup_policy` and
its actual original saved-file checks.

`disable_backup_policy` needs a live session but no new factor ceremony. Disable
and the final consumed-seal admission marker serialize under the same policy
lease. Disable first denies new admission; a marker committed first permits only
already-admitted bounded ciphertext finishing. Lifecycle checks deny late private
results and new live success selection. Saved effects remain for current-session
historical reconciliation, which never reenables consent.

The new protected record holds at most four originals, 16 policy revisions,
64 operations and 16 MiB plaintext. Both policy and unchanged S03 copy stores
reserve encoded/count headroom for outstanding verification/selection tails; the
policy also reserves disable. S03 remains four captures, 32 locations, 256
operations, 8 MiB expectations and 64 MiB plaintext. With an initially empty S03
store and one required base capture, at most three automatic new captures fit;
pending/manual copies or other bounds can reduce that number. Exhaustion returns
`CapacityDeferred` without deleting history or blocking financial use.

`record_backup_policy_observation` explicitly attaches the owning safe policy
view to S01; inventory/display remain pure and show pending original, latest
attempt, verified predecessor and essential gaps in Simple mode.
`newer_source_pending: Option<bool>` and `source_refresh: ObservationState`
distinguish a known later change from an unavailable/unknown source observation;
unknown never becomes an empty or current source fact. Paths, context
fingerprints, factors and private records stay native. FullWallet v3, schema-3
expectations, `CECW07F2`, outer protection and copy-v1 AAD remain unchanged. The
current policy view still reports `financial_adoption` and `complete_set` as
`Unsupported`; service availability, restoration and rehearsal are not established
by a revision/policy receipt. Separate S05B/S09-R2 recovery evidence below does
not promote these copy/policy facts into financial acceptance. Operational policy
is local DATA and is never auto-enabled by package import; copied-history rollback has no independent
anchor. There is no pruning or retention scheduler. Follow-up intent remains
latest three verified revisions, daily points for 30 days and monthly points for
12 months, preserving pinned and only-required copies; current finite storage
does not implement that horizon.

[w04-s05]: https://github.com/echo28303/cec-support/blob/ff0aee567e430e77e83f2cb2b66b3b51d3e0700c/reports/CEC-W04-W05/S05/SUMMARY.md
[w04-s06]: https://github.com/echo28303/cec-support/blob/ff0aee567e430e77e83f2cb2b66b3b51d3e0700c/reports/CEC-W04-W05/S06/SUMMARY.md
[w04-s07]: https://github.com/echo28303/cec-support/blob/ff0aee567e430e77e83f2cb2b66b3b51d3e0700c/reports/CEC-W04-W05/S07/SUMMARY.md
[w04-s08]: https://github.com/echo28303/cec-support/blob/ff0aee567e430e77e83f2cb2b66b3b51d3e0700c/reports/CEC-W04-W05/S08/SUMMARY.md
[w04-s09]: https://github.com/echo28303/cec-support/blob/ff0aee567e430e77e83f2cb2b66b3b51d3e0700c/reports/CEC-W04-W05/S09/SUMMARY.md
[w04-s11]: https://github.com/echo28303/cec-support/blob/ff0aee567e430e77e83f2cb2b66b3b51d3e0700c/reports/CEC-W04-W05/S11/SUMMARY.md
[dpos-wide]: https://github.com/echo28303/cec-support/blob/b38e933f8e20c5c3fd6ba72faf3ab288806e38ad/reports/CEC-DPoS/S10-P2/SUMMARY.md
[dpos-p4]: https://github.com/echo28303/cec-support/blob/b38e933f8e20c5c3fd6ba72faf3ab288806e38ad/reports/CEC-DPoS/S11-P4/FOLLOWUP-02.md
[swaps-s08]: https://github.com/echo28303/cec-support/blob/249c12c472073b8939a6e436953eab38f5cf6f59/reports/CEC-SWAPS/S08/SUMMARY.md

## S05A inactive v3 destination custody

The normal-library [restore staging API](../../crates/cec-wallet/src/native_restore_staging.rs)
provides `RestoreOpening::begin` before prompts, `prepare_saved`, native consent,
`RestorePreview::{confirm_password,resume_password}` and destination-only
`RestoreOpening::open_password`. `RestoreExpectations` carries independently
retained plan, schema-3 intended capture/approval and exact ciphertext identity;
its codec is private native transport, never proof of provenance by itself.
`read_selected` opens the private record against a separately retained digest.
An inspection starts with `begin_inspection` and leaves custody untouched.
`select_destination` binds an inspected capture to a fresh destination before
native consent. An existing original uses the protected marker/intent lookup
through `begin_existing`. A trusted host's optional full-context selection is
checked against the authenticated capture before cold candidate selection.
The owning saved-file validator authenticates the selected file, original root,
Catalog key/snapshot, complete captured roster, original receipts, imports/full
contexts and mandatory personal history before destination effects. Destination
protection is independently selected; the demonstrated route uses distinct package
and destination passwords. Physical methods remain unqualified.

One inactive custody owner reuses recovered Vault creation/original-candidate
resume and one location-bound protected captured record. No replacement root,
Allocate/setup receipt, source-file copy, second financial engine or job scheduler
is introduced. The full v3 body is retained once for owning semantic revalidation;
small progress mutations only replace the protected Vault payload. See the
[local staging format and ordering](../current-data-formats.md#s05a-inactive-v3-restore-staging).
Initialized missing/corrupt data refuses. A prefix lacking a durable original
Vault candidate stays guarded; it cannot regenerate record-key/nonce history.

`StagedRestore::{progress,personal_records}` are lifecycle-checked pure projections.
Progress covers every captured derived/imported row separately, included/missing
material, unknown shared current dependencies, captured Catalog/personal cuts,
unknown later inventory and unestablished pending obligations. Original references
remain in protected material; absence proves no absence of obligations. Explicit
personal reads share the S02 allowlist. Paths, roots/fingerprints, full trust,
receipts and bearer grants stay native. Lock denies late output; admitted durable
originals remain for fresh authenticated reconciliation, without rollback claims.

`set_paused` is local restore-job policy. `declare_possible_exposure` persists a
one-way user declaration distinct from recovery progress. `recheck_saved` is a
single caller-driven acquisition of unchanged authorized inputs; pause suppresses
it, previous authenticated facts survive failure and only definite unavailability
is retry eligible. Authentication/conflict errors remain coarse refusals. Display
runs no acquisition, KDF, helper, provider or file write. Exact retained policy
mutations use the original mutation/generation reconciliation API.

The result remains **activation pending**, never financially usable. Captured
Catalog access supplies no current allocator; viewing material stays viewing-only.
No policy is restored/enabled, copied receipt verifies a new location, financial
monitor starts, or replacement/sweep occurs. S05B retains genuine covered-account
restoration, current continuity, actual operational factors, pending-operation
startup gating and Restore/FENCE acceptance. S06 owns explicit continuation review.
S05 overall remains incomplete until that financial acceptance is demonstrated.

## S05B staged v3 supported-account recovery

The [Catalog opening](../../crates/cec-wallet/src/native_catalog_opening.rs) now
has explicit staged promotion, original-candidate resume and selected cold-open
routes. They authenticate the original S05A body/independent capture and parent
policy, preserve root/Catalog identity, install the mandatory personal snapshot,
and use the existing current-provider RECOVER protocol. The immutable parent keeps
its original operation, pause and exposure. The fixed local child owns financial
associations; the [format registry](../current-data-formats.md#s05b-local-v3-promotion)
defines ordering and resume windows. There is no cross-file atomicity claim.

`preview_staged_owner_restore` composes existing covered Derived selection with
fresh challenged Catalog authority at preview and final admission, original-factor
archive/history recovery and exact FENCE. Current Catalog metadata can identify
later or changed rows without inventing their factors. A missing independent
sibling remains guarded; shared Catalog/service failures gate dependents.

The recovered native surface obtains actual current writer/history/input and
reservation evidence before separate policy Start. Its opaque checkpoint reaches
the backend under the actual writer lease before actor/scheduler construction.
The closed receive-only census enumerates the complete owning encrypted index and
separate runtime-job domain, runs existing owning audits and refuses nonempty or
unknown workflow, outgoing, reservation, swap and DPoS work. This preserves original
IDs, locks, proofs and uncertainty for S06. Pause-first supplies no inventory proof.

Protected per-account progress records only authenticated originals/selection and
separate current Catalog cuts/attempt gaps. Pure display performs no I/O; explicit
current readiness and Start still reacquire their own evidence. Parent CURRENT,
pause and lifecycle revocation remain part of final authority. Exposure remains
independent and cannot be cleared by successful restoration.

Simplification: reuse the current Vault, Catalog journal, protected owner and
ordinary runtime; add one bounded local promotion/progress extension and one
owning startup census. No new actor, continuation engine, portable format or
general migration framework. S05B's exact Linux/password/Derived fixture does not
qualify hardware complete-set, imported-spending, shared-host or platform paths.
Executed acceptance and remaining gaps belong in the retained S05B support report.

## S06 original-operation review

The ordinary-library `RecoveredMasterWallet` adds restricted
`recovered_observation_preview`, followed by the existing separate Start consent.
The sole owner checks the native checkpoint under its actual writer lease before
actor startup. Its observation mode denies effectful commands and scheduler jobs;
neither Pause nor an untrusted checkpoint supplies that restriction.

`review_original_contact_payment` joins the original `RuntimeClient` attempted
request to the authenticated encrypted workflow, input reservations, candidate
when present, selected history and complete wallet/runtime census.
`recovered_operation_view` is a pure, live-gated allowlisted projection;
`recovered_operation_acquisition` keeps a failed refresh separate from the last
authenticated facts. A view is not current dispatch authority. Missing original
client files remain a dependency gap: they are location/socket-bound and are not
reconstructed, copied or rehashed from the financial journal.

`approve_recovered_operation` issues fresh exact native consent;
`continue_recovered_operation` uses the managed client's authorized original join.
The backend rechecks the evidence selection, original terms, current writer and
history, then durably retains the reviewed attempt before queueing the existing
contact Continue engine. No Confirm is redelivered and no quote/payment ID is
replaced. Lost replies query that same original. Persisted review DATA never
restores live consent; a consumed grant cannot admit another effect.

The selected family is ordinary contact `Payment` without an attached payment
request. Staking, swaps, request-linked payments, unknown domains, orphan locks
and incomplete enumeration remain guarded. They cannot be hidden as an empty
account. Only the explicitly selected original may advance; required original
delivery intake is filtered to its transaction. Other schedulers and monitors
remain gated. Initial quote expiry is checked at original admission. Already
accepted continuation preserves that quote while existing current receiving
policy, service, proof, native-permit and recovery checks retain their own rules;
review neither renews those rules nor adds a blanket quote expiry.

Terminal recognition requires owning authenticated inclusion, initial protection,
checkpoint state and original input-spend/lock resolution. Nonzero completed
history remains retained and can pass the shared clean-start census, while an
unfinished sibling still prevents unrestricted startup. Whole-wallet restoration,
uncovered factors, hardware/platform, imported spending, external swaps and
private signing-history recovery remain partial or separately unqualified.

Simplification: clean startup, restricted observation and completed-history
recognition share the owning census and audits. The owner stores only a bounded
review-admission association, not a second financial journal. Execution evidence
and limitations belong in the single S06 support summary; these APIs alone do
not establish monetary acceptance.

S06 execution status: **BLOCKED** for genuine continuation acceptance. The first
new fixture stopped at protected source enrollment before creating the attempted
contact payment. The exact-path omission is corrected; the stopped ephemeral
chain signer cannot be reconstructed from public history. Component evidence and
the normal consumer build do not establish payment, delivery or cold terminal
acceptance. See the retained S06 support summary; no replacement run is authorized
by this implementation or its tests.

S06-R2 is the separately authorized acceptance follow-up over this implementation.
It uses fresh exact R2 identities, genesis, worker bindings and a single shared
finite clock. Its result is recorded in support
`reports/CEC-W06-W10/S06/FOLLOWUP-01.md`, preserving the earlier `SUMMARY.md`.
Request-linked Payment is unsupported at the owning review admission, as are
staking and swap continuation. New fixture routing supplies no general activation
or old-campaign authority.

Verified R2 corrections include the missing Catalog-provider export gate, exact
recovered geometry/discovery endpoint, and authenticated destination self-recipient
routing. The discovery endpoint now shares the existing closed recovered-master
predicate rather than duplicating an incomplete family match. Runtime client
reply-loss testing preserves UNKNOWN and verifies actual reservation before loss.
These corrections preserve the existing review/client/Continue engines.

R2 selected acceptance remains **BLOCKED**: genuine proof, transaction, delivery,
fee/accounting and cold completed-history evidence were not obtained. One original
was retained and prepared through approved Continue; normal-library observation
proved zero automatic proof/network work with unchanged client bytes. Its last
admitted proof continuation failed route preflight before dispatch; the self-route correction
passed focused tests and review but was not exercised natively before the final
full-tail guard stopped admission. The original `SUMMARY.md` and new
`FOLLOWUP-01.md` retain their separate cuts. Both R2 fixtures and the original
clock are stopped/retained; their private signer cannot be reconstructed.

S06-R3 selects only the independently authorized `.local/w6s4` route, with distinct
purpose, authorization, binding and history schemas. Historical R2 meanings and
the unresolved w6s3 original are unchanged. The restored configuration keeps the
authenticated height as a floor and preserves a later requested fetch target;
ordinary signed history replay and anti-rewind checks still own advancement.

The production proposed-payment preflight shares current route/enrollment,
receive-key ciphertext/locator and capacity validation with the existing original
Continue path. It has no wallet admission capability: it cannot reserve, install
capacity, export, prove or publish. The live Continue still performs its own fresh
checks. A test-only recovered-owner bridge exercises this before Confirm against
the actual destination services. Initial workflow retention, explicitly approved
preparatory Continue/input hold, proof and durable terminal completion remain
distinct stages. The finite carrier keeps its signer across child failures;
caller supplements preserve every enrolled service pin and refuse production
source drift without a reviewed compatibility selection.

The R3 execution result belongs in support `reports/CEC-W06-W10/S06/FOLLOWUP-02.md`.
Component checks alone do not establish its monetary, delivery or cold-terminal
acceptance. No S07 or broader recovery activation follows from this route.

R3 native result is **BLOCKED**. The single funded fixture stopped during initial
protection bootstrap before any recovery child or payment original. The archive
transport had a separate closed protected-workspace list missing w6s4, despite
successful in-process enrollment preflight. That exact allowlist/isolation/I5
classification is corrected; a fresh no-funded frozen-subprocess enrollment and
seal/open round trip with refusal checks passes. Corrected coordinator bootstrap,
actual recovered recipient availability, full protected `configure_runtime`,
payment and cold-terminal integration remain NOT_RUN. The stopped signer cannot
resume H3/H4; the fixture is retained without replacement or signing reset.

S06-R4 repairs the bootstrap ownership boundary rather than adding a signer
service. Its finite `BootstrapCarrier` owns the existing Driver before init and
keeps SignedChain outside fallible source/service/protection stages and wallet
children. An injected protection-stage failure exercises that same carrier catch,
then same-signer progress and finish/join. An uncertain bootstrap retains its
exact state for diagnosis and stop; it cannot automatically repeat enrollment,
seal or publication. Direct retry of technical recovery/cold/Confirm/hold phases
refuses. Exact-original observation/completion remains separately reviewed.

The three independent R4 routes (`w6s5`, conditional `w6s6`, conditional `w6s7`)
share one closed description across native authority, translated archive scope,
I5 codec/isolation, Catalog export, restored services and signed history. Their
purpose/permit/profile remain distinct. Only one monetary original (`be` ×16)
is permitted across them. Source-denied recovered-recipient/capacity preflight
precedes its one retained Confirm. A bound pre-payment bootstrap failure plus
owning zero-effect records, tested diagnosis, complete shutdown and adequate
shared tail are required for replacement; missing files or UI counters do not
prove absence. One 7200-action/600-cleanup clock begins at first funding and
never renews. Historical w6s3 reserved/UNKNOWN and stopped w6s4 remain unchanged.
R4 native results are recorded separately in support
`reports/CEC-W06-W10/S06/FOLLOWUP-03.md`; components do not establish payment PASS.

R4's actual coordinator bootstrap and fresh source-denied normal-library
observation passed. Its genuine payment acceptance is **BLOCKED**: one approved
proof produced a valid candidate, but the fixture's `Chain::submit` put that raw
`NAM2` candidate into signed H3. The ledger checkpoint interface requires a framed
certified receipt, including its genuine reserve/publication certificates. H3 is
immutable and fails replay before payment evaluation. No valid successor,
recipient eligibility, fee settlement or terminal original was established.
Replacement is closed after the retained original/reservation; w6s5 is stopped
with its original UNKNOWN and candidate retained. No historical original changed.
A future native qualification must first correct and meaningfully test this
candidate-to-certified-checkpoint boundary under separately authorized fresh-run
scope; padding the frame or re-signing H3 cannot repair this run.

The R4 caller correction also keeps initial same-runtime Confirm reconciliation
on the typed original Query route. Recovered-operation review intentionally
requires a fresh observation-only Start; it is not available inside the ordinary
runtime that admitted Confirm. The exact original request/UNKNOWN receipt remains
unchanged, and no backend permission was widened.

S06-R5 corrects the finite fixture's submit-to-sign boundary. Fresh CEC financial
`ProvisionedIdentity`/`DurableWriter` custody supplies the exact descriptor keys,
retains original Reserve/Publish decisions, and advances through genuine H1/H2
replay. Consensus signing remains in the separate finite Driver. No financial or
consensus custody is mounted into recovered wallet children. The issuer retains
one candidate, both verified weighted certificates, the canonical selected receipt
and outer checkpoint entry before irreversible use.

`Chain::submit` now uses the production complete ordered checkpoint proposal
fold before requesting a signature. Its checked handoff binds immutable entry
bytes, authenticated prestate/tip, height, strictly later block time and selected
validator powers. It rechecks at signing and uses genuine signed replay before
checking the empty H4 successor. A proposal creates no finalized authority.
Identical retries reconcile original certified/signed/replayed/publication stages;
uncertain signing never authorizes a second signature at that height. Verified
application/fee facts remain separate from terminal publication, including failure.

Fee evidence comes from the exact committed payment, original nullifier,
consumed block fee holdings and native fee/reward funding records. Scheduled
subsidy is accounted separately; a zero terminal `ledger.fees()` balance does not
mean no fee was charged. The recovered wallet independently checks actual
eligible outputs 5/994 and total999. R5's selected native outcome is recorded in
support `reports/CEC-W06-W10/S06/FOLLOWUP-04.md`; component checks alone cannot
complete S06. Historical w6s3/w6s5 UNKNOWN originals remain unresolved.

R5's genuine finalized ledger may already be H4 while its exact-original review
reply is UNKNOWN. The measured full recovered review took35.592s; the private IPC
reply selector now gives recovered Review/Continue and exact-ID Query/CommandStatus
180s actor/362s client delivery windows. This applies to ordinary and restricted
ID queries. Status remains30s/62s; grants, admission, proof/service/quote horizons,
framing, queues and phase clocks are unchanged. A reply timeout is not a financial
refusal or authority to release locks, repeat a proof, or replace an original.

Status may gate acquisition of a fresh full native review while an approved tail
finishes; it cannot establish terminality. A fresh native Terminal/VerifiedFinal
review of an already completed original permits read-only exact-original queries
and completion-reply loss/recovery checks without recreating an old grant. Owning
recipient readiness must still establish H4, two eligible notes/999 and empty
obligations. Each actor's actual report is retained before health assertions.

R5's selected w6s8 case has genuine acceptance evidence for this path: one proof,
matching CEC certificates, H3/H4 replay, fee1 and actual5/994 outputs; fresh
normal-library terminal/lost-reply and cold queries recover the same transaction
without another effect. Whole-wallet recovery stays PARTIAL and historical
UNKNOWN originals stay unresolved; see support S06/FOLLOWUP-04.md.


## S09-R2 receiver-owned static endpoint authority

The selected Linux/password S09-R2 witness passed in `.local/w9r2b`: genuine
C2→B3→C4, required-provider refusal/restoration and a fresh source-isolated C4
Start/readiness/amount-5 fee-1 quote/healthy close on the same return operation.
The original failed outer results remain retained. Whole-wallet recovery stays
PARTIAL; the scoped support follow-up owns the exact evidence and publication.

The new R2 route separates static authority acquisition from current writer and
service checks. `project_dpos_receiver_endpoint_evidence` validates the complete
original arrangement before reducing rights;
`verify_dpos_receiver_endpoint_evidence` revalidates the bounded signed evidence
against expectations retained under authenticated receiver custody.
`UnixTransport::new_for_capacity_with_receiver_evidence` carries that authority
explicitly without a source-filesystem fallback.
`SharedWriterCoordinator::recovered_from_endpoint` constructs the opaque native
coordinator from authenticated receiver custody, so a cold caller needs no
source enrollment-file mount or public grant getter.

Native recovered-owner and shared-destination restoration acquire and protect
`receiver-endpoint-evidence` before entering the restore engine. Reopening the
same completed operation requires its existing adjunct. The original account,
kit, enrollment and evidence commitments are bound by the selected record key;
ordinary consumers refuse pending installation and completed missing/corrupt
records. Exact-original installation reconciliation uses the existing protected
authority-store primitives, rather than another journal.

Actual archive operations use private worker tag `PNDRS17A` version9. Current
mailbox discovery uses the role3 `PNDRS17D` request with an exact `PNDRW09DR1`
trailer carrying independently bound evidence and owning scoped metadata. The
worker admits only the exact R2 recovered or B/C shared-operation `owner` paths;
historical request grammars remain exact. Both workers revalidate their inputs
in private scratch. Source/provider configs, source kits and receiver plaintext
are never renderer inputs.

The [recovery contract](RECOVERY-PACKAGE.md#s09-r2-receiver-endpoint-adjunct)
describes formats, bounds and rights. This local adjunct is separately required;
unchanged FullWallet-v3 bytes do not gain it implicitly. Live dual-provider
agreement, FENCE/current epoch, history, complete audits, eligible inputs,
capacity, socket/UID/inode and deadline checks retain their own boundaries.
Static evidence grants no current writer, provider availability or payment
permission. The scoped support `S09/FOLLOWUP-02.md` records actual execution and
closure; predecessor PARTIAL/FAIL/UNKNOWN cuts remain unchanged.

Simplification: the new receiver route removes repeated source-layout reads and
reuses the complete static validators plus the existing protected-selection
store. Historical acquisition/reader paths remain because their signed bindings
and retained evidence are explicitly preserved. No generic capability framework
or new financial engine is introduced.

## S10 resumable setup adapter

[`native_setup::NativeSetup`](../../crates/cec-wallet/src/native_setup.rs) composes
existing owning APIs with one private purpose-bound intent and protected local
reference history. `SetupIntent::{create,restore,add}` keeps the selected route;
`begin/open` never guesses purpose from untrusted material. `create_root` persists
an attempt before invoking ProtectedSetup once and authenticates that original
on retry. `allocate_initial` returns the owning original receipt;
`advance_create` performs at most one already-selected initialization/enrollment
turn, respecting durable pause. `initialize/enroll/protect/save_recovery/receiving`
retain the original allocation, full context and mandatory protection/kit checks. Before root creation the stage is `ContextPending`; after local root/allocation
it is `Custody` with `context_pending=true`. Neither is receiving-ready; network
initialization requires the actual final authenticated tuple.

`restore_saved/resume_saved/open_restore` use actual saved current FullWallet
validation and S05A destination staging. The returned `SetupRestore` retains
`StagedRestore`, including its actual lifecycle and covered/missing/unknown
progress. `add_request/add_preview/add_reconcile/add_confirm` use intended-peer
pairing, exact fixed role, encrypted carrier and owning inactive import receipt.
Neither route installs a current allocator, activates a writer or overwrites an
independent receiver root. A wallet-wide capture retains its contained scopes.

Explicit acquisition owns I/O and CURRENT checks. `progress` is cached, bounded
and revocable; setup pause persists and does not issue financial Resume.
`postpone/refresh_copies` consume S03's owning facts. Portable verification is
advisory; mandatory original kit/card, PNDR protection and separately required
receiver endpoint evidence retain their own trust boundaries. Optional next
advice dispatches nothing. No second wallet engine, generic wizard, portable
format, financial journal or network-switching implementation is introduced.
See the [local format contract](../current-data-formats.md#w06w10-s10-local-onboarding-records),
[caller contract](GUI-HANDOFF.md#w06w10-s10-setup-composition) and support
`reports/CEC-W06-W10/S10/SUMMARY.md` for actual checks and remaining acceptance.

## W06–W10 S11 local network routing

`native_network::NativeNetwork` separates release-recognized installed descriptors,
the visible full-context selection, and immutable authenticated account/original
routes. `NetworkConfiguration::new` requires one independently qualified release
default. Production starts on its configured mainnet; a public-testnet release
starts on its configured testnet. These are host configuration DATA rules, not
evidence that either public network exists. Production testnet visibility requires
explicit `enable_testnet`; subsequent `select` is available in Simple mode.

The installation chooses one password/hardware/passkey protected custody for its
local view store. `open` authenticates that custody, and `attach_native` binds a
fresh ordinary native session opened after initialization. The installation
session owns private saved-DATA visibility; separately authenticated account
sessions own approval. Hosts deliver Lock to the installation lifecycle as well
as their open account lifecycles. `sample_current` explicitly acquires local
CURRENT checks; `cached_view` performs no I/O. `publish` rechecks CURRENT and live
session with a native instance/generation token. A→B→A, edits, visibility/config
changes, failed publication and Lock invalidate stale callbacks. Selection never
starts/stops an owner or releases a financial lock. Target account facts stay
loading until a separate owning acquisition.

`AccountRoute::authenticate` verifies the actual original Catalog allocation
under its original custody and retains wallet, origin, owner, receipt digest,
backend and full network/configuration/profile/genesis. Accounts in one
installation may have separate custody; the host authenticates each explicitly.
The current adapter supports original initial derived allocations. Imported or
other account adapters remain guarded and the safe view exposes that gap.
Local configuration before operational initialization is not chain/provider or
writer authority. Existing backend conflicts refuse. Derivation namespace never
substitutes for context. A configured replacement genesis leaves prior selection
unavailable and retains every draft and original; explicit reselection is needed.
Removing/disabling the selected testnet also leaves it unavailable without fallback.

`edit_draft` retains exact rows, ordinary payment legs, memo/request/fee, stable ID,
parent revision and full account identity. Network switches are not edits. An
incoming input has no automatic draft mutation. `inspect_inputs`, `prepare_batch`
and `approve_batch` reuse owning receiving and typed signed-request validators,
independent intended contact/payer/delivery context, exact signed terms and
ordinary Quote leg/count rules. Validation repeats after selection and again at
approval consumption, including expiry. Mixed/invalid rows refuse the whole
preparation without changing any row. The resulting `PreparedBatch` is only a
local checked quote request; financial quote/Confirm authorization remains with
the existing owner. No signed input grants installation or execution authority.

Supported inputs are existing signed receiving bundles and typed signed payment
requests bound to those bundles. Bare keys remain context-unestablished; unsupported
outer QR/link encodings refuse. Bare rotated receiving bundles still need the
owning retained contact history and are not accepted by this read-only adapter.
Recognized-other suggestions require real verification and never select/enable
a route. Unknown tuples, same-ID obsolete genesis, disabled descriptors, changed
terms and wrong-purpose/expired/forged inputs cannot become approved work.

`retain_original` stores a NOT_DISPATCHED contact Confirm DATA original through
the real RuntimeClient codec. Its encrypted immutable route is selected before
the request; exact retries reconcile it. `open_original` requires that existing
adjunct and cannot backfill historical clients from the selected view. An
`OriginalCommandRoute` retains its original client, full account binding, socket
hash, command and request hash. Resolution checks the proposed client before IPC,
delivery lock or receipt writes. Offline retained DATA has no managed actor
authority. Existing managed-original query/delivery adapters retain native grant
checks; changing the view neither transfers nor revokes the underlying grant.
The observation handle also checks the installation lifecycle before private reads.

The purpose-bound encrypted store reuses existing candidate/selection/fsync
primitives and stable local writer exclusion; it is not another wallet journal.
Uncertain publication conceals old cached state until `open_saved` authenticates
and reconciles the exact original operation. Missing initialized, corrupt,
foreign, conflicting-parent or unknown-format state refuses without reset.
See [local format limits](../current-data-formats.md#w06w10-s11-local-network-view)
and [caller sequence](GUI-HANDOFF.md#w06w10-s11-network-view-and-routing).
Drafts/selection are local only, outside personal sync and FullWallet; cold open
restores DATA, never approval. Whole-wallet recovery remains PARTIAL. No S12
enrollment, public activation or permanent namespace is supplied.


## S12 pre-genesis development description

The [maintained receiving/control/trust draft](PREGENESIS-RECEIVING.md) separates
intended domain, approved destination/delivery description and later independently
authenticated full runtime context. The Linux `wallet-accounts-candidate`
[`pregenesis_development`](../../crates/cec-wallet/src/pregenesis_development.rs)
module admits one closed synthetic development object (300/332 bytes; decoder cap
4096), a domain-separated commitment and comparison against independent fixture
expectations. This is DATA consistency only: non-enrollable and control, launch
and financial readiness unestablished. It has no runtime/network/account-route
conversion, persistence, public submission or control-proof implementation.

The draft owns the exact grammar, future consent/control transcript, field
visibility, G1–G7 owners/closure triggers, and no-initial-claim-fee missed-launch
recovery dependencies. Existing `pndr_control` requires a committed selected output
and cannot prove an unfunded destination by relabeling it. S13 genuine control and
usable development trust/delivery mechanisms remain conditional; S14 also requires
independent launch/allocation/private-delivery composition. Permanent enrollment
is DISABLED; S12 selects neither successor. FullWallet v3, the S08 six-family sync
and local-only S11 records do not gain enrollment/launch recovery coverage. Whole-
wallet recovery remains PARTIAL, with S09 endpoint evidence separately required.

Simplification: one immutable description supplies the development contract
without speculative enrollment stores, negotiation or caller-set verifier flags.
The support `reports/CEC-W06-W10/S12/SUMMARY.md` records actual checks and result;
its development result does not revise historical failures or UNKNOWNs.

[s01]: https://github.com/echo28303/cec-support/blob/c496990e41cdfb288169548a0d7d3a822001f5ad/reports/CEC-W06-W10/S01/SUMMARY.md
[s02]: https://github.com/echo28303/cec-support/blob/c496990e41cdfb288169548a0d7d3a822001f5ad/reports/CEC-W06-W10/S02/SUMMARY.md
[s03]: https://github.com/echo28303/cec-support/blob/c496990e41cdfb288169548a0d7d3a822001f5ad/reports/CEC-W06-W10/S03/SUMMARY.md
[s04]: https://github.com/echo28303/cec-support/blob/c496990e41cdfb288169548a0d7d3a822001f5ad/reports/CEC-W06-W10/S04/SUMMARY.md
[s05a]: https://github.com/echo28303/cec-support/blob/c496990e41cdfb288169548a0d7d3a822001f5ad/reports/CEC-W06-W10/S05A/SUMMARY.md
[s05b]: https://github.com/echo28303/cec-support/blob/c496990e41cdfb288169548a0d7d3a822001f5ad/reports/CEC-W06-W10/S05B/SUMMARY.md
[s06r5]: https://github.com/echo28303/cec-support/blob/c496990e41cdfb288169548a0d7d3a822001f5ad/reports/CEC-W06-W10/S06/FOLLOWUP-04.md
[s07]: https://github.com/echo28303/cec-support/blob/c496990e41cdfb288169548a0d7d3a822001f5ad/reports/CEC-W06-W10/S07/SUMMARY.md
[s07r1]: https://github.com/echo28303/cec-support/blob/c496990e41cdfb288169548a0d7d3a822001f5ad/reports/CEC-W06-W10/S07/FOLLOWUP-01.md
[s08]: https://github.com/echo28303/cec-support/blob/c496990e41cdfb288169548a0d7d3a822001f5ad/reports/CEC-W06-W10/S08/SUMMARY.md
[s09r2]: https://github.com/echo28303/cec-support/blob/c496990e41cdfb288169548a0d7d3a822001f5ad/reports/CEC-W06-W10/S09/FOLLOWUP-02.md
[s10]: https://github.com/echo28303/cec-support/blob/c496990e41cdfb288169548a0d7d3a822001f5ad/reports/CEC-W06-W10/S10/SUMMARY.md
[s11]: https://github.com/echo28303/cec-support/blob/c496990e41cdfb288169548a0d7d3a822001f5ad/reports/CEC-W06-W10/S11/SUMMARY.md
[s12]: https://github.com/echo28303/cec-support/blob/c496990e41cdfb288169548a0d7d3a822001f5ad/reports/CEC-W06-W10/S12/SUMMARY.md
[s15]: https://github.com/echo28303/cec-support/blob/codex/w06-w10/reports/CEC-W06-W10/S15/SUMMARY.md
