# Current checkpoint and paged payment formats

This experimental implementation supports the formats below. Replacements remove
obsolete implementations and migrate current callers together. Backward
compatibility requires an explicit later user request; it is not supplied by a
fallback, feature flag, alternate executable or silent state conversion.

## W06–W10 S02/S08 personal records and FullWallet composition

The current portable FullWallet body is `CECW05RB` version 3. It retains the
root/Catalog and original/imported factor fields and appends one mandatory
big-endian u32 length and bounded canonical personal snapshot. Version 2 is
refused without conversion. The distinct version-1 financial-purpose readers
retain their existing positive-factor contract and establish no personal-record
coverage. Retained historical packages are unchanged. The outer portable
`CECW05RP` protector, package methods and financial-factor validators are reused.

The current nested snapshot purpose is `CEC-W06-PERSONAL-SNAPSHOT-v2`, version 2.
Nested v1 is unsupported and refuses without conversion or empty-state reset;
historical packages and stores remain retained. Outer FullWallet v3, schema-3
intended/approval records and `CECW07F2` keep their versions. Their current
personal-summary validator requires the owning v2 version.

The snapshot binds private original Catalog scope and deterministic per-record
causal events: original request ID, stable record ID, immutable target, parent,
content and the exact heads consumed by a deliberate resolution. It also retains
original handled-bundle IDs/digests for both imported and exported originals.
The existing `applied_bundles` field is their shared receipt namespace. Canonical
UTF-8 JSON has one representation, closed variants, complete EOF and no unknown
fields. Limits are 128 record identities, 512 total mutation/resolution events,
128 combined import/export bundle facts, 4096 text bytes, 16 KiB per value and 1 MiB for the
complete snapshot including history, conflicts and receipts. No branch,
resolution, tombstone or receipt is truncated/evicted at capacity. A wallet-wide
record does not acquire an invented financial account or genesis.

Summary includes explicit conflict count as well as live/tombstone counts,
version, storage generation and exact digest. Live count excludes unresolved
conflicts; tombstone count covers any stable ID with a terminal deletion, so a
delete/edit conflict contributes to both tombstone and conflict counts.
Generation counts local events and retained bundle facts; it is not a globally comparable revision clock. Concurrent
heads have no automatic winner; deletion stays terminal even if a competing edit
is retained. A resolution names the complete current sorted head set. Snapshot
commitments use `CEC-W06-PERSONAL-COMMITMENT-v2` with a terminating NUL. Strict
whole-backup application requires equal/extending event history; causal sync
merge is a separate explicitly approved action. Sync projection omits every
Preference lineage and local handled-bundle facts; backup retains both.

The current independently retained intended/approval records use schema 3 and
bind the exact personal scope, storage generation, conflict/count summary and digest, including
authenticated empty snapshots. FullWallet exchange expectations use `CECW07F2`.
Frozen native continuations retain the exact body and approval; a changed source
snapshot requires a new admission. Current consumers validate the same snapshot
or explicitly refuse their unsupported financial adoption path. In particular,
the original-master/complete-set and selected portable financial restore adapters
refuse metadata-bearing bodies pending their separately selected composition;
inactive opening and same-original-wallet metadata application are supported.

Local files reuse `CECREC01` under the dedicated `personal-records-v1` purpose
and a master-custody HKDF domain. They bind their local directory/path, original
wallet scope and bounds; copying their ciphertext is not portable recovery.
An authenticated custody initialization fact distinguishes never-created empty
from missing initialized data. Atomic candidate/selection publication retains an
uncertain original for exact reconciliation. There is no independent anchor
against rollback of an entire copied custody/store history. See the
[backend contract](wallet-keys/W06-W10-BACKEND.md) and
[recovery contract](wallet-keys/RECOVERY-PACKAGE.md).


### S08 encrypted manual-file carrier

The file is `CECPSY01`, a fresh 24-byte nonce and XChaCha20-Poly1305 ciphertext/tag;
header magic is authenticated as associated data. The encrypted closed envelope
uses purpose `CEC-W06-PERSONAL-SYNC-FILE-v1`, version 1, the exact ordered six-family
allowlist, original bundle ID and scoped v2 `PersonalSnapshot`. Private wallet and
account identifiers remain inside ciphertext. Full bounded read through EOF is
required; wrong purpose/group/context, unknown schema, excluded family, altered,
truncated, trailing and oversized input refuse before selection.

HKDF-SHA256 uses private original root as salt, Catalog key as input material and
`CEC-S08-PERSONAL-SYNC-TRANSPORT-v1` plus terminating NUL and private wallet/root
scope as info. No account key, password or installation/path key substitutes.
Same original custody on separately protected endpoints obtains the same metadata
group key. This authenticates a secret group member rather than a unique device.

Maximum carrier bytes are 1 MiB + 4096 (1,052,672), including nested snapshot,
envelope and cryptographic overhead. Each local store retains at most 128 exact
encrypted export originals (at most 128 MiB + 512 KiB total file bytes). The
snapshot retains at most 128 combined imported/exported ID/digest facts inside
its 1 MiB bound. Export retains encrypted raw bytes first, then selects the exact
bundle fact through the existing protected candidate/selection. Retry reconciles
those same raw bytes and fact. A selected fact with missing original raw refuses;
it cannot authorize a fresh nonce for that original. No second journal or manifest
is added. Receipts, branches and tombstones are never automatically pruned to make
room. New bundle identities use fresh encryption. Raw retained exports and live
sync enablement stay outside portable FullWallet; handled-bundle facts remain in
the backed-up snapshot.

## W06–W10 S11 local network view

`network-view-v1` is a local `CECREC01` XChaCha20-Poly1305 envelope under
`RecordPurpose::NetworkView` (`native-network-view-v1`). HKDF-SHA256 derives a separate
key from authenticated Catalog custody with vault-ID salt and
`CEC-S11-LOCAL-NETWORK-VIEW-KEY-v1` plus NUL. AEAD binds directory, path, original
wallet/root scope, purpose and maximum encoded size. The optional custody
`network_view_initialized` anchor binds the exact initial snapshot; an initialized
missing/corrupt/foreign record is refused without creating an empty replacement.

The closed canonical v1 JSON envelope retains original scope, initial digest,
revision/parent, bounded original operation IDs, semantic-intent and exact
parent/body request digests, and a base64
body. The body is closed canonical v1 JSON containing exact selected descriptor
ID/full context, explicit testnet visibility and private draft records. Each draft
binds stable ID, revision/parent, authenticated custody/wallet/origin/owner/original
allocation receipt digest/backend/full context, exact input rows and existing
payment-leg fields, memo, request ID and fee. No live grant, password, signing
secret or financial outcome is serialized.

Limits: eight installed descriptors and eight retained draft/selection contexts,
16 drafts, 64 KiB encoded fields per draft, and the existing
`cec_nam::note::OUTPUTS` row bound (seven). The storage body is at most 768 KiB;
the actual complete encoded envelope, including base64/history, is at most 1 MiB,
so the aggregate bound may refuse before the raw-body bound. At most 256 original
local mutation records are retained. Exhaustion refuses before candidate mutation;
there is no truncation, eviction or implicit reset. These are local development
limits, not permanent protocol capacity claims.

`network-view-v1-lock` is a stable private exclusion file. The owning helper
publishes and syncs `network-view-v1-candidate`, verifies exact original bytes,
then renames/selects and syncs the selection/directory. A pending original blocks
ordinary reads and new mutations. `open_saved(..., Some(original))` authenticates
fresh custody and reconciles only that exact candidate. Same-original retries
match the recorded command intent. Replaying a completed original returns the
latest selected snapshot without overwriting later edits or selections; retrying
a pending candidate still requires its exact original parent/body. Changed inputs
and stale conflicting parents refuse. Complete copied-history rollback has no
independent anchor in S11.

`RuntimeClient` retains its original request/receipt/context formats. The new
private `{local_request_id}.route.json` uses its existing protected runtime-record
key/purpose and closed `cec-wallet-original-route-v1` schema, with immutable full account binding,
socket hash and exact request identity. It is written before a new retained
Confirm DATA request and reconciled with that same command. Old originals missing
the adjunct remain guarded; no migration, backfill, response copy or new financial
journal is introduced.

Selection/drafts are installation-local and intentionally outside personal-v2
sync and FullWallet-v3. Existing approval3, CECW07F2, inactive-payload2,
PNDRW09EV1 and CECRXE01 are unchanged. Their recovery coverage does not expand.

## W06–W10 S12 development pre-genesis DATA

The Linux `wallet-accounts-candidate` `pregenesis_development` model uses the exact
[closed development grammar](wallet-keys/PREGENESIS-RECEIVING.md#development-model-and-exact-format):
32-byte magic (ASCII `CEC-PREGENESIS-DEVELOPMENT-ONLY` plus NUL), u16-LE grammar 1,
u8 purpose 1, fixed nonzero IDs/versions, canonical nonzero NAM destination and
explicit optional program-scoped participation. Encoded length is 300 bytes absent
participation or 332 present, with a 4096-byte decoder ceiling and exact EOF.
Unknown purpose/version/tags, zero IDs, noncanonical fields, truncation/trailing
data and crossed permanent scope refuse. The commitment is SHA-256 over
`CEC-PREGENESIS-DEVELOPMENT-COMMITMENT-v1` plus NUL and all canonical bytes.

There is no persistence, mutable enrollment, public import/export, migration or
operational authority. `DevelopmentDescription::validate` compares independent
synthetic expectations and yields only non-enrollable DATA with control, launch
and financial readiness unestablished. The full field table, APIs and G1–G7
permanent gates are owned by the draft. Existing DevV1, full runtime contexts,
FullWallet v3, S08 six-family sync, S11 local records, PNDRW09EV1 and CECRXE01
retain their bytes and recovery coverage. No enrollment/launch backup join is
implied; whole-wallet recovery remains PARTIAL.

## W06–W10 S03 local copy records

Local `saved-copy-records-v1` uses `CECREC01` purpose `saved-copy-records-v1`,
with an HKDF-SHA256 key derived inside original master custody from the private
root, vault-ID salt and `CEC-S03-MASTER-COPY-RECORD-v1` domain. An account-sharing
or exported Catalog key cannot derive it. The authenticated custody
`copy_records_initialized` fact distinguishes never-created from initialized
missing/corrupt selection. These private local bytes are not a portable backup.

The canonical closed JSON snapshot is version 1. It binds original Catalog scope,
generation/parent digest, at most four captures, 32 location records and 256 exact
operations. A capture retains body version 3, package identity and original
expectation bytes once. The existing `CECW07F2` expectation bundle contains the
length-prefixed portable plan and schema-3 intended/approval records with complete
EOF and an 8 MiB bound. Copy records support current enrolled plans through this
same codec; exchange opening/sealing still require their one-password plan.
Existing one-password expectation bytes and portable encryption are unchanged.

Each location retains private path/label, original/current operation IDs, capture
reference, optional exact ciphertext hash/length, latest attempt/cut and separate
last successful owning verification (original operation, local Unix milliseconds,
actual method/slot). Explicit advisory postponement and last successful selection
are independent. Snapshot plaintext is bounded to 64 MiB; refusal never evicts
records or truncates coverage. Time is historical local wall-clock DATA and does
not order revisions or supply an external freshness guarantee.

`saved-copy-records-v1-candidate` retains the original encrypted snapshot;
selection atomically replaces only local bookkeeping after final admission and
readback. Package destinations/candidates are immutable. Exact-operation restart
reconciles retained bytes without resealing or refreshing a receipt. Missing
initialized state, corrupt/unknown formats, changed originals, scope mismatches,
stale parents and wrong-purpose ciphertext refuse. Full copied-history rollback
is not independently detectable. No pruning, synchronization or portable receipt
format is introduced.

## W06–W10 S04 local backup policy and lineage

Local `backup-policy-v1` and `backup-policy-v1-candidate` use the existing
`CECREC01` envelope under the distinct `backup-policy-v1` purpose. The
HKDF-SHA256 key derives inside original master custody from its private root,
vault-ID salt and `CEC-S04-MASTER-BACKUP-POLICY-v1` domain. Path/directory,
original wallet scope and the 16 MiB plaintext bound remain authenticated.
The `backup_policy_initialized` custody fact distinguishes never-created from
initialized missing/corrupt state. Exact first-initialization continuation accepts
only its original empty record/custody transition; it cannot select an unrelated
candidate. Selected/candidate local policy bytes are not portable recovery DATA.

Canonical closed JSON version 1 binds scope, generation/parent, exact approval
and policy revisions, terms, frozen originals, verified receipt joins,
per-destination selections and operation identities. Bounds are four originals,
16 policy revisions, 64 operations, 128 KiB terms per revision, 1 MiB frozen
association per original and 16 MiB snapshot plaintext. Terms retain the exact
full-root scope, baseline copy/expectations, origins/uncovered coverage,
original `custody_generation`, destination directory identity and approved
Password slot/relation. Method/CURRENT changes across reopen require review and
fresh sensitive policy approval; no silent custody-method adoption is permitted.
First initialization adopts only its own authenticated CURRENT successor under
the existing owning capability guards. The
master-private salted credential verifier is not a general password or portable
opening secret. The record cannot itself unlock custody, resurrect a session
or authorize imported auto-enablement. Whole copied-history rollback has no
independent anchor.

Admission projects encoded bytes and remaining operations for pending
verification/selection and disable. The unchanged S03 copy-v1 store separately
reserves its saved/verification/failure tails without changing its codec, AAD,
counts or byte bounds. Exhaustion refuses rather than evicting history. With an
empty S03 store and one required base capture, at most three automatic new
captures fit; pending/manual records and other limits can lower that count.
Receipt selection and policy selection are distinct durable writes. A retained
original reconciles the exact bytes and original saved-opening time, never a new
capture, package, nonce/key use or approval. Disable serializes with the final
consumed-seal marker; subsequent bounded ciphertext finishing is distinct from
new admission or live result publication. Exact pending non-selection protected
bookkeeping reconciles through `reconcile_backup_policy_operation`, never by
accepting arbitrary incoming policy bytes; selection candidates require
`reconcile_backup_policy` and its actual original file checks.

`BackupPolicyEnrollment::native_consent()` exposes a non-serialized,
Debug-redacted native `BackupPolicyConsent` with full rows/contexts, imported
origins/full contexts, destination and finite limits from the exact approved cut.
It adds no renderer/portable codec. Safe views exclude those native paths/context
fingerprints. Their `newer_source_pending: Option<bool>` and
`source_refresh: ObservationState` retain unknown source freshness distinctly
from a known later change; unavailable is not empty/current source evidence.

No portable format changes: FullWallet remains `CECW05RB` v3, intended/approval
records schema 3, expectations `CECW07F2`, and the outer protector `CECW05RP`.
Copy-v1 remains purpose `saved-copy-records-v1` with its original 64 MiB AAD
bound. The bounded native policy supports imported factors and wallet-wide notes;
own-original factors require review. Financial adoption/complete-set refusals and
independent trust/opening/history requirements are unchanged. No pruning, calendar
retention, synchronization or cloud format is introduced. See the
[policy contract](wallet-keys/W06-W10-BACKEND.md#s04-authorized-automatic-revisions)
and [native caller](wallet-keys/GUI-HANDOFF.md#s04-bounded-backup-policy-caller).

## S10 companion opening record

S11 adds [native caller composition](wallet-keys/GUI-HANDOFF.md) without changing
these bytes, Cargo.lock, historical proof identities or saved recovery formats.

The Linux complete recovery set adds a distinct `CECS10CO` envelope, version 1.
Existing FullWallet, `CECPHW01`, `CECS09LC` and local `CECHW001` bytes retain
their meanings. The new file is at most 4096 bytes and contains only a canonical
74-byte age identity encrypted with XChaCha20-Poly1305; its body is exactly
90 bytes including the tag. No general archive paths or executable selections
are accepted.

The authenticated header is the eight-byte magic, big-endian u16 version,
eight 32-byte commitments (set, root, enrollment, scope wallet/root, package,
companion, companion recipient), package and companion lengths as big-endian
u64, big-endian u16 descriptor length and descriptor, 24-byte nonce and
big-endian u16 body length. Complete outer EOF is required. Independent expected
commitments must match before the factor is used; a header is not trusted input.

`CECSHW01` has profile `[3,1,1,1,1,1,1,1]`, followed by set ID, slot ID,
independent seed/HKDF salt, original credential user/RP/ID/ES256 public key in
the bounded hardware descriptor grammar. Its raw HMAC salt is SHA256 of
`CEC/S10/hardware/companion-opening/input/v1`, set ID, slot ID and seed.
HKDF-SHA256 uses its independent salt and
`CEC/S10/hardware/companion-opening/KEK/v1`, full descriptor and envelope context.
The context is SHA256 of `CEC/S10/companion-opening/context/v1` plus a zero byte
and the complete header. Package/local descriptors and keys cannot substitute.

Publication preserves the exact original ciphertext. A separately authenticated
saved readback with a distinct native operation follows initial-key retirement.
This is an opening format; Catalog and financial recovery authority remain
separate. See [the recovery contract](wallet-keys/CATALOG-CONTINUITY.md#s10-complete-linux-hardware-recovery-set).

## NAM funded operations and fee groups

The current body grammar is `NAM2`; obsolete `NAM1` bodies are refused without
conversion. Body-level proof requirements distinguish genuinely inputless
zero-fee Register/Rotate from their CEC-funded forms. A current DPoS candidate
frames its genuine claim proof and any liquid CEC funding proof, both bound
to its complete body intent. A standalone claim proof is not a NAM candidate.
There is one current proof/artifact identity; retained historical runs are not
converted to it.

A native conditional fee group retains the exact target candidate and Reserve
certificate, optional ordinary Publish evidence, and at most eight canonical
conditional additions in full contribution-ID order. Its outer identity is the
original target ID. The distinct conditional statement binds the NAM context,
target, contribution, exclusion evidence and target slot. Group framing does
not turn a bare contribution into an ordinary Publish receipt. See the
[fee contract](nam-fees.md) for live authority, atomicity and terminal guards.

## Checkpoint API

`POST /v0` keeps its small JSON request envelope and the `GetCheckpoint` and
`StreamCheckpoints` operations. Every recognized checkpoint operation returns
`application/vnd.cec.checkpoints.v1+octet-stream` with CECCHK1 framing, including
application errors. The operation selects the response; missing or misleading
`Accept` headers do not choose another representation. Request-schema rejection
precedes operation dispatch. Other current API operations keep their JSON
contracts and are never checkpoint fallback parsers.

The binary page is exactly `32 + sum(120 + block_bytes + commit_bytes)` bytes.
The page cap is 64 MiB; each block is at most 48 MiB and each commit at most
4 MiB. Native/profile limits and the actual Comet RPC base64 budget also apply.
There is no JSON reserve or outer base64-size projection. Records retain the
original native file bytes and require committed replay metadata for that exact
height: app state hash, NAM root/tree size and native block hash. These are
DATA; consumers still authenticate native signatures and common ledger replay.

Get returns the requested record with zero next/tip fields. Stream accepts
1–16 records per request, starts at a positive height, returns consecutive
records through the reported tip, and leaves `next_height` at the next unconsumed
height. Empty pages are valid only beyond the tip. A first candidate that cannot
fit refuses; a full partial page leaves its next candidate unconsumed. Actual
fetch or invalid-file errors still propagate. The final serializer remains
bounded independently of page construction.

Both wallet suffix and snapshot paths use the same raw typed page. Clients
accept only the current media type and strict framing, never retry another
parser, request representation or destination. Existing Busy-only retry,
private signed operation identities, route/guard binding, SOCKS, parent deadline,
cancellation and transport ownership checks remain. Current metrics count
checkpoint responses/body bytes and existing raw-file/publication work.

The isolated, independently admitted single-validator I5 profile additionally
accepts JSON `get_native_validators` with a positive `height` no later than its
durable committed native head plus one. `data` contains the complete native
JSON-RPC validator export; the carrier is bounded to 1 MiB and must contain the
complete one-entry set for that exact height and original Ed25519 key. Other
profiles and private history endpoints refuse this operation. Checkpoint framing
is unchanged. The maintained wallet downloader fills missing
`validators-(height+1).json` when a native header changes its next validator
hash, including matching checkpoints retained from interrupted downloads.
Existing conflicting or malformed cache data is retained and refused.
These exports are public DATA: the pinned native verifier still checks original
keys, bounded powers, signatures and the signed header hash, and CEC replay still
checks the authenticated committed staking powers. A download or cache filename
conveys no financial or history authority.

The retained-history service accepts only its current v3 manifest, whose explicit
file contract selects native Comet Result or RPC files and whose records bind
exact lengths/hashes plus mandatory committed replay metadata. That manifest
version is distinct from the paged ledger descriptor version below.
Its optional `native_validators` array pins complete validator-vector bytes by
height, exact length and SHA-256. A recorded native transition requires its exact
next-height vector; missing, duplicate or unbound vectors refuse. Serving these
bytes grants no authority: native replay still verifies membership, powers,
header hashes and signatures.


## Protected public replay sources

The current protected Joint replay record is version 6. The obsolete pre-NAM
recovery digest is absent; earlier record layouts refuse without conversion. Its `public_history`
hash selects `CEC-PUBLIC-REPLAY-SOURCES-v1`, a bounded binary manifest binding
the original network/config/profile/genesis, engine-genesis hash, selected height
and exact evidence-root descriptor. Its ordered source set contains block and
commit bytes for every height 1..H, plus validators-(h+1) at each native validator
transition. Native verification reads a frozen source snapshot before the record
is constructed. Immutable prefix objects are reused by hash.

`CEC-WALLET-JOINT-EXPORT-v3` carries four metadata objects, explicit typed public
source frames, and the existing encrypted private ancestry. Every source frame
must match its manifest type/height/length/hash and order. Missing, extra,
truncated, substituted or unsupported input refuses. Earlier record versions and export v2
have no conversion or fallback. The original software-kit container is unchanged:
it authenticates enrollment/factors/bootstrap trust, while its services supply
the current complete archive. Retained old kits and archives are not upgraded.

Metadata frames follow the current producer's canonical order: rooted private
selection, public replay record, public descriptor, then public-source manifest.
Each entry's identity and bound come from the selected head and validated replay
record through the shared Joint metadata contract. A valid public replay record
can exceed 1 MiB; the archive must use its existing record bound instead of a
blanket 1 MiB metadata limit. This does not raise the whole-archive, source,
profile, ciphertext or service quotas. Frame hashes, contexts, roots and full
private/native audits remain required.

Current source bounds are 48 MiB/block, 4 MiB/commit, 1 MiB/validator, 1 MiB
manifest, at most 3*4096 source references, and 64 MiB total source bytes. The
profile's existing lower native-height, archive, ciphertext, object-count and
provider quotas still apply; public source frames count toward export marks and
total archive bytes. Required objects remain reachable from every retained
protected record; this change adds no pruning or still-required-object cleanup.

Clean recovery retrieves these original objects through the protected archive
and materializes a fresh prefix directory. The unchanged native verifier and
CEC evaluator reconstruct evidence pages and must match the original protected
root; no duplicate derived-page archive is needed. A later equivalent signed
RPC presentation cannot replace byte-hashed originals. Hashes and provider DATA
do not replace signatures, historical powers, context/private audit, currentness,
anti-rewind or FENCE. An incomplete publication cannot select a protected head.

## Paged payment state

Each payment row uses only CECPAY03. Its 66-byte header contains the 8-byte
magic, little-endian height (8), checkpoint-local applied-payment index (4),
first real output position (8), transaction ID (32), active-input count (1),
active-output count (1) and candidate byte length (4). Complete current NAM
candidate bytes follow, bounded to 67,000; total row length is exactly
`66 + candidate_bytes`. Counts must match canonical candidate effects. An output
at ordered index `i` is appended at `first_position + i`; proof padding creates
no ledger note. Common verification checks candidate identity, genuine proof,
context and current eligibility independently of row decoding.

Only strict canonical `cec-paged-ledger-nam-v4` is accepted. It binds complete
authenticated NAM genesis, context, state/history, exact issued value and
conserved fee total/digest. Its eight index roots retain commitments, exact
membership, spends, applied operations, roots, rooted payments, fee holdings
and ordinary outcomes. `block_context` is explicit. Superseded recovery-seal,
control and swap indexes/readers are removed; stray fields refuse. Network
configuration and descriptor bindings must agree. PageStore object identity,
hashes, budgets and limits remain enforced. Current genesis is `NAMI2`; guarded NAM writer state is `CEC-STORE-NAM-5`.
The paged descriptor also requires exact protected-rights
bytes and their digest; common initialization/reopen authenticate them against
the selected genesis. Mandatory `registry`/`registry_digest` bind complete
current `NAM-LIVE1` supply/issuer/admission state, not a regenerated genesis
snapshot. Missing or corrupt live bytes refuse. Current control rows may have
zero inputs and outputs; mint has zero inputs and full burn may have no outputs,
with exact canonical kind/authorization/effects still required. See
[DPoS initialization](dpos-initialization.md).

Bootstrap, ordinary checkpoints and reconstruction use one writer. Protected
head/open/prospective/archive/restore paths validate the supported descriptor
before live selection or capability issuance. Hashing opaque bytes alone does
not establish support. Archive restore validates before creating a live
destination or resume sidecar. Bounded owner-only verifier scratch is isolated
validation state, not a selected wallet.

Earlier heights in the current format remain recoverable. Full reconstruction
preserves context/genesis/apphash/root/evidence, private scan/source/floor bindings. Only the existing root-generation comparison exception is
permitted; all other fields remain exact. Successful repair reopens the original
selected descriptor/head. Historical prospective finish still requires exact
prepared head, metadata, publication binding and archive equality.

## Current owner-private payment formats

The sole PNDR owner runtime uses `cec-pndr-owner-runtime-v3` with independently
selected current initialization trust and proof material. Its ordinary quote
binds an ordered bounded `legs` collection of full recipient root, `asset_hex`
and exact positive amount, all selected receiving policies/generations, sender
change policy and one separately offered CEC fee. Exact duplicate recipient/asset
legs refuse; one-leg payments use the same interface. Amount/fee JSON fields are
canonical decimal atomic strings, never floating point or numeric coercions.
Per-asset funding totals include the fee once in CEC. There is no cross-asset
scalar debit or predecessor singular-quote decoder. Signed
receiving bundle grammar 2 binds a canonical 32-byte NAM owner and separate
X-Wing delivery/recovery keys. Signed payment-request grammar 2 includes the
full asset ID.

Every ordinary output has one final fixed-length NAM payload inside a 2048-byte
`PNDRNAME` HPKE envelope. Payloads bind exact context, completed transaction,
ordered `u16` output index, opening and recipient/key-purpose/generation
associations. The opening reconstructs the authenticated commitment; input
nullifiers and envelope identities do not determine output identities. There
is no separate later reference. Import deduplicates the monetary note and
requires authenticated current history and eligibility before usable credit.
See [the owner API](../crates/cec-wallet/PNDR-OWNER-API.md).

The retained S09 NAM replacement profile uses `cec-pndr-original-nam-history-source-v1` around
the complete current history trust. It binds the ordinary NAM development
permit, original initialization/genesis/material, exact helper and worker roles,
S28 service capacity, original owner namespaces and the separate restored Bob
destination. A raw history endpoint or a path alone is insufficient. The
predecessor history-only kit reader and unused route-switch API are removed;
retained old kits require their matched historical software.

The current S12 healthy-original-pair profile instead selects
`cec-pndr-original-nam-s12-history-source-v1`, history profile `nam-s12-local-v1`,
descriptor `cec-network-nam-s12-local-v1` and permit
`cec-nam-s12-local-network-authorization-v1`. Its binding fixes the exact primary
or component root and `restored/bob`, original worker/history pins and I5 service
capacity. It shares current archive/FENCE/reopen machinery without inheriting
S28 replacement or DPoS claim permission. See [owner setup](../crates/cec-wallet/PNDR-OWNER-SETUP.md)
for original factors, guarded continuation and ordinary reopen. This is a profile
distinction, not an old-format converter; earlier kits remain with their original software.

NAM's original-rooted replacement uses `PNDRS30BOOT`/`PNDRS30DISC` version 2
with four exact scopes. Bob's sender and incoming scopes can migrate to the
survivor/replacement pair; Alice's receive and sender dependencies remain under
their original selection and writer. DPoS's version-1 five-scope contract stays
separate. Guarded import retains every current NAM opening, supply intent,
authority reservation, outbox/frame and signing marker and joins them to the
exact native replay. An imported archive grants no writer. An incomplete restore
retains its authentic FENCE and guard until the same destination finishes.

## Current native swap private formats

S04 retains typed records in the existing `cec-private-wallet-nam-v4` encrypted
store and audited recovery archive, under the same owner and financial history.
Approval/trade schemas `cec-swap-owner-approval-v1` and `cec-swap-owner-trade-v1`
retain canonical bilateral terms, independent expectations/role/signing identity,
selected native context, exact intent/opening and C/N. Exact branch/fee/output
plans use `cec-swap-owner-plan-v1` within ordinary retained send requests.
Protected-N reservations/locks, monotonic exposure, funding and participant
handoff associations extend that store; existing intents, workflow proof jobs,
ordinary locks, outboxes and frames remain authoritative by reference. Closure
audits require the original Swap `WorkflowOperation`, exact retained quote and
selected policies, reject orphan/missing dependencies and compare independently
selected native context; encrypted bytes alone do not establish approval or
recovery completeness.

`NAM-swap-intent1` remains 440 bytes. Private `NAM-swap-opening1` is the 17-byte
domain, exact canonical intent and original 32-byte rho (489 bytes). Checked
private decoding rejects wrong versions/lengths, trailing bytes, noncanonical
fields or mismatched expected intent/C/N. Reopen uses the original randomness.
The native public `Kind::Swap`/`NAM-swap-stmt2` candidate grammar and proof profile
are unchanged by private persistence. See the [native swap contract](swaps/nam-swap-contract.md).

Protected funding C uses typed `CEC-SWAP-PARTICIPANT` version 1 private DATA
inside the distinct fixed 2048-byte `PNDRS04E` encrypted/contact-authenticated
frame. The dedicated original worker pin has ABI `pndr-s04-escrow-stdio-v1`;
runtime `escrow_worker` is separate from `RequestRuntime`/mailbox input, with
`requests: null` in the S04 adapter. Signing uses protected owner-bootstrap/
current-writer authority rather than another raw authority file. It binds
original intent/rho/C/N, candidate, native output index and
participant association; it contains no sender spend seed, input witness, full
archive, recovery credential or unrevealed preimage. It is never an ordinary
`Payload` or memo. Native indexes enumerate nonzero outputs: funding C is 0,
fee change is 1 when principal change is absent, and resolution payout is 0.
Later authenticated receipt/position joins establish actual funding or ordinary
note eligibility. A zero-fee resolution may reserve N without ordinary inputs.

The S04 owner-only local route has descriptor `cec-network-swaps-s04-local-v1`,
permit `cec-swaps-s04-local-network-authorization-v1`, history profile
`swaps-s04-local-v1` and original-kit wrapper
`cec-pndr-original-swaps-s04-history-source-v1`. Its exact original roots, workers,
capacity, all eight worker-role pins and `restored/bob` destination are
independently bound. Its fixed-four observer has a
[dedicated lock](../artifacts/abci-observer-swaps-s04-lock.json); standard/S06
observer selections remain separate. Neither S03's
native-only descriptor nor a retained DPoS/NAM kit acquires S04 permission.
See [setup and restore](../crates/cec-wallet/PNDR-OWNER-SETUP.md#s04-original-kit-swap-recovery).
S04 journey acceptance is pending execution; VIEW swap disclosure remains a
separate future interface.

## Unsupported inputs and coordinated cutover

Old JSON checkpoint responses/clients, JSON/pre-NAM payment rows including
CECPAY02, pre-NAM paged descriptors, removed cutoff fields and unknown versions are unsupported. They fail
explicitly, without migration, reset, translation or old-reader fallback.
Native observer frames-v2, current inspection/prefix metadata, actual Comet
exports and public schedule-authoring inputs retain their own current formats.
Their JSON or version names do not imply checkpoint or payment compatibility.

Deploy a matched node, wallet, observer, archive verifier and tool set only under
a separately authorized coordinated experimental cutover using suitable
current-format state. Preserve old histories with their source-bound old
executables as evidence; swapping binaries does not upgrade them. Phase 4's
fixed-base qualification and later integration with accepted S28 are distinct.
See [Phase 4 evidence](efficiency-phase4.md) for executed scope and limitations.

## Isolated native DPoS profile

The selected I5 descriptor is `cec-network-dpos-i5-local-v1`; its exact additional
`staking` object binds height, protocol minimum, trust/evidence/unbonding windows
and local capacity identity. The ordinary NAM permit cannot authorize this
schema. The separate `cec-dpos-i5-local-network-authorization-v1` permit binds the
original guarded native genesis and loopback cohort. Monetary and claim state
remain in the common authenticated ledger/writer; owner recovery retains the
required private claim material. See the [native exit contract](dpos-native-exit.md).

The independent P3 descriptor is `cec-network-dpos-s05-p3-local-v1`, with the
same exact staking fields and a distinct `DposP3Local` identity. Its separate
`cec-dpos-s05-p3-local-network-authorization-v1` permit additionally requires
`local_profile_hex` and all four nodes' authenticated `pool_id_hex`,
`operator_public_key_hex` and integer `initial_power`, alongside the existing
context, key, endpoint and configuration pins. It permits fixed-member empty
reward blocks; client financial admission and signing remain closed. Complete
native powers map by key, while validator hashes use the pinned engine's native
representation. See the [native authority contract](dpos-native-authority.md).

S05-P2 introduced `CECSTK` v3 with commission, owned residuals,
materialization provenance and replay arithmetic. `DPCM` adds BondedReserve class8;
`DPCS` adds AdoptCommission action10 using the existing 0-input/1-output proof
shape. Compiled claim profiles change; old stores/proofs have no conversion or
fallback. The separate `cec-network-dpos-s05-p2-core-v1` descriptor binds the
core-only commission rules identity and cannot obtain an I5 permit. See the
[fixed commission contract](dpos-commission.md).

Current DPoS uses the explicit paged schema `cec-paged-ledger-dpos-p2-v2` and guarded
store schema `CEC-STORE-DPOS-P2-2`. Journal stage tag 15 retains the complete
authenticated native input and the original canonical validator update vector; proposal previews
cannot produce an activatable record. Ordinary NAM stage formats remain unchanged.
Claim statements bind the outer native root as well as the full NAM context.
Current canonical claim metadata is `DPCM` v5 (including pending entry and
unbonded residual classes), statements are `DPCS` v7 (including funded entry,
realization and refund), and private claim/evidence envelopes remain `DPCC`/`DPCE`
v1. The source-bound proof profile changes with these fields. Canonical staking
state v10 retains immutable entry/target/move results, unbonded stock and dated
payout provenance, distinguishing share conversion from fixed owned assets. Old formats refuse with no conversion, fallback or retained-run
restart. Count/byte caps remain unchanged; see the [target contract](dpos-delegation-exit.md#finalized-request-withdraw-above-target-s06-p6--s06-t01).

S06 fast development uses descriptor `cec-network-dpos-s06-local-v3`, permit
`cec-dpos-s06-local-network-authorization-v3`, history profile
`dpos-s06-local-v3` and wrapper `cec-pndr-original-dpos-s06-history-source-v3`.
The selected identity binds five-block epochs, 12,000ms target cadence and the
bounded financial envelope. S06v1/v2 formats and retained roots refuse without
conversion, fallback or state reset. The current claim and guarded store encodings
above remain unchanged; capacity derives from the authenticated selected profile.

Guarded journal v1 tag25 (`LearnReservation`) retains the canonical payment and
authenticated Reserve certificate as bounded byte strings. FinancialInstall learns
these certificates durably before ACK. Historical certificate knowledge grants no
fresh signing eligibility and cannot reconstruct missing private signing history.

Original I5 recovery kits protect HistoryTrust v2 with independent genesis,
proof, policy and descriptor pins and the canonical original permit. Missing
current trust refuses restoration before writer takeover or credit. Retained
v1 trust remains inspectable as historical evidence only.


S05-P2 replaces scalar pool/authority fields with canonical stable-pool maps and
complete authority vectors. Global source records retain S,F, finalized block,
effective snapshot and local allocation/conversion records. The v3 codec replays
all accounts and reconstructs H+2 authority; old scalar stores/profiles refuse.
See [the maintained reward contract](dpos-commission.md) for current bounds and
core-only admission. Historical reports and retained native stores remain intact.

## S11 current-only removal

The pre-NAM Ironwood payment builder/verifier, profile/KAT artifacts, old
recovery-seal/Resolve protocol and pre-NAM native swap runtime are removed with
their last callers. Ordinary API requests for those retired operations are unsupported.
Current original-kit key derivation, contacts, ND1 delivery, NAM uncertainty,
conditional exclusion, protected replay, signing history and provider FENCE
remain distinct enforced mechanisms. Standalone external-chain adapters retain
their own contracts and do not provide current native Swap approval or
external funding evidence. Current native settlement uses the separate NAM
contract above.

Current private wallet state uses `cec-private-wallet-nam-v4`; H01 carries
`CEC-HANDOVER-SAFETY-v3`, and fixed-four DPoS writers use
`CEC-STORE-DPOS-P4-2`. Older initialization version3 refuses before restoration;
current initialization is version4. Removing obsolete fields/indexes changes
state/source identities. Dependency pruning also changes the lock-bound NAM
and claim artifact identities. Retained S09/S10 binaries, histories, kits and
proofs remain at their original identities and are not current-format fixtures.

## Funded staking format boundary

Current staking metadata/statement/state encodings are DPCM v5, DPCS v7 and
CECSTK v10. The matched NAM monetary relation includes an explicit native staking
principal debit separate from fees. Deposit's claim and monetary proofs bind one
completed intent and the same private owner (a fresh blinded binding for
delegation). Funding remains the ordinary native note path. Unsupported earlier
claim/state bytes refuse without conversion or reset; retained runs keep their
original source-bound roles. See the [staking contract](dpos-delegation-exit.md).

The separate DEVELOPMENT-only `cec-network-dpos-s07-core-v1` descriptor selects
CECSTK v14 / CECMON05: S07-H01 authenticated terminal commit-and-halt tag,
terminal supported-evidence verdicts, immutable event
references with distinct attribution heights and permanent identity/key exclusion,
composed H+2 schedules, and the canonical net-ownership, assessment,
collection/shortfall and locked-treasury partition. Branch-local nonasset lag
weights preserve entitled origins through a zero-net removal lag. The fresh H01
profile refuses older S07 state rather than converting retained stores. Other profiles retain v10. `CECNI` v1 and the existing
Stage journal remain untrusted input data; S07 preparation and reopen invoke the
dedicated pinned verifier against the exact retained public history before
reconstructing current state. Public claim metadata remains bound by its genuine
owner proof; the common reducer owns current monetary legality. Ordinary financial/public
admission remains disabled; the explicit test-only S07 application admits only
empty transaction blocks for the bounded evidence/removal qualification. See the
[S07 evidence and monetary boundary](dpos-native-exit.md#s07-authenticated-evidence-at-development-scope).

## W04/W05 S08 device writer handoff

The local S08 coordinator uses op 47 for dispatch and op 48 for exact
reconciliation of a retained same-pair FENCE. A canonical signed device request
commits the pair, operation ID, destination and staged-state digest, predecessor
statement, effective writer epoch and head, successor session and both grants.
The existing provider FENCE request field commits this request. The provider
statement and five-record certificate retain their existing format.

Provider retained-stage audits authenticate each `device-fence-<operation>`
directory against its signed request, predecessor, complete certificate, saved
successor grants and physical catalog records. The current installed epoch
selects one exact successor. Every operation remains part of the existing
funding, quota, receipt and protection checks during later payments.

Each wallet protects its relationship, operation intent and decision under
local custody. The destination's guarded restore retains its exact admitted
epoch and archive opening under its own protection. The original financial
archive ciphertext, account identity, Catalog origins and original provider
history remain bound to the selected account. S07 exchange outputs remain
inactive.

Operational destinations are selected from the authenticated predecessor
generation and exact operation ID. The retained first import and first return
keep their base bindings. Later generations use a canonical operation-specific
sibling directory. Each directory retains its own protected state, writer epoch
and completion receipt. The native runtime client selects that admitted record
root automatically.

## S05A inactive v3 restore staging

Producer/consumer: the Linux candidate normal-library
[`native_restore_staging`](../crates/cec-wallet/src/native_restore_staging.rs) facade
and the purpose-separated
[`protected_master_recovery::inactive`](../crates/cec-wallet/src/protected_master_recovery/inactive.rs)
owner. FullWallet v3/schema-3/CECW07F2 and historical financial adoption formats
are unchanged. There is no fallback conversion or historical reinterpretation.
Unsupported local schemas/purposes refuse.

The strict intent remains schema 1 with purpose `inactive-fullwallet-v3`. S08
changes the nested protected Vault payload to schema 2:

- `restore-v3-intent`: strict native-only JSON, at most 16 KiB. Binds original
  restore operation, package ID, expected ciphertext digest/length, destination
  vault ID/path digest/device/inode, password slot, original canonical body digest
  and independent intended-record digest. These private associations are not UI
  identifiers or public fingerprints. The authenticated Vault payload commits
  its exact bytes; a loose intent file grants no capability.
- `restore-v3-captured`: one CECREC01 `RecoveryArtifact` encrypted record holding
  the exact canonical v3 body and its independent schema-3 intended record.
  Key selection binds destination path, vault ID, original lineage and intent
  digest; no plaintext body is written. Its plaintext cap is
  `5 * MAX_PLAINTEXT + 8 MiB` (323 MiB), accommodating bounded JSON byte encoding
  of the existing at-most-63-MiB body, not a larger portable package. Native
  FullWallet validation retains its own factor/roster/personal bounds.
- `vault-v1`: existing recovered Vault/CURRENT protection. Its strict schema-2
  small payload contains original root/Catalog key/lineage, captured-record key,
  exact intent digest, pause, persistent possible-exposure declaration, required
  `personal_records_initialized` fact and local acquisition state (`0` not
  attempted, `1` authenticated, `2` unavailable, `3` coarse refusal). Old schema-1
  payloads refuse; no default, fallback, migration or reset is supplied.
  Policy/acquisition mutations reuse Vault generation, original mutation ID,
  durable candidate and atomic selection.

Ordering is private destination/marker → exact intent → original encrypted
captured record → recovered Vault ciphertext candidate/readback/selection.
There is no cross-file atomic transaction. Failure before durable Vault ciphertext
leaves a guarded prefix; missing key history cannot be regenerated. Initial
resume requires the same source identity, independent expectations, original
operation and destination protection, authenticates the exact captured record
and admits only the original generation-1 candidate (or its selected reply-lost
result). Wrong operation/credentials, foreign candidate, moved/replaced destination,
missing/corrupt selected data and conflicting initialization refuse without reset.

Later local mutations require exact original mutation/base generation, pause,
exposure and acquisition result when reconciling a candidate. Exposure cannot be
cleared. Stale competing mutation parents refuse via Vault selection. Fresh
reopen needs destination protection and installed owning validators, not the
source package or its opening credential; it revalidates the original Catalog
key/root association, receipts, full imported contexts/material and personal
history from destination encryption. The native-only expectation transport has
separate purpose `cec-inactive-v3-restore-expectations`, version 1, 8 MiB cap;
decoding transports trusted input but does not establish independent provenance.

Pure progress reads use only authenticated memory and lifecycle checks. Captured
Catalog and personal displays are explicit private projections. Acquisition is
bounded caller work, suppressed by job pause, with previous authenticated facts
retained. Only definite local unavailability is retry eligible; coarse errors are
not reclassified as a precise authentication or corruption diagnosis.

The captured body and its personal-history projection remain immutable.
`StagedRestore::open_personal_sync` separately authenticates destination protection
and exact `StagedPersonalSyncConsent` for the six-family metadata purpose. Its
mutable store uses the same PersonalStore engine with a destination-local key
under `CEC-S08-STAGED-PERSONAL-LOCAL-v1` (terminating NUL), derived from the retained
record key with destination vault ID as salt. Initialization selects its required
Vault fact; missing initialized records subsequently refuse rather than reset.
Captured account receipts validate references without constructing a live Catalog.
Pure progress includes captured conflict count; mutable sync state is acquired
through the separate endpoint. This grants no current Catalog, financial Restore/FENCE,
owner start, enabled backup policy or continuation authority. Missing pending
inventory remains unestablished. Whole-root exposure remains independent. Complete
rollback of all local custody/history lacks an independent anchor. S05B retains
financial restoration/startup acceptance; S06 retains continuation review.

## S05B local v3 promotion

Producer/consumer: explicit staged Catalog opening and
[`protected_master_recovery`](../crates/cec-wallet/src/protected_master_recovery.rs).
This local version-2 protected master payload is selected only through an
authenticated S05A parent. Portable FullWallet v3, schema-3 and CECW07F2 are unchanged.
Legacy version-1 adoption retains its personal-metadata refusal.

The fixed `recovered-master` child carries the original root, Catalog key,
complete canonical body digest, captured Catalog and owning continuity. Its
promotion association binds parent directory/vault, original restore operation,
exact intent/source/ciphertext, body/trust and personal commitment. Parent CURRENT
is freshly authenticated on cold opening; live composition retains its owning
configuration pin. Parent pause and pending mutations invalidate child authority.

Ordering is original parent → child original Vault candidate/CURRENT → unchanged
encrypted `captured-master` → encrypted `promoted-personal-v1` → existing Catalog
recovery draft/journal and atomic remote predecessor selection. A partial prefix
remains guarded. Original initial candidate resume reuses its request, writer,
record/wrapping keys and root. Once selected and advanced, normal cold open uses
current destination protection and services. No cross-file atomic transaction is
claimed, and the staged v3 parent is preserved.

Optional bounded progress in the same child payload retains its mutation/base,
last authenticated and last attempted Catalog cuts, typed shared gap, later-row
counts and at most the existing included-account bound of protected per-account
deltas. A selected owner association is joined through its owning protected
pending/selection records and committed original FENCE before reporting historical
selection. These observations confer no Start permission. Same-cut forks/rewinds
and conflicting mutations refuse; interrupted progress selection resumes only its
original candidate with every non-progress field unchanged.

The owning financial formats remain unchanged. Start checkpoints are opaque,
process-local and single opening; they bind actual current history, context,
encrypted obligation/reservation/runtime census and policy generation. They are
never serialized as live authority. Unreviewed obligations remain for S06, and
unanchored complete custody/history rollback remains a limitation.

## W06–W10 S06 local reviewed attempts

The encrypted owning wallet index retains
`p/recovered-operation-review/<native-command32><evidence-cut32>` with closed fields `command`
(original client command16), `native` (owning command32), `request_sha256` and
`evidence` (reviewed cut32). The key and every original association are validated
against the authenticated workflow. The owner commits this small admission
record for each exact approved cut before queueing the existing Continue workflow. It records consent and
dispatch continuity only: financial terms, inputs, proofs, candidate, locks and
completion remain in their existing owning records. It is never a live grant.

Recovered Start mode and review capabilities remain nonportable, native session
authority. Reopening retains the admission history and original client records
but requires fresh consent before any new effect admission. Missing, contradictory,
unknown or incomplete rows refuse; no migration, reset or approval reconstruction
exists. FullWallet v3, schema-3 and CECW07F2 remain unchanged, including their
whole-custody rollback limitation. See the
[S06 caller contract](wallet-keys/GUI-HANDOFF.md#s06-recovered-original-review-caller).

## W06–W10 S10 local onboarding records

Onboarding adds local purpose/version-1 intent and reference records; it adds no
portable wallet format. Personal metadata v2, FullWallet v3, approval schema3,
`CECW07F2`, inactive payload2 and the separate receiver endpoint adjunct retain
their existing meanings and versions.

A bounded private locator records the selected Create/Restore/Add purpose,
unpredictable setup identity, original destination/protection and operation
association before dependent effects. Before custody this is nonsecret intent,
not authenticated wallet authority. It contains no root, password or live grant.
Create never precreates the ProtectedSetup destination to hold the locator.
An attempted Create reopens the original custody; absence, corruption or ambiguity
cannot fall back to another root. A custody anchor binds the intent once custody
exists; initialized missing records refuse rather than silently recreate state.
The ordinary desktop password Create uses the intent's existing context field
to pin the installed network, configuration, profile and genesis before root
creation, plus an optional installation digest authenticated by the native
installer. Its setup ID deterministically names separate native CreateWallet
and backend IDs. Earlier Create intents retain their encoding and acquire the
context at initialization.
The optional local anchor in inactive custody retains schema2 and changes no
portable FullWallet bytes. Its interrupted update reconciles only that exact
setup intent and original staging operation.

Protected setup revisions reuse the `CECREC01` authenticated envelope under the
separate `native-setup-v1` purpose. Bounded canonical records retain original
references, full context, pending uncertainty, pause and advisory decisions.
At most 64 revisions of 16 KiB each are retained; no revision is pruned.
Candidates and selected digest markers preserve exact local reconciliation;
there is no atomic transaction with Catalog, protection, exchange or staging
stores and no independent whole-history rollback anchor. Owning receipts and
validators remain authoritative for completion; the setup record stores no
caller-supplied completion boolean. S03 remains the saved/verified portable-copy
owner. A staged advisory cannot manufacture a Saved or Verified result.
The paired exchange owner additionally retains one encrypted setup-bound receive
identity and its immutable intent marker outside the Known Access evidence-name
namespace. Retries recover that exact pairing within its original expiry; a
missing initialized private record refuses instead of generating another peer.

The local format is private and path/custody bound. Copying these files is not a
portable Restore, independent receiver endpoint evidence, current writer or
financial authorization. Refer to the [native caller contract](wallet-keys/GUI-HANDOFF.md#w06w10-s10-setup-composition)
and [S10 coordinator](../crates/cec-wallet/src/native_setup.rs) for the selected
adapters and lifecycle ownership.
