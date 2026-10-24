# Current checkpoint and paged payment formats

This experimental implementation supports the formats below. Replacements remove
obsolete implementations and migrate current callers together. Backward
compatibility requires an explicit later user request; it is not supplied by a
fallback, feature flag, alternate executable or silent state conversion.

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
height: app state hash, Orchard root/tree size and native block hash. These are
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

The retained-history service accepts only its current v3 manifest, whose explicit
file contract selects native Comet Result or RPC files and whose records bind
exact lengths/hashes plus mandatory committed replay metadata. That manifest
version is distinct from the paged ledger descriptor version below.

## Paged payment state

Each payment row uses only CECPAY02: an 8-byte magic followed by little-endian
height (8), checkpoint-local applied-payment index (4), first output position
(8), transaction ID (32), and the complete profile-sized payment bytes. Thus
row length is exactly `60 + payment_bytes`, bounded by 1 MiB. Height and first
position retain the canonical integer domain; the index remains u32. The index
key is big-endian u64. Proof/ciphertext bytes are complete, and ordinary shared
verification still checks transaction ID, height, positions, applied-map
commitments and genuine monetary validity. A Resolve entry can emit multiple
payment rows; its native transaction index is not the row enumeration.

Only the strict canonical `cec-paged-ledger-v4` descriptor is accepted. It has
the current common context/genesis, state/history/supply/accounting, tree/index
and recovery fields, without a payment cutoff. Swap configuration requires all
four swap fields (`swap_root`, `swap_digest`, `block_context`,
`swap_release_count`); partial or stray fields refuse. Network configuration and
descriptor bindings must agree. The PageStore outer encoding, namespace and
identity, object hashes, budgets and limits are unchanged.

Bootstrap, ordinary checkpoints and reconstruction use one writer. Protected
head/open/prospective/archive/restore paths validate the supported descriptor
before live selection or capability issuance. Hashing opaque bytes alone does
not establish support. Archive restore validates before creating a live
destination or resume sidecar. Bounded owner-only verifier scratch is isolated
validation state, not a selected wallet.

Earlier heights in the current format remain recoverable. Full reconstruction
preserves context/genesis/apphash/root/evidence, private scan/source/floor and
swap bindings. Only the existing root-generation comparison exception is
permitted; all other fields remain exact. Successful repair reopens the original
selected descriptor/head. Historical prospective finish still requires exact
prepared head, metadata, publication binding and archive equality.

## Unsupported inputs and coordinated cutover

Old JSON checkpoint responses/clients, JSON payment rows, paged descriptor
v1/v2/v3, removed cutoff fields and unknown versions are unsupported. They fail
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
