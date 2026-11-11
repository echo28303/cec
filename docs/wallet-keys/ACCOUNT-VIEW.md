# W03 S04 portable reusable account-view package

This is the Linux headless candidate boundary for exporting one authenticated
original S03 account arrangement. It implements owner selection → preview →
recipient/content approval → protected saved bytes → independent strict import
→ reuse or explicit replacement. The separate [S05 observer](OBSERVATION.md) adds
authenticated provider reads, receipt/history composition and an encrypted cache.
The existing [fixed CEC-VIEW grants](../disclosure/CONTRACT.md) remain unchanged.

## Owner API and offline source trust

[`cec-wallet::account_view`](../../crates/cec-wallet/src/account_view.rs) is gated
by `wallet-accounts-candidate` on Linux. `preview` and `export` accept a live
`Catalog`, authenticated `AllocatedAccount`, `AccountBinding`, original
`CreateWallet` and `SetupEnvironment`, original `ServiceSettings` and history
trust, independent native age X25519 recipient, and `PinnedHelpers`. Export also
takes the approved `Preview` and a new private output path.

Use the original S02 Allocate receipt and independently selected path through
`AllocatedAccount::authenticate`. The adapter rechecks live allocation/backend,
exact native context, original setup-command digest and selected financial leaf.
The caller holds the catalog lease; the adapter takes the existing setup lock
without creating a missing lock. It uses retained `ReadyToReceive` under
transport Off. It never calls financial query/open, catalog reconciliation,
provider connection or recovery/decryption helpers. Existing catalog open/fsync
barriers are permitted; logical retained content does not change.

Projection checks the original 160-byte identity locally, the exact original
protection-context, independently retained contact public halves, signed
`PNDRS08B` v2 original bundles, role-specific cipher locators and enrollment
references. Archival validation requires original bundle and delivery generation
1 and valid signatures/policy; it does not claim that the old send-validity window
is current. Actual ND1 seed reconstruction must produce the authenticated X-Wing
public key. The raw seeds are only setup-secrets bytes 32..64 and 64..96. Financial
bytes 0..32 and contact signer/container bytes never leave owner coordination.

The pure scope helper parses original `PNDRS17RK` records and compares their exact
endpoints, native/provider context and original receive/change references under
`enrollment` / `own-receive-enrollment`. It returns only four portable records.
The existing path-bound owner reader reuses this parser and retains its own
exact-root guards. No endpoint from either an export or import is opened.

These checks authenticate the original retained arrangement. They do not defeat
wholesale rollback of owner state or prove a current provider arrangement. The
owner is trusted with its financial input during selection; the consumer never
receives that input or an owner directory.

## Allowlist, preview and independent approval

The package contains the public NAM owner and exact native network,
configuration, profile and genesis; two original delivery seeds, public contact
roots and signed bundles; and original object READ plus catalog DISCOVER for two
failure domains per role. It includes required provider namespace/catalog and
public enrollment fields. It excludes journal authority of every kind, including
journal READ, all writer/FENCE/ESCAPE/maintenance/issuer credentials, roots/leaves,
NAM secrets, contact signers, recovery material, keyrings, general configuration,
wallet IDs, RootRef, account index/allocation/derivation paths and setup paths.
Public recovery key identifiers needed by ND1 are public context, not recovery
credentials. The original shared recovery key remains distinct from delivery keys.

`Preview` contains public account/context, role/generation/contact inventory,
the exact scope identities and signed limits, content digest, recipient commitment,
disclosed field classes and explicit limitations. Object scope includes its grant,
right 2, capacity version, maximum object bytes, total bytes and object count.
Catalog scope includes its grant, right 1, generation, maximum page and event
count. These credentials have no invented expiry or date-range restriction.
Preview contains no seed or bearer credential bytes, but its public identities
remain privacy-sensitive.

Export reprojects and revalidates under catalog → setup leases. It compares the
complete preview, canonical content digest and recipient commitment before
encryption. Changed selection/material/recipient requires a new preview. Lower
level portable `preview(Content, Recipient)` only describes explicit unvalidated
data; the wallet owner API is the authenticated source boundary, and `protect`
and import always run native validation.

The importer requires **independently supplied** public owner, native context and
approved complete-content digest. An attacker can encrypt to a public age
recipient; encryption authenticates neither a sender nor the adjacent NAM owner.
Provider signatures authenticate their native scopes, not the financial owner.
The independently conveyed digest binds the exact owner-approved association,
including role and arrangement commitments. A digest learned from the same
untrusted package is not trust. This is not a new owner-signature protocol or
proof of the approver's financial-secret knowledge.

## Exact portable format

[`account_view_wire`](../../crates/cec-disclosure/src/account_view_wire.rs) is the
single canonical codec, source-included by both native helpers. All new integers
are unsigned **big endian**. Nested native signed formats retain their own bytes.
There are no extensions, optional fields or alternative orderings.

| Plaintext field | Encoding |
| --- | --- |
| Purpose framing | ASCII `CECAVI01` (8 bytes), version u16=1, purpose u16=1 |
| Account/context | owner32, network32, configuration32, profile32, genesis32 |
| Delivery count | u16=2 |
| Each delivery | role u8 (1 receive, then 2 change), generation u64=1, seed32, contact-root32, bundle length u16=2908, exact signed bundle bytes |
| Read scope count | u16=4 |
| Each scope | role u8, domain u8, then nine 32-byte fields: network, service, provider public key, failure domain, namespace, account, policy, catalog, provider configuration digest |
| Scope limits/credentials | max-events u64, generation u64, DISCOVER length u16=243 and bytes, object READ length u16=226 and bytes |

Scope order is exactly `(1,0), (1,1), (2,0), (2,1)`. Native helpers require original
scope generation 1, valid signed rights/limits, distinct role namespaces,
independent pair service/key/failure-domain values, consistent provider mapping
across roles and matching signed bundle directory/policy references. Provider
configuration digest is distinct from the native chain configuration. Bundle
arrangement is an original owner-validated commitment, bound independently by
the content digest; no root-linked Pair/original container is exported.

The complete plaintext is 9,258 bytes for this initial arrangement, bounded by
32,768 bytes. Count, nested lengths, exact EOF and re-encoding equality are
mandatory. Unknown versions/purposes, generation arrangements, duplicate/reordered
records, mixed contexts, overbroad rights and malformed signed data refuse.
Future rotation/provider arrangements require a supported source adapter and
explicit export; this codec does not implement general key rotation.

Content identity is SHA-256 of
`CEC-W03-ACCOUNT-VIEW-CONTENT-v1\0` || plaintext-length u64 || complete plaintext.
Recipient commitment is SHA-256 of
`CEC-W03-ACCOUNT-VIEW-RECIPIENT-v1\0` || canonical native age recipient string.
The recipient's independent private identity is never included in the package.

Protected bytes are ASCII `CECAVE01` followed by binary age 0.12.1 encryption to
one caller-selected native X25519 recipient, maximum total 65,536 bytes. Only the
minimal outer tag is public. Import bounds input before decryption, consumes age
to authenticated EOF with a MAX+1 plaintext cap, then checks canonical inner
framing and every expectation/native relationship. `CECVAG01` fixed grants and
`CECVSB01` snapshots are different purposes and cannot cross-import. Fixed exports
continue generating a fresh independent audit identity each time.

Ciphertext publication requires a canonical existing owned mode0700 parent and
exclusive no-follow mode0600 creation relative to its held descriptor. File and
parent sync, exact ciphertext readback and inode/parent checks precede success.
An error cleans up only the still-identical newly created inode. Existing outputs
are never overwritten. No plaintext temporary or identity sidecar is created.

## Native helper and immutable import APIs

[`cec-disclosure::account_view`](../../crates/cec-disclosure/src/account_view.rs)
has no wallet dependency. `PinnedHelpers::pin` takes independently selected paths
and SHA-256 values for `account-view-crypto` and `account-view-scopes`. It holds
owned immutable executable descriptors. Native dependency workspaces retain
their separate exact zeroize/libc pins; the wallet graph is not unified with them.
The main disclosure crate adds only its already used SHA-256 dependency.

The shared bounded transport uses private pipes, cleared environment, fixed
role arguments, a finite 30-second exchange deadline, bounded input/output,
complete stdout/stderr EOF, empty diagnostics and normal reaped child exit.
Helpers validate exact canonical bytes and return a purpose tag plus their
complete-content digest. Decryption and syntactic parsing remain unvalidated
until both helper receipts match. A supplied boolean or imported executable path
cannot construct a validated handle. Helpers never instantiate a provider Store,
connect services or open a financial/recovery database. This separation is not
OS sandboxing against malicious trusted binaries.

`import(ciphertext, identity, ImportExpectations, helpers)` returns
`ValidatedAccountView` only after full success. It has no public constructor,
Debug/Clone/Serialize, mutable content access or raw seed getter. Immutable
`read_scopes`, delivery/scope inventories and account/context/content identity are
available. `open_delivery(helpers, role, frame)` invokes the pinned native ND1
operation with exact request binding and checks the decoded payload association.
Returned zeroizing plaintext is private note DATA, not inclusion or spendability.
`verify_delivery_utility` is the explicit finite cryptographic evidence operation.

`replace(current, expected_prior_digest, ciphertext, identity,
approved_new_digest, helpers)` borrows the old handle and returns a fully validated
replacement for the same owner/context. Any failure leaves the old handle intact.
Identical content can be imported or re-encrypted repeatedly; randomized
ciphertext equality is not content identity. There is no automatic authority
union, persistent revision registry, highest-version selection or freshness claim.

Owned seed/plaintext buffers zeroize on drop. Library temporaries, caller copies,
decrypted returned data and process memory are outside an erasure guarantee.
Credentials and identity metadata must remain out of Git, routine logs and public
exports. Error classes contain no private input values.

## Scope limits and observer integration

ND1 reconstructs the raw X-Wing keypair from a seed. Context authenticates each
frame, not a separately derived private key for each role/account/network. Wrong
context on an existing frame fails, while a separate valid frame sealed to the
same key under another known context opens. Export therefore conveys key-wide
decryption. Future reuse of the same key remains visible to previous holders who
obtain matching data; new independent keys require explicit export. Replacement
or deletion cannot revoke copied credentials or erase already copied plaintext.

The original signed READ/DISCOVER grants are reusable. Offline signature/operation
checks prove neither current exact-byte registration, funding, retention nor
availability. No current epoch is invented, no window is extended and no original
capability is reissued. Crypto fixtures are not new payments. Knowledge-boundary
refusal of a delivery seed as the NAM financial secret is not a spend-proof test.

The [S05 observer](OBSERVATION.md) independently selects transport/provider pins
and authenticates ordinary payment inclusion/history. Spent knowledge remains UNKNOWN without sufficient
owner-produced nullifier knowledge and authenticated later history. S04 proves
no later-payment observation, full history, genesis/issuance/staking/reward/swap
completeness, available balance, physical provider independence or production
readiness. Do not use the owner's financial importer as a viewer.

Before any separately authorized provider workload, carry commits
`d711a1b9e1d1b8c731365e5902099ddc2745ecdd` and
`9c89aef34c1eeb4cd7424935f3481f694a6da9d6`, or a verified equivalent/successor,
and verify the actual selected provider executable. These optimize locked-request
audit/read reuse without removing fresh audits or durability/authorization checks.
S04 pure parsers/ND1 do not execute that provider path. Original S03 binaries,
manifests, private state, evidence and live-run limits remain retained.

## W04/W05 S06 imported viewing

The existing protected account-view export and `CECAVI01` / `CECAVE01` formats
are unchanged. `ProtectedSetup::import_viewing_saved` opens the actual saved
file against independently supplied owner, native context and content digest.
Destination custody retains a distinct inactive viewing origin and the exact
original delivery/READ/DISCOVER authority. A composed FullWallet backup can
preserve it, without introducing a financial leaf or contact signing. Scope,
key-wide decryption and completeness limits above still apply. A viewing row
cannot become spending by union, relabeling or another import. See
[selected sharing](SELECTED-ACCOUNT-SHARING.md).
