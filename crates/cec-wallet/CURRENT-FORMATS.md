# Current wallet formats

Current checkpoint operations use only CECCHK1 binary responses with original
native files and mandatory committed replay metadata. Current payment rows use
only CECPAY03; paged stores use only strict `cec-paged-ledger-nam-v4`, without a
cutoff or layout policy. JSON checkpoint clients, JSON payment rows and paged
pre-NAM descriptors are unsupported and never converted or reset. See the
[current API/storage contract](../../docs/current-data-formats.md) for exact
bounds, ingress checks and current-format reconstruction requirements.
Current genesis uses `NAMI2`; guarded writer state uses `CEC-STORE-NAM-5`.
Paged heads include authenticated protected-rights bytes/digest and mandatory
current `NAM-LIVE1` registry bytes/digest. Earlier NAM paged/store generations
refuse without conversion or reset. Purpose-specific issuer/admission secrets
and exact pending supply commands remain in the encrypted private index; public
replay does not reconstruct signing permission. Durable workflow intent is
explicitly Payment or Supply; send requests retain the exact supply approval
without a predecessor default. Protection identities bind each real output
index, scope and frame digest, including legitimate sender-only/zero-output
operations. The prospectively selected local capacity identity and all signed
grants must match the current compiled worker/provider set. See the
[DPoS initialization contract](../../docs/dpos-initialization.md).

The current staking path uses matched DPCM v7, DPCS v9 and CECSTK v17 for S07
(v18 for other current CORE profiles). PR01-H S07 stores immutable H economics
separately from authenticated E observation; success before E remains locked,
with no timestamp or released completion reservation. Old formats have no reader
or migration path. Its retained owner plan binds exact native principal, offered fee,
funding inputs/change and private successors; unsupported earlier bytes refuse.
The distinct S06 actor command and original-kit history wrapper require the
exact selected S06 roots, role pins, authenticated public history and current
provider writer. Neither the build feature nor kit decoding grants financial
release. See the [entry/exit contract](../../docs/dpos-delegation-exit.md).


Current S28-capacity provider observations use a checked big-endian u16 suffix
count and the enrolled capacity's existing 2 MiB transport bound, including
nested coordinator replies. The maximum is three signed records per admitted
publication (1,056 records for the current 352-publication capacity). The
snapshot and individual record signatures keep their existing exact bytes.
Capacity comes from the authenticated original pair, never snapshot magic or
wire negotiation; the displaced S28 u8 envelope is unsupported. This changes
only unsigned in-flight framing, without converting retained provider stores,
private wallet history, grants or signed publication records. Refresh both the
provider/coordinator and wallet observation caller together.

Current financial workflow archives also retain an explicit consumed
owner-authorized recovery disposition when that separate decision applies.
The existing workflow auditor validates its exact preparation/evidence binding
both locally and at the offline archive/import boundary. Use a matched current
auditor for such an archive; older software cannot establish this new record's
invariants. There is no conversion, dispatch deletion or restored signing permit
from that retained record. Preserve original compatible software and evidence.

Experimental replacements remove obsolete code and migrate current callers
together, without backward compatibility unless the user explicitly requests
it. Earlier heights in the supported format still require genuine recovery,
with the original selected head and exact prospective publication bindings.
A matched executable set and suitable current-format state require a separately
authorized coordinated cutover; replacing binaries does not upgrade old stores.

S27b prospectively retires pre-Joint wallet serialization, format converters,
legacy-to-Joint migration, and the direct v1 CLI. Current software opens only
its supported current encrypted store (`cec-private-wallet-nam-v4`) and exact
authenticated context. It never
falls back to an old decoder, resets a head, or converts monetary state.

Fresh owner setup constructs current NAM state against authenticated initialization
and signed history. The scalar address-setup and duplicate runtime CLI are removed.
Current archive restore and original-kit recovery remain supported through their
exact-head and authentication gates.

The current original software recovery package uses `CECS26KIT` version 2 and
the version-2 manifest. Its optional replacement bootstrap must be enrolled and
funded before the first export; the saved original package fixes its authority.
Version-1 packages are not upgraded or decoded by the current reader. Preserve
their original software and private evidence. Current local replacement uses
an explicit S28-capacity enrollment and signed directory, with the existing
authenticated migration, native replay and owner FENCE contracts. Recovery-only
configuration projections omit ordinary provider WRITER capabilities.

Preserve historical private wallets, keys, signing histories, exact outboxes,
receipts and unresolved operations. Removing their executable support does not
authorize deleting or rewriting them. Historical results apply to their original
source, artifacts and configuration; they do not qualify the cleanup revision.
Use the recorded original compatible software and context for any separately
authorized historical recovery. No conversion or automatic monetary operation is
authorized here.

Pending-operation locks, exact-byte retries, replay protection, writer fencing,
anti-rewind checks, retained delivery generations, original-kit recovery and
strict public-history verification are current requirements. The obsolete swap and scalar recovery-child runtimes are removed. Original-kit
recovery and conditional uncertainty retain their current admission and writer
guards.

The ordinary NAM path uses direct authenticated NAM genesis and the selected
compiled `cec-nam` proof artifacts. The original-kit software authority vault uses
independently generated X-Wing and MAC secrets; Orchard still supplies RedPallas
contact signing and canonical tree carriers. No Orchard monetary builder,
verifier or ciphertext note reader remains. Current signed
receiving bundles use owner32/grammar2, payment requests bind asset32/grammar2,
and one `PNDRNAME` padded final envelope replaces paired note/reference formats.
The owner runtime configuration schema is `cec-pndr-owner-runtime-v3` and requires
current initialization trust and proof material. Payment quotes, confirmations
and activity use one bounded ordered leg collection; outgoing service routes are
independently pinned by recovery locator in `services.recipients`. The singular
payment DTO and scalar recipient service configuration are unsupported. Retained
output records bind their exact approved leg, or explicit internal change role.
Client note/fee values use
canonical decimal atomic strings; the retained internal values remain checked
integers. Unsupported predecessor inputs fail without conversion or reset.

Retained send-request and outbox JSON encode opaque native byte fields directly
as canonical base64 strings. Numeric-array predecessors refuse; native signed,
proof and envelope bytes are unchanged. This avoids expanding the same bytes
twice inside encrypted index records without increasing storage limits.
Individual durable delivery-frame rows retain their existing representation.

The explicitly selected local PNDR feature admits fresh four- and nine-member
configurations through the same checked descriptor/genesis/authorization path.
The owner runtime's `local` release mode pins that authorization and one literal
loopback member endpoint. It uses the ordinary protected outbox and write-time
release gates; explicit private/Tor selections retain their own fail-closed
policy. This is local experimental admission, not public-network activation.

S28 completed its retained lifecycle at local native scope N in accepted source
commit `cb3e39179cdfab6caa47d376031522a11286c932`. Its final scoped report is
`cec-support/reports/CEC-PNDR/S28/retained-finish-01/attempt-06/SUMMARY.md`;
earlier contained reports remain historical evidence. The retained run and
private histories stay paired with their recorded compatible executables.

The historical [efficiency integration](../../docs/efficiency-integration.md)
preserves its recorded S28 formats and evidence. It does not establish current
NAM wallet or recovery acceptance. Retained S28–S30 runs remain paired with
their original executables and private signing history; no conversion or restart
is authorized by this format change. Their reports retain their original scope.
Public/mainnet activation remains disabled.

The isolated native I5 profile uses the separate DPoS descriptor/permit and an
explicit capacity identity with a 4096-height native replay bound. Its original
PNDR recovery kit and protected private archive retain claim lineage and payout
openings; public replay alone cannot restore them. Redemption imports an ordinary
native note only from the exact verified operation and appended position. See
the [native exit contract](../../docs/dpos-native-exit.md).

For an I5 imported-but-guarded recovery phase, resume compares a fresh
import of the saved kit with the retained original inputs and reopens the exact
authenticated archive. It preserves the private store and failed public cache;
full native/CEC replay creates a separate fresh public cache from the original
protected transcript/validator sources. New suffix observations use the maintained
native DATA carrier and preserve retained original cache bytes.
Fresh signed provider currentness is required before archive selection and again
after full replay/private audit, before ordinary FENCE and owner activation.
Unknown partial state or advanced provider state without the original successor
private records refuses. Missing local markers do not establish provider state.

Retained native commit bytes stay unchanged when a fresh RPC response changes
only its unsigned `result.canonical` field from false to true. Strict unique JSON
and equality of every remaining envelope, context and signed field are required;
the flag supplies no authority and never replaces signature or history checks.

Current Joint replay record v6 binds a complete original-public-source manifest;
current component archive DATA uses `P4-JOINT-DATA-v2`.
Joint export v3 streams its typed block/commit/transition-validator objects along
with four metadata objects and encrypted private ancestry. Metadata uses the
shared Joint type and identity bounds in canonical private-selection, replay-record,
public-descriptor, public-source-manifest order; a replay record may exceed 1 MiB
within the unchanged total archive and profile bounds. Recovery reconstructs
the exact evidence root from those original bytes through unchanged native/CEC
verification. Old incomplete records/exports refuse without conversion. The
software-kit bootstrap container is unchanged, and old kits are not upgraded.
See [the source and size contract](../../docs/current-data-formats.md#protected-public-replay-sources).

The original I5 run remains BLOCKED because its historical archive omitted those
sources. Its original report, kit, root and failed restores are retained. R1's
one fresh fixture uses a separate exact root and fresh original setup identities;
its implementation checks and native acceptance are reported separately.

S06-P6 closed-core target plans use explicit `DPCS` v4 target64 and `DPCM` v2
optional per-request lineage under a new source-bound claim proof profile. Old
claim/proof formats refuse without conversion. Temporary target ownership and both
late successors use the existing encrypted plan/claim archive; imported component
archives stay recovery-guarded. No live profile gains target actions. See the
[maintained target contract](../../docs/dpos-delegation-exit.md#finalized-request-withdraw-above-target-s06-p6--s06-t01).

S06-P7 closed-core Reserve withdrawal uses current `DPCS` v5 / `DPCM` v3 and
staking state v8. `RequestReserve` consumes one entire realized captured
`BondedReserve`; `ReserveReserved` keeps asset quanta and the original liability
history. Its immutable result records actual finalized request time and an explicit
Reserve source, with no share conversion quote. The existing encrypted plans,
claims, payout associations and public archive closure retain every predecessor
and successor. Import remains guarded; no live Reserve withdrawal is enabled.
Old encodings fail without conversion or retained-state rebinding.

The S11 current-only cutover removes fixed network-fee metadata, scalar notes,
recovery-child lineage and swap/native-control indexes. Exact authorized fees
remain in each NAM body and retained owner request. Only explicit S28 and DPoS
capacity/codec selections are supported; old J3–J6 and Legacy/S18 readers refuse.
An unenrolled local head cannot obtain an export capacity from a fallback.
Source/worker identities and strict serialized layouts changed. Existing retained
kits/stores remain paired with their original software; a coordinated fresh
current-format cutover needs its own authorization. S11 does not restart them.

## Native swaps S03 owner boundary

The source-bound S03 native candidate has one `Kind::Swap` v2 statement and raw
proof. It is not a wallet command or a PNDR/disclosure origin. The
[current swap contract](../../docs/swaps/nam-swap-contract.md) defines receipts,
ordered nonzero output positions and the private approval/escrow/fee-note data
that S04 must join to the existing owner machinery. No standalone S02 envelope
reader, wallet-state conversion or replacement owner journal is supported.

Selected spending uses `CECW06SE` version 1 around a closed root-free authority
body. Selected viewing continues to use W03 `CECAVE01`. FullWallet `CECW05RP`
version 1 explicitly opens either the original S05 `CECW05RB` version-1 body or
the S06 origin-aware version-2 body through the matching validator. Keep the
original S05 positive-factor check and unchanged method contexts. Catalog
derived-only bodies keep their exact bytes; current Catalog import receipts are
authenticated in the same replay and commit. Unsupported kinds or versions
refuse without conversion or reset. See
[selected sharing](../../docs/wallet-keys/SELECTED-ACCOUNT-SHARING.md) and
[recovery formats](../../docs/wallet-keys/RECOVERY-PACKAGE.md).
