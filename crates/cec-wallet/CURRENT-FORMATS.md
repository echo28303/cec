# Current wallet formats

Current checkpoint operations use only CECCHK1 binary responses with original
native files and mandatory committed replay metadata. Current payment rows use
only CECPAY02; paged stores use only strict `cec-paged-ledger-v4`, without a
cutoff or layout policy. JSON checkpoint clients, JSON payment rows and paged
v1/v2/v3 descriptors are unsupported and never converted or reset. See the
[current API/storage contract](../../docs/current-data-formats.md) for exact
bounds, ingress checks and current-format reconstruction requirements.

Experimental replacements remove obsolete code and migrate current callers
together, without backward compatibility unless the user explicitly requests
it. Earlier heights in the supported format still require genuine recovery,
with the original selected head and exact prospective publication bindings.
A matched executable set and suitable current-format state require a separately
authorized coordinated cutover; replacing binaries does not upgrade old stores.

S27b prospectively retires pre-Joint wallet serialization, format converters,
legacy-to-Joint migration, and the direct v1 CLI. Current software opens only
its supported current encrypted store and exact authenticated context. It never
falls back to an old decoder, resets a head, or converts monetary state.

Fresh setup retains purpose-tagged encrypted key enrollment before genesis
allocation, then directly constructs the current Joint wallet against verified
genesis and signed history. This setup is not an old wallet or an import path.
`runtime-start --migrate-legacy` and the old seed/journal restore commands refuse.
Current archive restore and original-kit recovery remain supported through their
existing exact-head and authentication gates.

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
strict public-history verification are current requirements. Planned swap and
contention recovery use the current indexed runtime and retain their admission
and funding guards; retirement of the duplicate disk wallet does not cancel
those features or authorize their network activation.

The upstream `orchard` dependency supplies current Ironwood cryptography. The
base genesis representation supplies current verified initialization where
required; neither is a retired wallet compatibility format.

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

The [efficiency integration](../../docs/efficiency-integration.md) preserves S28
behavior while applying the current formats above. Its recovery checks use fresh
v4 state; source integration does not convert the retained S28 run or authorize
restarting it. That integration did not authorize S29 execution. Subsequent
bounded S29 work uses fresh current-format state and test-gated process cuts;
its actual outcome is recorded in `cec-support/reports/CEC-PNDR/S29/SUMMARY.md`.
Public/mainnet activation remains disabled.
