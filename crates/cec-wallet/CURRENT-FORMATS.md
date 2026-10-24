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

The following S28 status records this branch's fixed C01 baseline; the later
owner-reported S28 PASS commit is recorded in the [Phase 4 handoff](../../docs/efficiency-phase4.md).
S28 reached nine genuine native participants but did not qualify its payment
lifecycle. Its selected full-snapshot capacity was insufficient, and its finite
signed funding horizon expired with both permitted initializations consumed.
The signed candidate, frames, input lock and histories remain retained. Do not
restart either context, create a replacement payment or extend its signed terms
from this guide. See `cec-support/reports/CEC-PNDR/S28/SUMMARY.md` for the contained
handoff and required owner decision. Public/mainnet admission remains disabled;
S29 is not ready and `next.execution_authorized=false`.
