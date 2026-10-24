# Current wallet formats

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

Public/mainnet admission remains disabled. S28 requires a fresh updated prompt
and source/artifact binding; `next.execution_authorized=false`.
