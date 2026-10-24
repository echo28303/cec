# Legacy unfinished operations

S27 selects original-context completion or safe refusal. There is no in-place
legacy-to-PNDR monetary-profile conversion, including for an empty or fully
settled wallet. `runtime-start --migrate-legacy true` changes the wallet storage
format under the original monetary context; it cannot change the chain/profile.

Keep the original configuration, authenticated genesis and history, wallet,
keyring/current head, exact outboxes, receipts and signing/continuity records.
Retained obligations include pending inputs, partial reservations, uncertain
replies, recovery parents/children/controls and frozen swap guards. A timeout,
new parser or receipt does not unlock funds or establish inclusion/spendability.

Before preparing migration directories or a wallet identity, the runtime opens
the old wallet under its writer lease and checks retained network/profile and
bound configuration/genesis/fixed fee/recovery contract against verified
genesis. A mismatch returns `WRONG_NETWORK_OR_PROFILE` at the wallet opener;
the runtime projects its existing bounded refusal class. A Joint store checks
its protected exact context before cache preparation. Normal genesis loading
also refuses the inactive ordinary PNDR descriptor. Do not edit hashes until an
operation parses, re-sign an old transaction, substitute an old head, or change
transport to work around a refusal.

Reopen and reconcile with the original software-supported context and exact
authenticated history. Retry only bytes still eligible under current native
state and private signing history. A valid withheld receipt is learned through
the normal receipt path; signed native inclusion/replay and the wallet's current
note eligibility checks remain necessary. Unsupported recovery and frozen-swap
combinations must refuse before new reservation/proof/signing/funding.

After newer state exists, preserve it and the independent keyring/continuity
anchors. A legacy wallet reader refuses a Joint head, and the normal paged
ledger reader refuses an ordinary PNDR descriptor. These exercised boundaries
do not promise that every historical binary is safe. Use compatible software
with original dependencies/history to recover or forward-repair; never roll
back a selected head or resurrect an older backup as a writable replacement.

Historical legacy ciphertext remains legacy disclosure. Native note commitments
and owner-derived nullifiers retain their meanings through supported private
wrapping; wrapping is DATA, not monetary admission or a second asset. Separate
contexts do not share a demonstrated cross-network spent set.

Public/mainnet admission remains disabled. Fresh candidate admission still needs
its existing explicit authorization and independently verified genesis. S27
qualifies finite offline compatibility/refusal, not production migration, live
swap completion, Tor or native consensus. D11 and the exact four-family evidence
are maintained in the separate support repository's S27 handoff. S28 requires
its own prompt; S34 owns later readiness and repair procedures.
