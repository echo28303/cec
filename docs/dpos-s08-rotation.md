# S08-P2: authenticated routine consensus-key rotation

This implements one rotation in a fresh closed four-pool instance under the
original operator and a genuine successor-key proof of possession. It retains
the original registration, stable pool, financial owner, economics, historical
liability and all four original CEC financial keys and slots. It grants no
operational signer handoff or public admission. The [P1 retirement contract](dpos-s08-retirement.md)
and its retained execution evidence remain separate.

## Request and authenticated state

`cec_nam::dpos::admin::Rotate` has canonical tag `CECROT01`, action two,
sequence one and 433 bytes. The original committed administrator signs
`CEC/DPoS/operator-rotation/v1`; the new key signs the distinct
`CEC/DPoS/rotation-new-key-possession/v1` domain. Both bind the same network,
complete NAM genesis artifact, exact descriptor configuration, proof/semantic
context, pool, old and new keys, request identity, action and sequence. Parsing
alone creates no checked authority. Asset rotation, native votes and owner
proofs cannot substitute for either signature.

The common checked operation fold admits at most one request/successor in the
entire instance. Admission requires four active original pools and a compatible
four-member projection including pending economics, emitted schedules and known
security effects. Used, current, administrator and original CEC financial keys
cannot become the successor. Exact accepted retry is recognized before fresh
eligibility/tombstone gates and retains the original receipt/position without a
second effect or key allowance. Conflicting requests refuse atomically.

The immutable `PoolAccount.consensus` remains the bootstrap key. Existing
authenticated authority snapshots carry the height-correct key, with one bounded
receipt retaining exact request bytes, acceptance R/operation position, routine
emission H and actual effectiveness E. Bootstrap equality checks remain. State
prepayment includes the receipt/key addition within the unchanged 16 MiB state
ceiling; envelope bytes, two signatures and retained records remain accounted.
There is no new fee waiver or public control endpoint.

## Scheduling, historical authority and security

Acceptance grants no consensus authority. Routine snapshot H emits E=H+2;
the already-promised H+1 vector remains unchanged. The old key owns the pool
through E−1, and the successor starts at actual E while the pool remains eligible.
Each snapshot has at most one key for the pool. Previous/current/next native
vectors remain distinct: block E has the successor as current authority and the
old key in LastCommit(E−1); block E+1 first carries the successor's LastCommit.

Receipt effectiveness requires an authenticated snapshot at intended E that
actually contains the successor for this pool. Head≥E or an unrelated history
record cannot set it. Later removal retains this genuine earlier fact.

If eligibility is lost before the first routine emission, the accepted receipt
stays retained without invented H/E and cannot restart its clock at a later
routine snapshot. If security arrives after H has promised the replacement,
the promised E vector stands and the normal security removal composes at its
own boundary. No tombstoned pool revives. Historical evidence resolves
`authority_at(attribution_height)`, so an old-key offense finalized after E
charges the same stable pool and can exclude its successor. The original
single lifetime event, collection clocks, debt and locked Treasury rules remain;
successor evidence creates no new lifetime allowance.

Rotation changes no owner quantities, claim lineage, reservation, spent fact,
reward/commission/debt rule or uncertainty. It creates no penalty or Treasury
credit. Ordinary finalized rewards and PR01-H original clocks continue.

## Observer and financial trust boundaries

The matched offline observer capability is `cec-dpos-s08-rotation-v1`, selected
only by `--cec-dpos-s08-rotation`. It verifies bounded four-to-five used native
keys, keyed validator vectors, strict signatures/quorum and current/next hashes,
and keeps historical LastCommit/evidence attribution. The Rust evaluator then
compares the complete keyed vectors against its exact authenticated scheduler.
Cryptographically signed membership alone is insufficient. Existing S07, P1,
S06 and fixed modes keep their original-key restrictions. Rotation is refused
by live/finalized RPC loaders and the protected ordinary-wallet retained-prefix
format; public/client-trust admission remains closed.

For this exact profile, `financial_pool_slots()` joins immutable original
registrations to their original descriptor native keys and CEC financial slots.
It requires complete, unique four-pool mapping. `cec_roster_at(height)` assigns
each stable pool's authenticated power to that original financial key, never to
the successor or validator sort position. Native snapshot identity changes the
authority tag even when financial keys/powers are unchanged.

The existing four-old/four-target handover remains mandatory: four original
reports, four target ACKs and verified release before current-authority finance
is ready. Original candidate bytes, reservations and stored-signature retries
continue. A later native exclusion closes readiness again; this slice performs
no further owner operation or second financial handover.

P1's corrected control dispatcher is preserved. Rotation skips financial receipt
indexing only after checking canonical bytes, selected descriptor/profile and
the exact committed receipt. Raw controls remain in authenticated Stage/ledger
records. One `CheckedAdmin` enum replaces parallel optional control fields;
existing snapshot history supplies key succession without a generic key registry
or new proof circuit.

## Exact closed profile and verification

| Binding | Value |
| --- | --- |
| Descriptor | `cec-network-dpos-s08-rotation-core-v1` |
| Semantic profile | `3a98cf7febbcd61ba462ccab9a8bb74575dcfc0d00fad63033eca86a6e4316e8` |
| Staking format | `CECSTK\x14\x00`; crossed formats refuse without migration |
| Matched lock | [abci-observer-s08-rotation-lock.json](../artifacts/abci-observer-s08-rotation-lock.json) |
| Epoch | Five blocks, preserving funded entry, M01 and PR01-H |

The focused verification consists of genuine admin/PoP refusals, bounded reducer
and security intersections (native observations labelled DATA), matched Go signed
history/refusals, and one fresh joined Rust fixture spanning checked evaluation,
memory/pages, durable Stage/reopen/exact retry, original four-to-four financial
handover, old-key evidence and public-only F/F+1 replay. The exact results,
artifacts, original failures and limits are published in the support
`reports/CEC-DPoS/S08-P2/SUMMARY.md`.

The specialized S07 offline one-second scripted timestamps are deliberately
retained with authenticated five-block epochs. No local chain or provider
campaign is needed; any new compatible isolated chain still authenticates
12-second blocks and five-block epochs. In-process Stage/reopen does not
establish child-crash, electrical-power-loss or remote-fencing qualification.

This is a bounded development construction. Repeated rotation, mixed
retirement/rotation, pause/resume, compromised-authority recovery, operational
key provisioning/fencing, financial membership/quorum change, Treasury payout
and public activation remain outside it. OPEN-10 stays open, L01 is
observation-only and Z1/Z2 remain UNRESOLVED. Whole S07/S08 are not PASS.
