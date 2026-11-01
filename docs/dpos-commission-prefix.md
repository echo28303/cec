# Finalized-prefix commission shares (S05-P7)

P7 is a fixed-four loopback DEVELOPMENT profile. It materializes already-minted
commission SHARE units into their existing financial owner's private claim tree.
It does not add backing, issuance, share supply, operator attribution, voting
power, native notes or native payout. Native commission reserve claims, operator
withdrawals, weighted recovery and public/default admission remain disabled.

## Selection and exclusion

`State::commission_credit_through(pool, h)` reconstructs cumulative minted units
from the complete authenticated economic prefix through completed height `h`.
The current SHARE cursor `c` is the last consumed share cutoff, initially
`initial_height - 1`. Its claimed total must equal cumulative minted units at `c`.
The quote contains exactly `M(pool, h) - M(pool, c) > 0`, with `c < h` and no
future or missing prefix. It binds the pool, owner context, full prior economic
origins, cutoff block, authority, actual allocations and share metadata.

`CommissionSelection { predecessor: c, through_height: h }` is explicit public
proof data. The quote ID remains the statement entitlement; it commits the exact
selected amount and history. The financial `AuthorityClaim::Entitlement` instead
uses `H(domain, staking_binding, pool, SHARE, c)`. Different cutoffs, amounts,
proofs and output randomness from the same predecessor occupy one signing lane.
The verified candidate, payment-facts projection, guarded signing and H01 transfer
all use that lane. A quote alone neither consumes it nor advances the cursor.

Every existing share-credit action requires this selector, including the
core-only post-reward terminal action. There is no legacy share fallback with an
independent quote-ID lane. Reserve credits retain their separate core-only
economic lifecycle and cannot satisfy share metadata or share selection.

## Live application and persistence

At actual inclusion `k`, the common accountant checks the authenticated current
cursor, exact selected prefix, owner proof, context, accepted anchors and consumed
state. It atomically advances the existing credit lineage and installs the
proof-bound private claim. Inclusion records `k`; the selected cutoff remains
`h`. Outstanding minted units after `h` stay with the same owner. A second claim
uses the advanced predecessor and covers only a later disjoint prefix.

Proposal checking folds selected shares at the prospective inclusion height in
an incomplete, transient clone. It checks sequential source consumption and
capacity without inventing a native block, reward, timestamp or authority event.
Authority lookup still uses retained native records and already emitted updates.
This clone cannot be encoded, staged or activated; finalized application starts
independently from the committed state and authenticates the real native input.

Reward-only progress and authority changes do not change the claim checkpoint.
Existing claim-state/root checks remain in place; this does not promise survival
through arbitrary concurrent claim-tree mutation. Consumption and uncertainty
remain distinct: missing replies cannot release a reservation or replace a plan.

The post-reward core action uses `commission_credit_after_reward` in its exact
containing block. Only that construction omits the containing block hash to avoid
a proof/hash cycle. Completed historical selection includes its cutoff block and
cannot borrow the terminal exception. P7 native admission uses completed-prefix
`Adopt`, not this terminal action.

The current statement codec is `DPCS` version 2. Only the small adoption shape
has the optional 17-byte selector trailer; the existing 1105-byte maximum is
unchanged. Both selector integers are bound in the proof. Staking uses `CECSTK`
version 4 and existing credit `from/through/applied/phase` fields, with no new
per-reward claim rows or persistent capacity. Old formats fail closed; no retained
fixture is migrated or reinterpreted. Optional claims preserve prepaid terminal
rights for every pool and the unchanged finite domain.

## Original owner and local authority

The exact P7 permit binds the new private root, one original owner O, all four
validator mappings, immutable worker roles and distinct OPEN/SEAL ABIs. Older
I5/P3/P5/P6 or general NAM permits do not select it. The generic client, peer,
cached verifier, ABCI and common evaluator admit only a zero-fee, zero-payout
commission SHARE adoption. Nonfinancial history and H01 controls remain usable;
validator-admin controls cannot create an owner proof or submit a claim.

The maintained owner `commission` command takes only a pool and cutoff. It derives
the quote from its independently verified history and uses the wallet's actual
financial key. `prove`, `check`, `submit` and `confirm` reuse the retained plan and
candidate. Ordinary joint publication protects the complete private opening,
plan, candidate and public/private recovery dependencies through the existing
two-copy path before release. Submit rechecks current protection and authority.
Original setup declares O's own receive-key route so the existing key-protection
checks cover that dependency; this creates no recipient payment protocol.
Confirmation uses signed inclusion. Status and original-store reopening verify
the exact on-chain commitment and private owner; repeated confirmation adds no
credit. Original reopening does not qualify device-loss restoration.

`scripts/dpos-p7.py` and `cec-wallet dpos-p7-journey` compose one fresh synthetic
journey. C1 is prepared/protected before a prospectively selected epoch boundary,
retained unchanged through real rewards and all-four H01, and submitted afterward.
C2 follows normal reopening of the same owner. Four independent signed F/F+1
replays and the owner's view establish lineage and all-pool conservation. The
support report records actual execution, attempts, heights and remaining gates.
An exact P7 node-correction selection can appoint reviewed immutable node and
launcher artifacts for the stopped original fixture. It preserves the original
manifest, generator, native roles, owner command and signing history. A durable
receipt resumes through the existing backlog relay without another owner Submit.
