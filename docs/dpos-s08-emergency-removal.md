# S08-P3: authenticated emergency consensus-key removal

One still-trusted original operator can disable its original consensus key in a
fresh closed four-pool construction. Finalized non-epoch R emits exclusion for
E=R+2. This implements removal under D29C.2; fresh-key recovery, compromised-
operator recovery and public inclusion priority remain separate. The
[retirement](dpos-s08-retirement.md) and [routine rotation](dpos-s08-rotation.md)
profiles retain their meaning and historical evidence.

## Authentication and retained eligibility

`EmergencyRemove` is a canonical 337-byte `CECERM01` control, action three,
sequence one. Its separate administrator signature/request identity domains bind
the complete network, NAM genesis artifact, descriptor configuration, proof and
semantic/state context, stable pool, expected original current consensus key and
client request identity. Strict verification uses the immutable registration's
original operator. Parsing, native/financial signatures, owner proofs and
retirement/rotation requests cannot substitute for checked administration. The
request needs no suspected-key signature, new key or PoP.

The instance admits at most one request. Current and promised authority must
contain the original four pools/keys; the pending economic projection must be
compatible with four-to-three removal. Known serious effects refuse fresh
admission. A conflicting request refuses atomically. Exact accepted retry is
recognized before later committee/eligibility/tombstone gates and retains the
original bytes, R and canonical operation position without another allowance.

One separate receipt records disabled eligibility, acceptance, emission and actual
effectiveness. It does not mutate registration, mark retirement, create a serious
event/tombstone or authorize recovery. Deposits cannot clear it. Complete receipt
and operation-order capacity is prepaid inside the unchanged 16 MiB state limit.
Normal byte/signature/resource and fee rules remain; no refund or fee waiver is
introduced.

## R+2 scheduling and actual effectiveness

At nonroutine R, selection starts from the latest already-promised vector and
applies authenticated eligibility exclusions without repricing its economic
commitments. R+1 remains exact. At routine R, the existing economic candidate is
computed once and composed with administrative and genuine security exclusions
in one R+2 schedule. No fabricated evidence invokes this branch.

The original pool remains effective through E−1 and is excluded from E onward.
Rewards follow actual authority; the E transition precedes E rewards. Existing
PR01-H settlement, source H+1 attribution and pending result/E clocks remain.
LastCommit(E) authenticates old authority at E−1; LastCommit(E+1) first uses the
post-removal set. Count or signature validity alone cannot authorize scheduling:
Rust independently compares the exact application-derived current/next vectors.

Receipt effectiveness requires the intended authenticated E snapshot, tied to
the R emission, to exclude this pool/key. An elapsed height, unrelated history
entry or arbitrary later absence is insufficient. Later security retains a real
earlier E. Existing no-eligible halt behavior and pending facts remain; P3 grants
no recovery committee or permission to restart a halted chain.

## Owner rights, evidence and financial handover

Fresh entry/delegation and new move-target admission into the disabled pool close
at the accepted canonical operation position. Earlier accepted records, including
earlier same-height operations, retain their ordering and existing settlement or
refusal rules during replay. The P3 format retains the necessary entry/move order
facts rather than introducing a general owner-operation journal.

Stable ownership, claims, units/shares, self-bond, commissions, rewards, debts,
source exposures, lag rights, spent facts and uncertainty remain. Removal neither
spends nor forces liquidation and creates no exit/withdrawal clock. Independent
owner exits keep their existing active/inactive rules.

Genuine later evidence uses the original key/power at its attribution height.
An old-key offense after native removal can still assess this stable pool and
create its first existing tombstone/penalty. The lifetime event cap remains one;
nominal assessment equals collection plus debt and locked Treasury collection is
conserved. Suspicion alone supplies none of these effects. A later event on
another pool can leave two members; evidence is retained and finance remains
subject to its existing readiness gate, with no invented four-to-two handover.

All four original CEC financial keys/slots remain. Native exclusion makes the
selected slot inactive without deleting its history or reordering survivors.
The existing handover requires all four old reports, including the removed
member's, and all three target ACKs. Missing participation keeps finance closed
after native E. The administrator cannot replace a report or release financial
locks. Exact original candidate bytes, reservations, stored-signature retries,
proofs/certificates and uncertainty carry through verified completion/release.

## Closed execution and verification

| Binding | Value |
| --- | --- |
| Descriptor | `cec-network-dpos-s08-emergency-removal-core-v1` |
| Semantic profile | `5e743d29f53ea1cb7e805221db1cd6ea27c555faefeed9811511b629c74a34ec` |
| State format | `CECSTK\x15\x00`; old/crossed formats refuse without migration |
| Matched helper lock | [abci-observer-s08-emergency-removal-lock.json](../artifacts/abci-observer-s08-emergency-removal-lock.json) |
| Semantic bundle | Five-block epochs, funded entry, M01, PR01-H, genuine evidence and applicable terminal handling |

The original-key subset observer uses its established evidence execution protocol
with a fresh source/binary-bound lock. P3 is explicitly refused by live inspection
and protected ordinary-wallet retained-prefix loading. Existing client-trust
admission remains exact-profile gated. The merged custody, sandbox and component
routing protections are preserved.

Common checked administration, memory/pages, durable codec and Stage/Activate
carry the new control. P1's corrected dispatcher skips financial receipt indexing
only after matching canonical bytes, exact context/profile and committed receipt;
authenticated raw checkpoint/state records retain the operation. Existing
selection and receipt primitives avoid a generic recovery framework.

Five focused verification groups cover genuine authorization/refusals, DATA
timing/order/security intersections (including R6/E8 preserving H5/E7), one joined
signed history, its four-old/three-target financial handover, and one same-writer
Stage/reopen plus public-only F/F+1 replay. Actual results, commands, identities,
accounting, original failures and reuse are recorded in support
`reports/CEC-DPoS/S08-P3/SUMMARY.md`. Ordinary reopen does not qualify power loss,
cloned-host rollback or remote fencing. The test-only H5 continuation authenticates
exact retained P3 genesis/history and original keys before appending H6–H8;
it recovers the original candidate/RC from guarded financial dependencies without
new proofs, regeneration of earlier blocks or another Stage interruption. Normal
LastCommit signing retains the exact prior canonical votes. This grants no
operational signer restart or public recovery route.

The specialized offline one-second scripted S07 fixture is deliberately retained
with authenticated five-block epochs. No native/provider service or operational
signer handoff is selected. New compatible isolated chains still authenticate
12-second blocks and five-block epochs. No wall-clock inclusion, censorship,
quorum availability or attacker key-deletion claim follows.

No main publication, public activation, old-store migration, reentry, fresh-key or
compromised-authority recovery, pause/resume, financial quorum change or Treasury
payout is included. OPEN-10 and OPEN-20/21 stay open, L01 is observation-only,
Z1/Z2 remain UNRESOLVED and whole S07/S08 are not PASS. Stop before P4 or S09.
