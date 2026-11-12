# B03 authority and financial-obligation continuity

B03 is in implementation. No native case has started and no B03 closure is
claimed. The remaining count stays **8 backend + 4 testnet** until every selected
subdeliverable in the B03 packet has passed.

## D03 owner decision

Todd explicitly approved the unsupported operator-administration recovery
limitation in this session on 2026-11-12, separately from the prepared packet:

1. No protocol mechanism replaces, overrides or recovers a lost or compromised
   original operator-administration key.
2. An authentic, still-trusted backup may restore the same original key. This
   does not invalidate any other copy or reconstruct missing signing history.
3. A committee, privileged administrator, wallet restoration, timeout or
   consensus-key rotation cannot appoint replacement administration authority.
4. Independent financial-owner rights, delegator claims, lawful exits, historical
   liabilities, signing history and existing safety restrictions remain intact.
5. Unsupported recovery refuses safely. No workaround weakens these guarantees.

The original administrator remains the administrator. Consensus possession,
financial-protocol possession and financial ownership are distinct authorities.
`Registration.financial_owner: FieldBytes` is never interpreted as an Ed25519
financial-signing key. A compromised key is not made safe merely by restoring it.
Loss of administration does not confiscate independent claims or promise liveness
when the existing quorum/history conditions cannot be satisfied. Replacement-root
policy requires a separately approved construction.

## Selected construction

The new closed `staking::authority_continuity_profile()` authenticates 12,000 ms
blocks and five-block epochs. It preserves global/default constants and historical
profiles. B03 uses current-only matched state/control/handover encodings; there is
no old private-store migration or create-on-open recovery.

Original descriptor financial slots retain their order. An original administrator
authorizes a new candidate's separate financial key and that key proves possession
in its own context-bound nonvoting domain. Accepted canonical enrollment order
allocates append-only slots; retired slots are never reused. Historical financial
authority resolves against its own retained mapping, powers and effective
coordinate, rather than the current native key ordering.

The finite domain distinguishes 128 registered candidates, 32 lifetime financial
slots, 32 active native/financial members, 64 administrative controls and the
128-block local horizon. Fewer than three active financial members cannot enable
owner financial operations. Certificate power remains strictly greater than
two thirds of the exact authenticated total; a count hint is not a quorum rule.

The existing handover owns seal, every old report, checked manifest, durable
target installation, every target ACK and release. A new target writer supplies
no fictional old own-report; an existing signer retains its whole private history
and exact old report. A missing old report or target ACK keeps financial emission
closed independently of native progress. Original obligations and certified
restrictions retain their exact bytes and authority through the cut.

An excluded signer observes a fully completed cut without ACKing it or gaining
target signing power. A continuously dormant signer can observe subsequent
complete cuts. `join_financial_target` reuses a returning signer's intact custody
and prior private history; it does not use the pristine-new-key allowance.
`observe_financial_completion` never substitutes for any required old report or
target ACK.

An authenticated native set with missing financial enrollment or fewer than three
financial members produces `FINANCIAL_AUTHORITY_UNAVAILABLE`. Durable native
activation then records financial suspension: effective financial authority is
unavailable and readiness is false. Old intents, restrictions and the first
incomplete cut remain intact. Historical receipts still resolve both certificates
against their own authenticated snapshots. A later supported set must complete
the ordinary handover before fresh financial emission can resume.

`EnrolledWriterAdmission::verify` replays the complete bounded committed public
history from independently trusted genesis and verifies the exact enrollment and
transition. `create_nam_enrolled` requires pristine custody; `open_nam_enrolled`
requires the same admission and intact original private journal. Public history
cannot reconstruct a used key's private signing decisions. The bounded public
admission codec is consumed by the B03-only node option `--financial-admission`.

Repeated live consensus-key transitions share the stable pool's canonical
administrative sequence and retain original-admin authorization, new-key
possession, prior key exclusion and actual emission/effectiveness. The approved
D02 commission ceilings and pending decreases belong to that stable identity.
Pause/return or rotation cannot restore a higher commission or revive retirement.
Native proposal checking uses the complete common ordered monetary/resource fold
on a private hypothetical state. Its effects are discarded; it produces no native
evidence, checkpoint or signing authority. Distinct certified payments sharing an
input refuse before proposal acceptance.

## Capacity and simplification

The new path replaces fixed-four/one-successor dispatch with bounded authenticated
history. B03 manifests store canonical shared projection/dependency dictionaries
and reconstruct each exact signed report before verification. This removes
repeated payload storage without removing a trust-boundary check.

The envelope reserves for 32 lifetime origins, sixteen locally originated facts and
512 KiB local dependency bytes per origin: 512 global facts and 16 MiB dependency
union. The maximum projection is 3,620,920 bytes, manifest 20,754,362 bytes and
completion 20,848,312 bytes. Two completions plus one manifest occupy 62,450,986
bytes before checked enclosing framing, below the unchanged 64 MiB record/frame
ceiling. These are bounded development capacities, not public lifetime claims;
admission must reserve remaining completion credit before optional work.

## Execution and evidence boundary

The packet selects one fresh representative native member-plus-key case and its
same-instance handoff/reopen. Its sole 900-second service window starts immediately
before first application spawn, with useful work ending by +780 seconds and the
remaining 120 seconds reserved for cleanup. No marker, identity, private root or
completed financial action may be replaced to obtain another attempt. Stopped
collectors use separately bounded 300-second commands and retained evidence only.

Original B02 H10/Stage11 and B02-F1 H12 are not opened or modified. Original
coverage/reports, both mains and concurrent work remain outside this change.
Focused results, independent review, actual provenance, publication and final
cleanup will be recorded with their real scope in the B03 support summary.
B04, S14, qualification, deployment and public activation remain outside scope.

## Offline verification before the native window

The selected profile is
`d5c81baca442ab3c7482c81aa3393f4da24a01f81c504180f5341944dccb1207`.
Focused Rust checks passed for genuine administrator/possession authentication,
historical mapping, two authorized rotations, permanent pricing and retirement,
exact weighted quorum, all report/ACK barriers, pending-cut suspension and
retained-history return. The 32-active/512-fact/16-MiB-dependency DATA test
reconstructed all signed report bytes; its manifest was 17,963,194 bytes versus
568,046,400 bytes of standalone reports. This is format/capacity evidence, not a
32-node campaign. Genuine proof/certificate proposal testing accepted two payments
individually and refused their conflicting combined input set without mutation.

One bounded independent static review identified and corrected retired-control
parity, retained-custody return, complete monetary proposal evaluation and native
progress during financial unavailability. Its final source/helper/controller
review found no remaining material issue in that scope. The reviewer ran no
builds, proofs or services. Actual native runtime evidence remains separate.
