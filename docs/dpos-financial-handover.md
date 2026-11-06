# Stable-slot development financial handover

S05-H01 is owner-approved for maintained **DEVELOPMENT only**. The
`cec-network-dpos-s05-p4-core-v1` descriptor selects a separately bound core
profile and exactly four fixed, positive-power identities. It has no native
startup permit or network financial admission. P3 remains reward-only.

The separate [P5 native financial contract](dpos-native-financial.md) joins these
writer methods to a distinctly permitted local native profile and bounded control
transport. It does not widen the P4 descriptor or approve mainnet liveness.

S06-D2 additionally selects same-key four-to-four reweighting, one four-to-three
removal, and subsequent same-key three-to-three reweighting. The descriptor keeps
all four original key slots. A removed slot has zero voting power; surviving
indices never shift. Expansion, key replacement/reordering, resurrection and a
second removal refuse financial transfer. The actual finalized authority history
selects the target and H+2 boundary.

Every old active signer must report, including the member being removed; every
target active signer must install and acknowledge. One absent or withholding
participant can pause financial signing indefinitely. This is not financial BFT availability,
membership/key replacement, a mainnet policy, or permission to start a native run.

## Authority and durable cut

The ledger derives complete historical financial rosters from authenticated
staking snapshots and the fixed descriptor key mapping. `NativeBlockInput`
still requires exact complete current/next vectors. Native authority, rewards
and H+2 activation do not wait for local financial readiness.

The writer uses the existing serialized journal and continuity guard:

1. `seal_financial` durably closes old financial emission, including cached
   delivery. It signs a complete report only after the cut is durable.
2. `Manifest` verifies a distinct signed report from every old active member and deterministically unions their
   safety facts. The transition binds context, full old/target rosters, and the
   authenticated checkpoint immediately before target effectiveness. This
   reference does not move with the current tip.
3. `install_financial` checks every candidate dependency through real monetary
   verification and certificates against their original authorities. It requires
   byte-identical inclusion of the signer's own sealed report, then installs the
   whole manifest durably before signing an acknowledgement. A removed signer
   cannot install, acknowledge, release or contribute target votes.
4. `release_financial` requires the exact installed manifest, local durable
   acknowledgement and valid acknowledgements from every target active member. Signing opens only when
   released financial authority equals current authenticated authority.

A delayed signer can join the same cut after native blocks advance. An overtaken
cut can finish as a closed intermediate epoch; another complete handover is then
required. Retries cannot change a prior cut, manifest, context or certificate.

The projection retains intent identities, nullifier and authority restrictions,
pending authority sequences, uncertainty, terminal references
and halt evidence. It does not copy private journals or invent peer votes. A
signature authenticates a reporter's assertion; honest signers' complete sealed
reports supply safety coverage. Unanimous signatures cannot make malicious data
cryptographically valid. Invalid dependencies refuse installation. Missing or
corrupt own signing history still refuses reopen/signing.

Safety retains the weighted certificate assumption of less than one third
Byzantine power in each old and target snapshot, with honest signers preserving
their private history across the fixed mapping. Unanimity ensures every honest
old participant's restrictions reach every honest newly sufficient participant;
it does not assume that Byzantine reporters disclose all their actions.

## Continuing the same candidate

Old intents and signatures retain their original authority forever.
`continue_financial` requires an exact carried candidate and released current
epoch, then journals a separate `(phase, transaction, authority)` intent. An
epoch-local retry returns its durable signature. It cannot change recipient,
amount, fee, proof, inputs, phase dependency or candidate bytes.

Learning a late verified certificate is separate from permission to emit a vote.
Partial conflicts remain restrictions, without selecting an owner by arrival
order. A valid original Reserve certificate can take the existing certified
completion path. Contradictory certified obligations durably halt local signing;
the common evaluator still applies authenticated committed effects. Only local
authenticated terminal state retires imported restrictions. There is no timeout
refund, reset or inferred cancellation.

Handover is local signing safety state. Ledger validity and application hashes
never depend on a node's receipt collection or readiness. Handover creates no
money. The common evaluator and guarded Stage/Activate path still own once-only
inputs, outputs, fees, rewards and financial-owner rights.

## Finite capacity and versions

The admitted domain is 64 locally originated candidates per signer and at most
256 across four signers. Earlier profiles permit eight consecutive handovers;
the replacement S06v2 profile permits eighteen. The selected capacity is immutable
from authenticated descriptor admission through guarded reopen. Imported knowledge
and carried continuations do not consume another origination allowance or reset a
local counter. At the selected transition limit fresh origins refuse; current-epoch
carried completion remains possible. Native authority can advance while financial
signing stays closed. This finite contract does not establish full-lifetime native
financial liveness.

S06v2 retains 240-block epochs and the 4096-block native horizon. Seventeen regular
epoch cuts are reachable in that domain; eighteen leaves fresh ordinary admission
open after the final reachable cut. It does not authorize an eighteenth regular
240-block native cut beyond the horizon. Existing maturity and funding periods
remain unchanged.

Earlier profiles reserve 512 KiB of candidate/dependency capacity per signer and
2 MiB for the global union, including full weighted certificates. Their report
limit remains 4 MiB. S06v2 reserves 1 MiB per signer and 4 MiB for the union, with
a 6.5 MiB report limit. Individual dependencies remain bounded by 1 MiB. Its
manifest and completion bounds are 27,267,072 and 27,271,168 bytes, including all
four original signer slots even after removal. The safety projection keeps its
4 MiB structural ceiling and permits 14,592 epoch intents. Facts, restrictions
and 64/256 candidate counts retain their existing bounds. Installation requires
full records, not only a root. Capacity comes from the admitted descriptor,
not a peer-supplied context or capacity hint.

This S06 capacity covers the required mixed recovery frontier: 29 completion
facts with a zero move residual, or 32 with a positive residual, before the twelve
local terminal commission envelopes and retained historical bytes are added.
The earlier 512 KiB budget cannot contain that frontier. All three terminal
operations per pool remain prepaid; no debt, signature, byte or journal check is
skipped. A report reserves its complete safety projection and framing as well as
the 4 MiB dependency union. The eighteen-transition independent-field projection
bound is 2,371,128 bytes; the complete report bound is 6,567,122 bytes, below
6.5 MiB. Earlier profile identities, wire bytes and signature preimages are
unchanged. S06v2 replaces the experimental S06 descriptor, authorization and
history-profile identity together. Old S06v1 descriptors, permits and exact roots
refuse; retained runs and signing histories are preserved without migration or
rebinding. A new genesis supplied against a retained store refuses before journal
recovery can repair even an incomplete tail.

Before optional work, the writer reserves all remaining transfer/completion work,
journal/artifact duplication and guard framing. Funded entries reserve realization,
a full Active exit, a possible residual refund and carry merges before the E-price
is known. Only authenticated entry results or exact retained successors release
those alternatives. Native note, candidate, byte and journal promises remain
bounded; the CORE finite block-horizon estimator is not a native consensus gate.
The journal reservation also covers native progress through the existing 4096-block domain using the canonical staking encoded-state
bound, registry bound and native-input envelope. Durable completion and native
progress consume this replay-derived credit. S06v2 also reserves candidate,
certificate and checked-batch duplication for three phase continuations per
candidate per remaining authority, including the current authority. The original
four-slot certificate bound remains reserved after removal. Creation, optional
admission and reopen check actual journal bytes plus remaining credit against
the unchanged 64 GiB ceiling. The ceiling allocates no disk space.

`CEC-STORE-DPOS-P4-2` is the current guarded store format. Earlier descriptor/store
contracts cannot select or convert into it. Earlier artifacts and histories stay
untouched. No journal migration or compatibility fallback is introduced.

## Count versus weight

| Call site | Meaning and retained boundary |
| --- | --- |
| Certificate `quorum()` | Necessary minimum count; `has_quorum()` separately requires weighted power strictly above two thirds. |
| Certificate `max_size()` | Every roster member, never only the heaviest minimum group. |
| Handover completeness | Every old active report and every target active ACK by its original descriptor index; independent of financial quorum weight. |
| Collector count display | Diagnostic minimum; completion uses actual weighted verification. |

The pre-NAM Resolve/Recover protocol and its readers are removed. Current NAM
conditional exclusions, exact-history wallet recovery and FENCE remain required. This changes
no S04-R01/P01, S05-R01, fee, commission ownership, supply, privacy, signing-history
or recovery guarantee. Actual acceptance is recorded in the S05-P4 support report.

The current H01 safety projection is `CEC-HANDOVER-SAFETY-v3`; removed pre-NAM
recovery lanes and earlier encodings are unsupported. This does not convert or
reopen retained signing histories.

The current transfer wire contract is v2 (`TRANSITION`, `REPORT`, `MANIFEST`,
`INSTALL`, and `COMPLETE` domains). Manifests and completions encode explicit
bounded collection counts and authenticate sparse original signer indices. v1
transfer bytes refuse decoding; retained old runs are not migrated or reopened.
Ordinary monetary vote/certificate bytes and their original authority tags stay
unchanged. NAM ConditionalPublish target/funding bindings, claim sources and
nullifiers, finalized outcomes, uncertainty locks and capacity promises remain in
the checked safety/dependency union. Imported restrictions never reconstruct a
participant's private journal.

D2's genuine-signature core tests establish sparse-index refusal, all-old/all-target
barriers, conditional and claim restrictions, and later three-member reweighting.
The independent-store selector
`conditional::genuine_subset_removal_carries_conditional_funding_and_reopens_sparse_targets`
passes with real NAM and SelfBond exit proofs, original-state reopen and completion
under the surviving authority. Its
block inputs are component DATA; actual native execution and owner spendability
require the separate S06 integrated journey. Historical S05 reports retain their
original fixed-four scope.

For the admitted S06 local profile, startup's bounded publication relay also
completes a receipt when checked current-authority Publish votes reach weighted
quorum. It reuses the exact retained candidate and original authenticated Reserve
certificate. An eligible retained local vote may contribute only after the normal
signing-history emission check; the relay creates no new owner submission or
Reserve intent. A stalled peer cannot delay an already available quorum. The
common guarded receipt path still owns monetary validation, persistence and native
submission, and its retained receipt scanner owns continuation after interruption.
Other profiles retain their existing availability-only relay behavior.

The S06 controller captures new native history only after the selected source has
committed its successor. A head's seen certificate can have fewer signatures than
the later historical certificate. Existing signed captures remain immutable;
ordinary authenticated Sync advances the same owner beyond such an old capture
before a corrected preparation. A definitive refusal is retained separately from
any explicitly linked continuation; uncertainty never creates another attempt.

Before its first operator-exit submission, the S06 journey leaves measured time
for private confirmation and the old-authority entry reservation. If fewer than
120 blocks remain before the next snapshot, it retains the exact prepared proof
and candidate through the next effective boundary and handover before submitting.
This schedules the local demonstration; native clocks, admission and capacity
rules stay unchanged. An already attempted Submit remains an uncertainty to
reconcile, never an unsent candidate to defer.
