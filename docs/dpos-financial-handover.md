# Fixed-four development financial handover

S05-H01 is owner-approved for maintained **DEVELOPMENT only**. The
`cec-network-dpos-s05-p4-core-v1` descriptor selects a separately bound core
profile and exactly four fixed, positive-power identities. It has no native
startup permit or network financial admission. P3 remains reward-only.

The separate [P5 native financial contract](dpos-native-financial.md) joins these
writer methods to a distinctly permitted local native profile and bounded control
transport. It does not widen the P4 descriptor or approve mainnet liveness.

Every signer must participate. One absent or withholding signer can pause
financial signing indefinitely. This is not financial BFT availability,
membership/key replacement, a mainnet policy, or permission to start a native run.

## Authority and durable cut

The ledger derives complete historical financial rosters from authenticated
staking snapshots and the fixed descriptor key mapping. `NativeBlockInput`
still requires exact complete current/next vectors. Native authority, rewards
and H+2 activation do not wait for local financial readiness.

The writer uses the existing serialized journal and continuity guard:

1. `seal_financial` durably closes old financial emission, including cached
   delivery. It signs a complete report only after the cut is durable.
2. `Manifest` verifies four distinct reports and deterministically unions their
   safety facts. The transition binds context, full old/target rosters, and the
   authenticated checkpoint immediately before target effectiveness. This
   reference does not move with the current tip.
3. `install_financial` checks every candidate dependency through real monetary
   verification and certificates against their original authorities. It requires
   byte-identical inclusion of the signer's own sealed report, then installs the
   whole manifest durably before signing an acknowledgement.
4. `release_financial` requires the exact installed manifest, local durable
   acknowledgement and all four valid acknowledgements. Signing opens only when
   released financial authority equals current authenticated authority.

A delayed signer can join the same cut after native blocks advance. An overtaken
cut can finish as a closed intermediate epoch; another complete handover is then
required. Retries cannot change a prior cut, manifest, context or certificate.

The projection retains intent identities, nullifier and authority restrictions,
pending authority sequences, recovery fences, uncertainty, terminal references
and halt evidence. It does not copy private journals or invent peer votes. A
signature authenticates a reporter's assertion; honest signers' complete sealed
reports supply safety coverage. All four signatures cannot make malicious data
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

The admitted domain is 64 locally originated candidates per signer, at most 256
across four signers, and eight consecutive handovers. Imported knowledge and
carried continuations do not consume a second origination allowance or reset a
local counter. At transition exhaustion fresh origins refuse; current-epoch
carried completion remains possible. A ninth native authority can advance while
financial signing stays closed. More transitions require a separately qualified
contract; this is not full-lifetime native financial liveness.

Each signer reserves 512 KiB of candidate/dependency capacity; the global union
is bounded by 2 MiB, including full weighted certificates. Individual dependencies
are at most 1 MiB; reports at most 4 MiB; manifest/completion bounds include all
four reports and acknowledgements. Facts, restrictions and epoch intents are
bounded. Installation requires full records, not only a root.

Before optional work, the writer reserves all remaining transfer/completion work,
journal/artifact duplication and guard framing. It also reserves native progress
through the existing 4096-block domain using the canonical staking encoded-state
bound, registry bound and native-input envelope. Durable completion and native
progress consume this replay-derived credit. Reopen checks remaining credit.
The test's explicit journal ceiling allocates no disk space and does not increase
the existing global resource limit.

`CEC-STORE-DPOS-P4-1` is the new guarded store format. Earlier descriptor/store
contracts cannot select or convert into it. Earlier artifacts and histories stay
untouched. No journal migration or compatibility fallback is introduced.

## Count versus weight

| Call site | Meaning and retained boundary |
| --- | --- |
| Certificate `quorum()` | Necessary minimum count; `has_quorum()` separately requires weighted power strictly above two thirds. |
| Certificate `max_size()` | Every roster member, never only the heaviest minimum group. |
| Handover completeness | Exactly four distinct positive-power identities, independent of financial quorum weight. |
| Recovery report count and `3q` sizing | Unweighted completeness/resource contract; tagged weighted input explicitly refuses. |
| Ledger recovery `n,f,q` formula | Unweighted intersection bound; tagged weighted input explicitly refuses. |
| Node recovery collection | Unweighted-only; current weighted roster refuses before collection. |
| Collector count display | Diagnostic minimum; completion uses actual weighted verification. |

General weighted Resolve/Recover remains unqualified and disabled. This changes
no S04-R01/P01, S05-R01, fee, commission ownership, supply, privacy, signing-history
or recovery guarantee. Actual acceptance is recorded in the S05-P4 support report.
