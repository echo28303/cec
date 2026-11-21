# S04 D05 configuration recommendation v2

**D05 PROPOSED / OWNER_DECISION_PENDING.** S04 demonstrated the operator
envelope on a `CONSTRAINED_PROXY` using an inactive synthetic selection of the
existing S02 profile. Formal T01 and B10 remain PARTIAL. X04 acceptance is
pending. See the
[v1 recommendation](dpos-s02-d05-recommendation-v1.md) and the
[T01 qualification contract](dpos-completion-audit.md#t01).

## Selected operator environment

The trial places one complete validator in an owned, transient cgroup v2
slice. Its Node and financial writer run beside a Guard process that embeds
CometBFT. The slice enforces eight CPUs of quota, 16 GiB of memory and zero
swap. The selected eight logical CPU IDs occupy separate physical cores.
The other three validators, proof preparation, protected wallet, local archive
worker and independent replay run outside the measured slice on the same host.
The four validators share ext4 on NVMe, IPv4 loopback, caches, kernel, clock and
the host failure domain. `SystemClock` uses the host's synchronized clock.
The measured workstation has a Ryzen 9 9950X and 123.5 GiB of RAM. The
WD Black SN850X backing the trial had 1.48 TB and 226 million inodes free at
launch. Five loopback ICMP observations returned in 0.010–0.042 ms with zero
loss. The CEC financial transport uses the selected authenticated peer keys.

This environment is a `CONSTRAINED_PROXY`. The 64 GiB and 65,536-inode start
floors apply to shared free space. A dedicated 128 GiB volume and separate
provider host still need measurement under the X04 environment. The selected
protected Deposit uses the local protected vault and the pinned archive worker.
It has no enrolled PNDR provider replicas or archive-verifier tmpfs. The
[S03 protected coordinator result](dpos-s03-coordinator-recovery.md) remains
the prior evidence for the same-pair provider process recovery path.

## Signed workload and operator measurements

The same four validators reached H1, H5 and H10 in 79.51, 128.87 and 190.92
seconds. Heights 2 through 10 yielded eight steady intervals of 12.324–12.514
seconds, median 12.342 seconds. H1 to H2 took 189.468 seconds across genesis
preparation and startup. The first ten blocks carried zero entries.

The ordinary load admitted and settled 14 distinct zero-fee Transfers. The
largest used three inputs, seven outputs, 3,796 canonical bytes and 3,826
work units. The workload used 49,816 candidate bytes and 49,976 work units.
Ten originals settled at H17 and four at H18. One snapshot reached 12 queued
entries and one active entry. The queued entries used 42,480 bytes and 42,600
work units. The single active entry used 3,540 bytes and 3,550 work units.
Two `BUSY` replies originated in the one-worker verification pool. Their
exact originals settled on retry. A request crossing the ordinary queue
cap was unobserved in this phase.

In the paired follow-up, one valid Transfer received `BUSY` at the single
verification permit. Before retry the exact candidate had no payment, Reserve
certificate, receipt, writer fact or historical duty. The same two originals
subsequently settled. This is the measured first-over boundary for the selected
ordinary admission path.

The full native fee group carried one Transfer and eight independently funded,
approved contributions. Its 35,977-byte native frame was included at H66 with
signed H67. The unchanged writer had certified six slots and exhausted its
19-fact allowance when an inherited 12-fact blanket reservation was added to
the seventh contribution. The correction removes this duplicate charge for
validated new S02 conditional originals. Actual typed debt, input locks,
dependency bytes, journal room and the 19-fact writer ceiling still apply. The
rerun preserved the six certificates, original Reserve and selected cutoff.

The protected 25-atom zero-fee Deposit held its Reserve at H77 and imported
the same original after writer handover at H81. The caller released continuation
at H82 with one optional Transfer already carrying a receipt and another entry
active or queued on the same validator. At H85 a genuine optional verifier job
overlapped at least 111.467 ms of local financial finalization and remained
active across the measured application's commit. The optional original received
`NOT_READY` at queue admission. Signed H86 authenticates the Deposit. The
observed native overlap uses the actual FinalizeBlock and commit timestamps
joined to the ordinary verifier's monotonic clock.

The retained wallet confirmed the exact Deposit and refused a duplicate. The
four writers and independent replay agreed on the twelve optional originals.
Four Transfers settled, four received `NOT_READY`, and four reached the
collector and exhausted writer capacity without a vote. All eight omitted
inputs were unspent and their outputs absent. Replay also verified the twenty
included ordinary Transfers across the trial, the exact fee group once, 17
atoms distributed and zero held. All four writers agreed at F115, authenticated
by signed H116. Genesis loading took 13.368 seconds and signed replay took
29.343 seconds.

| Signed interval window | Samples | Median and range in seconds |
| --- | ---: | --- |
| Warm idle H2–H10 | 8 | 12.342, 12.324–12.514 |
| Ordinary load and successor H16–H19 | 3 | 12.391, 12.287–12.556 |
| Full fee group H65–H67 | 2 | 12.445, 12.278–12.613 |
| Protected hold, handover and settlement H77–H86 | 9 | 12.342, 12.326–12.584 |
| Survivor quorum and measured reopen H107–H116 | 9 | 12.541, 12.470–16.811 |

The complete 115-interval series retains startup and five diagnostic stop
intervals of 189.468, 312.869, 249.903, 205.210, 592.522 and 672.968 seconds.
There were 1,978 resource samples across six controlled scopes. The kernel
recorded a peak of 780,959,744 bytes for the selected validator, leaving 15.27
GiB of its 16 GiB cap unused at that peak. No CPU throttling or OOM event was
recorded. Summed measured-process RSS peaked at 779,067,392 bytes and the
other observed trial processes peaked at 3,744,264,192 bytes. These are
independent sampled maxima. The collector's median and maximum overhead were
5.000 and 11.492 ms per sample. Timing gaps between diagnostic stops remain
outside the observed process-counter windows.

The selected validator gained 966,275 logical bytes, 1,318,912 allocated
bytes and 182 inodes over nine idle blocks from H1 to H10. Its live retained
footprint was 34,231,614 logical bytes, 128,004,096 allocated bytes and 5,877
inodes at F106. At F115 the live footprint was 36,088,244 logical bytes,
130,457,600 allocated bytes and 6,137 inodes. After shutdown it occupied
36,091,045 logical bytes and 53,104,640 allocated bytes. WAL allocation and
filesystem blocks explain much of the physical difference. The selected
20-block retention interval advanced at H99 from end H100 to end H120.

An original three-validator quorum carried H108 while the measured role was
stopped. Its replacement reopened the original private signing histories and
produced an independently verified canonical precommit at H115. The elapsed
time from the ordered stop to that signature observation was 97.33 seconds
with ordinary OS caches. Fifteen measured precommits authenticated loaded
heights, their validating successors and the reopened role. This is a warm
process-reopen result. Physical-fault recovery and long-run retention sizing
remain open.

## Operating limits and remaining decisions

| D05 decision | Existing proposal and tested configuration | Recommendation and condition |
| --- | --- | --- |
| Cadence and epoch | Authenticated 12,000 ms and five blocks. | **Retain** for the next synthetic selection. Compare signed intervals, including transition and process reopen, on the accepted X04 topology. |
| Operator resources | Eight logical CPUs, 16 GiB, 128 GiB dedicated SSD with 64 GiB and 65,536 inodes free, and separate provider and scratch placement. The proxy enforces the CPU and RAM slice and measures the shared filesystem and distinct worker roles. | **Retain** CPU and RAM as trial inputs. **Defer** a public operator minimum, dedicated-storage sizing and independent provider placement to the accepted X04 selection. |
| Block, wire and work | CEC checkpoint limits of 64 entries and 64 monetary operations, 1,048,576 public bytes and 2,000,000 work units with seven unit weights. Individual candidate and frame bounds are 67,000 and 131,072 bytes. CometBFT has a separate 2,097,152-byte block limit. H17 carried 10 entries and 41,296 raw native entry bytes. The H66 group used eight slots and 27.45% of the frame ceiling. | **Retain** the limits for further tests. The selected ordinary load reached admission pressure first. Measure the interaction of checkpoint, native block and mandatory completion budgets on a representative topology before freezing release limits. |
| Admission and verification | Ordinary admission selects 12 queued and one active, a one-worker verifier with one proof thread, and a separate one-permit fee collector. The ordinary queued byte and work budgets are 804,000 and 24,000,000. The active limits are 67,000 and 2,000,000. At 12 queued, bytes used 5.28% and weighted candidate work used 0.178% of their queue caps. | **Retain** the selected settings for the next synthetic test. The first typed refusal was at the ordinary verification permit. The fee collector remains a separate limit covered by S02. |
| Fees and exposure | Keep zero ordinary fees, NAM3 NoExpiration and inclusive ThroughHeight, and exact manual contribution approval under D07. The native fixture selects eight independent two-atom contribution approvals for one exact target and one target fee atom. | **Retain** the policy and eight slots. **Defer** numeric public defaults and X01 wallet acceptance. Prior S02/S03 evidence supplies the tested 256-block payer scenarios with limits of 2 atoms / 1 offer / 1 pending and 3 atoms / 2 offers / 2 pending. PNDR service fees keep their own policy. |
| Eligibility and issuance | A one-atom preliminary self-bond floor and existing compressed B08 synthetic vesting proposal, with 45 one-block tranches beginning at H1. The trial uses existing issued synthetic funds and preserves the genesis total. | **Retain** these as synthetic inputs. **Defer** public economics, issuer/inventory selection and production vesting. The trial does not select them. |
| Trust, evidence and membership | Five days of trust, six days of evidence and seven days of unbonding. The trial uses the original four-validator roster. | **Retain** the selected schedules, signed authority joins and original-custody recovery. **Defer** larger-roster capacity evidence. The 32-validator configured maximum is outside this trial. |
| Retention and operation | Path A retains exact native and financial history, terminal conditional bindings and private signing history across 20-block segments. Completion and free-space guards remain in force. | **Retain** the existing obligations and local start floors. **Defer** lifetime capacity and physical recovery claims to measured storage sizing, X03 commitments and T03 evidence. |

The selected descriptor admits Transfers, DPoS claims and administration,
FeeContributions, token Register/Mint/Burn/Rotate, Vesting and native Swap
operations under their own authority and proof contracts. Native rewards enter
through staking transitions. This trial selects the maximum three-input,
seven-output Transfer, ordinary one-input Transfers, a full conditional fee
group and a protected Deposit. Swap, issuer operations, other staking claims
and membership changes retain their own backend evidence. Funded claims can
carry a second proof. Swap carries an additional native-time and retained-input
check, and Funding reserves future resolution capacity. Issuer controls add
authorization and registry work. The applicable local coverage is in the
[retained backend cases](dpos-b10-backend-finish.md#current-evidence), the
[native Swap cases](dpos-b10-native-swap-admission.md#verification-and-remaining-scope)
and the [supply and vesting cases](dpos-b10-supply-vesting-admission.md#retained-result-and-exact-stopping-boundary).
Their representative loaded throughput remains unmeasured.

Todd owns selection of the exact next testnet configuration. The recommendation
retains the 12-second, five-block synthetic profile, an eight-CPU and 16 GiB
validator trial target, and the tested admission, fee and retention settings.
X01–X04 remain open, and X05 is inapplicable to this synthetic inventory.
T02–T04 and public activation remain separate.

[S04 support evidence](https://github.com/echo28303/cec-support/blob/codex/dpos/reports/CEC-DPoS/B10/S04/SUMMARY.md)
