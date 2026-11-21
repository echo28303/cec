# S02 D05 configuration recommendation v1

**D05_PROPOSED_NOT_FROZEN / OWNER_DECISION_PENDING.** T01 measurements are
`DEV_HOST` evidence from the S02 development workstation. The X04 deployment
environment and formal T01 qualification remain pending.
[S02 candidate and measurement contract](dpos-s02-d07-acceleration-v1.md)

The first native measurement used four original validators and four writers
on one Ryzen 9 9950X workstation with 123 GiB RAM and ext4 on NVMe. The
isolated network used IPv4 loopback and signed native headers with SystemClock.
Between H1 and H10, seven steady intervals were 12.334–12.408 seconds, with
a median of 12.343 seconds. The two longer intervals were 198.700 seconds
from the genesis timestamp to the first subsequent header and 194.752
seconds across the controlled process stop and reopen. Both remain in the
sample. At H10, the four-role cluster and controller used 2.96 GB sampled
RSS, 328 MB allocated run storage excluding executable objects, and 2,032
inodes. These observations include ordinary OS cache behavior.

The corrected node completed the same original fee group at H22. Its 7,872-byte
frame contained a 3,540-byte Transfer and a 3,612-byte contribution, each with
a 3,296-byte proof. Candidate-only weighted work was 3,550 and 3,625. The
shared group and checkpoint limits also account for framing, certificates
and other state work. Submission took 0.587 seconds at the node. Inclusion
was observed 11.303 seconds after submission began and its signed successor
at 23.567 seconds. The independent F22 replay took 0.859 seconds after
13.564 seconds of genesis loading. Three atoms were distributed once, the
fee holding was zero at the checked cut, and the omitted input was unspent.

The ordinary protected Deposit settled once at H30 with 25 atoms of principal
and zero fee. A new process using the same original validator custody
signed again at H41 after a survivor quorum carried H35. The restart and
signed-successor observation took 87.707 seconds with ordinary OS caches.
At H41 the run had 371 MB allocated, 8,238 inodes and 374 open file descriptors
across the measured processes. The four WAL files accounted for 295 MB
allocated with 4.37 MB of logical content. The snapshot reports both measures.

The final protected selection reached H1, H5 and H10 in 79.287,
128.763 and 190.591 seconds. Eight steady header intervals were
12.300–12.421 seconds with a median of 12.353 seconds. The longer genesis
interval was 188.377 seconds. The payer workflow peaked at 4.243 GB
sampled RSS and 425 open file descriptors. The two proof workers took
4.242 and 4.160 seconds. The winner's approval through verified
certificate took 148.020 seconds, including 49.439 seconds for signed
history reconciliation. The restored omission required its own 50.493
seconds of history reconciliation. Provider publication at that cut
took 2.076 seconds within an inherited 573.422-second allowance.

The exact 7,860-byte protected group settled at H57. Native observation
took 11.986 seconds and the signed successor arrived at 24.221 seconds.
Independent replay took 2.681 seconds following 13.333 seconds of
genesis loading. The wallet proved that its reserved principal fell
from 600 atoms to zero. The winner, with the target fee, distributed
three atoms once. The omitted input stayed unspent. The subsequent
validator process restart reached signed H73 from the same custody in
98.493 seconds with ordinary OS caches. The run used 414.6 MB allocated
storage, 11,955 inodes and 312 open file descriptors at that sample.

| Parameter | Recommendation and basis |
| --- | --- |
| Cadence | **PROPOSED** 12 seconds and five blocks per epoch for the initial synthetic testnet. The measured steady range leaves an observed 0.334–0.408-second per-header overhead on this host. Repeat the workload under the accepted X04 network before freezing either value. |
| Initial operator test envelope | **PROPOSED** validate a single validator on eight logical CPUs, 16 GiB RAM and at least 128 GiB of dedicated durable local SSD space, with 64 GiB free at the start of the selected test. Size memory to cover proof-verifier and replay bursts. Measure physical I/O with a separate provider host and a representative authenticated network and clock. S02 hosted all four validators together, and its sampled RSS includes shared process pages. The proposed SSD capacity is for the next bounded X04 test. |
| Block and wire bounds | **MEASURED** settings of 1,048,576 checkpoint/public bytes, 2,000,000 weighted work, 64 transactions, 67,000 candidate bytes, 131,072 frame bytes and eight conditional slots. The committed permission validated the future eight-slot envelope. The measured group used one addition. **PROPOSED** retain these ceilings for the next representative test and establish loaded physical headroom before release. |
| Verification and admission | **PROPOSED** start the next test with 12 pending requests and one collector per node, the current measured local settings. Two simultaneous real conditional requests produced one native BUSY reply. Native cadence continued while the writers deferred the optional work. |
| Fees and manual exposure | **PROPOSED** retain ordinary CEC fees including zero, NAM3 NoExpiration or inclusive ThroughHeight, and exact manual Transfer contributions through the protected payer. User-chosen total atoms, approval count, block window and pending limits apply before each new offer. **MEASURED** payer choices used a 256-block window with `2 atoms / 1 offer / 1 pending`, then a separately approved `3 atoms / 2 offers / 2 pending`. Use those choices as scenarios for the next representative test. Numeric public defaults remain **NOT_ESTABLISHED**. PNDR service fees keep their independent policy. |
| Eligibility and issuance | **PROPOSED** a positive one-atom self-bond eligibility floor for the controlled synthetic allocation, using the floor already exercised by the four-validator candidate. **PROPOSED** for the next bounded vesting test, origin height 0 and one block between each of 45 synthetic tranches, with eligibility at H1 through H45. The B08 fixture previously exercised this compressed schedule and verified zero issuance from delivery. Open-admission economics and a public vesting/issuance schedule remain **NOT_ESTABLISHED**. Bind the selected synthetic inventory, authorized issuer and vesting schedule in the release descriptor before its tests. [B08 fixture](dpos-b08-genesis-vesting-continuity.md#frozen-synthetic-fixture) |
| Trust, evidence and membership | **MEASURED** settings of five days of trust, six days of evidence and seven days of unbonding in the local profile. **PROPOSED** keep these values for the next synthetic test. Keep historical private signer slots, complete handovers, a recent independently authenticated header and original-custody recovery. The maintained profile bounds the active validator set at 32. S01 and A8 supply their original historical acceptance scopes. |
| Retained state and operational response | **PROPOSED** preserve the Path A history obligations with measured growth, free-space refusal and original custody under D04. Label 64 GiB and 65,536 free inodes as local run floors. The selected 24 GiB verifier tmpfs ceiling covers two full completion credits and the fixed maintenance floor. Measure higher concurrency separately. Permanent retention headroom and recovery after physical faults require the accepted deployment and T03 evidence. B09 participation remains observation-only. |

Terminal noncollection releases the omitted input after authenticated
reconciliation. An exact conditional binding and its duties still occupy
retained financial history. The proposed release needs a measured bound
for that growth. Completed handovers can archive unrelated settled facts
without removing those conditional bindings.

X01 owns the actual trusted product approval and limit-setting join. X02
owns the public operator display. X03 owns the provider availability and
retention commitment. X04 owns the representative deployment environment.
X05 is inapplicable to the selected synthetic-only distribution. B10
remains partial, with T02, T03 and T04 still separate.
