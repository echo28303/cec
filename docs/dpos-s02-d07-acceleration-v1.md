# S02 synthetic candidate and manual fee acceleration

S02 implements Todd's November 20, 2026 D07 amendment for the inactive
synthetic testnet candidate. The owner-authored amendment is
`dda1be85ac237dd49c873270419ede921c9a87cb`. A fresh GitHub SSH read returned
the preceding source topic `9a569fac3374967b4bf97ce3d4d034818d8c1d03` and
support topic `d5d2950deaa00615a652a5ae9acb78e966eadc7f` at the start of
S02. The local owner amendment supplies the current D07 wording. [Owner
amendment](dpos-s01-owner-decisions-v2.md)

The semantic descriptor is `cec-network-dpos-s02-synthetic-candidate-v1`
with profile `cc84e4fa9855750ce4595327b35b96ad388183a94cb120fccc14502d6eb01ef4`.
Its distinct isolated permit, genesis, observer and private custody bind
12,000 ms blocks and five-block epochs. D04 retains recovery through the
original authorized custody, with B09 participation observation and D06
synthetic distribution. Earlier S01 signed evidence remains under the S01
descriptor and its historical fee exclusion. [S01 candidate](dpos-s01-candidate-v1.md)

Eligible ordinary Transfers can receive up to eight independently funded
CEC FeeContributions within the shared fee engine's limits. The supported
S02 wallet caller uses the enrolled protected payer. The wallet presents the
exact target and positive added fee for explicit approval. Ordinary fees
include zero. Advice can inform the choice while valid. Fresh offers follow
user-set total, rate, window and concurrent exposure limits, with absence of
policy refusing wallet admission. Protected accounting includes collectible
and uncertain originals alongside settled fees in the window. Authenticated
noncollection permits retirement. Existing approval, deadline, input
restrictions and UNKNOWN survive a lost response or a change to the limits.
The current authenticated candidate descriptor selects budget enforcement.
The protected writer also checks the wallet's network, configuration,
genesis, proof profile, and joint selection before applying it.
[Admission and handover contract](dpos-b10-conditional-admission.md)

Native validators authenticate the monetary proofs, admission permission
and historical target Reserve, then settle the ordered group atomically.
The wallet owns its private consent and budget. The direct native fixture
measures the shared engine with disposable independent inputs. The
protected-fixture selection binds the approved payer and service workers
and exercises the wallet policy at its owning interface.

The native SDK's `preview_command` retrieves the terms from the selected
wallet actor. A caller presents `ActionPreview::contribution_terms()`, which
includes the verified Transfer ID, proof profile and added CEC atoms. It passes
those same displayed terms to `approve_contribution` for a one-use grant.
The restored wallet SDK uses the same interface. X01 tracks acceptance of
the product's trusted caller and display.

The S02 protected wallet's local release route supports Transfer and
FeeContribution. Its permit selects the exact payer and provider workers,
and the same-pair restore checks the recovered writer's native-use guard.
Contribution confirmation and proof preparation use the payer's enrolled
protected change bundle. They verify its signed role, destination and
context, and respect any retained contact history and time floor. The
same-account handoff retains the signed bundle under the restored wallet's
protected record key before opening its actor. A certificate under a
newer roster leaves the original pending until the wallet selects
authenticated history that covers it. The owning read uses the pinned
node's retained certificate lookup and checks the exact original,
target, Reserve and group under that history. The S02 payer's isolated
archive verifier allows 24 GiB of tmpfs scratch. This fits the fixed
maintenance floor, two existing completion credits, and the bounded
archive during concurrent reservations and same-account recovery.
Publication over the checked S02 owner endpoint can use the time
remaining under its caller's original cutoff, bounded by the existing
600-second maximum. A missing reply after dispatch leaves the decision
uncertain.

## T01 development run

The selected development environment is Linux Mint 22.3, kernel 7.0.0-43-generic,
Ryzen 9 9950X with 16 physical cores and 32 logical CPUs, 123 GiB physical
memory, and WD Black SN850X NVMe with ext4. Four original validator processes
and their corresponding writers use isolated IPv4 loopback with the system
clock. X04 remains pending for a named representative home validator and
accepted public deployment environment. Concurrent development services and
system load are tracked with the observations.

| Workload | Question and minimum witness |
| --- | --- |
| Start and idle | Can one set of four live validators reach H1, H5 and H10 at the bound cadence, with signed history and financial readiness? Measure native bring-up and committed header intervals before proof preparation. |
| Payments and optional fees | Can independently funded fees reach the exact target once while ordinary and protected duties advance? Measure one eligible group, exact fee accounting, one omitted original, optional admission pressure and authenticated continuation after a cut. |
| State and restart | Which components grow with the measured selections and which dominate a process reopen? Sample allocated DB, WAL and retained-history storage and inodes, process RSS, FD, CPU and I/O. Measure one checked process reopen and independent signed-history replay. |

The controller composes the maintained A8 loopback launcher and S02-managed
roles. The shared conditional fee engine, native observer and protected wallet
remain the owning paths. This avoids a second fee engine, shadow financial
ledger or unverified clock. Storage samples describe the observed local
allocation and warm-cache cost. Hardware qualification, final public D07
numerical policy and final D05 approval remain pending.


## Protected selection result

The selected build executes source
`08882544e3374a30c7e6bb3d1f25cf4d510bd6eb`. The enrolled wallet refused
a missing policy, delivery without approval and a grant for a changed
fee. It verified the approved two-atom original after a lost reply and
kept its UNKNOWN receipt intact. The second client, reopened actor and
same-pair restored payer each refused an independently funded excess
offer. A separately approved policy change permitted a second,
one-atom offer.

The restored payer verified the second certificate at signed history
floor 50. The first offer and its unchanged target settled at H57,
authenticated by signed H58. The wallet recorded `VerifiedFinal` and
`RetiredUncollected` for the two originals and reserved principal fell
from 600 atoms to zero. Independent replay through F63 with signed H64
found one exact group, three fee atoms distributed once, zero fee holding
and the omitted input unspent. A survivor quorum signed H66 while a
validator was stopped. The same validator custody reopened and signed
H73 after 98.493 seconds with ordinary OS caches. All 51 live process
groups and 34 preparation groups stopped without force.

The protected journey used one continuously running provider coordinator
across the same-pair handoff. The pinned coordinator has no supported
restart path from the restored factors. The retained prior H105 and
H56 preparations preserve the original requests and staged evidence.

[Configuration proposal](dpos-s02-d05-recommendation-v1.md) · [S02 support report](https://github.com/echo28303/cec-support/blob/codex/dpos/reports/CEC-DPoS/B10/S02/SUMMARY.md)
