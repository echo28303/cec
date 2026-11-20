# S01 inactive synthetic testnet candidate v1

The candidate selects the retained V2 ledger, native Guard and protected local
owner routes used by B10. The [canonical semantic descriptor](../crates/cec-core/src/dpos_s01_candidate.rs)
has profile `78234d4a98243889157f164ec6a870e1adf4c071a0a485a3ad8f792fcd0ce412`.
`GetNetwork` exposes the versioned capability on the selected loopback node.
The independently supplied genesis, descriptor digest, proof profile, resource
policy, isolated permit and executable identities bind each actual run.

The profile authenticates 12,000 ms blocks and five-block epochs for local
development. D05 numerical choices remain provisional through S02/T01. The
profile requires its own scope and private custody. Historical A6–A8 and earlier
B10 profiles keep their original identities, limits and evidence. Public
activation is disabled.

## Supported callers and refusals

| Capability | Owning caller and guarantee |
| --- | --- |
| Native progression and membership | Ordinary node/ABCI, guarded CometBFT and independent `ClientTrust` authenticate genesis, committed authority and actual follow-on headers. The isolated role layout starts with four original roles. The descriptor binds the authorized entrant's consensus, financial and administrator keys and its separate native successor. Other entrants and rotations refuse before admission. The entrant and successor use the same financial writer and stable slot. The [A8 membership record](dpos-b10-live-membership.md) documents the historical test of this topology. |
| Quorum loss and custody | The [D04 decision](dpos-s01-owner-decisions-v1.md#d04--open-31) applies. `GetHealth` measures coherent committed-height advancement separately from fresh synchronization and financial readiness. The 36-second progress observation reports `NO_RECENT_PROGRESS` after a coherent stall and emits one local alert. This observation alone leaves the cause unknown. Missing current trust, inadequate power and unavailable authenticated custody or handover information fence their respective effects. Restoration requires the original authorized custody and intact private history. |
| DPoS administration and claims | Local protected owner and signed control routes retain D02 decrease-only commission and [D03 original administration root](dpos-b03-authority-continuity.md#d03-owner-decision). Financial owner effects still use exact proof, authenticated current data and durable intent. Eligibility and maturity derive from committed state. Reserve, enrolled financial history, authority handover, realization, redemption and original continuations use the existing writer and retained reducers. |
| B09 participation | [Choice 1](dpos-b09-observation-only.md#owner-decision-and-preserved-history) selects authenticated observation with no automatic downtime punishment. Valid serious-misconduct evidence and its existing exposure, liability and exclusion rules remain enforced. |
| Ordinary fees and signed admission | NAM3 requires explicit `NoExpiration` or a positive inclusive `ThroughHeight` supported by the specific operation. The owner binds the choice and exact fee into the approved original and proof. `ThroughHeight` requires its exact committed admission entry before first Reserve. Earlier admission or retained partial duties can complete after that height. Explicit zero remains valid where allowed. See the [deadline contract](dpos-b10-admission-deadline.md). |
| External fee acceleration | Unavailable under [D07](dpos-s01-owner-decisions-v1.md#d07--open-18). Fresh wallet estimation, approval and contribution dispatch refuse. Node/peer requests, contextual contribution markers and fee groups with additions are outside this candidate. Ordinary groups with no additions retain the existing Transfer path. Historical private P4 and A8 conditional-fee originals retain their eligible contexts. |
| Synthetic genesis, issuance and vesting | [D06](dpos-b08-genesis-vesting-continuity.md) selects synthetic allocations. Existing supply, registry and vesting verifiers and consumption/accounting apply to the supported NAM3 native routes. No real inventory or mainnet claim rights arise. |
| Native swaps | The existing native-only route can use the NAM3 Funding, Claim and Refund relation at its verified local boundary. The original [P5 evidence](dpos-b10-native-swap-admission.md) covers its own selection. Provider-backed, external and protective/monitor routes require their own selected joins. |

## Path A operating contract

Operators retain exact authenticated native/public data from genesis and the
independent private signing, writer and protected owner histories. Retained
intervals extend via the authenticated transition and actual available bytes and
inodes. S01 selects the next interval from its authenticated predecessor and
native authority sets. Finalize and replay independently verify and retain the
selecting block with its actual native evidence. The historical empty-evidence
restriction stays on its original profiles. S01 authorizes its exact isolated
context with resource floors. The signed coordinate range and current native
time, proof, authority and admission deadline checks still apply. Full cold
validation and total retained storage can grow with history.
Bounded steps and current working data are separate from total work and total
storage. Unavailable resources, originals, current authority or required
history preserve obligations and can hold progress. The original [Path A
decision and adoption](dpos-b10-lifetime-decision.md) describe the assumptions.

The writer moves an exact settled dependency out of its active projection
after a completed all-old/all-target cut authenticates its inclusion. The
private archive binds the inclusion, dependency digest and historical duty
counts. The original journal, certificates and receipts remain available to
replay and exact lookup. A still-emittable vote, uncertain effect or incomplete
original keeps its active capacity allocation. Pending work, note capacity,
actual filesystem space, and native coordinate and file-size domains still
constrain progress. These are operating limits for the isolated candidate.

## S02 measurement and remaining external acceptance

T01 measures named representative hardware, cadence, proposal and queue
pressure, protected-duty progress, storage/inode growth and restart costs.
Measure current work, cold full audit and per-role frontiers separately. Keep
ordinary OS-cache measurements distinct from physical durability. Numbers from
A8's private permit and B08's local self-bond configuration are historical local
values. D05 freezes numerical release inputs after T01. T02 monetary/consensus
qualification, T03 signer/storage/trust assurance and T04 readiness remain
`NOT_RUN` at release scope.

| Dependency | Owner and acceptance still required |
| --- | --- |
| X01 | Wallet/desktop workstream. A trusted resident caller must present the signed deadline choice, including an explicit no-expiration option, display the chosen fee without increasing it, and confirm or recover the precise native original through protected custody. No signed default duration has been selected. A local quote expiry is a separate condition. |
| X02 | Explorer/desktop workstream. Authenticate selected membership, economics and uncertainty for the display. T04 owns the release receipt. |
| X03 | PNDR/wallet recovery workstream. Select actual providers and retention/availability assumptions, bind optimized executable provenance and prove the restored owner has compatible original private material and current history without the original validator. The isolated local staking caller carries no recipient or provider-delivery promise. |
| X04 | Node/network/release operations. Select the real hardware, storage/copy budgets, clocks, networking, authentication, abuse controls and artifact distribution and bind the T01 and T03 evidence to it. The current test transport is loopback. |
| X05 | Release applicability is `NOT_APPLICABLE` under synthetic-only D06. Distribution/custody operations own any separately authorized real distribution rehearsal. |

B10 remains `PARTIAL` pending its remaining backend checks and applicable X01
and X03 joins. The [completion audit](dpos-completion-audit.md) records those
dependencies and the later release gates.
