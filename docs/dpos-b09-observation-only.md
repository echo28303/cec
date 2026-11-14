# B09-P2: observation-only initial synthetic-testnet scope

2026-11-14 UTC. **D01 Choice 1 APPROVED FOR THIS EXECUTION SCOPE.**
B09-P2 is authorized; implementation and verification acceptance are pending in
this note. **2 backend + 4 testnet outcomes remain until full acceptance.** This
amends only the initial synthetic-testnet applicability of B09. Original
accountable downtime, jail/unjail and original punitive acceptance are not
implemented or claimed.

## Owner decision and preserved history

Todd selected Choice 1 after the earlier rejection-and-hold:

> Let's create the zip and goal for choice 1, so we can complete B09.

Choice 1 means observation-first testnet with no automatic downtime punishment.
The bounded interpretation recorded by the B09-P2 owner-decision packet is the
current authority; no second D01 approval is needed. It supersedes the earlier
hold only for this named successor and release amendment. It does not change
[P1's counterexample or actual rejection](dpos-b09-accountable-liveness.md), adopt
QDT-1, adopt L01-C, or appoint a synchrony/time attester or receipt committee.
Original P1 findings, model, SUMMARY and the original 250-record A01 coverage
remain unchanged. Dated statements in those records describe their historical cut.

For this release there is no automatic downtime jail/unjail,
nonparticipation-based removal, downtime slashing, participation-based reward
reduction/forfeiture, heartbeat, receipt voting or synchrony attestation protocol.
Existing effective-power rewards and approved lifecycle controls remain. Inactive
effective stake may still receive its existing allocation while the chain
progresses; this is an explicit incentive tradeoff of this release scope.

Valid serious-misconduct evidence, its historical liabilities, Treasury rules,
tombstones and applicable exclusion remain independent and mandatory. Nothing
here waives proof/signature checks, owner/operator distinctions, current authority,
signing history, financial all-old/all-target handover, locks, original UNKNOWN
reconciliation or retained duties. A restart, timeout or fresh key cannot erase
an original signing or financial duty.

## Requirement applicability and amended dependencies

The original text and statuses stay in
[A01's historical audit](dpos-completion-audit.md#b09) and its original coverage.
The following is an explicit current-release applicability mapping, not a rewrite
or retroactive PASS:

| Original record | Initial synthetic-testnet applicability under Choice 1 |
| --- | --- |
| D28A / `decision:28A` — liveness measurement | Retain authenticated effective-duty observation, initial observation period and no invented halt samples. Use 1000/950 only as a labelled diagnostic reference. Accountable downtime attribution and punitive threshold qualification remain unimplemented/unclaimed and excluded from this release. |
| D28B.1 / `decision:28B.1` — downtime penalty | Automatic temporary jail, removal and associated reward cessation for nonparticipation are excluded and unimplemented/unclaimed. No downtime slash, confiscation or reward deduction is introduced; existing effective-power rewards remain. |
| D28B.2 / `decision:28B.2` — downtime unjail | Downtime cooldown, unjail request and punishment/reactivation lifecycle are excluded and unimplemented/unclaimed. No unjail endpoint or timer-derived right is added. Existing separately authorized lifecycle controls remain. |
| INV-25 — downtime no confiscation | Preserve the prohibition on invented monetary penalties. Its original approved-jail/effective-reward consequences are not implemented or claimed for this release; observations cause neither punishment nor monetary changes. |
| OPEN-12 — liveness evidence and thresholds | Original punitive evidence/threshold, one-hour clock and repeated-offense qualification remain unresolved, excluded from this release, and required before any separately authorized punitive activation. New observation semantics have their own acceptance below. |
| AT-24 — false downtime detection | Original native-integration/independent-replay acceptance remains unclaimed; its punitive acceptance scope is excluded. Separately verify that omission, late/missing data, warm-up and stalls never become assertions of individual fault. |
| AT-25 — jail and unjail | Original jail/unjail native-integration/independent-replay acceptance is excluded and unimplemented/unclaimed. Separately verify observation noninterference with rewards, eligibility, economics and authorized lifecycle controls. |

For **B10**, the B09 prerequisite is accepted B09-P2 observation-only backend
behavior and this explicit release exclusion, rather than an accountable jail/
unjail implementation. For **T02**, release acceptance consumes that amended B09
contract and separately verifies the selected observation/noninterference claims;
it must not mark original punitive AT-24/25 PASS. For **T04**, the readiness review
must carry this named exception and the selected evidence into the exact release
capability statement. All other B10/T02/T04 dependencies and owner gates remain.
The [dated current-scope audit override](dpos-completion-audit.md#2026-11-14-utc--current-scope-override-b09-p2-choice-1)
is the maintained navigation from the original plan.

## Read-only observation contract

The ordinary reader consumes bounded public history, public genesis/configuration,
a pinned native verifier and independently selected trusted chain/cut expectations.
It has no mutable ledger/writer, signing key, wallet or administrative-send handle.
A report cannot authorize admission, restart, signing, unjail or financial actions.
A failed observation makes the report unavailable; it does not create a new halt
or override independent native/financial safety failures.

For duty h, count the verified canonical successor h+1 LastCommit, with every
included Commit and Nil signature checked against h's exact historical roster and
stable CEC pool/key mapping from authenticated replay. Commit+Nil count observed
signing; Nil is not Commit voting power. Absent means canonical absence, never
individual fault, delivery failure or proved downtime. A separately valid omitted
vote or alternative RPC certificate cannot replace the canonical certificate.

The native verifier, replay and projection must share the same immutable checked
bytes/facts. Changed inputs/context invalidate reuse. No verify-then-reopen of
uncontrolled projection input, synthetic terminal successor, partial successful
helper output or untrusted report pin is accepted. Authenticate state F by its
required signed F+1 follow-on; duty h still requires its actual h+1 certificate.
No new block means no new sample, cooldown or observed time.

The bounded closed report must state observation-only policy; exact chain/genesis/
config/profile, verifier identity, terminal cut/hash/successor and covered duty
range; historical stable pool/key segments; Commit/Nil/Absent and eligible counts;
window denominator/completeness/resets; verification/freshness and report time;
and nonpunitive warnings. Release policy declaration is distinct from proving
runtime noninterference. Missing/gapped history is UNKNOWN/refusal, never zero,
Absent or no-duty. A short history is WARMING_UP, never threshold failure. The
1000/950 reference is diagnostic, not an uptime percentage or punitive parameter.
Rotation does not reset stable-pool continuity; only verified no-duty resets an
observation segment. A complete below-reference window grants no control authority.

Historical authentication does not prove currentness. Historical output must say
current=false; current output must satisfy existing trust/freshness enforcement.
Participation cannot establish local native/sync/signer/lifecycle or financial
readiness. Standalone output explicitly says NOT_OBSERVED for local service state.
Where available, separately authenticated bounded
[B07 health](dpos-b07-operator-service.md) supplies its own age/incarnation and
native/financial facts. Never infer financial readiness from native progress or
emit FINANCIAL_NOT_READY without that independent current source.

## Operator invocation and schema

The normal `cec-abci-node` build exposes one historical, read-only command:

```sh
cec-abci-node --participation-history \
  --genesis /public/engine-genesis.json --genesis-sha256 <expected-sha256> \
  --config-hash <expected-configuration> --profile /public/profile \
  --native-helper /pinned/cec-engine-observer \
  --blocks /public/blocks --height <F> --trusted-header /independent/header.json
```

Build the node with `CARGO_BUILD_JOBS=16 cargo build --release --locked --offline
-j 16 -p cec-abci --bin cec-abci-node --features pndr-local-network-candidate`.
The helper uses its distinct
[`abci-observer-participation-lock.json`](../artifacts/abci-observer-participation-lock.json),
not any old live/evidence pin. Reproduce it with
`scripts/abci-observer-build.py --isolated --b09-participation --candidate-lock
.local/<fresh-lock.json> --shared-build-root <reviewed-cache-root>`; its matching
locked binary SHA must equal the maintained lock before use. The builder also
builds the strictly test-only signed-public producer; operators use the ordinary
helper and node, never a Rust test target. Existing frozen roles stay unchanged.

This command supports the existing closed B03 authority-continuity profile,
authenticating 12,000-ms blocks and five-block epochs. It does not admit or launch
a network. The profile directory contains the existing initialization trust,
parameters, verifier and exact Cargo.lock; unsupported historical proof material
refuses without migration. Inputs require every block/commit from 1 through F+1
and the required changed-roster exports, with `1 <= F <= 4096`. This is a bounded
report implementation limit, not a changed protocol/history capacity. Gaps,
rewinds, malformed/extra helper-metadata fields, wrong rosters/context, malformed
signatures or missing successors fail without a new successful report. Errors go to stderr;
only a complete result goes to stdout. Preserve an earlier report separately if
redirecting output, and use a temporary output plus successful-exit rename when
replacing it in an operator script.

`--trusted-header` is the existing closed `cec-s07-independent-header-pin-v1`
public input format: schema, chain_id, engine_genesis_sha256, cec_genesis_hash,
descriptor, config_hash, local_profile, header_height and header_hash. Identities
are lowercase 32-byte hex, and the selected header must be exactly F+1. Acquire
these expected values independently of the history transport through the existing
trusted operator channel. Parsing a report or copying expectations from an
untrusted feed does not establish that independence. The command checks exact
chain/profile/genesis/configuration and F+1 hash after genuine replay.

The constructed closed report schema is `cec-dpos-participation-observation-v1`:

| Field | Meaning |
| --- | --- |
| `policy` | Declared initial synthetic-testnet observation policy, punishment false, runtime enforcement NOT_ATTESTED, grant_authority false. |
| `provenance` | Exact chain/network/genesis/config/profile/proof/verifier identities, F block/state hash, signed F+1 hash/time, report time and verification scope. |
| `coverage` | Complete verified duty heights 1..F; F+1 authenticates F and supplies duty F's canonical LastCommit, but is not itself counted. |
| `freshness` | Always current=false, HISTORICAL, latestness NOT_ESTABLISHED; current trust is not evaluated for current use. |
| `pools` | Registered/paused/retired facts at F, historical stable pool/key/power/no-duty segments, range counts, rolling diagnostic window and exact denominators. Powers use decimal strings; bounded counts are exact integers. |
| `local_service` | Native, sync, signer, lifecycle and financial are each NOT_OBSERVED. |
| `warnings` | HISTORICAL_OR_STALE, OBSERVED_ABSENCE_NOT_FAULT and INSUFFICIENT_WINDOW where applicable. |

No current mode, cached authority, expiry override or service-health ingestion is
implemented. Old authenticated counts stay explicitly historical regardless of
report time. Missing/expired trust cannot be used to claim currentness. Use B07's
separate authenticated `get_health.operator_service` view for current service
facts; keep its age/incarnation, stale UNKNOWN and financial readiness separate.

The reducer retains the existing rolling 1000 eligible samples / 950 observed
signatures as a named diagnostic reference. Below 1000 it emits WARMING_UP with a
null verdict. Authenticated no-duty clears the window (INACTIVE); rotation keeps
the same pool's window. Reports neither record a jail episode nor change rewards.
The [support summary](https://github.com/echo28303/cec-support/blob/codex/dpos/reports/CEC-DPoS/B09/P2/SUMMARY.md)
records actual acceptance results, retained refusals, role origins and publication.

## Review trigger, limitations and stopping point

After initial testnet operation, collect a small manual review record from existing
reports: verified coverage, sustained canonical absence, native stalls, power
concentration, financial handover blocking and local-availability/canonical-
participation discrepancies. These are evidence for a later policy decision,
not penalty thresholds. Revisit before mainnet policy selection. No automatic
future punishment, reward/exclusion alternative, calendar automation, permanent
abolition or mainnet deferral is selected; any future policy requires explicit
specification, authorization and verification.

Monitoring cannot restore missing quorum or a permanently missing financial
report. Public qualification T01–T04, B10 implementation, main adoption, activation
and mainnet policy are outside this task. **D04, final public D05 and unresolved
D07 remain OPEN.** Preliminary D05, synthetic-only D06, D02, D03, PR01-H and all
historical approvals retain their existing scope.

**Selected result (2026-11-14 UTC): B09 PASS — amended observation-only initial
synthetic-testnet scope; original accountable jail/unjail unimplemented and
unclaimed; 1 backend + 4 testnet outcomes remain in the amended plan.**
The normal command verified F14 with signed H15: 51 Commit, 1 Nil and 1 Absent
across 53 eligible pool duties, including key rotation and three authenticated
no-duty heights. Two identical-count queries, ten ordinary-command refusals,
sealed projection/replay equality, focused DATA/window/service checks and one
bounded independent review passed. This is compact signed-offline evidence,
not a live chain, full-window native campaign or public qualification.
Before this implementation/verification/publication, including the decision alone,
the count remained 2 backend + 4 testnet. Stop after B09-P2: B10 requires its own
packet/instruction.

Question/delete/simplify: reuse the native verifier, verified replay,
ParticipationWindow and B07 health contract. Add one ordinary read-only entrypoint
and bounded report; no second authoritative liveness journal, daemon, policy
engine, financial engine or new punitive protocol is required.
