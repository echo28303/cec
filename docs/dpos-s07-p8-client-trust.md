# S07-P8: five-day client trust for current observations

The closed S07 DEVELOPMENT reader now requires a recent independently configured
native header pin and genuine native/CEC replay before exposing a current
observation. This implements D30E.2's provisional 432,000-second client boundary.
Historical signed replay remains available with its historical meaning. P8 does
not integrate wallet spending or close OPEN-10's operational source/clock/UX work.

## Maintained consumer and exact state binding

`cec-abci-node --s07-client-observe` uses
[`NodeOptions::execute/observe_s07_with_clock`](../crates/cec-abci/src/cli.rs),
[`NamProfileFiles`](../crates/cec-abci/src/cli.rs) and the existing
[`ApplicationGenesis::load_s07_component`](../crates/cec-abci/src/genesis.rs).
This explicit reader checks the closed S07 descriptor, exact local profile,
compiled proof material, initialization/config/native genesis pins and S07 helper
identity. Writer/service options are refused. Generic service/public admission
is not enabled. `NamProfileFiles::load_application` retains its existing admission
routes; the explicit S07 reader selects the existing component loader beside it.

For `--height F`, the independent pin must name **native header F+1**. The
[`client_trust`](../crates/cec-abci/src/client_trust.rs) boundary calls
`VerifiedReplay::replay_until` through F and `verify_follow_on_until` through F+1.
The latter verifies the next signed header and its input against the replayed
F application hash. The reported state/hash/root remain at F; the anchor height,
hash and signed time belong to F+1. Replaying F alone authenticates its input and
execution, not ordinary signed authentication of its post-execution state.

Native verification uses the existing pinned executable, complete signatures,
historical keys/powers, header/part-set/context/time checks and full/suffix replay.
CEC execution uses the maintained evaluator. No new block parser, signature verifier,
network service or light-client protocol was introduced.

`ClientTrust` has private fields, no serde/Clone and no constructor accepting a
public `BlockEvidence`, ledger snapshot, cached root, JSON report or trusted flag.
Only its internal genuine verification paths create/advance authority. Its output
`CurrentObservation` is public report DATA: serialization creates no reusable
capability, signing permission or guarantee that F is the latest network tip.
A later caller must recheck a live authorization at its actual use boundary.

H01 retains its separate terminal convention: H authenticates ordinary H-1;
terminal H is verified-execution-derived and has no invented H+1. The new ordinary
reader cannot expose terminal H as F through a fabricated follow-on. Existing
terminal inspection stays separate. No frozen roster becomes current authority.

## Independent pin and clock inputs

The selected launch configuration must independently authenticate chain/native
and CEC genesis, descriptor/config/profile and compiled helper/proof material.
The owner must obtain the exact recent header height/hash through a separately
authenticated source, outside the history/RPC transport being evaluated. This
slice accepts that explicit owner-controlled public input; it does not deploy or
verify a witness service, physical acquisition procedure or multi-witness quorum.
Two RPCs agreeing on the same history do not supply independent trust.

A pin is a regular bounded JSON file (at most 4096 bytes, unknown/duplicate fields
refuse) with these exact fields; hash strings are 64 lowercase hexadecimal digits:

```json
{
  "schema": "cec-s07-independent-header-pin-v1",
  "chain_id": "<independently selected chain ID>",
  "engine_genesis_sha256": "<native genesis SHA256>",
  "cec_genesis_hash": "<authenticated CEC ledger genesis identity>",
  "descriptor": "<initialization descriptor pin>",
  "config_hash": "<authenticated configuration hash>",
  "local_profile": "<S07 local profile identity>",
  "header_height": 8,
  "header_hash": "<independently authenticated native header hash>"
}
```

Parsing a file does not authenticate its origin. Pin context must match the
independently admitted `ApplicationGenesis`; the exact header must then match
verified history. The parser never accepts an RPC's `trusted=true`, download time,
receipt timestamp or alleged application root as a substitute. No command creates
a trusted pin from the history it is about to authorize.

Production dispatch uses `SystemClock` (Unix local time). Trustworthy local time
and an uncompromised owner-controlled launch configuration are explicit security
assumptions. The Rust `ClientClock` seam permits deterministic test clocks; an
injected time or a functioning OS clock API does not prove clock security.

Let T be the verified F+1 timestamp, P=432,000 seconds and N local checked time:

`usable = valid(T,N,T+P) && T <= N && N < T+P`

Comparison preserves nanoseconds. Exact expiry is refused. Checked arithmetic and
the existing canonical timestamp range reject negative/malformed/overflow values;
a future anchor, unavailable clock and observed backward clock movement refuse.
There is no drift grace, wall-time substitution for consensus or imported-file age.
A halted chain still loses client trust as local time advances.

## Bootstrap, renewal, rebootstrap and restart

`bootstrap` requires the independent pin and verifies internally. Local time is
sampled before and after work; the verified anchor must be usable at both checks.
`observe` rechecks the clock and expiry when granting a result. Slow verification
cannot make an expired anchor current. Output reports the exact evaluation time
and deadline; it does not promise continuing validity after that check.

A live session's `renew` accepts a strictly newer header only while its **old**
anchor is still valid before and after work. It extends the sealed replay prefix,
checks the previously authenticated F+1 header is unchanged in that extension,
verifies the new follow-on and derives the new deadline from that new header's
own signed timestamp. No caller supplies a replacement ledger/prefix. An old or
unchanged root cannot gain a new age. If old trust expires during the work, renewal
refuses even if the downloaded candidate is recent. A later `observe` checks again.

`rebootstrap` requires another independently authenticated exact pin and genuine
verification. It can recover expired trust while retaining chain identity,
observed clock ordering and known fork facts. Older heights, a conflicting
same-height hash, another chain/profile and a new history contradicting the prior
authenticated anchor refuse. Expired old pins retain their old signed age even
when reimported; agreeing untrusted copies cannot refresh them.

The minimum CLI performs one independently pinned observation per invocation.
The Rust session API supports renewal/rebootstrap without persistent state.
Restart requires independent authentication again. There is no new trust database,
wallet/store migration or unprotected saved-capability reader. Cross-process/restart
clock monotonicity and rollback-proof checkpoint retention are not established;
a fresh independent pin cannot make a compromised local clock secure. Old public
history remains useful to replay but cannot by itself revive expired client trust.

The separately selected [P9 continuity guard](dpos-s07-p9-client-continuity.md)
adds retained anchor facts and a durable time floor across normal reopen. It still
requires independent pins and genuine verification; the no-guard P8 mode retains
the restart limits described above.

## Command and output

With the public profile directory's existing `initialization-trust.json`,
`nam-parameters.bin`, `nam-verifier.bin` and `Cargo.lock`, use:

```sh
cec-abci-node --s07-client-observe \
  --profile /absolute/public-profile \
  --native-helper /absolute/pinned-s07-observer \
  --genesis /absolute/engine-genesis.json \
  --genesis-sha256 <independent-native-genesis-sha256> \
  --config-hash <independent-config-hash> \
  --blocks /absolute/untrusted-public-history \
  --height 7 --trusted-header /absolute/owner-pins/recent-header.json
```

The pin above must name header 8. Successful JSON has schema
`cec-s07-current-client-observation-v2`, status
`S07_CLIENT_TRUST_VALID_AT_CHECKED_TIME`, complete chain identity, F state height,
state hash/root, F+1 anchor height/hash/time, `evaluated_at` and `expires_at`.
The S10-P1 extension adds exactly one `staking_authorities` object. Its
`pool_ids` is the complete strictly sorted registered public pool-ID list
(current admitted bound4096), including pools absent from authority sets.
`finalized`, `anchor` and `emitted` query the sealed replay's scheduler at F,
F+1 and F+2. Each snapshot has exactly `queried_height`, `effective_height`,
`snapshot_id_hex` and `powers`; each power row has exactly `pool_id_hex`,
`consensus_key_hex` and `power`. All new heights and powers are canonical unsigned
decimal **strings**; existing outer coordinates retain their types. IDs/keys are
full32-byte lowercase hex. Actual effective heights and identities are retained,
including legitimate repeated snapshots. Existing scheduler ordering, unique
pool/key, nonzero/aggregate power bounds and registered membership are enforced.

Projection finishes before the existing observe clock sample, adds no clock read,
and refuses the entire observation on a height mismatch, overflow or failed
lookup. It derives only from the sealed replay, with no owner inventory, claim,
plan, wallet nullifier association, custody path or recovery material. The F+1
header authenticates state F; emitted F+2 is its immutable schedule, not evidence
that block F+2 occurred. Absence proves only non-membership at that cut. No private
value, redemption eligibility or signing permission follows. Reports v1 and v2
are DATA and are both refused as independent pins; no report converter exists.
There is no `latest` assertion or persistent spending permission.

For historical S07 inspection, use `--replay --s07-development` with the same
public profile/genesis/helper/history options and the desired historical height.
It retains `VERIFIED_SIGNED_FULL_REPLAY` output and requires no recent pin; this
status is historical, even if the old history is fully valid. `--trusted-header`
is confined to the current mode. Current-mode failure propagates an error and
cannot fall through to historical success. Other profiles retain their existing
reader/service routes. No `--now` or trust bypass is exposed by the CLI.

Owning errors distinguish independent trust input, chain/context, conflicting
pin/rewind, malformed/unavailable clock, observed clock rollback, future anchor,
expiry and existing native/replay errors. The command needs no wallet secret,
recovery seed, signing record, database or service socket. Inputs/history remain
read-only; replay updates only its own in-memory ledger.

## Current S10-P1 verification

The fresh six-block signed offline COMPONENT and actual one-shot/guarded handler
checks are recorded in `cec-support/reports/CEC-DPoS/S10-P1/SUMMARY.md`.
They compare complete registered IDs and exact replay snapshots at5/6/7 at F=5
with fixture pin H6, including the reward-driven emitted change at7. This purpose-
required S07 fixture retains five-block epochs and scripted one-second blocks;
no native daemon or global timing change is selected. Scripted time and fixture
pin origin remain DATA assumptions. Historical P8/P9 binaries, proof/lock pins,
results and failures are not repinned or relabeled.

## Verification and remaining integration boundary

The focused checks and actual artifact identities are recorded in
`cec-support/reports/CEC-DPoS/S07-P8/SUMMARY.md`. Genuine signatures/native replay
and CEC state binding are distinct from scripted clock, peer-multiplicity and
independent-pin-origin COMPONENT assumptions. No five-day wait, new proof/payment,
validator/provider service or historical campaign is required for this boundary.

Historical P8 focused result (before the S10-P1 extension): **4/4 PASS**, comprising three DATA cases and one genuine
retained-history integration through public-material loading and the exact CLI
handler (30.60 seconds total runtime). It covers F/F+1, expiry at use and during
renewal, recent-pin recovery, clock/context/refusal cases and unchanged original
public inputs. One bounded independent read-only review found no material issue.

Future wallet integration must consume/recheck this sealed boundary when presenting
current chain-dependent values and before preparing/submitting a financial action,
with operational independent-root authentication and protected clock/restart
semantics. Those callers, full wallet UX, multi-witness threat qualification and
production clock security remain OPEN-10 work. AT-41 evidence is limited to the
closed-profile offline consumer demonstrated here, not general wallet/provider
acceptance or whole-S07 qualification.

PR01-H economics, original six-/seven-day clocks, historical exposure, debts, lag
rights, accepted reservations, uncertainty locks, ownership and tombstones are
untouched. The five-day gate is local client admission only. P7 stays complete at
its accepted scope, L01 remains observation-only and L01-C is not adopted. Historical
Z1/Z2 remain UNRESOLVED. There is no public activation, retained-store restart,
jail/unjail, new checkpoint authority or automatic successor.

Question/delete/simplify: reuse existing public-material loading, verifier, replay,
follow-on and checked timestamp representation. No second verifier, saved permit
format, durable trust store, refresh daemon or wallet path was added.
