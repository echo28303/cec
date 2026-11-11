# S07-P9: durable client continuity

This closed S07 DEVELOPMENT continuation retains local facts that constrain each
new P8 verification. Every invocation still supplies an independently authenticated
exact pin and runs genuine native/CEC replay. The guard is not a saved ClientTrust,
ledger, observation permit, pin authority or secure-clock service.

## Record and ownership contract

Use one owner-controlled Linux directory, mode0700, containing one stable mode0600
`lock`, one `selected` record and at most one bounded `stage`. Create refuses any
existing/partial path before sampling time, then verifies the independent pin,
P8 replay and client time before exclusive creation. A final exclusive create and
failed-verification existence recheck handle a competing creator. Existing paths
are never overwritten. Normal open requires the existing lock and record;
missing/corrupt/unsafe/locked state refuses without creating a replacement.

The record is version1: at most4000 payload bytes and4077 framed bytes, within the
4096-byte selected bound. The identical bounded stage frame permits atomic rename.
The frame has magic, previous-payload digest, length and SHA256 checksum. It
retains a checked revision, exact chain/native genesis/CEC genesis/descriptor/config/
local-profile identity, anchor height/hash/signed timestamp, the authenticated
application state height/hash (F=anchor−1), and committed local-time floor. Expiry
is always derived from the signed timestamp plus432000 seconds. The application
state hash commits the full state, including its tree root; fresh reports derive
root only from genuine replay. No keys, serialized verifier/replay, wallet state
or growing observation journal belongs in the record.

The lock inode is created only during fresh initialization and held through load,
validation, selection and final checks. Files are read through checked regular
no-follow descriptors with bounded reads. The parent is pinned and checked against
its configured identity. Renaming the selected record never replaces the lock.
Ownership, private permissions, framing/checksum and revision detect local misuse,
corruption and ordering errors; they do not authenticate against a malicious owner.

Selection writes exact candidate bytes into one stage tied to the selected record,
synchronizes stage/file and directory, then atomically selects and synchronizes the
new record and directory before acknowledgment. A pending stage is not silently
recovered by ordinary open. Explicit recovery must genuinely reverify its exact
anchor/state/context and can select only the identical staged candidate. A
contradictory candidate cannot overwrite or hijack it. Incomplete/suspect bytes
remain for diagnosis; no reset or one-shot fallback follows an I/O error.

## Guarded command and trust boundary

The P8 observation handler gains explicit `--client-guard PATH` selection alongside
`--s07-client-observe`. `--create-client-guard` initializes a fresh instance;
ordinary guarded use opens an existing instance. `--recover-client-guard` resolves
an exact pending candidate under fresh independent pin/history verification.
Create/recovery are mutually exclusive and require a guard path. P8 one-shot mode
without these options retains its documented restart limitation. Inside guarded
selection the guard is mandatory; errors never switch modes.

With no pending stage, recovery is an exact-selected-pin retry through normal P8
verification and refusal-floor persistence. Historical constraint recovery applies
only to an actual pending stage. For a newer recent independent pin, use ordinary
guarded open, not the exact-recovery switch.

The retained context is checked against the independently admitted S07 genesis
before recovery or mutation. A candidate must preserve the accepted header's exact
hash and signed timestamp and its F-state hash within genuinely verified history.
Same-height candidates match all accepted facts; lower heights and conflicts refuse.
A later independent pin cannot erase a known contradiction. The guard floor must
not exceed any valid local clock sample used by the operation. Each new invocation
reauthenticates the pin and reconstructs authority; record decoding cannot grant it.

Supply the same independent public profile/genesis/helper options as P8. For
example, in Bash, with independently selected genesis/config values:

```sh
public=(--s07-client-observe --profile /absolute/public-profile
  --native-helper /absolute/pinned-s07-observer
  --genesis /absolute/engine-genesis.json
  --genesis-sha256 "$S07_ENGINE_GENESIS_SHA256" --config-hash "$S07_CONFIG_HASH"
  --blocks /absolute/untrusted-public-history
  --client-guard /absolute/owner/client-guard)

# Fresh instance; the guard directory must not already exist.
cec-abci-node "${public[@]}" --height 1 \
  --trusted-header /absolute/owner-pins/header-2.json --create-client-guard

# Later normal invocation, including independent recent-pin rebootstrap.
cec-abci-node "${public[@]}" --height 2 \
  --trusted-header /absolute/owner-pins/header-3.json

# Exact staged H3 recovery, or exact selected H3 retry after an uncertain reply.
cec-abci-node "${public[@]}" --height 2 \
  --trusted-header /absolute/owner-pins/header-3.json --recover-client-guard
```

An expired exact recovery may select the historical constraints and return expiry;
then ordinary guarded open with a recent H8 pin (`--height 7`) can restore current
observation after genuine continuity verification. Neither input file creation time
nor recovery changes signed age. A create/late-use refusal may leave a selected
record or pending stage: keep it and use open/exact recovery as appropriate.
Partial/corrupt states are preserved and refused; there is no reset command.

Successful JSON uses P8's current `cec-s07-current-client-observation-v2`
report, including its public staking snapshots, and adds `continuity` with schema
`cec-s07-client-continuity-v1`, revision and `durable_time_floor`. The report is DATA;
the live guarded boundary, independent pin and genuine verification remain required.
S10-P1 changes neither version1 record bytes/schema nor the pin format. It derives
staking snapshots from each freshly verified sealed replay before the existing
observe clock sample; `finish` retains its post-durability recheck. Exact selected
and staged recovery reproduce the same staking cut/snapshots while valid report
time and continuity revisions may change. No guard stores or promotes the report.
The current focused signed checks are in
`cec-support/reports/CEC-DPoS/S10-P1/SUMMARY.md`.

## Finite clock and durability frontier

P8's exact rule remains `T <= now < T+432000`, including nanoseconds. The guard
tracks valid clock samples used during fresh verification. On a rejection before
selection, retain the prior accepted anchor and durably advance its floor to the
valid sampled frontier before completing that refusal. Invalid/rolled-back samples
never lower a floor or become a replacement clock.
Even an equal retained floor is resynchronized before acknowledging a completed
refusal, covering re-entry after an earlier uncertain directory sync.

On successful verification, obtain the P8 observation at evaluation time C. Commit
its complete accepted facts and floor C before releasing output. Then perform one
transient P8 freshness/rollback check S. If S succeeds, release the report evaluated
at committed C; S is a transient safety check and is not claimed durable. If S
refuses with a valid later time, retain the already selected anchor and durably
advance its refusal floor before returning the error. Do not resample indefinitely
after that refusal commit. Storage/uncertainty errors take precedence over claiming
that an expiry/other refusal frontier was durably retained.

A final output failure leaves the selected facts in place. Nothing rolls back a
successfully synchronized record to emulate an aborted transition. A crash has a
complete old/new selection or an explicit pending/corrupt refusal state. Exact
recovery preserves the original staged bytes and clock frontier. Expired staged
facts may be resolved as historical constraints but never grant current authority;
current output still requires P8 freshness and an independent recent pin.

This frontier records the reported evaluation/completed-refusal time. It does not
promise that every transient sample before a power cut survives, or that a
compromised OS clock is secure. Halted consensus does not stop local trust aging.

## Limits and preservation

Normal reopen detects stale/conflicting candidates and time below the retained
floor. With no pending stage, `selected` is the single retained semantic frontier:
restoring an older valid copy of that record alone is undetectable even if the
stable lock is unchanged. Owner-controlled retention excludes that rollback as
well as coordinated rollback/deletion, malicious administrator writes and a
compromised clock. Losing the whole instance cannot be distinguished from a
different explicitly fresh instance without external authority. No hardware
anchor or external service is appointed here.

## Focused verification and source map

The implementation is confined to the existing
[client trust boundary](../crates/cec-abci/src/client_trust.rs), its
[continuity coordinator](../crates/cec-abci/src/client_continuity.rs), the
[bounded file backend](../crates/cec-abci/src/client_guard_store.rs) and
[CLI dispatch](../crates/cec-abci/src/cli.rs). The backend follows the bounded-read,
stable-lock, exact-stage and synchronization patterns inspected in wallet
`private_authority_store.rs` and store `guard.rs`; their private APIs were not
imported or generalized. No wallet dependency, database or new dependency was added.

Historical P9 results before S10-P1: six focused cases passed: four filesystem DATA checks from the initial run and two
corrected continuity cases, including the real guarded-handler journey. Initial
six-case execution took44.03s; after review repairs, only the two affected cases
were rerun and passed in45.46s. One bounded independent review found two refusal-
floor gaps (existing create and selected-only recovery) plus overbroad rollback
wording; those are corrected and covered by targeted regressions. No remaining
material defect was identified in the reviewed scope.

The genuine journey reuses whitelisted PR01-H public signatures/history through
P8's public-material loader and a fresh application genesis per handler invocation.
All client/guard session state is destroyed and actual files reopened; this is
in-process restart simulation, not a separate-process power-cut qualification.
It covers H2 creation, H3 advancement/reopen, stale/conflicting pins, clock rollback,
completed expiry/refusal floors, H8 recent-pin recovery, post-selection failure
and exact staged interruption/recovery. Original public input hashes are unchanged.
No retained wallet/store or signing history is opened and no new proof, signature,
payment or service is created. Scripted time, pin-origin and fault order remain
COMPONENT/DATA assumptions. P8's unchanged five-day/F+1 evidence is reused rather
than repeating its matrix. Exact artifacts, commands and results are recorded in
the P9 support report; raw logs remain private.

Operational pin acquisition, secure clock provisioning, whole-device rollback
protection, wallet spending/UX and broader AT-41 qualification remain OPEN-10 work.
PR01-H, original economic/evidence clocks, H01, debts, reservations, exposure,
uncertainty locks and signing history are unchanged. L01 remains observation-only;
historical Z1/Z2 remain UNRESOLVED. This work does not activate public/native/wallet
services or authorize a successor.

Question/delete/simplify: reuse P8's sealed verifier and one-shot reconstruction on
every invocation. Avoid a session-resumption protocol, saved trust permit, database,
ABCI-to-wallet dependency, general persistence framework or unbounded journal.
