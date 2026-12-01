# B06 operational trust and native wallet admission

2026-11-13 UTC. **PASS at the selected B06 local scope; 5 backend + 4 additional
testnet outcomes remain.** The trusted native host, normal financial caller and
genuine recovered Start have adequate valid/refusal evidence. The original
operation retains UNKNOWN, its consumed slot and archived result across expiry,
reply loss, restoration and lifecycle changes. Chain trust, checked local admission,
financial readiness and user consent remain separate. D04 stays OPEN; whole X01,
public-native consensus and activation are outside this result.

## Native inputs and the narrow X01 contract

The existing trusted Linux Rust host owns `NativeWallet`, independent genesis and
pin expectations, credentials, sessions, lifecycle and the sole financial actor.
The renderer supplies choices and displays DATA; it cannot create trust through a
flag, report import, RPC agreement or serialized `WireAuthorization`.

`native_session::NativeTrustInput::new` takes an independently acquired exact
SHA-256 expectation, a bounded private acquisition description, candidate pin path,
selected verifier/helper, engine/history paths and retained continuity path/mode.
The independently selected `ApplicationGenesis` supplies the complete expected
chain/genesis/descriptor/configuration/profile identity. The digest and genesis
must be acquired outside the candidate pin/history before calling
`NativeWallet::provision_chain_trust(session, genesis, input, deadline)`. The native
configuration is a Rust input, with no renderer/IPC deserializer or fake-time knob.
Its acquisition description records a host assertion; that description itself
cannot authenticate an external source.

The host checks the pin's private parent and uses the maintained owner-only,
regular-file, no-follow/nonblocking bounded-read primitive (4096 bytes). It compares
the exact digest before parsing. Full pin identity and header hash/height must then
match native verification and complete CEC replay. Permissions and a self-computed
checksum alone do not authenticate provenance. Keep acquisition records private.
The host still assumes its external source is honest; no public checkpoint issuer,
distribution service, peer quorum or new signing authority was selected.

`ClientTrustProfile::CurrentDpos` selects only the exact authority-continuity
profile, with authenticated 12000 ms cadence, five-block epochs and 432000-second
trust. Historical `S07` dispatch and signed meanings stay exact. DposS06Local and
other profile/provider/network admissions are unchanged; public admission remains
disabled. The existing bounded, lossless F/F+1/F+2 projection is reused. Exposed
application state F is authenticated by signed header F+1, not an RPC tip.

## Retained state, clock and use

`GuardedClientTrust` retains the existing exclusive `ClientGuardFiles`, accepted
record and sealed replay. Only verifier-owned bootstrap/renew/rebootstrap creates
or advances that state. `observe` and `with_current` recheck freshness and retained
floors at use and persist sampled progress. A verified prefix is reused within its
session; display does not replay the entire history. Observation JSON and decoded
continuity remain DATA, without constructors for live spending permission.

Native production time is `SystemClock`. A private native wrapper also retains
monotonic elapsed time and the previous wall sample: backwards samples refuse,
and a held/slow wall clock cannot extend expiry within that session. RPC/consensus
time never supplies local wall time; economic clocks stay unchanged. No wallet
idle or absolute timer was added (`None` remains the policy).

The supported configuration assumes an uncompromised trusted native host,
trustworthy local wall time and preserved independent configuration/continuity.
Known lower/conflicting pins, stale facts, backwards time and missing/corrupt or
uncertain guards refuse. Deliberately rolling back every copy of host state,
independent expectations and clock together is outside this contract. Checksums,
encryption and another file on the same disk do not solve whole-device rollback;
T03 physical assurance remains separate.

`current_chain_observation` returns a current checked observation or a concrete
native trust error. It never invents zero balance/readiness. `renew_chain_trust`
requires the OLD anchor valid before and after verification; expiry requires
`rebootstrap_chain_trust` with another independently selected recent pin and full
replay. Known context/fork/time facts survive both paths. Refresh retires ephemeral
previews/approvals and queued epochs, without locking custody or changing any
money terms. Fresh trust cannot revive an old approval.

The installed payment owner may use an independently signed pin after an
explicit acquisition encounters concrete observation expiry. Recovery verifies
the candidate prefix and successor, enrolled checkpoint and any selected
funding-settlement successor before durable guard selection. The last checked
clock and signed continuity floors still apply on refusal. Replay and stage synchronization finish before the owner admits the atomic
guard rename under the live workspace, session and service deadline. A clean
refusal before the rename discards only that staged candidate. Currentness is
sampled again after durable confirmation. Grants issued under the earlier
chain epoch remain retired. Sync can catch up to the independently verified
private checkpoint, while incoming Discover requires the actor's exact current
cut before importing.

A small `chain-trust-binding` stores only the selected host continuity path and
chain identity. It duplicates no accepted fork, anchor or clock floor. Initial
creation is selected explicitly and binding is committed only after verification;
malformed pins cannot poison enrollment. An existing binding with a missing guard
cannot become `Create`. Interrupted binding/guard selection stays guarded rather
than resetting. Old P9 exact staged-guard recovery remains the maintained recovery
mechanism. Local settings, historical inspection, allowed exact-original queries,
pause and cleanup retain their independent permissions.

## Original B06 financial and recovered boundary — historical evidence

The selected current backend requires the same native authority and exact genesis,
F/state-hash/root snapshot. Managed delivery, IPC, actor execution, queued worker
selection/consumption and DPoS submission after provider readiness recheck it.
Private queue guards capture the original chain epoch; renewal cannot silently
revive staged work. A stale selection pauses new work while preserving pending
journals, original identifiers, UNKNOWN and input locks. Already admitted mutation
receipts are preserved if expiry occurs while replying; only current read
projections are suppressed. Lookup-first reconciliation remains required.
An exact user grant is still required in addition to current chain trust.

Manual lifecycle/configuration revocation drops ephemeral trust and invalidates
queued generations. Late verification cannot install into a revoked session.
Ordinary reopening starts without trust and must reacquire the independent pin and
verify against the selected continuity path.

`RecoveredMasterWallet::provision_chain_trust` and its native recovered adapter use
the same gate, compare the authenticated recovered account context and permit only
Open/Recover of surviving independently retained continuity. A destination may
enroll that path only after successful replay of its existing guard. Restored
custody/report/backup DATA cannot authorize Create, lower the floor, restore live
chain permission or reconstruct validator signing history. Actual recovered Start
and its provider/FENCE/current-writer obligations are still separate admissions.
These recovered and actor paths have compiled/static evidence only in B06.

The exact remaining boundary is in `OwnerRuntimeHandle` genesis dispatch,
`PndrOwnerBackend` staking dispatch and `DposOwnerContext::check_admitted_history`:
current authority-continuity lacks a supported runtime loader/admission route;
staking dispatch requires DposS06Local, and financial history admission excludes
the authority-continuity profile and requires network admission. Those guards were
preserved. A methods-only native session can display genuine current history, but
it is not an initialized financial account or a managed financial actor. No
unrelated downstream refusal was counted as positive trust admission/payment.
A concrete supported current-profile caller/admission join and genuine valid
prepare/submit/restore controls remain necessary before B06 can close.

## Original B06 reached evidence and limits — historical

The external ordinary-library test
`crates/cec-wallet/tests/dpos_b06_native_trust.rs` links normal wallet code with
`wallet-accounts-candidate,pndr-local-network-candidate`. Its producers include
existing public test fixture modules; it does not include wallet implementation
sources. Fresh purpose-bound signing custody is saved before use and the complete
init/H1–H6 requests/responses are retained privately. Six canonical signed offline
blocks use the exact current profile and 12-second spacing/five-block epochs.
Producer-authenticated expected pins are passed separately to the host before
candidate pin/history processing. This is an isolated integration-channel
assumption, not independently operated public distribution.

PASS at the reached scope: SystemClock F3/signed F4 display; valid renewal to F4/F5;
independent rebootstrap to F5/F6; wrong digest, symlink, wrong context/profile,
conflicting/rewound pin, redirection to missing/corrupt guard paths, ordinary
reopen and lifecycle refusal. The redirected paths refuse at the native path
binding; they are not fresh corruption-parser evidence. Unchanged P9 guard-file
corruption/refusal evidence is reused at its original component scope. Deterministic COMPONENT clocks on the same public prefix passed exact
five-day expiry, expiry across real renewal verification, recent-pin recovery and
persisted backwards-time refusal after reopening. No production clock was altered.
The existing normal-library password/CURRENT/approval/revoked-projection check
also passed.

The successful finite invocation took 7.432 seconds including owned-child cleanup.
Measured host stages were opening 228 ms, bootstrap/replay 98 ms, observation 1 ms,
renewal 49 ms and rebootstrap 175 ms. These are isolated measurements, not a
whole-run speedup or proving timings. The first fixture FAILED before H1 because
its old producer fixed genesis time at 100s/123ns. It is preserved; a corrected
fresh producer selected a recent test-only genesis time. Historical defaults and
production clock/configuration did not change.

NOT_RUN: otherwise-valid actual financial prepare/submit with valid trust,
approval-to-dispatch expiry, asynchronous financial/recovered Start controls,
restored-wallet positive admission and admitted pending-operation expiry. No
payment, financial proof, financial submission, live validator or PNDR campaign
was performed. B03/B05 instances, pending cuts, coverage and historical reports
remain untouched. See [B06 summary](https://github.com/echo28303/cec-support/blob/codex/dpos/reports/CEC-DPoS/B06/SUMMARY.md)
for executed artifact identities, failures, review corrections and publication.

## F1 follow-up — admitted local financial integration

The F1 implementation adds one fresh local route under
`.local/dpos-b06-f1/financial-01`. The matched descriptor
`cec-network-dpos-b06-f1-local-v1`, authorization
`cec-dpos-b06-f1-local-network-authorization-v1` and binding
`cec-dpos-b06-f1-binding-v1` retain the existing authority-continuity economic
profile, 12000-ms blocks, five-block epochs and five-day trust. No S06 identity is
substituted. `dpos_b06_local()` identifies this exact descriptor; financial
admission still requires its checked local permit. The original current component
descriptor remains unadmitted. This follow-up supersedes the implementation-gap
description above only; the original B06 results and failures remain historical.

The permit joins the authenticated genesis, descriptor, configuration, resource
policy and node identities to one protected `vault/account`, the intended
`recovered/account`, endpoint `p` and the existing fixed worker roles and pins.
The exact loader, backend, owner-history, provider and recovery consumers share
that selection. Crossed historical permits, foreign roots, incompatible workers
and missing selection refuse. `ClientTrustProfile::B06Local` additionally requires
this checked admission and genuine independently pinned replay. Chain freshness
cannot appoint a provider, account or writer; the permit cannot replace freshness
or user consent. Historical `CurrentDpos` and `S07` trust dispatch stay distinct.

| Input owner | Required check | Actual consumer | Refusal boundary |
| --- | --- | --- | --- |
| Trusted native host: full genesis/local permit | Exact B06 descriptor, authorization, configuration, resources and roots | Loader, runtime, backend and owner-history dispatch | Missing or crossed selection cannot admit the component profile |
| Protected account/catalog | Original account/session, backend and fixed worker/context bindings | NativeWallet opening and provider/worker connection | Foreign account, endpoint or worker refuses before authority |
| Independent native pin/continuity | Digest before parsing, complete F/F+1 replay, five-day freshness and durable floors | Chain display, actor startup, prepare and effect dispatch | Stale, conflicting, rewound or backwards-time input grants nothing |
| User | Exact current preview, approval and queue epoch | Managed client/IPC and financial actor | Refresh cannot revive an old approval or queued generation |
| Authenticated saved material/current writer | Kit, policy, FENCE, exclusive writer and surviving independent continuity | Real recovered handle and Start | Backup assertions cannot create continuity or live trust |

The normal Node financial snapshot mode opens the original durable CEC writer,
real peer transport, API and receipt collectors. Its typed native configuration
selects an immutable `independent-pin-H.json` with a separately expected height
and digest. A process-local `ClientTrust` verifies F/signed F+1 with `SystemClock`
and compares the exact original writer state and context. Startup uses the native
parent's remaining bounded verification allowance. This mode opens no ABCI
listener, starts no live Comet synchronization and submits no consensus entries;
health reports `consensus_ready=false` and identifies signed-history readiness.
Financial acceptance, receipt publication and confirmed inclusion remain separate
claims.

A transient native callback is mandatory for B06 financial writer authority after
every create/open. The Node binds only its checked selection. The writer invokes
it after proof validation before durable intent, immediately before signing and
at current vote emission, including cached votes and continuation signatures.
The callback checks the passed locked ledger without reacquiring the writer lock.
Signed-effect records remain durable before a late expiry refusal; existing
receipt lookup, UNKNOWN, reservations, locks and exact-original reconciliation
obligations are preserved. No serialized flag restores this authority.

The native wallet's existing durable continuity remains the single accepted-fork
and time-floor owner. The Node adds no continuity database. Recovered Start still
requires authenticated saved material, surviving independent continuity,
FENCE/current-writer checks, fresh trust, policy and consent; backup assertions
cannot authorize Create or restore live authority.
The selected B06 recovery is the original-vault SavedKit route. The authenticated
source custody selects the exact destination/coordinator pair; native consent
captures the destination identity. A retained authenticated marker-only setup root
continues the same not-yet-started reconstruction without resetting custody.
Imported/journal states retain their normal resume checks. B06 independent master
recovery remains refused, and historical master recovery keeps its safeguards.

**F1 financial acceptance: PASS at the selected local scope.** An ordinary linked
NativeWallet caller completed real Prepare, proof/protection and one actual local
Submit. Real actor expiry, post-effect reply loss with original UNKNOWN and
consumed-slot retention, H12 scripted inclusion authenticated by H13, zero-fee
accounting and source confirmation passed. Actual saved-kit/current-writer recovery
and recovered Start then passed under fresh H14/F13 trust. No-trust and expired
Start refuse; refresh retires old consent. Original UNKNOWN, consumed continuation
slot and result are archived byte-exact, and duplicate submissions acquire no jobs.
**Full B06 PASS leaves 5 backend + 4 additional testnet outcomes.** Public-native
consensus, public activation and later outcomes remain unselected.

B06 uses the existing checked publication transport with the remaining inherited
parent deadline inside its unchanged600-second ceiling. Historical constructors
retain their original admission floors. Completed recovery opens the exact
reconstructed keyring under a permanent same-Authority ReadOnlyOpen restriction,
checks clean private/history duties and audits the genuine store/view before
issuing the restored selection. It does not rerun history publication. New private
page roots are0700; existing loose directory metadata still refuses.

The live coordinator is a separate launch artifact from the seven enrolled workers.
Its exact B06 restart join verifies the signed FENCE, both saved successor credentials
and scopes, and the original staged parent/archive/request. It preserves old writer
captures and adopts existing authority without minting another FENCE. Original worker
pins, kit, permit and protection context remain unchanged.

Recovery24's actual native test passed all assertions in103.90 seconds
(106.615 seconds including runtime startup/cleanup). The original H12 action remains
a single actual local submission; H13 authenticates its scripted inclusion. One
empty H14, created with retained complete signing custody after completed recovery,
authenticates recovered state13. All original50 decision files remain byte-identical;
only the zero-sign rejoin and H14 add four files. Production time stays SystemClock;
only the final private expiry control uses the existing test seam and retains its
future floor. No wallet timer policy changed.

The ordinary financial caller and private expiry/recovered integration retain distinct
actual compilation origins. Recovery24's successful exit and exact final result were
recollected read-only after a stdout-marker collector bug; no runtime, signer or
financial operation was rerun. Owned processes and sockets were reaped, and private
custody/decisions/continuity remain retained. The complete failures, checks, role
provenance and publication are in
[FOLLOWUP-01](https://github.com/echo28303/cec-support/blob/codex/dpos/reports/CEC-DPoS/B06/FOLLOWUP-01.md).

The B06 same-original correction consumes one archived continuation slot after
fresh exact consent. The real submission job queries the exact remote original
before sending: pending, completed, unavailable or malformed status prevents a
send. An empty UNKNOWN status does not supply authority; local admission, native
trust, custody and the approved archived slot remain mandatory. LookupPlan may
project validated encrypted late sidecar DATA when publication was refused, and
`submission_storage` distinguishes that DATA from an archived result. Queries do
not write an archive or turn a missing restored sidecar into clean eligibility.
