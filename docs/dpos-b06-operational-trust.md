# B06 operational trust and native wallet admission

2026-11-13 UTC. **PARTIAL; 6 backend + 4 additional testnet outcomes remain.**
The native host now consumes genuine current-profile sealed trust for current
chain observations. Caller/actor dispatch guards are implemented and compile,
but the existing financial runtime does not admit this current profile. Actual
selected-wallet prepare/submit, admitted managed-actor expiry and recovered Start
remain unverified. This does not close B06 or whole X01. D04 remains OPEN.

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

A small `chain-trust-binding` stores only the selected host continuity path and
chain identity. It duplicates no accepted fork, anchor or clock floor. Initial
creation is selected explicitly and binding is committed only after verification;
malformed pins cannot poison enrollment. An existing binding with a missing guard
cannot become `Create`. Interrupted binding/guard selection stays guarded rather
than resetting. Old P9 exact staged-guard recovery remains the maintained recovery
mechanism. Local settings, historical inspection, allowed exact-original queries,
pause and cleanup retain their independent permissions.

## Financial and recovered caller wiring — implementation, not acceptance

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

## Reached evidence and limits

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
