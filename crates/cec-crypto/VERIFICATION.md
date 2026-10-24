# Process-local verification evidence

`NativeCrypto` owns one `VerificationService`. Legacy payments and the opt-in
PNDR public-payment format use the same worker gate, bounded cache, in-flight
map, waiter reservations and consensus priority lanes. Existing verification
entry points and feature/admission gates are unchanged.

Construction eagerly builds only the fixed Ironwood V3 verifying key. Genuine
checked startup and verifier paths do not initialize the private per-instance
`OnceLock<ProvingKey>`. Real proof builders share that key on first use without
acquiring a verification permit or cache lock. The first proving request pays
deferred setup (including repeated VK work inside upstream PK construction).
The `ProofStarted` mark follows initialization, so the proof span retains its
meaning; total build time and the preceding gap include first-use setup.
Intentional proving fixtures and startup workflows still initialize the prover.

A PNDR cache token is opaque and process-local. Only completion of the existing
native Ironwood proof verification, both individual action authorizations and
the binding authorization can create it. It stores shared canonical public
bytes, with no legacy `Bundle`, private delivery data or signing authority.
Legacy tokens retain their existing native bundle. The formats are distinct
variants and cannot convert into one another.

PNDR identity binds exact canonical bytes and the trusted `PaymentContext`
header, trusted genesis, PNDR descriptor identity and checked base
profile/verifier identity. Cache equality compares these values and exact bytes;
the digest is an index, not sufficient equality evidence. The service belongs to
one immutable native verifier instance. Caller-selected keys are unsupported.

Every PNDR invocation parses canonical public fields and validates the trusted
network/config/profile/fee/genesis context before looking up evidence. Current
root membership is also checked first, preserving its rejection precedence.
Cache reuse establishes no current spent-set, reservation, inclusion, delivery,
retrieval or spendability claim. Ledger/writer checks remain required on every
operation and after parent-state changes.

Only positive native evidence is retained. Failures preserve their format's
error detail, release resources and wake followers; panic cleanup publishes a
local execution error. Consensus followers of a queued admission job run their
own native check on the consensus lane. Oversized retained entries, bounded
cache/flight pressure and saturated waiters retain the existing independent
uncached consensus path. All paths call the same strict native verifier and use
the same worker budget. There are no detached workers or persisted cache tokens.

The crate-private test cold path bypasses both completed evidence and flights;
it still performs complete parsing, trusted-context and root checks plus strict
native proof/authorization verification under the shared budget. It is not a
public verification bypass.

`verification_stats()` counts PNDR requests, parse attempts and root/state
rechecks per invocation. PNDR parses once per invocation, so it does not add a
`cold_reparses` count. Each actual complete native job adds one `proof_checks`
and three `authorization_checks`; a failure may stop earlier. Hits and joined
flights do not add native checks. Durations measure monotonic wall time inside
upstream calls, not CPU time. Byte statistics conservatively charge service-owned
buffers/results; caller-owned inputs and pre-admission temporary parsing are
excluded, as documented by `VerificationStats::as_json()`.

Tests in `src/verification_pndr_tests.rs` map the affected contracts:

| Test | Assertion |
| --- | --- |
| `pndr_exact_identity_isolates_legacy_genesis_descriptor_and_verifier_even_on_collision` | Full byte/context/type/verifier binding, including forced index collision |
| `genuine_pndr_warm_cold_invalid_context_roots_and_eviction` | Real public vectors: cold/warm equivalence, actual proof/auth counters, malformed/mutated inputs, changed trusted context, current roots, mixed-format item eviction, byte eviction and independent recomputation |
| `genuine_pndr_singleflight_and_distinct_mixed_format_jobs_overlap` | Eight repeated real PNDR calls share one computation; distinct PNDR/legacy native work overlaps within the shared budget |
| `pndr_failure_and_panic_wake_followers_release_all_charges_and_retry` | Injected negative/panic completion wakes PNDR followers, releases permits/flights/waiters/bytes, and retains no failure |
| `pndr_consensus_queued_admission_fallback_keeps_priority_and_releases_charges` | Consensus retains FIFO priority over queued admission for identical PNDR input |

The two genuine native tests are ignored by default and must be explicitly
selected for qualification. Existing `verification::tests` retain default legacy
behavior, capacity, priority, cleanup, cold/warm and native-verification checks.
The eviction test reports two paired one-sample latency observations: the
existing item-eviction and byte-eviction verifier calls versus independent cold
calls for the same vector, service limits and consensus lane. Each path asserts
one actual proof plus three authorizations and identical public effects. These
are component verifier-call wall durations, excluding setup/startup. They do not
measure ABCI latency at the production 2048-entry limit or establish a latency
distribution.

Current committed spent-set/replay eligibility is covered at ledger/ABCI
boundaries, where committed state is available.
