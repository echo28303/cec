# Process-local verification evidence

`NativeCrypto` owns the current NAM verification service. It has no predecessor
payment/profile parser, bundle prover or embedded pre-NAM startup artifacts.
Orchard remains only for current seed/key/address semantics and canonical tree
field carriers; commitment hashing and monetary proofs use NAM.

The opaque checked operation is constructed only after current canonical decoding,
context/artifact and registry checks, and the selected monetary verifier when the
body requires a proof. Zero-fee controls retain their separate current signature
and registry checks. Conditional funding uses a distinct entry point: its proof
alone does not authorize standalone admission or establish group settlement.

Positive immutable proof evidence binds exact candidate bytes, bootstrap, genesis,
proof, policy and trusted artifact identities. Supported DPoS claims additionally
bind the compiled claim profile. Equality checks the complete key and bytes, not
only its digest. Every invocation checks current context, registry and root before
cache reuse. Spent state, issuer counters, exclusions, group authority, finality,
private delivery and spendability remain live checks at their owning boundaries.

The bounded worker gate, cache, in-flight map and waiter reservations share one
CPU budget. Consensus retains priority and an uncached progress path under cache,
flight or waiter pressure. Failure and panic release resources and wake followers;
negative results are not cached. No cache tokens persist or authorize signing.

`verification_stats()` measures actual proof calls separately from cache hits and
joined work. Durations are monotonic wall time, not CPU time. Retention accounting
conservatively charges owned buffers and shared results; caller-owned inputs and
pre-admission parsing are excluded.

`verification_tests.rs` exercises generic cache/resource/scheduling guards using
explicitly synthetic component DATA in a crate-private test-only evidence type.
It cannot construct a checked monetary effect. `verification_dpos_tests.rs` covers
current context/artifact keys and a focused genuine accepted claim with current
root and rebinding refusals. `tree_tests.rs` and `tree_pages.rs` compare current
NAM roots/witnesses and durable pages with the maintained NAM relation.
