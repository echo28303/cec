# Efficiency 05: exact public-payment Publish references

Historical implementation/evidence note. [NAM-S11](../../cec-support/reports/CEC-NAM/S11/SUMMARY.md)
removes superseded monetary, recovery, swap and archive paths described here.
Retained results keep their original source/scope; use [current formats](current-data-formats.md)
and the [NAM contract](nam-contract.md) for supported execution.


This candidate starts from the frozen E03/E04 development snapshot at base
`23750dd3a8c6ef2c4cbf0a9f567f89f514dd7413`, including its 17 uncommitted public
source files. `.local/efficiency-05/FROZEN-BASELINE.json` binds that baseline.
The original E03/E04 checkout, main S25 work, and historical results are separate.
The selected design supersedes only the hypothetical two-reference analysis in
E04: payment reference plus complete inline RC is implemented here. The E04
historical byte table, source file and results remain intact.
This is a transport implementation and laboratory qualification slice, not a
network activation or wallet payment/finality claim.

## Selection and compatibility

The node runtime explicitly opts into the preferred libp2p request/response
protocol `/cec/v0/1/publish-reference/1`, followed by existing `/cec/v0/1`.
Generic `fixed::start` keeps the existing protocol alone. A new typed transport
API returns support from the actual authenticated, request-correlated response
stream. Existing `NetworkHandle::request` still returns the original bytes.
The Reserve request, signed vote, and ordinary complete Publish body are unchanged.
The reference magic cannot be a legal complete-body payment length prefix: its
first four bytes encode a length above the enforced frame/transaction bounds.

One collector operation owns a roster-bounded preference set. A remote peer is
added only after its genuine Reserve vote is verified for the selected complete
payment's transaction ID and the same response stream negotiated version 1.
Transaction IDs bind the complete public payment wire bytes for both ordinary
and PNDR public formats. No global capability/payment cache is introduced. A later authenticated successful
Reserve response negotiating only legacy support clears earlier eligibility in
the same operation.
A resumed operation with only a retained RC has no such preference evidence and
sends complete Publish directly. Exact receiver retries are supported, but
preference evidence is not persisted across collector operations. Recovery remains on its existing complete path.

Before writing a reference request, the transport independently requires the
current stream to negotiate the reference protocol. A peer restarted with only
legacy support receives no reference bytes; that existing attempt returns the
specific local `UnsupportedFormat` transport result. No handshake probe or extra
Reserve operation is issued.

## Reference and receiver behavior

The existing kind-3 body optionally contains the following envelope:

| Field | Encoding |
| --- | --- |
| Magic | `CEC-PREF` followed by zero |
| Version | little-endian u16, currently 1 |
| Selected transaction ID | 32 bytes |
| Exact public payment length | little-endian u32 |
| Exact public payment digest | SHA256 of the domain, little-endian u64 length, and complete bytes |
| Complete selected RC | existing u32-length-prefixed complete certificate bytes |

The digest domain is `CEC-PUBLISH-PUBLIC-PAYMENT-v1` followed by zero. The RC is
always complete and remains the exact certificate selected by the collector.
A receiver uses the existing local `ArtifactKind::Payment` API, bounded to one
result. It checks length, digest, selected transaction ID, and ordinary public
payment framing before calling the same existing `vote` / `writer.publish`
path. It never fetches another peer's artifact, regenerates a payment, substitutes
an RC, releases a reservation, or reconstructs signing history. Native proof
validation, current ledger checks, E03 exact verification reuse, durable signing
intent, immutable vote history, and exact retry/outbox behavior remain there.

Successful replies remain ordinary signed kind-4 Publish votes. Resolution
failures use the narrowly scoped kind-14 body: version u16, status u8, and the
existing public error code u16. Statuses are Unsupported (1), Missing (2),
Malformed (3), exact-byte Integrity (4), and Operational (5). Operational retains
ordinary readiness, signing halt, storage failure and other error codes. Failures
from the ordinary publication/signing call keep its existing error response.
Unknown-anchor handling still obtains its advisory hint on the existing worker.

## Finite failure handling

An authenticated correlated reference Missing response downgrades that peer to
complete Publish on the next already-existing collector round. Explicit scoped
Unsupported and a local current-stream `UnsupportedFormat` result also downgrade.
There is no immediate second request, additional round, Reserve retry, timeout
increase, fanout change, or quorum change. The original maximum three collector
rounds and transport deadlines remain. A Missing result in the final round has
no additional fallback allowance.

An absent response, timeout, malformed/corrupt response, correlation mismatch,
proof/integrity error, Busy, NotReady, SafetyHalt or storage failure never counts
as evidence of Missing. They retain their distinct error class and do not select
a complete-body fallback. Malformed transport framing maps to `Frame` rather
than the transient `Unavailable` class. Every fallback retains the complete
exact original public payment and the same complete selected RC. E04 receipt
relay and its separately bounded acknowledgement behavior are unchanged.

## Validation and measurement

The candidate adds the following focused coverage. Actual run status and retained
logs belong to the slice's final source-bound evidence; merely listing a selector
here does not claim a PASS.

| Selector | Claim |
| --- | --- |
| `publish_reference::tests` | Exact envelope/RC bytes, strict failure classes, operation-local preferences and latest unsupported response clearing prior eligibility |
| `publish_reference_protocol_negotiation_and_current_stream_legacy_fallback` | Actual authenticated fixed transport negotiation, legacy refusal before reference transmission, ordinary next complete request |
| `publish_reference_connected_collector_missing_uses_next_existing_round` (ignored) | Genuine n4/quorum3 Reserve and production collector, mixed supported/legacy peers, correlated Missing then next-round complete exact fallback; integrity/malformed/Busy retain reference; three-round exhaustion; next collector complete retry; no extra Reserve/request round |
| `reference_publish_genuine_durable_exact_retry_alternate_rc_and_gates` (ignored) | Genuine durable receiver, alternate valid RCs and signing/recovery/persistence gates |
| `full_publish_matched_first_and_exact_retry` (ignored) | Complete Publish control using fresh genuine fixture |
| `reference_publish_matched_first_and_exact_retry` (ignored) | Reference first Publish and exact retry, lookup/byte/accounting observations |
| `reference_publish_exact_encoder_legacy_and_pndr_public` (ignored) | Hash-bound actual public fixtures and exact production encoder sizes for both formats |

Setup/proof/build time is outside any reported Publish timing. A component or
handler PASS is not an integrated native network, signed block, recipient
spendability, or real-payment result. The connected collector uses real loopback
transport and durable writers, injects the explicitly scoped Missing responses,
and has no engine. No performance improvement is claimed without matched actual
measurements; byte counts include the reference request, complete inline RC,
response and, when applicable, the next-round complete fallback.

## Executed candidate checks

Candidate compilation used release, `pndr-local-network-candidate`, Cargo jobs 4,
and Rayon 2. The successful third compile used `--locked`; Cargo.lock SHA256
`abd95fad24f0afb005b32a1b9608175fa4d46b2b633f45c32dd1c9926a38a59a` matches
the frozen baseline. Two earlier compile failures remain in their original logs:
missing internal frame fields, then existing-test call/borrow compatibility
errors. They were corrected before execution; they are not relabeled as passes.

The canonical immutable artifact build is
`8651c866ad85c81d90348f3ba9efdc348618cbb6e377755ca41289d649ae5201`.
Its node test object is
`5e2e212d352cc97dddf67dea49cc64341985247730c76f4c65dea6a7e426265d`;
its network test object is
`2c3fe76ce0bf8b6a4e38f045b3d03fd8c386cce42f13d43924e55226d7c8b340`.
`CANDIDATE-COMPILE-SOURCE-v3.json` binds the 14 affected source/test/document
files at compilation; this final results section is a subsequent documentation
update and does not change the compiled production/test inputs.

| Check on immutable objects | Actual result |
| --- | --- |
| New fixed transport negotiation and malformed-response classification | PASS 2/2 |
| Existing fixed ACK authentication/correlation | PASS 2/2 |
| Updated legal wire-kind boundary | PASS 1/1 |
| Exact envelope, scoped failures, operation-local preferences | PASS 3/3 |
| Existing E04 receipt relay component/transport tests | PASS 5/5; public fixture encoder ignored 1 |
| Connected collector scenario with genuine writers | PASS 1/1 |

The connected scenario deliberately exhausts the first collector's original
three rounds and asserts its literal `UNAVAILABLE` outcome. Its remote Publish
requests comprise four references and five complete bodies. One of four
reference attempts receives the injected authenticated Missing; that peer then
uses complete bodies in existing rounds 1 and 2. Another peer receives exact
Integrity, Malformed and Busy results across rounds 0 through 2 and keeps its
reference preference. The legacy peer always receives a complete body. The
scenario observes exactly one remote Reserve per peer, three in total.

A new collector operation then retrieves the exact retained RC, starts with no
peer preference evidence, sends three complete Publish requests, and succeeds
through genuine publication votes and durable receipt retention. The first
faulted collector completes in 884,121,119 ns; the subsequent successful collector
completes in 22,202,309 ns. Setup/proof creation is excluded. These are different
fault/state scenarios, not a matched performance comparison.

The existing fixed counters observe 78,310 accepted sent frame bytes and 2,130
received frame bytes for the first collector; the second observes 58,623 sent
and 1,212 received. These totals include each operation's other peer phases,
including artifact queries, Reserve where needed, and receipt relay where
reached. They exclude TCP/Noise/Yamux and are not physical network-byte claims.
A locally refused reference on a legacy stream can be charged by the accepted
frame counter before its write is refused; that case has separate behavioral
coverage and is not part of these connected totals.

Retained local evidence is under `.local/efficiency-05/`: the three versioned
compile logs/manifests, `candidate-v3-artifact-build.json`,
`component-results.json`, per-selector logs, `connected-resource-sample.json`,
`connected-collector-result.json`, and `connected-collector.stdout.log`. The
resource sample observed no Cargo/rustc job at the connected run's start. All
owned loopback networks and handlers were stopped after that scenario. The
separate matched handler measurements and public-fixture encoder qualification
have their own source/artifact bindings and must be read with their literal
individual outcomes.
