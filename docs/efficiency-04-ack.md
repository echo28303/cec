# Efficiency 04: validator receipt relay ACK v1

Historical implementation/evidence note. [NAM-S11](../../cec-support/reports/CEC-NAM/S11/SUMMARY.md)
removes superseded monetary, recovery, swap and archive paths described here.
Retained results keep their original source/scope; use [current formats](current-data-formats.md)
and the [NAM contract](nam-contract.md) for supported execution.


This source-bound wire amendment extends document 05 section 9 only for a
validator's response to receipt relay. The unchanged receipt is still verified
and durably retained before success is constructed. The ACK is transport
retention evidence from the authenticated responding validator; it does not
establish checkpoint inclusion, confidential delivery, recovery protection,
recipient retrieval, spendability, or accounting.

## Version selection and exact identity

The outer frame keeps wire version zero, network ID, configuration hash and
per-attempt request ID. Message type 5 accepts either:

* Legacy: the exact complete receipt, with its existing kind-9 full echo.
* Compact v1: ASCII `CEC-RACK` followed by NUL, `u16_le(1)`, then the exact
  complete receipt. This explicit request selects compact ACK v1.

The 9-byte magic cannot prefix a valid legacy receipt: its first four bytes,
interpreted as the receipt's first `bytes(T)` length, exceed the maximum allowed
frame size. Unsupported envelope versions are rejected. The compact envelope
is unwrapped before the existing receipt verification, native payment checks,
durable writer, and unknown-anchor hint path. It changes no receipt, payment,
vote, certificate, checkpoint entry, PNDR upload or protection encoding.

The new message type 13 is `RECEIPT_RELAY_ACK`:

```
u16_le(1) || u16_le(FINAL=2) || receipt_digest[32]
receipt_digest = SHA256(
    ASCII("CEC-VALIDATOR-RECEIPT-ACK-v1") || 0x00
    || u64_le(exact_receipt_byte_length) || exact_receipt_bytes)
```

The exact bytes include all payment and certificate framing, signatures and
subset choices. A transaction ID or a different valid receipt for that payment
does not match. The sender requires exactly version 1, FINAL, this digest and no
trailing bytes. Kind 9 is accepted only for a legacy request. Type 13 is accepted
only for a compact request. Types 6/7 artifact retrieval and 8/9 status retain
their existing full evidence. This amendment allocates type 13; current recovery
types 11/12 remain unchanged, and type 14 remains invalid.

## Authentication, retention, retry and old peers

The unchanged fixed transport authenticates the roster peer using Noise and
checks the expected PeerId, the pending request's fresh request ID, network ID
and configuration hash before returning any response to the ACK parser. The
digest does not replace these checks or introduce another signature scheme.

The receiver calls `DurableWriter::learn_receipt` on the exact unwrapped receipt
before constructing either success response. An invalid receipt, unready node
or storage failure produces no success ACK. Losing a response cannot undo the
stored receipt; a retry verifies and retains the same complete bytes and may
return the same digest. Full status and fetch stay available.

Old peers can parse the kind-5 frame, then reject the explicit envelope as a
malformed receipt. A new sender treats only an authenticated, request-correlated
kind-10 `Malformed` response to a compact request as unsupported negotiation.
`Malformed` is an existing overloaded code; a new receiver's own receipt rejection
can also select the safe full-receipt retry. A malformed ACK body, wrong digest,
wrong kind, missing response or transport failure never selects this fallback.
On explicit rejection the next attempt sends the unchanged legacy request and
requires the exact legacy full echo. An old sender still receives that full
echo from a new receiver. No capability is cached across peers or runs.

Each target retains at most three requests total. Rejection consumes an attempt,
so negotiation plus legacy success takes two requests, and negotiation plus
legacy Busy plus legacy success takes three. Existing Busy/NotReady/Unavailable
retry eligibility and finite jittered waits remain. Every request has fresh
correlation. A receipt whose envelope would exceed the existing frame limit
uses legacy immediately; limits are not enlarged.

## Byte accounting and reference Publish decision

These are complete logical CEC frame bytes, including the four-byte length and
83-byte header. They exclude TCP, Noise, Yamux, libp2p negotiation and native
engine gossip. Let P be payment bytes, C reservation-certificate bytes, V encoded
vote bytes, R complete receipt bytes, and k actual transmitted attempts to a
target. Exact encoders establish:

| Stage | Request | Response | Total per successful exchange |
|---|---:|---:|---:|
| Reserve | 91 + P | 87 + V | 178 + P + V |
| Publish (unchanged) | 95 + P + C | 87 + V | 182 + P + C + V |
| Legacy receipt relay | 87 + R | 93 + R | 180 + 2R |
| Compact receipt relay | 98 + R | 123 | 221 + R |
| Full receipt artifact fetch | 120 | 93 + R | 213 + R |
| Full receipt status | 119 | 93 + R | 212 + R |

Compact relay saves R-41 bytes per successful target exchange. With k successful
response transmissions including lost replies, totals are k(180+2R) versus
k(221+R). A response lost before dispatch is not counted as transmitted. One
unsupported negotiation plus a successful legacy exchange costs 367+3R bytes
(compact request 98+R, error 89, legacy request/response 180+2R). Per-payment
totals sum actual targets and attempts; quorum, node count, and receipt size
must be reported separately. The collector's local durable retention is not a
peer exchange. Engine submission remains `bytes(receipt)` and is excluded.

Reference Publish is deferred. For comparison only, assume a hypothetical
request with two domain-separated 32-byte exact-content digests, one for T and
one for the exact RC, with both objects already present and authenticated.
These are not transaction IDs and the format is not implemented or allocated.
A hit would cost 151 request bytes plus 87+V response bytes, or 238+V. A missing
object would return an 89-byte error and then require the unchanged complete
Publish exchange, totaling 422+P+C+V. Thus a miss adds 240 bytes over the full
Publish baseline; the speculative expected-byte break-even miss fraction is
(P+C-56)/(P+C+184), when P+C>56. No observed hit rate or throughput gain is
claimed. Cache retention, restart, hostile misses, availability dependencies,
and further negotiated wire formats would require separate qualification.
Compact relay avoids those new Publish dependencies and keeps its full receipt
in every relay request.

## Validation scope

`receipt_relay_tests` tests exact identity, version, kind, status, framing,
explicit unsupported fallback, injected retention-boundary StorageFailure,
and the production relay function over real fixed loopback transport with
one/two/three requests, loss and malformed responses. Fixed transport tests
exercise the production correlation predicate for wrong peer/request/context
and inject a wrong request ID through the real response dispatcher. Existing
nonmember transport rejection remains applicable.

The explicitly ignored
`native_compact_receipt_ack_durable_lost_reply_full_retrieval` case uses the
existing fresh genuine fixture constructor: fresh signing identity, wallets,
genesis, native proof, durable writer and real node handler. It tests first
retention, dropped successful response, exact retry, full status/fetch and legacy
echo, invalid receipt and NotReady. It starts no native engine. Actual device
write-error or power-loss injection is NOT_RUN; StorageFailure propagation is
tested at the production retention-before-ACK function boundary. Measurements
and command exits are retained alongside the task's support acceptance report.

The release test executable's actual encoders produced these rows for retained,
hash-bound E02 public fixtures. One receipt and one target are the denominator;
these are encoded sizes, not measured network delivery or throughput:

| Public profile | P | C | R | Publish request / response | Legacy relay request / response | Compact relay request / response | Saved per target |
|---|---:|---:|---:|---:|---:|---:|---:|
| Legacy | 9,257 | 234 | 9,737 | 9,586 / 188 | 9,824 / 9,830 | 9,835 / 123 | 9,696 |
| PNDR public | 7,936 | 234 | 8,416 | 8,265 / 188 | 8,503 / 8,509 | 8,514 / 123 | 8,375 |

One full retry would give Legacy totals 39,308 versus 19,916 and PNDR public
34,024 versus 17,274. Actual retry traffic depends on whether a failed response
was transmitted. Hypothetical reference Publish hit totals are 339 bytes for
both fixtures; missing plus full fallback totals are 10,014 and 8,693 respectively.

The fresh one-validator/quorum-one genuine handler fixture independently
produced P=9,257, C=106, R=9,481. Its actual encoders measured legacy relay
9,568/9,574 and compact relay 9,579/123. The successful response was discarded
after the first durable handler call, then an exact retry and complete status
and fetch succeeded. This direct handler case transmitted no peer frame and
started no native engine.

Execution evidence is in `.local/efficiency-04/`: `tests.json` records commands,
exits, execution duration and immutable executable SHA; individual logs preserve
literal assertions and counts. `artifact.json` pins node/network executables via
the canonical artifact store, with build ID
`c0c55eea9744789669914c35d716c7c3cc3ddc7e1557b8d5604f2aab8e996cb6`.
The build took 55.73 seconds, excluded from test execution times. Focused results
were PASS 5/5 relay tests, PASS 2/2 new fixed-transport ACK tests, PASS 1/1 existing
actual peer/nonmember test, PASS 1/1 explicitly selected public fixture frame
test, and PASS 1/1 explicitly selected fresh genuine durable handler test.
The initial relay selection reported its public fixture case ignored; that case
was then explicitly selected and passed, rather than counted as an initial pass.

The production relay test executed eight real loopback transport scenarios:

| Scenario | Requests | Outcome |
|---|---:|---|
| Compact success | 1 | PASS |
| Explicit unsupported then legacy success | 2 | PASS |
| Unsupported, legacy Busy, legacy success | 3 | PASS |
| Dropped first reply, compact retry success | 2 | PASS |
| Busy exhausts allowance | 3 | PASS; returns Busy |
| Wrong receipt digest | 1 | PASS; returns Malformed |
| Limit 89+R permits legacy reply only | 1 | PASS; selects legacy |
| Limit 94+R permits compact request exactly | 1 | PASS; selects compact |

Every transmitted request ID was distinct within its scenario. The small
synthetic transport receipt is 26 bytes and establishes behavior only. Its
logical sent/received byte pairs are respectively 124/123, 237/208, 350/297,
248/123, 372/267, 124/123, 113/119 and 124/123. The dropped-reply case counts
only one transmitted response; it must not be reported as two complete response
transmissions.
