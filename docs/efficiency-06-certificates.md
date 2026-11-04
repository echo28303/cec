# Efficiency06: immutable verified certificate sharing

Historical implementation/evidence note. [NAM-S11](../../cec-support/reports/CEC-NAM/S11/SUMMARY.md)
removes superseded monetary, recovery, swap and archive paths described here.
Retained results keep their original source/scope; use [current formats](current-data-formats.md)
and the [NAM contract](nam-contract.md) for supported execution.


`VerifiedCertificate` remains an opaque successful-verification token. Its
private immutable payload owns the certificate, exact context and ordered roster
keys behind one `Arc`. Cloning a token, returning a positive cache hit, or retaining
a successful result in the cache shares that payload. No mutable access, public
constructor, serialization, or access to the `Arc` is exposed. Existing accessors
and Debug fields retain their behavior.

`Certificate::verify` still performs shape checks, canonical encoding and exact
context/byte cache matching on each call. On a miss it verifies every selected
Ed25519 signature strictly before constructing the token. The cache remains tied
to its authenticated roster. The token owns its context and ordered roster-key
binding; sharing neither broadens its authority nor authenticates payment monetary
validity. Payment/state checks remain the caller's responsibility.

Certificate bytes, signer ordering, quorum rules, malformed-input rejection,
verification counters, cache keys and eviction policy are unchanged. Cache limits
remain 256 entries and 2 MiB of the existing logical charge. Each entry is still
charged `2 * encoded_length + 32 * roster_size + 256`; sharing does not reduce that
charge or permit more entries. These counters describe cache retention, not total
process memory or allocations held by callers.

An existing caller's token survives cache eviction or roster destruction. Its
shared payload is released after its last owner drops. Eviction still makes the
next lookup take the independent cold verification path. There is no ownership
cycle back to the roster or cache.

The extended existing eviction regression checks shared identity, immutable API
values, lifetime and final reclamation alongside strict cold fallback. Existing
certificate, protocol, recovery and retained-public ledger tests cover binding
and downstream behavior. The opt-in `certificate_sharing_measurements` integration
test compares cold verification, warm verification and token clone/drop using
identical disposable Ed25519 fixtures against the frozen Efficiency05 baseline.
Allocation accounting and timing use separate passes; fixture creation, signing,
roster construction and reporting are outside measured regions. Results and exact
source/artifact identities belong to the isolated Efficiency06 evidence report.
