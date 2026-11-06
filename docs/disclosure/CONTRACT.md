# Selected-output disclosure — CEC-VIEW S01

`cec-disclosure` binds one private note opening to one output in a syntactically
valid current NAM `Kind::Transfer` candidate, under an independently supplied
expected `cec_nam::operation::Context`.

## Current record

`SelectedOutputDisclosureV1` encodes exactly these fields, with no optional data:

| Offset | Length | Field |
| --- | --- | --- |
| 0 | 8 | ASCII `CECVSP01` |
| 8 | 32 | Context.bootstrap |
| 40 | 32 | Context.genesis |
| 72 | 32 | Context.proof |
| 104 | 32 | Context.policy |
| 136 | 32 | Canonical Candidate::identity() |
| 168 | 2 | Output index, unsigned little-endian u16 |
| 170 | OPENING_LEN (currently 104) | Opening::encode() |

Total: `8 + 4 * 32 + 32 + 2 + OPENING_LEN`, currently **274 bytes**.
The current NAM opening owns asset ID (32 bytes), atomic amount (u64 LE), owner
(canonical field) and rho (canonical field). This crate reuses its codec and real
commitment arithmetic. No ticker or decimal display metadata changes those values.

Decoding rejects other lengths, tags/versions, trailing bytes, zero amounts and
noncanonical opening fields. There is no legacy conversion or fallback. A decoded
record is untrusted; its u16 index is checked against the actual candidate output
vector by the checker, not by a global-capacity check in the record codec.

## Check and claim

`check_candidate(disclosure_bytes, candidate_bytes, &expected_context)`:

1. Decodes the exact record through the current Opening decoder.
2. Uses `Candidate::decode`, including its current grammar and size bounds.
3. Requires `Kind::Transfer`; all control, supply, conditional contribution,
   DPoS claim and unknown operation kinds are refused.
4. Compares both contexts with the explicitly supplied expected context.
5. Compares `Candidate::identity()` with the disclosed transaction ID.
6. Selects the actual indexed output and compares `Opening::commitment()`.

Success returns only `OpeningMatchesCandidate`. Its private owned record retains
the exact checked context, transaction ID, output index and opening. Only immutable
access is exposed. There is no public unchecked constructor, deserialization of
success, caller-supplied success flag or mutable binding. Clones of the untrusted
record and changes to input buffers do not change the result.

The precise claim is: **the disclosed note fields match this output in these
candidate bytes, under the expected context supplied by this caller**. The caller
must obtain that expectation independently, rather than adopt the record's values.

This establishes no monetary-proof validity, acceptance/finality, owner control,
spent/unspent status, spendability, coverage/completeness or source legitimacy.
It is neither `cec_crypto::CheckedPayment` nor authenticated history. A sender may
know a recipient's opening without knowing the spending secret.

Candidate decoding treats proof bytes as opaque. A coherent fabricated candidate
with a matching real commitment can pass, including the tests' **nonempty opaque
placeholder proof bytes**. Those fixtures use a nonzero root and nullifier and two
distinct real commitments. They demonstrate **real commitment arithmetic with a
canonical candidate**, without proving a genuine settled payment. Changing candidate
bytes against the original record fails; coherently changing both sides can create
another matching pair with the same limited claim.

## Private data and scope

The record exports only context, transaction ID, selected output index and selected
opening. It includes no seed/spending secret, nullifier, delivery/recovery key or
key-association ID, grant credential, other private output, outbox or wallet archive.
The encoder requires all private opening fields; it invents none.

Record/result types have no Debug, Display or serde serialization that dumps private
fields in routine diagnostics. Error classes carry no input data. Both the nested
opening encoding and returned outer buffer use `Zeroizing<Vec<u8>>`; owned openings
retain NAM's zeroizing Drop. This is best-effort cleanup: compiler/allocator copies
and caller-owned borrowed input buffers are not guaranteed erased. Explicit export
or reading the opening accessor reveals private selected note fields.

S01 adds no view-key generation, encrypted envelope, wallet actor, policy engine,
consensus format or deployment. S02's authenticated-history extension will locate
the committed transaction through actual `VerifiedReplay`/`VerifiedIncremental`
authority and run this association check against authentic retained bytes. That
extension is not implemented here.

## Focused checks

Run `cargo test --locked -p cec-disclosure`. Tests cover the fixed wire format,
real commitment binding, every context component, exact candidate identity,
opening fields, actual output slots, malformed inputs, all current non-Transfer
kinds, the unproved-candidate boundary and immutable success construction/access.
All test data are synthetic. No native journey or monetary prover is needed to
establish this component's limited claim.
