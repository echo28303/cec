# Selected-output disclosure — CEC-VIEW S01–S02

`cec-disclosure` provides two distinct claims for one private note opening:
syntactic association with a current NAM `Kind::Transfer` candidate, and an
authenticated receipt for that output in an independently selected history.
Both use the unchanged S01 record below.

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

## S01 association check and claim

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

## S02 authenticated receipt

`verify_receipt(disclosure_bytes, &VerifiedReplay, &ApplicationGenesis)` returns
an opaque immutable `AuthenticatedReceipt`. The concrete full replay is the only
history authority. No raw Ledger, caller-supplied root/path, deserialized public
`BlockEvidence`, cache row, trait implementation or success flag can substitute.

The verifier selects initialization trust independently of the disclosure exporter:
complete engine-genesis hash, NAM genesis trust, descriptor/configuration, compiled
NAM proof artifacts and the pinned native helper. It loads the expectation through
production `ApplicationGenesis::load_nam` (or its maintained cancellation/deadline
equivalent), and authenticates history through production `VerifiedReplay`.
Comparing values does not itself create external trust; an exporter cannot appoint
its own anchors merely by packaging them with a disclosure.

The receipt operation checks the replay's engine-genesis hash, initial application
state hash, core ledger context and genesis hash against the independent
expectation, and requires the replay descriptor's NAM context to match the expected
descriptor's NAM context. The latter supplies the expectation to S01. The NAM
bootstrap/genesis/proof/policy context and the core network/configuration/profile
context are distinct and are both retained in the result.

Let R be the replay ledger's authenticated native height, F = R - 1, and h the
selected Transfer's committed height. Require **R >= 2 and 1 <= h <= F**. In
particular, a Transfer in the last replayed block h = R requires a signed successor
before it can receive this stronger claim. Header R carries the previous
application hash; production replay compared it with the computed application
state at F before applying block R.

The cut hash comes from this opaque replay's own block evidence at F (checked
1-based height/index), and the anchor hash comes from its block at R, checked
against `native_tip()`. The ledger itself is at R: its state hash, root and spent
set are post-R values and are never presented as the state at F. S02 needs no root
or spent snapshot at F.

The verifier finds the actual retained `CommittedPayment` by transaction identity,
requires its monetary verification evidence, and runs the S01 checker against its
exact checked bytes under the independent NAM context. It checks the ledger's
applied height/index, requires h <= F, and computes the selected global append
position from `first_position + output_index` with checked arithmetic/conversion.
The selected output must agree with the retained checked monetary output and the
replay ledger commitment at that exact position. Commitments are append-only, so
reading that selected position at R remains valid for an output committed at
h <= F. The unchanged proof is not verified again: replay already established
monetary validity, admission and application of these exact bytes.

The result owns the checked S01 disclosure/opening and retains the commitment,
committed height/index, absolute position, included native block hash, cut F and
its computed state hash, anchor R and its block hash, engine-genesis hash and core
context. Fields are private with immutable getters; there is no unchecked public
constructor, deserializer, mutable getter, general receipt serialization or
free-standing success flag.

The precise stronger claim is: **under the verifier's independently selected CEC
initialization, these disclosed note fields match this output of the monetary-checked
ordinary Transfer at transaction location h/index and append position p. That
operation was accepted in the verified history through cut F, whose application
state is covered by authenticated native successor R.**

This does not establish the discloser's identity, sender role, owner-secret
knowledge, source-of-funds legitimacy, absence of other transactions/wallets,
coverage/completeness, unspent status, spendability, balances, freshness after F or
universal network observation. A sender may know the recipient's opening, and a
valid receipt remains valid if the note was later spent.

Bounded errors distinguish association/encoding refusal, history mismatch,
transaction missing from this supplied replay, successor required, missing
monetary evidence, inconsistent location/anchor and arithmetic failure. Errors
never include opening bytes or private fields. Missing here means absent from the
supplied replay, not absent from every history or future block.

### Portable evidence dependency

The 274-byte record alone remains insufficient. An independent verifier also needs
independently selected initialization/helper/artifact trust, the public native
blocks/commits and CEC contents through R, and successful current production replay
authentication before calling `verify_receipt`. Public evidence from an exporter
is untrusted input. This slice provides no succinct stand-alone consensus proof
and does not automatically fetch from disclosure-controlled locations.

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

S01–S02 add no view-key generation, encrypted envelope, wallet mutation, policy
engine, consensus format, proof relation or public activation. S02 uses one
concrete full-replay backend, without incremental adapters or a new history-token
framework. S03's owner export/independent CLI and later owner-control,
nullifier-bound spent-state and scoped audit keys require separately selected work.

## Focused checks

Run `cargo test --locked -p cec-disclosure`. Tests cover the fixed wire format,
real commitment binding, every context component, exact candidate identity,
opening fields, actual output slots, malformed inputs, all current non-Transfer
kinds, the unproved-candidate boundary and immutable success construction/access.
All test data are synthetic. S01's placeholder-proof fixtures establish only its
limited claim. S02's focused integration additionally loads production genesis,
authenticates signed native history containing a current real NAM Transfer proof
and its signed successor, checks exact result metadata, and exercises successor,
independent-history, selected-output, fabricated-pair and native-tamper refusals.
Compile-fail examples enforce private construction, immutable opening access and
the concrete history authority. These are local cryptographic integration checks,
not live-network liveness, DPoS qualification or public activation.

The genuine test is ignored by default because it derives current artifacts and
generates a real monetary proof. Build the separate test-only native wrapper with
the pinned Go toolchain and matching engine module from
`artifacts/abci-engine-lock.json`. From that engine module, with
`CEC_VIEW_SOURCE` set to the absolute source checkout, run:

```sh
go test -p 2 -trimpath -mod=readonly -c -o "$CEC_VIEW_SOURCE/.local/view-s02/native-fixture.test" "$CEC_VIEW_SOURCE"/tools/engine-observer/*.go
```

Use the maintained Go cache/toolchain settings when available; this command does
not build or replace the production observer. Then, from the source checkout,
select the actual pinned production observer and the separate fixture binary:

```sh
CEC_VIEW_NATIVE_FIXTURE="$PWD/.local/view-s02/native-fixture.test" \
CEC_VIEW_OBSERVER=/absolute/path/to/the/pinned/cec-engine-observer \
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 \
cargo test --release --locked --offline -p cec-disclosure --test authenticated_receipt -- --ignored --exact genuine_receipt_and_relevant_refusals --nocapture --test-threads=1
```

Finalize the root lockfile before generating evidence: it is part of the compiled
NAM artifact identity. The fixture uses fresh memory-only signing keys and a
private `.local/view-s02/run-*` directory; it retains public signed evidence and
bounded private diagnostics there. It constructs empty block 1, a real Transfer
in block 2 and empty block 3, evaluating each transition with its actual native
block hash. No long historical campaign or live service is selected.
