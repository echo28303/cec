# Selected-output disclosure — CEC-VIEW S01–S03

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

S01–S03 add no view-key generation, encrypted envelope, monetary mutation, policy
engine, consensus format, proof relation or public activation. S02 uses one
concrete full-replay backend. S03 selects inside the existing owner with its real
VerifiedIncremental; independent verification still requires full VerifiedReplay.
Owner-control, nullifier-bound spent-state and scoped audit keys remain later work.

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

The S02 signed non-staking fixture is historical component evidence. Do not
launch it as a new S03 chain test. All new chain tests, including offline signed
staking histories, must select the maintained **DposS06Local fast profile with
`epoch_blocks = 5`** and assert the actual genesis configuration before launch.
The S03 driver uses fresh independently bound viewing roots, current lock-bound
proof artifacts and genuine owner/provider services; it preserves DPoS state.

## S03 owner selection and publication

The sole-owner actor accepts direct authenticated private reads. The client never
opens the wallet database. Outgoing selection resolves a workflow ID to the actual
native outbox and its retained original output; incoming selection joins the
monetary-checked payment locator/append position to the durable imported note and
private association. Ordinary Transfer outputs support native CEC and admitted NAM
asset IDs with integer atomic amounts. Genesis, supply/control/conditional outputs,
unconfirmed transfers, missing openings and contradictory associations refuse.
Historical receipts remain eligible after spend or reservation; this read does
not require spend eligibility or derive a witness.

Use the owner's existing private socket (absolute paths below are examples):

```sh
cec-wallet disclosure-preview --socket /private/owner/owner.sock \
  --source outgoing --id WORKFLOW_ID_HEX --output-index 0
cec-wallet disclosure-export --socket /private/owner/owner.sock \
  --source outgoing --id WORKFLOW_ID_HEX --output-index 0 \
  --preview-digest PREVIEW_DIGEST_HEX --out /private/exports/payment.cecvsp
# The recipient selects the same actual transaction/output:
cec-wallet disclosure-preview --socket /private/recipient/owner.sock \
  --source incoming --id TRANSACTION_ID_HEX --output-index 0
```

Workflow IDs are 16 bytes (32 lowercase hex characters); transaction IDs and
preview digests are 32 bytes (64 lowercase hex). Preview identifies the source,
role, transaction/output, asset, atomic amount, commitment and cryptographic
owner/network context. It announces all mandatory opening fields, including owner
and rho, without returning raw rho or record bytes. The owner field is not an
authenticated contact name or recipient-control proof.

Pass the same selector and returned digest to export. The actor resolves and
checks the retained data again; changed selectors, roles, openings or context
refuse. The domain-separated digest binds canonical record bytes and owner
context. Unrelated history advance alone does not expire an immutable selection.
Change is selected only with `--include-change true` at its exact output index;
it is never included automatically with another output. There is no field
redaction: the selected file reveals asset, amount, owner and rho.

The destination stays on the client. Export validates the canonical record and
creates a new owner-UID file with mode 0600 in a validated owner-private directory,
using complete write/sync and no-follow creation. Existing files and final
symlinks refuse without replacement. The private direct response is excluded from
financial response persistence and late-observation caches. Export success says
only **selected disclosure exported**. It reserves/releases nothing, changes no
financial intent, signs/proves/submits nothing and advances no protection state.
Keep exported openings private and share them only intentionally.

## Standalone authenticated verifier

Build `cec-disclosure` with `--features pndr-local-network-candidate` for authorized
local profiles. `cec-disclosure --help` describes the exact flags:

```sh
cec-disclosure verify --disclosure /private/exports/payment.cecvsp \
  --profile /independently/selected/public-profile \
  --native-helper /immutable/pinned/cec-engine-observer \
  --genesis /public/engine-genesis.json --genesis-sha256 ENGINE_SHA256 \
  --config-hash CONFIG_HASH --blocks /public/signed-blocks --height R \
  --local-authorization /public/selected-local-permit.json
```

Select all trust inputs independently of the exporter: complete engine-genesis
hash, configuration, initialization-trust.json, compiled NAM parameters/verifier
and exact Cargo.lock, local permit and immutable native helper. A disclosure
cannot select a path, profile, URL, executable or alternative candidate for the
verifier. Exporter-supplied public material becomes evidence only after these
checks. A public permit is authorization data, not an owner credential.

The public-only shared `NamProfileFiles::load_application` dispatches to the
maintained profile-specific genesis loader (also used by node admission), retaining
every descriptor/permit/helper check. Verification creates no writer/database
and needs no owner socket, wallet path, seed, recovery key or private credential.
It uses production VerifiedReplay and unchanged `verify_receipt`; the exporting
owner may be closed. The bounded 274-byte read rejects short/trailing/unknown
records. Initialization/replay have a finite deadline. Failures print only bounded
classes to stderr, exit nonzero and emit no partial success report.

Success prints deterministic `cec-authenticated-receipt-report-v1` JSON with
status AUTHENTICATED_RECEIPT, selected asset/atomic amount, transaction/output,
commitment, actual h/index/append position, F and its state hash, R and native
anchor, engine genesis and both contexts. Hex is lowercase; u64 values use decimal
strings. Normal output omits raw owner/rho. The descriptive report is not a
serialized AuthenticatedReceipt and confers no authority on another verifier.
The precise claim and unchecked categories remain those of S02 above.

## Development and slice boundary

Launch Codex from `/media/echo/WD4TB1/privacy_coin/cec` so its configured AGENTS.md
is read. Perform feature edits, checks and commits in retained
`/media/echo/WD4TB1/privacy_coin/cec_subagents/viewing-keys/cec` and sibling
`cec-support`, both on `codex/viewing-keys`. Preserve active DPoS sessions/private
state. Chain tests always use the maintained fast five-block epoch profile.
Finalize dependencies and source-bound fixture/worker selection before deriving
fresh lock-bound NAM artifacts. Publish each selected slice's scoped source and
support feature commits and verify both full remote SHAs. S04 requires separate
selection; S03 does not authorize promotion, activation or real funds.

The selected S03 integration uses the narrow maintained driver, with independently
reviewed role selections/plan and the current S06 guard candidate:

```sh
python3 scripts/view-s03.py preflight --root "$VIEW_ROOT"
python3 scripts/view-s03.py prepare --root "$VIEW_ROOT" \
  --roles "$VIEW_ROLES" --plan "$VIEW_PLAN" \
  --engine-guard-candidate "$S06_GUARD_CANDIDATE"
python3 scripts/view-s03.py run --root "$VIEW_ROOT"
# All exporting owner handles have closed before this separate verifier run:
python3 scripts/view-s03-verify.py --root "$VIEW_ROOT" \
  --verifier /absolute/path/to/cec-disclosure
```

`VIEW_ROOT` must be the exact authorized viewing-source `.local/view-s03/r1`
or a diagnosed corrected `r2`; prepare requires absence and never resets an
existing attempt. The plan/role selection is frozen before initialization. The
driver checks socket lengths including control endpoints, actual five-block
staking configuration, genuine protected send/intake/import, exact payer/recipient
export equality, explicit change and preserved nonempty reservation state. The
verification driver invokes the standalone executable with only public inputs and
a minimal environment, and checks altered records, wrong independent trust,
missing successor and strict record lengths. Retain failed runs at their original
identity; a passing component test or skipped driver is not this integration.
