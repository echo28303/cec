# Selected-output disclosure — CEC-VIEW and Swap payout receipts

`cec-disclosure` distinguishes candidate association, authenticated receipt,
owner-secret knowledge and optional nullifier-bound spent status through an
authenticated cut. All use the unchanged S01 record; S04 adds a separate proof
attachment. Each stronger claim requires its own checks below.

The separate [CEC-W03 S04 account-view contract](../wallet-keys/ACCOUNT-VIEW.md)
adds reusable original delivery/read authority under `CECAVE01` / `CECAVI01`.
It does not change this document's fixed `CECVAG01` / `CECVSB01` formats, modes,
receipt/control semantics or fresh independent audit identity per fixed export.
Account-view import alone proves neither receipt inclusion nor spent knowledge.
[W03 S05 observation](../wallet-keys/OBSERVATION.md) adds a separate bounded
reader/cache and `observe_later_spent` composition. The latter consumes an opaque
original Nullifier-mode `AuthenticatedControl`, verifies original F/state and
R/anchor continuity in later genuine history, and reuses the complete spend join.
It returns a separate later result; direct old-attachment verification at a
changed cut still refuses. Fixed exports and their fresh audit keys are unchanged.

## Current usage and handoff

Supported single-receipt origins are original ordinary Transfer outputs and
canonical native Swap Claim/Refund **output index 0**, the ordinary full-principal
payout. Selection is an existing outgoing workflow output or the exact authenticated
incoming output. Swap Fund is refused, including its ordinary change; other Swap
indexes and protected escrow C are refused. The maintained canonical statement
parser rejects unknown branches/versions, malformed/trailing bytes and crossed
statement/body context or output order. CEC and admitted tokens use full 32-byte
asset IDs and integer atomic quantities.

The Swap extension is receipt-only. Control/nullifier proofs, later spent-status
composition, fixed snapshots/grants (even receipt-only mode), reusable account-view
scanning and whole-wallet views remain **Transfer-only**. Those consumers call
`verify_transfer_receipt`, which applies the origin guard after the same production
receipt verification. Low-level knowledge-proof arithmetic over an untrusted
opening alone does not establish a supported authenticated origin.

| Operation / mode | Verified claim |
| --- | --- |
| `verify` without an attachment | Monetary-checked receipt through F |
| `verify` with `--control-mode control-only` | Receipt plus owner-secret knowledge at proof generation |
| `verify` with `--control-mode nullifier` | Knowledge plus selected-note spent status through F |
| `verify-snapshot` / `verify-grant` | The selected rows and sums in required `receipt-only`, `control-only` or `nullifier` mode |

The standalone verifier authenticates history through signed successor R=F+1;
snapshot export also requires the owner synchronized through R. Preview the exact
selection, approve its displayed fields, then export to a new
absolute file in an existing canonical owned mode0700 directory:

```sh
cec-wallet disclosure-preview --socket /private/owner.sock \
  --source incoming --id TX_HEX32 --output-index 0
cec-wallet disclosure-export --socket /private/owner.sock \
  --source incoming --id TX_HEX32 --output-index 0 \
  --preview-digest APPROVED_PREVIEW_HEX32 --out /private/exports/NEW.cecvsp
cec-disclosure verify --disclosure /private/received/NEW.cecvsp \
  --profile /independent/public-profile --native-helper /immutable/observer \
  --genesis /public/engine-genesis.json --genesis-sha256 EXPECTED_ENGINE_SHA256 \
  --config-hash EXPECTED_CONFIG --blocks /public/exact-prefix --height R \
  --local-authorization /public/path-bound-permit.json
```

For a fresh closed signed-offline Swaps fixture, `verify` may instead explicitly
select `--swaps-freshness-component` (without `--local-authorization`). This loads
the maintained exact freshness descriptor with network admission disabled and the
independently pinned Swaps observer, genesis, compiled NAM material and trust file.
The read-only loader creates no local effect grant and opens no wallet or service.
It does not permit arbitrary staking profiles or alter normal local-authorization
gates. The verifier still reconstructs the signed corpus itself; neither a receipt
nor an exporter report can select these independent pins. This option demonstrates
signed-offline component receipts, never live consensus or crosschain completion.

For a fixed inventory use `snapshot-preview`, approve its **consent digest** for
generation, and independently convey its distinct manifest digest **M** to the
auditor. The auditor independently requires the mode and, for proof modes, supplies
the challenge. Receipt-only forbids a challenge. For example:

```sh
cec-wallet snapshot-preview --socket /private/owner.sock \
  --selectors incoming:TX_HEX32:0:false,incoming:TX_HEX32:1:false \
  --assets CEC_HEX32,TOKEN_HEX32 --creation-start L --creation-end U \
  --cut F --mode nullifier --challenge AUDITOR_HEX32 --coverage selected-records
cec-wallet snapshot-generate-encrypted --socket /private/owner.sock \
  --selectors incoming:TX_HEX32:0:false,incoming:TX_HEX32:1:false \
  --assets CEC_HEX32,TOKEN_HEX32 --creation-start L --creation-end U \
  --cut F --mode nullifier --challenge AUDITOR_HEX32 --coverage selected-records \
  --preview-digest APPROVED_CONSENT_HEX32 --out /private/exports/NEW.cecvag \
  --audit-key-out /separate/private/keys/NEW.key
cec-disclosure verify-grant --grant /private/received/NEW.cecvag \
  --audit-key-file /separate/private/keys/NEW.key --expected-manifest APPROVED_M \
  --mode nullifier --challenge AUDITOR_HEX32 \
  --profile /independent/public-profile --native-helper /immutable/observer \
  --genesis /public/engine-genesis.json --genesis-sha256 EXPECTED_ENGINE_SHA256 \
  --config-hash EXPECTED_CONFIG --blocks /public/exact-prefix --height R \
  --local-authorization /public/path-bound-permit.json
```

Both export parents must be owned mode0700, separate and non-nested; outputs are
new mode0600 files. Transfer the ciphertext/public material and audit key through
separately controlled channels. The verifier needs only selected evidence, its
audit key and independently chosen public initialization/helper/history trust.
An artifact cannot appoint its own trust or expected M. `snapshot-generate` and
`verify-snapshot --snapshot FILE` provide the plaintext alternative; protect those
files and all viewer reports as sensitive data. Use `cec-disclosure --help` and
`cec-wallet --help` for complete flags; the sections below define file bounds.

Coverage is always verified only as **SelectedRecords**. Knowledge is at original
proof generation and spent status only through F. Selected totals are neither
complete holdings nor available balance, net flow or spendability. No identity,
lawful provenance or exclusivity is certified. Copied keys/plaintext cannot expire
or be revoked, nullifiers can remain linkable, and wallet recovery cannot recreate
a lost independent audit key. Encryption adds no sender authentication.

S07 generated the genuine protected two-payment evidence. S08 integrates source
DPoS `2a4ec8794e0174b871fe9acb0cb09a684cf6ab15` and support
`62236b07a25a58c4064b132a4a34ff2d0a66f8a7` into the viewing feature branches.
Its [handoff report](https://github.com/echo28303/cec-support/blob/codex/viewing-keys/reports/CEC-VIEW/S08/SUMMARY.md)
identifies the exact candidate, affected regressions and fresh current-verifier
checks of retained S07 receipts/grants. This is an adoption candidate; canonical
adoption and activation require separate coordination. Wider pinned DPoS P12
remains IN_PROGRESS, including recovered-result realization, exact recovered-payout
spending, final replay/accounting and P13.

For the S08 recheck, build/identify the committed candidate first, then run:

```sh
python3 -B scripts/view-s08-recheck.py --verifier ABS_FINAL_VERIFIER \
  --build-record ABS_CURRENT_BUILD_JSON --baseline ABS_S08_PACKET_BASELINE_JSON
```

The build record binds `source_head`, `source_tree`, `verifier_sha256` and
`root_lock_sha256` to the final successful build; retain the compiler artifact
record and command with it. The helper reads original S07 inputs in place, invokes
the standalone verifier with a cleared environment and writes exclusively to new
private `.local/view-s08/recheck-01`. It reuses only pure S07 validation helpers.
It never calls the old mutating S07 runner, rewrites its pins, exports new grants
or opens owner state. Occupied output refuses; preserve it for diagnosis. This
supplied-input boundary is not an OS sandbox. The original exporting binaries
and current verifier retain separate provenance.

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

The transaction ID binds the complete canonical candidate, including its public
Swap statement and proof. Keeping the same ordinary opening and explicit output
index therefore introduces no origin ambiguity and needs no new record fields.
No escrow opening/intent, private terms, participant package, preimage, keys,
witnesses or unrelated output is included. A finalized Claim's preimage remains
public in its transaction; this receipt does not conceal public-chain linkage.

A Swap payout preview/export requires the exact resolution committed through an
authenticated cut F and signed successor R; a prepared proof, outbox or network ACK
is insufficient. Export rechecks the selector and explicit consent. Preview omits
rho/opening bytes. The new owned mode0600 file intentionally reveals the selected
ordinary asset, amount, owner and rho under the existing complete-opening notice,
no-follow/no-clobber and file/directory durability protections. A historical payout
already spent onward remains a valid receipt, not an available balance or proof of
whole-trade external delivery, provider health, sender identity or lawful provenance.

## S01 association check and claim

`check_candidate(disclosure_bytes, candidate_bytes, &expected_context)`:

1. Decodes the exact record through the current Opening decoder.
2. Uses `Candidate::decode`, including its current grammar and size bounds.
3. Applies the shared `receipt_origin(&Candidate, output_index)` decision:
   unchanged ordinary Transfer outputs, or canonical native Swap Claim/Refund
   payout at index 0 only. Fund/change/protected origins, other Swap indexes,
   control, supply, conditional contribution, DPoS claim and unknown kinds refuse.
   The maintained body validator checks the complete canonical statement/body
   projection; opaque proof validity remains unchecked.
4. Compares both contexts with the explicitly supplied expected context.
5. Compares `Candidate::identity()` with the disclosed transaction ID.
6. Selects the actual indexed output and compares `Opening::commitment()`.

Success returns only `OpeningMatchesCandidate`. Its private owned record retains
the exact checked context, transaction ID, output index and opening. Only immutable
access and a descriptive derived `ReceiptOrigin` are exposed. Origin metadata may
be serialized as DATA but never appoints verification authority. There is no public
unchecked constructor, deserialization of success, caller-supplied success flag or mutable binding. Clones of the untrusted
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
context are distinct and are both retained in the result. For Swap payout receipts,
the statement's separate complete native binding must also equal
`expected.ledger().descriptor().swap_native_bindings()`, covering network,
configuration, native suite/profile and complete engine genesis. The production
monetary replay owns proof/statement/candidate equality and committed backing;
association alone cannot supply this external trust.

Let R be the replay ledger's authenticated native height, F = R - 1, and h the
selected operation's committed height. Require **R >= 2 and 1 <= h <= F**. In
particular, an operation in the last replayed block h = R requires a signed successor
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
context and the derived origin. The private standalone JSON report identifies the
origin and historical receipt claim; it is descriptive output, never a serialized
trusted verdict. Fields are private with immutable getters; there is no unchecked public
constructor, deserializer, mutable getter, general receipt serialization or
free-standing success flag.

The precise stronger claim is: **under the verifier's independently selected CEC
initialization, these disclosed note fields match this output of the monetary-checked
ordinary Transfer or explicitly labeled native Swap Claim/Refund payout0 at
transaction location h/index and append position p. That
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

Receipt-only export adds no proof or monetary mutation. S02 uses one concrete
full-replay backend. S03 selects inside the existing owner with its real
VerifiedIncremental; independent verification still requires full VerifiedReplay.
S04 adds the separate knowledge relation and optional nullifier composition below.
Scoped snapshots, encrypted viewing keys and public activation remain outside S04.

## Focused checks

Select `--test selected_output` for the S01 codec/association checks and the
explicit S04 targets below. Do not automatically run the historical non-staking
fixture. Tests cover the fixed wire format,
real commitment binding, every context component, exact candidate identity,
opening fields, actual output slots, malformed inputs, unsupported operation
kinds, canonical Claim/Refund payout0 and Fund/change refusals, the unproved-
candidate boundary and immutable success construction/access.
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
private association. Native CEC and admitted NAM asset IDs use integer atomic
amounts. The added receipt-only outgoing Swap selection resolves the retained
Claim/Refund workflow's exact payout, never an arbitrary candidate/opening; incoming
selection requires the exact authenticated imported payout. Both Swap paths require
committed resolution through cut F with signed successor R. Genesis,
supply/control/conditional outputs, Fund/change/protected Swap outputs, pending
resolutions, missing openings and contradictory associations refuse.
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
role, derived origin, transaction/output, asset, atomic amount, commitment and
cryptographic owner/network context. Swap previews additionally identify their
authenticated cut/successor and receipt-only limitation. It announces all mandatory opening fields, including owner
and rho, without returning raw rho or record bytes. The owner field is not an
authenticated contact name or recipient-control proof.

Pass the same selector and returned digest to export. The actor resolves and
checks the retained data again; changed selectors, roles, openings or context
refuse. The domain-separated digest binds canonical record bytes and owner
context. Unrelated history advance alone does not expire an immutable selection.
Ordinary Transfer change is selected only with `--include-change true` at its exact output index;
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
support feature commits and verify both full remote SHAs. S06 stops before S07
and authorizes no canonical promotion, activation or real funds.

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


## S04 separate owner-knowledge relation

`control::prove` uses the actual canonical nonzero NAM owner secret, independently
of the monetary proof. One fixed circuit has public instance order **O,C,m,N**:
`s*u=1`, `O=Poseidon(OWNER_TAG,s)`, `m*m=m`,
`T=Poseidon(NF_TAG,s,C)` and `N=m*T`. Both Poseidon computations and all wiring
are identical in both modes. The verifier derives O and C from the exact selected
record with current Opening arithmetic. There is no membership, amount-conservation
or spending-authorization claim in this relation. Those remain receipt/payment
checks. No secret, seed or spending witness goes to the client/verifier.

Mode0 is control-only: public N is zero and no actual nullifier is carried by the
attachment. Mode1 discloses only the selected canonical nonzero N and proves that
it derives from this secret and commitment. The latter permits linking to a future
spend indefinitely; a historical cut does not revoke that capability.

The proof backend is the pinned Halo2/Pasta/P128Pow5T3 dependency set. Compiled
parameters, VK and proving material are derived once per process. The separate
artifact identity binds purpose/version, K/layout/instance order, control source,
NAM note primitives, disclosure manifest, full root Cargo.lock and the actual
parameters/VK. No external parameters or VK can appoint verification authority.
Necessary dependency edges may change NAM's full-lock-bound monetary identity;
old fixtures must retain their original identities rather than be repinned.

### Canonical statement

`cec_nam::digest` length-frames each ordered part under
`CEC-VIEW/owner-control/statement/v1`:

1. Compiled S04 artifact identity (32), mode (1), exact canonical record (274).
2. Core network, config, profile and complete engine-genesis SHA-256 (32 each).
3. Inclusion height (u64 LE), transaction index (u32 LE), append position (u64 LE).
4. F (u64 LE), application state hash at F (32), R (u64 LE), native anchor at R (32).
5. Independently expected verifier challenge (exactly 32 bytes).

Require 1 <= inclusion height <= F and R=F+1 with checked arithmetic. Digest
bytes enter Blake2b/Challenge255 through `Transcript::common_scalar` as two exact
128-bit limbs before proof creation/verification. No identity is truncated or
reduced modulo Fp. A matching digest field alone cannot bind a different proof:
the digest and public instances are cryptographically bound by the transcript.

A low-level proof over supplied synthetic metadata establishes knowledge for that
statement only. `verify_control` first obtains a genuine S02 AuthenticatedReceipt
from the independent ApplicationGenesis/VerifiedReplay, reconstructs the binding,
and verifies the attachment against that exact record and expected challenge/mode.
A challenge must be selected independently, preferably unpredictably with managed
reuse when freshness is needed. A copied proof still verifies for the same
statement. Knowledge is at proof generation, **not ownership at historical F**.

### Strict attachment

The canonical `CECVCP01` attachment is separate from the unchanged record:

| Offset | Bytes | Field |
| --- | --- | --- |
| 0 | 8 | ASCII CECVCP01 |
| 8 | 32 | Separate compiled control artifact identity |
| 40 | 32 | Canonical statement digest |
| 72 | 1 | Mode: 0 control-only, 1 nullifier |
| 73 | 0 or 32 | Canonical nonzero N, present only for mode1 |
| 73 or 105 | 4 | Proof byte length, u32 LE |
| 77 or 109 | declared length | Halo2 proof bytes |

The fixed relation currently uses K=9; proof bytes are bounded to 4096 and the
maximum attachment is 4205 bytes. Decode rejects unknown tags/profiles/modes,
impossible lengths, truncation, trailing data and zero/noncanonical disclosed N
before unbounded allocation. Actual verification also rejects leftover proof
bytes. A payment/DPoS proof cannot serve as this relation's evidence. Neither a
decoded attachment nor a descriptive JSON report can construct VerifiedControl,
VerifiedNullifier or AuthenticatedControl; result data are immutable and private
construction is enforced.

### Combined verification and status

Add the coherent optional group to the existing verifier command:

```sh
cec-disclosure verify --disclosure /private/exports/note.cecvsp \
  --profile /independent/public-profile --native-helper /immutable/observer \
  --genesis /public/engine-genesis.json --genesis-sha256 ENGINE_SHA256 \
  --config-hash CONFIG_HASH --blocks /public/signed-blocks --height R \
  --local-authorization /public/permit.json \
  --control-proof /private/exports/note.cecvcp --challenge CHALLENGE_HEX \
  --control-mode nullifier
```

Use `--control-mode control-only` for knowledge without nullifier disclosure.
All three optional flags are required together. Missing/invalid required evidence,
wrong challenge/cut or mode mismatch exits nonzero with no partial receipt-only
success. With no group the existing receipt-only meaning is preserved. The owner
may be closed; the independent process requires only selected disclosure evidence
and independently trusted public initialization/history/helper material.

Control reports distinguish `receipt_status`, `owner_control`, `nullifier_binding`
and `spent_status`. Control-only reports `NOT_DISCLOSED` and `NOT_CHECKED` for the
last two. Nullifier mode resolves the proven N through this same replay's complete
`spends` index, `applied` location and checked `CommittedPayment` full nullifier
membership, without filtering by Transfer or DPoS effects. Missing/inconsistent
locations refuse. All accepted nullifier consumers share this path.

Although replay has applied R, its signed header authenticates state through
F=R-1. N absent or consumed only at R means `UNSPENT_AT_CUT` through F; consumption
at or before F means `SPENT_AT_CUT` with actual height/index/transaction. This says
nothing about status after F, spendability, identity, exclusive control, balances,
other holdings, completeness or lawful provenance. Neither receipt nor knowledge
is invalidated by a later spend. Reports are display data, never verification
authority.

### Owner preview and generation

Use the existing exclusive owner socket; the client never opens the wallet:

```sh
cec-wallet control-preview --socket /private/owner/owner.sock \
  --source incoming --id TRANSACTION_ID_HEX --output-index 0 \
  --mode control-only --challenge CHALLENGE_HEX
cec-wallet control-generate --socket /private/owner/owner.sock \
  --source incoming --id TRANSACTION_ID_HEX --output-index 0 \
  --mode control-only --challenge CHALLENGE_HEX \
  --preview-digest CONTROL_PREVIEW_DIGEST_HEX --out /private/exports/note.cecvcp
```

Choose `--mode nullifier` explicitly in both commands to disclose N. Outgoing
selection uses the 16-byte workflow ID; incoming uses the 32-byte transaction ID.
Own change requires its exact output index and `--include-change true`. A payer's
knowledge of a recipient opening is insufficient: the actual NAM secret must
match the selected owner. Historical spent/reserved notes remain eligible.
Export the unchanged record separately with `disclosure-preview`/`disclosure-export`
using the same selector. Its receipt-only digest cannot authorize either new mode.

Preview identifies the note, asset, amount, record binding, mode, challenge,
compiled proof identity and frozen authenticated F/R cut. Nullifier preview gives
an explicit indefinite spend-link warning. Generation must repeat the selection,
mode/challenge and separate preview digest within 120 seconds. Start and delivery
recheck the exact record, owner context and authenticated frozen prefix; benign
head advance preserves that cut. The owner obtains complete engine-genesis identity
from its already loaded matching ApplicationGenesis.

One bounded process-local job uses existing proof-worker capacity with a distinct
disclosure ticket scope. There is no durable policy-generation increment, monetary
intent, reservation/release, reconciliation, recovery update or submission. Only a
small detached selected-note proof witness goes to the worker. The actor remains
available for inexpensive commands. Collection uses a private random token and a
finite deadline; cancellation, disconnect or expiry makes late results unreachable.
Private responses never enter financial retain/load or actor late-observation
caches. A cancelled backend proof thread may finish, after which its result is
discarded. No payment retry or reservation cleanup follows.

The destination stays on the client, with the existing private-directory,
owner-UID, no-follow/exclusive mode0600 complete-write/sync guarantees. Existing
files/symlinks refuse. Only the strict selected attachment is published; the
separately selected record remains necessary for independent verification. Owned
secret/witness buffers clear on drop. Compiler/backend field temporaries, borrowed
inputs and allocator copies remain best-effort memory-clearing limits.

### Focused S04 checks

Select the changed targets rather than the historical non-staking fixture:

```sh
cargo test --release --locked --offline --features pndr-local-network-candidate \
  -p cec-disclosure --lib --test control --bin cec-disclosure --test selected_output
cargo test --release --locked --offline --features pndr-local-network-candidate \
  -p cec-disclosure --doc
cargo test --release --locked --offline --features pndr-local-network-candidate \
  -p cec-wallet --lib pndr_control::tests:: -- --test-threads=1
```

The explicitly ignored `control_history::genuine_control_and_spent_at_authenticated_cut`
fixture uses only the independently authorized S04 r1/r2 roots and asserts actual
DposS06Local epoch_blocks=5 before native construction. It requires
`CEC_VIEW_OBSERVER` (pinned immutable S06 observer), `CEC_VIEW_NATIVE_FIXTURE`
(the test-only binary built from `tools/engine-observer`, including
`view_control_fixture_test.go`) and `CEC_VIEW_PUBLIC_PERMIT` (public immutable
worker selections, never private owner data). Use a finite timeout when running
`--test control_history -- --ignored --exact genuine_control_and_spent_at_authenticated_cut`.
The default fresh root must be absent. `CEC_VIEW_S04_CONTINUE=verify-complete-prefix`
is an explicit read/verify continuation of a completed signed prefix after a
diagnosed harness failure; it never resets the root or regenerates signing keys.
It reloads the actual current public profile/permit through production loaders.
Keep failed logs and original prefix hashes. See the pinned S04 support report for
actual execution identities and the distinction between fresh construction and
same-prefix continuation. No live protected-owner journey is implied by this
fixture or the controlled owner component harness.


## S05 canonical scoped snapshot format

A snapshot contains one nonempty explicit selection of ordinary Transfer outputs
at one authenticated cut F with successor R=F+1, an inclusive creation-height
interval 1<=L<=U<=F, and a sorted exact set of full asset IDs. Coverage is
SelectedRecords, or the explicit owner assertion described by coverage byte1;
that assertion never establishes independently complete holdings. Roles are
exporter assertions. All opening fields remain mandatory; the bundle is plaintext.

The following exact v1 grammar is fixed before implementation. All integers are
unsigned little-endian. Every ID is 32 bytes. There is no alignment or padding,
optional extension area, external path, cached total or verifier-appointed key.

| Order / offset | Bytes | Manifest field |
| --- | --- | --- |
| 0 | 8 | ASCII `CECVSM01` (tag/version/purpose) |
| 8 | 1 | Uniform mode: 0 receipt-only, 1 control-only, 2 nullifier |
| 9 | 1 | Coverage: 0 SelectedRecords, 1 OwnerAssertedSnapshot (proof modes only) |
| 10 | 1 | Origin scope: 0 ordinary Transfer outputs only |
| 11 | 96 | Core network, config, profile, in that order |
| 107 | 128 | NAM bootstrap, genesis, proof, policy, in that order |
| 235 | 32 | Complete engine-genesis SHA-256 |
| 267 | 8 | Cut F |
| 275 | 32 | Application state hash at F |
| 307 | 8 | Signed successor R |
| 315 | 32 | Native block hash at R |
| 347 | 8 | Inclusive creation start L |
| 355 | 8 | Inclusive creation end U |
| 363 | 1 | Asset count A, 1..=4 |
| 364 | 32*A | Full asset IDs, strictly unsigned lexicographic sorted |
| next | 0 or 32 | Current compiled control profile, only for proof modes |
| next | 1 | Selected row count N, 1..=4 |
| repeated N times | 275 each | Canonical unchanged 274-byte record, then role byte: 0 outgoing-recipient, 1 incoming-output, 2 change |

Rows are strictly ordered by transaction-ID bytes, then numeric output index.
Duplicate identities refuse, including aliases; verified append positions must
also be unique. Record NAM context must equal the manifest context. Actual
verified asset/creation/context/cut facts must match the manifest. Decoder refuses
unknown tags/enums/origin, bad counts, invalid records, unsorted/duplicate assets
or rows, truncation and trailing bytes. The maximum manifest is 1625 bytes.

The bundle is ASCII `CECVSB01` (8 bytes), manifest byte length (u32), exact
manifest bytes, then exactly N attachment slots for proof modes and no slots for
receipt-only. Each slot is its byte length (u32) followed by an unchanged strict
S04 attachment. Its mode/profile must match the manifest. No attachment count or
trailing bytes are permitted. S04 proof bytes remain bounded to4096, attachments
to4205; the maximum complete bundle is18473 bytes. Limits are4 rows/4 assets.
These bounds fit the existing128 KiB JSON private transport, including byte-array
expansion; capacity refusal precedes proving and publication.

`M = cec_nam::digest(b"CEC-VIEW/snapshot-manifest/v1", &[manifest_bytes])`.
For canonical zero-based row ordinal i, derive
`Q_i = cec_nam::digest(b"CEC-VIEW/snapshot-row-challenge/v1", &[base_challenge, M, i_u32_LE])`.
The digest primitive length-frames every ordered part. M excludes attachments,
Q_i and derived totals. Independent verification requires the separately approved
M and required mode, plus an independent base challenge for proof modes. Receipt
mode requires no challenge and carries no owner-authenticated assertion. M alone
is content agreement, not an authorship signature.

Verification reuses one production VerifiedReplay and S02 verify_receipt or S04
verify_control with each Q_i. No new circuit, replay or nullifier index is added.
Only a complete valid collection yields an opaque immutable verified snapshot.
Per full asset, checked u128 sums report selected output totals; only nullifier
mode also reports spent-by-F and unspent-at-F totals. Other modes leave both
unchecked/absent. Unique represented creating transaction components contribute
their authenticated public NAM body.fee once to a separate checked CEC fee sum.
Fees are neither deducted again nor attributed to the exporter; consuming
transactions, staking totals and unrelated fees are excluded. Selected outputs,
including change/self-target outputs, are not income, net flow, complete holdings
or available-to-spend.

Simplification: reuse the existing record, control relation, checked receipt and
spent-status composition; one bounded complete response avoids paging and new
serialization/proof frameworks. Focused checks cover strict codec, canonical
order, manifest/row challenge binding, uniform modes, exact authenticated scope,
checked accounting and unique creating fees; genuine signed two-asset evidence
and owner-boundary checks remain distinct from these codec tests.

### Independent snapshot command and report

```sh
cec-disclosure verify-snapshot --snapshot /private/exports/snapshot.cecvsb \
  --expected-manifest APPROVED_MANIFEST_HEX --mode nullifier \
  --challenge INDEPENDENT_AUDITOR_CHALLENGE_HEX \
  --profile /independent/public-profile --native-helper /immutable/observer \
  --genesis /public/engine-genesis.json --genesis-sha256 ENGINE_SHA256 \
  --config-hash CONFIG_HASH --blocks /public/signed-blocks --height R \
  --local-authorization /public/permit.json
```

All trust/history flags retain the single-note command's production loaders,
helper pins, permit and finite replay deadline. One authenticated replay serves
all rows. `--expected-manifest` and `--mode` are mandatory independent expectations;
never copy a digest from the received file and call it independently approved.
`--challenge` is mandatory for `control-only`/`nullifier` and refused in
`receipt-only`. The mode cannot be downgraded by stripping attachments. A changed
manifest with a newly approved digest still requires newly bound row proofs.

Limits are four selected rows, four full asset IDs, 1625 manifest bytes and 18473
bundle bytes. Strict regular-file bounded reading refuses FIFOs and oversized
input before replay. Grammar/scope/context/receipt/proof failure refuses the whole
snapshot, exits nonzero and produces no success report or partial totals.

Success prints descriptive `cec-authenticated-snapshot-report-v1` JSON. Each
asset's `selected_output_total` is a checked `u128` rendered as a decimal string.
Only nullifier mode supplies `selected_unspent_at_cut` and `selected_spent_by_cut`;
the other modes use JSON null and `spent_totals_status: NOT_CHECKED`. The selected
spent and unspent totals partition that asset's selected output total. The report
lists actual receipt inclusion/output/append positions, one F/stateF/R/anchor,
full contexts, coverage, and unique represented creating-component public CEC
fees with their separate sum. A consuming component is not added solely because
it later spent a selected note. No fee is subtracted from selected output totals,
and observation of a public fee does not identify who paid it.

The verified coverage boundary is `SelectedRecords` in every mode. An explicitly
bound `OwnerAssertedSnapshot` remains **owner asserted, completeness not
independently verified**; it covers only currently known ordinary Transfer
outputs under the declared filter. A receipt-only manifest hash identifies exact
approved content and proves neither owner authorship nor completeness. Required
independently complete-wallet/all-origin coverage is unsupported. Role/change
labels are exporter assertions and do not affect arithmetic or prove economic
direction. Selected output totals include explicit change and self-payments once;
they are not net flow, income or complete holdings. Unspent-at-F ignores current
reservations and protection restrictions and is not available-to-spend. The
report omits owner/rho and is display data, never transferable verification
authority. The plaintext bundle discloses full openings. S06 provides the encrypted delivery
path below; the auditor's verified report is still sensitive plaintext.


## S06 encrypted fixed snapshot

The encrypted export reuses the same approved `snapshot-preview`, frozen inventory,
consent digest, private owner job and exact canonical `CECVSB01` bytes. The client
collects and validates in zeroizing memory, then generates a new independent
`age::x25519::Identity::generate()` and encrypts to its single public recipient,
using `age = 0.12.1` with default features disabled. It never opens a wallet database
or loads spending, delivery, recovery or wallet wrapping keys. There is no supplied
recipient, imported generation identity, key reuse option or password mode.

### Export and independent transfer

Create two existing, canonical, owned mode0700 directories in separate non-nested
locations. Choose new absolute output paths. Do not place the key beside the grant
or include it in a ciphertext export archive.

```sh
cec-wallet snapshot-generate-encrypted --socket /private/owner.sock \
  --selectors incoming:TX_HEX32:0:false,incoming:TX_HEX32:1:true \
  --assets NATIVE_HEX32,TOKEN_HEX32 --creation-start L --creation-end U \
  --cut F --mode nullifier --challenge INDEPENDENT_AUDITOR_CHALLENGE_HEX \
  --coverage selected-records --preview-digest CONSENT_HEX32 \
  --out /private/exports/NEW.cecvag \
  --audit-key-out /separate/private/audit-keys/NEW.key
cec-disclosure verify-grant --grant /private/received/NEW.cecvag \
  --audit-key-file /separate/private/audit-keys/NEW.key \
  --expected-manifest APPROVED_MANIFEST_HEX --mode nullifier \
  --challenge INDEPENDENT_AUDITOR_CHALLENGE_HEX \
  --profile /independent/public-profile --native-helper /immutable/observer \
  --genesis /public/engine-genesis.json --genesis-sha256 ENGINE_SHA256 \
  --config-hash CONFIG_HASH --blocks /public/signed-blocks --height R \
  --local-authorization /public/permit.json
```

Use the same selection/mode/challenge/coverage flags as plaintext export. The
preview notice explains that the separate disclosure key opens all approved fields
and recipients may retain copies indefinitely. This command adds no actor request,
proof lifecycle, encrypted IPC message, financial ticket or global IPC allowance.

Transfer the ciphertext and public verification material; deliver the key through
a separately controlled confidential channel. Convey and confirm approved M and
required mode independently. The auditor supplies the challenge in proof modes;
receipt-only forbids it. M arriving only inside or beside the same untrusted
artifact is not an independent expectation. The standalone viewer requires no
owner socket, seed, wallet database, recovery state or private signing history.
No automatic messaging or delivery is performed.

### Exact framing and bounds

| Container | Encoding |
| --- | --- |
| Complete grant | Eight ASCII bytes `CECVAG01`, then one raw binary age v1 ciphertext to EOF |
| Authenticated age plaintext | Eight bytes `CECVAG01`, bundle length u32 LE, exactly that many canonical `CECVSB01` bytes |
| Private key file | One canonical native age X25519 identity string and exactly one LF |

No external length, grant ID, mode, M, network, interval, cut or recipient identifier
is added. Complete grant maximum32768 bytes; decrypted payload maximum18485;
embedded bundle maximum18473; secret file maximum256. Existing four-row/four-asset
and1625-byte manifest caps remain. Reads are bounded regular-file nonblocking I/O.
The private key reader additionally requires an absolute canonical private parent,
owned regular mode0600 file, no symlinks and stable descriptor/path identity.
Comments, extra lines/identities, noncanonical strings and unsupported keys refuse.

Decryption uses only the supplied X25519 identity and library age syntax handling,
including permitted unknown/grease stanzas. No plugins, SSH identities, keyrings or
passphrase callbacks are loaded. Plaintext and serialized keys start in zeroizing
buffers. The reader authenticates to EOF under a maximum-plus-one bound before
inner parsing; truncation, wrong tags, changed ciphertext, concatenation, trailing
bytes, inconsistent lengths and malformed bundles refuse. Authentication is not
snapshot verification: the existing full S05 verifier must then check independent
M/mode/challenge, context, scope, every receipt, required proof and authenticated
history. Any required failure exits nonzero without a success report or partial
totals. No decrypted bundle file, viewer database or import cache is written.

The verified report labels encrypted input and successful envelope authentication
separately from its receipt/control/spent facts. Receipt-only checks selected
monetary-checked output associations; control-only adds knowledge at proof generation;
nullifier mode also checks status through F. Receipt/control spent totals remain
unchecked. Coverage remains SelectedRecords; OwnerAssertedSnapshot is an assertion
with completeness unverified. Unique creating-component fees count once, separate
from selected totals. No net flow, total wealth, available balance, owner identity,
lawful provenance, exclusive control or post-F freshness is inferred. Successful
decryption proves neither sender authorship nor recipient exclusivity.

### Publication and lifecycle limits

Both destinations are preflighted before collection. Exclusive no-follow mode0600
creation publishes ciphertext first and the separate key second; success requires
file and directory sync plus final identity checks on both. Failure removes only
new creations whose retained descriptor/parent/path identities still match. A
substituted or preexisting file is never unlinked. Uncertain private partial output
is left in place and reported as failure by path, without content.

Two files in different directories are not atomic. A crash can leave an orphan
ciphertext or private partial creation without reported success. Do not reuse files
or keys from an uncertain attempt. After collection, retry requires a fresh preview,
collection, new paths and fresh identity; there is no retained plaintext retry cache,
automatic reproving, financial rollback or reservation release.

The key is a bearer capability, with no mathematical expiry or one-use property.
This exporter generates fresh identities for successive exports; external software
could encrypt more files to an existing public recipient. Deleting/rotating sender
keys does not revoke saved keys, ciphertexts, reports or knowledge. A cut/interval
limits the claim, not key lifetime. Disclosed nullifiers can remain linkable after F.
Losing every key copy loses that ciphertext; wallet recovery cannot reconstruct it.

The public tag/header expose CEC/age versions, framing/recipient types and ciphertext
length; size may suggest mode or row count. Filenames, filesystem and transfer
metadata can reveal more. There is no padding/anonymity claim. Scope, amounts,
inventory, M, cut and proofs are encrypted; separately shared expectations may expose
metadata. Zeroization does not defeat host compromise, dumps, swap or deliberate
copies. Continuous scanning, complete holdings, remote revocation, selective erasure,
GUI and production activation remain outside this delivery path.

### S07 protected-owner integration

`scripts/view-s07.py` reuses the maintained DposS06Local initializer and owner
journey for only the feature checkout's exact `.local/view-s07/r1` and `r2`
scopes. Actual epoch size is checked as five; block interval stays 12000ms.
Use `preflight --root ABS`, then `prepare --root ABS --roles ROLES --plan PLAN
--engine-guard-candidate LOCK`, then `run --root ABS`. Preparation freezes current
source/build selections before identities. The only fresh correction scope, r2,
also requires `--correction FILE` documenting the diagnosed r1 failure. Retained
roots and uncertain financial operations are never reset or automatically retried.

The bounded scenario sends Alice→Bob CEC5/T5 with fee1, exports exactly those two
incoming rows in nullifier mode, then sends Bob→Carol his authenticated eligible
CEC total minus fee1. The ordinary input cap and actual retained/committed input
membership are checked. After inclusion it exports the same historical rows with
a fresh grant key. Alice's positive change is excluded. Both receipt pairs use
the real owner IPC; both grants use production `snapshot-preview` and
`snapshot-generate-encrypted` subprocesses against the protected actor.

At each cut F the owner is synchronized through R=F+1 before its financial
baseline; the CLI selects F. Financial observations must match within each export
window, allowing its one two-row snapshot proof job and zero payment/network
jobs. Separate public prefixes preserve the original F1 claim after the spend.
After owned services close, `scripts/view-s07-verify.py --root ABS --verifier BIN`
runs two receipt and two encrypted-grant standalone checks with independently
approved M/mode/challenges and exact per-cut replay heights. It supplies separate
audit keys and public trust/history, without owner inputs. Selected CEC unspent
5→0 and T unspent5 are selected-record claims, with creation fee1 counted once.
The focused S07 support report records execution results and limitations; this
driver does not select S08 integration or the full DPoS campaign.
