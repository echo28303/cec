# Pre-genesis receiving: S12 development contract

This is a maintained **draft** for W10.04/W10.05 and the downstream W10.06
recovery requirement. S12 supplies a bounded development DATA model and refusal
boundary. It does not approve permanent enrollment, assign a permanent namespace,
prove destination control, authenticate launch or make an account ReadyToReceive.
S13 and S14 remain conditional on the gates below. Whole-wallet recovery remains
**PARTIAL**; earlier FAIL/BLOCKED results and controls/contact UNKNOWNs retain
their original scopes.

Labels used here distinguish **requirement** (approved product behavior or a
security boundary), **implemented fact** (the inspected current source),
**development choice** (only this static synthetic model), and **proposal**
(preferred future direction, subject to the named gate). No proposal is a frozen
permanent protocol or permission to execute it.

## Identity order and stable destination

Three identities must remain distinct:

| Identity | Required meaning | Authority and lifetime |
| --- | --- | --- |
| Intended launch and program domain | Stable intended-launch domain; separately versioned program and exact terms | Independently expected native configuration; permanent domain/program choices remain G1/G3 OPEN |
| Approved receiving description | Exact destination format/value plus versioned delivery/recovery description and narrowly consented association | Original wallet branch and explicit consent; testnet reset must preserve this identity |
| Final runtime network | Actual nonzero network/configuration/profile/genesis tuple, together with the launch policy's additional chain/material bindings | Independently authenticated after launch under G4; enrollment transport cannot appoint it |

The dependency order is intended domain/derivation contract → stable destination
and receiving description → possible accepted enrollment → final allocation and
genesis construction → independently authenticated association to actual launch
→ authenticated allocation/private delivery/current history. An intended domain
can exist before genesis. Genesis can include that already chosen destination.
It cannot also be the input used to derive that same destination: that would be
circular. No zero/fake final genesis, altered `AccountContext` or optional ordinary
full-context check resolves the problem.

The derivation namespace, program identifier, runtime tuple and display label
have different meanings. [DevV1](DERIVATION.md) remains byte-for-byte unchanged
and assigns no permanent namespace. W03.01/W03.03 require separate financial
branches and a reviewed permanent derivation/discovery version. Testnet execution
receives neither common root nor intended-mainnet spending/viewing secret.
Sharing an account from another original wallet cannot merge participant origins.
No alternate public derivation, root fingerprint or ancestor export is introduced.

**Proposal:** use an independently assigned, versioned intended-launch domain
that is stable across disposable testnets; keep genesis out of derivation. This
preserves a stable destination and later discovery. Its cost is a separate reviewed
launch-association mechanism and explicit incompatible-transition policy. A label
or current DevV1 namespace cannot silently take that permanent role.

## Future consent and control transcript

The following is the required *meaning* of a future transcript, not an implemented
submission format. S12's smaller static model is specified separately below.
A future verifier must bind all applicable fields together, with closed canonical
encoding and a reviewed domain-separated statement. An opaque commitment must
identify the exact specified content; possession of its hash proves neither
availability nor safety of that content.

| Transcript component | Required binding | Visibility / intended recipient |
| --- | --- | --- |
| Purpose and version | Explicit development or approved permanent purpose, grammar version, control-construction/profile identifier | Nonsecret; wallet, enrollment authority and control verifier |
| Intended domain and derivation contract | Exact independently expected launch domain and reviewed derivation-contract/version association | Nonsecret; same recipients; no account index or global wallet identifier is required in submitted DATA |
| Program and consent | Exact program/version/terms digest and the precise narrow participation purpose accepted by the user | Sensitive enrollment metadata; wallet and authorized enrollment operator |
| Destination | Exact approved receiving format/value; for the current NAM relation, the canonical public owner field | Public cryptographic value, but enrollment association is nonpublic by default; wallet/operator/verifier |
| Delivery and recovery | Version and commitment to the exact delivery description: recipient delivery identity, allocation linkage, retrieval/recovery dependencies, retention/expiry and funding responsibilities | Public keys/commitments may be nonsecret; private locators and access metadata go only to their specified authorized recipients; operator does not receive recovery credentials |
| Participation | Explicit absence or a program-scoped handle, exact association scope and consent; no cross-program reuse | Sensitive; wallet/operator only by default; not a proof of person uniqueness |
| Request/revision | Original request ID; initial or exact parent/revision; exact prior accepted description when a change is allowed | Wallet/operator; must survive retries and conflicts |
| Challenge and validity | Fresh challenge, expected authority/audience and its independently authenticated identity, validity interval/cutoff semantics | Wallet/operator/verifier; verifier enforces original request, audience, replay and expiry rules |
| Evidence and outcome | Proof statement over the complete transcript; exact accepted/refused/pending status and original transcript digest in any receipt | Wallet/operator/verifier; retained evidence does not itself confer runtime authority |

The future brief authorization must explain: “Associate this receiving destination
with this program's participation under these terms; an allocation is not
promised.” It must offer decline during eventual testnet setup. No email, pasted
mainnet address, social identity, second routine distribution signup, broad
transaction history or return-before-launch obligation is required. No automatic
network switch, unlock, spend, stake or swap follows authorization or discovery.
Additional metrics require separate G6 policy and explicit consent.

Ordinary submission metadata (for example connection time and network address)
may be visible to the operator. Nonpublic enrollment does not mean anonymity from
that operator. There is no public participant directory by default. The operator
may learn the consented program association and destination, not a universal wallet
identity. A purpose-limited handle does not solve Sybil resistance or establish
eligibility, score, amount or one-person uniqueness.

Common roots, financial seeds/spending/view secrets, native paths, broad history,
private notes/witnesses, factor material, recovery kits, bearer provider grants
and public global root fingerprints are excluded from submitted receiving DATA.
These remain in protected native custody or the owning recovery protocol. Debug,
errors and ordinary logs must not echo participation/destination payloads.

## Inspected control relation and missing construction

**Implemented facts:** [`nam_spending_secret`](../../crates/cec-wallet/src/lib.rs)
rejection-samples a canonical nonzero Pasta `Fp` from SHA-256 over
`CEC-NAM-wallet-spending-secret-v1` plus NUL, seed and little-endian u32 counter.
[`cec_nam::note::owner`](../../crates/cec-nam/src/note.rs) checks nonzero `s` and
computes `O = Poseidon_P128Pow5T3([Fp(0x4e414d01), s])`. Public owner bytes use
canonical little-endian Pasta `Fp` encoding, without modular-reduction aliases.
This spending-destination relation differs from contact-signing and
delivery-decryption identities. Control of either of those keys alone does not
prove knowledge of `s` for `O`.

[`pndr_control::ControlRequest`](../../crates/cec-wallet/src/pndr_control.rs)
requires a `DisclosureSelector`, mode and challenge. Its selected-output path
checks actual output/owner association; its `ControlBinding` includes the
network/configuration/profile, engine-genesis digest, committed height/transaction/position, historical
cut/state hash and signed anchor/hash. Committed height is positive and no later
than the cut; anchor height is cut + 1. The
[`cec_disclosure::control`](../../crates/cec-disclosure/src/control.rs) statement
binds the selected record, binding, mode, challenge and proof profile. Its
`ControlOnly` mode withholds a note nullifier; it does not remove the selected
output or historical binding. History claims additionally require the owning
receipt/history verification boundary.

**Missing G2 relation:** a reviewed prover/verifier must establish knowledge of
nonzero canonical `s` satisfying the *actual* destination relation for the exact
approved public `O`, and bind that proof to the complete consent/control
transcript above. It must reject transplant across destination, domain,
derivation contract, program/version/terms, delivery requirement, association,
request/revision, challenge/audience or validity. It must explain separately what
recipient delivery-key possession establishes. No assertion of note inclusion,
spent status or future allocation follows from unfunded destination control.

**Proposal:** preserve NAM's destination relation and reuse reviewed
purpose-bound knowledge-proof components only after review of the exact new
statement, profile, prover and verifier integration. Existing canonical fields,
owner arithmetic, statement/challenge binding and proof-isolation patterns are
reuse candidates, not an available unfunded-control API. Introducing a separate
control key would require a reviewed binding to `O` and extra recovery material;
changing destination identity would also change receiving/recovery semantics.
Neither alternative is selected implicitly.

S12 selects no new circuit, key generation or cryptographic protocol. A nonexistent
note, zero-valued fake receipt, `ControlOnly` label, contact signature or unrelated
Ed25519 signature is not a substitute. Actual unfunded control remains
**Unsupported / Unestablished**. A parser, matching commitment, software commit
or caller-supplied boolean cannot return Accepted/Verified control. S13 genuine
control acceptance remains blocked on G2 even when S12 DATA checks pass.

## Enrollment authority and launch authority

**Requirement:** enrollment expectations must be obtained independently of the
package/endpoint response they authorize. A receipt cannot nominate its own key.
Launch expectations are separately authenticated; a valid enrollment receipt
cannot appoint final genesis, runtime authority or a launch-signing key.

**Proposal for G3:** native configuration separately pins a versioned enrollment
authority, audience, program/terms and allowed transcript/control policy through
an authenticated release/operator distribution process. A future receipt must
bind exact request/revision/consent/destination/delivery/association and status.
Acceptance acknowledges enrollment only; it is not entitlement or proof of funds.
The distribution process, operator identity and accountability remain unassigned
and require approval. One operator may serve both enrollment and launch only
through an explicit decision preserving separate purposes and validators.

Rotation must be authorized under the previously independently trusted policy or
a separately authenticated replacement policy. Preserve previous keys, terms,
accepted bytes and receipts needed to verify old evidence. An incompatible
version or changed destination/terms/delivery requires explicit needs-action or
refusal and approved transition consent; transport retry must not silently revise
it. Conflicting receipts for the same original, divergent revisions, unknown
cutoff/finalization state and missing historical authority evidence remain
unresolved, with originals retained. Prefer exact original retries and explicit
supersession before finalization; the final conflict/cutoff/appeal rules are G3
OPEN. Expiry of submission permission does not erase surviving accepted evidence.

**Proposal for G4:** independently authenticate a launch statement that binds the
original intended domain, accepted description/program/version and exact stable
destination to the actual full nonzero runtime tuple. Also authenticate every
additional context required by the selected consensus verifier (native/CEC
genesis, chain/profile/configuration, proof/helper material and applicable
checkpoint policy). Define rotation, fork/conflict, incompatible-version and
expiry behavior before use. No RPC label, enrollment response or structural hash
link is launch authority; uncertain/conflicting launch remains Unestablished.

[P8](../dpos-s07-p8-client-trust.md) demonstrates development ingredients:
independent exact pins, genuine signed replay and F+1 authentication of state F,
currentness/expiry checks, and DATA outputs that cannot reconstruct authority.
[P9](../dpos-s07-p9-client-continuity.md) adds retained anchor facts, a durable
time floor and exact staged continuation while each invocation reauthenticates
independent pins and replay. P9 does not detect rollback of its only selected
record to an older valid copy, coordinated deletion/rollback or a compromised
clock. Loss of the whole guard requires external authority to distinguish it
from a fresh instance. These are candidate ingredients, not permanent launch
pins or a universal five-day policy. Operational pin acquisition, secure time,
whole-device rollback protection and permanent consensus/wallet composition
remain OPEN. S12 neither runs nor extends those trust mechanisms.

Launch recognized, enrollment accepted, allocation included, complete authenticated
non-allocation, private delivery available and currently usable account are
separate facts. Missing data in one response means **UNKNOWN**, not zero or
non-allocation. Complete non-allocation needs authenticated completeness for the
exact accepted program/destination and finalized allocation set; no such format
or verifier is supplied here. Allocation inclusion still does not establish
ciphertext availability, recipient decryption, current history or spendability.

## Delivery, survival and missed launch

**Implemented receiving gate:** [ordinary account setup](ACCOUNTS.md#actual-readiness-and-independent-material)
returns awaiting protection. Genuine service enrollment/protection, saved original
kit/card semantic checks and the signed receiving bundle precede ReadyToReceive.
Reopen preserves the durable stage, not a fresh protection result. S12 DATA cannot
bypass this gate or blindly reuse a genesis-bound PNDR bundle before genesis.

Before genesis, only a reviewed intended domain, approved derivation/destination,
program/terms, consent/association and a specified delivery/recovery description
can exist. Final genesis/context, actual allocation commitment/index/inclusion,
authenticated complete non-allocation and current account history cannot yet be
asserted. Delivery-contract hashes are commitments to requirements, not evidence
that a provider is enrolled, paid, protected or indefinitely available.

**Preferred G5 direction:** the distribution/enrollment side funds and retains
initial allocation publication/private delivery and recovery retrieval, with
explicit duration, capacity and failure responsibilities. The approved financial
destination stays unchanged. An independently authenticated launch/allocation
record must bind that destination and original enrollment to exact allocation
commitment(s) and the recipient's delivery descriptor/ciphertext or authenticated
retrieval locator. Recipient authorization, decryption/opening checks and the
owning current-history verifier remain separate boundaries. This permits a
funded account to become usable without the empty wallet making an initial claim
payment. No sponsor, amount, duration or service guarantee is assigned by S12;
Todd's cost/retention policy and the implementing owners must close G5 first.

| Future stage | Necessary surviving material / owner | Missing composition and failure behavior |
| --- | --- | --- |
| Description and consent | Wallet protected original branch/factors sufficient for destination recovery; exact description, intended-domain/derivation expectations and accepted terms/consent | Future backup must retain applicable secret and nonsecret components; seed-only recovery is not established |
| Enrollment accepted | Wallet retains original request/revisions, independently verifiable receipt and prior authority policy; operator retains its authorized exact enrollment record | G3 specifies retention/rotation/conflicts and authenticated retrieval; a missing reply stays unknown and is queried as the original, without routine second signup |
| Allocation and private delivery | Assigned publication/delivery party retains funded ciphertext, exact enrollment→allocation/destination linkage and retrieval data; wallet retains recipient delivery/recovery keys, authorized locators/grants and any required witness/opening material | G5 must specify concrete holders, duration/expiry, availability failures and alternate recovery; commitments do not reconstruct lost bytes |
| Missed launch / restored device | Wallet restores the above plus independently authenticated launch expectations and continuity facts; obtains genuine inclusion or complete absence evidence and current signed history | Authenticate launch and current state afresh before account readiness; no automatic switch/unlock/spend, refund or input release |

Required later journey: accepted enrollment → device loss → disposable testnet
erased → launch missed → restore surviving protected materials → independently
authenticate intended launch → retrieve exact enrollment/allocation/private
delivery → establish current account state without a second routine signup or
initial claim payment. Testnet reset cannot change the receiving identity or
replace missing evidence. This journey requires S13/S14 evidence; it is not run
or demonstrated by S12. If required factors, ciphertext, authority evidence or
locators are lost or expired, report the precise unavailable dependency. Do not
promise complete-loss recovery or perpetual providers; a recovered spending key
alone does not prove private-delivery availability.

Existing FullWallet v3 does not implicitly contain S09's separately protected
`PNDRW09EV1` / `CECRXE01` receiver endpoint evidence. S08's six-family personal
synchronization excludes W10 enrollment; S11 drafts/selection are local-only and
outside FullWallet/personal sync. S12 adds no enrollment persistence or backup
format. Future G5 work must explicitly join enrollment/consent/receipts,
delivery/recovery dependencies and launch trust into protected backup/sync with
coverage and conflict semantics; old backups cannot acquire that coverage by
claim. See [backend scopes](W06-W10-BACKEND.md) and
[current formats](../current-data-formats.md).

## Development model and exact format

The candidate module is a single non-operational public-data structure behind
`wallet-accounts-candidate`, with synthetic development fields and a 4096-byte
encoded maximum. Its purpose/version is distinct from permanent enrollment,
receiving bundles, disclosure proofs, FullWallet and installed-network formats.
It binds every meaning-bearing field with canonical bytes and a domain-separated
commitment; unknown purpose/version/fields, noncanonical lengths, truncation,
trailing bytes and oversized input refuse. Independent development expectations
must compare the complete binding, including destination, program/terms,
participation and delivery/control requirements. Those fixture expectations are
trusted test inputs, not a qualified production trust source.

The static model omits mutable request/revision/challenge lifecycle rather than
pretending to implement S13. Its commitment identifies the exact original
static description. Future transcript lifecycle above requires its own reviewed
encoding and challenge/receipt validators. There is no opaque extension payload,
key export, persistence, submission, setup hook or executable path field.

Successful validation means **development consistency only**: non-enrollable,
control-unestablished, launch-unestablished and no financial readiness. It has no
conversion into `AccountContext`, `InstalledNetwork`, `AccountRoute`, CURRENT,
ReadyToReceive, approval or runtime admission. Existing S11 complete-nonzero
context checks remain in force. Unsupported actual proof evidence cannot be
turned into a successful verifier by a callback or caller-set flag.

[`pregenesis_development`](../../crates/cec-wallet/src/pregenesis_development.rs)
is exposed on Linux with `wallet-accounts-candidate`. The public API is
`DevelopmentDescription::{new,decode,encode,commitment,validate}` and
`DevelopmentExpectations::new`. `validate(&DevelopmentExpectations)` returns
`ConsistentDevelopmentData`; its `enrollment_status()` is `NonEnrollable`, and
`control_status()`, `launch_status()` and `financial_status()` are `Unestablished`.
Expectations have no decoder or trust loader: the normal-library consumer must
supply separate independently chosen fixture fields rather than decode the object
as its own expectation. S12 supplies no authenticated permanent configuration.

Canonical order is the table below. `Id` means exactly 32 bytes, nonzero as a whole;
it is a typed identifier/commitment, never an arbitrary payload. All integers are
unsigned little-endian with the stated fixed width. Fixed IDs have no length
prefix. The optional association has exactly one tag; no padding or extension
section follows it.

| Order | Field | Exact encoding / admitted value |
| --- | --- | --- |
| 1 | Magic | 32 ASCII bytes: `CEC-PREGENESIS-DEVELOPMENT-ONLY` followed by NUL |
| 2 | Grammar version | u16 LE, exactly 1 (`01 00`) |
| 3 | Purpose | u8, exactly 1: development receiving description |
| 4 | Intended launch | `Id` |
| 5 | Derivation contract | `Id` |
| 6 | Synthetic namespace association | `Id`; assigns no permanent derivation meaning |
| 7 | Program | `Id` |
| 8 | Program version | u32 LE, nonzero |
| 9 | Terms | `Id` |
| 10 | Destination format | u8, exactly 1: canonical NAM owner field |
| 11 | Destination | 32 canonical little-endian Pasta `Fp` bytes, nonzero; no proof of owner knowledge |
| 12 | Delivery/recovery contract version | u16 LE, exactly 1 |
| 13 | Delivery/recovery commitment | `Id` |
| 14 | Control requirement | u8, exactly 1: unfunded NAM owner knowledge required, unestablished |
| 15 | Control contract | `Id`; identifies required statement/contract, not a successful proof |
| 16 | Participation | u8 `00` for absent; u8 `01` followed by `Id` for program-scoped association |
| 17 | End | Exact EOF |

The encoded length is exactly **300 bytes** without participation or **332 bytes**
with it. The decoder first refuses anything over **4096 bytes**; the closed grammar
then rejects every other noncanonical length/unknown tag or version, truncation,
trailing data, zero ID and noncanonical/zero destination. It never normalizes a
field, reduces a scalar or falls back to a permanent/older format. A different
well-formed synthetic destination is allowed under its own independently supplied
expectations; the model is not a fixture allowlist.

The description commitment is exactly
`SHA256(ASCII("CEC-PREGENESIS-DEVELOPMENT-COMMITMENT-v1") || NUL || canonical_bytes)`.
It covers magic, version, purpose and every table field/tag. Equality checks the
entire `DevelopmentFields` binding, including optional participation; matching a
hash or caller-provided expectation supplies no origin authentication. The fixed
synthetic byte/commitment vectors and ordinary-library consumer are maintained
with the module's focused tests, not inferred from a successful parser.

## Prerequisite and decision register

Every permanent choice below remains explicit; unknown reviewers are not assigned
by this draft. Todd owns product/policy approval. Source feasibility or a passing
model test is evidence only within its development scope.

| Gate | Decision / evidence owner | Current status | Preferred direction and tradeoff | Exact closure evidence / dependent work |
| --- | --- | --- | --- | --- |
| G1 permanent namespace and derivation/discovery version | Todd: product freeze; wallet/crypto reviewer: **unassigned** | **OPEN**, only DevV1 specified | Stable intended domain independent of genesis; reviewed separate branches and explicit version. Extra launch association avoids circularity; incompatible changes require transition rather than reinterpretation | Reviewed permanent construction, exact vectors, recovery/discovery and incompatible-transition policy before durable public enrollment; S13 permanent use depends on this |
| G2 unfunded destination control | Wallet/crypto design and review owner: **unassigned**; Codex supplies inspected feasibility map | **OPEN / Unsupported** | Preserve NAM owner relation and review a purpose-bound knowledge proof; costs real statement/profile/prover/verifier work. Separate control keys add binding/recovery costs | Exact complete transcript statement, reviewed genuine prover/verifier and adversarial transplant/replay evidence before S13 genuine control acceptance |
| G3 enrollment authority, operator, terms, conflicts and cutoff | Todd: policy; enrollment implementer/reviewer: **unassigned** | **OPEN** | Independent native authority/audience expectation, exact private fields, original retries and explicit conflict/supersession rules; requires authenticated configuration and operator accountability | Approved operator/terms/visibility/retention, independently pinned authority, rotation/history and conflict/update/cutoff/finalization validators with evidence; usable development trust must exist before dependent S13 work |
| G4 launch trust and accepted-version association | Todd plus consensus/wallet design and review owners: **unassigned** | **OPEN** | Independently authenticate intended-domain/accepted-description→actual full tuple; reuse reviewed replay/currentness/continuity ingredients where applicable. Requires external trust acquisition and fork/time policy | Reviewed binding, pins/policy provenance, rotation/fork/expiry/version rules and genuine current-history composition before S14 launch verification |
| G5 allocation, private delivery and no-claim-fee recovery | Wallet/consensus/enrollment implementers/reviewers: **unassigned**; Todd: retention/cost policy | **OPEN** | Distribution side funds initial delivery/retrieval; preserve destination and explicitly protect survivor set. Requires a finite funded retention/availability contract and backup/sync joins | Concrete protocol and assigned holders/funding/duration/failure behavior; authenticated allocation/private-delivery linkage and missed-launch/device-loss/testnet-reset restoration evidence without initial claim fee before S14 readiness |
| G6 participation policy and public disclosure | **Todd** | **INTENTIONALLY_UNDECIDED** beyond minimal consented association | Keep program association narrow and nonpublic by default; additional metrics/eligibility/public disclosure require explicit consent/policy. Less correlation means no uniqueness/score inference | Separately approved policy/consent and applicable evidence if broader participation is selected; not required for this static description; no amount/score/eligibility/Sybil rule selected |
| G7 public execution | **Todd**, through separately selected activation/qualification | **DISABLED / NOT_SELECTED** | Keep development DATA unable to promote itself; later explicit execution scope costs a separate qualification/activation decision | Explicit exact-target authorization and selected qualification; no S12 PASS, merge or development namespace authorizes public enrollment/launch |

S12 can pass for its selected contract/model checks with these permanent gates
OPEN. It does not supply S13's missing real control or operational development
trust/delivery mechanisms. Those dependent S13 portions remain conditional and
deferred; S14 additionally needs G4/G5. Neither successor is selected by this
slice. Simplification: one static bounded description replaces speculative
mutable enrollment stores, generic verifier callbacks and negotiation layers;
no existing monetary, privacy, signing or recovery safeguard is removed.
