# Current NAM construction and contract

This is the maintained current NAM monetary and runtime contract. Canonical
types and encodings live in [`cec-nam`](../crates/cec-nam/src/lib.rs); this
document states their meaning and enforcement owner. Public/default NAM admission
remains disabled. Current initialization, supply, settlement, conditional fees,
owner payments and original-kit recovery are implemented. Decoding, native hash
computation, a signature check, proof verification and current ledger eligibility
establish different facts.

[S12](https://github.com/echo28303/cec-support/blob/e2eb4240cfac9eab8f03cfcf505fc2a1fadca927/reports/CEC-NAM/S12/SUMMARY.md)
passed bounded current-format native development acceptance at source
`993c1108c8277486bf1c11a616c2b699c20b34b0`: four financial operations I/T/C/O in
three native financial entries, thirteen new outputs, seven spends and fee12 at
F12. Twelve genesis allocations comprise four pools and eight note commitments;
the tree grows 8→21. Its healthy-original-pair restore uses Bob's earlier kit,
authentic FENCE1→2, guarded same-destination continuation and recovered-note
spending. This is a fixed Linux/headless/loopback synthetic context, not public
activation or complete DPoS qualification. The report owns actual executed-role
provenance: compatible owner corrections and reused engine/history objects are
not all rebuilt from the accepted source HEAD. Earlier slice names below identify
implementation lineage, not unstarted duties or new execution claims. Use the
[source map](#current-source-map-and-development-boundary) to reach each
enforcing implementation and its canonical guide.

The owner selected two explicit token supply policies: immutable lifetime-issued
caps for ordinary capped tokens, and issuer-managed supply without a fixed
lifetime cap for stablecoin/wrapped assets. Both retain exact issued/burned/
outstanding accounting and preserve their policy on key rotation. Manual fee
sponsorship is open to anyone using their own independently authorized CEC
funding. A contribution binds the exact unchanged target; no target-owner
relationship is required. See [nam-fees.md](nam-fees.md).
The DPoS initializer selects native precision **0**: one CEC is one atom.
Generic token precision remains independent within the checked finite domain
below. This does not authorize a public deployment or convert existing state.

## Selected note relation and capacity

[`note.rs`](../crates/cec-nam/src/note.rs) promotes the native S01 helpers once.
The promoted joined circuit lives in
[`circuit.rs`](../crates/cec-nam/src/circuit.rs), with its canonical builder and
verifier in [`proof.rs`](../crates/cec-nam/src/proof.rs). Use Pasta `Fp`,
Halo2 Poseidon `P128Pow5T3`, width 3/rate 2, constant-length domain `L` for
`H_L`. The fixed integer tags are owner `0x4e414d01`, note `0x4e414d02`,
nullifier `0x4e414d03`, tree `0x4e414d04`. The relations are:

```
owner = H_2(OWNER_TAG, nonzero spending_secret)
cm    = H_6(NOTE_TAG, asset_lo128, asset_hi128, amount_u64, owner, rho)
nf    = H_3(NF_TAG, spending_secret, cm)
node  = H_4(TREE_TAG, level_0_through_31, left, right)
```

`AssetId` is all 32 identity bytes. Little-endian bytes 0–15 and 16–31 become
two independently bounded unsigned 128-bit limbs; no field reduction,
truncation, ticker or registry index replaces equality of all 256 bits.
Native CEC alone is the all-zero asset ID. `FieldBytes` accepts only canonical
32-byte little-endian `Fp` encodings using checked `from_repr`, never reduction.
The private opening contains exactly asset, positive `u64` amount, owner and
rho. `Opening::new` and `Opening::from_allocation` generate fresh independent rho
from the system RNG; it is unrelated to an input nullifier. Constructors confer
no issuance or ledger inclusion authority.

The selected current proof shape has three inputs, seven outputs and depth 32
(one NAM tree, capacity `2^32` appended real commitments). This supports CEC
and two tokens in one atomic payment, multiple recipients and change. Fee funding
and change consume the same slots; seven outputs do not imply seven recipients
or unlimited batching. It is one finite shape, with no class negotiation. Wire
nullifiers/commitments are ordered compressed active lists bounded by 3/7.
The maintained builder/verifier map them to leading active slots and trailing
all-zero inactive slots, with circuit prefix constraints.
No inactive slot is appended or marked spent. The append count is the active
output count, not seven. The historical S01 circuit allowed arbitrary private
selector placement; its evidence is distinct from this current constrained
prefix relation.

Each active note has amount 1 through `u64::MAX`. Active inputs prove nonzero
secret knowledge, owner relation and depth-32 membership in one root. Active
public nullifiers and commitments must be nonzero. Inactive slots have zero
asset limbs, amount, owner and rho, and zero public effect. They represent no
notes. Empty/zero-value asset labels therefore cannot introduce real assets.
There is no dummy private-opening encoding.

For each complete asset identity, an ordinary transfer enforces exact integer
`inputs = outputs + offered_fee` for CEC, and `inputs = outputs` for tokens.
The equation is over the same asset limbs and amounts committed by each note,
including every asset appearing on either side and the reserved native row.
There is no cross-asset netting. An ordinary kind cannot enable mint or burn.

`nf` binds the secret and complete note commitment. Root/path/position,
transaction fee, output ordering, recipients, ciphertext and proof randomness
are absent. Reproving or moving a membership witness cannot refresh spent
identity. A different opening is a different note. The body rejects duplicate output
commitments within each candidate. The common evaluator also refuses every
commitment already appended anywhere in current NAM history, and duplicates
across a proposed checkpoint/genesis, before any append: identical commitments share one spent
identity and cannot represent two separately spendable intended outputs. An
exact retry resolves to its existing transaction before these new-append checks.
Current duplicate-nullifier
and spent-set checks remain mandatory; retries use the same exact candidate
bytes and must not sign/reprove an uncertain payment.

## Integers, precision and finite issuance

[`amount.rs`](../crates/cec-nam/src/amount.rs) owns canonical client atomic-unit
strings: `"0"` or a nonzero first digit followed by decimal digits. Reject signs,
fractions, exponents, whitespace, leading-zero alternatives, non-ASCII digits
and overflow. Display uses authenticated asset precision at the client boundary;
internal processing uses checked typed integers without string conversions.

Notes and fees use `u64`; transaction totals and supply use checked `u128`.
Three maximum input notes total `55,340,232,221,128,654,845 < 2^66` atoms.
Seven maximum output notes total `129,127,208,515,966,861,305`; adding a maximum
fee is `147,573,952,589,676,412,920 < 2^67`. These intermediates fit `u128` and
are far below the `Fp` modulus (greater than `2^254`), so the selected bounded
relation cannot satisfy conservation by field wraparound. The maintained
circuit preserves both range constraints and complete comparison rows.

The generic authenticated arithmetic/codec precision domain is **0 through 9**.
The DPoS partition requires native precision0; ordinary NAM synthetic fixtures
may exercise other supported values. Token precision is unchanged. Higher precision
is unsupported;
there is no automatic denomination conversion or alternate proof range.
At precision `d`, native authorization is:

- Genesis issuance: `200,000,000,000,000 × 10^d` atoms.
- Future protocol headroom: `800,000,000,000,000 × 10^d` atoms.
- Total lifetime authorization: `1,000,000,000,000,000 × 10^d` atoms.
- Per eligible block: `4,000,000 × 10^d` atoms, for 200,000,000 eligible blocks.

These checked quantities fit `u128` throughout 0–9; the largest cap is `10^24`
atoms. Each maximum reward is `4×10^15` atoms and fits `u64`. Eligible
block counting and distribution use authenticated native economics and the
existing DPoS pool consumer; they are not caller-selected token mint authority.
Future headroom is not a genesis note, balance, paid fee or already-issued money.
The native supply snapshot validates genesis issuance, eligible reward count,
future issued atoms and burns with checked arithmetic; it does not advance
state or determine which blocks are eligible.

The allocation manifest has at most 65,536 explicit positive bounded allocations.
The adopted partition determines which become liquid notes or protected backing.
Even at synthetic `d=9`, the minimum note count to represent the whole genesis
amount is 10,843; at `d=8` it is 1,085 and at `d=0` it is one. These are arithmetic
fixtures, not allocation policy or practical startup benchmarks. The actual
allocation manifest must obey amount, count, sum and tree-capacity checks;
owner/recipient distribution can require more notes than these minima.
Allocation declarations additionally refuse owner zero as a narrow obvious
unspendability guard; this does not prove knowledge of a spending secret. Allocation
validation authenticates the configured recipient/owner association.
`Opening::from_allocation` constructs a matching fresh-rho note; authenticated
genesis instead uses the deterministic construction below. Later spending proves
secret knowledge. Ordinary output owner fields retain their canonical-field domain. The manifest
declares every allocation explicitly. Ordinary payments remain one atomic 3/7
operation and are never silently split to satisfy a value or slot bound.
Depth-32 append capacity is finite over history; the evaluator checks actual remaining
capacity before acceptance. No tree rollover or automatic reset is defined.

## Admission, issuance and genesis authority

[`supply.rs`](../crates/cec-nam/src/supply.rs) and
[`operation.rs`](../crates/cec-nam/src/operation.rs) own the exact bounded
registry/allocation/operation fields. There are at most 4,096 admitted token
records. Registry authority comprises asset ID,
precision, issuer key, supply policy/counters and monotonic authority nonce.
Names, tickers and logos are metadata with no monetary authority. There are
no issuer hooks, seizure/viewing privilege or permissionless registration.

The development-team admission selects one immutable `SupplyPolicy` per token:

- `LifetimeCap(cap: u128)` is the ordinary capped-token rule. Require
  `issued <= cap`. Cap 100, mint 80, burn 20 leaves issued 80, burned 20,
  outstanding 60 and exactly 20 remaining mint authority. Burn does not
  replenish lifetime headroom.
- `IssuerManaged` supports stablecoin/wrapped-asset issuance and redemption
  without a fixed lifetime cap. Mint 80 then burn 20 leaves issued 80, burned
  20 and outstanding 60; an authorized later mint of 50 produces issued 130,
  burned 20 and outstanding 110. This is not constrained by a lifetime cap
  of 100. It still requires current issuer authorization for every mint.

Both policies use checked `u128` cumulative issued and burned counters,
require `burned <= issued`, and derive `outstanding = issued - burned`.
Counter overflow refuses; issuer-managed does not mean unbounded arithmetic.
`TokenRecord::remaining()` returns `Some(cap - issued)` for lifetime-capped
tokens and `None` for issuer-managed tokens; neither result authorizes minting.
Rotation preserves policy, any cap, all counters and replay protection. There
is no policy conversion on rotation or fallback. The canonical enum codec
in `supply.rs` has only these two cases; this is not an issuer hook framework.
Runtime registration, mint, issuer-held burn and rotation use the common current
ledger and durable writer. Default network admission remains disabled; the
selected isolated NAM development fixture requires its checked permit. DPoS
partition admission remains disabled independently of that permit.

For both token policies, the issuer can burn only issuer-held or returned
notes whose spending authority it possesses. Ordinary holders have no direct
burn right. A transfer/return to the issuer remains outstanding supply until
the actual authorized burn. Issuer status grants no forced
burn of another holder's notes, seizure, viewing privilege or ability to
rewrite a balance. Burns require the consumed notes' spending-secret knowledge
as well as current issuer authorization. Burning alone proves no off-chain
redemption, reserve backing or external collateral transfer.

| Operation | Authority and positive-value source | Current-state obligation / owner |
| --- | --- | --- |
| Register | Development-team admission signature over exact candidate authorization, including the selected supply policy; token ID cannot be native | Registry checks current context/key, uniqueness, policy/precision and initial nonce zero; common-ledger application checks any funded fee proof; no mint implied |
| Mint | Current registered token issuer signature; declared issuance is the only allowed extra output value | Current reducer checks issuer/nonce and policy-specific counters; joined proof binds public asset/delta to the exact ordered committed notes |
| Burn | Issuer-held/returned notes only, actual spending-secret knowledge and current issuer authorization; declared public burn delta plus outputs/fee exactly accounts for inputs | Joined proof enforces the exact deficit and real spending authority; current issuer/nonce and finalized spend checks join atomic counter/note/fee effects; no holder-only burn, cap replenishment or seizure |
| Rotate | Current issuer signature covers new issuer and next nonce | S08 preserves supply policy, any cap and all counters, and rejects old-key/nonce replay after rotation |
| Native reward | Reserved protocol authority and authenticated eligible-block context, never token issuer/admission authority | `Registry::finalize_native_subsidy` and the common finalized evaluator advance eligible issuance and feed the existing pool consumer; caller-submitted `NativeReward` candidates refuse |
| Ordinary / contribution | Each payer proves knowledge of their own consumed notes' spending secrets and the kind-specific relation; sponsorship needs no target-owner authority | Joined proof establishes funding/conservation; common evaluator enforces anchors/nullifiers/capacity; conditional groups require exact target/exclusion/slot authority and atomic settlement |

Registration, issuer signing, note spending and native protocol issuance are
separate authorities. S02's real strict Ed25519 checks authenticate issuer and
admission messages where applicable; they do not verify note proofs or state.
Native reward syntax does not authorize a caller to mint CEC.

A transfer-time private registry-membership proof is unnecessary under the
selected positive-note inheritance rule: direct genesis admits each
positive allocation against its registry and native authorization; each token
mint and automatic native subsidy uses its separate authenticated authority;
ordinary and burn/change outputs can only carry a positive value inherited
from admitted inputs through per-asset conservation. Supported DPoS payouts
authenticate existing protected backing. Conditional contributions spend admitted
CEC only. Zero dummy slots are never notes. Thus every possible positive source
has admission checked where value originates. Only implemented joined value-entry
branches may be admitted; caller-submitted native reward and bare-contribution
admission remain refused. Automatic subsidy and conditional groups have distinct
enforced authorities. Conservation alone without these positive-source rules is
insufficient. An arbitrary unbacked zero label cannot become a positive output.

S03 starts directly with the current registry and explicit native/token
allocation manifest. Allocation totals equal declared issuance; registry and
supply counters match that exact manifest. There are no predecessor balances,
notes, roots, conversion records, legacy kit inputs or obligation bridges.
Allocation validation, current note/proof construction and complete authenticated
initialization are separate implemented steps; codecs alone build none of them.

## Registry and authorized allocation state

[`registry.rs`](../crates/cec-nam/src/registry.rs) provides one reusable state
component using the types/codecs above. `GenesisConfig` contains the exact
canonical S02 bootstrap, registry and allocation bytes selected independently
by development configuration. It is a **trust input**, not a self-authenticating
manifest or verified token. The trusted instance must not be populated from
the same untrusted request being checked. This is direct configuration authority,
with no extra genesis signature scheme. The authenticated initializer binds these
exact declarations and real commitments/root to final genesis below.

`AllocationState::initialize(trusted, supplied)` compares every configuration
byte, decodes only current bounded formats and uses
`supply::check_genesis_declarations` for exact per-asset sums and initial counters.
All validation finishes before returning owned records through immutable getters.
Native genesis equals the entire configured 200T scaled authorization, future
issued/reward count/burned are zero, and every token's lifetime issued equals
its explicit allocations with burned/authority nonce zero. The selected cap
applies immediately; issuer-managed uses its distinct policy. Allocation
identities are `(asset, ordinal)`, with sorted asset groups and contiguous
per-asset ordinals. Multiple legitimate declarations may share a recipient
and amount. Reconstructing these records does not credit an account again.

`AllocationState::registry(authenticated_context)` supplies the initial
`Registry` for a current descriptor, checks its bootstrap identity and stores
that context and the configured admission key. Descriptor provenance and the
real final genesis/proof/policy identities belong to complete initialization. Tests
use explicitly synthetic descriptor IDs; no fake roots or commitments are made.
`Registry::register(candidate)` handles proofless zero-fee registration; funded
registration uses `Registry::apply(candidate, proof)`. Both use real strict
Ed25519 `Candidate::check_registration` and check current token uniqueness/capacity
before inserting a zero-issued token and its operation identity.
The selected token ID is the exact signed nonzero 256-bit ID; S02 selects no
issuer-derived ID rule. Register's per-asset nonce must be zero; subsequent
issuer operations use `TokenRecord::next_nonce()`. There is no global admission
nonce. Exact retries and conflicting duplicates refuse without mutation or
resetting any issuer, policy, supply or nonce. A prior signature result conveys
no reusable state bypass. Zero-fee control shape has no note effects or proof.
Positive-fee registration requires real CEC funding/change and its exact proof; neither form mints tokens.

`Registry::tokens()` exposes current issuer/policy/counters immutably.
`Registry::check(candidate)` validates current admission/issuer authority, the
shared per-asset next nonce, immutable policy and checked cap/outstanding value.
`Registry::apply(candidate, proof)` repeats those checks and requires exact opaque
monetary proof evidence for mint/burn; a public counter or unrelated proof is
insufficient. Positive-fee registration/rotation also require their exact funded
proof; zero-fee controls have no note effects. The common evaluator stages this
reducer with actual note/spend/fee/outcome changes. Conditional contributions
settle only through their group; automatic native subsidy has its separate
authenticated finalized path.

`Registry::encode_records()` retains its narrower declaration purpose. Complete
current `NAM-LIVE1` bytes also bind context, admission key and runtime registration
identities. Their digest is mandatory in application state, paged head and the
existing guarded atomic writer batch. Missing/corrupt current state refuses;
reopen never reconstructs it from immutable genesis. Historical replay applies
operations in historical order, including the issuer then valid. Exact settled
byte retries resolve the authenticated prior outcome before current-key checks;
conflicting bytes cannot reset counters, notes, fees or signing obligations.

## Current supply and authority sequencing

The one joined trusted monetary relation proves, for each full asset identity,
`inputs + mint = outputs + burn + (fee for CEC only)`. Mint and burn have explicit
mutually exclusive public modes, positive u128 deltas and two bounded 128-bit
asset limbs. Existing positive u64 notes, ownership, membership, stable
nullifiers, ordered commitments, active prefixes and duplicate-effect refusal
remain constrained. Zero-fee mint has no inputs; a positive mint fee requires
real CEC inputs/change. Only the authorized token gains value; unrelated assets
cannot enter issuance outputs. Burn keeps real spend authorization and exact CEC funding;
a zero-fee full burn may have no output. No dummy note or ciphertext is created.

The issuer signs the completed canonical body plus final monetary proof. Burn
carries the same next nonce as mint and rotation and requires that issuer
signature in addition to note spending knowledge. Issuer keys and shielded
spending secrets remain separate purpose-specific types. Issuer rotation changes
no policy, cap, cumulative counters or existing holder note ownership. A return
by a holder is an ordinary transfer and does not retire supply.

Typed admission/issuer-sequence claims accompany real nullifiers through the
same reservation, publication and durable signing path. Registration claims an
asset; mint/burn/rotation share `(asset, nonce)`. Conflicting claims cannot receive
contradictory local promises. A valid competing certificate follows the existing
certificate/safety-halt rules, never a preference for a newer key. Obsolete
pending signatures are suppressed across restart while history remains retained.
Timeout and proposal rejection do not release a binding obligation.

Dependent controls must finalize before their successor is admitted: admission
checks committed current state, so unsupported same-block dependencies refuse
before any promise. The canonical proposal fold still uses evolving registry
state and rejects same-nonce/cap/rotation races atomically. All supply, notes,
spends, outcomes and CEC fee holding share one durable transition. The
current funded grammar preserves inputless zero-fee Register/Rotate and
no-input zero-fee Mint. A positive offer uses real CEC inputs/change in the
same operation, with the full control/issuance intent bound by the note proof
and completed issuer/admission signature. See [nam-fees.md](nam-fees.md) for
the shared conditional market, resource and pool-consumption contract.

S04 consumes `AllocationState::{bootstrap,native,tokens,allocations}` and the
actual `Allocation` asset/ordinal/owner/amount records through
`Opening::from_allocation` to construct fresh-rho notes. `NoteTree`,
`Membership` and `SpendWitness` supply real current paths/owned witnesses,
without authenticating roots or granting allocation/issuance authority. S05
combines those artifacts with these exact records and ordered roots, authenticates complete initialization and integrates
the reducer/effects. S08 consumes current issuer/policy/counters/nonces for real
issuance, issuer-held/returned burns and rotation, preserving consumed lifetime
capacity and replay identity. These interfaces confer no spendability.

## Identity order and authentication

`Id` is 32 bytes. The common `digest(domain, parts)` is SHA-256 of
`LE64(domain_length) || domain || (LE64(part_length) || part)*`; lengths frame
every part. Fixed tags identify one current codec, not negotiable versions.
Rust encoders are authoritative for tags, field order, counts and bounds.
Unknown tags, unsupported kinds/formats, noncanonical fields, oversized lengths,
truncation and trailing bytes refuse before attacker-directed large allocation.
There is no legacy reader or conversion.

The dependency graph is acyclic:

1. Canonical bootstrap encodes the network seed/identity, finite monetary
   configuration and authority inputs defined in `supply::Bootstrap`.
   `bootstrap_id = digest("NAM/bootstrap", [bootstrap_bytes])`. Bootstrap
   contains network identity, native precision and the development admission
   key. Artifact/policy IDs occur in the operation context below; duplicating
   them in bootstrap would create conflicting initial/current authorities.
2. Asset IDs and owners can be constructed now. Ordinary note primitives can
   also construct independent random-rho notes; deterministic genesis notes
   wait for the adopted disposition plan. The
   selected S01 commitment does not include a final genesis/context hash;
   note domain separation comes from its fixed tag and authenticated current
   ledger. Membership/operation context prevents using another network's root.
3. The initializer authenticates the complete adopted allocation disposition.
   DPoS preparation follows the additional acyclic order in
   [dpos-initialization.md](dpos-initialization.md): declarations, registered
   authority/economics, registry-bound owner instructions, adopted plan, then
   liquid notes. Final genesis identity is
   `digest("NAM/genesis", [bootstrap_id, canonical_registry_bytes,
   canonical_allocation_manifest_bytes, partition_plan_bytes, proof_id,
   policy_id, canonical_commitments_and_root_bytes])`.
   Canonical registry/declaration bytes and stateless cross-declaration checks
   live in `supply.rs`; S03 supplies authenticated allocation records in
   `registry.rs`, S04 constructs real notes/proof artifacts, and S05 assembles
   commitments/root and complete initialization.
4. The current authenticated descriptor binds the production proof artifact
   identity and resource policy identity. These independently selected IDs bind
   genesis construction and the final genesis identity, then occur in operation
   `Context`, alongside bootstrap and final genesis IDs. The S04 verifier
   compares these with its independently supplied trusted `Context` and binds
   them to the proof statement. S05 authenticates descriptor provenance with an independent complete descriptor pin.
   Proof artifact identity is fixed independently of the per-network
   bootstrap/genesis, avoiding a circuit-identity cycle. Bootstrap contains no artifact/policy selection. There is one current proof
   profile. `context_id = digest("NAM/context", [bootstrap_id || genesis_id ||
   proof_id || policy_id])` uses that fixed 128-byte field order.
5. Encode the complete canonical operation body, including kind, context,
   ordered effects, root, fee and applicable target/authority/supply fields.
   `intent = digest("NAM/intent", [body_bytes])`. S04 proves this exact intent
   and its hidden relation. S01 proved only its smaller public instance.
6. Add proof bytes. Required admission/issuer authorization signs
   `digest("NAM/authorization", [body_bytes, proof_bytes])`, using strict
   Ed25519 verification. This order signs once after the proof; no temporary
   transaction or upstream signed bundle is re-signed merely to add proof.
7. Encode body, bounded opaque proof and the applicable authorization exactly.
   `transaction_id = digest("NAM/transaction", [candidate_bytes])`.
8. Construct final private payload/encryption using that completed ID and
   ordered output index. Private payloads, ciphertexts, grants and envelope
   instances are outside candidate bytes/ID. No ciphertext can change the
   operation's authorized effects or create an identity cycle.

A fee contribution binds a completed target ID and the exact initial-exclusion
evidence ID. The target does not include future contributions, and attaching
a contribution never rebuilds/reproves the target. Anyone may manually sponsor
it using independently authorized CEC notes. The sponsor proves ownership of
their own funding, CEC-only conservation and the exact target/context/exclusion
binding; knowledge of the target ID grants no authority over target inputs or
outputs. There is no fee nonce, target-owner tag, shared-secret relation or
extra spending signature. Wire input nullifiers remain sorted strictly by
their canonical 32-byte encoding. The full intent and public contribution bit
bind these fields in the maintained S04 proof; contribution constraints require
CEC-only input and change. They were absent from S01. See
[nam-fees.md](nam-fees.md) for conditional collection and protection rules.

## Binding and implementation ownership

| Field/property → representation/disclosure | Proof or signature binding | Effect/current-state enforcement → owner |
| --- | --- | --- |
| Asset/amount/owner/rho → private 256/u64/Fp/Fp opening | S04 joined note relation uses identical copy-constrained cells | S04 constructor/prover; S03/S05/S08 admission-origin rule |
| Root, ordered active nullifiers/commitments, CEC fee → public canonical Fp lists/u64 | Current 20-element monetary instance described below; constrained prefix padding and full intent | Common evaluator authenticates root window, duplicate/current spent set, nonzero effects and actual append count |
| Nonzero spending secret, owner, membership path → private | S04 knowledge/owner/path relation | S04 current proof artifacts; wallet retains secret/history |
| Kind, context and all public supply/target fields → public body | Complete intent and public supply-mode/asset/delta binding; issuer/admission signatures additionally cover exact body plus proof | Current registry and common evaluator own kind-specific state/authority checks; native economics owns subsidy eligibility |
| Proof bytes → bounded opaque candidate bytes | Exact bytes covered by required signature and final transaction ID; opaque decoding is not proof verification | S04 real verifier plus artifact/context match |
| Sponsored fee → public completed target/exclusion IDs and CEC offer; private independent funding | S04 proves sponsor input ownership, CEC-only conservation and exact target/context/exclusion binding; no target-owner relation | Shared fee integration/DPoS eligibility, funding conflicts, reservation and conditional settlement; shared fees contract |
| Bootstrap/registry/allocation/root → deterministic current-only initialization | Authenticated final genesis closes the DAG; no predecessor proof | S03 data, S04 note relation, S05 complete initialization |
| Private output locator/opening/key association → encrypted final payload | S02 native association only; later HPKE AAD and signed grants bind exact current context/purpose | S05 authenticated inclusion/position; S06–S09 recipient authorization, protection, import and recovery |

Historical S01/S02/S04 results retain their original scopes. The current verifier
accepts transfer, contribution, mint, burn, funded control and supported linked
DPoS claim proofs; proofless zero controls use their separate authenticated
authority path. Caller-submitted native rewards refuse. Immutable proof success
never replaces live registry, root, spent, conditional or writer-authority checks.

## Final private payload, protection and recovery

[`private.rs`](../crates/cec-nam/src/private.rs) defines one fixed-length final
plaintext: context identity, completed transaction identity, `u16` output index,
the opening, and recipient/delivery-key/recovery-key/generation/key-purpose
association IDs. The index is bounded to the seven-output capacity and indexes
the operation's ordered active outputs. It does not index inputs, infer rho
from a nullifier or inherit the old two-action slot policy. There is no memo
field, separate opening commitment, provisional transaction reference or second
later-reference object. The authoritative commitment is recomputed from the
opening and compared to the exact output.

The maintained S06 owner path uses this final payload through the existing
HPKE carrier. Current signed receiving bundles bind canonical owner32 and
purpose-separated X-Wing delivery/recovery keys. The padded `PNDRNAME` envelope
has one final payload per real output; no same-index input pairing,
nullifier-derived rho, slot-0/1 rule or separate later-reference object remains
in ordinary send/import. Sender role is explicit per output; two sender changes
share sender authority without depending on their output indices.

S02 `check_association` compares caller-provided context/transaction, expected
recipient/owner/key purposes/generation and the indexed output commitment.
Caller outputs and expectations remain **untrusted syntax**. Success returns
only `()` and grants no finality, payment credit, append position, witness,
recipient authorization or spendability. No fabricated verified wrapper is
constructed. Real import must authenticate the candidate/proof, committed
history, append position and current spent state, then deduplicate by canonical
note identity (commitment/nullifier with authenticated origin), never by
ciphertext/envelope instance. Repeated delivery cannot produce a second credit.

The maintained owner path reuses existing HPKE carriers, signed grants and
protection machinery. Those boundaries authenticate
all context, transaction/output and recipient/key-purpose associations in AAD
and grants, retain separate spending/viewing/delivery/recovery authorities, and
protect **every** active output including change before exposure. Discovery can
use transport indexes/grants outside the monetary ID; the one final payload is
sufficient once the immutable candidate is completed. Retransmission uses that
same payload association; envelope identity remains a transport property.

The current owner quote and retained command bind full asset identity, exact
amount, separately authorized CEC fee, recipient/current policy and context.
Client amounts/fees are canonical atomic strings; internal values are checked
integers. Funding is selected per asset: token value cannot pay CEC fees,
zero-fee token-only needs no CEC note, and CEC amount plus fee is selected once.
All expected sender changes validate and commit coherently with input
retirement. Reconnect preserves the exact operation/candidate/proof/frames.

Memo/request association stays owner-private in the retained command. The final
payload intentionally has no memo/request field. Incoming request status cannot
be inferred as paid from an equal asset/amount; outgoing approved-request state
uses its exact authenticated operation. Mixed-recipient authoring and full
original-kit restoration/FENCE are implemented; their evidence remains scoped
to the original reports and the current assembled S12 journey.

A current kit made before later receipts must retain current network/bootstrap/
genesis/proof/policy trust, appropriate spending and independent discovery/
delivery/recovery key material, authenticated key-purpose/generation associations,
namespace/grant locators and required retained private signing/history data.
It must be able to discover later protected payloads, authenticate their grants
and current ledger outputs, rebuild witnesses and spend with the original
nonzero owner secret. Keys alone do not establish the retained recovery data.
S06–S09 retain unknown-publication locks, history anti-rewind guards and
writer/FENCE authorization; a timeout or absent reply never releases money.
There is no old-kit reader, history bridge, reconstruction of lost private
signing history from public replay, or reset tool.

Same-owner published reopen uses the existing retained history WAL. A pending
NAM public-history update may be quarantined at provider startup, but selecting
it still requires fresh genuine `CompletedReplay`, the original source lease,
exact parent/epoch/context and matching private overlay/archive. Archive validity
alone grants no public-state authority. Existing signed decisions and all private
signing obligations remain retained. The S28 discovery response is current
`PNDRS19RD` version3, with a u16 history count bounded by the selected capacity;
the displaced version2 refuses. Provider and owner readers must match. This
same-owner continuation is distinct from S12's device-loss/FENCE restoration;
S12 used the healthy original pair, not a new provider-outage/replacement test.

Opening/payload types intentionally omit Debug and clear their owned private
bytes on drop. Encoded private buffers are `Zeroizing<Vec<u8>>`; copied field
values, upstream temporaries and compiler copies have separately limited
lifetimes and are not promised to be erased. S02 tests are codec/association
checks, not HPKE, durable protection, authenticated recovery or onward spending.

## Current source map and development boundary

| Contract boundary | Maintained source or guide |
| --- | --- |
| Canonical NAM2 body, positive-note relation and exact proof | [`operation.rs`](../crates/cec-nam/src/operation.rs), [`circuit.rs`](../crates/cec-nam/src/circuit.rs), [`proof.rs`](../crates/cec-nam/src/proof.rs) |
| Admission, token supply, native authorization and genesis | [`registry.rs`](../crates/cec-nam/src/registry.rs), [`supply.rs`](../crates/cec-nam/src/supply.rs), [`genesis.rs`](../crates/cec-nam/src/genesis.rs) |
| Live eligibility, atomic groups and once-only S+F consumption | [`state_view.rs`](../crates/cec-ledger/src/state_view.rs), [`fee_market.rs`](../crates/cec-ledger/src/fee_market.rs), [`staking/scheduler.rs`](../crates/cec-ledger/src/staking/scheduler.rs), [shared fees](nam-fees.md) |
| Current owner commands, protected output/import and original-kit recovery | [owner API](../crates/cec-wallet/PNDR-OWNER-API.md), [setup](../crates/cec-wallet/PNDR-OWNER-SETUP.md), [wallet guide](../crates/cec-wallet/README.md) |
| Exact supported formats and local role/profile prerequisites | [current formats](current-data-formats.md), [lab guide](../crates/cec-lab/README.md), [artifact guide](../crates/cec-lab/ARTIFACTS.md) |

One current monetary implementation, note/hash relation, fee contract and existing
pool consumer remain. S11 removed the obsolete Ironwood monetary/runtime paths,
readers, fallback, fixtures and launch tools; its
[removal and current component report](https://github.com/echo28303/cec-support/blob/e2eb4240cfac9eab8f03cfcf505fc2a1fadca927/reports/CEC-NAM/S11/SUMMARY.md)
explains retained original-kit/contact/field primitives. They do not constitute
an alternate monetary profile. History, failed evidence and private retained
stores remain preserved; unsupported predecessors fail without conversion/reset.

S12 is the current assembled native acceptance anchor. Earlier supply/burn/rotation,
conditional retirement and provider-loss evidence keep their own identities and
scope; S12 did not rerun every variant. Current DPoS fee consumption is real, while
the separate DPoS P9 report remains core/guarded-archive development evidence,
with native/complete recovery and activation gates still separate. Future client
and platform/custody integration, NAM-compatible swaps, actual issuer/bridge
onboarding, independently operated public services, external assurance and wider
hardware/pressure qualification need separately selected work. Supply mechanisms
prove no external reserves, redemption or token partnership.

## Current verifier and artifact identity

`proof::Artifacts::derive()` deterministically generates Halo2 IPA parameters
at `k=15` and the verifying key for the compiled witness-independent circuit.
`Prover::new(Arc<Artifacts>)` prepares its proving key once. `Prover::build`
produces the final canonical proof-bearing bytes directly. There is no external
spending signature: the zero-knowledge proof of each input's nonzero secret
knowledge authorizes the full intent through the Blake2b Fiat-Shamir transcript.
No temporary signed bundle, conversion or caller-selected alternate verifier
exists. Supply modes are bound in the same joined relation. Candidate construction
alone conveys no verified authority.

`Verifier::new(trusted_context, artifacts)` refuses a mismatched profile.
`Verifier::verify(exact_bytes)` performs bounded canonical decoding, exact
trusted-context comparison and actual proof verification against the selected
parameters/VK, including complete transcript consumption. It returns only opaque
`VerifiedOperation`: retained exact bytes/ID, context and immutable body. Its
`Effects` view distinguishes payment, conditional contribution, supply, control
and supported DPoS claim effects, retaining exact target/exclusion and change
obligations where applicable. Cloning a body does not edit the verified result; a separately constructed view conveys no authority.
The common evaluator consumes the checked token itself, never a caller-provided
effect list.

The 20-element monetary instance contains root, fee, three sorted active funding
nullifiers, seven author-ordered funding/output commitments (trailing zero
padding), both unsigned 128-bit limbs of the complete canonical intent, the
CEC-only, mint and burn bits, two supply-asset limbs and the u128 supply delta.
For linked DPoS claims, claim and liquid-funding proofs bind the same full body
intent; their effect domains remain distinct within the bounded body.
Note openings, membership paths, spending secrets and private selected positions
remain hidden. Public commitments/nullifiers, root, offered fee, kind/target,
context, effect order and real-slot counts are disclosed; supply operations
additionally disclose their authorized asset/delta. Ordinary transfers expose no per-token key or
public asset bucket. Halo2 uses normal randomized `create_proof` advice/
commitment blinding with system RNG; no mock mode supplies accepted evidence.
This is an implementation review and component demonstration, not formal
privacy/security qualification.

One artifact identity hashes the source identity, serialized IPA parameters
and backend pinned VK representation. The source identity hashes the exact
`circuit.rs`, `note.rs`, `operation.rs`, `lib.rs`, `supply.rs`, `proof.rs`,
crate manifest, workspace `Cargo.lock` and `proof::LAYOUT`, using the existing
framed digest. The pinned VK representation is exactly the representation this pinned backend hashes
into its key transcript. Parameters are deterministic public generators, not
a trusted-setup secret. External bytes cannot select another key or relation;
`check_material` compares exports against this compiled trusted derivation.
No serialized proving key or large generated parameter file needs to enter Git.

Historical proof commands and measured costs belong to their original reports;
source changes can change artifact identity even when the relation is unchanged.
Use the maintained [artifact guide](../crates/cec-lab/ARTIFACTS.md) for a separately
authorized managed startup. Reuse a compatible immutable role only with honest
source/lock/profile applicability, and validate its expensive immutable identity
once per startup. Documentation reconciliation neither derives artifacts nor
renews native or security qualification.

The component verifier remains immutable. The current crypto layer integrates
it into the existing bounded verification executor/cache using exact candidate bytes and all trusted
context/artifact identities. The common evaluator separately checks current
accepted roots, every spent/applied/excluded identity, prior and same-checkpoint
output uniqueness, exact append capacity and deterministic resources. Bare
conditional contributions remain refused by ordinary admission, including
after historical settlement; only the authenticated group lane may collect them.
A historical contribution DATA row alone grants no admission authority.

## Current initialization and settlement

[`genesis.rs`](../crates/cec-nam/src/genesis.rs) constructs the sole canonical
`NAMI2` artifact from the complete public declarations and mandatory framed
partition plan (empty for ordinary NAM). `NAMI1` refuses without conversion.
Only liquid dispositions become ordinary leaves; bonded and locked backing is
installed as authenticated protected state with owner rights and counters.
Genesis rho is deterministically rejection-sampled from the complete
configuration, partition plan, proof/policy identities and liquid leaf position;
these genesis openings are public, while spending secrets remain private.
Ordinary note rho remains random. The sole authenticated `Genesis` constructor
checks an independently selected artifact/proof/policy anchor, reconstructs every
allocation/opening/commitment/ordered position/root and closes the selected DAG.
Future native issuance remains unissued and all fee/spent/applied indexes start
empty. Replaying the same artifact cannot select new random genesis money.
See [DPoS initialization](dpos-initialization.md) for the full-width200T
partition and financial-owner visibility; live consumer scope remains separately
defined by its current DPoS contracts.

`Ledger::initialize_nam` additionally requires `InitializationTrust.descriptor`,
an independent pin of `descriptor_digest(canonical_descriptor)`. The descriptor
contains the current roster, finite limits and exact resource policy. The outer
exclusion/finality configuration is
`digest("NAM/config", [operation_context_id, descriptor_digest])`, binding roster
and limits without cycling note/proof construction. NAM proof statements retain
the exact inner operation context; reserve/publish certificates sign the full
outer context. A descriptor cannot appoint its own roster or trust anchor.

The existing common `Evaluator`, `Overlay`, prepared checkpoint and memory/paged
adapters settle the verified token itself. They append only active ordered
outputs (no tree padding), retain all three input scopes and exact output
positions, and conserve offered CEC in protocol `FeeHolding` records keyed by
finalized engine block hash. Positive and zero fees do not change supply counters.
Preparation is provisional when PrepareProposal has no engine hash; it creates
no holding, and all authoritative activation/stage boundaries refuse it.
FinalizeBlock supplies the actual engine hash before state hashing. Holding
credits, fee digest/total, commitments, spend/applied indexes and history share
one atomic guarded commit. Authenticated native blocks consume that holding once
through the existing S+F accountant as specified in [the fee contract](nam-fees.md).
There is no wallet debit or distribution API.

The current depth-32 memory and persistent trees use the same NAM Poseidon
relation as S04. `NAMTREE1`/`NAMTD001`, `CECPAY03`, current NAM state descriptors
and `cec-paged-ledger-nam-v4` descriptors / `CEC-STORE-NAM-5` replay records refuse
displaced formats. The canonical state hash, paged head and guarded writer
commit the exact protected-rights state; reopen revalidates its equality to
authenticated initialization. Ordinary transfers preserve those rights.
`nam_witness` supplies the
actual current membership path; old Orchard wrapper types are byte carriers
only and their old root computation is not a NAM verifier. Current payment rows
retain every nullifier and every output position, including indices beyond1.

`DurableWriter::create_nam/open_nam` use the existing private continuity guard,
atomic database batches and exact current replay. They bind the full independent
initialization before signing or recovery. Missing private signing history still
forbids signing; public replay cannot recreate it. Reopen accepts the same
initialization and refuses different populated state without reset/conversion.
`ApplicationGenesis::load_nam` retains original trust pins for current public
replay. Public admission remains disabled; explicitly selected isolated local
admission uses the same current initialization/verifier.

Predecessor initialization/profile dispatch and fee burning have been removed
from the common ledger. Ordinary owner send/protection/import uses the current
NAM implementation. Current original-kit/contact/field primitives and independent
external-chain adapters remain for their live purposes. The old native swap and recovery
monetary paths are removed. The isolated S03 replacement below implements local
native settlement; wallet/external execution remains unavailable. Unsupported
predecessor initialization entry points refuse. The old standalone generators,
common-ledger proof fixtures
and orphan generation scripts were removed. Historical reports/private runtime
data remain untouched.

The current S11 component checks and S12 native journey establish their recorded
settlement/replay and owner/private boundaries. No broader campaign, arbitrary
profile/root, public activation or real-fund authority follows from this contract.

## Local native swap settlement (S03)

The isolated swaps lane joins the reviewed DPoS monetary prefix and admits
`Kind::Swap` only through `cec-network-swaps-s03-core-v1`. Public predicates,
exact candidate binding, protected-domain backing, prior-committed refund time,
retained conflict authority and separate CEC fees are defined in the maintained
[swap contract](swaps/nam-swap-contract.md). This is local native settlement;
public admission, user-facing crosschain execution and wallet recovery remain
disabled. Displaced standalone escrow statements/proof envelopes refuse.

## Isolated B10-P1 admission grammar

The [B10-P1 contract](dpos-b10-admission-deadline.md) adds profile-selected NAM3:
explicit `NoExpiration` or inclusive native `ThroughHeight(D)` is part of the
canonical body intent before proving or administrator authorization. Old supported
profiles retain NAM2; absence is never converted to NAM3 NoExpiration. The fresh
P1 capability admits ordinary Transfer and DPoS administration only.

A finite original needs successful native commitment of its exact admission
permission at H <= D before any private Reserve intent. Queueing, proposal and
Stage confer no permission. The normal collector submits this entry and returns
NotReady until exact-original reconciliation observes commitment. Existing signed
partial duties and late certificates keep their original permission, locks and
fees after D. Height is a chain coordinate; chain halt stalls the cutoff and
expiration never authorizes cancellation or input reuse. Local quote/delivery
clocks remain independent. The public quote's explicit policy is retained through
Confirm, encrypted request/intent, proof and dispatch; GUI defaults remain X01.

The independent [B10-P2 owner extension](dpos-b10-owner-admission.md) adds finite
`DposClaim` under its distinct local capability. The genuine shielded claim proof
binds the full body intent even at zero fee; positive fees retain independent
CEC funding. Required owner policy and exact command survive encrypted plan v3,
proof, UNKNOWN/reopen, lookup and same-original continuation. Marker validation
checks current claim eligibility without applying the owner transition. P1's
selector remains Transfer/admin only; public/default activation remains gated.

## B10-P3 signed supply admission

The [P3 supply/vesting admission contract](dpos-b10-supply-vesting-admission.md)
adds explicit current owner policy to maintained Register/Mint/Burn/issuer Rotate
requests, exact consent, encrypted originals and genuine proofs/signatures under
its distinct inactive local profile. A native marker grants an attempt; it changes
no supply, registry issuer/nonce, fee or note and freezes no later authority.
Existing token policies, issuer-held burn and independent CEC fee rules above remain.

P3 remains PARTIAL at its retained F25/F26 authority boundary; see its linked note
for the exact demonstrated scope and corrected-fixture NOT_RUN limitation.

The separately owner-authorized fresh P3 F1 selection now passes the complete
supply/vesting admission-continuity component contract, including F25/F26 and
final reopen. The original partial run above remains retained; see the P3 note.
