# Current NAM construction and contract

This is the maintained S02 boundary for S03–S09. Canonical types and encodings
live in [`cec-nam`](../crates/cec-nam/src/lib.rs); this document states their
meaning and enforcement owner. NAM admission remains disabled. Decoding,
native hash computation, a signature check, proof verification and current
ledger eligibility establish different facts. S02 does not supply a production
proof verifier, verified monetary token, ledger, registry or wallet import.

The owner selected two explicit token supply policies: immutable lifetime-issued
caps for ordinary capped tokens, and issuer-managed supply without a fixed
lifetime cap for stablecoin/wrapped assets. Both retain exact issued/burned/
outstanding accounting and preserve their policy on key rotation. Manual fee
sponsorship is open to anyone using their own independently authorized CEC
funding. A contribution binds the exact unchanged target; no target-owner
relationship is required. See [nam-fees.md](nam-fees.md).
The native deployment precision remains unselected within the checked finite
domain below. The wire and proof shape support every allowed choice, so this
does not block S03/S04 contract readiness.

## Selected note relation and capacity

[`note.rs`](../crates/cec-nam/src/note.rs) promotes the native S01 helpers once.
The unchanged experiment circuit remains in
[`experiments/nam-s01`](../experiments/nam-s01/README.md). Use Pasta `Fp`,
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
rho. Fresh independent rho is an honest constructor requirement for S04/wallets;
it is unrelated to an input nullifier. S02 does not implement randomness.

The selected current proof shape has three inputs, seven outputs and depth 32
(one NAM tree, capacity `2^32` appended real commitments). This supports CEC
and two tokens in one atomic payment, multiple recipients and change using the
actual S01 example. It is one finite shape, with no class negotiation. Wire
nullifiers/commitments are ordered compressed active lists bounded by 3/7;
S04 maps them to leading active slots and trailing all-zero inactive slots.
No inactive slot is appended or marked spent. The append count is the active
output count, not seven. S01 allows private selectors in arbitrary slots;
this trailing-padding canonicalization is an S04 binding obligation, not a
new claim about the unchanged S01 proof.

Each active note has amount 1 through `u64::MAX`. Active inputs prove nonzero
secret knowledge, owner relation and depth-32 membership in one root. Active
public nullifiers and commitments must be nonzero. Inactive slots have zero
asset limbs, amount, owner and rho, and zero public effect. They represent no
notes. Empty/zero-value asset labels therefore cannot introduce real assets.
S02 has no dummy private-opening encoding.

For each complete asset identity, an ordinary transfer enforces exact integer
`inputs = outputs + offered_fee` for CEC, and `inputs = outputs` for tokens.
The equation is over the same asset limbs and amounts committed by each note,
including every asset appearing on either side and the reserved native row.
There is no cross-asset netting. An ordinary kind cannot enable mint or burn.

`nf` binds the secret and complete note commitment. Root/path/position,
transaction fee, output ordering, recipients, ciphertext and proof randomness
are absent. Reproving or moving a membership witness cannot refresh spent
identity. A different opening is a different note. S02 rejects duplicate output
commitments within each candidate. S05 must also refuse every commitment already
appended anywhere in current NAM history, and duplicates across a proposed
checkpoint/genesis, before any append: identical commitments share one spent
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
relation cannot satisfy conservation by field wraparound. S04 must preserve
both range constraints and complete comparison rows.

The current authenticated native/token precision domain is **0 through 9**.
No public deployment value is chosen here. Higher precision is unsupported;
there is no automatic denomination conversion or alternate proof range.
At precision `d`, native authorization is:

- Genesis issuance: `200,000,000,000,000 × 10^d` atoms.
- Future protocol headroom: `800,000,000,000,000 × 10^d` atoms.
- Total lifetime authorization: `1,000,000,000,000,000 × 10^d` atoms.
- Per eligible block: `4,000,000 × 10^d` atoms, for 200,000,000 eligible blocks.

These checked quantities fit `u128` throughout 0–9; the largest cap is `10^24`
atoms. Each maximum reward is `4×10^15` atoms and fits one `u64` note. Eligible
block counting and distribution are DPoS responsibilities, not S02 economics.
Future headroom is not a genesis note, balance, paid fee or already-issued money.
The native supply snapshot validates genesis issuance, eligible reward count,
future issued atoms and burns with checked arithmetic; it does not advance
state or determine which blocks are eligible.

S03 genesis has at most 65,536 explicit positive bounded-note allocations.
Even at synthetic `d=9`, the minimum note count to represent the whole genesis
amount is 10,843; at `d=8` it is 1,085 and at `d=0` it is one. These are arithmetic
fixtures, not allocation policy or practical startup benchmarks. The actual
allocation manifest must obey amount, count, sum and tree-capacity checks;
owner/recipient distribution can require more notes than these minima.
Allocation declarations additionally refuse owner zero as a narrow obvious
unspendability guard; this does not prove knowledge of a spending secret. S04
authenticates allocation recipients and valid output ownership. Ordinary
S01 output owner fields retain their selected canonical-field domain. S03
must declare every note explicitly. Ordinary payments remain one atomic 3/7
operation and are never silently split to satisfy a value or slot bound.
Depth-32 append capacity is finite over history; S05 checks actual remaining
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
Live registration/mint remains disabled pending production integration.

For issuer-managed assets, the issuer can burn only issuer-held or returned
notes whose spending authority it possesses. Issuer status grants no forced
burn of another holder's notes, seizure, viewing privilege or ability to
rewrite a balance. Holder burns continue to require the consumed notes'
spending-secret knowledge. Burning alone proves no off-chain redemption,
reserve backing or external collateral transfer.

| Operation | Authority and positive-value source | Current-state obligation / owner |
| --- | --- | --- |
| Register | Development-team admission signature over exact candidate authorization, including the selected supply policy; token ID cannot be native | S03 initial registry; S08 registration checks uniqueness, policy/precision and canonical initial nonce zero; no mint implied |
| Mint | Current registered token issuer signature; declared issuance is the only allowed extra output value | S08 resolves current key/nonce and checked policy-specific supply accounting; S04 binds public mint asset/amount to committed notes |
| Burn | Holder knowledge/proof over consumed notes, including issuer-held/returned notes; declared public burn delta plus outputs/fee exactly accounts for inputs | S04 proves the deficit for that asset; S08 updates exact burned/outstanding accounting; no fixed-cap headroom replenishment or forced burn |
| Rotate | Current issuer signature covers new issuer and next nonce | S08 preserves supply policy, any cap and all counters, and rejects old-key/nonce replay after rotation |
| Native reward | Reserved protocol authority and authenticated eligible-block context, never token issuer/admission authority | DPoS defines eligibility/distribution; S05/S08 validate exact amount/index and future cap |
| Ordinary / contribution | Each payer proves knowledge of their own consumed notes' spending secrets and the kind-specific relation; sponsorship needs no target-owner authority | S04 proves independent funding and conservation; S05 enforces anchors, nullifiers and capacity; shared fee integration enforces fee conditions |

Registration, issuer signing, note spending and native protocol issuance are
separate authorities. S02's real strict Ed25519 checks authenticate issuer and
admission messages where applicable; they do not verify note proofs or state.
Native reward syntax does not authorize a caller to mint CEC.

A transfer-time private registry-membership proof is unnecessary under the
selected positive-note inheritance rule: S03/S05 direct genesis admits each
positive allocation against its registry and native authorization; each token
mint/native reward is admitted against its separate authenticated authority;
ordinary and burn/change outputs can only carry a positive value inherited
from admitted inputs through per-asset conservation. Conditional contributions
spend admitted CEC only. Zero dummy slots are never notes. Thus every possible
positive source has admission checked where value originates. S04/S05/S08 must
implement all these branches before enabling any; conservation alone without
the positive-source rules is insufficient. An arbitrary unbacked zero label
cannot become a positive output.

S03 starts directly with the current registry and explicit native/token
allocation manifest. Allocation totals equal declared issuance; registry and
supply counters match that exact manifest. There are no predecessor balances,
notes, roots, conversion records, legacy kit inputs or obligation bridges.
S03 constructs this data, S04 supplies current note/proof construction, and
S05 assembles and verifies complete initialization; S02 builds none of them.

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
2. Asset IDs, owners, openings and commitments can be constructed now. The
   selected S01 commitment does not include a final genesis/context hash;
   note domain separation comes from its fixed tag and authenticated current
   ledger. Membership/operation context prevents using another network's root.
3. S03–S05 derive ordered admitted registry/allocation bytes and ordered
   commitments/root. Final genesis identity is
   `digest("NAM/genesis", [bootstrap_id, canonical_registry_bytes,
   canonical_allocation_manifest_bytes, canonical_commitments_and_root_bytes])`.
   Canonical registry/declaration bytes and stateless cross-declaration checks
   live in `supply.rs`; S03–S05 construct the actual genesis commitments/root
   and complete initialization.
4. The current authenticated descriptor binds the production proof artifact
   identity and resource policy identity. They occur exclusively in operation
   `Context`, alongside bootstrap and final genesis IDs. S04 verifies this
   context against the descriptor and configured state
   and binds them to the proof statement. Proof artifact identity is fixed
   independently of the per-network bootstrap/genesis, avoiding a circuit-identity
   cycle. Bootstrap contains no artifact/policy selection. There is one current proof
   profile. `context_id = digest("NAM/context", [bootstrap_id || genesis_id ||
   proof_id || policy_id])` uses that fixed 128-byte field order.
5. Encode the complete canonical operation body, including kind, context,
   ordered effects, root, fee and applicable target/authority/supply fields.
   `intent = digest("NAM/intent", [body_bytes])`. S04 proves this exact intent
   and its hidden relation. S01 proves only its smaller public instance below.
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
their canonical 32-byte encoding. These kind/target bindings are new S04
constraints, absent from S01. See [nam-fees.md](nam-fees.md) for conditional
collection and protection rules.

## Binding and implementation ownership

| Field/property → representation/disclosure | Proof or signature binding | Effect/current-state enforcement → owner |
| --- | --- | --- |
| Asset/amount/owner/rho → private 256/u64/Fp/Fp opening | S01 exact note relation; S04 same committed values | S04 constructor/prover; S03/S05/S08 admission-origin rule |
| Root, ordered active nullifiers/commitments, CEC fee → public canonical Fp lists/u64 | S01 public instance `[root,fee,nf×3,cm×7]` with zero padding; S04 binds canonical ordering and full intent | S05 authenticated root window, duplicate/current spent set, nonzero effects and actual append count |
| Nonzero spending secret, owner, membership path → private | S01 knowledge/owner/path relation | S04 production proof artifacts; wallet retains secret/history |
| Kind, context and all public supply/target fields → public body | S04 full intent binding; issuer/admission signatures additionally cover exact body plus proof | S05/S08 kind-specific state/authority checks; DPoS native eligibility |
| Proof bytes → bounded opaque candidate bytes | Exact bytes covered by required signature and final transaction ID; opaque decoding is not proof verification | S04 real verifier plus artifact/context match |
| Sponsored fee → public completed target/exclusion IDs and CEC offer; private independent funding | S04 proves sponsor input ownership, CEC-only conservation and exact target/context/exclusion binding; no target-owner relation | Shared fee integration/DPoS eligibility, funding conflicts, reservation and conditional settlement; shared fees contract |
| Bootstrap/registry/allocation/root → deterministic current-only initialization | Authenticated final genesis closes the DAG; no predecessor proof | S03 data, S04 note relation, S05 complete initialization |
| Private output locator/opening/key association → encrypted final payload | S02 native association only; later HPKE AAD and signed grants bind exact current context/purpose | S05 authenticated inclusion/position; S06–S09 recipient authorization, protection, import and recovery |

The S01 genuine proof/effect-mutation evidence remains unchanged evidence for
its exact relation and instance. Codec mutation refusal and signature refusal
are S02 evidence for those boundaries. Neither demonstrates the unimplemented
S04 context/kind/intent/target/exclusion/mint/burn/reward constraints.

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

The current predecessor path still requires `opening.rho == action_nf`,
pairs same-index action/output in `pndr_note_import`, and limits ND1 package
and reference slots to 0/1. S02 replaces those assumptions in the NAM contract,
not in the active predecessor runtime. S04–S09 own moving current callers and
removing displaced ND1/package/reference/import code only after its last use;
historical evidence stays retained and is not a runtime dependency.

S02 `check_association` compares caller-provided context/transaction, expected
recipient/owner/key purposes/generation and the indexed output commitment.
Caller outputs and expectations remain **untrusted syntax**. Success returns
only `()` and grants no finality, payment credit, append position, witness,
recipient authorization or spendability. No fabricated verified wrapper is
constructed. Real import must authenticate the candidate/proof, committed
history, append position and current spent state, then deduplicate by canonical
note identity (commitment/nullifier with authenticated origin), never by
ciphertext/envelope instance. Repeated delivery cannot produce a second credit.

Later slices reuse existing HPKE carriers, signed grants and protection
machinery rather than adding encryption/signatures here. They must authenticate
all context, transaction/output and recipient/key-purpose associations in AAD
and grants, keep spending/viewing/delivery/recovery authorities distinct, and
protect **every** active output including change before exposure. Discovery can
use transport indexes/grants outside the monetary ID; the one final payload is
sufficient once the immutable candidate is completed. Retransmission uses that
same payload association; envelope identity remains a transport property.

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

Opening/payload types intentionally omit Debug and clear their owned private
bytes on drop. Encoded private buffers are `Zeroizing<Vec<u8>>`; copied field
values, upstream temporaries and compiler copies have separately limited
lifetimes and are not promised to be erased. S02 tests are codec/association
checks, not HPKE, durable protection, authenticated recovery or onward spending.

## Handoff and simplification

Reuse one note/hash implementation and one shared fee contract. Remove the
promoted S01 native helper duplicates once their callers use this crate. Do
not retain a separate NAM reference, paired-action schema, legacy codec,
profile negotiation or a second fee engine. Active predecessor runtime removal
remains with its actual S04–S09 replacements.

The contracts are ready for S03 deterministic checked registry/allocation
construction and S04 production relation/full intent binding. Both token supply
policies and manual sponsorship semantics are selected. Deployment precision within 0–9
remains a configuration decision with no wire/proof dependency. This readiness
does not authorize starting those slices. Full NAM initialization, proof
artifacts, runtime admission, real settlement, protection, import, FENCE and
recovery remain with their owning slices and are not executed or authorized
by this document.
