# Current-NAM swap contract and native enforcement handoff

S01 implements off-chain signed terms and independent trade approval. S03
connects the protected native escrow proof to common CEC monetary verification,
financial certificates, fees and guarded application in one isolated local lane.
User-facing crosschain execution, public admission, wallet delivery/recovery and
new viewing origins remain unavailable.

The cumulative `codex/swaps-s01` lane continues S02
`08be7f3be6bc41b1cec69c71b98482ce1e260500` and integrates reviewed DPoS
`2a4ec8794e0174b871fe9acb0cb09a684cf6ab15` with a normal history-preserving
merge. The joined relation retains the 23-field ordinary/staking prefix. VIEW
is not imported. Source-bound S03 admission does not promote main or authorize
a network, external-chain action or real funds.

The [NAM contract](../nam-contract.md) identifies removed pre-NAM formats.
Historical external component APIs retain their existing callers, but S01 terms
are not converted into the old CEC-only `Agreement`. Their historical reports
are not evidence of an end-to-end current-NAM swap.

The new wire grammar and signing domains belong to `nam_terms.rs`. Its native
identity carries the four complete NAM IDs (bootstrap, genesis, proof, policy),
plus the distinct core network/config/profile binding and engine-genesis
identity required by current native verification. Public native verification compares these fields against independently
authenticated initialization; the shared binding grammar lives in
`cec_nam::swap::native_bindings`. Parsing, signing and
an agreed policy digest do not authenticate initialization, admission, token
behavior, contract code or finality. Do not duplicate
`cec_nam::operation::Context::identity` in swap-core.

Every nonzero 32-byte native asset ID is distinct; the all-zero ID alone is CEC.
The exact positive principal is independent of the separately authorized CEC
funding, claim and refund fee ceilings, even when the principal is CEC. A ceiling
is permission to select a later exact fee, not an automatic charge. Token
principal cannot pay CEC fees. External atoms, minimum delivery, fee assets,
roles, policy and bounded destinations are signed identities; display decimals
or tickers grant no conversion authority. Only whole-fill SHA-256 HTLC terms
are selected. Unknown routes or descriptive roadmap placeholders confer no
support.

## S01 wire and signing contract

The sole terms discriminator is `CEC-NAM-SWAP-TERMS-v1`, with protocol tag
`whole-sha256-htlc`. Canonical signed terms are the ASCII domain
`CEC-NAM-SWAP-TERMS-v1` followed by NUL, a four-byte unsigned **big-endian**
payload length, and compact UTF-8 JSON serialized from the fixed `Terms` struct.
The struct declarations in `nam_terms.rs` fix every field and nested field order;
there are no maps, optional/defaulted fields or floating-point values. JSON
enum tags are the explicit ASCII spellings in that module. Hashes, public keys,
owner commitments and addresses are fixed-length arrays of unsigned decimal
bytes in their original order. The only binary integer is the payload length;
JSON non-economic integers use unsigned decimal text. A binary reader requires
the exact canonical payload bytes and complete consumption. JSON envelopes may
use whitespace or reordered fields, then normalize to that same signed frame.
Duplicate/unknown fields, unknown versions/enums, truncation and trailing data
refuse. Both frames and exchanged JSON envelopes are bounded to **16 KiB**.

Every principal and fee ceiling uses an unescaped JSON decimal **string** with
ASCII digits only, no sign, leading-zero alias, exponent, fraction or whitespace.
Native quantities fit `u64`; external quantities deliberately fit only `u128`.
Values above those bounds refuse: this is not full ERC-20 `uint256` coverage.
Bitcoin principal plus all signed external fee ceilings must fit 21 million BTC
in satoshis. Fee ceiling sums must fit their currency's integer domain; a CEC or
EVM-native principal plus those separate ceilings must also fit. Token amounts
are never summed with native fee currency. Zero fees are allowed; zero principal
is not. External delivered minimum equals exact external principal in v1;
fee-on-transfer, rebasing and principal fee deductions have no supported policy.

Native destinations are nonzero canonical little-endian Pasta Fp owner
commitments, matching the current NAM owner field; this range check proves no
ownership or inclusion. External destinations are exact nonempty raw Bitcoin
scriptPubKey bytes (at most **512 bytes**) or nonzero 20-byte EVM addresses.
The Bitcoin scripts are identities, not an assertion of script admission.
EVM descriptors bind network genesis, chain ID, native coin versus ERC-20,
token/code and explicit direct/proxy implementation identity, escrow/code and
template. Contract existence and current proxy/token behavior require later
independent adapter verification.

Contributor roles determine fee payers: native funding/refund and external
claim/withdrawal use the native contributor; native claim and external
funding/refund use the external contributor. These fixed duties do not depend
on which actor authors the offer. External withdrawal is zero for BTC/ERC-20
and a positive separate gas ceiling for the retained native-Ether credit model.

Each actor retains `ExpectedTerms` from **independently approved** full terms
and its own expected role/key. This pins its destinations, context, counterparty,
price and policy together, without a second field-by-field approval structure.
Never derive that approval from an unchecked incoming offer. Either contributor
can author an offer with only its own key. The strict Ed25519 offer message is
`CEC-NAM-SWAP-OFFER-v1` + NUL + one-byte author role (native = 0, external = 1)
+ the canonical terms frame. The other actor first verifies that signature,
its retained expectation and the supplied clock, then signs
`CEC-NAM-SWAP-ACCEPT-v1` + NUL + the **complete offer message** + its original
64-byte signature. The final envelope tags are `CEC-NAM-SWAP-OFFER-v1` and
`CEC-NAM-SWAP-AGREEMENT-v1`. All signatures use strict verification; no API
receives both private keys. A successful historical signature check remains
valid after quote expiry; approval/signing uses the separate time check.

Timing values and budgets use common seconds. Native/EVM refund thresholds
use `>=`; BTC timestamp CLTV first permits inclusion when previous-block MTP
is strictly greater than the signed threshold (therefore threshold + 1).
Twice the clock-uncertainty bound is subtracted for earliest maturity. Native
earliest refund must be **strictly later** than external latest refund plus
external resolution, secret observation, native claim/recovery and safety
budgets. External latest refund includes the signed external clock lag. The
exclusive reveal cutoff is external earliest refund minus external claim and
safety budgets. Last-new-exposure must be strictly before that cutoff; quote
expiry may equal last-new-exposure. Negotiation rejects at quote expiry or
last-new-exposure; revealing rejects at the reveal cutoff. All arithmetic is
checked. Native clock lag and maximum observation age are signed requirements
for the later observation boundary, not facts established by this arithmetic.
These synthetic-clock checks neither establish bounded financial liveness nor
authorize exposing a secret.

## Retained trade approval boundary

[`nam_intent::native_intent`](../../crates/cec-swap-core/src/nam_intent.rs)
constructs an **unapproved** typed `cec_nam::swap::NativeIntent` from S01 fields.
`ApprovedNativeIntent::approve` verifies both strict signatures and the retained
independently approved `ExpectedTerms`, applies new-exposure timing, compares the
complete independently selected `NativeContext`, reconstructs the native intent
from the verified terms, and compares the complete supplied structure. In
particular, it compares actual asset, principal, claim/refund owners, nonce,
condition, refund threshold and all three fee ceilings; a matching opaque terms
digest does not prove these fields equal. `terms` is exactly the existing
`Terms::digest()`, never a new signed-envelope identity.

The adapter's `native_bindings` uses maintained `cec_nam::digest` with domain
`CEC-SWAPS/native-bindings/v1` and five ordered parts: network, configuration,
suite as u32 little-endian, profile and engine genesis. `external_bindings` uses
domain `CEC-SWAPS/external-bindings/v1` and one compact JSON tuple: the S01
external descriptor, complete Timing, execution policy, finality policy and
asset-behavior policy, in that order. These reuse S01 struct field order and
codecs. The maintained digest frames domain and each part with u64 little-endian
lengths. These references carry agreed policy and external deadlines; they do
not authenticate external state or an adapter's compliance.

The approval wrapper has private immutable state. `check_new_funding` compares
the actual selected intent and rechecks current negotiation time for new
exposure. Protective resolution uses its retained `intent()` after quote expiry,
without calling `verify_expected` with a fabricated earlier time. Native settlement separately requires admitted backing, unspentness,
refund eligibility and retained signing authority. No unchecked restoration
constructor, old Agreement converter or wallet persistence path is added.
Restoration must retain and authenticate the original agreement and independent
approval. Negotiation keys and viewing keys provide no NAM note authority.

## Current native proof and wire contract

The implemented producer API is [`cec_nam::swap`](../../crates/cec-nam/src/swap.rs):
`NativeIntent`, private `EscrowOpening`, `Artifacts::shared` and
`Prover::{fund,resolve}`. Producers return an ordinary native `Candidate` with
`Kind::Swap { statement }` (tag9) and one raw proof in `Candidate.proof`.
`proof::Verifier::with_swap_bindings` plus `verify` creates the sole opaque
`VerifiedOperation`; `NativeCrypto::verify_nam_swap_operation` checks public
context, accepted roots and registry through the existing complete path.
Validators receive no private trade, approval, amount, asset, beneficiary,
opening, spending secret or viewing key. Agreement authenticity and approved
price remain off-chain requirements, distinct from native spending authority.

Private `NativeIntent::encode` remains the fixed 440-byte `NAM-swap-intent1`
grammar. Its circuit fields, in order, are:

```text
Context::identity lo128, hi128; terms lo128, hi128; nonce lo128, hi128;
asset lo128, hi128; principal64; claim_owner; refund_owner;
condition lo128, hi128; refund_after64; funding_cap64; claim_cap64;
refund_cap64; native_bindings lo128, hi128; external_bindings lo128, hi128
```

Poseidon hashes these 21 fields prefixed by `0x4e414d20` into I. Protected
C = Poseidon(`[0x4e414d21,I,rho]`); common consumption
N = Poseidon(`[0x4e414d22,C]`). Ordinary notes keep their separate `0x4e414d02`
domain. Fixed funding/claim/refund keys use one maintained monetary relation,
K15, depth32, three input and seven output slots. Funding selects one ordinary
principal input, optional principal change and at most two separate CEC fee
inputs; resolution selects protected input0 and at most two CEC fee inputs.
The ordinary prefix is23
fields; the swap instance has34. Staking, mint, burn and contribution modes,
including private staking blinding, are constrained zero for swaps.

The current statement discriminator is `NAM-swap-stmt2`, followed by context
identity, compiled swap profile and native-binding ID (32 bytes each), refund
threshold u64 LE, I, branch byte (1 funding/2 claim/3 refund), root/C/N,
exact fee u64 LE, slot-ordered nullifier count/list and output count/list
(u8 counts, 32-byte canonical field elements). Claim alone appends one exact
32-byte public preimage. The statement is bounded at1024 bytes. Native proof
and total candidate bounds remain65,536 and67,000 bytes. No nested component
proof envelope, v1 statement reader, conversion or profile alias remains.

The circuit binds private context/native-binding limbs and refund threshold to
the public values. The complete verifier hashes the exact canonical preimage
with SHA-256 and supplies both bounded128-bit limbs, constrained equal to the
private condition. The selected private branch cap minus public exact fee must
fit a nonnegative64-bit integer. Principal is positive; owners, terms, nonce
and condition are nonzero, with full-width ranges. The complete canonical
`Body::intent()` is the proof's authorization input; proof bytes/final ID are
not recursive inputs. Public predicate digests alone cannot replace these
private/public equality constraints.

The projection is exact: native nullifiers are the sorted unique union of
relation slots. Funding consumes ordinary inputs and excludes N; resolution
includes N exactly once. Native outputs are nonzero relation outputs in original
order. C is funding output0; the full designated beneficiary payout is resolution
output0. The single absent-principal-change placeholder at funding slot1 has no
tree leaf, locator, output count or resource charge. Missing, extra, duplicate,
reordered or cross-kind effects refuse.

## Backing, clock and retained authority

Only the current descriptor `cec-network-swaps-s03-core-v1` selects local swap
settlement. It reuses the common tree, root history, nullifier/spend set,
registry, evaluator, certificates and guarded Stage/Activate writer. Genesis,
supply and ordinary proofs cannot appoint protected-domain backing. No escrow
database or parallel exclusion namespace exists. Proof validity alone does not
appoint an accepted root, actual backing, unspentness or financial authority.

A valid claim has no native expiry. Refund eligibility starts when the **prior
committed native** validated `(seconds,nanos)` is at least `(refund_after,0)`.
The supported deadline domain is0..253402300799 seconds. Missing/genesis/legacy,
noncanonical or inconsistent committed context refuses refund. Proposal time,
wall clock, RPC height and quote time do not establish maturity. This can defer
first inclusion by one block. After maturity both branches can be individually
proof-valid; N and retained Reserve/Publish history determine the sole outcome.
A deadline never cancels a claim or reservation, unlocks uncertain inputs,
guarantees refund or authorizes another payment. S01 new-exposure and reveal
cutoffs remain unchanged.

`ApplicationGenesis` checks the actual pinned native genesis file and installs
its exact SHA-256 as external runtime verification context. It cannot be stored
inside the descriptor embedded by that same file. The existing app-state codec
is shared with `cec_ledger::native_context`; descriptor/configuration/state hashes
are not redefined. S03 guarded initialization and paged metadata bind the exact
external pin and refuse a mismatched reopen. Native binding enters immutable
proof-cache identity; current context is checked outside cache reuse as well.

The common evaluator checks the committed pre-state time against its retained
staking block hash/time and finalized native-input identity. Locked writer
rechecks repeat committed input/output and refund eligibility before fresh
promises/application; immutable proof validity cannot appoint another C. Historical
certificate learning retains verified exclusions without requiring current fresh
execution eligibility. Exact applied retries retain their terminal outcome.
Reserve/Publish dependencies and original bytes survive H+2 handover.

Low-level `NativeBlockInput`/checkpoint APIs accept trusted caller DATA; their
identity hashes establish retained consistency, not signatures. Production
`inspect_finalized_native` binds actual finalized hash/height/time/entries and
native authority. Independent `VerifiedReplay` authenticates signed native
history and runs the same evaluator. Only those boundaries justify authenticated
native-clock claims; synthetic store inputs establish component behavior only.
A signed successor is required to authenticate the final application cut.

## Fees and S04 handoff

Principal remains whole for CEC and every native asset. Independent owned CEC
inputs/change fund each branch, within its proved private fee cap. For an
initially zero-CEC claim payer, an explicitly approved ordinary CEC transfer
first commits a fee note to that actor's own owner. A later claim can consume
credit17 as exact fee5 plus change12. The bootstrap pays its own independent
fee; the contributor retains separate refund-fee funding. Negotiation identity
is not a native spending key. Newly produced outputs cannot fund their own or
another same-checkpoint operation under an invented root. Conditional
sponsorship remains Transfer-only; no faucet, service key or new fee asset exists.

Accepted exact F enters existing engine-block FeeHolding and
`finish_finalized(S,F)` allocates S+F once; issuance grows only by S. Refusal has
no partial principal/fee effect, and retry/reopen cannot collect twice. Resources
count actual canonical bytes, one raw proof, state accesses, real nullifiers and
nonzero output appends; reserved completion capacity remains intact.

S04 can submit approved funding/resolution through `Prover::{fund,resolve}`,
retain exact `Candidate::encode()` bytes/identity, and query the existing
`Ledger::{applied,committed_payments,spends}` / guarded outcome interfaces.
`CommittedPayment::{height,index,first_position,payment}` locates each nonzero
output in native order. These are local native receipts, not wallet credit.
The protected opening is currently an opaque in-memory producer object; S04
must add its checked private persistence through existing owner machinery.
Existing owner/PNDR machinery must retain the original signed agreement and
independent approval, private escrow intent/rho, preimage/exposure history,
principal/fee witnesses and output openings/locators, plus signing promises and
uncertain-command history. No parallel owner journal is selected.

Wallet commands, private delivery/protection, new viewing origins, original-kit
restoration, original-note onward spend, external adapters and bounded financial
liveness remain later slices. The current financial handover can pause signing
indefinitely; partial retained reservations can prevent a competing refund.
User-facing crosschain execution and public admission stay disabled. A full
engine-network campaign, recipient wallet spendability, PNDR recovery,
crosschain liveness and public qualification are separate NOT_RUN scopes.
Stopped before S04. Ordinary completed-slice non-force feature-branch publication
and full remote-SHA readback remain authorized; main promotion, release,
deployment, public transactions and real funds remain outside this contract.
