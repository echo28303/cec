# Current-NAM swap contract and native enforcement handoff

S01 implements off-chain signed terms in
[`cec-swap-core::nam_terms`](../../crates/cec-swap-core/src/nam_terms.rs).
A verified agreement authenticates the selected terms and the two negotiation
keys. It grants no native funding, claim, refund, note-control, disclosure or
execution authority. This document proposes the subsequent native design; the
native obligations below are **not implemented by S01**.

## Current source boundary

The source baseline is `b7b0e73523641b1242a28f7078758049f1f714c4`;
S01 changes only the new swap-core component and this guide. One read-only
refresh observed DPoS `2a4ec8794e0174b871fe9acb0cb09a684cf6ab15`
and viewing keys `552dcbbd33d2b98414f81d6e7d0284e608998ece`.
Both were clean and neither changed swap-core or this directory against the
source baseline. These are independent worktrees, not a joined release baseline.
Their maintained interfaces must be reconciled before S02 monetary changes.

The [source README](../../README.md) and [NAM contract](../nam-contract.md)
identify the removed pre-NAM escrow/runtime. The retained
[`terms.rs`](../../crates/cec-swap-core/src/terms.rs) still has CEC-only
`cec_gross`, `cec_min_receive` and fee subtraction. Its
[`quote.rs`](../../crates/cec-swap-core/src/quote.rs),
[`engine.rs`](../../crates/cec-swap-core/src/engine.rs) and external components
have real existing callers. S01 neither dispatches its new types into those
interfaces nor converts them into the old `Agreement`.
[`NativeCecLeg`](../../crates/cec-swap-core/src/adapter.rs) is a historical
adapter interface, not an implemented current-NAM escrow. In particular,
[`operation::Kind`](../../crates/cec-nam/src/operation.rs) has no swap kind.
The retained Bitcoin, Base token and native-Ether components live in
`crates/cec-swap-btc`, `crates/cec-swap-base`, `crates/cec-swap-eth`,
`contracts/base-usdc-swap` and `contracts/native-eth-swap`; their existence or
historical qualification does not establish a NAM leg or a public release.

The new wire grammar and signing domains belong to `nam_terms.rs`. Its native
identity carries the four complete NAM IDs (bootstrap, genesis, proof, policy),
plus the distinct core network/config/profile binding and engine-genesis
identity required by current native verification. Compare these fields against
independently authenticated initialization at integration. Parsing, signing and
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

## Proposed escrow and atomic branches

Funding must consume genuinely admitted current-NAM inputs and create a
dedicated protected escrow for one exact asset principal. Conserve every asset
with the existing checked relation; separately fund CEC fees and change. An
escrow cannot be an ordinary owner note that its funder can bypass through
Transfer. A viewing proof, external receipt or negotiation signature cannot
create native backing. The subsequent proof must establish backing, authority,
full intent and the protected output relation together.

Recommend a domain-separated escrow commitment to the full signed private
agreement identity, fresh per-trade condition, full asset ID, exact amount,
claim/refund beneficiary authorizations and both branch deadlines. Keep asset,
amount, beneficiaries, offer nonce and full private terms hidden in committed
witnesses where the joined proof supports it. Publish the minimum branch kind,
protected commitment, authenticated context, required deadline reference and
consumption/conflict facts needed by the evaluator. S02 must select the exact
public inputs and circuit/wire tags; this paragraph is not a new accepted wire
format. A secret revealed to redeem the external leg is public permanently.
A public hash condition or agreement digest can correlate the chains, timing
and counterparties; do not claim unlinkability. Use a fresh high-entropy secret
and offer nonce rather than reuse a condition or hash guessable terms alone.

Claim and refund must consume the **same backing once** into the original
signed beneficiary's ordinary current-NAM note. They must share a conflict
identity or equivalent proved exclusion that prevents both branches and every
ordinary-spend bypass. The common finalized evaluator must check the current
authenticated branch predicate, actual unspent backing, membership, proof,
context and authority. It must atomically apply all input/escrow nullifiers,
outputs, exact CEC fees and terminal outcome through the guarded durable writer.
A malformed, stale, duplicate or conflicting branch must leave no partial
financial effect.

Recommend explicit escrow-specific branch admission tied to authenticated
native time/height and retained exclusion history, rather than treating timeout
as cancellation of an ordinary Reserve. Choose this mechanism in S02 after
reconciling the current core/DPoS architecture. A deadline, missing reply,
reorganization, authority transition or uncollected receipt never releases an
existing signing promise or reservation. Claim/refund candidates retain their
original exact bytes, signatures and dependencies across uncertainty. The
handover projection must carry all outstanding branch restrictions; only
verified terminal committed evidence retires them. Conflicting certified
obligations must preserve the existing halt behavior.

## Fees and funding order

Native fees join the existing CEC fee holding and DPoS S+F consumer exactly
once; do not introduce swap fee issuance or a second economics path. The
[current fee contract](../nam-fees.md) and
[`fee_market.rs`](../../crates/cec-ledger/src/fee_market.rs)
`validate_fee_target` currently restrict manual sponsorship to ordinary
Transfer with a real input. There is no implicit swap target support.

For the first native integration, recommend separately owned, previously
committed CEC funding for exact branch fees, retained with recovery data. Claim
and refund must remain protective operations when the principal is a non-CEC
asset or the recipient initially owns no CEC. S03 must choose and prove the
actual fee-bootstrap path before enabling execution: either include an explicit
pre-funded branch-fee arrangement in the escrow design or deliberately extend
the existing conditional sponsorship contract to swap kinds. Preserve exact
payer consent, disjoint funding, bounded resources and atomic collection.
Neither a new target output nor another same-checkpoint output may fund its own
contribution. A separately signed fee ceiling alone creates no funding.

The native contributor chooses and retains the fresh secret, then funds the
**long native leg first**. The external contributor verifies genuine native
backing/finality, exact terms, beneficiaries, policies and remaining margins
before funding the short external leg. Maker/taker ordering does not change
these fixed contributor duties. The native contributor reveals only after
independently verifying actual external funding and sufficient conservative
margin for both protective paths; an offer or untrusted RPC success is
insufficient. Native/external deadline units require explicit authenticated
clock/finality mapping, not subtraction of unrelated heights.

Persist possible exposure before secret-bearing material reaches a remote
signer, simulator/gas estimator, relay or broadcaster. Submission, failed gas
estimation, revert, dropped transaction and reorganization cannot restore
secrecy. Exposure is monotonic even if no final external payment is observed.
Do not create a fresh secret or replacement payment merely because an outcome
is unknown.

## Owner, protection, recovery and observable success

Extend the existing sole owner actor and its durable outbox, exact approved
command, reservations and original signing history. Retain agreement bytes and
signatures, actual principal/fee inputs, prepared branches, beneficiary data,
condition/secret, monotonic exposure, external templates and observations,
authenticated branch evidence and all pending dependencies. These must remain
usable without the matcher or counterparty. Reuse
[`pndr_owner_backend.rs`](../../crates/cec-wallet/src/pndr_owner_backend.rs),
[`pndr_owner_restore.rs`](../../crates/cec-wallet/src/pndr_owner_restore.rs),
[`pndr_note_import.rs`](../../crates/cec-wallet/src/pndr_note_import.rs),
the [owner API](../../crates/cec-wallet/PNDR-OWNER-API.md) and
[original-kit setup/recovery contract](../../crates/cec-wallet/PNDR-OWNER-SETUP.md).
Do not add a parallel financial journal or replacement recovery kit. Unknown
publication or incomplete private history retains original guards and locks.

Protection must cover every required branch artifact and all real outputs,
including change, before the relevant irreversible exposure. Original-kit
recovery still requires the original trusted enrollment/card, complete retained
private and authenticated public history, funded service data and the current
writer/FENCE. Decryption, a provider ACK, public replay or a kit checksum cannot
reconstruct missing private signing history or authorize signing. A service
FENCE does not revoke copied consensus spending keys.

Keep three success claims separate:

| Claim | Required future evidence |
| --- | --- |
| Native commitment finality | Exact candidate identity and monetary effects in authenticated current native replay, with the required signed successor covering its application-state cut. |
| Delivery and protection | Exact output/envelope associations, recipient authorization, durable protected copies and required recovery dependencies under the current owner/provider contract. |
| Recipient spendability | Successful import and eligibility under the recipient's current owner; a genuine onward spend of the **original received note**, with its separately funded CEC fee and authenticated committed result. |

S02/S03 must exercise valid funding/claim/refund and relevant bypass/double-branch,
wrong-context/deadline/beneficiary, accounting and durable-state refusals against
real proof/evaluator/writer paths. A toy state machine or mocked receipt cannot
establish these claims. Later recovery acceptance must restore the original kit
and use the recovered branch/output without the original device, matcher or
counterparty.

## Financial liveness and selected disclosure

The active DPoS [development handover contract](../dpos-financial-handover.md)
requires every old active signer to report and every target active signer to
install/acknowledge. An absent or withholding member can pause financial signing
indefinitely while native blocks and authority continue. Its newer S06v3 finite
capacity/cadence does not establish timed-swap liveness. Before live timed swaps,
select an acceptable financial-liveness assumption or prove a protective path
that executes independently of that pause. Increasing deadline margins or
observing consensus progress cannot bound an indefinite financial pause.
Keep execution unavailable until this issue is resolved with its own evidence.

The refreshed viewing branch's `docs/disclosure/CONTRACT.md` covers S01–S06:
selected-output association, authenticated receipt, owner knowledge, cut-bound
spent status, scoped snapshots and encrypted audit-only export. Its concrete
`cec-disclosure/src/lib.rs::check_candidate` still accepts only ordinary
`Kind::Transfer`; snapshots are likewise origin-scoped. This differs from the
package's older S01–S05 observation. Swap origins need an explicit future
integration after the monetary types exist. Such read-only disclosures neither
prove complete holdings nor authorize a branch, mint funds or establish
current spendability. Export only the selected approved fields; never reveal a
preimage, spending secret, PNDR credential, recovery journal or unrelated wallet
data to obtain counterparty confidence. The new document does not broaden the
viewing branch's export authority.

## Enforcement handoff and stop

| Decision / obligation | Implementing owner and required evidence |
| --- | --- |
| **S02 escrow relation and exact encoding** | `cec-nam/src/{note,operation,circuit,proof}.rs`: dedicated protected backing, complete context/asset/amount/beneficiary/condition binding; real valid funding/claim/refund proofs plus ordinary-spend bypass and wrong-witness refusals. No old proof restoration. |
| **S02 branch admission and authority continuity** | `cec-ledger/src/state_view.rs` common `evaluate` path; `cec-core/src/{protocol,protocol_handover,handover}.rs`; `cec-store/src/financial_handover.rs`: exact mutual exclusion across deadline and H+2 authority transitions, retained Reserve obligations and terminal-only retirement. Demonstrate conflicting branch refusal with genuine certificates. |
| Atomic durable effects and replay | `cec-store/src/writer.rs` Stage/Activate and `cec-ledger/src/state_view.rs`: once-only backing/nullifiers/outputs/fees/outcome across interruption, exact retry and ordinary reopen; authenticated replay agrees. |
| **S03 fee bootstrap / sponsorship choice** | `cec-nam/src/fees.rs`, `cec-ledger/src/{fee_market,state_view,staking/scheduler}.rs`, existing core conditional authority: separately funded protective branches, unchanged target, current restrictions, no same-checkpoint self-funding and one S+F accounting result. |
| Owner/protection/exposure/recovery | Existing `cec-wallet/src/pndr_owner_*`, `pndr_note_import.rs`, runtime and recovery APIs: durable exposure before signer/relay contact, original-command uncertainty handling, all-output protection, original-kit restore and original-note onward spend. |
| External admission and protective execution | Existing BTC/Base/ETH components and contracts: independently selected network/genesis/chain, script/code/token policy and actual funding/finality; qualified destination/amount/fee and reorg handling. Policy digests alone never activate an adapter. |
| Timed financial availability | Core/DPoS/native authority owners: explicit bounded liveness contract or independently executable protective path under a withheld handover participant. No live activation on current indefinite-pause assumptions. |
| New disclosure origins | `cec-disclosure` and wallet `pndr_disclosure` after joined integration: explicitly selected swap-origin checks with independent authenticated history; preserve read-only and selected-data limits. |

The simplification is one isolated off-chain component, existing Ed25519/codec
primitives and one enforcement guide. No new runtime, registry, general executor,
parallel journal, duplicate context-hash algorithm, mock monetary model or old
terms converter is required. Retain external-component callers until the actual
cutover, then remove obsolete live readers/writers and orphan tests together.
The narrow next selected slice would be S02 escrow relation/proof work against a
reconciled architecture. S01 does not start it. Native monetary/public
qualification and activation remain **NOT_RUN**.
