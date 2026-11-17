# Current-NAM swap contract and native enforcement handoff

[S09 offers](s09-offers.md) defines signed public discovery, private current-NAM
negotiation and durable whole-fill selection through the existing owner/CLI.
S09 is complete at its selected local CLI/IPC scope. The
[S18 integration map](s18-integration.md) records the joined baseline, selected
payout receipts and the remaining handover/liveness/recovery gate.

[DPoS B10-P5](../dpos-b10-native-swap-admission.md) separately binds explicit NAM3
admission policy to native Swap proofs and a checked native-only owner route.
Historical NAM2 remains profile selected; this local result grants no external
disclosure, provider-backed submission or S09 qualification.

S01 supplies bilateral signed terms and independent trade approval. S03 connects
protected native escrow proofs to common monetary verification, certificates,
fees and guarded application. S04 extends the existing wallet owner, encrypted
store, exact outbox, private delivery and original-kit recovery with typed swap
state. Fresh local R15 completed the native Claim, real lost acknowledgement,
exact Continue, original payout reopen/onward spend, and original-kit funder-loss
recovery through one successor FENCE. Guarded startup refused; exact same-FENCE
resume reopened the store, and the original service refused the saved stale
writer. The restored owner refunded the original token escrow at authenticated
native maturity and onward-spent its exact original payout. All three reopened
wallets and one independent full signed replay agree at cut 1174 with signed
successor 1175: exactly eight original monetary effects and eight CEC fees.

The cumulative `codex/swaps-s01` lane retains the common ordinary/staking proof
prefix and reviewed DPoS safeguards. VIEW remains separate; its ordinary-Transfer
disclosure does not establish swap disclosure. Between-run integration with main
is owner-authorized. S05 added the selected loopback token pair; S06 adds
native ETH withdrawal delivery and explicit six/eighteen-decimal token profiles
through the same native owner. Public admission, public-network execution, release,
deployment and real funds remain unselected.

The [NAM contract](../nam-contract.md) identifies removed pre-NAM formats.
S05 removes the orphan Base `PairAdapter`, its old `Agreement` conversion seam
and historical fake-native examples. Shared EVM transaction and guard primitives
still serve ETH. Current signed terms are never converted to the old CEC-only
`Agreement`; retained historical reports keep their original evidence scope.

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
refund eligibility and retained signing authority. `ApprovedNativeIntent::restore`
checks the original canonical agreement, both signatures, retained independent
expectations/role/identity, exact native context and reconstructed intent. The
existing encrypted owner archive authenticates that retained local approval;
an incoming or restored agreement cannot appoint its own expectations. Restore
uses no fabricated historical clock. There is no unchecked constructor or old
Agreement conversion. Negotiation keys and viewing keys provide no NAM note authority.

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

Private `NativeIntent::{encode,decode,decode_checked}` use the fixed 440-byte
`NAM-swap-intent1` grammar. `EscrowOpening::{encode_private,decode_private}` use
`NAM-swap-opening1`, the complete canonical intent and original canonical rho
(489 bytes). Checked decoding requires independently retained expected intent,
C and N and recomputes their equality; wrong versions/lengths, trailing bytes,
noncanonical fields or foreign context refuse. Reopen retains rho rather than
creating a different escrow. These private bytes belong only in encrypted owner
state or the checked participant handoff. Its circuit fields, in order, are:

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

The native-only S03 descriptor `cec-network-swaps-s03-core-v1` and the distinct
S04 owner fixture descriptor `cec-network-swaps-s04-local-v1` select their bounded
local swap paths. S04 additionally requires its exact signed local permit and
original owner/worker binding. Both reuse the common tree, root history, nullifier/spend set,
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

## Fees and owner integration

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

The existing owner actor exposes [`swap_owner::Command`](../../crates/cec-wallet/src/swap_owner.rs)
through owner-local IPC: Approve, Fund, ImportEscrow, Claim, Refund, Continue and
Status. [`swap_owner_store`](../../crates/cec-wallet/src/swap_owner_store.rs) retains
bounded versioned approval/trade, funding association, participant handoff,
protected-N reservation and monotonic exposure records in the same encrypted
`WalletStore` and audited recovery archive. Cross-record audit requires the
original Swap `WorkflowOperation`, its exact retained quote/selected policies and
matching send request. Exact branch/fee/output plans live in existing send
requests; workflow/proof-dispatch history, ordinary locks,
proof/candidate bytes and private frames keep their existing authorities. There
is no second wallet or financial journal.

Funding reserves one sufficient principal note and at most two separate owned
CEC fee inputs, even for CEC principal. An unavailable shape refuses with no
hidden consolidation. Resolution reserves N separately from its ordinary fee
notes; a zero-fee resolution may have N and zero ordinary inputs. Protected C
is never a fabricated ordinary note, balance or fee input. Reservations precede
proof dispatch. Claim possibly-exposed state commits before a worker receives
the preimage and remains set after failure, timeout, reopen or missing reply.
Fresh funding's current negotiation/exposure cutoffs are rechecked at actual
protected release and before each HTTP write; a previously completed proof does
not renew funding authority. Protective claim/refund remain separate and do not
inherit a funding-expiry rule. The S04 claim API requires `native_only_test: true`; it supplies no external
funding evidence or authorization for production secret revelation.

The claimant handoff is a typed, domain-separated `ParticipantPackage` encrypted
and contact-authenticated through the separately pinned S04 escrow signer/opener
worker (`pndr-s04-escrow-stdio-v1`). Runtime `escrow_worker` is independent of
`RequestRuntime`/mailbox configuration; the S04 adapter uses `requests: null`.
Signing authority comes from the existing protected owner bootstrap and current
writer, without another raw authority file. It contains the
original intent/rho, C/N, candidate identity, native output index and exact
participant key association. It contains no sender spend seed, input witness,
full archive, recovery credential or unrevealed preimage. Independent retained
approval and the approved contact authenticate its meaning. Pre-release
protection binds candidate/index/C; only authenticated committed history supplies
the later height/position. Claim eligibility joins both, rather than accepting
a locator claimed by the counterparty. Every real native output and required
key-generation/recovery dependency retains the existing exact two-copy
publication, membership/readback, finite horizon and current-writer/ESCAPE gates.

Ordinary swap payout/change payloads use their actual nonzero native output
indexes. With no principal change, funding C is index 0 and fee change is index
1, even though fee change occupies circuit slot 2. Claim/refund payout is ordinary
index 0. Import, received-spendability, sender verification and uncertain recovery
construct complete native verification from the independently selected descriptor,
including network/config/profile and exact engine genesis. A packet cannot supply
its own Swap binding. Exact transaction/output, `first_position + index`, tree
commitment/membership, owner/nullifier, consumption, private generation and current
public selection remain checked. Ordinary sender changes reconcile through the
normal retained outbox; typed C stays outside ordinary note import.

[`RuntimeClient`](../../crates/cec-wallet/src/runtime_client.rs) retains financial
requests under the original command ID before one delivery attempt. Reopen and
repeated taps query that original operation; they never regenerate a proof,
change fees/frames or release locks. Explicit `continue_original_swap` validates
the retained original attempt, then asks the owner to authenticate the original
outcome before any permitted continuation. Status/query is read-only. See the
[owner API](../../crates/cec-wallet/PNDR-OWNER-API.md#native-swap-owner-operations)
and [original-kit contract](../../crates/cec-wallet/PNDR-OWNER-SETUP.md#s04-original-kit-swap-recovery).

## Retained S05 local Base evidence

`cec-swap-base::nam::LocalNamAdapter` maps `SignedTerms`, independent
`ExpectedTerms` and `ApprovedNativeIntent` directly to the deployed fixed-token
escrow. The Solidity offer is the complete canonical Terms digest, not the signed
envelope digest. Native amounts remain `u64`, external amounts `u128`, and native
asset IDs retain all 32 bytes. This route selects only chain 31337 on loopback,
a direct exact-transfer synthetic six-decimal token, and independently pinned
actual genesis, token code, escrow address and immutable-patched runtime code.
Public Base and Circle USDC are not selected.

The existing sole native owner authenticates the original participant import,
bilateral approval, real native proof/candidate, C/N, exact applied position,
commitment and current consumption. The nonserializable `NativeFunding` check
borrows authenticated `VerifiedIncremental`; a JSON `included` flag or copied
hash cannot construct authority. Freshness and the original funding cutoff are
checked again at signing and actual HTTP body writes. S05 has its own exact
root, descriptor, profile and local permit. It retains four validators, 12-second
cadence and 240-block epochs, and validates initialized profile/genesis/locks
before clocks or services start.

The external adapter reuses the encrypted external journal and exact signed
transaction/nonce machinery. Before any external signer or RPC receives a
preimage, both the original action and possibly-exposed state are durable.
Checked receipt/event/storage/backing/code/ancestry observations precede first
disclosure; final release guards run after intervening I/O. Rejection, revert,
missing reply and reorg never erase exposure. Each independently fetched matching
public preimage is persisted before a later scan RPC can fail. `protective_claim`
uses that retained original-trade provenance inside the native owner, without an
external-success or new quote-expiry gate. It still requires current native
backing, owner authority, fees, reservations and complete protection.

The S05 execution policy interprets the external funding fee ceiling as one
aggregate wei budget for allowance reset, exact approval, Fund, unused allowance
revocation and failed attempts. Canonical actual paid gas plus the maximum cost
of each unresolved nonce group must remain within the signed action ceiling.
Same-nonce replacements reserve their maximum; separate groups sum. A removed
receipt restores unresolved reservation, failed mined gas remains paid, and
reopen/ordinary query never resends. Claim and Refund use their own signed
budgets and actual ETH/emergency reserves. Local L1 fee is zero. Operator
contract deployment and synthetic minting are separate setup costs.

The historical driver is `scripts/swaps-s05.py`, executed with its frozen
S05 helper, owner and contract artifacts. Current S06 helpers do not reinterpret
that selection or its version-1 journals. Alice contributes native token01
and creates the secret, Bob funds the synthetic token and claims native, and
Carol receives the exact original native payout onward. Original genesis
principal and separate fee notes remove both S04 setup transfers. Full-pair,
CEC proof-component, changed external failure/refund and reused S04 recovery
coverage are reported separately in `reports/CEC-SWAPS/S05/SUMMARY.md` in the
support repository. A component proof or external-only fixture never establishes
a complete pair. See [the owner API](../../crates/cec-wallet/PNDR-OWNER-API.md)
for the exact command and continuation interfaces.

## S06 current local ETH and fixed-token profiles

The independently pinned external selection requires a closed `LocalRoute`:
`NativeEth` or `DirectToken { expected_decimals }`, with explicit precision 6 or
18. The shared `LocalNamAdapter` retains one encrypted external journal and the
same opaque `NativeFunding`/protected owner boundary. Incoming commands cannot
appoint endpoints, keys, runtime code, precision or arbitrary calls. Current
version-2 journals refuse old/missing route data without conversion. Frozen S05
executables, journals, runtimes and their original evidence remain retained.

ETH reuses `NativeEthSwap` unchanged. Fund requires the exact positive signed
wei value. Claim, Refund and Withdraw carry zero value. Claim/Refund produce
`ClaimCredit`/`RefundCredit`, not paid delivery; `verify_delivery` returns
`delivered: false` for these terminal credits. Only the authenticated terminal
beneficiary may prepare Withdraw, and the owner exposes only fixed-beneficiary
`withdraw(bytes32)`. An arbitrary or automatic alternate destination is absent.
`delivered: true` requires exact canonical transaction/receipt, original ID,
beneficiary/destination/amount in `Withdrawn`, terms and terminal storage, zero
per-swap credit, current backing, and beneficiary balance change equal to
principal minus its withdrawal gas. Failed withdrawal leaves the credit intact;
its gas remains charged. UNKNOWN preserves original nonce/payload and prevents
a new attempt. Protective native Claim can use valid observed exposure before
ETH withdrawal; a complete pair still requires actual delivered ETH.

The S06 execution-policy digest binds these contributor-role gas budgets:

| ETH operation | Payer | Aggregate signed ceiling |
| --- | --- | --- |
| Fund and failed Fund | External contributor | external_funding |
| Claim | Native contributor | external_claim |
| Claim-credit withdrawal | Native contributor | external_withdrawal |
| Refund, refund-credit withdrawal and failures | External contributor | external_refund |

Withdrawal class comes from authenticated terminal state and beneficiary.
Principal never counts as gas; unresolved principal, maximum gas per nonce group
and completion/emergency reserves remain in real-balance checks. Canonical paid
gas, failed gas and receipt removal preserve accounting without double debit.
Economic observations serialize as exact decimal strings, including values above
`u64`. Public-chain fee estimates and finality are outside this local policy.

The fixed-token V2 contract binds expected precision into its deployment and ID,
with a new Solidity/Rust domain/version, ABI and immutable-patched runtime.
Both selected precisions use the same engine. Integer atoms are never rescaled.
External values are `u128`; greater values and nonzero high ABI limbs refuse.
The selected direct token must return a canonical boolean true and emit exact
Transfer logs with exact balance/liability effects. No-return tokens, taxed or
rebasing tokens, arbitrary proxies and all-contract compatibility are unsupported.

The fresh `swaps-s06-local-v1` route selects only S06/r3, four validators,
12-second blocks and five-block epochs. This owner-selected fast profile
supersedes the supplied S06 package's 240-block setting; the unused S06/r1
offline initialization and its frozen artifacts remain retained. The prior r2 Fund
is checkpointed; its signed quote expired before ETH funding. Its clocks, terms,
funded escrow and failed captures remain retained. The new r3 selection is a
fresh corrected attempt under S06 section 9, with independent identities and
finite limits. The route
validates actual genesis/profile/locks before clocks/services. The fresh S06
controller waits for the next common clean authority window before its single
handover, rechecks that window after history export, and requires fresh readiness
from all four nodes. It retains the same absolute parent and eight-cut limit;
another epoch race refuses without an automatic handover retry. Carol (owner 2) contributes her original 40-CEC note and
pays fee 1 from her distinct 30 note. Bob (owner 1) pays Claim fee 1 from his
original 30 note, receives 40 and consumes that payout alone for 39 to Alice
(owner 0) plus fee 1. No setup transfer is permitted. Actual complete signed
history, exact original input identities and snapshots must establish final
1039/29/29 CEC plus three fees; these expectations are not evidence themselves.

The r3 pre-write refusal exposed a signed-successor wait inside that short
window. Bulk current-history catch-up now precedes window selection; inside the
window the controller requests only the authenticated authority's reference tail,
then retains all fresh readiness checks. A separately pinned r3 query observes
the exact retained original Fund with zero proof/network jobs. Its one-use Fund
continuation binds that query, the original protected candidate and failed actor,
and the unchanged original phase/controller deadlines. It cannot create a new
Fund, proof, terms or clock. The remaining pair uses the same maintained tail.
Readiness can briefly clear across a commit while the authority stays current.
Before and after the one handover, bounded polling requires a fresh positive
observation from all four nodes and refuses any authority change. A separate r3
readiness continuation retains the consumed earlier permit and exact failed
trace, uses a new one-use marker, and keeps the original candidate and deadlines.

`scripts/swaps-s06.py` owns the bounded full pair; the ETH and token component
scripts explicitly label synthetic-native setup. Build closure is
`cec-wallet/pndr-local-network-candidate` plus Base's `engine-boundary` (the
wallet dependency). The older send-only combination's reported S05 failure is
not a passing baseline and is not advertised by S06. The support S06 report
separates the actual full pair, second-token component, focused build results,
reused S04/S05 evidence and unrun scopes. S07's separately selected Bitcoin lane
is described below; it does not expand the EVM qualification.

The interrupted r2 Fund has a separate selected controller,
`scripts/swaps-s06-continue.py`. Its original-query phase authenticates fresh
history and requires a healthy actor exit with zero proof or network jobs.
An explicitly pinned, one-use Fund continuation binds that query, the original
request, candidate, proof, frames, inputs, locks and failed captures. It permits
only the original Continue within the original Fund deadline and signed funding
cutoffs; ordinary protected Continue remains guarded. The selected continuation
waits for a new common epoch authority before handover and checks all four
validators' current readiness afterward. Failed attempts and consumed handovers
remain retained; neither an absent reply nor a stale socket authorizes a new Fund.

After the admitted collector returned `UNAVAILABLE`, a separate zero-job query
at authenticated height 131 retained the same uncertain Fund and locked inputs.
The explicitly selected collection supplement binds that query, its healthy
cleanup, the consumed prior capability, failed collector and completed handover.
It uses a distinct one-use marker and the existing lookup-first original Continue;
it cannot create another proof or candidate. Its matched immutable node role
prepares the unchanged swap verifier during startup, removing measured cold
setup from the five-block release window. Per-request proof, authority and
funding-time checks remain required. The original node artifact and manifest,
signing state, deadlines and both consumed handovers remain retained. Three
further selected handovers cover this original Fund, Claim and onward payment;
private peer diagnostics are captured before guarded cleanup even on failure.

## S07 current local Bitcoin profile

`cec-swap-btc::nam::LocalNamAdapter` accepts current `SignedTerms`, independent
`ExpectedTerms` and `ApprovedNativeIntent` directly. It reuses the same opaque
`cec-swap-base::nam::NativeFunding` verifier and the resident owner's protected
native commands; the historical BTC Agreement/NativeCecLeg adapter is removed.
Full 32-byte native asset identities and separate CEC fees remain unchanged.

The independently pinned Bitcoin selection binds Core regtest's executable
hashes/version, loopback endpoint, original datadir/wallet descriptor, non-genesis
anchor, complete canonical witness script, distinct branch keys, fee reserves
and implemented relay/finality policy. The owner's local signer must match its
branch before approval. Payouts are P2WPKH of those selected keys. The native
owner atomically binds the script, hashlock and its fee reserve to one approval
before native funding, preventing another nonce from sharing the same backing
or secret. Exact BTC input reservations also survive owner reopen, uncertainty
and reorgs. New trades need independent unreserved scopes and inputs.

Claim and Refund have exactly two inputs: the original principal HTLC and one
distinct confirmed actor-owned P2WPKH fee coin. Output zero pays the full signed
BTC principal; optional output one returns nondust actor change. Both SegWit-v0
signatures use SIGHASH_ALL. Strict PSBT maps, full parents, finalized witnesses,
transaction fields and actual vsize/fees are checked before release. Claim fees
belong to the native contributor; funding/refund fees to the external contributor.
Withdrawal is absent and its ceiling is zero. Same-branch RBF retains both
inputs, full principal and destinations, reducing only actor change. Funding RBF,
additional fee inputs and CPFP refuse.

Unsigned intent/PSBT and reservations precede signatures; signed bytes and
txid/wtxid precede attempted dispatch. Possible secret exposure precedes signing
or secret-bearing transport. Every Claim write, including original retransmission
and replacement, still requires the exclusive signed reveal cutoff. Query and
canonical acknowledgement remain read-only after it. Retained public preimage
knowledge survives RPC failure and reorgs and can authorize protective native
Claim under current native authority even if BTC delivery failed. Pair success
still requires canonical exact-principal delivery.

Canonical observation verifies raw transactions, witnesses, blocks, ancestry and
confirmations around one coherent fresh tip. Chain-only UTXOs and pending spends
remain separate. Reorgs remove settled charges and restore unresolved obligations;
one canonical winner pays once. Refund inclusion requires previous-block MTP
strictly greater than timestamp locktime; equality is nonfinal. Claim has no
on-chain expiry, so a mature or pending Refund does not settle branch competition.

The fresh `SwapsS07Local` profile admits exactly S07/r1 with four validators,
authenticated 12-second blocks and five-block epochs. The controller is
`scripts/swaps-s07.py`; Core setup/preflight is `scripts/cec-swap-btc-local.py`.
Builds and Core/fee/maturity components precede native funding. S04 native
refund/recovery and S05 nonzero-NAM settlement retain their historical evidence.
The S07 support report records actual A01–A04 outcomes, accounting and unrun
scopes. That S07 result selects no portable device-loss recovery or bounded
crosschain-liveness claim.

## S08 current-owner monitoring and funded recovery

S08 composes the original native software recovery factors with the complete
current external history and signer, then explicitly recovers a funded trade
on a distinct owner. The [setup contract](../../crates/cec-wallet/PNDR-OWNER-SETUP.md#s08-funded-swap-checkpoint)
defines capture, independently selected latest receipt, inactive import and
guarded activation. The [owner API](../../crates/cec-wallet/PNDR-OWNER-API.md#bounded-current-owner-monitor)
defines one enrolled native ProtectiveClaim under the existing sole-owner and
original-command/reservation rules. It creates no second financial journal.

The fixed-record portable journal preserves every required encrypted entry,
the original chain/head and wrapping identity; a decoded latest payload cannot
replace it. Relocation preserves original selection provenance and exact
economics while independently authorizing current runtime paths. Imported
active state remains disclosure-uncertain. An unavailable external signer does
not erase authenticated public observations, and reorgs restore obligations
without erasing known preimages. ETH unpaid credit and actual withdrawal
delivery remain distinct; all token quantities retain exact u128 encoding.

The fresh strict S08 profile authenticates four validators, 12,000ms blocks and
five-block epochs. Its selected funded recovery requires the original 40-CEC and
1,000,000-satoshi allocation, a public preimage published after capture, genuine
native FENCE/reopen and explicit spending of the exact original native payout.
Components share the production package and relocation APIs; synthetic native
context never establishes actual native payment or recovery authority.

The monitor automatically observes, queries originals and performs only its
enrolled native protective Claim. External retransmission, new funding, RBF,
refund broadcasts and onward spending remain explicit. Recovery does not renew
signed cutoffs, fee ceilings, service capacity or run deadlines. The selected
checkpoint assumes a separately current expectation and a quiesced original
owner; it establishes neither always-current backup nor global clone prevention.
Public activation, real funds and S09 remain outside this scope.

S08-C1 is a separately owner-authorized continuation of the already activated
`S08/r2/restored/bob`, after the captured monitor expired. It retains that
enrollment, deadline, progress and original Claim command. Ordinary reenrollment
still refuses a changed deadline. A separate successor grant binds the actual
recovered writer authority, original policy/progress, C/N, beneficiary, exact
original fee note and one-use local supplement. Its retained enrollment and
current progress join atomically and participate in audit and recovery snapshots;
an absent or rolled-back successor cannot supply current dispatch authority.
The recovered authority is the authenticated wallet, pair, generation and session
from the current publication epoch, with normal writable-owner and retained-epoch
checks. The selected plain FENCE epoch does not require an S13 successor anchor.
Pause, revocation, expiry, native Continue, ESCAPE and protected-outbox gates
remain effective throughout asynchronous work.

The selected C1 supplement starts one 7,200-second allowance immediately before
the first retained service restart, reserves 600 seconds for cleanup and ends
monitor actions by start plus 6,600 seconds. Controller, phases, native-ready,
Core supervisor/executor and monitor check the same boot/clock-bound selection.
The original controller parent, signed clocks, manifests and consumed records
remain unchanged. `prepare-c1 --root ROOT --roles FILE` completes offline selection;
`resume-c1 --root ROOT` consumes the distinct allowance. An explicit `retry-c1` can only use
its remaining time after normal stop and exact-original reconciliation. It does
not repeat capture, recovery/FENCE, activation, Fund or Carol's BTC Claim.

S08-C2 separates authenticated public-preimage knowledge from native proof
dispatch. An opaque checked association comes from the original external
adapter and protected journal, and binds the trade, signed terms, native
context, condition, preimage digest, C/N and original Claim command. The wallet
store audits it on reopen and includes it in recovery snapshots. Missing,
crossed or rolled-back evidence refuses; a caller flag, raw preimage or generic
exposure marker supplies no permission. Known public evidence remains retained
through source outage or reorg, independently of current financial checks.

The shared proof-validation, preparation and release decision applies the
signed first-reveal cutoff to new disclosure. A checked already-public
preimage does not introduce that disclosure. Independent request sender and
recipient policies, current owner/publication authority, monitor/completion
authority, funded services, native capacity, C/N and original reservations
remain binding. Actual dispatch is recorded only by the existing dispatch
path; an already dispatched or uncertain original cannot authorize a second
proof. Saved-policy status checks are read-only; financial paths still commit
the checked policy floors.

For the exact C1-admitted request, metadata-only `MonitorPublicKnowledge`
establishes any missing association from original authenticated evidence.
`MonitorComplete` separately enrolls C2 authority bound to that fact, the
original request/intent and C1 grant/progress, recovered writer epoch and
prospective supplement. It leaves the captured enrollment, expired C1 grant,
original three/effective four ticks and financial data intact. Its enrollment
and current state join through store audit and recovery snapshots. It cannot
admit a new Claim or renew saved request policies.

`prepare-c2 --root ROOT --roles FILE` freezes the reviewed SDK and mandatory
current supplemental auditor alongside the enrolled primary archive verifier.
`resume-c2 --root ROOT` persists a distinct boot/clock-bound 7,200-second
supplement immediately before retained services restart, reserving 600 seconds
for cleanup and ending effects at 6,600 seconds. Fresh services validate the
original request and completion authority before exact-original `Continue`.
An explicit `retry-c2` retains that same clock and operation after normal stop
and reconciliation. The remaining-tail forecast is 2,500 action seconds plus
600 cleanup seconds. No admission tick, capture, FENCE, Fund or external Claim
is repeated. The implementation reuses the existing journal and wallet
namespaces rather than adding an external-history subsystem.

An already checked public fact is reused after a fresh audited owner query;
the fixture does not repeat its external scan. `MonitorComplete` has a finite
300-second actor reply wait (602 seconds for the client including a queue wave),
covering the measured 197-second synchronous validation. Other Swap waits and
all C2 financial/authority deadlines remain unchanged. A lost metadata reply
requires exact grant reconciliation; it is no evidence of absent authority or
financial completion. An append-only C2 execution correction can select a
corrected CLI/SDK/current auditor while binding the original selection and
consumed C2 supplement; it creates no further allowance or grant.

After an accepted Continue, an empty exact-original Query timeout is a bounded
observation, not another financial request or a refusal. The fixture retains
the original transaction identity and continues read-only queries; it stops on
actual refusal/guarded failure, the original parent or 15 minutes without
progress. Uncertainty from Continue itself remains a stop condition. This does
not override dispatch history: a stopped original with a dispatch mark and no
outbox cannot reconstruct its discarded in-memory proof work, even when zero
workers started. The ordinary dispatch guard does not reconstruct Swap Claim
work.

The separately owner-authorized C2R continuation permits one recovery of that
exact marked, unsigned Claim. It retains the original dispatch/exposure records,
request, intent, inputs, fee and C1/C2 grants. A separate Claim-only consumed
record binds the old C2 completion, original preparation, current wallet/head,
checked public fact, reviewed failure and owner decision, and a prospective C2R
completion clock. It creates a nonclone process-local permit once; ordinary
reopen, a retained consumed record or a status response cannot recreate it.
The existing administrative recovery schema and kind gate remain unchanged.

Metadata-only `MonitorRecoveryCheck` validates current policies, original
reservations/C/N and actual accepted-root input witnesses plus full funded
services before a permit is selected. Startup repeats those current checks
after slow service validation, then consumes atomically at the exact selected
head. Only the original Continue transfers the permit into proof preparation;
proof result, protection, native-ready and release retain their ordinary checks.
Static archive/snapshot audit preserves the consumed history after settlement
or expiry without granting fresh effects.

`prepare-c2r`, `resume-c2r` and bounded same-clock `retry-c2r` select the separately
authorized 7,200-second allowance (6,600 action, 600 cleanup). The clock starts
after offline checks/review/selection and stopped-state inventory, immediately
before retained services restart. Earlier clocks and grants remain unchanged;
the new clock governs every dependent phase and boundary. C2R does not repeat
initial admission, Fund, external Claim or recovery/FENCE and cannot issue a
second permit after consumption. The exact payout/onward and signed replay
requirements remain unchanged.

The fixture advances genuine signed history to its requested target before
selecting the exact recovery head; opening a published wallet alone restores
its retained cut. A correction before consumption retains the original unused
grant and separately binds the updated head and evidence under the same clock.

Guarded recovery startup now proceeds directly to exact-original Continue;
its current input, policy, service and authority checks own that boundary. A
redundant slow status RPC must not discard the newly consumed RAM permit.
Observation uses a separate writer-locked query with no actor, recovery
parameter or financial command.

If a startup permit was nevertheless lost before Continue, a timeout or zero
worker count does not recreate it. One separately requested startup reissue
requires a new explicit owner decision, checked predecessor/failure evidence,
and a distinct prospective completion clock. It appends one child disposition
and mode while retaining the original consumed row and mode byte-for-byte.
Current unsigned preparation, C/N, original fee locks, policies, services,
writer and clock checks precede its atomic consumption. Audit, snapshots and
ordinary reopen retain both records without yielding another capability.
No startup reissue or new allowance is implied by query-only reconciliation.

Startup preflight derives its prospective completion proposal from the checked
consumed predecessor, then uses `MonitorRecoveryCheck` for current authority,
reservations, policies and services. This removes the duplicate ordinary status
query; the checked response and stopped reopen still join the original request
and actual predecessor with no child. A separately selected software correction
may replace the SDK and current supplemental auditor under the same original
startup-reissue clock. It retains the failed capture and stopped evidence,
original selection and owner decision; it creates no grant or renewed allowance.
The full recovery metadata reply allows 420 seconds plus one bounded queue
wave, following a measured 300.006-second reply expiry and roughly 55 further
seconds to normal actor stop. Completion, financial and action deadlines stay
independent. One fixed second software correction may retain that failed
request/reply and the first correction under the same original clock.

After an accepted Continue ends without a terminal actor report, keep its
financial outcome unknown. The separately selected second authorized unit
initially admits only `reconcile-unit2-query`: one direct owner/history read,
with no actor, recovery permit, Continue or native-ready capability. Its new
prospective clock leaves the first clock and consumed child unchanged. Report
actual child, outbox, C/N and fee state, including presence or guarded refusals;
query stop and zero-job counters describe this query only. They do not establish
that the earlier attempt performed no proof work or authorize another proof.


The owner can explicitly amend the no-reconstruction restriction for this exact
UNKNOWN original. The fixed third unit requires that separate decision, the
actual second-unit query and stopped inventory, and a new prospective clock.
It appends at most one further child of the actual consumed startup child;
neither earlier consumed row or mode is overwritten. The ordinary startup
reissue continues to require its original zero-worker/no-Continue evidence.
The UNKNOWN amendment does not assert that the prior proof worker count was
zero. Its fresh guards retain the original command, unsigned preparation,
request, intent, fee note, reservations, public fact, writer and C/N. No ordinary
reopen or completion metadata recreates the process-local capability.

The third allowance starts after offline implementation, focused checks, review
and the current stopped inventory. It remains 7,200 seconds including 600 for
cleanup, with the complete 2,500-second action-tail forecast. That decision
implies no fourth unit or automatic renewal. Same-clock correction retains its
failed attempt, old software selection and clocks.

A subsequent explicit owner decision authorizes one additional fixed Unit4
continuation of this same UNKNOWN original. It binds the actual third-unit
grant, Accepted Continue, missing terminal report and stopped inventory. Its
new 7,200-second clock starts only after offline implementation, checks and
review, with 600 seconds reserved for cleanup. Every earlier clock and consumed
row remains unchanged. Inside this clock, a fresh writer-locked query records
the actual third-unit consumption, original preparation/outbox and signed
C/N/fee state before any new permit is considered. Existing effects or a
refusal stop reconstruction; absence never implies zero prior workers. Only
then may the exact original pass current policy, service, reservation, writer
and clock guards and append at most one separately retained fourth-unit child.
The complete linked chain and each mode remain in audits and recovery
snapshots. The final expiry check precedes atomic consumption. No further unit
or renewal is implied. One explicit append-only software correction may replace
the selected wallet, SDK and current supplemental verifier after a metadata-only
failure and verified normal zero-worker stop, while this fourth-unit capability
remains unused. It binds the failed query, reply, actor, cleanup and stopped
inventory, preserves the first selection and clock, and repeats fresh guards
before use. A consumed fourth-unit row always refuses another capability.

The owner's additional completion authority may select a separately retained
time-only allowance for the still-unused fourth-unit slot. Its own decision,
selection and start record bind every earlier clock, selection, failure and the
latest stopped reconciliation. It starts only after offline implementation,
focused checks, review and current stopped inventory, with 6,600 action seconds
and 600 cleanup seconds. The financial owner decision and one-use slot remain
unchanged; this time record authorizes no new financial child. All controller,
Core, native-ready, preparation, protection and release boundaries use the new
explicit clock. Old clocks are immutable lineage, not current authorization.
Fresh reconciliation still precedes any capability, and an already-consumed
fourth-unit row refuses. Continuing completion authority does not renew a clock
implicitly or change economics, policy, service, height or signing-history guards.

After a normally stopped proof and seal, a fixed postproof execution selection
may continue the exact retained signed outbox under that same current clock.
Fresh writer-locked observation must bind its candidate, proof, original inputs,
C/N, fee lock, consumed fourth-unit record and absent initial protection. Ordinary
Continue enters retained protection with no proof-recovery request or new child;
missing or crossed outbox data refuses before Continue. An initially protected
outbox remains guarded by this path. A projection unchanged for
900 seconds produces a diagnostic instead of aborting progressing synchronous
work; the absolute action deadline and normal refusal/ESCAPE checks still apply.

Continuing owner authority can explicitly select one new prospective allowance
for that already signed candidate. A separately retained candidate-completion
row binds the consumed Unit4 grant, original request/intent/public fact, exact
transaction and candidate/proof hashes to the new clock. Installation requires
fresh signed-stage, policy, service, C/N and original fee-lock checks before
ordinary Continue. It supplies no proof permit or financial child. Old grants
and clocks stay unchanged. The new time applies only to the bound outbox's
protection/release; historical DATA remains auditable after expiry or settlement.
Its optional monitor/snapshot fields omit absent values, preserving prior
authenticated serialization and digests.

An exact empty `UNKNOWN / QUERY_COMMAND` reply to ordinary retained Continue
remains uncertainty: retain it and issue an actual original-operation query,
then observe that command without repeating Continue. Explicit refusals and
crossed or guarded results still stop. One fixed SDK correction after verified
normal zero-job stop may retry under the same selection, installed time grant
and clock; bind the failed attempt and current stopped inventory. Query the
original operation before another Continue. The strict metadata gate still
records and stops on already-applied state; it never turns settlement into
permission for another release.

Successful Claim completion still requires the exact 40-CEC payout, only that
payout paying 39 CEC to Alice plus fee 1, and the original three-effect
accounting and signed final replay.

Effective Swap Claim recovery records and their presence flags share one
immutable selected-reader DATA scope. Both live edges authenticate the same
selection, generation, network context, wallet and current writer. Every
original/child, mode and preparation join remains; historical, component and
unsupported readers retain their existing scalar path. The snapshot returns
DATA without a capability and cannot be reused across requests. Permit and
effect callers retain their separate mode, unsigned-work and expiry checks,
including expiry after the permit DATA traversal. The complete read-only
monitor selector uses one such scope for original, successor, completion and
recovery projection, retaining its final current-head check. Both scheduler
deadline checks remain independent; sharing DATA within each check does not
reuse authorization between them. Standalone recovery projection, complete
swap-owner closure audit and recovery-binding DATA traversal use finite selected
scopes as well; the binding's source head comes from that exact checked
selection. Every orphan, preparation, dispatch, unsigned and partial-frame check
remains. History refresh, accepted-root witness reconstruction, service admission
and effect guards remain separate live boundaries. Administrative recovery and
the independent pre-/post-preparation service checks remain unchanged.

## Selected S04 local scope and evidence boundary

S04 selects only these exact roots beneath the retained swaps worktree:

```text
/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS/S04/r1
/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS/S04/p1
/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS/S04/r2
/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS/S04/r3
/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS/S04/r4
/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS/S04/r5
/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS/S04/r6
/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS/S04/r7
/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS/S04/r8
/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS/S04/r9
/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS/S04/r10
/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS/S04/r11
/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS/S04/r12
/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS/S04/r13
/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS/S04/r14
/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS/S04/r15
/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS/S04/r16
```

`r1` through `r8` retain their histories, guarded operations and any committed
escrows; `p1` is optional focused preflight. The owner authorized conditional
fresh `r9` through `r16` for the same claim and original-kit refund qualification.
New fixtures use fresh identities, genesis, wallets and
original funded services, with prospectively signed 7,200-second refund windows
and the existing 21,600-second controller limit. Start each backup only after
correcting or identifying the cause of a failed attempt. The controller does
not automatically create backups. Never reuse another root's private/signing
state, renew its signed terms or release its uncertain input locks.
Alice is `w/p` with endpoint `p`, Bob is `w/q` with endpoint `q`, Carol is `w/r`
with endpoint `r`; native state is `native`, and only `restored/bob` is a restore
destination. The maintained [controller](../../scripts/swaps-s04.py) uses four
fixed validators, loopback APIs and the current 12,000ms cadence, not a staking
or rotation campaign. Descriptor `cec-network-swaps-s04-local-v1`, history profile
`swaps-s04-local-v1`, permit `cec-swaps-s04-local-network-authorization-v1` and the
original signed owner/worker/capacity bindings must agree. The original binding
requires all eight roles: provider, archive, envelope, seal, contact, verifier,
current_discovery and the dedicated escrow worker, each with its exact ABI/hash.
The [S04 fixed-four observer lock](../../artifacts/abci-observer-swaps-s04-lock.json)
pins its dedicated helper and `cec-swaps-s04-fixed-four-v1` capability; standard
and S06 observer selections retain their own locks. A path or build alone grants
no authority. Fresh roots must be absent and nonsymlink; retained roots
require authenticated same-fixture continuation without replacing identities,
artifacts, histories or original service horizons.

Before either the journey or preflight starts its clock or validators, the
controller runs `validate-profile` through the selected frozen wallet helper.
Its existing loader checks the compiled NAM proof material, retained profile and
dependency lock, authenticated genesis and S04 permit. This read-only phase
opens no owner store or service; a mismatch stops startup with the initialized
fixture retained.

Each S04 snapshot observes through its selected authenticated cut, stops the
owner actor, then reopens the indexed store once to check and save note
eligibility and balances. That same-cut snapshot is not repeated under a second
label. The separate reopened swap approval, context and native-history closure
audits remain required, as do the snapshots across financial and loss boundaries.
The controller reuses a retained snapshot only with its completed closure-audit
result, both success flags, matching height and expected snapshot owner. Multiple
owners must share the same height/state hash. Missing, partial or mismatched pairs
stop before another observation; retained files are not replaced or repaired.

S04/S05 retain the authenticated 240-block epoch schedule; current S06 uses
five-block epochs. Epoch authority changes still require financial handover. Before release, the S04
controller uses the existing authenticated seal, manifest, install and completion
procedure with all four original operators. Live writers check their retained
signing history and current authority; neither a height check nor a caller's
readiness declaration replaces those checks. Interrupted handover remains
guarded when the existing idempotent steps cannot complete. Native admission checks financial readiness
before new-candidate verification and again before queueing; complete retained
receipts keep their existing authenticated relay path without new signatures. A prequeue refusal
does not change an already admitted operation's uncertain outcome.
Reference and full Publish framing use the same authenticated authority-bound
certificate limit; certificate verification still selects its own historical
authority. S04's availability relay does not complete a failed collector's
receipt. A retained partial publication and collector error stop the S04 journey
as uncertain, without unlocking inputs or authorizing a resend.

The selected loss case saves Bob's original kit and independently checked trust
card before any swap, protects an original escrow, then makes his original device
inaccessible. Restore uses that kit/card, generic pinned artifacts and the
original funded services/history. Private kit-check captures use the dedicated
`recovery-checks/kit-check[-resume[-to-fence]]-N` directory, mounted writable by
the S04 loss sandbox. They remain outside the sole `restored/bob` destination;
the archive worker's restored-owner path restriction and lost-device exclusions
remain unchanged. Complete private/native closure audits, a
proper successor writer/FENCE, required delivery import and disk reopen precede
the original mature refund and exact payout's onward spend. Decryption, provider
ACK, an available-note count or a returned restore object alone does not establish
that journey. Maturity/FENCE cannot override retained claim/exposure conflicts.

The selected S04 local wallet and original-kit acceptance passed in R15.
Full network qualification, claimant device-loss recovery, provider replacement,
viewing-key swap disclosure, bounded crosschain liveness and public
qualification are separate NOT_RUN scopes. S05 external local implementation
and its selected evidence are tracked separately above. The current
financial handover can pause signing indefinitely; partial retained reservations
can prevent a competing refund.
The S04 evidence is reused at its original pins. S05 does not repeat the
original-kit/FENCE campaign or authorize S06 or public activation.


### Informational Bitcoin Abort public history (S08-OBS1)

`PndrOwnerBackend::bitcoin_swap_command(External::Abort)` uses
`observe_bitcoin_abort` and `PndrOwnerServices::observe_swaps_history`. The latter
captures an `ObservationLease` from the normal current protected owner and calls
the existing incremental native observer/evaluator. The private origin seal binds
that exact replay start, wallet, selected head, public record and context. Recovery
or bootstrap DATA cannot mint this capability. Lease checks bracket verification,
rooted queries and final return, including failures.

The unselected result requires the target H result to match the genuinely signed
H+1 application hash through the same native verifier. H+1 is authentication
evidence, not a later observed timestamp. `ObservedIncremental` and
`NativeAbortObservation` expose no selected-view, funding, signing or publication
conversion. They share the exact existing Fund proof/context and signed freshness
checks; the owner rechecks the retained approval/trade and exact Fund/C/N and
returns the authenticated consumption winner with explicit base/target provenance.

Each command permits at most two bounded public targets, with strictly increasing
height and consensus seconds on resampling and one unchanged absolute parent.
The downloader captures one finite turn including signed successor evidence; it
never loops to chase a remote tip. Initial, post-Bitcoin and consumption samples
retain signed300/300/2, exact Bitcoin tip checks and the final both-chain age join.
The dormant one-use late Bitcoin decision remains shared by both targets.

Public captured inputs and COW objects may be written. Normal owner opening,
request/result persistence and external observation journals remain required.
Refreshing this informational view performs no private recovery-archive build,
paired archive audit, provider archive publication or native joint-head selection.
Fund/sign/submit/Claim/Refund, receiving and ordinary private/protected advancement
continue using `NativeFunding` and their existing recovery/publication obligations.
An uncertain protected base still refuses. This component repair grants no original
S08 adoption, clock, request admission, refresh or financial authority.
