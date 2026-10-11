# CEC Atomic Swaps v1 normative amendment

Authority: the owner's current complete implementation request and the
CEC-Atomic-Swaps-BTC-Base-USDC-v1.0 package (archive SHA-256
`8b417414393badd3dfc2bdf43f1ac779a234bfafe23a088e28fb6a54e0fac401`).
This is a new local goal. Historical LLWR/M4 and A0–A5 campaigns, evidence,
allowances, and outcomes are unchanged.

CEC remains a payment-only confidential-note protocol with its existing equal
weight validators, genuine Ironwood cryptography, upstream Orchard 0.16.0,
durable signing history, and checkpoint-based spendability. This amendment
authorizes only the package's fixed-purpose native CEC/BTC and CEC/Base-USDC
escrow, authorization, ledger, replay, wallet, API, and external-adapter changes.
It introduces no VM, wrapped asset, custodian, AMM, partial fill, or CEX dependency.

A new descriptor capability gates all swap operations. Existing network
identities retain their legacy interpretation. New tests use fresh swap-enabled
identities; existing signing state is never reset. Production profiles and
mainnet writes stay disabled. Activation and local acceptance require genuine
native construction qualification and resolution of material review findings.

The CEC contributor generates the secret and funds CEC first. The external
contributor funds the shorter BTC or USDC escrow second. Maker/taker labels do
not change these asset roles. Before permanent funding, a swap seal/fence must
honor prior valid ordinary publication entitlements using complete authenticated
durable reports. Absence, elapsed time, or an RPC acknowledgement is insufficient.

Both native branches prove the fixed-fee monetary relation over the same
canonical input-nullifier set. Native spend and binding authorizations jointly
bind all public terms and both unsigned proof-bearing bodies in an acyclic
domain. Ordinary and recovery entry paths cannot authorize either branch.
Finalized funding consumes original inputs permanently, charges the fee once,
stores both verified branches, and reserves exactly two future output leaves.
It appends neither branch. Exactly one later claim or refund appends its frozen
outputs and consumes that reservation without another input spend or fee.
Terminal records and branch artifacts remain durable. Expiry never unlocks inputs.

Authenticated consensus seconds/nanoseconds accompany live validation, cache
identity, durable checkpoints, full and incremental replay, and wallet history
verification. CEC claims require time strictly before the signed expiry; refunds
require time at or after expiry. Bitcoin's timestamp CLTV instead requires actual
previous-block MTP strictly greater than locktime, and its claim branch remains
valid afterward. Base uses strict claim-before/refund-at-or-after contract time.

The encrypted wallet journal records exposure intent before any secret-bearing
external effect. Possible exposure remains monotone after failure and reorg, but
does not authorize a late first disclosure. Stale backups without authenticated
current exposure history restore conservatively. Recovery retains original
terms, branches, secrets, capabilities, locators, and suite identities.

Qualification uses a fresh finite scenario plan, realistic 15-second checkpoints,
measured two-proof resource bounds, the canonical immutable artifact store, and
final nine-validator runs for both pairs using the actual descriptor quorum.
Old 65,536-byte or six-transaction limits are not restored. Every required local
acceptance row, independent material review, and the final standalone ordinary
payment smoke must pass before `LOCAL_IMPLEMENTATION_PASS` is reported.

Public deployment, paid resources, publication, and real funds are excluded.
Base Sepolia commands and verification are prepared separately from execution.
Finite liveness/finality/monitoring/fee assumptions and USDC issuer interference
remain explicit limits on cross-chain safety; swaps are observably linkable.

## Capacity follow-up v1.1 (2026-10-11)

Authority: the owner's atomic-swap ordinary-capacity correction goal. Fresh
swap networks use the existing v3 descriptor field `swap_contract` with value
`cec-frozen-native-swaps-v1.1`. For every prospective checkpoint, enforce
`L + S + 2 * (O_max - O) <= 2^32` using checked arithmetic: `L` is the actual
post-checkpoint leaf count, `S` is the outstanding Active output reservation,
`O` is the post-checkpoint ordinary-outcome count, and `O_max` is the existing
recovery-v2 ordinary limit derived from genesis leaves and the roster's reserve
budget/quorum. Ordinary outcomes reduce this headroom as their outputs enter
the tree. Funding a new Active swap adds two to `S` without changing `O`.
Claim/refund adds two to `L` and removes the same two from `S`; it requires no
fresh slots and burns no second fee. Seal, Guarded and OrdinarySelected records
create no swap reservation; selected ordinary payments consume ordinary budget.

This tightens consensus validity. The historical contract
`cec-frozen-native-swaps-v1` keeps its original validation and replay rules;
it is not silently upgraded. Both contracts remain parseable and bound through
the existing descriptor/boot/genesis/config identities. Existing funded v1
swaps retain completion and recovery under v1. New example plans default to
v1.1 with fresh identities; this amendment introduces no in-place activation or
state migration. Historical C14 qualification is unchanged, and does not qualify
v1.1. Production capacity and native cryptographic checks are unchanged.


## Native Ethereum ETH lane v1.0 (2026-10-11)

Authority: the owner's native ETH atomic-swap implementation and local
qualification goal. This adds native ETH on Ethereum L1 to the existing pair
engine. Only isolated Anvil execution is enabled for this qualification; public
Ethereum transport, signing policy and deployment remain disabled.

The existing CEC contributor/secret-owner role, CEC-long first funding, ETH-short
second funding, authenticated consensus time and conservative signed deadline
budgets are unchanged. New qualification networks use
`cec-frozen-native-swaps-v1.1`; the native escrow, fee and ordinary-capacity
rules are unchanged. There is no consensus migration for funded historical swaps.

ETH agreements use canonical whole-order schema 2 and a distinct native-ETH
network tag, binding chain ID, genesis hash, escrow address, runtime code hash
and protocol domain. Schema 1 BTC/Base signed bytes and archive interpretation
retain their historical meaning. Principal and signed gas limits use exact
integer wei. The ETH adapter supports ordinary local secp256k1 EOAs, EIP-1559
transactions with empty access lists, and checked u128 wei. The Solidity escrow
uses uint256. Contract-level hostile recipient tests do not establish arbitrary
contract-wallet signing support.

The immutable ETH contract funds by exact nonzero `msg.value`. Its identifier
binds the versioned native-ETH domain, chain ID, contract address, actual funder,
claim and refund beneficiaries, amount, SHA-256 hashlock, expiry, nonce and
complete agreement commitment. Before expiry, claim resolves once; at or after
expiry, refund resolves once. Resolution creates a per-swap withdrawal credit
without calling a recipient. Only that credit's immutable beneficiary may
withdraw or choose an alternate destination. Failed payment preserves full
credit; successful payment consumes it once. Claim resolution permanently
removes the refund right regardless of when withdrawal succeeds.

The shared engine distinguishes funded escrow, resolved unpaid credit, pending
or failed withdrawal, and completed payment. ETH delivery requires validated
withdrawal evidence, not merely a claim/refund event. Exposure is persisted
before secret-bearing effects, retained after failures or reorgs, and imported
conservatively. ETH schema 2 portable bundles retain the participant's encrypted
software key, original native history, exact adapter transactions and nonce state,
credit observations and engine recovery state. Current canonical reconciliation
is required after restore. Anvil's local latest-block assurance is not public
Ethereum finality.
