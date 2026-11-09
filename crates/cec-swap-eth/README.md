# Current-NAM native ETH adapter

S06 uses `cec_swap_base::nam::LocalNamAdapter`, also reexported by this crate,
with independently selected `LocalRoute::NativeEth`. Canonical `SignedTerms`,
`ExpectedTerms` and `ApprovedNativeIntent` connect directly to the real protected
native owner. The old local `Agreement`/`NativeCecLeg` pair and fake-native
campaign were removed. Shared ETH primitives live in Base's `native_eth` module;
this crate retains its public read-only consumers without enabling public writes.

The selected route binds chain 31337, its original genesis, NativeEthSwap
runtime/domain/version, exact principal and fixed claim/refund beneficiaries.
The local finalized-head convention is Anvil's latest block. Signers are dedicated
disposable EOAs, with type-2 transactions and empty access lists. The initial
canonical nonce is captured and must equal pending nonce; foreign nonce use
refuses. Incoming terms never choose the RPC, code pins or signing keys.

The unchanged contract moves principal from active escrow to an unpaid terminal
credit. `Withdraw` uses `withdraw(bytes32)` to that fixed beneficiary. The current
owner route does not expose alternate destinations. A claim/refund observation
is not delivery. Paid delivery requires the original canonical transaction,
receipt, exact `Withdrawn` event, terminal terms/beneficiary, zero credit, full
backing and gas-adjusted beneficiary balance change. Failed withdrawal consumes
gas and preserves credit. UNKNOWN retains the original bytes, nonce and budget;
query/reopen does not create a new attempt or destination.

Fund gas uses the external contributor's `external_funding` ceiling. Claim gas
uses the native contributor's `external_claim`; claim-credit withdrawal uses
`external_withdrawal`. Refund and refund-credit withdrawal, including failures,
share the external contributor's `external_refund` ceiling. ETH principal is
separate from gas ceilings and included in pending real-balance reservations.
Canonical actual gas plus maximum unresolved gas per nonce group is retained;
removed receipts restore obligations, without debiting canonical charges twice.

The shared encrypted journal retains original attempts and monotonic exposure
before secret-bearing signing or transport. The required route and version-2
journal reject old formats without conversion. Completed S05 journals and frozen
executables remain historical evidence; their old policy is not reinterpreted.
The original external journal/keyring and owner dependency must survive recovery.

`python3 scripts/swaps-s06-eth-component.py --component-bin <built nam_local_component>`
checks real EVM credit/withdrawal/refund behavior with explicitly synthetic native
setup. `scripts/swaps-s06.py` selects the full protected-owner CEC/ETH journey.
Actual results and source/artifact pins belong to support's
`reports/CEC-SWAPS/S06/SUMMARY.md`. Components alone do not prove a full pair.
