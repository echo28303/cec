# CEC native ETH escrow v1

`NativeEthSwap` is a nonupgradeable native-ETH escrow for the local Ethereum L1
lane. It has no owner, upgrade hook, seizure, sweep, or selfdestruct. Public
deployment and public Ethereum operation are not qualified by these files.

Funding requires exact, nonzero integer wei. IDs are
`keccak256(abi.encode(DOMAIN, VERSION, block.chainid, address(this), funder,
recipient, refundRecipient, amount, hashlock, refundAt, nonce, offer))`, where
`DOMAIN = keccak256("CEC-NATIVE-ETH-SWAP-V1")`, `VERSION = 1`, `refundAt` is
`uint64`, and `offer` commits to the complete agreed swap terms. The actual
`msg.sender` is the funder; copying another funder's calldata cannot reserve
that funder's ID. The two beneficiaries are fixed for that ID. Beneficiaries
and withdrawal destinations cannot be zero or the escrow itself. Funding also
rejects zero hashlock, nonce and agreement commitment.

`claim(id, bytes32 secret)` verifies SHA-256 over the exact 32 preimage bytes
strictly before expiry. `refund(id)` resolves at or after expiry. Anyone may
present either resolution. Resolution permanently consumes the Active state
and creates a full per-ID credit; it makes no call to beneficiary code. Credit
creation is not ETH delivery, and a claimed swap can never subsequently refund.

Only the immutable beneficiary of the terminal state may call `withdraw(id)`
or `withdrawTo(id, destination)`. Withdrawal sends the full credit, uses a
reentrancy guard, updates accounting before the external call, and checks its
result. A reverting destination leaves the entire credit intact. That beneficiary
can retry later or choose a different allowed destination. Claimant, relayer,
funder and refund payee cannot redirect the claim beneficiary's credit.

`activeLiabilities + totalCredits <= balance` is checked throughout the lifecycle.
Plain donations and forced ETH have no assigned ID or credit and remain
unallocated forever. `swaps(id)` retains all accepted terms and the terminal
tombstone after payment; `credits(id)` is zero after successful payment.

The adapter's supported transaction signers are EOAs. Test-only rejecting,
gas-demanding and reentrant contract beneficiaries establish contract safety;
they do not qualify a smart-wallet signer or recovery platform.

Run from this directory:

```sh
forge test -vv
forge fmt --check
python3 scripts/export-artifacts.py
```

The compiler is pinned to Solidity 0.8.30, Cancun, optimizer 200 and IPFS metadata,
matching the existing Base compiler settings. `artifacts/` contains the exported
ABI, creation/runtime bytes and exact build hashes. `out/`, `cache/` and
`broadcast/` are ignored. The runtime has no immutables, so deployment observation
must compare the entire runtime to the selected exported bytes.

The Foundry suite executes bytecode for funding value validation, all ID fields,
copied calls, separate chain/contract/domain IDs, secret length/hash, deadlines,
terminal races and duplicates, per-ID authorization, donations/forced ETH,
multiple obligations, failed payout finality/retry, alternate recovery,
gas-demanding payees and reentrant attempts. It includes 64 fuzz cases for
principal/accounting transitions. This is contract-component evidence; coupled
CEC/Anvil acceptance and independent review are reported separately.
