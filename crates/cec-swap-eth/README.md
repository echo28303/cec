# Native ETH adapter

This lane composes the existing shared swap engine and independently verifying
CEC leg with `NativeEthSwap`. It reuses Base's loopback RPC transport, bounded
EIP-1559 wire validation/signing, and nonce reservation machinery. It does not
introduce another engine.

Supported signing scope is one fresh, dedicated EOA per participant and swap,
local software signing, type-2 transactions with an empty access list, and Anvil
chain 31337. Creating a journal requires canonical signer nonce zero and an empty
signer transaction pool. Open/restore preserve nonce history. Foreign pending,
queued, or consumed nonces produce `SWAP_EXTERNAL_NONCE_CONFLICT`; observation
returns Attention and signing/broadcast fail closed. Reusing an account for an
additional swap is unsupported. Actor recovery retains the EOA key in the parent
wallet's encrypted state; `set_signer_key` only installs it in adapter memory.

Identity binds native ETH's domain, genesis, chain ID, escrow address and runtime
code hash. Observation pins a single head, authenticates canonical ancestry,
exact deployment getters, terms, receipts, events and liabilities. Anvil latest
head assurance is a local qualification assumption, not Ethereum L1 finality.
All public-chain operation and public RPC transport remain disabled.

Funding principal is transaction value; reported effect fees contain only gas.
Pending plans reserve both value and gas. Signed claim/refund budgets and a
withdrawal budget remain available for recovery. Canonical receipts release
reservations without counting debited principal/gas twice; receipt removal
reinstates the original outstanding reservation. Fee replacements retain value,
nonce, destination and exact calldata.

Claim/refund resolves the escrow into an unpaid beneficiary credit. Only an
independently authenticated Withdrawn event and zero credit report Claimed or
Refunded payment. Failed withdrawal preserves credit and supports a new,
authorized destination. Claims made through a relay disclose through the
canonical Claimed event; direct failed and pending calldata disclose through
independent transaction scans. Disclosure commits durably and survives reorgs.

`recovery_bytes` returns private data solely for immediate encrypted portable
bundle consumption. Never log these bytes. `restore` validates the exact
identity, signer, terms and signed operation history before creating new private
journals; it must receive the same signing key from encrypted actor recovery.

The ignored `actual_anvil_crash_credit_withdrawal_restore_and_reorg` test executes
native ETH against deployed escrow bytecode. Its CEC leg is explicitly a fixture,
so its PASS is adapter component evidence, not full native CEC swap acceptance.

Local pair guards and individual claim-calldata recognition share Base's
`engine-boundary` helpers. ETH retains local signing/account policy and commits
each observed disclosure immediately, before later scan RPCs can fail; its
final commit still validates current/poison state when payload bytes match.
