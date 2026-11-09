# Fixed-token escrow and local NAM exchange

CEC-SWAPS S06 connects canonical signed NAM terms directly to the deployed
`BaseUsdcSwap` escrow through `cec_swap_base::nam::LocalNamAdapter`. The selected
execution is loopback chain 31337 with an explicitly selected direct synthetic six-
or eighteen-decimal token,
separate Alice/Bob signing accounts and an independently selected deployment
policy. It is not Circle USDC or public Base qualification.

The adapter checks native backing through authenticated current history and
binds the full terms digest, native asset, actual EVM genesis, token, escrow and
runtime code. It retains exact nonce, fee plan, signed bytes and possible secret
exposure before release. Funding uses one aggregate signed gas budget for reset,
exact approval, Fund, unused-allowance revocation and failed transactions. Unknown
original attempts retain their reservations and continue through original query;
no new economic attempt is inferred from a missing reply. See
[the maintained NAM swap contract](../../docs/swaps/nam-swap-contract.md) for the
owner boundary, ordering and selected scope.

The Solidity escrow fixes the token and independently selected expected precision
at construction. Only six and eighteen decimals are admitted, with an exact
metadata match. Its V2 IDs bind the chain, escrow, token, expected precision, funder and complete terms, and pays only recorded recipients.
Anyone can relay claim/refund. Claim requires `timestamp < refundAt`; refund
permits equality. Terminal records remain occupied. Exact debit/credit checks
reject fee-taking or nonstandard transfers. Successful transfer calls must return
ABI boolean true; no-return and malformed-return tokens are unsupported. Donations remain unallocated. There
is no owner, proxy, upgrade, sweep, pause or fee collection in the escrow.

Build pins: Solidity 0.8.30, Cancun, optimizer 200; Foundry/Anvil 1.3.5 commit
9979a41b5daa5da1572d973d7ac5a3dd2afc0221; minimally vendored unmodified
OpenZeppelin Contracts v5.4.0 with per-file SHA256 and license in vendor PIN.json.
The V2 domain is `CEC-FIXED-TOKEN-SWAP-V2`, version 2. Precision never rescales
approved integer atoms. Current policies and journals require explicit closed
route selection; old S05 journals are not silently converted. Frozen S05 V1
provenance remains in build-provenance.json and `Terms::id` retains the historical
ID reader; the original frozen S05 runtime and evidence remain unchanged.

The source/config/ABI/compiler template bindings are in artifacts/. Generated
Foundry output stays ignored. Compare the fully immutable-patched runtime, patching both token and expected
precision by the compiler AST declarations, never by guessed reference ordering.

From the CEC root:

```sh
forge test --root contracts/base-usdc-swap --config-path contracts/base-usdc-swap/foundry.toml --out out --threads 4
CARGO_BUILD_JOBS=16 cargo test -p cec-swap-base --locked --features engine-boundary -j 16
python3 scripts/cec-swap-base-local.py --selftest
```

For current token setup, import `scripts/cec-swap-base-local.py` and use
`with LocalChain(private_run_directory, block_time_seconds=2) as chain:` followed
by `manifest = chain.deploy(expected_decimals=6)` (or explicit `18`, with an
independently selected atom quantity). There is no default precision. The helper selects a free loopback port, starts
pinned Anvil with zero default accounts, and generates fresh Alice, Bob and
operator keys through private OpenSSL pipes. It gives each actor 100 synthetic
ETH at setup and mints the selected `bob_units` quantity (10,000,000 by default) to Bob. The operator pays
deployment and mint gas separately from the actors' signed swap budgets. Only
the operator is unlocked; Alice and Bob send signed raw transactions through the
NAM adapter. Deploy creates no allowance.

`chain.rpc`, `chain.endpoint` and the deployment dictionary are the controller
interface. The dictionary contains public role addresses, actual genesis, exact
runtime hashes checked against compiled immutable-patched bytecode and operator
setup accounting. `keys.json` contains role/address/private_key records. Keep
keys, state, journals and logs owner-only and outside Git. Never put secrets in
arguments, environment dumps or ordinary logs. For native ETH setup use `manifest = chain.deploy_eth()` instead. This deploys
unchanged NativeEthSwap, checks its complete compiled runtime and performs no
token mint or approval. External account aliases `alice` and `bob` are mapped
explicitly to the native owner roles by the selected controller.

The synthetic TokenFixture starts
in exact-transfer mode zero and emits ERC-20 Transfer/Approval events so the
adapter can verify exact delivery. Its issuer fault controls are component-test tools.

The block interval defaults to zero (transaction mining), or accepts an integer
from 1 to 60 seconds for a fresh head during native work. The selected interval is
persisted and must match on restart. Keep the context alive for the selected run;
exiting stops and reaps Anvil. Resume requires the original private state file,
original timestamp and matching actual genesis. It never remints or replenishes
balances. A missing chain dump cannot be reconstructed from wallet journals.
For periodic mining, pinned Anvil resets its internal clock on reload even while
restoring old headers. The helper starts restored periodic chains with mining
disabled, validates genesis and an empty transaction pool, and appends one empty
block at actual current wall time before resuming the retained interval. Old
blocks, including failed clock history, stay unchanged; signed terms and deadlines
are never renewed. It refuses to move a future head backwards. Interval-zero
component fixtures retain their deliberate time warps without this alignment.

The selftest uses a named public zero preimage to check an exact claim, early
refund refusal, mature refund, zero residual allowance/liabilities and graceful
restart comparison of full blocks and receipts. It does not execute native CEC,
NAM pair settlement or public-network finality. Low-level stdin JSON fixture
actions remain available for component tests on separately supervised local
Anvil; current financial writes use the checked NAM adapter.

`scripts/swaps-s06-token-check.py --component-bin PATH_TO_SELECTED_NAM_COMPONENT`
checks both current six-decimal selection and eighteen-decimal selection with
100000000000000000000 atoms, greater than u64. Build `nam_local_component` with
`engine-boundary` and the same 16-job Cargo selection. It uses actual signed
terms, retained encrypted journals, EVM ABI, terminal Claim/Refund transactions,
exact Transfer logs and before/after balances. Initial Fund and the synthetic
native context are explicitly component setup; this supplies no authenticated
NativeFunding or complete native pair evidence. It also refuses changed genesis,
precision, value/payee, missing route, greater-than-u128 terms and a genuine
uint256 record with a nonzero high amount limb. Fixture over-domain principal is
refunded after the decoder refusal. No allowance or escrow liability remains.
The obsolete S05 checker was removed from the current tree; its frozen source
and retained V1 evidence remain historical. Use the S06 checker for the current
implementation.

The independent primitive funding/history check is retained:

```sh
CARGO_BUILD_JOBS=16 cargo build -p cec-swap-base --example verify_local_funding --locked -j 16
python3 contracts/base-usdc-swap/scripts/restart-local.py
```

It preserves the original timestamp/state/history across a graceful SIGTERM
restart and checks the Rust funding proof, full blocks, transaction bodies,
receipts, logs and historical hash-pinned reads. SIGKILL, power-loss recovery and
long-term history retention remain unqualified. The obsolete Base Agreement /
NativeCecLeg wrapper and its fake-native crash/coverage fixtures have been
removed; retained historical run evidence remains private and unchanged.

Rust primitives retain reviewed public identity verification, including token
proxy/implementation code, receipt/log/storage terms and connected canonical
ancestry. Public signing/transports remain unimplemented and public writes fail
closed.

## Base Sepolia preparation (not executed)

Official identities were rechecked on 2026-10-11 at
[Base network documentation](https://docs.base.org/get-started/connect-to-base)
and [Circle USDC addresses](https://developers.circle.com/stablecoins/usdc-contract-addresses).
The Circle proxy slot is verified against its
[upstream source](https://github.com/circlefin/stablecoin-evm/blob/master/contracts/upgradeability/UpgradeabilityProxy.sol).
network-identities.json records addresses; mainnet writes remain disabled.

The deployment script accepts only chain 84532 and its canonical token. Public
execution needs current owner authorization, test ETH/USDC, an encrypted
keystore or supported external signer, and independently reviewed token proxy
and implementation pins. No keys are embedded and no deployment was performed.
Prepare a reviewed manifest from sepolia-review-manifest.example.json; the empty
template fails verification. Build locally from the pinned source and review the
result, then read-only verification is:

```sh
python3 contracts/base-usdc-swap/scripts/verify-sepolia.py --rpc-url "$BASE_SEPOLIA_RPC" --manifest "$REVIEWED_MANIFEST"
```

Once public execution is separately authorized, the deploy command from the
contract directory is:

```sh
forge build --ast
forge script scripts/DeploySepolia.s.sol:DeploySepolia --rpc-url "$BASE_SEPOLIA_RPC" --account "$SEPOLIA_KEYSTORE_ACCOUNT" --broadcast
```

Do not pass raw keys through argv. Verify the resulting deployment against the
compiled runtime with exact immutable token/precision replacement and independently reviewed
pins. Then exercise actual Circle-token claims/refunds and finalized ancestry;
those checks remain NOT_RUN. A deployment receipt alone is insufficient.

Circle can pause/denylist/upgrade USDC after a claim reveals its preimage. Failed
payout rolls contract state back but cannot undo disclosure. This is an assumption
failure which can leave the CEC contributor unpaid while CEC is claimed. Local
fixture tests demonstrate the contract rollback; they do not qualify Circle
behavior, Base L1 finality, sequencer liveness, forced inclusion, production fee
budgets, or production timeout margins.
