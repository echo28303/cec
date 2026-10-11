# CEC Base USDC escrow v1

The escrow fixes the token at construction, derives IDs from chain, escrow,
token, funder and complete terms, and pays only recorded recipients. Anyone can
relay claim/refund. Claim requires `timestamp < refundAt`; refund permits equality.
Terminal records remain permanently occupied. Exact transfer debit/credit checks
reject fee-taking or nonstandard tokens. Unallocated donations remain trapped;
there is no owner, proxy, upgrade, sweep, pause, or fee collection.

Build pins: Solidity 0.8.30, Cancun, optimizer 200; Foundry/Anvil 1.3.5 commit
9979a41b5daa5da1572d973d7ac5a3dd2afc0221; minimally vendored unmodified
OpenZeppelin Contracts v5.4.0 with per-file SHA256 and license in vendor PIN.json.
The source/config/ABI/compiler bytecode-template bindings are in artifacts/.
Generated Foundry output stays ignored. Runtime code includes the immutable token;
compare the fully patched runtime, not a hash of the unpatched template.

From the CEC root:

```sh
forge test --root contracts/base-usdc-swap --threads 4
cargo test -p cec-swap-base --locked --features engine-boundary -j 4
python3 scripts/cec-swap-base-local.py --selftest --rust-observer target/debug/examples/verify_local_funding
```

For integration, launch a separately supervised Anvil on loopback with chain
31337, then give public setup and private actions to the Python interface through
stdin. It accepts deploy, mint, approve, fund, claim, refund, record, balance,
warp, configure and deny actions. Never put a claim secret in a process argument
or ordinary log. The local signer is explicitly an unlocked disposable Anvil
account. The deploy result identifies the fixture and runtime hashes. It is not
Circle USDC and its finality is synthetic. The Rust `LocalRpc` observer rejects
nonloopback endpoints and chain IDs other than 31337.

Rust primitive verification also supports reviewed canonical public identity
pins, including Circle's actual legacy implementation storage slot. It checks
both proxy and implementation code, exact receipt/log and storage terms, fresh
finalized head and connected canonical ancestry. Public transports/signers are
not implemented; Base mainnet and Sepolia writes fail closed. The engine-boundary
`PairAdapter<C: NativeCecLeg>` uses independent CEC verification plus actual
local EVM observations and encrypted durable nonce/signing/recovery journals.
Its Base terms `offer` must equal the signed agreement digest. Each actor has its
own journal/signing account. Claim preparation requires the engine's durable
ExposurePermit before estimation, signing or sending. Signed type2 bytes are
strictly parsed and signature-recovered before acceptance. Exact signed effects
are persisted in the adapter by engine intent before returning, then in the shared
engine before submission. The original nonce, calldata, fee plan and signed bytes
survive a crash between those journals. Restart must reopen the original journals.
Funding preparation, replacement and submission require the engine's opaque
FundingPermit. Both permits are checked at every relevant RPC body write after
connection and after preceding RPC/fsync work. Ordinary unguarded funding entrypoints
refuse. The signed confirmation-policy digest must match the actual local policy;
unsupported fee-payer roles refuse. Monitoring learns public preimages from
independently fetched pending/mined calldata, including failed transactions, and
never erases disclosure. Token identity changes produce Attention after scanning,
preserving protective CEC recovery while preparation still refuses new risk.

Approval is a separate exact-amount transaction. The primitive approval planner
resets a leftover nonzero allowance to zero before setting a new exact amount;
the pair adapter requires that exact allowance before preparing funding. Revoke
unused approval with approve(escrow, 0). Gas reserves are ETH, separate from USDC.
The local pair includes no L1 fee (Anvil has none); public fee estimation is unqualified.
The nonce library and pair replacement path enforce bounded fee bumps preserving
calldata, recipient, swap, signer and operation. Total ETH reserves include other
pending plans and the emergency reserve. Public fee estimates remain unqualified.

The isolated adapter crash regression builds with an explicit fixture feature:

```sh
cargo build -p cec-swap-base --example local_preparation_recovery --features local-fault-tests --locked -j 4
python3 contracts/base-usdc-swap/scripts/recovery-local.py
```

It kills fresh processes after nonce persistence, after signed-byte persistence,
and after the prebroadcast funding locator; reopens original state, verifies pending
status, rebroadcasts the identical signed transaction, and monitors a public claim
after a fixture token code change. Actual pending and mined claim calldata are
also passed through real `SwapEngine::reconcile`, with disclosure retained after
claim removal and a failed transfer. The stored evidence bytes and their SHA256
are identical inputs to the shared engine's evidence-binding check; a transaction
hash is a locator, not the claim calldata being hashed. Native CEC is a named fixture in this regression.
Its cfg-only funding helpers bypass opaque engine funding authorization solely to
test adapter durability. It does not establish FundingPermit issuance/expiry or
real CEC integration; those need the actual engine and native consumer.

For a retained exact pending engine outbox, `confirmed_effect` can acknowledge an
already accepted transaction without signer availability or new submission. The
Base proof requires independently fetched raw signed bytes equal to the retained
payload, a successful exact receipt/event, complete terms in escrow storage, and
fresh canonical connected ancestry under the signed policy. Only a public transaction
hash is sent to RPC. Funding remains recognizable after a later claim/refund;
missing, failed or removed acceptance yields no acknowledgment. Native funding,
claim and refund recognition delegate to the native consumer's exact proof method.
The shared engine must persist the acknowledgment for the original same intent.
The local regression also tests rejection after actual funding removal:

```sh
python3 contracts/base-usdc-swap/scripts/recovery-local.py --confirmation-reorg-only
```

The focused original-chain restart prerequisite is:

```sh
cargo build -p cec-swap-base --example verify_local_funding --locked -j 4
python3 contracts/base-usdc-swap/scripts/restart-local.py
```

For pinned Anvil1.3.5, use `--timestamp ORIGINAL_GENESIS_TIMESTAMP` on the first
launch and every reload, together with `--state SAME_PRIVATE_FILE --state-interval 1
--preserve-historical-states`. Persist the public timestamp in the run configuration.
Without it, numeric history reloads but `earliest` can refer to a newly generated
genesis. The bounded test forces a later host second and verifies identical genesis,
full blocks and transaction bodies, receipts, logs, historical block-hash reads,
and Rust funding proof after graceful SIGTERM shutdown/reload. It retains owner-only
state and diagnostics and always reaps children. This is graceful local-fixture
history recovery evidence; SIGKILL/power loss and retention beyond the tested
history are unqualified. A missing old chain dump cannot be recreated from wallet
or adapter journals.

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
forge script scripts/DeploySepolia.s.sol:DeploySepolia --rpc-url "$BASE_SEPOLIA_RPC" --account "$SEPOLIA_KEYSTORE_ACCOUNT" --broadcast
```

Do not pass raw keys through argv. Verify the resulting deployment against the
compiled runtime with immutable token replacement and independently reviewed
pins. Then exercise actual Circle-token claims/refunds and finalized ancestry;
those checks remain NOT_RUN. A deployment receipt alone is insufficient.

Circle can pause/denylist/upgrade USDC after a claim reveals its preimage. Failed
payout rolls contract state back but cannot undo disclosure. This is an assumption
failure which can leave the CEC contributor unpaid while CEC is claimed. Local
fixture tests demonstrate the contract rollback; they do not qualify Circle
behavior, Base L1 finality, sequencer liveness, forced inclusion, production fee
budgets, or production timeout margins.
