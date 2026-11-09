# Local current-NAM Bitcoin backend

`engine-boundary` selects `nam::LocalNamAdapter`. The wallet owns the independently
retained `ExpectedTerms`, local branch signer, pinned Core selection and original
encrypted external history. The adapter restores `ApprovedNativeIntent` and
borrows the existing opaque `cec_swap_base::nam::NativeFunding` at every new Fund
and Claim preparation/signing/transmission boundary. There is no historical
`Agreement`, `NativeCecLeg` mock, or legacy-permit conversion.

Claim and Refund spend exactly two inputs: the original canonical P2WSH principal
at input zero and the selected actor's confirmed P2WPKH reserve at input one.
Output zero pays the entire principal to that actor. Optional output one returns
only the actor's remaining fee reserve. Both signatures use `SIGHASH_ALL`, both
sequences are `fffffffd`, and each full parent transaction is retained and
independently joined to canonical Core history. PSBT maps, finalized witnesses,
raw bytes, txid/wtxid, actual vsize and checked satoshi accounting remain bound to
the original intent. Zero change is explicit; positive dust refuses.

The selected policy binds both branch reserve outpoints and dedicated compressed
keys, exact scripts, Core executable hashes/version, original datadir and wallet
descriptor identity, a non-genesis chain anchor, confirmation/clock bounds, and
actual relay/replacement/dust settings. Core RPC amounts use exact decimal
parsing. All payload parameters travel over stdin, with current NAM and cutoff
checks immediately before every secret-bearing write. Core Refund maturity is
strict previous-block MTP **greater than** the signed timestamp; equality fails.

Original signed bytes and a dispatch marker are encrypted before simulation or
broadcast. An unknown result retains its reservation. Reopening never signs or
sends. Query checks the exact original full transaction in canonical blocks;
continuation queries first and releases original bytes only under current
guards. Same-input replacements share one conflict group. Reorg reconciliation
removes canonical charges and restores unresolved reserves. Public preimage
knowledge is committed immediately and survives pending/conflicting/removed
transactions, later RPC errors and restarts. The wallet additionally owns
cross-trade escrow and input reservations; `attempt_outpoints` exposes only the
original retained inputs for that registry.

The former generic BTC `PairAdapter` and its mock-native tools were removed.
This avoids a second native authority path and obsolete one-input, net-of-fee
spending formats. Unsupported old BTC journals refuse; private historical
artifacts are not converted or removed.

The focused component driver is explicitly **synthetic-native**. It uses real
Core and current encrypted attempt history without inventing native funding
receipts. It covers exact Claim/Refund delivery, strict MTP equality/+1, same-input
RBF, pending/conflict/reorg accounting and a real accepted broadcast whose result
is deliberately discarded before original reopen/query. It cannot establish a
paid current-NAM pair or full native refund journey.

```sh
CARGO_BUILD_JOBS=16 cargo test -j 16 -p cec-swap-btc --features engine-boundary
CARGO_BUILD_JOBS=16 cargo build -j 16 -p cec-swap-btc --features engine-boundary --bin cec-swap-btc-tool
python3 crates/cec-swap-btc/tests/core_component.py \
  --root /absolute/new/private-component-root \
  --tool /absolute/selected/cec-swap-btc-tool \
  --bitcoind /absolute/selected/bitcoind \
  --bitcoin-cli /absolute/selected/bitcoin-cli
```

Select compatible build outputs and coordinate one build owner; do not overwrite
an enrolled executable. Component roots must be fresh and are retained. All
component services stop on exit. Public Bitcoin and public execution remain
outside this selected local capability.
