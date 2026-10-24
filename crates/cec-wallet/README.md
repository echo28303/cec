# Local CEC wallet

`cec-wallet` provides a persistent Rust runtime with encrypted indexed history,
bounded active work, and authenticated native checkpoint continuation. Genuine
native signatures and common CEC replay establish received-note spendability.
The separate age wrapping identity is plaintext in its owner-only
keyring directory. A copied wallet without that keyring is encrypted; same-host
compromise, copied keyring, RAM/swap and rollback of both locations are outside
this protection.

## Indexed runtime

Use the runtime commands for long-lived wallets. The single writer retains
immutable operations, receipts, reservations and recovery lineage in encrypted
pages. A protected joint head binds private state to the verified public prefix
and its complete indexes. Intact restarts restore that selection; warm refresh
verifies only the suffix. Full native/CEC replay remains the repair and comparison
oracle. Cumulative history is paginated rather than retained in lifetime vectors.

```text
cec-wallet create --wallet-dir NEW_DIR --keyring-dir NEW_KEYRING --network-id HEX --profile-id HEX
cec-wallet runtime-initialize --config FILE --offline-height N
cec-wallet runtime-receiver --config FILE
cec-wallet runtime-start --config FILE --socket OWNER_PRIVATE_SOCKET
cec-wallet runtime-command --socket OWNER_PRIVATE_SOCKET --state CLIENT_DIR --request PRIVATE_JSON --out NEW_PRIVATE_JSON
cec-wallet runtime-command --socket OWNER_PRIVATE_SOCKET --state CLIENT_DIR --query-retained RETAINED_REQUEST --out NEW_PRIVATE_JSON
cec-wallet runtime-export --config FILE --output NEW_PRIVATE_ARCHIVE
cec-wallet runtime-restore --config FILE --archive EXACT_PRIVATE_ARCHIVE
cec-wallet runtime-repair --config FILE --output NEW_PUBLIC_CACHE
```

`create` prepares encrypted current key enrollment and a public receiver before
genesis allocation. It creates no spendable funds or old disk wallet. After the
reviewed genesis and complete signed offline history exist, `runtime-initialize`
constructs the current Joint state directly. Existing current wallets reopen
through `runtime-start`; an old format or changed context refuses before state
mutation. There is no migration option or decoder fallback.

Before starting the daemon, `runtime-receiver` allocates a receiver through the
current authenticated store under its sole writer lease. Once the daemon runs,
use the typed `receive` IPC request.

Socket/client/cache directories must be owner-owned 0700; request, config,
response and archive files must be 0600. Use canonical absolute paths and a short
Unix socket path. The runtime authenticates the peer UID and takes the original
keyring writer lease. Private IPC responses contain owner information and belong
outside routine logs and Git.

The opt-in PNDR test driver can inspect an existing guarded quarantine without
activating a writer or dispatching actor/network work. Its forensic `READ_ONLY`
labels mean that selected native DATA and authority remain unchanged. Maintained
audits can create scratch markers and retry directory synchronization; these
labels do not claim zero filesystem writes. Failed imports keep their guarded
partial destinations and never create a normal writable recovery store.

Runtime requests use `cec-wallet-runtime-ipc-v1`. For example, an owner-local
status request is:

```json
{"schema":"cec-wallet-runtime-ipc-v1","command":{"command":"status"}}
```

Other typed commands include `receive`, `prepare`, `send`, `release`,
`command_status`, `received_spendability`, `sync`, `history`, `policy`, `pause`,
`resume`, `export` and `stop`. Generate a local command ID once and retain the
client's exact request association before delivery. A lost response is queried
with that retained file. Reusing an ID with changed payload refuses; a timeout
never authorizes new spend bytes, a new recovery child or a refund.

Recovery defaults to disabled. Explicit policy selects owned originals and
finite candidate, active-root and fee bounds. Candidate and fee highwaters
survive process restart, invalidation and policy changes. Only current verified
native evidence and retained owned real inputs authorize a child. A receipt or
Resolve alone does not make successor notes spendable. Status distinguishes
cached, catching-up, verified-target and guarded state; remote hints are DATA.

Owner-local command queries distinguish an admitted `queued` command from an
absent command reported as `unknown`. Queued means a retained request, not a
proved payment, native acceptance or spendable funds. A known queued recovery
request may instead report Deferred with `RECOVERY_POLICY_DISABLED`,
`RECOVERY_SCOPE_EXCLUDED` or `RECOVERY_BUDGET_EXHAUSTED`. That response carries the
original command ID, without progress or transaction fields. Query the retained
original request; do not invent another ID to bypass a reason.

These durable reasons record the last selected scheduler observation. They can
lag a changed policy, retry backoff or pause state and do not promise current
eligibility. Disabled policy, excluded scope or exhausted limits do not refund
fees, unlock original inputs or authorize a new child. Existing reservations and
outboxes retain their exact bytes, counters, locks and completion duties. Use a
matching rebuilt CLI and runtime: the IPC schema name and request commands stay
the same, but a strict older client refuses the added response codes or `queued`
progress rather than interpreting them as Unknown.

History pages have opaque generation-bound cursors and finite row/byte bounds.
An active export captures one audited private generation; query its retained ID
until completion before treating it as a backup. Current restore needs that exact
archive and the independently retained keyring. Stale or incomplete private
history refuses. Repair rebuilds only reconstructible public pages against the
unchanged private anchor. Seed-only restore keeps its spend guard.

Use the current [owner API](PNDR-OWNER-API.md) for enrolled contact payments,
discovery, stable command associations and original-kit recovery. Historical
LLWR reports remain evidence for their recorded revisions, not instructions to
recreate a retired wallet or convert historical private state.

Other commands use an owner-only JSON configuration with absolute paths:

```json
{
  "schema": "cec-wallet-cli-v1",
  "wallet_dir": "/absolute/run/wallets/alice",
  "keyring_dir": "/absolute/run/keyrings/alice",
  "api_address": "127.0.0.1:28080",
  "engine_genesis_file": "/absolute/run/engine-genesis.json",
  "expected_engine_sha256": "64_lowercase_hex_characters",
  "expected_config_hash": "64_lowercase_hex_characters",
  "native_observer": "/absolute/cec/.local/bin/cec-engine-observer",
  "crypto_profile": "/absolute/run/profile/crypto-profile.json",
  "crypto_lock": "/absolute/run/profile/crypto-lock.json",
  "verification_key": "/absolute/run/profile/verification-key.bin",
  "cargo_lock": "/absolute/run/profile/Cargo.lock",
  "history_cache": "/absolute/run/public-history/alice",
  "proof_threads": 2
}
```

The hash placeholders must be replaced with the locally trusted run identities.
Profile artifacts must match the wallet binary's reviewed build. The history
cache must be separate from both private directories. The API accepts only a
literal loopback socket address; it does not follow redirects or use DNS/proxies.
One to four proof threads are supported. These are local resource limits, not
protocol parameters.

Maintained in-process development workloads use `CurrentWallet` and
`current_wallet_command` over the same indexed store and authenticated incremental
observer. They take the same sole writer and transport pin; they contain no old
wallet decoder. Current constructor timing spans for bootstrap and opening overlap
because that public constructor performs both. Their source bindings apply to newly generated
evidence only. The isolated native microbenchmark measures common cryptography,
receipt validation, recipient decryption and tree operations; it makes no wallet
persistence or spendability measurement.

The actor owns receiver allocation, proof construction, durable pending locks,
exact outboxes, native history verification and recovery. The CLI sends typed
requests through owner-local IPC; it does not open a second direct wallet stack.
Use `receive` to allocate a receiver, `sync` for authenticated continuation,
`send` or `prepare`/`release` for a retained payment, `command_status` to query
that same command, and `recover` with an explicit current recovery policy.
`received_spendability` remains distinct from a transport reply or receipt.
Unknown/duplicate fields, changed IDs/payloads and unsupported formats refuse.
No command accepts a seed, viewing key or witness as an argument.

Current exports capture one audited private generation. Keep the exact archive,
its independently retained keyring and the original recovery dependencies.
`runtime-restore` and `runtime-repair` preserve the selected protected anchor;
they cannot reset pending history or substitute an old head. A seed alone cannot
restore unknown pending authority. See the owner API for original-kit recovery.

Native swap preparation and adapters use the same current actor and indexed
store. `cec-wallet swap runtime-command` accepts the retained typed
`swap_prepare`, `swap_prepared` and `swap_native` requests. Signed quote and
separate encrypted swap-engine commands remain available. Funding and secret
exposure require the shared engine's checked permits; ordinary PNDR rejection
of a swap encoding does not cancel this planned feature or grant activation.

Keep configs, requests, responses, archives and keyrings outside Git and ordinary
logs. Explicit status/history responses may contain private owner information.
A copied keyring remains sensitive despite file permissions. Full public history
verification supplies no IP or timing anonymity. A timeout, missing receipt,
Busy response or unavailable history never frees an input or authorizes a
replacement transaction.

The supported command surface is shown by `cec-wallet --help`. Retired direct
`send`/`scan`/`restore` aliases and `--migrate-legacy` are intentionally rejected.
Historical benchmarks and their private state remain preserved at their recorded
revisions. Current qualification must bind the actual current source, features,
artifacts and configuration. Public/mainnet admission remains disabled.

Supported initialization, refusal and preserved recovery duties are described in
[Current formats](CURRENT-FORMATS.md).
