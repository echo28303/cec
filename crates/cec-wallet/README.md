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
cec-wallet runtime-start --config FILE --socket OWNER_PRIVATE_SOCKET
cec-wallet runtime-start --config FILE --socket OWNER_PRIVATE_SOCKET --migrate-legacy true
cec-wallet runtime-command --socket OWNER_PRIVATE_SOCKET --state CLIENT_DIR --request PRIVATE_JSON --out NEW_PRIVATE_JSON
cec-wallet runtime-command --socket OWNER_PRIVATE_SOCKET --state CLIENT_DIR --query-retained RETAINED_REQUEST --out NEW_PRIVATE_JSON
cec-wallet runtime-export --config FILE --output NEW_PRIVATE_ARCHIVE
cec-wallet runtime-restore --config FILE --archive EXACT_PRIVATE_ARCHIVE
cec-wallet runtime-repair --config FILE --output NEW_PUBLIC_CACHE
```

Starting a legacy wallet requires explicit migration against its original
encrypted journal and current keyring. An offline migration may add
`--offline-height N` to verify the retained signed cache. Existing indexed wallets
retain their selected history and refuse a cold migration height override.
Migration preserves guards, output counters, locks and exact historical bytes;
an activated wallet has one writable format.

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

Detailed schemas, scheduling controls and exact backup/repair recipes are in the
[LLWR operator guide](../../../cec-support/reports/CEC-LLWR-v1.0-20261005/OPERATOR.md).
The guide and [validation report](../../../cec-support/reports/CEC-LLWR-v1.0-20261005/VALIDATION.md)
state which commands and scenarios have actually been qualified. The v1 command
reference below remains available for authenticated legacy wallets; migration
switches private operations to the indexed runtime.

Create a wallet before genesis allocation:

```text
cec-wallet create --wallet-dir NEW_DIR --keyring-dir NEW_KEYRING --network-id HEX --profile-id HEX
```

The directories must have existing parents, must not exist already, and must not
overlap. Output contains a fresh CEC address, never a seed. The lab can fund that
public address during genesis creation.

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

```text
cec-wallet address --config FILE
cec-wallet scan --config FILE
cec-wallet status --config FILE
cec-wallet send --config FILE --request PRIVATE_JSON
cec-wallet receive --config FILE --request PRIVATE_JSON --tx-id HEX
cec-wallet retry --config FILE --tx-id HEX
cec-wallet recover --config FILE --tx-id HEX
cec-wallet resolve --config FILE
cec-wallet export --config FILE --kind journal --output NEW_AGE_FILE
cec-wallet export --config FILE --kind seed --output NEW_AGE_FILE
cec-wallet restore --kind journal --wallet-dir NEW_DIR --keyring-dir EXISTING_KEYRING --archive AGE_FILE
cec-wallet restore --kind seed --wallet-dir NEW_DIR --keyring-dir NEW_KEYRING --source-keyring BACKUP_KEYRING --archive AGE_FILE
```

`PRIVATE_JSON` is a 0600 local file containing exactly `{"address":"cec0:...",
"amount":123}` with an integer positive atomic amount. It is not sent to the
node. Unknown/duplicate fields and floating amounts are rejected. No command
accepts a raw seed or viewing key. Encrypted backup output paths must be new.
The request file is plaintext local input; retain it only in the ignored private
run area and exclude it from public logs and exports.
Only the explicit local `status` command displays private balances; do not put
its output into normal node logs or public benchmark exports.

`send` persists the complete authorized payment and input locks before its HTTP
request. A failed or uncertain submission retains those locks and returns the
public transaction ID. `retry` resends those same bytes. Admission responses and
server status strings do not establish finality. `receive` verifies the complete
receipt and expected receiver/amount; an uncheckpointed receipt is reported as
`FINAL_NOT_YET_SPENDABLE`.

`scan` and `status` download every signed block and commit from height one. The
pinned native helper verifies signatures, continuity and data hashes; the common
ledger independently verifies and replays every CEC entry. Only then are notes
trial-decrypted, commitments checked and witnesses rebuilt. No viewing key,
owned-note filter, or remote root is accepted by this path. For retained public
history, `scan` and `status` support `--offline-height N`; they still perform full
native verification and replay. Height zero means the explicitly pinned genesis,
never a substitute for later observed history.

Native heights use the signed int64 range. History streams checkpoint pages with
finite frame sizes, cancellation and a 1,800-second job deadline; it has no 4,096
height or 1 GiB cumulative lifetime ceiling. Individual block/commit and HTTP
envelopes remain bounded. A limit or deadline failure does not free locks.
Public cache files are serialized with a file lock and atomically replaced;
they are authenticated again on every scan.

Seed recovery conservatively guards all recovered unspent notes, including those
found later. It cannot reconstruct unknown partial reservations and has no
unlock command. Complete journal restore requires the retained keyring's current
ciphertext hash; stale backups fail closed. Keep the current journal and its
separate keyring together in a controlled backup policy. A backup becomes stale
after any wallet state change, including issuing another address.

## Rust recovery contract

`Wallet::operation_state(&tx)` returns the shared
`cec_core::recovery::OperationStatus`: `Pending`, `Resolving`,
`FinalNotYetSpendable`, `Checkpointed`, `Conflicted`, `Recovered`, `Guarded` or
`Unknown`. Reopening a journal requires an independently verified scan before
its operation status becomes authoritative again. The status contains no values,
keys, real-input subsets or private recovery association.
`Wallet::resolution_batch(limit)` selects at most 16 eligible unresolved original operations
and persists its rotating cursor before returning their IDs. Repeated calls
eventually visit later roots even while earlier roots remain unresolved. The
cursor supplies no recovery or spending authority.

On an opted-in `cec-network-descriptor-v1` network,
`Wallet::prepare_recovery(&crypto, &original_tx)` prepares a genuine self-transfer
of every still-unspent real input from the original pending or conflicted
operation to the wallet's internal receiver, paying the network's fixed fee.
`Wallet::recovery_eligible(&tx)` selects roots needing a resolution pass; it
supplies no receipt, release or spending authority. It persists exact recovery bytes and
the local original association before returning `Submission`; repeated calls
reuse those bytes. Choosing recovery prevents further original-byte submission
through `retry`. Recovery preparation never releases an input. Validators must
independently establish the Recover certificate; even its final receipt leaves
successor notes unavailable until signed checkpoint inclusion and a durable scan.

On v1, after a recovery payment checkpoints, its original operation becomes `Recovered`.
After a different transaction checkpoints either public nullifier of a losing
operation, that operation becomes `Conflicted`; consumed notes remain spent,
and every unspent owned survivor stays locked with zero spendable value. A
withheld ordinary Publish quorum can still cover that survivor. A genuine
Recover self-transfer must consume the complete unspent real-input subset;
only its authenticated checkpoint creates a spendable successor. The parent
progresses from `Conflicted` to `Resolving` when its child is persisted, then
`Recovered` only when that child checkpoints and every parent real input is
committed-spent. A malformed subset that omits an unspent survivor remains
`Guarded`, retains all parent locks and pins the authenticated history.
Historical transaction bytes remain in the journal.
Legacy networks retain the losing operation's input guard. Terminal and
superseded operations refuse `retry`, while unresolved recovery retries retain
their exact transaction identity. If the selected recovery child is itself
invalidated, the parent remains explicitly `Guarded`; this version retains the
first child and refuses both its terminal retry and replacement candidates.

On a fresh opted-in `cec-network-descriptor-v2` network, preparation retains
every historical child and retries the one active candidate exactly. A replacement
requires a conflicting spend from independently verified committed history that
invalidates the complete prior native candidate. The journal retains that spend,
its observed checkpoint binding, all old proof bytes, and the private lineage.
Only the original owned real inputs that remain unspent enter the new proof;
its native dummy padding may differ. Counters, new proof bytes and association
are saved together before submission. Historical v1 journals keep their original
single-child rule; changing a descriptor does not migrate a bound wallet.

V2 recovery has no fast Recover receipt. The node commits a Seal and then obtains
complete reports for a checkpoint Resolve. `Wallet::recovery_work_ids(root, limit)`
returns at most 16 unresolved committed Seal IDs touching the original payment's
public nullifiers, including another driver's Seal and an invalidated old child
whose work can still complete a protected ordinary payment. No private real-input
subset is exported for discovery. CLI `recover` and `resolve` explicitly drive that work on repeated bounded
calls; HTTP success supplies no finality. A scan applies selected monetary effects
only from verified checkpoint history. A `Superseded` old Seal does not complete
the wallet episode while an owned real input survives. Raw sealed notes stay
locked; original ordinary bytes cannot be retried after sealing. Terminality
checks the original owned input subset, so an unspent public dummy nullifier
cannot prevent an already consumed episode from closing. Complete consumption
through another ordinary payment may retain the terminal `Conflicted` status;
`Recovered` requires a checkpointed linked child and complete original coverage.

For a cached authentic ordinary final whose original payment has not checkpointed,
`Wallet::retry_final_original(tx)` returns the exact authorized original bytes
after synchronized verification. It creates no refund child or new addresses.
If public committed Seal work touches that candidate, the CLI drives Resolve;
otherwise it resubmits that same ordinary payment. Sealed raw inputs remain
guarded and any remote Busy/refusal leaves the final receipt and locks retained
for the next independently verified scan. Endpoint success never marks the
ordinary original checkpointed.

Recovery values through `u64::MAX` use one internal output. Larger supported
two-note remainders use two distinct owned internal receivers, preserve every
unit and the fixed fee, and atomically save both receiver counters. No supply or
native note-value rule changes.

An authentic ordinary final receipt touching a selected survivor prevents recovery preparation. Missing
responses, timeout, changed anchors, incomplete history and receipt absence
cannot release funds. Seed-only restoration retains its existing guard. A higher
signed replay must include the previously observed state hash at its original
height, including the trusted genesis prefix. Legacy v1 journals retain their
2,048-operation/receipt and 64 MiB format limits; explicit indexed migration
provides the long-lived storage path without deleting that history.
For v1 networks, an authentic receipt contradicting committed signed history
durably latches `Guarded`, retaining the receipt and observed prefix. Reopening
does not clear that guard; new spending and every retry refuse, and older replay
cannot erase the contradictory history.
One bounded dedicated contradiction record remains available when the ordinary
receipt cache reaches its limit. Normal v1 writes reserve its serialization
headroom within the same 64 MiB limit, preserving every historical cache entry.
Encrypted archival exports remain available for a consistent guarded journal.

## Local operator workflow

Use the wallet executable and four profile artifacts frozen for the same local
run. In the examples below, `CEC_WALLET_BIN` is its absolute executable path,
`CEC_ALICE_CONFIG` and `CEC_BOB_CONFIG` are the corresponding private config
files, and `CEC_TX_ID` is the lowercase transaction ID returned by the sender.
Replace the illustrated `/absolute/run/...` paths with existing CEC run paths.
These examples do not create or start validators.

### Establish the trusted run

Take the expected configuration hash, engine-genesis SHA-256 and profile identity
from the locally generated, reviewed run material. Do not learn these trust
roots from `get_network` or replace them with whatever an endpoint advertises.
The wallet checks the native observer executable against its embedded build pin,
checks the exact genesis file hash and static roster, and verifies the genuine
CEC genesis and crypto artifacts. The node's `get_network` response must then
match that independently established identity, including exact mode `cec` or
`bft-control`.

Keep `crypto-profile.json`, `crypto-lock.json`, `verification-key.bin` and
`Cargo.lock` with their matching wallet binary. Even a dependency update that
leaves the consensus profile ID unchanged can change the exact build-lock bytes
required at startup. A profile failure is a reason to select the correct frozen
build and files, not to edit a trusted hash to match a server.

Wallet/keyring/config/request/backup locations belong in the ignored private
run area. Use 0700 directories and 0600 files. Parents must already exist before
creating a wallet, keyring, history cache or backup file. Wallet and keyring
directories must be new for `create`, and neither may contain the other.
`history_cache` must be separate from both. Only one process may open a given
keyring at a time; do not delete its lock file to force a second writer.

`create` is appropriate before allocating genesis notes. It generates a fresh
wallet and one receiver; it does not create spendable funds. A later `address`
call generates another fresh receiver and durably advances the counter. It is
not a command to recover a previously displayed address. Preserve a selected
receiver in the local payment request before asking the sender to use it.

### Scan, receive and spend

```sh
"$CEC_WALLET_BIN" scan --config "$CEC_ALICE_CONFIG"
"$CEC_WALLET_BIN" address --config "$CEC_BOB_CONFIG"
"$CEC_WALLET_BIN" send --config "$CEC_ALICE_CONFIG" --request /absolute/run/private-requests/to-bob.json
"$CEC_WALLET_BIN" receive --config "$CEC_BOB_CONFIG" --request /absolute/run/private-requests/to-bob.json --tx-id "$CEC_TX_ID"
"$CEC_WALLET_BIN" scan --config "$CEC_BOB_CONFIG"
"$CEC_WALLET_BIN" status --config "$CEC_BOB_CONFIG"
```

Create the private request file with the intended receiver and positive integer
atomic amount before running `send` or `receive`. The sender and receiver use
the same expected request content. The fixed fee comes from the trusted network
descriptor; the CLI has no fee override. `send` scans first, selects at most two
eligible notes, constructs the native proof and change, and saves exact payment
bytes and input locks before contacting `submit_payment`.

Inspect both process exit status and JSON output. A successful submission prints
`state: "PENDING_UNKNOWN"`, `admission_reported: true` and the public transaction
ID. This means the matching node admission response arrived, not that the
payment is final. After a submission error, the output retains the transaction
ID and `retry_exact_bytes: true`, with a nonzero exit status. A command that
fails earlier during configuration, scanning or construction can return only a
fixed error code on stderr; it may have no new transaction ID.

In `cec` mode, `receive` fetches the full receipt and verifies the payment,
authorization, both certificates, commitment, ownership and expected amount. It
reports `FINAL_NOT_YET_SPENDABLE` until independent checkpoint replay includes
that payment. In `bft-control` mode it instead requires the payment already in
the independently verified checkpoint history and checks the owned output and
expected amount there; no CEC receipt is involved. A `CHECKPOINTED` receive
result establishes inclusion, while current note availability remains a local
wallet state. The output's `checkpoint_height_verified` is the scanned history
tip, not the payment's individual inclusion height.

Re-spend only after `status` shows sufficient `SPENDABLE` notes. Each further
payment uses another private request and the same `send` command. More than two
inputs requires supported payments separated by checkpoint scans; there is no
generalized multi-input command or timeout-based release of old note locks.

`status` performs a scan and displays private values. It does not call the node's
`get_payment_status` operation and does not treat a remote status string as
authority. Its `balances_atomic` values are exact decimal strings:

| Local category | Meaning |
|---|---|
| `SPENDABLE` | Owned unspent notes with locally reconstructed eligible witnesses and no pending lock. |
| `FINAL_NOT_YET_SPENDABLE` | Verified receipt outputs awaiting independently verified checkpoint eligibility. |
| `PENDING` | Entire input-note values retained by noncheckpointed outgoing operations, including unresolved outcomes. |
| `GUARDED_SEED_RECOVERY` | Recovered unspent notes whose missing operation history prevents safe spending. |

Pending input values and final change outputs can describe different stages of
the same payment; do not sum the categories as an independently spendable total.
`pending_tx_ids` lists retained noncheckpointed outgoing operations. It is not a
remote assertion that an operation can be abandoned. Online scans stop at the
tip first advertised for that download; later blocks may require another scan.

### Retry and retained history

```sh
"$CEC_WALLET_BIN" retry --config "$CEC_ALICE_CONFIG" --tx-id "$CEC_TX_ID"
"$CEC_WALLET_BIN" scan --config "$CEC_BOB_CONFIG" --offline-height 105
"$CEC_WALLET_BIN" status --config "$CEC_BOB_CONFIG" --offline-height 105
```

Replace `105` with the actual retained complete history height. Offline scans
require every `block-N.json` and `commit-N.json` from one through that height in
`history_cache`; the files are reverified rather than trusted because they are
local. Height zero verifies only the explicitly trusted genesis. A height older
than this wallet has already observed is rejected; it is not a reset option.
`--offline-height` is accepted only by `scan` and `status`.

`retry` checks the trusted run and endpoint identity, independently synchronizes
the complete signed checkpoint history, and submits saved bytes unchanged only
while their operation remains eligible. It does not rebuild a proof. Terminal
and superseded operations refuse retry. `UNAVAILABLE`, `BUSY`, `NOT_READY`, a receipt `NOT_FOUND`, or a
missing reply never proves that no remote reservation exists. Keep the saved
transaction and locks. If the sender process ended after persistence but before
printing its ID, a subsequent verified `status` exposes retained pending IDs;
do not create a replacement payment to simulate a retry.

Another configured loopback node of the same trusted run can supply artifacts.
Changing only `api_address` does not change the trust roots or authorize a
different network. Bad or withheld public history can be downloaded again; its
rejection does not remove private pending locks.

### Resolve a pending operation

```sh
"$CEC_WALLET_BIN" recover --config "$CEC_ALICE_CONFIG" --tx-id "$CEC_TX_ID"
"$CEC_WALLET_BIN" resolve --config "$CEC_ALICE_CONFIG"
```

The caller explicitly triggers resolution. `recover` targets one retained
original transaction; `resolve` processes at most 16 eligible pending or
conflicted original roots per pass and rotates across further roots on subsequent calls. These commands verify
available history and receipts before preparing a recovery. A new recovery uses
a genuine proof and pays the ordinary fixed fee; further calls retain its exact
candidate bytes. Missing evidence can leave the operation resolving or guarded.
Neither command releases notes because a receipt is absent or time has passed.
Ordinary scans automatically apply newly available authenticated checkpoint
evidence without creating a recovery transaction themselves.

Recovery command output is explicit private operator output. Any displayed
original/recovery transaction association must stay out of public exports,
default node logs and metrics. Transmitted native transactions contain no
wallet-private association, amount, receiver or real-input subset field.

### Encrypted backups and recovery

Export to new files in an existing private backup directory:

```sh
"$CEC_WALLET_BIN" export --config "$CEC_ALICE_CONFIG" --kind seed --output /absolute/run/private-backups/alice-seed.age
"$CEC_WALLET_BIN" export --config "$CEC_ALICE_CONFIG" --kind journal --output /absolute/run/private-backups/alice-current.age
```

The seed archive contains derivation material and network binding. The journal
contains the current seed, counters, exact outgoing bytes, locks, receipts and
observed history. Both use age encryption and require the source keyring's
wrapping identity to decrypt. Export itself does not change the journal head.
Every later state change can stale a journal archive, including issuing an
address, preparing a payment, receiving a receipt or observing a newer height
during `scan` or `status`. Use a new archive filename for each fresh export.

For a complete current journal, retain the existing keyring and restore into a
new wallet directory:

```sh
"$CEC_WALLET_BIN" restore --kind journal --wallet-dir /absolute/run/wallets/alice-restored --keyring-dir /absolute/run/keyrings/alice --archive /absolute/run/private-backups/alice-current.age
```

The archive must match the retained keyring's current ciphertext hash. The
keyring also contains the plaintext age identity and writer lock. Preserve its
current state under the private backup policy; the CLI does not export it.
Do not operate copied keyring directories as independent active wallets.
Rolling back an old journal **and** an old keyring can hide later pending
operations and is outside the rollback protection. Matching an old pair is not
evidence that unknown remote partial reservations disappeared.

After restore, make a private config for the new `wallet_dir`, retain the same
trusted run/profile identities, and run a complete verified scan. Recovered
pending operations remain available to exact-byte `retry`. Do not overwrite or
delete the original wallet/keyring as a recovery shortcut.

If only a seed backup is trustworthy, use a new wallet and new keyring, with the
old wrapping identity supplied only through its source keyring directory:

```sh
"$CEC_WALLET_BIN" restore --kind seed --wallet-dir /absolute/run/wallets/alice-guarded --keyring-dir /absolute/run/keyrings/alice-guarded --source-keyring /absolute/run/keyrings/alice --archive /absolute/run/private-backups/alice-seed.age
```

Make a private config pointing to both new directories and rescan the complete
signed history. This implementation guards all recovered unspent notes,
including notes found later, and provides no unguard command. A seed-only
archive does not recover exact pending payment bytes or the receipt cache.
Complete pending-state recovery requires a trustworthy current journal and
retained current keyring state. A missing or stale marker and
`PERSISTENCE_UNCERTAIN_REOPEN_REQUIRED` must not be repaired by editing hashes,
removing locks, or restoring old state to make notes appear spendable.

### Private output and operational limits

Keep `status` output, plaintext payment requests, backup metadata linking a
wallet to its owner, and all keyring/private wallet contents out of normal node
logs, public API responses, metrics and benchmark exports. Seeds, viewing keys
and witnesses are never command-line arguments. The separate age identity is
plaintext despite its file permissions; protect that directory as a secret.
Public transaction IDs and timings still reveal linkable activity. Full history
download avoids a matching-note query, but it does not provide IP or timing
anonymity.

The wallet allows 90 seconds per HTTP request. The current node has narrower
serving budgets in addition to the wallet caps above: an 8 MiB combined native
block/commit response and a 16 MiB checkpoint page, with at most 16 entries per
page; this wallet requests one. A resource-limit or unavailable-data error keeps
the operation unresolved. Preserve its data and report the exact fixed error
code instead of treating a smaller scan or omitted entry as successful replay.
## Explicit native and privacy-test invocations

New modern V3 declarations default to `--timing-policy completion-observation-v1`;
use `--timing-policy legacy-strict` for a strict comparison. Stored plans keep
their declared policy. Offer, action and drain targets remain measured, while
verified late completion, failures and unresolved outcomes are reported separately.
Execution uses finite original safety boundaries and retains resource,
authentication and cleanup safeguards. This policy does not change the protocol.

New healthy LLWR declarations resolve `cec-support/config/resource-policy.json`
once. Its configured ceilings currently allow up to 30 initializer and M4 preparation
CPU threads; `CEC_RESOURCE_CONFIG` or `--resource-config` selects an explicit policy.
If the default file is absent, the built-in ceiling is eight. The complete policy
snapshot, config path/hash, CPU observations and selections are pinned in the
declaration, and execution never reloads changed config.
The planner intersects process affinity with every visible cgroup-v2 ancestor
CPU quota, rounded down (a positive fractional CPU allows one worker). It selects `budget = min(ceiling, effective CPUs)`,
reserves two CPU slots for other work, and gives both preparers and the shared
proof pool `floor((budget - 2) / 3)` threads. Each native verifier child uses
`GOMAXPROCS=2` independently of the controller environment, so two CPU slots
per preparer account for that helper opportunity. A 32-CPU budget therefore
selects 10 preparers and 10 shared proof threads. Budgets below five or unavailable
non-root quota observations refuse before initialization. The cgroup root has
no `cpu.max`, as specified by the [kernel cgroup-v2 interface](https://docs.kernel.org/admin-guide/cgroup-v2.html).

Use `--m4-preparation-cpu-threads 8` on the maintained
`scripts/cec-llwr-benchmark-candidate.py plan` command for a lower ceiling.
Use `--initializer-proof-threads` for a lower initializer width within its policy
ceiling. The initializer accepts 1..32 with exact pool readback before fresh keys;
legacy absent fields still default to eight. Initialization and runtime are
separate phases, so their aggregate opportunity is the maximum of the two.
The healthy profile enables this policy by default; historical plans without
`m4_preparation_resources` retain four preparers, a four-thread shared pool and
the eight-action subset gate. New plans bind the CPU observation, selected
workers/pool and `max(8, 2 * preparers)` subset before any debit. The subset's
actual held proofs remain part of the original 1,000-action corpus.

The shared policy applies to maintained launchers and new declarations. Direct
Cargo commands and sensitive serial selectors retain their explicit values,
including the conservative native-suite command below.

This is a planning budget, not CPU enforcement or a limit of 32 operating-system
threads. Native verification helpers, submission/control threads and validators
also exist; other simultaneous jobs require a lower declared ceiling. Each
wallet keeps its own sole writer, keys, durable intent and validated proof.
The 250-second M4 offer, 300-second action and 600-second drain windows remain
fixed. Worker counts and pools are constructed once; active episodes cannot
resize. A changed declaration needs a new source/artifact qualification and
authorized episode, and higher concurrency makes no speedup guarantee.

The normal wallet native suite can include its real-proof test while excluding
the separately configured export scan:

```sh
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo test --release --locked -p cec-wallet --lib -- --include-ignored --skip privacy_scan_tests::actual_stopped_synthetic_run_wallet_privacy_scan --test-threads=1
```

The ignored actual-wallet privacy scan requires a strict owner-only plan for a
validated synthetic `.local` run and its exact public export allowlist. Invoke
that test alone, with `CEC_WALLET_PRIVACY_SCAN_PLAN` naming the private plan and
`--exact --ignored --test-threads=1`. It fails closed when the plan is absent.
A general `--include-ignored` command without that plan must not be reported as
successful privacy validation. The scan is compiled only into the test harness;
it provides no production key-export API and never changes wallet history.
