# Local independent swap actors

`cec-swap-lab OWNER_ONLY_CONFIG_JSON < OWNER_ONLY_OPERATION_JSON` runs one party
using the genuine durable wallet, shared swap engine and Bitcoin Core or local
EVM adapter. Each invocation reopens the party's original histories. There is no
mock observation, fabricated inclusion, wallet reset or public-network mode.

The maintained orchestrator is `scripts/cec-swap-local.py`. Its prerequisites are
a coherent nine-role maintained lab build and a separate immutable build with
`swap_helper`, `swap_driver` and the selected chain's tool/bytecode roles. See
`cec-support/reports/CEC-ATOMIC-SWAPS-v1.0/S6-HARNESS.md` for qualification commands
and the explicitly unexecuted boundary cases. Artifact publication follows
`../cec-lab/ARTIFACTS.md`.

The orchestrator accepts `--pair btc|base`, `--user-role cec|external`,
`--scenario success|refund|no-external`, and `--validator-count 4|9`. Both plans
use actual 15-second checkpoints; n9 computes q7. Base evidence is synthetic
local bytecode evidence. It does not establish public Base finality or Circle
USDC provenance.

`--native-wallet-path rooted --actor-socket-root /tmp/cec-swap-UNIQUE` selects
independent wallet daemons for both parties. The socket directory must be fresh,
absolute and short enough for Unix sockets. The driver migrates each original
wallet after quote signing, waits for a coherent protected scan, and uses typed
prepare/send and exact released-note provenance queries. Accounting replays
signed node history while the daemon owns the wallet lease. Rooted portable
restore stops the original daemon through typed IPC, exports its complete Joint
archive, imports at a fresh socket, obtains signed history from the same native
network and repairs the exact protected cache before restarting and reconciling.
Rooted offline and crash queues currently refuse. The default path is `legacy`.

For the legacy path, `--portable-restore A|B|both` exports already funded roles
and resumes from fresh imported installations with a separate recovery keyring.
B is restored before disclosure. A is restored after its original external
claim is independently confirmed, then retries that same settled intent and
receipt. Original actor, native wallet and native keyring directories are
renamed to retained private siblings before import; their original paths are
unavailable. Uncertainty cannot bypass the signed first-disclosure cutoff or
authorize new funding. Before that cutoff an assured existing operation may
settle with the private exposure permit; verified public evidence is required
for the separate public-secret recovery path.
`--offline-party B --offline-seconds 30` requires the original counterparty's
helper processes absent and protected state unchanged through public disclosure.
These optional native schedules are available for fresh authorized attempts;
component checks alone do not qualify them.

Operations have `action` and optional `request`, `output`, `intent` (32-byte JSON
array), `transaction`, and `fault`. Input files and actor configuration must be
regular owner-only files. No private scalar appears in argv or stdout.

| Operation | Input / behavior |
|---|---|
| `init` | Creates a fresh party journal and public identity; refuses existing private journal |
| `offer` | A request: peer public path, invitation output path, external/CEC delay seconds |
| `sign` | B independently verifies and signs the invitation; writes signed invitation |
| `import` | A independently verifies the completed agreement |
| `inspect-quote` | Verified public offer/agreement digest, exact decimal financial terms and complete terms JSON; excludes salt |
| `list`, `status` | Saved engine views without opening native wallet or chain adapters; `observe` obtains fresh verified observations |
| `prepare` | A genuine native preparation, unique intent and new lock output file |
| `accept` | Each typed role durably accepts the same agreement and branches |
| `fund-cec`, `fund-external` | Only the matching contributor executes the shared engine |
| `observe`, `resume` | Reopens original state and independently verifies both chains |
| `claim`, `refund` | Resolves the caller's entitled leg through the engine |
| `cancel-unfunded` | Engine cancellation with actual funding/exposure guards |
| `track-funding` | Imports BTC actual canonical serialized funding transaction |
| `accounting` | Independently replayed fees, inputs, branches and reserved slots |
| `external-accounting` | Canonical BTC outpoint/payee/fees or Base token reserves and realized receipt gas |
| `signer-capabilities` | Actual selected party role and permitted native/external actions |
| `audit-final-history` | Exact final signed history, frozen swap record, branch/nullifiers and ordinary respend |
| `respend-check` | Exact received-note/nullifier provenance of genuine ordinary re-spend |
| `export-recovery` | Exports encrypted engine state to a new file |
| `import-recovery` | Imports engine archive into fresh configured engine paths, then resumes |
| `export-bundle`, `import-bundle` | Complete role/native/adapter/engine portable archive with separate recovery keyring; legacy import reconciles, Joint import requires cache repair, restart and reconciliation |
| `actor-status`, `actor-send`, `actor-stop` | Rooted daemon scheduling status, typed durable ordinary send and joined owner stop |

Engine import request is `{"archive":"/absolute/archive","source_keyring":
"/absolute/original-engine-keyring"}`. Configuration may set `engine_directory`
and `engine_keyring` to fresh destinations. Original actor private journal,
native wallet and adapter histories and their keyrings remain required. This
command alone does not prove complete clean-install wallet recovery.

Offer input optionally includes `financial_terms`. Supply all fields: native
`cec_gross`, `cec_min_receive`, `cec_native_fee` as integers; external
`external_gross`, `external_min_receive`, `external_funding_max`,
`external_claim_max`, `external_refund_max` as canonical decimal strings. The
native fee must equal the authentic ledger fee, and the complete agreement must
pass current validation. Existing examples keep their defaults.

For non-default financial terms, each party's `sign` or `import` request points
to a private JSON file with `invitation` and `approval` absolute paths. The
approval file has `expected_agreement_hex` and `expected_financial_terms` with
the fields above. Use `inspect-quote` to review the signed terms and digest;
create the approval only after checking them. Changed amounts, fee budgets or
any other digest-bound field refuse. Passing the invitation path directly is
accepted for the exact maintained fixture defaults. Own retained identity,
native context, payout destinations and A's preimage ownership remain checked.

Fault selectors `before-prepare`, `after-prepare`, `before-submit`,
`after-submit` abruptly exit 98 around the real adapter call, including the
mandatory funding guard. The driver can inject one fault at a chosen effect with
`--fault-action fund-cec|fund-external|claim-external|claim-cec|refund-external|refund-cec`
and `--fault-point`. It retains the expected crash, reopens the same state, and
retries the identical intent. A selector that is never reached fails the case.
These hooks do not expose all internal engine/native commit boundaries.

Compatible faults can be queued with repeatable `--fault-case` or
`--fault-cases 1-16,19,20`; every requested cut must be hit and resumed on the
original state before completion. Expanded Fund-resolution, BTC disclosure
broadcast and full completion cuts preserve the original IDs. Native results
remain pending until every requested physical cut is hit, resumed and followed
by actual settlement, ordinary re-spend and final signed-history accounting.

`--scenario refund --risk-schedule unseen-leak|past-cutoff` selects a separate
legacy schedule for either pair. It exports a Private, funded pre-exposure
archive and retains the original irreversible exposure history. The BTC unseen
case broadcasts the actual claim, then restarts the same Core datadir with
unpersisted mempool and wallet rebroadcast disabled; the funding outpoint and
tip must remain unchanged, and neither party observes the claim before eviction.
The Base unseen case kills the actor after the real signer returns a verified,
durably retained type-2 signed effect, before the engine publishes its outbox.
Only a secret-safe payload digest, type, size and stage are retained as evidence.

The past-cutoff case kills after the durable exposure commit before external
preparation. Both schedules wait for authenticated CEC time to pass the signed
first-disclosure cutoff, require a guarded refusal, import the older archive
into a fresh installation and require RestoreUncertain plus another refusal.
A completed BTC receipt may be returned without another write, so its original
negative probe uses a new intent; the stale archive retries its original missing
operation. An unexpected external preparation or submission boundary triggers
SIGKILL and fails the case before that call. Genuine external/native refunds,
ordinary re-spend and final signed accounting are still required. These risk
cuts have their own evidence and do not alter the original forty-case fault
denominator. Safe local timing can use external/CEC delays 600/1200 seconds;
CEC checkpoints remain 15 seconds throughout. Native qualification is pending.

`--risk-schedule funding-reorg` requires `--scenario success` for BTC and
`--scenario refund` for Base. BTC invalidates the actual funding block, requires
loss of assurance and a guarded claim refusal, then reconsiders that exact
original block/outpoint before the ordinary full exchange. Base snapshots before
funding and reverts only after proved funding. It requires Reorged, no claim
write, original token holdings/reserves restored and the old receipt absent;
the CEC liability then refunds and re-spends at its genuine deadline. The Base
external outcome remains canonically removed funding, with zero restored gas
charge; it is not labelled a completed external refund or completed exchange.
Each fresh named schedule has one initial attempt and at most three diagnosed
corrections under the S0 budget. Neither reorg schedule resets wallet history.
