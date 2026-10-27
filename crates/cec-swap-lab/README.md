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

The driver requires `--actor-socket-root /tmp/cec-swap-UNIQUE`, a fresh absolute
owner-only directory short enough for Unix sockets. Both parties use independent
current wallet daemons, selected through their configured `actor_socket`. Initialize the current Joint wallet directly and wait
for a coherent protected scan before creating the party journal or negotiating
the quote. The actor retains the only wallet writer lease; typed prepare/send and
exact released-note provenance queries cross that boundary. Accounting replays
signed node history while the actor owns the wallet.

Portable restore stops the original daemon through typed IPC, exports its
complete Joint archive, imports at a fresh socket, obtains signed history from
the same native network, and repairs the exact protected cache before restarting
and reconciling. Original private state and signing history remain retained.
There is no serialized-wallet import, conversion, or alternate direct adapter.
Public execution remains disabled.

Historical S6 and Direct qualification reports apply only to their recorded
revisions. The current `original_joint_*` qualification selectors retain the
maintained actor composition, independent recovery, exact retry and loan checks;
cleanup does not qualify those expensive scenarios at the new source revision.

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
| `export-bundle`, `import-bundle` | Complete role/native/adapter/engine portable archive with separate recovery keyring; import requires authenticated cache repair, restart and reconciliation |
| `actor-status`, `actor-stop` | Current daemon status and joined owner stop |
| `actor-receive`, `actor-received-spendability` | Current actor receive address and exact-transaction owned-note/witness observation; available before a swap quote |
| `verify-received` | After joining the recipient actor, verifies the original expected amount/address, transaction inclusion and witnesses through the same current protected wallet |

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
mandatory funding guard. The helper retains exact-intent crash hooks around those shared adapter calls.
The current launcher preserves its refusal of unqualified native crash and
offline schedules; those controls do not authorize execution on a retired wallet
path. These hooks do not expose all internal engine/native commit boundaries.

Native qualification must exercise the selected current actor scenario and
its actual fault boundaries. A source/unit result does not establish a fresh
financial integration result. Historical direct-wallet offline, risk and crash
campaigns are retained as records at their original revisions; current entry
points do not reopen them or execute their retired wallet format.

Current NAM integration does not provide the predecessor raw-address ordinary
Prepare/Release funding path. Original-Joint financial qualification cases that
required it refuse with `NAM_S08_CURRENT_FUNDING_REQUIRED` before service or EVM
launch. Their actual escrow authority and recovery guards remain maintained;
current NAM escrow/funding composition is S08 work. Historical qualification
results retain their original source and do not qualify the current NAM path.
