# Local CEC wallet

Current NAM payments use the enrolled [owner runtime/API](PNDR-OWNER-API.md).
[Setup and original-kit recovery](PNDR-OWNER-SETUP.md) describe the supported
software owner flow. The runtime configuration is `cec-pndr-owner-runtime-v3`;
the encrypted private store is `cec-private-wallet-nam-v4`.

One serialized actor owns durable approvals, exact proof/outbox bytes, input
reservations, private delivery and authenticated history. Complete native replay
and current owned openings establish spendability. Public rows, HPKE decryption,
provider receipts and status responses establish different parts of that join.
An uncertain reply preserves the original approval, candidate, locks and command
association. It never authorizes another payment or releases funding.

The CLI is an owner-local command client; it does not open a second monetary
wallet stack:

```text
cec-wallet runtime-command --socket OWNER_PRIVATE_SOCKET --state CLIENT_DIR --request PRIVATE_JSON --out NEW_PRIVATE_JSON
cec-wallet runtime-command --socket OWNER_PRIVATE_SOCKET --state CLIENT_DIR --query-retained RETAINED_REQUEST --out NEW_PRIVATE_JSON
```

Requests use `cec-wallet-runtime-ipc-v1`. Current commands are `status`, `sync`,
`contact_payment`, `command_status`, `received_spendability`, `pause`,
`resume` and `stop`. For example:

```json
{"schema":"cec-wallet-runtime-ipc-v1","command":{"command":"status"}}
```

Retain each original financial command before dispatch and query that exact
retained association after uncertainty. Changed IDs/payloads, duplicate/unknown
fields and unsupported predecessor commands refuse. Owner-local responses may
contain private owner information; they belong outside routine logs and Git.
Current development DPoS commands retain their separate explicit profile gates.

These forms are source-checked in [`cli.rs`](src/cli.rs); they require an already
running authorized owner. The client retains request associations and writes a
new private output file. `status` reads the actor's cached view, `command_status`
observes the retained command, and `received_spendability` checks owned outputs
against the actor's verified view. `sync` queues discovery/history reconciliation;
contact actions can advance trust floors or create approved financial work;
`pause`/`resume` persist owner policy and `stop` ends the actor. A query does not
prove the remote network is current or authorize resending. Source inspection
is the offline path for documentation work; do not start an owner just to check syntax.

Original-kit recovery retains the saved kit/card, exact protected private
history, original authenticated public-source bytes and required delivery/service
dependencies. Public replay cannot recover missing private approvals or signing
history. Missing or conflicting dependencies keep recovery guarded. Current
replacement/FENCE and writer checks remain required; FENCE does not revoke a
copied consensus spending key.

Keep socket/client directories owner-owned 0700 and requests, responses, archives
and key material 0600. The runtime authenticates peer UID and the protected
writer lease. The age wrapping identity is plaintext in the owner-only keyring;
a copied keyring remains sensitive. Same-host compromise and rollback of both
private locations are outside this encryption protection. Public history replay
does not provide IP or timing anonymity.

The obsolete scalar payment, recovery-child and swap runtimes, address setup,
profile/KAT readers, duplicate runtime/CLI and their prototype helpers are removed.
Predecessor stores are unsupported: replacing binaries does not convert retained
state. Preserve historical private stores, keys, signing histories, failed
records and their original compatible software. See [Current formats](CURRENT-FORMATS.md)
for exact supported formats and cutover limits. Public/default activation remains
disabled.
