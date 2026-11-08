# Scoped exposure response and ordinary-account replacement

S08 exposes the owner-side `wallet_replacement` module behind
`wallet-accounts-candidate`. It composes the existing derivation, Catalog,
account setup, protected recovery package and ordinary account actor. It does
not discover what an attacker copied, revoke old authority, or evacuate a wallet.

## Declared scope

`SourceAccount` authenticates the selected source identity. `Assessment::declare`
records the trusted assessor, actual configured namespaces and their separate
`AccountContext`, exposed material, protected-parent declaration and unresolved
obligations. Missing context or assessment is explicit; later-account discovery
is unknown. A namespace is not a permanent mainnet/testnet assignment or an alias
for the native network ID.

`SourceAccount::{from_selected_recovery,from_restored,from_imported_snapshot}`
authenticate a captured source without promoting its Catalog. Current source
spending still uses the supported selected restored actor and fresh checks.

| Declaration | Required construction |
| --- | --- |
| Viewing material, with financial parent separately protected | A distinct account with new independently generated future receiving/contact material. Same-owner viewing rotation is unavailable. |
| Financial leaf, with trusted protected parent and writable Catalog | A new, never-reused allocation in the original namespace, using the actual parent custody and live Catalog. |
| Financial root | A genuinely independent root, new wallet/Catalog and storage key. |
| Unknown wider exposure, or no established protected parent | Independent-root replacement; the unknown scope remains visible. |

An S06 recovery aggregate and its opening identity are spending-equivalent,
not viewing material. Contact signers, wrapping identities, provider credentials,
recovery factors and validator signing history have separate obligations.

## Explicit preparation

`prepare_independent` generates root, Catalog storage key and Scope from OS
entropy inside the trusted development preparation boundary. Its custody callback
durably retains the private 160-byte development input; these bytes never enter
ordinary status or IPC. RootRef, wallet labels and different public owners alone
are not independence evidence. Retained preparation metadata binds subsequent
setup to this construction.

`prepare_same_root` requires a trusted protected parent and a live `Catalog`.
It executes the original `Action::Allocate` and authenticates its receipt through
`AllocatedAccount`. Exact retries reuse the allocation request; a changed request
is another action. An imported recovery snapshot cannot allocate, archive, or
become writable through this API.

`PreparedReplacement::{create,query,protect}` use the existing account setup.
Allocated identity alone is not receiving readiness. `ready` requires actual
`ReadyToReceive` setup plus the checked saved recovery package's exact Catalog,
allocation, owner, native context, setup association and factor coverage. The
native adapter uses S06 `CaptureGuard::acquire`, `capture`, `export_saved` and
saved-file readback for Q itself. It does not reuse the shared-Catalog S07 capture
assumption. Saved-factor verification is not a new restoration qualification or
a promise of future provider availability.

Assessment and preparation contain no financial Confirm/Reserve/Supply/Contribute
dispatch. Synthetic genesis allocation and ordinary service provisioning are
separate from replacement payment effects.

## Separate exact financial approval

Authenticate source and destination receiving contacts using `verify_contact`.
The signed policies must join the expected financial owners and operating
context. `PaymentLeg.root_hex` is the contact public root; it is neither the
financial master root nor a Catalog RootRef.

`VerifiedDestination::approve` requires the independently approved complete
ordinary `Quote`: source and destination context, ordered assets and atomic
amounts, exact CEC fee, memo, sender/recipient policies and generations, expiry
and service allowance. Preparation, a preview, an incident declaration and a
fee maximum do not supply that approval.

This headless excerpt uses already authenticated handles and a separately
approved quote. `client` remains the existing account-bound `RuntimeClient`:

```rust,ignore
let approved = destination.approve(
    &assessment, &verified_source, quote, &caller_approved_quote,
)?;
let payment = approved.retain(&client, original_command_id)?;
let response = payment.deliver_or_query(&client)?;
// After a missing reply and normal account reopen:
let retained = approved.load(&reopened_client, payment.original().local_request_id())?;
let original = retained.query_original(&reopened_client)?;
// Only an identified accepted original may use the existing explicit Continue.
// The actor independently reacquires current authority before advancing it.
```

The client retains the exact original Confirm before dispatch. The replacement
association is nonauthoritative metadata; encrypted actor state still owns
reservations, candidate, proof, publication and uncertainty. Changed assessment,
account, context, destination or terms refuses substitution while preserving the
original operation for independent querying. A cached exact original activity
can identify an established protected `OutcomeUncertain` operation; cached DATA
is not current financial authority. Unknown, missing, refused or guarded replies
do not authorize continuation or release inputs.

`authenticate_original` joins the retained command to the source wallet's actual
encrypted workflow and outbox. `verify_received_scope` consumes that opaque
identity and checks the exact candidate, native proof, recipient outputs and
ordinary eligibility. `Progress::{mark_ready,project_operation,bind_original,
record_verified_receipt}` keep the selected assessment, command and receipt cut
joined. No writable completion flag substitutes for those checks.

Current ordinary input eligibility remains authoritative. Unknown operations
block their own inputs; independently eligible unreserved inputs can support a
separately approved transfer. Staking positions, escrow commitments and operator
keys do not become ordinary notes. There is no sweep or cross-account fee subsidy.

## Progress and limits

Financial, delivery, protection and freshness dimensions remain separate.
Preparation readiness, saved-factor coverage and exact selected receipt scope
are additional display information. Report authenticated amounts only at their
observation cut; unavailable coverage is unknown rather than zero. Keep remaining
funds, unselected assets, pending operations, old receiving instructions, grants,
service/recovery factors and typed staking/swaps/operator obligations visible.
One verified payment cannot mark the wallet or root safe, empty or fully migrated.

Copied viewing seeds retain key-wide decryption authority. ND1 frame context
checks do not make copied keys independently revocable per context. Replacing an
export, changing its age recipient, deleting a local copy or stopping an observer
does not revoke other copies. Fixed CEC-VIEW grants retain their original cut,
mode and challenge semantics. Remote viewer revocation, same-owner viewing
rotation and general local unlock changes are unavailable here. PNDR FENCE is
recovery/publication machinery, not financial-key revocation.

Old destinations remain usable; an attacker can race a transfer or receive later
funding there. S08 never automatically archives/deletes the source, changes
validator keys, erases private signing history, or starts consensus signing.
Consumer custody/unlock policy remains W04/W05 work.

## Finite development case

`scripts/wallet-w03-s08.py` selects only `.local/w03-s08/r1`. P and Q have separate
roots and Catalogs, each with derivation account index zero; Q's physical role is
still one. The initial generation invokes production Q preparation before
`owners.json`, then completes its setup against the actual generated context.

The sole approved ordinary payment is P to Q, ordered 37 CEC then 37 NAM `[01;32]`,
CEC fee 1. Q begins with 30 ordinary CEC. Expected final ordinary holdings are
P 962 CEC/663 NAM01/900 NAM02 and Q 67 CEC/37 NAM01. Genesis bond obligations
remain. These are required assertions, not evidence that execution passed.

The controller starts its single 7,200-second parent before fresh entropy and
initialization, reserves 600 seconds for cleanup, and clips shorter operation
limits to it. DposS06Local uses four validators/minimum active three, five-block
epochs, 12-second cadence, height ceiling 4,096 and prospective clocks
3,000/3,600/4,200 seconds. Provider funding stays 604,800 seconds with the 86,400
second monetary margin. The selected provider/coordinator use the current
64-object/64 MiB aggregate implementation and its 67,132,496-byte frame bound.
No restore/FENCE, device-loss exercise, second spend or fresh r2 is included.

The support `reports/CEC-W03/S08/SUMMARY.md` records actual tests, native outcome,
receipt/accounting scope, remaining obligations, cleanup and publication pins.
S03–S07 private evidence remains retained. S09 integration/GUI handoff is separate.

Simplification: reuse one Catalog allocation, the existing setup/recovery
checkers, retained-command client and sole actor. No migration engine, new
financial store, background scheduler or authority-revocation abstraction is added.
