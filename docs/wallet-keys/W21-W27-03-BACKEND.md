# W21–W27.03 native backend

## S00 account capabilities

The trusted Linux caller opens a protected original Derived allocation through
`ProtectedSetup`, authenticates its `AccountRoute` and independently selects an
installed `NetworkConfiguration`. Release and visibility fields in that setup
govern local selection. The full network, configuration, profile and genesis
tuple is checked at publication. An installed tuple supplies no independent
chain evidence.

Attach the current `NativeWallet` session to `NativeNetwork`, take its
`ViewToken` and call `publish_account_capabilities(&wallet, &token, &account, present)`.
Use the callback to hand off the display fields. The native owner checks the
source wallet and account, selected tuple, session and custody CURRENT. For a
saved selector it holds the authenticated revision lease through publication.
An old token stays invalid after returning to the same selection. Provide a
fresh native view after an external selection change, reauthenticate after
CURRENT changes and conceal private display copies on Lock or context change.
The presentation callback must avoid native reentry. Simple, Advanced and Expert
can choose what to display from the same bound view.

| Fact | Meaning and scope |
| --- | --- |
| Selection | Current protected saved selection, or a fixed read-only selection while no saved selector exists. The view exposes the installed label and kind. Account identity, full tuple, publication token and session remain native. |
| Derived allocation | Last verified against the original protected Catalog allocation receipt, with the receipt’s allocation revision and local verification time. Publication checks the same custody CURRENT. The cut describes local allocation and has no chain height. |
| Draft read | Current saved local draft scope, even if the account has no draft. Fixed selectors and a different retained backend for the same source report distinct unavailable reasons. Draft contents use the separate protected reader. |
| Balances, assets and Send originals | A methods-only session lacks that read owner. A matching selected owner requires its own observation. The capability view publishes no balance amounts and makes no completeness, current tip, protection or original outcome claim. |
| Receiving | Partial. The account allocation is verified. Original policy, protection and services require the separate receiving reader. `acquire_receiving_read_only` requires current credentials and the actual enrolled original. |
| Send review and effect | A methods-only session lacks the selected owner. The operational path requires its own current plan and exact review, then fresh exact approval and native admission. The view grants no command or signing access. |
| Imported accounts and activation | Imported spending, viewing-only, recovery-only, recovered and shared-writer roles use separate owners and are outside this original Derived adapter. Public activation is disabled in S00. |

The read samples local authenticated state. It leaves retained originals, fees,
locks and protection obligations with their existing owners. It performs no
operational Sync, repair, provider query, proof, signing, enrollment, dispatch
or service launch. Hosts use those separate owning paths deliberately and
preserve any unresolved originals through Lock and selection changes.

The ordinary external [native host example](../../crates/cec-wallet/examples/native_backend_handoff.rs)
executes `--s00 <fresh-fixture-dir>` with protected custody and a saved selector.
The example uses the normal Linux
`wallet-accounts-candidate,pndr-local-network-candidate` closure. A standalone
manifest isolates the normal dependency graph from workspace dev dependencies.

## Native owners for later slices

| Slice | Current owner and boundary |
| --- | --- |
| S01 Activity | `native_activity`, `native_incoming_activity` and optional history own bounded original observations. Logical grouping, search and annotation joins are future work. Recipient views keep unproved Paid and sender facts unknown. |
| S02 Receipts and export | `native_secret_output` and the [disclosure contract](../disclosure/CONTRACT.md) own scoped consent and proof strength. Selected native Transfer and canonical Swap payout disclosure have different support. Deliberate exact local history export remains separate. |
| S03 Service routes and privacy | `private_network` and `native_privacy_display` own purpose-bound routes and local masking. Tor-required profiles fail closed. Integrated service selection and local privacy composition require their own evidence. |
| S04 Protection | `pndr_send_protection`, `pndr_archive_verifier` and `native_session_repair` own current evidence and narrowly scoped repair. Awaiting protection and unchecked services remain distinct. W22.04 fee and funding policy is deferred. |
| S05 Staking reads | `RuntimeClient::staking_status`, `dpos_owner` and the live registry own bounded position and pool evidence. Full holdings, reward and slashing presentation require their own checked coverage. |
| S06 Manual staking actions | `dpos_owner` and `pndr_owner_backend` own selected local actions. A8 membership and B04 recovery/action evidence are independently scoped. Unstake all needs an exact eligible cut and separate native approval per original. |
| S07 External swap custody | `swap_owner`, `swap_recovery` and `swap_recovery_activation` own existing recovery and reservation seams. Dedicated BTC and ETH/Base custody still needs its own protection, refund, backup and device-loss contract. |
| S08 Quotes | `swap_presentation` and [S09 offers](../swaps/s09-offers.md) own selected local signed terms. Fixed-cost review and deliberate discovery need qualified routes and sources. |
| S09 Swap actions | `swap_owner` and [S18 integration](../swaps/s18-integration.md) own the selected local BTC/CEC lifecycle. The amended cooperative window passed and the original window fit failed. A passive host observation must avoid effectful reconciliation. |
| S10 Node | `cec-node` runtime and [B07](../dpos-b07-operator-service.md) own selected local service lifecycle. Deliberate installation and operation require their own owner checks. Resource and closed-wallet policy remain open. |
| S11 Signer | `tools/engine-guard` owns independent keys and durable signing history. Recovery needs original private signer custody and its qualified guard. |
| S12 Operator | The live registry and `cec-node` health own selected local evidence. Registration, edits and critical actions require their own authority and exact approval. S00 starts no operator role. |
| S13 Repeat | `native_activity`, protected drafts and `native_send_planning` supply prerequisites. Manual Repeat still needs an eligible completed outgoing original and a fresh unapproved draft. Recurring schedules were removed in W26.01. |
| S14 App grants | Native session, draft storage and runtime IPC supply internal seams. Authenticated per-app grants, attributed drafts and immediate durable revocation remain future work. Existing IPC supplies no external client grant. |
| S15 Home and Wallets/Assets | `native_network`, `native_catalog`, `native_balances` and `native_assets` own selected scope and exact display data. W27.01–.03 cover navigation, payment-first Home and unified Wallets/Assets. W27.04 is unanswered. |
| S16 Integrated host | The ordinary native host and W16–W20 financial example are the integration entry points. S16 owns later cross-feature and cold lifecycle evidence. |

Historical [W11–W15 S12 evidence](https://github.com/echo28303/cec-support/blob/8ad52a378d7870a123713ed982a0a3bf97ad4f11/reports/CEC-W11-W15/S12/SUMMARY.md)
covers selected protected Derived receiving, unapproved drafts and cold reauthentication.
Historical [W16–W20 S08 evidence](https://github.com/echo28303/cec-support/blob/8ad52a378d7870a123713ed982a0a3bf97ad4f11/reports/CEC-W16-W20/S08/SUMMARY.md)
covers a selected isolated direct Send and independent cold original readback. Use the
[W11–W15](W11-W15-BACKEND.md) and [W16–W20](W16-W20-BACKEND.md) contracts for those
owning calls and scope limits. The
[pinned design decisions](https://github.com/echo28303/cec-wallet-design/blob/4203b4ca1ca4133800f72afa5e62548e147a9026/docs/decisions/W27-NAVIGATION.md)
set the S00 cutoff.
