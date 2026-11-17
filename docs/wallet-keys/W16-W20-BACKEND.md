# W16–W20 native Send foundation

## S01: protected unapproved working drafts

The Linux normal native API is `native_network::NativeNetwork`, using
`wallet-accounts-candidate,pndr-local-network-candidate`. It extends the existing
[network/draft owner](W06-W10-BACKEND.md#w06w10-s11-local-network-routing) and
[deliberate authenticated intake](W11-W15-BACKEND.md#s10-compact-sharing-and-deliberate-intake).
The ordinary executable caller is
[`examples/send_drafts.rs`](../../crates/cec-wallet/examples/send_drafts.rs).
This milestone delivers local DATA, without a Tauri interface or financial Send.

Authority is the read-only wallet-design revision
`4a673c87f0e84fb5ffa4fa323fb8faefa9110cbf`, L-W16.04 A, L-W16.06 A,
L-W19.05 A and L-W20.04 A. Original recipient-entry UX O-W16.02 remains
SOURCE_NEEDED; live W16.02 concerns later Send Max and supplies no missing vote.

### Native caller

1. Open the installation's existing authenticated `ProtectedSetup` and
   `NativeNetwork`, then attach a fresh `NativeWallet` method session. Select
   independently configured full network/configuration/profile/genesis descriptors.
   Authenticate source accounts with `AccountRoute::authenticate`. A source may
   have separately authenticated custody, as in the existing network caller;
   the selected `NetworkStore` owns installation-local persistence. Imported
   account routes remain unsupported by that existing allocator contract.
2. Capture a fresh `ViewToken`; call `working_draft(token, account)`. `None` is
   genuine absence. A present view carries exact `id`, `revision`, `parent` and
   fields. Navigation, account changes and cold reopen discover that same current
   draft; they do not create an empty replacement. Reads check account CURRENT,
   method session, selected context and external store revision.
3. When the native caller deliberately submits edited fields, call
   `edit_draft(token, account, id, parent, revision, fields)`. For creation use a
   nonzero ID, `parent=None` and fresh nonzero revision/operation ID. For updates
   retain the exact draft ID and set `parent=Some(current_revision)`, with a fresh
   revision. This is the autosave boundary; there is no background input watcher.
   A second active draft for the same source account and full context refuses,
   including alternate backend descriptors for the same original allocation.
4. `DraftFields` preserves ordered exact `DraftRow` input bytes and `PaymentLeg`
   full recipient/asset identities and integer amounts. `memo` is the optional
   payment-wide **recipient-visible message**. `private_note` is the independent
   **private installation-local annotation**. `request_id` and existing `fee`
   DATA remain unapproved; S01 supplies no fee advice or authorized quote.
   Incomplete direct editor fields can be saved; future financial use must pass
   the existing fresh input, policy, funding, authority and exact-review gates.
5. Before reading complete/supplied-resolved signed request bytes, explicitly
   `begin_share_intake`; verify with independently selected `ShareExpectations`
   through `verify_complete` or `resolve_supplied`. There is no network resolver.
   `begin_share_intake_with_trust` is required for actual protected restricted
   payer binding. A source name/link supplies no identity trust or signing grant.
6. `save_share_draft(..., ShareDraftChoice::Create { revision })` creates only an
   unapproved draft, or returns `Duplicate`/`Existing` with the current ID/revision.
   A local annotation does not turn the same incoming terms into a new request;
   duplicate opening leaves that annotation untouched. Resume through
   `working_draft`, or explicitly choose `Replace { id, parent, revision }` bound
   to the exact current revision. Replacement substitutes all draft fields and
   starts with an empty private annotation; the host must present that choice.
   No merging, recipient acceptance, contact save or silent network switch occurs.
7. `discard_draft(token, account, id, current_revision, operation)` removes only
   that exact eligible local unapproved draft. Use a fresh nonzero operation ID
   and retain it across a missing acknowledgement. A new operation with a stale
   parent refuses. The same original operation acknowledges its retained intent
   without deleting a later draft. After discard a new deliberate draft may be
   created. Draft IDs may recur; exact revision and mutation history distinguish
   successive drafts. There is no Cancel/Refund/Release API for financial originals.
8. After uncertain local persistence, close handles and call `open_saved` with
   fresh credentials and the **same original mutation ID**, then attach a fresh
   session. Exact committed replay acknowledges the original while observing the
   latest selected state. Reusing an operation ID for different fields/action
   refuses and conceals the uncertain selector until reauthentication. Never
   reset, silently choose another saved source or retry as a new mutation.

### Protection, compatibility and non-effects

The existing encrypted authenticated `NetworkStore` remains the only draft
store. Exact aggregate CAS, retained intent history, exclusive lease and candidate
reconciliation remain authoritative. New writes and replay durability use the
same native lifecycle lock as publication; Lock prevents late edit/intake/discard.
A→B→A invalidates old tokens; another writer's changed selected history is not a
fresh parent. Returned private fields are host-owned and must be concealed on Lock.

An empty `private_note` is omitted from canonical serialization and defaults on
old input. Existing valid v1 saved bytes and empty-note edit intent hashes remain
unchanged. Authenticated historical bodies containing multiple drafts for one
source/context now refuse without deleting or selecting one of them. There is no
lossy migration or reset. Existing finite limits, including the store's 256 retained
operations, are unchanged; limit exhaustion refuses and requires separate owner
work rather than erasing history.

`DraftFields` serialization is private persistence DATA. Do not export or log it.
Its Debug and `DraftView` Debug are redacted. The existing explicit Quote projection
includes recipient legs, memo, request ID and fee only; private annotations have
no request, delivery, contact-export or synchronization projection. Drafts remain
outside portable backup and personal synchronization, so local reopen is not a
whole-wallet recovery claim.

Draft mutations address only the network-view record. They do not reserve inputs,
create financial originals, approve quotes, prove/sign payments, charge fees or
submit money. Independently retained approved/attempted/Unknown originals remain
with the [financial owner](../../crates/cec-wallet/PNDR-OWNER-API.md). Resuming an
unapproved draft confers no authority over those originals. CECSHARE envelopes
still cannot be consumed by the existing batch preparation path; a later selected
Send adapter must join exact recipient acceptance and fresh financial checks.

Simplification: share and direct edits now use one draft CAS/commit path. No second
journal, resolver, signer, migration framework or draft manager was introduced.
The [S01 support report](https://github.com/echo28303/cec-support/blob/codex/w16-w20/reports/CEC-W16-W20/S01/SUMMARY.md)
owns actual normal/cold and unit results, binary bindings and failures. S02–S08,
GUI, public activation, live payment/delivery and platform qualification are outside
this milestone; they must not be inferred from draft persistence evidence.
