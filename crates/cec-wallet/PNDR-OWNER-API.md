# PNDR owner API

The default-off `pndr-send-candidate` feature exposes a headless contact-payment
API on the existing authenticated owner-local Unix IPC. The single durable
wallet owner retains payment intent, locks, counters, requests and replay
associations. This document describes implemented interfaces; it does not record
qualification results or network activation.

## Open an enrolled owner

Use [`OwnerRuntimeHandle::start_file` or `start`](src/pndr_owner_runtime.rs) with
`OwnerRuntimeConfig`, schema `cec-pndr-owner-runtime-v1`. Configuration selects an
already enrolled wallet/keyring, expected native network/configuration/profile/
genesis identities, pinned immutable workers, private service enrollment and
catalog kits, signed contact roots, and the existing authenticated private
transport selection. `own_contact_root_hex` identifies receiving/request
authority; `own_change_root_hex` selects the separately enrolled internal change
arrangement. Payment commands do not accept provider configuration or keys.

The internal [`OwnerHandoff`](src/pndr_owner_handoff.rs) composition consumes an
already owned wallet and verified view before a service-pair transition. It
retains the same selected financial state, outbox, proof, frames and locks;
authenticates the original-rooted successor arrangement; and reconciles one
genuine owner FENCE before using the existing predecessor/floor activation
checks. It neither restores another original archive nor changes the original
history source. Its durable incomplete marker blocks ordinary runtime opens.
Exact continuation retains the FENCE/session and reconstructs the unchanged
owned local head/pages. Completion writes a separate checked writer-context
file; the normal configuration producer must pin that exact output before
ordinary reopen. The old context remains immutable and cannot revive the old
writer after the marker advances. Missing replies never authorize new proof,
encryption, input release or a replacement payment.

Current replacement discovery may use an explicitly pinned
`current_discovery_worker` while retaining the original kit's worker pin.
The checked configuration producer first initializes the owner-keyring directory
floor from the original signed roster. Selection authenticates that historical
floor, requires fresh same-issuer directory proofs with unchanged service pins
and limits, and durably advances the locked floor before returning authority.
Missing floor custody refuses ordinary reopen; it is never recreated there.
This auxiliary metadata does not select a financial head or change the writer.

Keep launch configuration, authority/backend files, scoped mailbox kits and
client state in owner-private storage outside Git and ordinary logs. Directories
must be owned by the operator with mode 0700; private files use 0600. `PinnedFile`
contains a canonical path and expected SHA256, not secret bytes. Request signing
authority is loaded privately from its pinned file; never put its material in
command arguments, environment dumps or client requests. Native genesis and
worker pins must apply to the actual selected build.

Choose `OpenMode::Unpublished` or `Published` explicitly. Published state opens
through its retained publication authority and writer checks. An opening failure
does not select another mode, create enrollment or reset state. Private release
uses the checked original transport configuration. `OfflineFixture` is an
explicit bounded laboratory release sink, with independently verified signed
history required for financial observations. `stop`/`join` return actor outcome
and work counters, plus closed `terminal_error`, `terminal_stage` and
`terminal_wallet_error` diagnostics when available. A missing class remains
unknown; these reports are not payment evidence. Retained preparation and
payment-discovery failures also emit closed stage/class diagnostics without
private identifiers or payloads.

S28 protection evidence retains every physical catalog association, including
separate object IDs for identical ciphertext, within the selected capacity and
response-byte limits. The recipient obligation still permits only its exact
recovery-key, note and reference content. Every signed protected-set member
requires authenticated readback; an alias cannot replace a missing member.

`services.archive_codec` defaults to `j3`. The inactive S18 laboratory settings
`j4`, `j5` and retained-completion `j6` require explicit selection and compatible
pinned coordinator/owner workers; they refuse the legacy capacity profile. They preserve the native raw
archive/verifier format and do not change monetary or signed provider quotas.

| Setting | Raw archive ceiling | Sealed-stream ceiling |
| --- | ---: | ---: |
| `j3` | 1,300,000 bytes | 1,500,000 bytes |
| `j4` | 1,304,372 bytes | 1,500,000 bytes |
| `j5` | 1,367,352 bytes | 1,572,864 bytes |
| `j6` | 1,516,887 bytes | 1,638,400 bytes |

The complete-workflow preflight accounts for the selected codec's chunks, sets
and completion margins. Actual verified archives must fit that explicit mode;
a larger archive remains guarded, without codec fallback or automatic widening.

J6 completion additionally requires the coordinator's authenticated retained
prefix of four committed publications and permits at most two further private
publications with the same verified history. Its gate excludes new payment
delivery uploads, escape and history work. A fresh six-publication J6 workflow exceeds the existing
finite service budget and refuses; selecting the codec does not grant that
admission or activate a network profile.

## Confirm once and reconnect

Open [`RuntimeClient`](src/runtime_client.rs) on the owner socket and a private
client-state directory. [`pndr_api::Command` and `Response`](src/pndr_api.rs) define
the callable DTOs.

1. Call `contact_payment(VerifyContact { ... })` for an explicit owner trust event
   confirming the full independent contact root and authenticated history.
   `Contact` reads the current checked receiving arrangement. A label or
   directory answer does not grant trust; a different root needs a new explicit
   trust decision. Monotonic authenticated history floors remain enforced.
2. Call `contact_payment(Quote { ... })`. Show the recipient, amount, CEC fee,
   `total_debit`, memo and expiry for explicit confirmation. A quote binds the
   native context and exact receiving arrangement; its normal validity is at
   most 300 seconds and may expire earlier with the contact or request.
3. Generate one stable ID using `new_contact_command_id`, then call
   `retain_contact_confirmation` with that ID and exact quote before delivery.
   Keep the returned `RetainedCommand` association across client restarts.
4. Call `deliver_or_query_contact_payment`. `Accepted` means retained/queued
   work. Query the original retained command until an actual observation is
   available. Reusing an ID with changed quote/payload refuses.

The client keeps delivery-association DATA; encrypted wallet state remains the
payment authority. Reopen the same client state and load the retained request
with `load`/`load_retained_file`, then use `query_original` or the same
`deliver_or_query_contact_payment` helper. After an attempted delivery, the
helper queries instead of retransmitting. Its attempt marker is written before
IPC dispatch: a local failure may leave an attempted command that never reached
the actor. `Unknown` does not prove non-admission. Preserve that retained command
for explicit reconciliation; the helper supplies no autonomous resend, new ID,
replacement payment or refund.

Native checks may finish after the bounded IPC wait. While the owner is idle,
the next identical Status or outgoing Query can retrieve one completed,
previously undelivered observation. It is marked Cached (or remains Guarded),
retains its observed height, and grants no spending authority. This mechanism
does not cache incoming Available results or spending commands. Publication and
write-time fences can still delay the first response.

Status and read-only Discover allow up to 30 seconds for the actor's reply.
Their client response window is 62 seconds, including one existing queued
service turn. These reads perform fresh authenticated provider checks; the
longer reply allowance does not change framing, queues, financial-command
waits, validation, or the restrictions on reusing a late observation.

An identical Contact read or Quote request can also retrieve one previously
undelivered result while the owner remains idle. Contact matches the exact root;
Quote matches the root, amount, memo and request association and retains its
original quote bytes and expiry. These informational results do not establish
freshness or spending authority; Confirm still checks current policy and the
quote's expiry before admission. VerifyContact and Confirm are not cached or
automatically repeated after an uncertain reply.

A bounded process-local crypto cache may reuse an actually verified public-only
payment for the same verifier, exact bytes, context and genesis. Canonical
profile parsing and current anchor membership still run on every call. This
caches no finality or eligibility verdict: recipient availability still checks
the actual imported note, native position, ownership, current witness, spending,
seals, locks and selected head each time. Supported retained envelope versions
remain exact-byte delivery data; they do not enable old wallet decoding.

After reopening, an explicit identical Confirm can request a guarded continuation
of a fully signed, unapplied operation from its authenticated bootstrap or
exact private SELECT. An inherited SELECT after a verified successor FENCE can
precede first protection; it must match the owned head, private manifest and
public record, with the exact signed/proof-dispatched pending operation still
unapplied. This does not establish initial protection. It reuses the exact original
outbox, frames and locks, refreshes actual protection, and must pass the ordinary
current-head, native escape and write gates before release. Before initial
protection, an authenticated two-output signed operation with incomplete delivery
frames may seal only its missing frames under current policy. This requires the
exact selected private/public binding and refuses any authenticated ESCAPE
decision. It never reproves, reseals an existing frame, repeats bootstrap or
rewrites established initial-protection provenance.
An already applied operation remains observational; reopening alone queues no
monetary work.

The initial quote expiry gates first admission. A later begin or continuation
authenticates the exact selected accepted operation and its unchanged quote;
that initial expiry alone does not cancel accepted work. Current recipient and
sender policies, signed request expiry, context, funding and writer checks still
apply. Proof preparation keeps its configured time cap and the actual policy
and request lifetimes. An unaccepted expired quote or changed accepted payload
refuses; continuation never refreshes the quote or creates another command.

Protected-stage reentry is explicit same-operation re-delivery, not proof that
bytes never escaped. A positive authenticated ESCAPE record remains guarded;
an empty lookup is inconclusive and supplies no release permit. The fresh common
release gate still supplies the required authority.

CEC monetary cost and sponsored service admission are separate. A quote reports
the configured covered service policy; the actual finite storage/funding
preflight still runs before proof/release and can defer admission. A cached quote
or request signature never replaces the native proof, durable signing intent,
two-copy recovery protection or release gate.

## Requests, discovery and activity

Use `retain_payment_request` with one stable creation ID, intended payer contact,
fixed positive amount, memo and expiry; deliver/query that retained command as
above. Creation and private delivery are asynchronous. Requests allow at most
604,800 seconds of lifetime, bounded further by the authenticated receiving
arrangement. Request memos are at most 256 UTF-8 bytes without control characters;
ordinary payment memos allow at most 512 bytes. The requester signature binds
the intended payer, native context, amount, memo, receiving arrangement and
expiry. It authorizes no payment or debit.

Call `discover_contact_payments(32)` to queue or observe discovery. The current
owner adapter accepts only limit 32 for its complete bounded batch; `Activity`
still accepts page limits from 1 through 32. Inspect the actual
`RuntimeResponse.status`: `Accepted` is
background admission. Combined request/payment discovery remains `Accepted`
until an actual completed `Observed` response carries `Response::Discovery`
counts. A newly discovered request can become inspectable before the combined
job finishes; `Quote`/`Confirm` may refuse as busy while that job is in flight.
Consume the discovery completion before quoting. Repeating this nonfinancial
command observes completion without changing the spending command; a missing
reply never authorizes a new payment ID. `InspectRequest` reads a discovered
request; `DismissRequest` retains dismissal. Approval is the explicit `Quote`
with `request_id`, followed by
stable-ID confirmation. Repeated approval retains the same association and does
not create another spend. An expired, foreign or altered request refuses.

Payment discovery authenticates the complete bounded catalogs and two-copy
object equality before selecting the `PNDRND1E` envelope family. Shared recovery
capsules, archive chunks and other opaque objects remain retained outside payment
intake. Recognized ND1 objects still require strict supported framing, HPKE,
package/reference and native checks; malformed or unauthentic frames cannot fall
back to opaque nonpayment data. This selection neither deletes recovery
dependencies nor relaxes their protection obligations.

Read `Activity` in pages of at most 32, passing `next_after` back unchanged.
Cursors distinguish outgoing command activity from incoming owned-note activity;
incoming items have no invented local spending command. Their `root_hex` is the
receiver's own root. `sender_identity: unverified` remains explicit: HPKE opening,
a memo or an associated signed request does not authenticate a payment sender's
contact identity. Activity also reports financial state, delivery, current and
initial protection, freshness and verified height separately.

`Sent` requires verified financial finality and established initial durable
protection; it does not mean the recipient opened the payment. `Available`
requires authenticated recipient ownership and eligibility. Postdispatch
uncertainty remains `CheckingPayment`; later protection degradation does not
undo verified finality. Request `Paid` association requires the actual verified
payment/import relationship. Request approval, mailbox receipts and successful
decryption alone establish neither credit nor spendability.

## Privacy and scope

Owner IPC is a private interface authenticated to the workstation UID. Its
amounts, contacts, activity and exact command/request associations are intended
owner data, not public API fields. That UID and owner-private files are the local
trust boundary; this does not isolate mutually untrusted applications using the
same UID. Late Status/Discover/Contact/Quote observations stay within one actor,
bind their exact read request, are consumed once and are invalidated by other
commands or worker changes. They carry no new confirmation or spending authority.

Discovery works without notifications. An optional notifier can use
[`generic_notification`](src/pndr_api.rs), whose entire payload is
`Wallet activity available`; keep amounts, contacts, memos, request/transaction
IDs, handles and derived identifiers out of notification/default telemetry.

New note/reference creation selects S24 `PaddedV2` envelopes and rejects
downgrade; retained legacy retries preserve their exact original frames. Intake
retention uses the existing strict ND1 parser: Legacy note/reference lengths are
1875/1238 bytes and PaddedV2 uses 2048 bytes for each. When a reference is present,
both frames must use the same policy; malformed, unknown-version and mixed-policy
pairs refuse without advancing delivery progress. Retention preserves exact
ciphertext bytes and existing limits. Padding
does not hide provider access, equality or timing. The accepted
[D09 observer model](../../../cec-support/programs/CEC-PNDR/decisions/D09-S24-METADATA.md)
uses no PIR.

The public PNDR payment format contains context, fees/net balance, anchor,
commitments, nullifiers, randomized verification keys, proofs and signatures.
Public receipts wrap that payment and certificates; checkpoints expose committed
history and finality. Recipient/change openings, memos, contact roots, private
delivery frames, mailbox credentials and recovery kits are not public attachments.
The exact-ID node status/artifact APIs expose these public records, not wallet
ownership or a public recipient/owned-note query. Legacy genesis/payment encrypted
allocations and public swap locks/claim preimages have their own intended
disclosures; the PNDR boundary does not remove them.

Providers see scoped credentials, selected records/handles, ciphertext lengths
and equality, timing, volume and replica/migration associations. Receipt aliases
and batched reads can reveal historical service/namespace associations; batching
does not hide record selection. Signed directory issuer/service pins, generations,
renewal and writer-handoff/FENCE metadata remain visible to the relevant services.
Co-hosted validators/providers can correlate their views. Keep original kits,
bootstrap capabilities, selected arrangements, handoff/readiness records and raw
helper captures private; they are not support/public exports. Closed stage/class
and duration diagnostics still reveal workflow timing.

Tor is optional and Off by default for new enrollment. Off exposes address/timing
to a remote carrier and makes no anonymity claim. Explicit private routing keeps
its authenticated selected route and refuses failures without direct, DNS,
redirect or public-lookup fallback. The current local setup/restore adapters
refuse unsupported Tor selections before dispatch; they do not implement a Tor
enrollment/recovery carrier. The local S30 directory-renewal/helper path uses
signed metadata and authenticated private Unix IPC, not an Internet fallback.

The 2048-byte policy applies to note/reference envelopes, not every archive,
recovery/control object, batch response or carrier. Encryption does not establish
IP hiding, provider-query privacy, global timing resistance, physical provider
independence, secure erasure, malicious-provider completeness, global latest-history
detection or lifetime availability. An authenticated missing-dependency refusal
does not detect every withheld newer suffix. Original-kit custody, required
retained data and public history/service dependencies still matter.

This payment entry point remains headless and consumes enrolled software-backed
authority. Reopening metadata alone does not demonstrate complete cold recovery.
The [streamlined S31 review](../../../cec-support/reports/CEC-PNDR/S31/SUMMARY.md)
records its selected evidence. Before public testnet exposure, review the actual
integrated wallet/API/explorer/native-asset exports and selected carrier
DNS/redirect/egress failures. New external routes, exports, schemas, capabilities
or transport modes trigger that review earlier. S31 does not qualify future
NAM/Tauri integrations, production anonymity or public activation.
