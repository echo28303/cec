# S09 offers and private negotiation

S09-P1 adds signed public discovery, independently approved private negotiation,
and one durable whole fill through the existing wallet owner and runtime IPC.
Its evidence is offline cryptography, encrypted persistence and local Unix IPC.
It does not establish a funded swap, delivery, spendability or complete S09.
The [current swap contract](nam-swap-contract.md) still owns monetary execution.

## Public and private bytes

`cec_swap_core::nam_offer::Advertisement` is an explicit public allowlist:
format `CEC-NAM-SWAP-ADVERTISEMENT-v1`, fresh nonzero `offer_id`, issuer's
negotiation public key, full current `NativeContext`, exact native asset and
external descriptor, issuer contributor role, exact whole native/external atoms,
and expiry in seconds. The zero native asset ID means CEC. External chain,
genesis, script/contract/code and token identities remain descriptors, never a
ticker or activation flag. Quantities are canonical unsigned decimal strings
(native u64, external u128); unknown fields, noncanonical amounts, invalid keys,
signatures and oversized envelopes refuse. A public envelope is at most 8 KiB.
No public rendezvous field is needed for deliberate manual file exchange.

The signed public JSON has exactly `advertisement` and `signature`. It contains
no private destinations, selected peer, fees, hashlock, nonce, private Terms,
wallet state or recovery data. Export constructs that schema directly; there is
no private-object redaction path. A valid ad is an issuer's claim: it proves no
availability, funds, current writer authority or execution-lane qualification.
Import/preview cannot enable a route.

`Proposal` and `Acceptance` are **private targeted exchange objects**. The issuer
supplies locally approved canonical `nam_terms::Terms`; the peer independently
supplies its own exact locally approved Terms. Each owner constructs
`ExpectedTerms` from that local input and its own protected negotiation identity.
Incoming terms cannot appoint the expectation. Existing `SignedOffer::create`,
`countersign`, `SignedTerms` and `ApprovedNativeIntent` remain the private signing
and native approval path. The advertisement issuer may be either contributor;
that direction does not change contributor roles or fee duties.

Signed frames are domain + u32 big-endian JSON length + fixed-order compact
struct JSON. Domains `CEC-NAM-SWAP-ADVERTISEMENT-v1`,
`CEC-NAM-SWAP-CANCELLATION-v1`, `CEC-NAM-SWAP-FILL-BINDING-v1`,
`CEC-NAM-SWAP-FILL-PROPOSAL-v1` and `CEC-NAM-SWAP-FILL-ACCEPTANCE-v1`
end in NUL. The fill binding fixes ad digest, stable request identity, existing
Terms digest, issuer, peer and issuer role. The issuer signs that binding plus
its exact private SignedOffer; the peer signs the complete proposal plus the
exact bilateral SignedTerms. Both use real Ed25519 verification. Private
envelopes are bounded to 64 KiB. Existing Terms/native-intent digests, monetary
proofs and consensus encodings are unchanged.

## Owner custody, reservation and recovery

`Identity` retains one separate random negotiation key under the encrypted
WalletStore, bound to this owner and native context. Its secret never enters IPC
or an export. It is distinct from the spending seed and included in the existing
authenticated recovery archive together with offer/mutation/selection records.
Keys alone, or a seed-only restore lacking signing/selection history, do not
establish permission to negotiate or fund again.

The sole owner commits the exact mutation and selected ad/request/peer/terms
before signing a binding proposal or acceptance, and commits the signed result
before replying. The selection and terms index are reciprocal. A competing
request, counterparty, quantity or terms digest cannot replace the winner.
There is no partial-fill, edit, automatic expiry release or reservation recycling.
Create a new ad identity for a deliberate new order; retain old obligations.

Every approval made from this flow carries required immutable S09 origin in its
v2 approval/trade record, indexed by the actual private Terms identity. Ordinary
`Approve` consults server-owned records and attaches this origin only after
bilateral completion. Omitting the ad wrapper cannot create a manual v1 approval
for those terms. The distinct protected identity and retained v2 approval also
mark required origin when an index is absent. Native funding and both external
new-funding routes consult the association before financial effects. Existing
original funding-command reuse and input locks remain authoritative afterward.
Unrelated manually approved v1 swaps keep their existing semantics; there is no
legacy Terms conversion or broad migration.

Record audits, encrypted reopen and archive projections check reciprocal
associations and required dependencies. Incomplete/stale retained history refuses
new exposure. Monetary recovery audits still authenticate intact original funded
obligations when ancillary discovery history is incomplete; offer status reports
that condition and new exposure refuses. These discovery checks do not gate established
protective Claim/Refund; expiry/cancellation never releases uncertain notes,
signing history, financial commands or funded recovery duties. This guarantee
uses the supported authenticated current-owner/writer model. It cannot enforce
global liquidity exclusivity against a malicious issuer signing unrelated trades
or copied spend keys.

## Commands and exact recovery

Use the existing typed `Swap` command with `op: "offer"`. For example, a private
identity request is:

```json
{"schema":"cec-wallet-runtime-ipc-v1","command":{"command":"swap","operation":{"op":"offer","operation":{"operation":"identity","command_id":"11111111111111111111111111111111"}}}}
```

The runtime command discriminator is shown by the maintained typed IPC codec;
all request/output files are private. Command IDs are nonzero canonical lowercase
32-character hex (16 bytes), request/ad IDs are 64-character hex. Choose a fresh
ID once, retain its exact request, and preserve it through uncertainty.

Both actors first obtain their protected identities. The issuer publishes an ad;
the peer previews its exported file and privately supplies its negotiation public
identity and proposed destinations. Each independently prepares and approves the
exact same full private Terms. The issuer proposes, the selected peer accepts,
and the issuer finalizes the returned acceptance. Each then uses ordinary
`Approve` with the completed `signed_terms_b64`, its independently retained
`ExpectedTerms` bytes, local role and protected identity. Financial execution
continues only through the existing separately authorized commands and route.

| Offer operation | Input beyond command ID | Result / next step |
| --- | --- | --- |
| `identity` | none | Protected `identity_hex`; no raw key |
| `publish` | `advertisement_b64`: unsigned public Advertisement JSON with retained issuer identity | Signed `advertisement_b64`; explicitly export |
| `preview` (read) | `advertisement_b64` | Verified signature, context match, expiry; availability unconfirmed |
| `propose` | `advertisement_b64`, `request_id_hex`, local canonical `terms_b64`, `role` | Selected whole fill and private `proposal_b64` for the named peer |
| `accept` | `proposal_b64`, independently approved local `terms_b64`, `role` | Private `acceptance_b64`, existing canonical `signed_terms_b64` |
| `finalize` | `acceptance_b64`, at original issuer | Retained bilateral result; use existing `Approve` separately |
| `cancel` | `offer_id_hex` | Signed cancellation and retained tombstone; selected fill stays reserved |
| `query` (read) | Original `command_id`, `request_digest_hex` | Original `COMPLETED` result, `PENDING` signing intent, or `NOT_FOUND` |
| `resume` | Original `command_id`, `request_digest_hex` | Exact pending intent only; current privileged authority and deadlines apply |
| `status` (read) | `offer_id_hex` or null for list | Offer/reservation/approval projection and next action |

The digest is SHA-256 of the serialized original typed offer operation; the SDK's
`Command::request_digest_hex()` computes it. `RuntimeClient` retains the exact
original mutation under its stable ID, and its query path computes/checks this
digest. Query never invokes a signer, creates randomness, accepts a fill or funds.
It can read a completed historical result after expiry. `PENDING` means the
original reservation remains uncertain; only deliberate exact `resume` may sign,
and expired/revoked authority cannot be renewed by querying or reissuing bytes.
New mutations and Resume require the existing ordinary one-use authority/writer;
Preview/Status/Query are read-only. Financial `Continue` does not resume offers.

Every initial mutation returns a wrapper with `command_id`,
`request_digest_hex`, `state`, and `result`. Keep the original request and private
response. A missing reply is UNKNOWN: reconcile that request, never allocate a
replacement fill. The existing generic CLI is the everyday path:

```sh
cec-wallet runtime-command --socket "$socket" --state "$private_state" --request "$private_request" --out "$new_private_result"
cec-wallet runtime-command --socket "$socket" --state "$private_state" --query-retained "$retained_request" --out "$new_private_query_result"
cec-wallet swap-public-export --input "$new_private_result" --out "$new_public_ad"
```

`swap-public-export` verifies and emits only `SignedAdvertisement`, exclusively
creates its destination, and refuses overwrite. Other negotiation results remain
private; transfer only the selected private proposal/acceptance to its named peer.
Cancellation is signed discovery data; stale relayed ad bytes cannot override the
owner's retained cancellation or reservation, including a pending cancellation.

Statuses distinguish offered, expired/cancelled, reserved, agreed and approved.
Principal/fee amounts are exact strings; budgets are **not funded fee inputs**.
Negotiation status does not claim funding, finality, delivery or spendability;
those require the existing verified financial observations. Keep authenticated
owner history and the complete recovery package, including retained negotiation
and financial records, rather than exporting private recovery material.

## Fees and remaining S09

Whole native principal and CEC fee inputs are independent. A zero-CEC claimant
must acquire usable CEC before the claim. The candidate bootstrap is a separately
approved ordinary CEC transfer **before** the claim, paying its own CEC fee. This
is a disclosed non-atomic cost/exposure; it is not invisible fixture prefunding.
Conditional fee contribution is Transfer-only. Incoming escrow principal or a
new output cannot pay its own same-checkpoint fee; zero-fee validity promises no
inclusion or deadline. Direct external-to-NAM needs CEC for both claim and onward
token payment, or must explicitly require acquiring CEC first. P1 adds no swap
sponsorship, principal deduction, token fee payment, faucet or consensus change.

| Whole S09 requirement | Current scope |
| --- | --- |
| Independent users discover/accept and complete a whole-order swap | P1 implements discovery/negotiation/reservation and pre-effect gates; genuine financial journey NOT_RUN |
| Starting-zero CEC acquisition and onward payment | NOT_RUN; requires separately approved bootstrap with honest cost/accounting |
| Direct external-to-NAM fee funding | Explicit CEC prerequisite documented; genuine funding demonstration NOT_RUN |
| Practical wallet presentation and recovery needs | Typed API/CLI distinction implemented; user-facing closure remains later work |

The next candidate is S09-P2: one newly authorized genuine local user-to-user
route and fee bootstrap, preserving S08's closed history. A new compatible chain
would authenticate 12-second blocks and five-block epochs with fresh identities
and actual executable provenance. P1 starts no chain, Core, EVM, provider or proof
campaign, deploys no marketplace/relay/Tauri app, and authorizes no public
activation, main integration, real funds, S09-P2 or S10. Whole S09 remains open.
