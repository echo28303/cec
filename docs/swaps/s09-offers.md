# S09 offers and private negotiation

Current closeout: the selected simple interface is **human-readable CLI/IPC**.
Desktop/Tauri delivery remains separate. P3 adds an owner-private read projection;
the original P1/P2 financial and refusal evidence keeps its published scope.

S09-P1 introduced signed public discovery, independently approved private
negotiation, and one durable whole fill through the existing wallet owner and
runtime IPC. P1's retained evidence covers offline cryptography, encrypted
persistence and local Unix IPC only; P1 did not establish funded settlement or
complete S09. The P2 execution status below records the separate live journey.
The [current swap contract](nam-swap-contract.md) still owns monetary execution.

## Public and private bytes

`cec_swap_core::nam_offer::Advertisement` is an explicit public allowlist:
format `CEC-NAM-SWAP-ADVERTISEMENT-v2`, fresh nonzero `offer_id`, issuer's
negotiation public key, full current `NativeContext`, exact native asset and
public external descriptor, issuer contributor role, exact whole native/external
atoms, and ad expiry in seconds. The zero native asset ID means CEC. Bitcoin's
`PublicExternal::Bitcoin` has exactly `family: "bitcoin"`, exact `genesis`, and
`protocol: "p2wsh-sha256-timestamp-cltv-v1"`. This closed supported family is
P2WSH with SHA-256 hashlock and timestamp CLTV; unknown families or versions
refuse. It has no final script hash, peer key, hashlock, per-trade refund deadline,
fee reserve or local path. Ad expiry is distinct from the later private HTLC
refund deadline. EVM keeps its exact chain/genesis, deployed escrow/code/template
and native-coin or ERC-20 token/implementation identities. Descriptors are never
a ticker or activation flag. Quantities are canonical unsigned decimal strings
(native u64, external u128); unknown fields, noncanonical amounts, invalid keys,
signatures and oversized envelopes refuse. A public envelope is at most 8 KiB.
No public rendezvous field is needed for deliberate manual file exchange.

The signed public JSON has exactly `advertisement` and `signature`. It contains
no private destinations, selected peer, fees, hashlock, nonce, private Terms,
wallet state or recovery data. Export constructs that schema directly; there is
no private-object redaction path. A valid ad is an issuer's claim: it proves no
availability, funds, current writer authority or execution-lane qualification.
Import/preview cannot enable a route.

P2 removes the P1 coupling between public Bitcoin discovery and the complete
private witness-script hash. The issuer can publish/export an ad before choosing
a peer identity, refund key or private Terms; a different prospective peer does
not require a new market ad. Once a fill wins, the same durable reservation still
excludes every second peer/request. After selection, both owners independently
approve the complete private Bitcoin policy: exact script, keys/beneficiaries,
hashlock, timestamp expiry, fee/finality limits and locally appointed Core/signer
configuration. The public family tag never replaces `SelectedLocalPolicy::check`.

The new public decoder and owner mutations refuse v1 ads and private script-hash
fields; no old script hash is reinterpreted as a family or converted. Retained
unsupported discovery state must refuse without reset or deletion. P1 reports,
private evidence, private Terms v1, native intents/proofs/consensus bytes and
funded S08/manual protective recovery retain their original scope.

`Proposal` and `Acceptance` are **private targeted exchange objects**. The issuer
supplies locally approved canonical `nam_terms::Terms`; the peer independently
supplies its own exact locally approved Terms. Each owner constructs
`ExpectedTerms` from that local input and its own protected negotiation identity.
Incoming terms cannot appoint the expectation. Existing `SignedOffer::create`,
`countersign`, `SignedTerms` and `ApprovedNativeIntent` remain the private signing
and native approval path. The advertisement issuer may be either contributor;
that direction does not change contributor roles or fee duties.

Signed frames are domain + u32 big-endian JSON length + fixed-order compact
struct JSON. Domains `CEC-NAM-SWAP-ADVERTISEMENT-v2`,
`CEC-NAM-SWAP-CANCELLATION-v1`, `CEC-NAM-SWAP-FILL-BINDING-v1`,
`CEC-NAM-SWAP-FILL-PROPOSAL-v1` and `CEC-NAM-SWAP-FILL-ACCEPTANCE-v1`
end in NUL. Only the public advertisement version/domain changes: cancellation,
fill binding, proposal and acceptance continue to sign the same exact ad-digest
and private agreement linkage, so their v1 domains remain. The fill binding fixes
ad digest, stable request identity, existing Terms digest, issuer, peer and issuer
role. The issuer signs that binding plus its exact private SignedOffer; the peer signs the complete proposal plus the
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

The issuer obtains its protected identity, publishes and exports the public ad.
The peer previews that file, obtains its own protected identity, and privately
supplies its negotiation public identity and proposed destinations. Peer setup
may happen earlier, but no peer/private field is an input to public publication.
Each independently prepares and approves the exact same full private Terms.
The issuer proposes, the selected peer accepts, and the issuer finalizes the
returned acceptance. Each then uses ordinary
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

## Practical review and retained status (P3)

Use the same private request/receipt workflow, with `--format text`:

```sh
cec-wallet runtime-command --socket "$socket" --state "$private_state" --request "$private_review_request" --out "$new_private_result" --format text
```

This prints readable owner-private text to the terminal and exclusively creates
the normal mode-0600 JSON receipt. Request/state/output paths retain the existing
owner-only rules (canonical absolute paths, state/output parent mode 0700,
request mode 0600, no overwrite). Do not send stdout to shared logs or publish
the review. Without `--format text`, the existing JSON behavior is unchanged.

The private request for a selected retained offer is:

```json
{"schema":"cec-wallet-runtime-ipc-v1","command":{"command":"swap","operation":{"op":"offer","operation":{"operation":"status","offer_id_hex":"<exact 64-character lowercase offer ID>"}}}}
```

For a signed public ad, replace the inner operation with
`{"operation":"preview","advertisement_b64":"<canonical base64 of signed public ad JSON>"}`.
Preview verifies its signature, compares the owner-supplied native context and
reports expiry at the owner's observation time. Availability remains
**UNCONFIRMED**. The advertisement cannot select an endpoint, key, trust root,
runtime profile or activation. Text mode rejects every mutation, `resume`,
financial `Continue`, unselected status/list and `--query-retained` before
delivery. Exact-original queries keep their existing deliberate JSON command.
Reading a status never retries that original or releases its locks.

`swap_presentation::Review` is an ordinary-library observation DTO, constructed
by the existing encrypted-store offer dispatch. Selected status joins exact
offer/ad/request/Terms/approval/trade/context/owner identities. The local Terms
and role come from the retained independently supplied request; incoming Terms
cannot appoint local expectations. The projection contains exact full asset
and context IDs, integer-string principals, private destinations where needed,
per-action fee payer/currency/ceiling and distinct signed clocks. Native values
are atoms/test units; no production decimal scale or guessed token precision is
asserted. Control characters are escaped; output is bounded to 32768 bytes.
No complete Terms object, private signatures, hashlock, nonce, keys, preimage,
note opening, witness, PSBT, recovery package, provider credential or raw path is
part of the presentation DTO. `swap-public-export` keeps its public allowlist.

The resident owner enriches a selected status from its held authenticated native
view, checking the joint selection at both edges. One bounded workflow page
(32 original operations, including unrelated entries) is inspected; a full page
is marked incomplete and cannot prove command absence. Original and native
continuation IDs stay distinct. A selected fee is a canonical charge only when
its exact retained candidate is included at that cut. Historical two-copy
protection is separate from current provider health and recipient retrieval.
The existing receiving getter can report witness-verified eligible/unlocked
**ordinary outputs of that transaction at that cut**, including change. A zero
count means spent/locked/absent; it does not identify which. Principal current
spendability remains UNKNOWN. In particular, completed Claim never labels the
already onward-spent P2 payout 40 as available. Guarded, stale or unavailable
receiving observations do not inherit a previous positive result.

These are cached owner-local observations, without automatic Sync, Discovery,
backend launch or external RPC. External status operations can reconcile/write
journals, so this surface deliberately does not invoke them: external outcomes,
paid fees, pending reservations and tips remain UNKNOWN / NOT REFRESHED BY READ.
ETH credit is not withdrawal/delivery. Missing clocks show expiry UNKNOWN;
retained historical obligations remain distinct from current action authority.
Separate observations do not form one simultaneous native/external snapshot.

The implemented notices explicitly require usable CEC for **both Claim and
onward token-payment fees**, or a separately approved CEC bootstrap before
exposure. Token principal cannot pay CEC fees; a valid zero-fee proof promises no
timely inclusion. The selected P2 example is labeled historical H641/H642:
Carol's non-atomic advance 2 plus transfer fee 1 is separate from Fund fee 1 and
may be lost; Bob's received 2 pays Claim fee 1; payout 40 is spent onward to Alice
39 plus fee 1. The exact BTC principal, paid Fund/Claim fees, unused refund
reserve and setup fees are displayed separately, never numerically added to CEC.
Those example balances are not the currently queried wallet's balance.

Recovery help requires the current native recovery factors and authenticated
wallet/offer/signing history **and** the external signer with complete external
journal/checkpoint material. Seed/keys alone do not guarantee funded recovery.
Cancellation cannot erase funded duties or preimage knowledge. Uncertain original
requests keep locks; recovery renews neither clocks nor writer authority. The
selected S08 recovery evidence is reused only at its retained scope; P2/P3 add no
portable recovery or always-current backup qualification.

## Retained P2 fees and financial evidence

The selected P2 route is one private local Core regtest/native journey at
`.local/CEC-SWAPS/S09-P2/r1` in the retained swaps source checkout. Its four
validators are independent from the protected Alice, Bob and Carol spending
owners. Bob starts with no allocation, bond, share, redemption or reward role.
The authenticated native profile has 12,000-ms blocks and five-block epochs.

P2 status: **S09_P2_LOCAL_BTC_OFFER_BOOTSTRAP_PASS**. Attempt 4 completed the
selected local route: all three cold wallet snapshots share H641 and balances
Alice 1039, Bob 1 and Carol 26. The strict original-payout audit verified that the
40 payout alone funded Alice 39 plus fee 1. Signed full replay at H641/H642 and
final native/Bitcoin/wallet joins passed for the four original effects, four
native fees, six consumptions and seven outputs. Cleanup passed with native
services stopped, no owner-stop errors, no overrun and no owned roles remaining;
complete private service archives are retained. Four of the five authorized
additional attempts were used. The fifth is UNUSED; this selected task stops.

The three initial authenticated snapshots at H56 contained ordinary balances
1000/0/70 and zero monetary effects.
Actual resident-owner publication preceded Bob's Identity; Preview, Propose,
Accept, Finalize and both ordinary Approve commands completed. The original
bootstrap continued without a new proof and checkpointed: Bob received 2, Carol
retained 67 as 27 change plus the untouched eligible 40 principal, and the fee
was 1. Native Fund checkpointed and Bob imported its original escrow. Actual Core
Fund/Claim completed, and Bob verified the public secret. Native Claim and the
onward transfer checkpointed. Both terminal owners observed native
resolution and Bitcoin Claimed.

Historical BLOCKED/PARTIAL result: the original observation-only finalizer
reached its enrolled effects cutoff at the original parent deadline minus its
900-second cleanup reserve. Alice's final
snapshot at H440 verified 1039. Bob's managed sync/discovery did not complete
within that bound; Bob and Carol final snapshots, the strict original
onward-input audit and the complete canonical final joins were not reached.
At that stop, Bob 1 and Carol 26 were expected arithmetic without final wallet
verification; services stopped and archives were retained. Preserve that blocked
history. Later authorization supplied separate observation parents; the original
expired parent was never renewed or rewritten.

The owner subsequently authorized an initial tranche of **two additional
observation-only attempts**, then **three more if needed**: five additional
attempts authorized in total. The initial immutable two-attempt grant remains
unchanged and both initial attempts are consumed. The separately authorized
three-attempt extension was enrolled. Attempt 3 stopped for diagnosis before
its budget expired; attempt 4 subsequently passed and the fifth remains unused. Initial attempt 1 failed before Bob's
owner became ready because inactive IPC endpoints remained from an earlier
interrupted snapshot. Attempt 2 completed the already queued original Stop and
exited cleanly; the controller misclassified the terminal owner as a readiness
failure. That same Stop is now reconciled without issuing a replacement.

Attempt 3 verified Alice H547/1039. Bob then repeated Discovery Accepted followed
by Unknown `QUERY_COMMAND` for about 13 minutes. Owned services stopped without
an overrun, a complete encrypted service archive was retained, and the fixture
removed two checked inactive sockets. The source review identified a reply-data
retention gap: Discovery consumes its two result counts before the reply, and a
managed reply-channel disconnect can lose those counts and queue discovery again.
A managed-only disconnect hook restores those exact two counts in the existing
empty quiescent slot; a fresh authorization remains required. The unmanaged
cache keeps its existing behavior. Three focused tests through real managed and
unmanaged Unix IPC, with compressed timeouts and shape/refusal checks, passed in
0.15 seconds. Attempt 4 then demonstrated the correction in the retained native
journey: actor traces recorded two lost Discovery replies (`delivered=false`),
restoration of their result data, and eventual delivery of the retained
completion. The cold wallet and final accounting closure passed.
The fixture now removes only checked inactive owned endpoints after actors and
native services stop, preserving the production bind guard, locks and histories.
The original BLOCKED/PARTIAL and failed-attempt evidence remain intact alongside
the later scoped P2 PASS.
Each initial-tranche attempt has a separate append-only 2700-second parent:
1800 seconds of work and 900 seconds for cleanup, within that grant's two-hour
enrollment horizon. The original expired `controller-parent`
is unchanged. Genesis, clock origin, private Terms, worker pins and service
grants remain bound; the original seven-day service horizons are still in the
future, and the clock continues to follow real wall time.

Separate read-only Core accounting passed: the whole principal was 1,000,000 sat,
`1,210,000 = 1,208,000 final stock + 2,000 trade fees`, and Bob's 100,000-sat
refund reserve remained unspent. Setup fees were 846 sat, accounted separately.
That accounting started/stopped Core without mining, signing or submitting.
The stopped H440/H441 signed full replay passed in 30.401 seconds: four original
monetary effects, six consumptions, seven outputs and four native fees. Its
transaction identities and original native backing/trade match the Bitcoin
accounting; Alice's reopened state and eligible received 39 match that cut.
Those H440 joins were historical partial evidence. The completed H641/H642
replay and final joins now include all three wallets and the strict payout-input
audit. At H641, native genesis issuance 200,000,000,000,000 plus 2,564,000,000
subsidy atoms equals 200,002,564,000,000 issued, with zero burns.

The first offline Python join refused the writer's `p/q/r` owner handles because
it expected logical actor labels. The exact writer-handle check was corrected
and wrong/permuted owner refusal tests added. The full final join then passed
over the same retained replay, wallet, Bitcoin and payout-audit bytes under a
hash-bound private verification selection. This required no extra native run or
replay.

The controller uses actual managed `RuntimeClient` commands and one-use
approvals. Carol's Identity, Publish and explicit public export precede Bob's
Identity/selection and unsigned private Terms preparation. Preview, Propose,
Accept and Finalize retain the actual bilateral origin. A controlled owner
close/reopen installs each independently selected Bitcoin policy before ordinary
Approve; it preserves the same encrypted owner and negotiation records.

After preparing the exact reviewed plan, full immutable role selection and
offline profile checks, the selected local command is:

```sh
python3 -B scripts/swaps-s09.py run --root "$PWD/.local/CEC-SWAPS/S09-P2/r1"
```

That root is single use. An authorized pre-exposure correction uses `resume`
with the explicit content-addressed `--application-selection` and its
`--application-selection-sha256`; stopped private services additionally require
the exact `--restore-services-id` selected in that build's provenance. Resume
keeps the original parent deadline, genesis, protected identities, worker permit
and Core setup. That pre-exposure mode refuses an existing financial trade.
A possible financial effect requires exact original reconciliation, never
another `run` or root.

The narrow `resume-bootstrap` mode continues only the retained bootstrap before
any native Fund or later financial command. Its immutable selection binds the
stopped original command, candidate, negotiation, initial snapshots and encrypted
service archive. It queries that original before any Continue and uses the
existing retained protection path. A completed original bootstrap uses its
canonical status and required intake without another Continue. Nonfinancial
maintenance commands use fresh labels bound to the selected archive. This mode
creates no new quote, Confirm or proof.
An empty `TRANSPORT_BUSY` observation means an owned job is still in flight:
keep querying that original. It is not a reason to stop a progressing worker or
issue another financial command. Actual refusals preserve the original locks.
This mode does not authorize arbitrary trade recovery or reset an expiry.

After all four original native effects checkpoint, the explicit `finalize` mode
restores the exact selected encrypted service archive and checks the pinned
original transactions and command results. It performs terminal observations,
owner intake/snapshots, accounting and signed replay only; it refuses new payment,
Continue, proof or submission commands. Public history includes a signed
successor covering both live and cached owner heads before terminal observations.
The final shared snapshots precede the strict original onward-input audit.
Finalization retains the original parent deadline and uses the separately pinned
`--application-selection`, `--application-selection-sha256` and
`--restore-services-id` arguments.

The two-run allowance uses that same `finalize` command with
`--additional-runs-authority` naming the exact selected root's
`additional-finalization-authority.json`. The application provenance pins its
SHA-256 and original root/runtime/manifest/boot bindings. An exclusive lock and
append-only attempt records cap this initial tranche at two; an interrupted
attempt still counts. This authorizes no new payment proof, swap signature or
transaction submission. Safe Sync/Discover/Status diagnostics retain the normal
owner guards, and an explicit refusal stops the attempt. Pinned original Fund/Claim financial captures are
reused; snapshots, completion, accounting, replay and cleanup outputs have unique
attempt names so old partial results survive. The enrolled extension uses the
same flag with the exact root's
`additional-finalization-extension-authority.json`. Its schema binds the initial
authority SHA-256, both consumed attempt-record hashes and the separate owner
three-attempt authorization. Its fixed maximum is three; overall attempt 6
refuses. The first two records remain unchanged. Before another owner starts,
the finalizer refuses a pending inbox; a terminal owner future does not receive
another Stop. Enrollment uses the same compiled roles with no Rust change.

The selected native arithmetic is explicit. These are exact native atomic
integers; the fixture fee of 1 is not a calibrated production fee:

| Effect | Inputs → outputs | Fee |
| --- | --- | ---: |
| Carol's ordinary advance | 30 → Bob 2 + Carol 27 | 1 |
| Carol's Fund | Original 40 + change 27 → escrow 40 + Carol 26 | 1 |
| Bob's protective Claim | Original escrow 40 + received 2 → payout 40 + Bob 1 | 1 |
| Bob's onward payment | Exact payout 40 alone → Alice 39 | 1 |

Carol approves an advance of 2 plus its transfer fee of 1, separately from her
Fund fee of 1. She can lose that advance if Bob never completes. Bob's remaining
1 claim change is not the onward input. The verified ordinary equation is
`1070 = 1039 + 1 + 26 + 4 fees`. The independent signed-state accountant separately
accounts total chain issuance and validator subsidies. Bitcoin delivers the whole
1,000,000-sat principal. Fund and Claim each pay 1000 sat from separate selected
inputs/change; Bob's 100,000-sat Refund reserve stays separate. Setup/mining costs
are not swap fees.

Whole native principal and CEC fee inputs are independent. A zero-CEC claimant
must acquire usable CEC before the claim. The selected bootstrap is a separately
approved ordinary CEC transfer **before** the claim, paying its own CEC fee. This
is a disclosed non-atomic cost/exposure; it is not invisible fixture prefunding.
Conditional fee contribution is Transfer-only. Incoming escrow principal or a
new output cannot pay its own same-checkpoint fee; zero-fee validity promises no
inclusion or deadline. Direct external-to-NAM needs CEC for both claim and onward
token payment, or must explicitly require acquiring CEC first. This selected
route adds no swap sponsorship, principal deduction, token fee payment, faucet or
consensus change.

| Original S09 criterion | Evidence and selected scope |
| --- | --- |
| A01 — independent whole-order swap; stale/replayed/double-filled offers cannot authorize duplicate funding | P1 signed reservation/refusal/IPC coverage at `b813081bfedbb78005efab6b0e10bd745a0aef62`; P2 v2 public-BTC correction, resident negotiation, settlement and signed H641/H642 joins at `6efbb9584de8f93f89e0b03c37b909ac7d2773ae`. P3 rechecks the affected encrypted-store/read path; no settlement rerun. |
| A02 — starting-zero usable CEC and onward payment | P2 Bob H56/0 with no allocation or staking role; explicit bootstrap; sole-payout onward input; shared cold H641/1039/1/26. Historical PASS, not a new P3 balance or run. |
| A03 — direct external-to-NAM fee funding OR clear bootstrap prerequisite | Actual P3 text requires usable CEC for Claim AND onward fees before exposure. Prerequisite alternative selected; direct NAM/BTC onboarding NOT_RUN. |
| A04 — simple interface, exact assets/fees, pending versus spendable, recovery and public privacy | Actual `runtime-command --format text`, ordinary projection, genuine signatures/encrypted store/local Unix IPC and CLI checks; guarded/stale/unknown receiving shapes are component inputs. Desktop delivery remains separate. |

S09-P2 selects one fresh local BTC/CEC user-to-user route with explicit ordinary
fee bootstrap, preserving S08's closed history and P1's offline evidence. Its
selected runtime closure is complete. Source/support publication is a separate
completion gate; full revision identities and remote publication status are
recorded in the matching support report. P3's selected CLI/IPC presentation and
A01–A04 reconciliation complete S09 only at that stated local scope; see
[`S09-P3/SUMMARY.md`](https://github.com/echo28303/cec-support/blob/codex/swaps-s01/reports/CEC-SWAPS/S09-P3/SUMMARY.md)
in the matching support worktree for actual checks, revisions and publication.
P2's outer OWNER_ORDER event remains FAIL; corrected maintained accounting passed
over the same retained bytes without replay. P2 additional attempt 5 and S08 slot
26 remain UNUSED. P3 opens no historical wallet/service archive and runs no new
chain, Core, EVM, provider, proof, transaction, recovery or signed replay campaign.

**S09 → S18; S10–S17 SKIPPED_BY_OWNER**, not implemented or qualified by this
work. S18 is next after S09 acceptance and requires its own deliberate joined
NAM/DPoS/disclosure baseline and selected handover/liveness/recovery contract.
P3 stops before S18. Other directions, desktop GUI, all-route/public/production
qualification, activation, main integration and real funds remain outside scope.
