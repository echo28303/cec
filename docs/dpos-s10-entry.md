# DPoS S10 handoff: public observations and private late-status quantities

## Accepted S10-P3 status (2026-11-11)

The later [S11-P1 implementation and evidence](dpos-s11-entry.md) supersede the
prospective S11 NOT_RUN statements below only at their selected offline scope.
The following is the preserved S10-P3 construction handoff.

P1 passed at closed-profile implementation/focused signed offline scope; P2
passed at focused DATA/component scope. P3 reconciles those results and constructs
exactly one [S11-P1 offline NAM DPoS genesis-audit contract](dpos-s11-entry.md).
**P3 is documentation/source-inventory and construction only. S11 execution is
NOT_RUN and requires a new Codex session and subsequent owner instruction.**
Stop before S10-P4 or S11; no successor executes from this handoff alone.

| Part | Accepted source / support | Demonstrated evidence and limits |
| --- | --- | --- |
| P1 | source `7ac4a1c6a470996598a8da6d245e93a75e2de4a5`; [support report](https://github.com/echo28303/cec-support/blob/41653b11cbfed42fca8a078864978fe6ffa03c9c/reports/CEC-DPoS/S10-P1/SUMMARY.md) | Six DATA checks and one genuine six-block signed offline case through actual one-shot/guarded handlers at F=5 with H6. Public `ClientTrust` v2 exports complete pool IDs and snapshots at5/6/7, including the reward-driven emitted change. Scripted clock, fixture pin origin and injected stage order remain DATA assumptions. |
| P2 | source `454b0e6a6a522e977a865e564827de39788a1f25`; [support report](https://github.com/echo28303/cec-support/blob/7dd165090179b4a1e584ab020ec48085ad5b58fb/reports/CEC-DPoS/S10-P2/SUMMARY.md) | Five passing production-encoder/serialized-response/real-capture and real actor/IPC checks with DATA content. Existing `private_quantity` is reused only at claim units/exposure basis. Actor production logic and v1 schema remain unchanged. No complete authenticated wide-wallet execution, monetary provenance or recovery qualification. |

P1's exact F/F+1/F+2 semantics, decimal strings, actual effective heights and
snapshot identities remain described in [P8](dpos-s07-p8-client-trust.md) and
[P9](dpos-s07-p9-client-continuity.md). P2's exact quantities and once-only
informational handoff are in [the owner-payment note](dpos-owner-payment.md).
Neither public report DATA nor a private cached response grants current signing,
proof, submission, spending, cancellation or recovery authority. Operational pin
acquisition, trustworthy clocks/rollback handling and broader wallet/explorer
integration remain separate work; no P1/P2 rerun is selected in P3.

Retained failures are part of those results. P1 first had two bindgen path build
failures, then descriptor key-reuse refusal before fixture startup, then
`Native(BinaryPin)` refusal before block1. Its newly built Go candidate
(observer `2f94330386657511e1bf07ecbbce17726f3cbf947db7161cc6b42dc4e179d878`)
was distinct from the admitted S07/P12 pair used for the passing history
(observer `5d134357ec9e130bc0d3d619d3bd453b35174e9c8a1862996723752a029f5588`,
fixture `3a65aea9e20d46d1d7d8627cc320c94dc28e9c9c483040210f9183d7a8c8ea1e`,
source `3d3cef0beda6c6c63e4371ffeacd07f62d7b9849`). The original zero-test Go
selector is not counted as evidence. No pin was changed to make a candidate fit.
P2's initial missing-`local-fault-tests` build failed at three preexisting S08
fixture calls; the corrected feature build produced the executable that passed
all five tests. The failed build is not a sixth passing check. Historical reports,
private diagnostics, failed fixtures/guards and original pins remain retained.

## One selected successor construction

[S11-P1](dpos-s11-entry.md) selects a thin read-only `cec-abci-node` report around
existing `Genesis::authenticate`: raw independently pinned NAMI2, authenticated
context/root/partition totals and public initial pool facts. It opens no writer
or service, adds no verifier/economics/admission exception, and omits individual
owners/entitlements and unretained campaign/cutoff/revision report metadata.
The [S04-I1 initialization note](dpos-initialization.md) explains the historical
acyclic construction; its opening unfinished-feature list is not a current
inventory. Existing custody, fees, proofs, private owner/inventory and recovery
machinery retain their implemented scopes and separate integration owners.

OPEN-10/20/21 remain open, L01 observation-only, Z1/Z2 UNRESOLVED; jail/unjail and
Treasury payout remain disabled. Whole S07/S08/S09/S10 remain unqualified.
S11 adds no operational trust or distribution-policy decision in P3.

The remainder preserves the S09-P2 P1 construction as **dated history**, with
stale launch/stop references clarified. Its imperative wording describes that
original work order, not current authorization or a declaration of missing code.
P1/P2 results above supersede its prospective NOT_RUN scope only for their actual
executed checks; all S11 executable evidence remains NOT_RUN.

## Historical S09-P2 construction: outcome and demonstrated gap

The S09-P2 plan was to extend the public `cec-abci-node --s07-client-observe` result so a local
wallet/explorer reader can compare every registered pool ID with the exact
finalized, anchor and already-emitted authority sets. At state F, show the sets
queried at F, F+1 and F+2 separately. An emitted set is not a claim that block F+2
has happened or that a signer is safe to run.

The original DPoS wallet/explorer requirements call for effective versus scheduled
power, all registered pools rather than only active validators, and authenticated
query coordinates. At the S09-P2 source (before P1):

- [`CurrentObservation` / `ClientTrust::observe`](../crates/cec-abci/src/client_trust.rs)
  returned chain/state/anchor/time/expiry coordinates and optional continuity, but
  **no pool IDs or staking authority rows**. `NodeOptions::observe_s07_with_clock`
  and `execute` already expose this result through the public CLI.
- [`State::pool_ids`, `authority_snapshot`](../crates/cec-ledger/src/staking/mod.rs)
  and [`scheduler::authority_snapshot`](../crates/cec-ledger/src/staking/scheduler.rs)
  already own the necessary registered IDs, immutable effective-height/identity
  and keyed exact powers. They need no new economic calculation or durable index.
- [`Node::native_validators`](../crates/cec-node/src/lib.rs) provides a specially
  admitted historical native validator export, not this independently pinned
  public staking report. [`MonetaryAudit`](../crates/cec-abci/src/audit.rs) reports
  supplied receipt/monetary counters, not pool authority schedules.
- The separately owned explorer at `cec-explorer`, inspected HEAD
  `6da947b6a477fff9d1d5e5431c3a5b075a08ab6d`, already has public validator
  membership/evidence and exact decimal-string DTOs. Its
  `packages/api-client/src/types.ts::Validator` has no registered pool/scheduled
  authority comparison. Its public APIs are not owner-wallet APIs. Do not edit
  that repository in this first source-side part.

The deliverable is a useful public JSON observation through an **existing callable
consumer boundary**, not a new wallet facade, generic DTO layer, live explorer
website, eligibility engine or whole-S10 implementation. Absence from an authority
set means only non-membership in that exact set; it does not prove the reason,
future eligibility, jail, retirement or beneficial ownership.

## Historical S09-P2 source base and ownership

Use the published S09-P2 documentation descendant of source
`ab53475a442180b587053d6df71c86ba053dd64d` and support
`c53e94e7d99118858b09ccd3e7197d9274bb6f4e` on their existing `codex/dpos` branches.
Resolve the containing P2 commits from Git and the P2 summary at session entry;
verify compatible descendants rather than resetting. The implementation owner is
`cec_subagents/nam-dpos-main-integration-source`; support is
`cec_subagents/dpos-support`. Preserve mains, unrelated work and every old report,
private instance, original candidate and failed attempt. No main merge is needed.

The selected path is entirely `cec-abci` public observation and its tests/docs.
It requires **no W04/W05 merge or wallet file ownership transfer**. Inspect current
refs/overlap once before implementation. Separately owned inputs at **S09-P2 inspection on 2026-11-11**
(the table is a dated snapshot, not current integration/ownership evidence):

| Consumer already present | Actual boundary / dependency |
| --- | --- |
| DPoS owner/inventory | [`dpos_owner::Command`](../crates/cec-wallet/src/dpos_owner.rs) already provides preparation, exact lookup, proof/submission/confirmation and Status; `lifetime_value`/`private_quantity` preserve wide u128 values as canonical decimal strings above u64. [`dpos_inventory`](../crates/cec-wallet/src/dpos_inventory.rs) audits owner-private claims/plans/results and domain/profile rules; Retain and Complete differ. Neither is missing code or public explorer input. |
| Actor/client/IPC | [`runtime_actor`](../crates/cec-wallet/src/runtime_actor.rs), [`runtime_client`](../crates/cec-wallet/src/runtime_client.rs), [`runtime_ipc::TypedRuntimeCommand::Staking`](../crates/cec-wallet/src/runtime_ipc.rs) and [`pndr_owner_backend`](../crates/cec-wallet/src/pndr_owner_backend.rs) already route selected-owner staking. Generic nested JSON checks placement/shape; dedicated lookup/continuation validates exact identities. `plans[].submission_reply` is retained transport DATA, not inclusion or release authority. |
| Fees and protection | [`fee_estimator`](../crates/cec-wallet/src/fee_estimator.rs), Quote/Confirm, protected PNDR send/recovery and original-kit/FENCE already own authenticated advice, exact approved fee, private delivery, locks and uncertainty. No estimator, proof verifier, custody or recovery replacement is selected. |
| DPoS baseline GUI/custody | [GUI-HANDOFF](wallet-keys/GUI-HANDOFF.md) documents Catalog/allocated-account composition, owner runtime, views/disclosures, protected replacement and feature/profile gates. It is a backend handoff, not public activation or a missing-facade declaration. |
| W04/W05 published S08 | Source `046d2b38d9f60472689c05f6016c8c8876ca2030`, support `5e2237c5658e680a0f96debfae016c7181254c0f`; both topic refs matched at P2 inspection. Its [GUI handoff](https://github.com/echo28303/cec/blob/046d2b38d9f60472689c05f6016c8c8876ca2030/docs/wallet-keys/GUI-HANDOFF.md) includes `native_session::NativeWallet`, session/factor/custody and automatic shared-account readiness beyond the DPoS copy. The [S08 report](https://github.com/echo28303/cec-support/blob/5e2237c5658e680a0f96debfae016c7181254c0f/reports/CEC-W04-W05/S08/SUMMARY.md) proves bounded Linux A→B→A handoff/exact lost reply, not DPoS staking recovery or all-device qualification. R5 remains guarded after expiry; the two legacy S07 assertion failures remain FAIL. |
| W04/W05 working copy at S09-P2 (2026-11-11) | `cec_subagents/wallet-w04-w05/cec` was dirty with separately owned S09 Catalog/original-master recovery work. Then-current `docs/wallet-keys/CATALOG-CONTINUITY.md` and GUI additions describe challenged Catalog lineage, protected original-master adoption and explicit recovered Start. These are inspected working-copy construction inputs, **not published/integrated DPoS behavior or S09-P2-verified execution**. Do not merge, cherry-pick, edit or restart them. Any later private staking GUI work must arrange that owner's compatible integration separately; this public work order has no such dependency. |

At S09-P2 and S10-P1, `current_status_observation` still used `as_u64` for
claim units and exposure basis, refusing otherwise admissible wide late-read
DATA. S10-P2 now selects and corrects that consumer wiring as described above.
The earlier reports retain their original deferred/NOT_RUN scope. This does not
change private arithmetic, authenticated claim validity or financial authority,
and no end-to-end wide-wallet qualification is claimed here.

## Historical S09-P2 resolved P1 construction

Own only `crates/cec-abci/src/client_trust.rs`, its existing
`client_trust_tests.rs` and `client_continuity_tests.rs`, and necessary observation
documentation. A small child module for the public projection is acceptable if it
keeps these owners clear; do not export a constructor taking arbitrary JSON or a
caller-owned Ledger as verified authority. `cli.rs` is inspection-only unless a
minimal caller adjustment is actually necessary. No new CLI switch or service is
selected: both one-shot and guarded commands already call `ClientTrust::observe`.
No store/ledger/protocol reducer, wallet runtime or explorer source edit is needed.

1. Add one bounded public `staking_authorities` field to `CurrentObservation`.
   Advance its report schema to `cec-s07-current-client-observation-v2`; keep one
   current producer, no v1 fallback/conversion. Update live schema assertions and
   current documentation; preserve historical P8/P9 results as dated evidence.
   This changes report DATA, not `IndependentHeaderPin` or the continuity-record
   schema. Reports of either version remain forbidden as trusted pins.
2. Use the sealed `ClientTrust.replay.ledger()` internally. Require
   `staking.height() == ledger.height()` and the existing closed S07 identity.
   Checked F+1/F+2 arithmetic and every lookup error refuse the whole new report;
   never substitute empty/zero sets. Keep the existing
   `ChainIdentity::from_genesis` and CLI gates: `dpos_s07_core`,
   `staking::s07_profile()`, `network_admission_allowed() == false`, positive F,
   an exact independent F+1 pin, and rejection of writer/service/local-permit
   options. Do not widen S08, S06, public network or wallet admission.
3. Define `staking_authorities` as exactly `pool_ids`, `finalized`, `anchor` and
   `emitted`. `pool_ids` is the full strictly sorted `State::pool_ids()` result,
   bounded by the admitted staking state (`MAX_CLAIMS`, currently4096); it is not
   a private owner inventory. Each of the other three fields contains exactly
   `queried_height`, `effective_height`, `snapshot_id_hex`, `powers`.
   Query `authority_snapshot(F)`, `authority_snapshot(F+1)` and
   `authority_snapshot(F+2)`, respectively. Preserve the returned snapshot's
   **actual effective_height and identity**; do not replace its effective height
   with the query height. Each power row is exactly `pool_id_hex`,
   `consensus_key_hex`, `power`. Keep full32-byte lowercase hex and strict pool-ID
   order, unique pool/key bindings and existing nonzero/aggregate power bounds.
   Require every power's pool to occur in the complete registered-ID list.
   All **new** heights and powers serialize as canonical unsigned decimal strings;
   preserve existing outer coordinates/types. Do not use float, JS Number,
   percentages or lossy u64 conversion of existing owner-private u128 values.
4. Semantics: `finalized` describes block F's authenticated authority;
   `anchor` describes the verified F+1 header authority; `emitted` is the F-state's
   immutable schedule for F+2, which may equal the previous set. The signed F+1
   header authenticates application state F, not future block finality. Never
   use `State::current/next` names to guess these heights. Do not forecast beyond
   F+2, recompute eligibility/power, flatten schedules into a current scalar or
   label absent pools ineligible. Multiple snapshots may legitimately share one
   effective height/identity. Future all-candidate diagnostics and concentration
   UI remain outside this part.
5. Reuse the existing `ClientTrust::observe` clock/anchor checks and final guarded
   `continuity::finish` recheck. Compute the bounded immutable projection before
   the report's existing clock sample so `evaluated_at` covers the completed
   projection, without adding clock reads or changing scripted P8/P9 clock
   sequences. No proof/network/fsync belongs in projection. On expiry, rollback,
   wrong context/pin or lookup failure, return no usable observation.
   Keep `guarded_observe`'s durable selection, exact staged recovery and post-fsync
   refusal behavior. Do not change record bytes, create another journal or repeat
   the projection outside the live trust boundary to bypass a refusal.

## Preserved P1 authority, confidentiality and uncertainty

This report allowlists registered pool IDs and already public consensus keys and
powers from authenticated public history. Never feed it `dpos_status`, claim
openings, private owner shares/exposures, plans, nullifiers associated with a
wallet, submission replies, derivation data, financial owner commitments,
Catalog/custody paths, credentials or recovery material. A public observation may
be handed to a renderer as DATA; receiving a cached copy never grants current
trust or private wallet capabilities.

Keep the full existing chain/native-genesis/CEC-genesis/descriptor/config/profile,
F state hash/root, exact F+1 anchor hash/time, checked time and expiry coordinates.
Independent pin origin and trustworthy local time remain explicit caller
assumptions under [S07 P8](dpos-s07-p8-client-trust.md) and
[P9 continuity](dpos-s07-p9-client-continuity.md); OPEN-10 remains open. No endpoint,
UI, DTO, saved report or local-time floor can appoint a pin/clock authority.

The result is an observation at its stated cut, not ordinary liquid spendability,
private claim value, eligibility to redeem or authority to sign. Private owner
states remain ordinary CEC versus pending/effective staking/exit/maturity-with-holds
and unresolved plans under their existing semantics. No universal pool exchange
rate or refund follows from a public power change. Existing private protection,
exact fees, funding and current-authority gates are unchanged.

One-shot repeated observation is read-only; guarded use retains its checked
revision/floor behavior rather than promising byte-identical envelopes. Lost
response or post-durability failure keeps the existing exact guard state. Reopen
and reverify the original selected/staged facts through P9; never delete the guard,
fall back to one-shot, reset private history, recreate a payment or release a lock.
No automatic new pin, clock service, recovery guarantee or fee parameter is selected.

## Historical P1 check plan — all NOT_RUN in S09-P2

Use edit → focused check → changed-interface evidence → finish. One owner builds
with `CARGO_BUILD_JOBS=16`, Cargo `-j 16` before `--`, release/locked/offline and a
compatible target. Record actual source, Cargo.lock, features, test executable and
selected observer/fixture source/binary pins. The current `cec-abci` target exposes
`pndr-local-network-candidate,local-fault-tests`; those features do not grant live
financial admission. Only compiler-directed fixture maintenance needed by the
selected target is in scope, with original failures retained.

| Changed risk | Smallest selected future evidence |
| --- | --- |
| Genuine public observation | Add one focused test in `client_trust_tests.rs` following `genuine_retained_signed_history_client_trust_and_cli_handler` and the setup/loop of `s07_evidence_tests::s07_signed_evidence_stage_reopen_and_independent_history`. Use `nam_fixtures::financial_handover`, current S07 descriptor/profile and `s07_fixture::{Driver,BlockRequest}` with four fresh test keys; generate only six genuinely signed offline component blocks, empty user entries, evidence_case none. Use the common `VerifiedReplay` reducer each step, as the existing loop does, rather than a mock validity token or caller-declared AppHash. Observe state F=5 with independently configured fixture pin H6 and compare all three exported snapshots exactly with `State::authority_snapshot(5/6/7)` from that authenticated replay; assert the emitted set at7 differs where the fixture's first epoch reward update changes power. Call the actual `NodeOptions::observe_s07_with_clock` path. No financial owner, writer store or native daemon is needed. |
| Workable current fixture | Use the existing Go `TestS07SignedEvidenceFixture` via the Rust Driver, matched `CEC_S07_FIXTURE_BIN` and exact `CEC_S07_OBSERVER` (`scripts/abci-observer-build.py` selects `--isolated --s07-evidence --candidate-lock`, with current instructions). This is fresh **offline signed COMPONENT** history, not a native/provider campaign. Preserve its authenticated five-block/scripted-one-second S07 exception; never change global timing. Historical P8/P9 public history used a different Cargo.lock/proof identity; do not assume it matches the current relation, rewrite its pins or reopen private instances. Build the small current fixture instead of replaying the old financial campaign. |
| Public output/precision | Assert exact field allowlist, full sorted registered IDs, complete keyed powers and decimal strings, distinct query/effective heights and no private fields. Use focused DATA vectors for inactive registered IDs, repeated snapshot identity, a nontrivial emitted change and u64 values above2^53. Reuse existing authority-snapshot validation; malformed/overflow/unknown-pool vectors must refuse without a partial report. No new monetary/proof test is needed for string presentation. |
| Trust refusals | Reuse/adapt `client_trust::tests::{data_exact_expiry_future_and_invalid_clock_edges,data_pin_parser_is_bounded_and_does_not_promote_reports_or_trusted_booleans,data_current_mode_refuses_ambiguous_and_service_options}`. In the new signed fixture, wrong pin/context or modified signed bytes and exact expiry/rollback return no v2 observation. Do not treat DATA clock/pin-origin assumptions as secure operational infrastructure. |
| Guarded uncertainty | Extend the existing `client_trust::continuity` handler pattern `genuine_guarded_handler_full_reopen_clock_frontier_and_exact_recovery` only for the new payload: use a fresh test-owned guard with the same six-block public fixture. Exact selected/staged reopen must reproduce the same staking cut/snapshots while retaining legitimate revision/time changes; conflict/corrupt/pending uncertainty must retain its guard and refuse unsafe fallback. Reuse unaffected P9 fault coverage; do not rerun its whole matrix or old fixture by default. |

The genuine evidence is real signatures, native observer verification and common
ledger replay through the changed CLI handler. Scripted time, fixture pin origin,
component ordering and DATA vectors remain labeled assumptions; this does not
qualify live consensus, public explorer service, operational trust infrastructure,
wallet spending/recovery or power-loss durability. No new chain/provider campaign,
wallet proof/payment or historical instance restart is needed. For a separately
selected future compatible chain, authenticate 12000ms/five-block epochs; relevant
providers require verified `9c89aef` behavior or successor with fresh audits and
bounds. These standing constraints grant no additional execution scope.

## Historical P1 completion contract and current stop

Done means the existing one-shot **and guarded** public observation paths deliver
the bounded v2 staking-authority projection, the genuine/refusal/continuation
checks above pass at their stated scope, maintained P8/P9/S10 docs describe the
current report and limitations, and no known material defect remains. Remove no
protocol/state/recovery path; avoid a parallel observer, wallet facade, estimator,
public HTTP API or copied explorer DTO. No useful runtime deletion is selected
beyond avoiding duplicate projection/verification and obsolete schema assertions.

The S09-P2 construction selected a future S10-P1 report at
`reports/CEC-DPoS/S10-P1/SUMMARY.md`, with actual commands/provenance, genuine versus
DATA, retained failures, independent review disposition and cleanup. Commit source
and support separately, normally push only `codex/dpos`, verify full remote SHAs
and exact changed-file bytes/modes, stop/reap owned work and return ownership.
Broader portfolio/eligibility/concentration UI, private staking GUI, custody/
recovery integration and public activation still require separate instructions.
S10-P2 subsequently received its own instruction and passed at the scope above.

S09-P2 executed none of that plan; its stop before S10 implementation applied
to that dated construction only. S10-P1/P2 subsequently executed their separately
authorized parts. Current S10-P3 stops before S10-P4 or S11. OPEN-10/20/21
stay open, L01 observation-only, Z1/Z2 UNRESOLVED, jail/unjail and Treasury payout
disabled; whole S07/S08/S09 and whole S10 remain unqualified.
