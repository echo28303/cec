# DPoS S11: authenticated audits and closed service entry

**S11-P1 implements this offline audit contract.** The owner selected its
implementation in a new S11 session after S10-P3 construction. The
[S10 handoff](dpos-s10-entry.md) and dated P3 report retain their original
construction-only NOT_RUN scope. This command grants no public-network or signer
activation. A later owner instruction selected the separate
[S11-P2 native-genesis consumer](#s11-p2-closed-native-genesis-audit) below.

Current map (2026-11-11, S12-P2 reconciliation): **bounded closed ordinary-service
P4 acceptance is PASS across the original P4 startup prefix, F1 replay repair/
stopped evidence and F2 completion**. The owning reports retain each attempt's
actual scope and failures; the detailed contracts below remain dated history.

| Part | Accepted scope and owning report |
| --- | --- |
| [P1](https://github.com/echo28303/cec-support/blob/b38e933f8e20c5c3fd6ba72faf3ab288806e38ad/reports/CEC-DPoS/S11-P1/SUMMARY.md) | Implemented raw-NAM DPoS genesis audit; six focused library checks, including one genuine fixture. Its actual-node stdout/exit check remains historically NOT_RUN. |
| [P2](https://github.com/echo28303/cec-support/blob/b38e933f8e20c5c3fd6ba72faf3ab288806e38ad/reports/CEC-DPoS/S11-P2/SUMMARY.md) | Implemented closed native-genesis audit; actual node success and eleven refusals within six focused checks using one genuine fixture. First assertion FAIL and corrected same-fixture PASS are preserved. |
| [P3](https://github.com/echo28303/cec-support/blob/b38e933f8e20c5c3fd6ba72faf3ab288806e38ad/reports/CEC-DPoS/S11-P3/SUMMARY.md) | Documentation/source-inventory construction of the ordinary service route; its original executable NOT_RUN status is historical. |
| [P4 original](https://github.com/echo28303/cec-support/blob/b38e933f8e20c5c3fd6ba72faf3ab288806e38ad/reports/CEC-DPoS/S11-P4/SUMMARY.md) | Implemented route, focused checks and actual startup to F2; retained reopening originally BLOCKED by live RPC. Umask/collector-horizon failures and reconstructed slot-3 arithmetic remain. |
| [P4-F1](https://github.com/echo28303/cec-support/blob/b38e933f8e20c5c3fd6ba72faf3ab288806e38ad/reports/CEC-DPoS/S11-P4/FOLLOWUP-01.md) | Replay-only history repair, genuine stopped F2 stores/certificates and writer opens with live RPC retained. Allowance expired before actual services: original BLOCKED, corrected test mistakes and 300.003468-second cleanup overrun remain. |
| [P4-F2](https://github.com/echo28303/cec-support/blob/b38e933f8e20c5c3fd6ba72faf3ab288806e38ad/reports/CEC-DPoS/S11-P4/FOLLOWUP-02.md) | Completes selected P4 acceptance across those prefixes: actual retained services, before-engine join, fresh C3/signed H4, orderly shutdown, strict S2/S3 and named-checkpoint comparisons. |
| [P5](https://github.com/echo28303/cec-support/blob/1353100cb000c54b7365fd10280ddde3fc3c4590/reports/CEC-DPoS/S11-P5/SUMMARY.md) | Dated documentation/source inventory and construction of the [S12-P1 contract](dpos-s12-entry.md). Its original S12 NOT_RUN/new-session boundary is historical. |
| [S12-P1](https://github.com/echo28303/cec-support/blob/1353100cb000c54b7365fd10280ddde3fc3c4590/reports/CEC-DPoS/S12-P1/SUMMARY.md) | Implemented separate original-home exporter and genuine stopped F4 native-history verification PASS; complete inventory/manifest checked separately from unchanged observer consumption. No changed-authority export, private S(F), signing recovery or fresh consensus claim. |
| S12-P2 | Current guidance reconciliation and exactly one prospective [S13-P1 effective-rotation exporter mode](dpos-s13-entry.md). Documentation/source-inventory construction only; all S13 executable checks NOT_RUN, requiring a new session and subsequent instruction. |

The [current service interface and source map](dpos-s11-local-service-entry.md#current-interface-and-source-map)
describes the implemented route. F2's service phase took **38.691187 seconds**;
final committed floors and private signing maxima were [4,4,4]. Native exits were
zero and owned groups/helper descendants were reaped. Idle apps exited by expected
SIGTERM; this does not establish Rust graceful signal draining. There was no
transaction, rotation, payment, owner action or financial handover. Computed
readiness was true; normal issuance/reward changes reconciled at named heights.

Signed H3 authenticates S(2), signed H4 authenticates named S(3), and final private
S4 was derived by retained Stage replay; H4 does not independently authenticate
S4. Actual F2 Query facts plus identical guard/projection joined the complete
construction facts, without a new runtime financial/resource API. F2 reused the
F1 node with matching production inputs and rebuilt the fixture/changed the
controller. The common-floor inspector sufficed; no unequal-floor adapter was
implemented or demonstrated. OPEN-10/20/21 remain open, L01 observation-only,
Z1/Z2 UNRESOLVED; jail/unjail and Treasury payout disabled; OPEN-22 partial and
OPEN-23 real distribution policy separate. Whole S07–S12/testnet remain
unqualified. P5's stop before S11-P6/S12 execution is dated history; current
S12-P2 stops before S12-P3/S13 execution.

## Outcome, source and ownership

Expose a thin, read-only offline report for an independently pinned **raw NAM
DPoS genesis artifact**. Authentication already exists in
[`Genesis::authenticate`](../crates/cec-nam/src/genesis.rs); this work adds its
callable reporting boundary, not a verifier, allocation model or launch service.
At the inspected source, node `--inspect` opens a writer, `--replay` needs signed
history, and wallet [`dpos-genesis`](../crates/cec-wallet/src/dpos_genesis.rs)
constructs purpose-bound fixtures through identity/prepare/finish stages. None is
this independently pinned, no-writer audit command.

The original S10-P3 construction used source `454b0e6a6a522e977a865e564827de39788a1f25` and support
`7dd165090179b4a1e584ab020ec48085ad5b58fb`. S11-P1 starts from published S10-P3 source
`5a4d90ce2718c8d6a5b8c74e0bc2f2c32ee995c6` and support
`baa091365967f838135acc04f43dcd34754b1af1`, or compatible descendants on `codex/dpos`; resolve full heads
from the P3 report/Git rather than resetting. Resolve matching instructions,
ancestry, dirty state and active ownership once. Expected roots are
`cec_subagents/nam-dpos-main-integration-source` and `cec_subagents/dpos-support`.
Preserve mains, unrelated changes, historical failures and private instances.

Implementation ownership is [`cli.rs`](../crates/cec-abci/src/cli.rs), a small
private child `crates/cec-abci/src/genesis_audit.rs` with its focused tests, and
necessary maintained notes. Reuse the existing test-only
[`nam_fixtures.rs`](../crates/cec-abci/src/nam_fixtures.rs) seam. No wallet/store/
ledger reducer, authenticator, economics, dependency, pin or admission change is
selected. W04/W05 and explorer worktrees remain separate owners; no integration,
merge, cherry-pick or private-state reuse is required.

## Exact CLI and input contract

The sole new switch and its two required valued options are:

```sh
cec-abci-node --audit-dpos-genesis \
  --nam-genesis /absolute/candidate/genesis.bin \
  --profile /absolute/independently-reviewed/public-profile
```

Exactly one occurrence of each is accepted, in any order. Paths must be nonempty;
relative paths resolve against the invocation directory. No positional arguments,
unknown/duplicate options, extra switches or other valued options are accepted
in this mode. In particular refuse `--create`, `--inspect`, `--replay`, all S07
observation/development/guard options, `--genesis`, `--genesis-sha256`,
`--config-hash`, `--native-helper`, `--blocks`, `--height`, `--store`, `--identity`,
`--listen`, `--engine-rpc` and `--dpos-local-authorization`. Conversely,
`--nam-genesis` without the audit switch refuses. Preserve all existing modes.
There is no default service fallback after an audit error, force/trusted boolean,
self-pin option, output file option or legacy converter.

`--nam-genesis` names raw current **NAMI2 bytes**, not CometBFT engine-genesis
JSON or its app-state wrapper. Open without following symlinks, check that the
opened descriptor is a regular file, and use that one descriptor for a bounded
read through `genesis::MAX_ARTIFACT_BYTES + 1`;
refuse excess length, special files and read errors before authentication.
`O_NOFOLLOW` protects the final path component only; ancestor symlinks are not
excluded. `O_NONBLOCK` prevents a FIFO open from waiting for a writer before the
regular-file check. This is not an atomic snapshot against concurrent writes. Use
only the retained byte vector throughout the audit. No input is rewritten or
chmodded, and success attests those read bytes, not a latest filesystem version.
The existing authenticator alone parses NAMI2 and rejects old/unsupported formats.

Reuse [`NamProfileFiles::load`](../crates/cec-abci/src/cli.rs) and all its current
checks: bounded regular initialization-trust JSON (4096 bytes, exact schema and
fields), full32-byte lowercase hex pins, compiled proof identity, retained
`nam-parameters.bin`/`nam-verifier.bin` material equality and exact compiled
`Cargo.lock` equality; each retained public material file retains its4MiB bound.
The pin file remains `cec-nam-initialization-trust-v1` with exactly `schema`,
`genesis_artifact`, `proof`, `policy`, `descriptor`. No new trust-file schema. The profile loader retains its existing separate
pathname checks/reads; it does not acquire the candidate's same-descriptor
read guarantee.

The reviewed profile is an **independent operator input**, not downloaded trust
from the candidate/finalizer/report. Authentication uses precisely
`profile.trust().genesis` (`Trust { artifact, proof, policy }`). Artifact identity
is `genesis::artifact_identity`, a domain-separated `NAM/genesis-artifact` digest;
it is **not native engine-genesis SHA-256**. A candidate self-hash cannot appoint
its own accepted pin. The command verifies the embedded proof/policy identities
against the selected pins and the existing authenticator's constraints; it does
not approve the policy's governance or distribution rules.

The profile's `descriptor` is required by that existing loader and syntax-checked,
but **no descriptor is supplied or authenticated by this mode**. Do not report
that pin as verified or include it in the success report. NAM authentication does
not authenticate engine genesis, chain ID/config, a descriptor/roster/runtime
profile, signed history, a current state height, network finality or live signer
eligibility. Those remain separate initialization/admission boundaries.

## Parse, dispatch and one authentication

The path is existing `cec-abci-node` main → `NodeOptions::parse` →
`validate_modes` → `execute`'s **first audit branch**, before `load_genesis`,
`application`, `load_writer` or transport startup. That branch loads the public
profile and calls `NodeOptions::audit_dpos_genesis(&NamProfileFiles)`
handler returning the typed report. The handler must itself require this exact
mode/options, so direct tests use the same callable boundary.

Bounded input read → **one** `Genesis::authenticate(&bytes,
&profile.trust().genesis)` → require `genesis.partition().is_dpos()` → project
only that authenticated `Genesis`/`Partition` → bounded serialization → stdout.
Do not call `ApplicationGenesis::load_*`, `Ledger::initialize_nam`, a native
helper, or a second `Partition::authenticate`/`Plan::decode` from the consumer.
The existing authenticator already owns canonical reconstruction, registration
administration signatures/consensus PoP, **all adopted owner-proof revisions**,
finalizer signature, exact dispositions, backing and initial selection/power.
Public report constructors never accept untrusted JSON in place of that result.

A valid ordinary NAMI2 artifact with an empty/non-DPoS partition is unsupported
here and refuses after authentication; there is no all-liquid substitute. The
mode opens no writer, database, wallet or signing state, constructs no application,
signs nothing and launches no network/helper service. Reading existing public
proof material is not financial or runtime admission.

## Closed bounded report: initial genesis facts only

One UTF-8 compact JSON document followed by one LF is emitted on success. Top-level
fields appear in the following order, with exactly these names and no extras:

| Field | Source / fixed meaning |
| --- | --- |
| `schema` | `cec-dpos-genesis-audit-v1` |
| `status` | `AUTHENTICATED_NAM_DPOS_GENESIS` |
| `artifact_id_hex` | `Genesis::artifact_identity()` |
| `context` | Exactly `bootstrap_hex`, `genesis_hex`, `proof_hex`, `policy_hex`, in that order, from the four fields of `Genesis::context()` |
| `note_root_hex` | `Genesis::root().bytes()` |
| `partition_state_digest_hex` | `Genesis::partition().state_digest()` |
| `totals` | Exactly `liquid_atomic`, `bonded_atomic`, `locked_atomic`, `issued_atomic`, `future_unissued_atomic`, in that order, copied from the matching five `Partition::totals()` fields |
| `pools` | Complete `Partition::pools()` projection below, in strictly increasing raw pool-ID byte order |

Every pool row has exactly these fields in this order:

| Field | Existing authenticated source |
| --- | --- |
| `pool_id_hex` | `Pool::registration.pool` |
| `self_bond_atomic` | `Pool::self_bond` |
| `delegation_atomic` | `Pool::delegation` |
| `initial_selected` | `Pool::selected`, JSON boolean |
| `initial_power` | `Pool::power` |

The totals and pool backing fields are native CEC atomic amounts; they do not
report token supply or owner balances. Initial power is the existing partition's
power value, copied without unit conversion or recomputation.

All identifiers/root/digests are full32-byte lowercase hex. Every quantity is a
canonical unsigned decimal **string** (`0` or nonzero digit followed by digits),
including small/zero values; use exact existing u128 values, never float or a
lossy u64 conversion. Schema/status remain strings and selected remains boolean.
No height/time coordinate is invented: these are **initial genesis facts**, not
finalized/current state or F/F+1/F+2 schedules. Context bootstrap/genesis are the
NAM identities, not a native engine file hash or application-state hash.

The existing canonical partition contains at most4096 pools (the current
`genesis_partition` record bound). Preserve its sorted complete order; reject an
unexpected bound/order violation instead of truncating/deduplicating. Current
row widths (32-byte IDs, u128 decimal strings and boolean) fit comfortably within
an explicit2MiB serialized-document ceiling. Serialize only after all checks;
refuse a larger document before stdout. Do not recalculate eligibility/power,
add totals or reinterpret unselected pools. The authenticator owns arithmetic.

No owners, individual allocations/entitlements, locked-owner records, openings,
proof bytes, public or private keys, raw state/plan bytes, wallet data or local
paths are exported. Campaign/rules/cutoff/revision report fields are omitted:
[`Partition`](../crates/cec-nam/src/genesis_partition.rs) retains no getters for
that metadata. Do not add retention, a second decode, new policy service or a
second verifier to display it. The full artifact still authenticates the adopted
input set. The report itself remains DATA, never a trusted pin or permission.

## Refusals and limits of success

Missing/malformed/duplicate trust fields, wrong artifact/proof/policy pins,
retained/compiled proof or lock mismatch, I/O/size/encoding/canonical/context/
signature/proof failures, unsupported partition, mixed modes and projection or
serialization bound failures return an error/nonzero exit with **no success
report**. Preserve owning error distinctions; do not replace errors with empty
pools/zero totals, partial JSON success or another mode's result. Fully construct
and bound the JSON before emitting it. Stdout I/O failure is an error and may
leave partial transport bytes; it does not grant an audit success receipt.

[`Plan::manifest_message`](../crates/cec-nam/src/genesis_partition.rs) attests the
**adopted closed set**, not global receipt, complete participation, cutoff timing,
fair distribution or distribution entitlement. Artifact authentication does not
establish operational pin distribution or approve a public network. OPEN-22 gains
only independently pinned NAM-artifact authentication/report evidence if S11
actually passes; it is not globally closed. OPEN-23 distribution policy and
broader testnet admission remain separate. No self-bond, cutoff, economics,
release-authority or liveness-attribution rule is changed.

[`NetworkDescriptor::network_admission_allowed`](../crates/cec-ledger/src/descriptor.rs)
and existing local authorization remain untouched, including the closed S07
refusal. Successful offline audit is not descriptor verification, native launch,
wallet spendability or authority to run a signer.

## Selected S11-P1 evidence

**Dated S11-P1 result (2026-11-11).**

**PASS at focused library scope:** three new DATA/parser/file-boundary tests,
two existing S07 CLI regression tests, and one fresh genuine offline fixture test
(6 tests passed, zero failures). The genuine case uses the actual parser, existing
profile loader, audit handler and production serializer; every report value and
pool row matches the already authenticated fixture. Separate DATA checks prove
exact ordered bytes, full-width decimal strings, 4096-row/order limits, the 2MiB
ceiling and write/flush failures. Refusals cover mandatory pins/material/lock,
current input/context and authenticated ordinary non-DPoS genesis. Input hashes,
names, types, permissions and ownership remain unchanged across audited calls.

The single selected release/locked/offline `cec-abci --lib` build used both named
features below and 16 Cargo jobs. No second compile or broad suite was needed.
`execute`/unchanged node `main` wiring was inspected; **node-process stdout/exit
execution is NOT_RUN**, as are native/signed-block/provider/wallet campaigns.
Independent fixture pins are test assumptions. Existing genesis/partition crypto
coverage is reused, not relabeled as fresh execution. Exact test selectors,
source/lock/features/executable provenance and review/publication are recorded in
support `reports/CEC-DPoS/S11-P1/SUMMARY.md`.

Simplification: one private typed projection reuses the existing authenticator,
profile loader and fixture seam. No second decoder/verifier, public construction
API, new dependency, trust schema or runtime service was added.

Use exactly one genuine offline fixture:
`financial_handover::fixture_with_operational_entry_keys` from
[`financial_fixture.rs`](../crates/cec-store/tests/nam/financial_fixture.rs),
through the maintained `cec-abci::nam_fixtures` test seam. Supply fresh native,
CEC roster, operator/finalizer test identities, fresh network and bond secret via
its existing `OperationalEntryFixtureKeys`; retain its test allocations and real
owner-proof/registration/PoP/finalizer construction. This selects the shared
fixture helper, **not** operational-entry execution, signed blocks or a daemon.

Write its raw `Fixture::genesis_bytes` plus public profile material and separately
configured `Fixture::trust` pins to fresh test-owned paths. Parse the exact new
CLI, invoke the actual audit handler and compare the complete report with the
fixture's already authenticated `Fixture::genesis`/partition getters. No extra
consumer verification pass is needed; the independent expected result is fixture
setup evidence. Fixture pin origin remains an explicit test assumption, not
operational authentication infrastructure. Check input hashes/permissions and
absence of newly created persistent state on success and refusals.

| Question | Smallest selected check |
| --- | --- |
| Valid consumer and cryptography | The single genuine fixture above through actual CLI parse/handler, exact context/root/digest/totals/complete pool equality; real existing owner proofs and signatures |
| Exact presentation | Focused DATA field-allowlist/order/boundary and u128 precision vectors above2^53/u64, selected/unselected rows; no monetary provenance claim from DATA |
| Independent mandatory trust | Wrong/missing artifact, proof and policy pins, material/lock mismatch; no self-pin/report/boolean mode; no descriptor-verified or engine-genesis claim |
| Current authentication/refusal | Relevant corrupt/truncated/noncanonical/legacy/native-JSON/oversize input, wrong context and ordinary non-DPoS artifact; use independently configured negative-fixture pins where needed to reach the intended error rather than masking every case with an artifact-pin mismatch |
| Read-only dispatch | Mixed writer/service/replay/S07 options and missing/duplicate options refuse before startup; valid and failing calls leave inputs unchanged and create no store/wallet/signing/service state |

Reuse existing [`genesis.rs`](../crates/cec-nam/src/genesis.rs) and partition
cryptographic refusal coverage rather than rerun a full proof matrix. Do not
construct a second economic fixture, signed-block campaign, provider or wallet
payment/recovery journey. Inspect actual target/features/compiler artifact before
execution: `cec-abci --lib` is the selected integration target; current
shared test compilation uses `pndr-local-network-candidate,local-fault-tests`.
P2's wallet binary is not this target. Use one build owner, compatible caches,
release/locked/offline and `CARGO_BUILD_JOBS=16` / Cargo `-j 16` before `--`.
Those test features add no admission authority; audit dispatch remains isolated
from all runtime launch paths. No build, proof or test was executed in S10-P3.

If a separately authorized later task uses providers, retain the verified read-
reuse baseline/fresh audits and limits in [test-efficiency](test-efficiency.md).
Any separately selected compatible isolated chain authenticates12000ms/five-block
epochs; preserve historical/specialized profiles and global timing. This NAM-only
case needs no chain or timing override.

## Completion and publication

S11-P1 completion requires the one callable audit path, selected genuine/
DATA/refusal/read-only evidence, maintained notes, one bounded independent review
and `reports/CEC-DPoS/S11-P1/SUMMARY.md` with exact source/lock/features/executable
provenance and honest limitations. Commit source/support separately, normally
push only `codex/dpos`, verify full remote SHAs and every changed file's bytes/Git
modes, stop/reap owned work and return ownership. No duplicate handoff or artifact
catalog is required. Dated S10-P3 executable checks remain NOT_RUN; S11-P1 records its own results.

OPEN-10/20/21 remain open, L01 observation-only, Z1/Z2 UNRESOLVED; jail/unjail and
Treasury payout remain disabled. Whole S07/S08/S09/S10 remain unqualified; no
whole-S11 or testnet qualification follows automatically. S10-P3 stopped before
S10-P4 or S11. The P1 instruction selected only S11-P1 and stopped before S11-P2. The separate
P2 instruction below preserves that dated evidence.


## S11-P2: closed native-genesis audit

P2 adds one distinct read-only command for the existing closed S08
operational-entry profile:

```sh
cec-abci-node --audit-dpos-native-genesis \
  --genesis /absolute/public/engine-genesis.json \
  --genesis-sha256 FULL_LOWERCASE_SHA256 \
  --config-hash FULL_LOWERCASE_CONFIG_HASH \
  --native-helper /absolute/verified/engine-observer \
  --profile /absolute/independently-reviewed/public-profile
```

The switch and five values are required exactly once, in any order. Paths are
nonempty and relative paths resolve against the invocation directory. Hashes are
exact lowercase 32-byte hex. Unknown/positional/missing/duplicate options, P1's
raw-NAM mode/options, create/inspect/replay/S07/guard modes, stores, identities,
listen addresses, RPC, blocks/history and local authorization all refuse. There
is no optional profile selection, trusted/self-pin/force or output-file option.
Both parser and handler validate the mode; `execute` returns this audit before
writer/application-service startup, including on failure. P1 remains separate.

The private [consumer](../crates/cec-abci/src/native_genesis_audit.rs) calls the
narrow [ApplicationGenesis factory](../crates/cec-abci/src/genesis.rs) with fixed
`ObserverProfile::S08OperationalEntry`, cancellation and one normal absolute
native deadline. The existing verifier owns pinned `--inspect-genesis`, native
contract decoding, authenticated NAM/descriptor initialization, chain/config/
height/time, exact roster/key/power and native raw binding checks. The factory
requires the existing operational-entry descriptor/profile and closed admission;
it attaches no RPC/history evidence verifier. Generic
`NamProfileFiles::load_application(..., None)` is unchanged and refuses staking.
No new NAM authentication, native JSON decoder, power calculation, policy or
admission decision is added by the consumer.

The unchanged profile loader supplies independent pins/material/lock checks.
The fixed helper lock is
[`abci-observer-s08-operational-entry-lock.json`](../artifacts/abci-observer-s08-operational-entry-lock.json),
capability `cec-dpos-s08-operational-entry-v1`, executable SHA256
`2f94330386657511e1bf07ecbbce17726f3cbf947db7161cc6b42dc4e179d878`.
A source lock alone does not establish local executable availability.

The typed compact report contains exactly these fields in declaration order:

| Field | Authenticated source or meaning |
| --- | --- |
| `schema` | `cec-dpos-native-genesis-audit-v1` |
| `status` | `AUTHENTICATED_CLOSED_DPOS_NATIVE_GENESIS` |
| `engine_genesis_sha256_hex` | `ApplicationGenesis::engine_sha256()` after verification |
| `context` | `chain_id`, `config_hash_hex`, `descriptor_id_hex`, `artifact_id_hex`, `bootstrap_hex`, `genesis_hex`, `proof_hex`, `policy_hex`, `local_profile_hex`, in that order |
| `initial_height` | String `"1"`, required by the native loader |
| `authority` | Exactly four rows from `ledger.staking().authority_at(1)` |

Context uses ledger chain/config, the digest of authenticated descriptor bytes,
its NAM artifact/context and its verified operational-entry staking profile.
Each authority row contains exactly `pool_id_hex`, `consensus_key_hex`,
`initial_power`, in that order. Preserve strictly increasing raw pool-ID order
and exact power; unexpected count, order or duplicate refuses without sorting,
truncation or reselection. Every identifier/key/digest is full lowercase 32-byte
hex and each quantity is an unsigned decimal string. The serialized document is
at most 65,536 bytes before one final LF. Complete serialization and bound checks
precede stdout; write/flush errors are failures even after a partial write.
No private keys/owners/entitlements/allocations/openings/proofs, paths or duplicate
P1 totals/pool facts are exported. Initial authority is not current readiness,
a committed height or finality.

P2 inherits the native reader's existing semantics: the pinned helper reads
bounded bytes and verifies SHA256; Rust rereads the pathname and verifies the
binding, allocating before its binding size check. This is neither P1's
same-descriptor/no-follow path nor an atomic snapshot or new race/rollback
protection. The preserved native boundary requires successful exit/EOF and reaps
its inspection child. The in-memory ApplicationGenesis/Ledger and one-shot
inspection are necessary; no writer/custody or serving application is created.

P2's 2026-11-11 result is **PASS at closed-profile native-genesis audit and focused
offline scope**: four quick checks, one fresh genuine fixture preparation and
the actual-node consumer check. The final consumer invocation passed in 41.64s:
one success and eleven targeted refusals, with unchanged public inputs and reaped
children. Success emitted exactly 1,729 compact JSON bytes plus LF, matching every
authenticated fixture fact and all four associations. The initial consumer
attempt failed a test's expected error label; exact-helper diagnosis established
that key/profile refusals occur before a native contract is emitted. Corrected
assertions passed using the same fixture; no verifier or trust rule changed.

P1's six library tests and node-process NOT_RUN remain dated P1 evidence.
P2 records its actual node invocation, fresh genuine owner-proof fixture,
focused independently pinned refusals, DATA presentation checks, provenance,
preserved failure and bounded review in support
`reports/CEC-DPoS/S11-P2/SUMMARY.md`. Fixture pins are
explicit test inputs, not operational distribution infrastructure. Existing
profile-loader/native-lifecycle coverage is reused without repeating its matrix.
No chain or timing override is required.

Simplification: reuse the fixed verifier through one factory and one private
projection, keeping the two report contracts distinct. Dependencies, lockfiles,
profiles, trust/admission and economic rules remain unchanged. OPEN-22 gains only
this initial native-binding evidence; OPEN-23 policy remains separate.
OPEN-10/20/21 remain open, L01 observation-only, Z1/Z2 UNRESOLVED, jail/unjail and
Treasury payout disabled. Whole S07–S11/testnet remain unqualified. No native
network, signed replay, provider/wallet campaign, main merge or public activation
is selected. P2's dated stop boundary was before S11-P3/S12.

## Historical P4 original result — 2026-11-11

This paragraph records the original attempt's endpoint, before F1/F2 completion
in the current map above. P4 implemented the explicit ordinary-node route in the
[service contract](dpos-s11-local-service-entry.md#p4-implementation-and-retained-reopen-blocker).
Focused checks, held-slot resource preflight and actual three-node creation
through F=2 are evidenced. Retained reopening is **BLOCKED**: unchanged writer
replay requires live native evidence RPC before the stopped engine can restart.
Actual no-create invocation refused `Ledger(NativeEvidence(Incomplete))`.
Reopened state, fresh C3/signed H4 and strict replay remain **NOT_RUN**; the two
earlier setup/collector failures and the one original fixture remain retained.
Neither accepted audit is changed or promoted to operational readiness. P4 stops
before S11-P5/S12 and whole-slice nonqualification remains.


## Historical P4-F1 result — 2026-11-11

This paragraph records F1's endpoint before F2, not current combined acceptance.
P4-F1 explicitly adds retained-only `--reopen-native-history`, using the same
pinned native verifier only for authenticated Stage replay while every live
ledger/prepared checkpoint keeps RPC. On the original F2 instance, stopped stores
and real tip seen commits authenticated; all three retained writer opens and live
RPC isolation passed. The one-use F1 allowance expired during construction checks
before actual services/native continuation. Full P4 acceptance remains BLOCKED;
C3/H4 and strict S2/S3 remain NOT_RUN. See the
[F1 amendment/result](dpos-s11-local-service-entry.md#p4-f1-explicit-retained-history-amendment).
Original P4 failures and reconstructed slot-3 wording remain historical evidence.


## P4-F2 completion — 2026-11-11

P4-F2 completed the bounded closed ordinary-service case across the original P4
startup prefix and F1 replay repair/stopped evidence. Offline corrected refusals
and full construction passed before one 38.691187-second service window. Three
actual services reopened at F2; fresh C3/signed H4, zero native exits, complete
reaping, strict S2/S3 and named-C3/final private comparisons passed. Final floors
and signing maxima were all 4; all captured 1–4 tails were transaction-free.
See the [F2 phase amendment/result](dpos-s11-local-service-entry.md#p4-f2-readiness-live-and-stopped-verification)
and support `reports/CEC-DPoS/S11-P4/FOLLOWUP-02.md`. Historical P4/F1 failures
remain intact; this closes P4's selected acceptance, not broader gates or whole
S07–S11/testnet qualification. Its dated stop was before S11-P5/S12. The subsequent
P5 instruction selected documentation and the prospective [S12-P1 contract](dpos-s12-entry.md)
only; its S12 NOT_RUN/new-session boundary is historical. The later S12-P1 report
and current map above record the implemented bounded F4 exporter result.
S12-P2 constructs only the [S13-P1 contract](dpos-s13-entry.md); S13 remains
NOT_RUN pending a new session and subsequent instruction.
