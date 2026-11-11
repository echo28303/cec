# DPoS S11 entry: one offline authenticated NAM genesis audit

**S11-P1 implements this offline audit contract.** The owner selected its
implementation in a new S11 session after S10-P3 construction. The
[S10 handoff](dpos-s10-entry.md) and dated P3 report retain their original
construction-only NOT_RUN scope. This command grants no public-network or signer
activation. S11-P2 and S12 are not selected.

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
S10-P4 or S11. The subsequent owner instruction selected only S11-P1; stop before
S11-P2 or S12.
