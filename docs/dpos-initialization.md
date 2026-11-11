# DPoS genesis installation (S04-I1)

**Historical S04-I1 scope.** The implementation/admission and unfinished-feature
statements below describe that slice, not the current DPoS inventory. Later
implemented behavior and bounded evidence are reconciled in the
[current S11 audit/service map](dpos-s11-entry.md) and the
[S12 stopped-history exporter](dpos-s12-entry.md). These link the bounded
implemented results and their native-only limits; the prospective
[S13-P1 rotation mode](dpos-s13-entry.md) remains NOT_RUN pending a new session
and subsequent instruction. None adds public-network admission.
Original numerical fixtures and dated evidence below remain unchanged.

This is core initialization/storage integration. Full DPoS/native activation is
NOT_READY. A nonempty DPoS partition always refuses network admission, including
under a NAM local permit. Staking operations, fractional/exposure claims,
redemption, vesting delivery, slashing, rewards, FeeHolding debit, dynamic
certificates and signing-obligation transfer remain unimplemented.

## One authenticated boundary and acyclic identities

`Genesis::authenticate` accepts only `NAMI2`. Independently selected
`genesis::Trust {artifact,proof,policy}` authenticates the complete supplied
artifact before plan decoding. `InitializationTrust` separately pins the
descriptor, including roster and limits. A supplied self-hash or finalizer
cannot select trust. Operators must obtain complete pins from independently
reviewed configuration.

`genesis::build_partitioned` constructs untrusted bytes. `build` uses that same
format with an empty plan for ordinary NAM. There is no all-liquid DPoS admission
route or legacy conversion. The exact dependency order is:

1. Selected bootstrap/network, native precision0, complete supply/registry and
   allocations, campaign/rules/cutoff, finalizer, custody classes, self-bond
   minimum and schedule; compiled monetary/owner-proof and selected policy IDs.
2. Registration context hashes those declarations. Stable pool ID derives from
   network and initial admin key. Separate strict Ed25519 administration and
   consensus-key-possession domains cover economics and financial commitment.
3. Accepted canonical registry root enters the instruction context. Genuine
   knowledge proofs of the NAM owner secret bind each exact allocation/revision
   and instruction. Every adopted revision verifies; highest revision wins.
   Duplicate/equivocating revisions, duplicate legs and overflow refuse.
4. Finalizer signs the closed adopted set, including owner proofs. This proves
   adoption, not global receipt, cutoff timing or absence of withheld input.
   Complete-artifact trust remains the initialization authority.
5. Reconstruct disjoint dispositions, backing, rights and initial selection;
   derive deterministic liquid notes/root, then final genesis and artifact IDs.
6. Independently pin the descriptor; outer configuration binds operation context
   and descriptor. Instructions never sign their own final proof/signature,
   generated note or final genesis hash.

The initialization-only owner relation ports S03's knowledge semantics and
existing Poseidon primitive. Its profile hashes its actual source, note primitive,
crate manifest and root lock. It does not depend on the experiment or S02 claim
profile. The ordinary NAM relation, token policies and fee mechanism are unchanged.

## Value locations and initial rights

Public150T and PeerLync50T reconcile to exactly200T issued atoms. The full-size
fixture assigns public recipients30T as liquid27T/bonded3T, inventory120T as
liquid, and PeerLync50T as liquid4T/bonded1T/locked45T. Thus151T notes +4T
protocol bonded backing +45T protocol locked backing =200T. An explicit1000
liquid allocation funds the payment from within27T. Tokens keep independent
precision and records. Future800T stays unissued; subsidy and fee counters start0.

Initial entitlements contain full `u64` amounts, allocation, owner, pool/role,
plan-bound unique identity and a false consumed marker. Checked `u128` pool
sums reconcile backing. Rights are not additional balances. Initial selection
recomputes whole-atom power, self-bond compliance and top32 with stable-ID ties.
That projection conveys no dynamic consensus authority.

Financial attribution uses a signed genesis-only commitment to public allocation
owner and pool. Genesis ownership was already public; the association with its
pool/self-bond adds public metadata. No private authority-tree salt, spending
secret or runtime claim is exported. This does not select lifetime privacy.

Locked45T has an authenticated owner/grant identity, origin/positive interval,
45 tranches of1T and eligible/released/redeemed counters and amounts starting0.
The height watermark starts at the selected origin; it does not prove a native
observation of that height. It supplies neither ordinary leaves nor stake. Fixture
origin10/interval172800 are selected test data, not an approved block clock.
There is no release/redemption API; released DATA alone would not deliver money.

Inventory's no-staking mandate is adopted preparation custody policy; transferred
inventory is ordinary CEC. Bootstrap registrations support sequence0 and current
commission below both initial/maximum ceilings, with distinct initial/maximum
values permitted. Updates/retirement refuse explicitly. This bootstrap scope
selects no lifetime commission ratchet. Codec bounds are supported input bounds,
not mainnet economic rules.

## Persisted state and remaining consumers

Canonical protected bytes include plan/registry/instruction provenance, registered
economics, exact backing, owner rights and vesting schedule/counters. Memory,
state hash, paged head and existing guarded writer retain the bytes or checked
digest. Reopen requires exact agreement with authenticated initialization because
I1 exposes no rights transition. Initialization uses the existing atomic batch;
subsequent heads commit the rights digest. There is no sidecar ledger, second
journal, arbitrary credit/release setter or second fee holding.

Joint protected replay keeps its existing65MiB publication object ceiling.
Its complete-descriptor budget reserves64KiB for bounded metadata and accounts
for JSON byte-array expansion by a factor of4. Unsupported larger joint
descriptors refuse before object publication; no field projection, fallback or
publication-limit increase is introduced. This export boundary can be tighter
than the common paged-state decoder's supported envelope.

A later consumer must atomically consume each current entitlement identity once,
commit its consumed marker/successor and historical exposure, and debit backing
only against an authorized successor right or genuinely delivered note. No such
capability is exposed here. General fractions, slashing lineages, private exposure
and recovery remain separately scoped prerequisites.

Amendment S04-R01 remains: emitted finalized activation commits backing;
intervening exits stay pending until ordinary effective reduction. There is no
immediate-exit override. S01 proposed economics gain no production authority
from initialization. S04-I2/S05 do not start automatically.
