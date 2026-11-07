# W03 S05 independent account observation

The Linux headless observer composes the unchanged [S04 package](ACCOUNT-VIEW.md),
a separately pinned read helper, genuine public history replay, and one encrypted
private cache. Its library and executable depend on `cec-disclosure`, never the
financial wallet. S05's actual native evidence and publication status are recorded
in the support repository's `reports/CEC-W03/S05/SUMMARY.md`.

## Independent trust and read authority

`account_observer::Observer` receives the independently approved owner, native
context and complete package digest, the separate age recipient identity, immutable
crypto/scope/reader helper pins, and independently initialized `ApplicationGenesis`.
Native package genesis is the ledger's genesis hash; the public replay also checks
the distinct engine-genesis SHA. NAM payload context is compared to the independently
loaded NAM descriptor. Opening a ciphertext is DATA until `verify_receipt` accepts
its ordinary Transfer output in genuine `VerifiedReplay` through F=R−1.

The new mailbox `account-view-reader` gets only the seed-free four signed scopes,
exact provider identity-to-socket mappings, authenticated prior floors, a fresh
random request identity, and finite limits. It issues only HEAD, PAGE and GET.
Its offline `verify` role reuses actual Enrollment, Head, Verifier, Floor and GET
verification on retained signed evidence. The descriptor-pinned Rust adapter returns
an opaque `AuthenticatedRead`, bound to both exact request and evidence digests.
A cached report or a caller-supplied boolean cannot construct that result.

Each scope is verified from sequence zero to its authenticated fixed head. A Floor
is a rollback/fork constraint, never a resume cursor. Page challenges derive from
the fresh request and operation index. GET must match the catalog's complete signed
receipt bytes as well as provider/namespace/query/hash/length. Failure domains have
independent chains; their counts and tails need not agree. The owner-local original
reader retains its strict fixture-root gates and is not used by the observer.

The adapter defaults to a 90-second network budget, clipped by its enclosing
operation, maximum120 seconds. Offline verification and pure S04 helpers retain
30-second caps and the same enclosing deadline. Requests are at most64KiB;
evidence at most4MiB, with at most512 events and128 fetched objects per selected
bounded poll. Reads, writes, connects, aggregate response bytes and child cleanup
are bounded. Hitting a limit reports a gap rather than complete coverage.

## Catalog progress, gaps and receipts

Signed object receipts carry length and digest but no semantic type. The current
ND1 frame is exactly2,048 bytes. Other signed lengths are recorded outside this
frame-size scope without fetching large archives. Current-size objects must pass
exact GET authentication and `pndr_nd1::parse_frame`; a failed authorized opening
remains unresolved because Delivery and Recovery share the visible framing.
Successful opening must match account, role, native/NAM context and payload
association before independent receipt verification.

Catalog progress, per-object outcomes, received notes and spent knowledge remain
separate. A fully authenticated prefix can commit alongside unavailable GETs,
unopened candidates or missing history. Failed catalogs never advance their
previous authenticated floor. Repeated polls and provider copies deduplicate exact
transaction/output/commitment/height/position identities, preserving the first
receipt's original cut. A later complete scope result replaces that scope's gap
inventory; it never deletes previously accepted notes. Exact scope outcomes and
accepted floors remain visible after restart, including Unavailable, Refused,
Incomplete, KnownRollback, KnownFork and Limit.

Outputs expose integer amounts and full asset IDs, role, transaction/output,
commitment/location, receipt cut, original proof cut and later observation cut.
Without a composed Nullifier proof, spent knowledge is UNKNOWN. These are selected
ordinary-transfer observations, never available balances, total wealth, all-origin
coverage, current spendability or a globally latest checkpoint.

## Authenticated private cache and replacement

`observation_cache::ObservationCache` uses a separate caller-supplied zeroizing
32-byte secret, XChaCha20Poly1305 and a fresh24-byte nonce. It does not derive this
secret from any financial root, account seed, delivery seed or package key. The
strict `CECW03O1` envelope authenticates purpose/version, owner, all native context
fields, independent initialization state hash and selected package digest.
The bounded `CECWOEV1` evidence snapshot contains protected package bytes, exact
reader requests/responses and original control inputs, not serialized opaque
verifier types or status authority. Maximum32MiB holds at most16 polls,8 explicitly
approved packages,128 controls and512 distinct receipts; exceeding a bound refuses
without resetting state. This is a finite headless candidate, not a background
scanner/database or an automatic retry queue.

Create and reopen are distinct. Missing/corrupt/wrong-key/wrong-identity state
refuses; it cannot become an empty observer. The caller holds one exclusive writer
lease. Owner/mode/no-follow/inode checks protect the private directory and selected
file. Publication validates the complete candidate, writes encrypted temporary
bytes, synchronizes, atomically selects, synchronizes the directory, then publishes
usable memory. A preselection failure preserves accepted state. Uncertain selection
invalidates the handle; reopen authenticates and resynchronizes the actual selected
snapshot before use. A real child-process interruption covers the rename-to-parent-
sync window in the focused tests.

Reopen imports each retained approved historical package, rechecks catalog evidence,
opens its retained frames, rebuilds actual receipt/control/later-spent results from
independently replayed public histories, and checks retained prefix continuity.
Historical packages only support their retained evidence; new requests use exactly
the currently selected package. Explicit same-account/context replacement requires
the expected prior digest and independently approved complete new digest. Package
ciphertext and cache state are selected together, with no authority union. Invalid
updates leave prior state usable; selection uncertainty requires reopen. Unsupported
rotations still refuse under S04's original generation1 grammar.

Known catalog/history floors detect rollback relative to retained progress. Whole-
directory rollback or cloning cannot be detected without independent freshness
information. Copied delivery/read credentials cannot be revoked by replacement.
Consumer key custody, cross-platform confinement and recovery packaging remain open.

## Original proof and later observation

`observe_later_spent` accepts an opaque original `AuthenticatedControl` in Nullifier
mode, the independently selected record/genesis and a later genuine replay. It
reverifies the same receipt identity and checks original inclusion, exact F/state
hash and R/anchor hash within the later prefix. It resolves the proven nullifier
through the complete ledger spend index and the shared applied-location/actual-
CommittedPayment/full-nullifier-membership join. Consumption only at the replay
anchor R remains unspent at F=R−1. A separate immutable result retains both original
proof binding and later receipt/status. Bare N, decoded attachments, low-level
proof tokens and report strings cannot substitute for the original composition.

Directly verifying an old attachment at a changed cut remains invalid. Cache
restart first verifies each attachment at its own exact original cut/challenge,
then reconstructs later status. No later-cut proof is generated to replace it.
Owner approval uses the existing explicit Nullifier preview and120-second job,
selected from the two already observed CEC records. Publishing a nullifier enables
ongoing spend linkage; it is not evidence of historical possession at the cut.

## Executable and exact local journey

`cec-account-observer COMMAND CONFIG.json` implements create, poll, reopen, observe
and replace with strict bounded configuration. It takes explicit helper SHA pins,
public profile/genesis/config/permit/history, provider mapping, private package/
recipient/cache-key paths and an absolute operation deadline. Secret inputs use
owned0600 regular files beneath owned0700 parents. Reports contain sensitive
selected receipt metadata and stay private.

`scripts/wallet-w03-observer-sandbox.py` confines the executable and restarts with
unprivileged user/mount/PID/network/IPC/UTS namespaces, a private read-only `/proc`,
explicit pinned regular-file mounts, individual provider socket aliases and one
writable `/viewer` directory. Its probe checks denied original root/owner/catalog/
recovery paths, process aliases, inherited descriptors, positive inputs and restart.
It never mounts a host/repository/fixture ancestor. The exact S05 controller uses
this boundary before financial approval, with actual provider pin authentication.

The authorized `wallet-w03-s05.py` journey uses fresh exact r1 (conditional r2 only
before any financial approval/effect), four validators, five-block epochs and one
original7,200-second live deadline including initialization and cleanup. P starts
CEC1000/NAM700; Q starts CEC30/NAM0. With Q offline, P sends5+5 then7+7, fee1 each,
with P-only change intake. One unchanged Q package independently discovers four
outputs. Q then normally imports them, explicitly approves both incoming CEC
Nullifier proofs at their original cuts, and sends P CEC35 fee1. Outlay36 exceeds
original30, requiring an observed incoming CEC input. Actual candidate inputs and
change are checked; final Q total6 does not prescribe change6. Q change remains
UNKNOWN absent its own proof. Final account totals are P1021/688 and Q6/12 with
three CEC fees, established separately through ordinary owner accounting.

The private live deadline is created only by fresh r1 preparation. Retained run,
phase and conditional r2 entry points refuse a missing, expired or changed clock.
The diagnosed pre-payment continuations used for the completed S05 run remain
in its source commits and private correction records; their one-use command modes
are removed from the maintained driver. No new run or payment follows from those
historical records. Catalog event counts and stored object counts are distinct;
the initial receive inventory check counts authenticated objects.

Driver final-cut labels use the owner accounting replay's actual F=R−1. The
independent observer's receipt, original-proof and later-observation cuts remain
separate. An ignored observer test can verify genuine original proofs and four
refusal classes from a separately copied encrypted cache and public histories;
it neither opens the live cache nor makes provider or financial requests.

Provider binaries carry the focused d711a1b9/9c89aef corrections, retaining fresh
locked audits, corruption checks, response bounds, authorization, accounting and
WAL durability. Exact owned in-flight native/network Query can defer with
TransportBusy before redundant refresh; it supplies no financial success. An
attempted transfer is queried and validated before any original continuation;
UNKNOWN remains query-only. Stale owned IPC refuses before expensive startup.

S03/S04 state and original deadlines remain retained. S05 adds no staking, swap,
restore, FENCE, public admission or real-fund operation. The handoff to **S06 —
Protected portable recovery composition** includes the independent package
recipient/cache key, operational credential inventory and stated coverage limits;
S06 execution is not part of S05.
