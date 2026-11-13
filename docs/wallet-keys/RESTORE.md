# W03 S07 selected-account restoration

The Linux `wallet-accounts-candidate` boundary composes the unchanged
[S06 protected package](RECOVERY-PACKAGE.md) with the existing guarded original-kit
engine and ordinary owner actor. Import remains inactive. This local development
adapter does not recover a writable Catalog or authorize validator signing.

The separate [S09 original-master path](CATALOG-CONTINUITY.md) joins a checked
current-format package to independently retained Catalog continuity. The
historical selection adapter described below keeps its original inactive/local
semantics.

W06–W10 S06 adds a distinct restricted observation opening for supported original
contact payments at the recovered destination. It reuses this original recovery
engine and writer lease; it does not copy source-client approvals into a new
location. Existing destination-local attempted request/receipt and owning records
must survive. Missing client records remain a dependency gap even when financial
history is recovered. Separate exact native review can continue only that original;
unknown/unsupported families and unreviewed siblings remain guarded. See the
[S06 caller contract](GUI-HANDOFF.md#s06-recovered-original-review-caller).

## Selection, recovery and ordinary startup

[`ValidatedRecoveryPackage::select_account`](../../crates/cec-wallet/src/wallet_recovery_package/restore.rs)
requires an actually captured path and its independently intended allocation,
account, native context, owner, association, KitTrust and kit/card digests. It
retains one typed financial leaf internally. An absent account refuses, even
though the common root could mathematically derive its financial descendant.
No raw root, backend or kit export API is added.

`OriginalMaterialization` writes only the exact selected original kit factors
through the existing checked materializer. It supplies owner-side coordinators
under original-device denial; it establishes no readiness or writer authority.
`TrustedRestoreExecution` independently supplies immutable executable pins,
selected destination/coordinator, public genesis, original clock and deadline,
and private staging/checking directories. Package data cannot choose execution
paths, helpers or transport. Checking scratch is outside financial restored state.

`SelectedRecoveryAccount::restore` and exact `resume` compose the original engine.
The finite W03 routes are `.local/w03-s07/{r1,r2}/restored/{p,q}`. The original
public native binding names both destinations and the selected P/Q owners.
Profile, attempt, destination, kit history, coordinator and owner must agree.
The engine retains its durable incomplete guard, original-input equality,
authenticated archive/discovery/history, FENCE/current successor checks, full
mixed ordinary inventory/private-state audit and normal disk reopen.

The exact recovered financial seed, NAM owner and native context are checked
against the selected root/path while the store is held, before readiness and
after the engine's actual disk reopen. `RestoredAccount` is opaque. Subsequent
selected startup authenticates the original package/material association and
checks the actual held store again through the normal sole financial actor.
Legacy unselected startup and the original S03 setup path refuse these restored
directories. No original setup request or setup secrets are fabricated.

Ready files, imported metadata and observed store contents do not replace fresh
provider authority, writer/currentness, guard, identity or ordinary startup checks.
Missing dependencies leave the affected account guarded. An unresolved operation
retains its reservations, original candidate, proof, request and deadline.

An imported coordinator may retain only the local journals after its original
FENCE. This finite S07 case authenticates that FENCE and the complete fresh
provider history, checks each retained journal's actual ordinal and contiguous
successors, and preserves pending-journal quarantine. It does not reconstruct
missing original-device journals or renumber a retained request. Restarted
coordinators compare all three imported factors before using the existing
protected-control rebind to the exact restored paths.

Receive/change discovery retains the original signed provider-client pin and
the selected package's imported P/Q discovery scopes. After the full current
capacity and authority check, it routes the request through the original
worker's existing endpoint descriptor only when its bytes exactly match the
imported descriptor. The original worker authenticates the original context
and both signed provider scopes. The separately bound same-run artifact
correction selects the server and embedded coordinator executable; it does not
replace a protected client pin or grant a new FENCE, package scope or financial
authority.

## Old capture, explicit latest capture and per-account reuse

The old-only API selects P from its actual one-account capture. Its captured
generation is known; later account completeness and count are **Unknown**.
No scan of derivations, service hints or public genesis credits authenticates a
later Catalog. The latest package must be explicitly introduced and independently
validated before it supplies Q's original factors.

`SelectedRecoveryAccount::adopt` compares the exact original allocation/account,
native owner/context, association, original KitTrust and kit/card/material bytes
and summaries. It carries forward the prior restore destination/report; it does
not open the store or refresh authority. Aggregate digest and generation may
differ. Changed P factors refuse adoption without invalidating the prior result.
Successful reuse neither calls the restore engine nor takes another FENCE.
`RestoredAccount::start` performs the fresh current-authority and actual-store
checks. After process restart, `bind_existing` authenticates imported originals
and completes an ordinary start/stop before returning the account handle. Q has
its own guarded restore and reopen. Combined latest coverage is ready only when
both accounts have actual successful current results.

## Finite native integration

[`wallet-w03-s07.py`](../../scripts/wallet-w03-s07.py) composes the maintained
native lifecycle and history controller. The staged fixture first derives only
the necessary public financial points, allocates/protects P, then saves and checks
the real one-account package. Only afterward does it allocate Q using the actual
current generation and create Q's independent wrapping/delivery/contact/backend
material. Immutable per-account plans preserve P's original kit and service
terms when Q's authenticated route is added. No general live routing service or
replacement campaign engine is introduced.

The coordinator has three finite modes: original staged provisioning, independent
provider services only, and a selected owner coordinator using imported factors.
Original actors/coordinators stop at loss. Every restore, ordinary reopen and
subsequent owner helper runs in an empty filesystem namespace with only explicit
package/opening/intended inputs, public initialization, pinned executables and
libraries, selected transport, and private recovered destinations. A private PID
namespace and procfs deny host-process root aliases. Original financial files,
catalog/root input, private provider archives/databases and broad source paths
are absent. Independent validator/provider/public-history services remain explicit
external dependencies; network transport stays available for those services.
Each recovery phase launches its selected owner coordinator as a child in that
same private PID namespace, preserving the transport's same-UID, positive-peer-PID
check. It reaps those children when the phase ends. A sibling private namespace
cannot satisfy that check and is not an allowed fallback. Recognized partial
restoration resumes the exact original inputs through the existing engine; it
does not clear the destination or create another restore identity.

The one journey has two mixed transfers, each with CEC fee 1: original P sends
37 CEC/37 NAM to offline Q; recovered Q sends 35 CEC/35 NAM to recovered P.
Q's pre-payment original kit must discover the later notes through supported
service/history dependencies. Actual proof inputs must consume the recovered
incoming value in both assets. The ordinary-liquid accounting contract is:

| Cut | P CEC/NAM | Q CEC/NAM | Cumulative fees |
| --- | --- | --- | --- |
| Initial | 1000 / 700 | 30 / 0 | 0 |
| Incoming complete | 962 / 663 | 67 / 37 | 1 |
| Onward complete | 997 / 698 | 31 / 2 | 2 |

Cumulative fees are derived from the two authenticated payment proofs and must
equal authenticated staking fee funding. After DPoS block funding, the current
unallocated fee holding is zero; it is not the historical fee total.

The actual onward queue reply is suppressed after proof/outbox/protection.
Every native write uses the maintained controller handoff for authenticated
financial epoch readiness, clipped by its recorded parent. Inside the loss
sandbox its inherited channel retains UID, nonce/sequence and deadline checks;
the host PID is kernel-hidden. The descriptor is closed on helper execution.
This scheduling channel does not replace native or provider authorization.
The sender closes, normally reopens and queries that exact original operation
first. Only an authentically incomplete original may continue. One eventual
transaction/fee, unchanged candidate/proof/input lineage, actual recipient/change
receipts and a matching authenticated cut with signed successor establish the
result. The final Q balance does not prescribe a particular change-output amount.

## Bounds and evidence

The original 10,800-second live deadline starts before any fresh fixture identity
or initialization. Final 600 seconds are reserved for cleanup. Code, focused
checks, bounded review, immutable artifact selection and pure profile/path/denial
probes precede the clock. The exact generated public context is then validated
by the selected frozen wallet before service/enrollment admission inside the same
budget. Existing operation ceilings and signed service terms remain unchanged.
Only a diagnosed, corrected prefinancial r1 failure permits r2, under the same
deadline. Financial/recovery admission forbids a new campaign or identity reset.

The owner separately authorized one 3,600-second continuation of retained r2,
with its final 600 seconds reserved for cleanup. The explicit
`retained-continuation-01.json` selection preserves the original deadline record
and binds the original runtime/native context, P FENCE and completed incoming
candidate. It permits the same P delivery resume, or the remaining onward step
after both actual restores/reopens pass and before any onward approval. The
latter reuses the completed restores and the already recorded onward parent.
Both require matching immutable owner/coordinator selections and exact retained
state. Controller, owner and readiness handoff independently check the same
absolute bounds; restarting does not renew them. Coordinator and readiness
checks share the selection validator without loading another wallet or profile.
This changes invocation watchdogs only. Original signed provider/financial
terms, actual clock, currentness, private history and guards remain enforced.

Final intake performs no intermediate snapshot reopen. Accounting snapshots its
already verified P owner and opens Q once at the same authenticated cut; it still
checks both identities, proof/input joins, balances, fees and signed successor.
The actual restoration and lost-reply disk reopens remain required.

The provider prerequisite is the focused `d16a5a8` implementation or a verified
successor. Current main permits up to 64 objects within the same 64 MiB payload,
still at most 8 MiB each, with a 67,132,496-byte maximum framed response. The
retained S07 native journey used the earlier eight-object bound; merging the
successor does not change that historical execution claim or its frozen pins.
Scalar bounds, fresh complete audits, unrequested corruption detection, per-item
authorization, exact receipts, retirement checks and WAL durability remain.
Provider and consuming coordinator/source-including workers must match the
selected source before enrollment.

Execution results and limitations belong in the single support report
`reports/CEC-W03/S07/SUMMARY.md`; this specification alone is no execution claim.
Physical provider independence, service/roster expiry, complete offline recovery,
automatic future-account discovery, consumer/hardware custody, writable Catalog
recovery, staking/swaps migration and public activation remain outside S07.
S08 is not started by this adapter or controller.

Simplification: reuse the existing package, kit checker/materializer, guarded
restore, native replay and sole owner actor. The added boundaries are selected
account identity and finite staged service routing; there is no second recovery
engine, mutable imported allocator or separate workflow journal.

## W06–W10 S09 recovered writer use

Recovered account custody and account writer authority remain separate. The
Linux/password host can acquire the genuine recovered endpoint, explicitly
enroll it with an independently authenticated spending import, and reopen the
retained relationship on subsequent use. The existing shared coordinator handles
both recovered holder and recovered destination directions. A recovered
`SelectedOwner` substitute is never constructed.

`RecoveredMasterWallet::recovered_shared_start_preview` obtains or reconciles
technical readiness, then previews the existing recovered Start policy against
the actual history, writer and complete owning census. Fresh local Start consent
is still required; readiness never issues financial Continue. Paused sources,
pending originals/reservations and incomplete or unknown work refuse handoff.
Lock/configuration changes invalidate admission and late publication without
rolling back an already committed technical transition.

Cold use reopens the original local enrollment and selected handoff operation.
It must authenticate current provider state without a new FENCE or Catalog
allocation. Metadata synchronization, saved-copy postponement and Known Access
rows do not grant or gate account writer readiness. See the
[backend contract](W06-W10-BACKEND.md) and scoped S09 report for actual executed
platform/method coverage; imported-account general recovery remains separate.
