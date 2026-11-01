# Fixed-four local native financial integration

S05-P5 connects the existing [all-four financial handover](dpos-financial-handover.md)
to the maintained native node. It is an explicitly permitted development profile,
`cec-network-dpos-s05-p5-local-v1`, with a distinct rules identity and exactly four
fixed positive identities. P3 remains reward-only, P4 remains core-only, and
default/public startup and weighted Resolve/Recover remain closed.

The permit binds the complete descriptor, genesis, proof/resource identities,
native engine configuration, engine/guard/observer artifact hashes, every
CEC/consensus/transport/pool mapping and loopback endpoint. Managed startup verifies
the immutable executable objects once for that startup. The node independently
checks its permit, original identity and guarded state. A permit or a controller
cannot appoint a different consensus roster.

Only ordinary native Transfer and the fixed genesis cohort's delegation Adopt
and RequestExit are admitted. Genesis is native-only. Asset controls,
contributions, swaps, other staking actions, operator exits and weighted recovery
refuse before they can become financial intents. All admitted candidates retain
the ordinary genuine proof, owner authorization, resource and monetary checks.

## Data transport and durable authority

The existing owner-private bearer-authenticated loopback `/v0` control surface
has a strict `dpos_p5_control` action envelope. It exposes status, read-only
candidate knowledge, seal, bounded upload/install/release, exact phase voting,
and receipt submission. It cannot edit a ledger, supply a roster/checkpoint,
sign an arbitrary message or set readiness.

Reports include every required dependency byte. Manifests and completions use one
bounded staging slot, 64 KiB chunks, an exact declared length, order, record type
and SHA256. The existing HTTP frame limit must fit a chunk before startup. Partial
or mismatched records cannot install; a restarted process may upload the same
record again. Full writer authentication, installation and durability precede an
acknowledgement. Every signer must install its own exact seal, and release requires
four distinct valid acknowledgements and the writer's own retained installation.

P4's 64 local/256 union/eight-transition domain and dependency/manifest bounds
remain in force. The existing supported 64 GiB writer journal allowance is selected
for P5 only; ordinary defaults are unchanged. Writers reserve completion and finite
native-progression credit before optional origins. Status reports actual reserved
and configured bytes. Upload staging confers no financial authority.

## Consensus, signing and continuation

Native health, local financial readiness and handover progress are separate.
Consensus, rewards, H+2 updates, historical receipts and authenticated effects do
not wait for financial handover. Handover/history controls remain usable while new
financial signatures are paused. The common ledger is the only monetary consumer;
local collection progress never enters proposal validity or application hashes.

New Reserve/Publish and carried continuation require current released financial
authority. The serialized writer rechecks exact durable votes before cached or
outbox return; transport rechecks after asynchronous handoffs. A seal preserves
old signatures as evidence while closing their use as new signing responses.
Live candidate verification uses bounded admission workers; committed replay uses
the consensus verification lane.

An old Reserve certificate remains byte-identical. `continue_financial` records a
separate target-authority intent for the same candidate and proof. Mixed
old-Reserve/new-Publish receipts resolve both authenticated historical authorities.
An overtaken completed transfer stays closed until its next qualified handover;
the eight-transition limit cannot be bypassed by resetting keys or journals.

## Synthetic journey and limits

The private P5 driver reuses the lab supervisor, immutable role set, native
initializer, observer and deterministic replay. Fresh A/B/C/D identities begin
with bonded powers proportional to 70/10/10/10; genuine finalized delegation exits
at A/C/D leave their operator bonds positive and make B sufficient. Before the
transfer only A reserves T. B learns T's exclusion through the authenticated
handover, then must reject independently proof-valid conflicting U before T
settles. T retains its original 1000 input, outputs 100/893 and fee7.

Acceptance requires original low-power participant restart after installation and
before ack delivery, exact ack retry, native T inclusion, once-only effects and
fees, four-node replay and all-pool accounting at actual F authenticated by F+1.
The stopped terminal tip is a separate observation. Private fixture-held output
openings establish no PNDR protection, recipient import or clean-device recovery.
No private-delivery gate is removed. Actual acceptance and retained failures are
recorded in the single S05-P5 support summary.

Collected fees are the unallocated balance. That balance is zero after the common
staking consumer funds the fee once; the transaction record and historical funded
fee counter retain the seven atoms. Historical funding counters are sources, not
additional balances. Reconciliation includes converted delegation exit reserves,
unconverted operator entitlements and commission credits, liquid value and the
protected locked partition.

This finite all-four barrier can stall financial signing while consensus advances.
It establishes no mainnet financial liveness, membership/key replacement,
arbitrary staking lifecycle, commission materialization or BFT availability policy.
S04-R01/P01, S05-R01, commission ownership and retained signing-history guarantees
remain unchanged.

The implementation reuses the P3 supervisor and P4 writer instead of adding a
second ledger, signing journal or coordinator service. Data assembly stays in the
existing lab helper. No useful safety check can be removed at these distinct
trust boundaries.
