"""S01 exact economic reference. Synthetic assertions are not consensus evidence.

PROPOSED: separate-source largest remainder; lineage-specific historical principal
liability; exact, owned rational entitlements against one integer model escrow.
No wire types, cryptography, real holding debit, persistence or native engine.
"""
from copy import deepcopy
from dataclasses import dataclass, field
from fractions import Fraction
from functools import wraps

U64 = (1 << 64) - 1
U128 = (1 << 128) - 1
GENESIS = 200_000_000_000_000
REWARD = 4_000_000
PAYING_BLOCKS = 200_000_000
SUBSIDY_CAP = 800_000_000_000_000
LIFETIME = 1_000_000_000_000_000
WEEK = 7 * 24 * 60 * 60
EVIDENCE_AGE = 6 * 24 * 60 * 60


class Refusal(ValueError):
    """A model transition was refused with its complete prior state retained."""


def require(condition, message):
    if not condition:
        raise Refusal(message)


def uint(value, maximum=U128, positive=False):
    require(type(value) is int and (1 if positive else 0) <= value <= maximum,
            "integer boundary")
    return value


def rational(value):
    require(type(value) in (int, Fraction), "exact rational required")
    return Fraction(value)


def allocate(amount, powers):
    """One largest-remainder primitive; stable pool ID breaks exact ties."""
    uint(amount)
    require(bool(powers) and len(dict(powers)) == len(powers), "empty/duplicate authority")
    total = 0
    for pool, power in powers:
        require(type(pool) is str and bool(pool), "pool identity")
        total = uint(total + uint(power, U64, positive=True))
    quotas = {pool: Fraction(amount * power, total) for pool, power in powers}
    result = {pool: quota.numerator // quota.denominator for pool, quota in quotas.items()}
    left = amount - sum(result.values())
    order = sorted(result, key=lambda pool: (-(quotas[pool] - result[pool]), pool))
    for pool in order[:left]:
        result[pool] += 1
    return result


def transition(method):
    """Small in-memory rollback, explicitly not durable/crash atomicity."""
    @wraps(method)
    def apply(self, *args, **kwargs):
        prior = deepcopy(self.__dict__)
        try:
            self.check()
            result = method(self, *args, **kwargs)
            self.check()
            self.measure()
            return result
        except Exception:
            self.__dict__.clear()
            self.__dict__.update(prior)
            raise
    return apply


@dataclass(frozen=True)
class Block:
    context: str
    identity: str
    height: int
    time: int
    powers: tuple
    finalized: bool = True


@dataclass
class Pool:
    operator: str
    rate: Fraction
    minimum: int
    tombstoned: bool = False


@dataclass
class Position:
    owner: str
    pool: str
    value: Fraction
    shares: Fraction
    status: str = "bonded"
    mature_at: int = 0
    liability_until: int = 0
    bases: dict = field(default_factory=dict)


@dataclass(frozen=True)
class Deposit:
    owner: str
    pool: str
    amount: int


@dataclass(frozen=True)
class Plan:
    height: int
    time: int
    deposits: tuple
    changes: tuple  # (position ID, destination or None, original pool/shares)
    powers: tuple


@dataclass(frozen=True)
class Evidence:
    context: str
    validator: str
    height: int
    key: str
    category: str
    identity: str
    valid: bool = True  # explicit synthetic cryptographic-validity predicate


@dataclass
class Event:
    reference: Evidence
    collected: bool = False
    amount: Fraction = Fraction(0)


class Model:
    def __init__(self, liquid, *, context="synthetic-S01", precision=0,
                 paid_count=0, issued_subsidy=None, effective=()):
        require(precision == 0 and type(precision) is int, "native precision0")
        require(type(context) is str and bool(context), "context")
        uint(paid_count, PAYING_BLOCKS)
        expected = paid_count * REWARD
        issued = expected if issued_subsidy is None else uint(issued_subsidy)
        require(issued == expected, "subsidy counter mismatch")
        self.context = context
        self.paid_count = paid_count
        self.issued_subsidy = issued
        self.liquid = {owner: uint(value) for owner, value in liquid.items()}
        self.external = GENESIS + issued - sum(self.liquid.values())
        uint(self.external)
        self.escrow = 0
        self.treasury = 0
        self.treasury_carry = Fraction(0)
        self.pools = {}
        self.positions = {}
        self.used_ids = set()
        self.pending = {}
        self.requests = {}
        self.effective = tuple(sorted(effective))
        self.blocks = {}
        self.holdings = {}
        self.consumed = set()
        self.collected_fees = 0  # history, never spendable backing
        self.results = {}
        self.plan = None
        self.last_snapshot = -1
        self.history = {}  # (validator,height) -> (time,historical key)
        self.events = {}
        self.evidence_seen = {}
        self.batches = {}
        self.time = 0
        self.height = 0
        self.fixture_closed = False
        self.max_numerator_bits = 0
        self.max_denominator_bits = 0
        self.check()

    def check(self):
        uint(self.paid_count, PAYING_BLOCKS)
        require(self.issued_subsidy == self.paid_count * REWARD <= SUBSIDY_CAP,
                "subsidy counter mismatch")
        require(GENESIS + self.issued_subsidy <= LIFETIME, "lifetime cap")
        for amount in [self.external, self.escrow, self.treasury, self.collected_fees,
                       *self.liquid.values()]:
            uint(amount)
        require(sum(self.liquid.values()) + self.external + self.escrow + self.treasury
                == GENESIS + self.issued_subsidy, "asset conservation")
        entitlements = sum((p.value for p in self.positions.values()), Fraction(0))
        require(entitlements + sum(d.amount for d in self.pending.values())
                + sum(self.holdings.values()) + self.treasury_carry == self.escrow,
                "entitlement/backing reconciliation")
        require(0 <= self.treasury_carry < 1, "treasury carry")
        require(sum((e.amount for e in self.events.values()), Fraction(0))
                == self.treasury + self.treasury_carry, "penalty source reconciliation")
        for pool in self.pools.values():
            require(0 <= pool.rate <= 1, "fixed commission")
            uint(pool.minimum, U64)
        for p in self.positions.values():
            require(p.pool in self.pools and p.status in ("bonded", "exit"), "position")
            require(p.value >= 0 and p.shares > 0, "negative backing/invalid shares")
            require(all(b >= 0 for b in p.bases.values()), "negative exposure")
        require(set(self.positions).isdisjoint(self.pending), "duplicate claim")
        require(set(self.positions) | set(self.pending) <= self.used_ids, "claim identity")
        require(all(k in self.positions for k in self.requests), "orphan request")
        if self.effective:
            allocate(0, self.effective)

    def measure(self):
        fractions = [self.treasury_carry]
        for p in self.positions.values():
            fractions.extend([p.value, p.shares, *p.bases.values()])
        fractions.extend(p.rate for p in self.pools.values())
        for n in fractions:
            self.max_numerator_bits = max(self.max_numerator_bits, n.numerator.bit_length())
            self.max_denominator_bits = max(self.max_denominator_bits, n.denominator.bit_length())

    def backing(self, pool, status="bonded"):
        return sum((p.value for p in self.positions.values()
                    if p.pool == pool and p.status == status), Fraction(0))

    def shares(self, pool):
        return sum((p.shares for p in self.positions.values()
                    if p.pool == pool and p.status == "bonded"), Fraction(0))

    def self_bond(self, pool):
        return sum((p.value for p in self.positions.values()
                    if p.pool == pool and p.status == "bonded"
                    and p.owner == self.pools[pool].operator), Fraction(0))

    def deferred_power(self, pool):
        return self.backing(pool) - dict(self.effective).get(pool, 0)

    def _now(self, now):
        uint(now, U64)
        require(now >= self.time, "backdated finalized time")
        self.time = now

    def _new_id(self, identity):
        require(type(identity) is str and bool(identity) and identity not in self.used_ids,
                "consumed/duplicate claim identity")
        self.used_ids.add(identity)

    def _position(self, identity, owner):
        require(identity in self.positions, "unknown/consumed claim")
        p = self.positions[identity]
        require(owner == p.owner, "owner authorization")
        return p

    def _price(self, pool):
        backing, shares = self.backing(pool), self.shares(pool)
        if shares == 0:
            require(backing == 0, "backing without shares")
            return Fraction(1)
        require(backing > 0, "zero-backed share book")
        return backing / shares

    def _unfrozen(self, identity):
        require(not self.plan or all(row[0] != identity for row in self.plan.changes),
                "snapshot-bound claim")

    def _settled_history(self):
        # Freeze entitlement ownership between a block association and its reward
        # fold; otherwise a later entrant/split could capture an earlier reward.
        require(all(not b.finalized or h in self.results for h, b in self.blocks.items()),
                "settle prior finalized rewards before entitlement transitions")

    @transition
    def add_pool(self, identity, operator, rate=Fraction(0), minimum=0):
        require(identity not in self.pools and bool(identity) and bool(operator), "pool identity")
        rate = rational(rate)
        require(0 <= rate <= 1, "fixed commission")
        self.pools[identity] = Pool(operator, rate, uint(minimum, U64))

    @transition
    def seed(self, identity, owner, pool, amount, *, status="bonded", mature_at=0):
        """Declared opening fixture, closed by the first block/history/snapshot."""
        require(not self.fixture_closed, "opening fixture closed; queue a deposit")
        uint(amount, U64, positive=True)
        require(pool in self.pools and self.liquid.get(owner, 0) >= amount, "funding")
        require(status in ("bonded", "exit"), "opening status")
        uint(mature_at, U64)
        self._new_id(identity)
        self.liquid[owner] -= amount
        self.escrow = uint(self.escrow + amount)
        self.positions[identity] = Position(owner, pool, Fraction(amount), Fraction(amount),
                                            status, mature_at)

    @transition
    def queue_deposit(self, identity, owner, pool, amount):
        uint(amount, U64, positive=True)
        require(pool in self.pools and not self.pools[pool].tombstoned, "pool admission")
        require(self.liquid.get(owner, 0) >= amount, "funding")
        self._price(pool)  # refuse depleted legacy books before reserving value
        self._new_id(identity)
        self.liquid[owner] -= amount
        self.escrow = uint(self.escrow + amount)
        self.pending[identity] = Deposit(owner, pool, amount)

    @transition
    def register_block(self, block):
        require(isinstance(block, Block) and block.context == self.context,
                "block context")
        uint(block.height, U64, positive=True)
        uint(block.time, U64)
        require(bool(block.identity), "block identity")
        require(block.powers == tuple(sorted(block.powers)), "canonical authority")
        allocate(0, block.powers)
        require(all(pool in self.pools for pool, _ in block.powers), "unknown authority")
        require(block.powers == self.effective, "wrong historical effective authority")
        require(block.height not in self.blocks or self.blocks[block.height] == block,
                "conflicting block reuse")
        if block.height in self.blocks:
            return
        self._settled_history()
        require(not self.blocks or block.height > max(self.blocks), "backdated block height")
        require(block.height >= self.height and block.height > self.last_snapshot,
                "block precedes finalized ownership/snapshot")
        require(block.time >= self.time, "backdated block time")
        require(all(b.height == block.height or b.identity != block.identity
                    for b in self.blocks.values()), "block identity reused at height")
        self.blocks[block.height] = block
        self.height = block.height
        self.fixture_closed = True

    def _block(self, block):
        require(isinstance(block, Block) and block.context == self.context
                and self.blocks.get(block.height) == block, "block/context/authority association")
        require(block.finalized is True, "provisional block")

    @transition
    def hold_fee(self, owner, block, amount):
        uint(amount, U64)  # a single independently funded synthetic offer
        self._block(block)
        key = (block.height, block.identity)
        require(key not in self.consumed and block.height not in self.results,
                "fee already consumed")
        require(key not in self.holdings, "duplicate fee obligation")
        require(self.liquid.get(owner, 0) >= amount, "fee funding")
        self.liquid[owner] -= amount
        self.escrow = uint(self.escrow + amount)
        self.holdings[key] = amount

    @transition
    def settle(self, block, fee, subsidy, *, commission_claims=None):
        uint(fee)
        uint(subsidy)
        self._block(block)
        request = (block, fee, subsidy, commission_claims)
        if block.height in self.results:
            prior, result = self.results[block.height]
            require(prior == request, "conflicting finalized replay")
            return result
        require(not self.plan or block.height < self.plan.height + 2,
                "scheduled activation must pass before rewards")
        require(block.powers == self.effective, "wrong effective authority")
        require(subsidy == (REWARD if self.paid_count < PAYING_BLOCKS else 0),
                "fee is not issuance / subsidy schedule")
        key = (block.height, block.identity)
        require(key not in self.consumed, "fee already consumed")
        require(self.holdings.get(key, 0) == fee, "exact existing fee holding required")
        fee_parts = allocate(fee, block.powers)
        subsidy_parts = allocate(subsidy, block.powers)
        commissions = {pool: (fee_parts[pool] + subsidy_parts[pool]) * self.pools[pool].rate
                       for pool, _ in block.powers}
        if commission_claims is not None:
            require(all(type(c) in (int, Fraction) for c in commission_claims.values()),
                    "exact commission")
            require(commission_claims == commissions, "principal/double/unauthorized commission")
        self._now(block.time)
        for pool, _ in block.powers:
            old = [p for p in self.positions.values() if p.pool == pool and p.status == "bonded"]
            backing, shares = self.backing(pool), self.shares(pool)
            require(backing > 0 and shares > 0, "empty effective pool")
            gross = fee_parts[pool] + subsidy_parts[pool]
            commission = commissions[pool]
            net = gross - commission
            for p in old:
                p.value += net * p.value / backing
            if commission:
                identity = "commission:" + block.identity + ":" + pool
                self._new_id(identity)
                self.positions[identity] = Position(
                    self.pools[pool].operator, pool, commission,
                    commission * shares / (backing + net))
        self.holdings.pop(key, None)
        self.consumed.add(key)
        self.collected_fees = uint(self.collected_fees + fee)
        self.escrow = uint(self.escrow + subsidy)
        if subsidy:
            self.paid_count += 1
            self.issued_subsidy += subsidy
        result = (tuple(sorted(fee_parts.items())), tuple(sorted(subsidy_parts.items())))
        self.results[block.height] = (deepcopy(request), result)
        return result

    @transition
    def request_exit(self, identity, owner, now):
        self._settled_history()
        self._now(now)
        p = self._position(identity, owner)
        self._unfrozen(identity)
        require(p.status == "bonded" and identity not in self.requests, "already exiting")
        if dict(self.effective).get(p.pool, 0):
            self.requests[identity] = None
        else:
            p.status = "exit"
            p.mature_at = uint(now + WEEK, U64)

    @transition
    def request_move(self, identity, owner, destination, now):
        self._settled_history()
        self._now(now)
        p = self._position(identity, owner)
        self._unfrozen(identity)
        require(p.status == "bonded" and identity not in self.requests, "already transitioning")
        require(now >= p.liability_until, "seven-day source movement window")
        require(destination in self.pools and destination != p.pool
                and not self.pools[destination].tombstoned, "destination")
        self._price(destination)
        self.requests[identity] = destination

    def _projected(self, deposits, changes):
        values = {pool: self.backing(pool) for pool in self.pools}
        bonds = {pool: self.self_bond(pool) for pool in self.pools}
        for identity, target, _, _ in changes:
            p = self.positions[identity]
            values[p.pool] -= p.value
            if p.owner == self.pools[p.pool].operator:
                bonds[p.pool] -= p.value
            if target is not None:
                values[target] += p.value
                if p.owner == self.pools[target].operator:
                    bonds[target] += p.value
        for identity in deposits:
            d = self.pending[identity]
            values[d.pool] += d.amount
            if d.owner == self.pools[d.pool].operator:
                bonds[d.pool] += d.amount
        return values, bonds

    @transition
    def snapshot(self, height, now, active):
        self._settled_history()
        uint(height, U64, positive=True)
        self._now(now)
        require(self.plan is None and height > self.last_snapshot, "stale/live snapshot")
        require(height >= self.height, "backdated snapshot height")
        require(len(set(active)) == len(active) and 0 < len(active) <= 32, "active candidates")
        require(all(pool in self.pools for pool in active), "unknown candidate")
        changes = tuple((identity, target, self.positions[identity].pool,
                         self.positions[identity].shares)
                        for identity, target in sorted(self.requests.items()))
        deposits = tuple(sorted(self.pending))
        values, bonds = self._projected(deposits, changes)
        powers = []
        for pool in sorted(active):
            require(not self.pools[pool].tombstoned and bonds[pool] >= self.pools[pool].minimum,
                    "proposed self-bond eligibility")
            power = values[pool].numerator // values[pool].denominator
            powers.append((pool, uint(power, U64, positive=True)))
        self.plan = Plan(height, now, deposits, changes, tuple(powers))
        self.last_snapshot = height
        self.height = height
        self.fixture_closed = True
        return self.plan

    @transition
    def activate(self, plan, height, now):
        self._settled_history()
        uint(height, U64, positive=True)
        self._now(now)
        require(plan == self.plan and plan is not None and height == plan.height + 2,
                "stale/early H+2 activation")
        require(height >= self.height, "backdated activation height")
        for identity, target, pool, shares in plan.changes:
            p = self.positions.get(identity)
            require(p is not None and p.status == "bonded" and p.pool == pool
                    and p.shares == shares and self.requests.get(identity, False) == target,
                    "snapshot-bound transition")
        require(all(identity in self.pending for identity in plan.deposits), "pending backing missing")
        values, bonds = self._projected(plan.deposits, plan.changes)
        for pool, power in plan.powers:
            require(not self.pools[pool].tombstoned and values[pool] >= power
                    and bonds[pool] >= self.pools[pool].minimum, "final activation guard")
        # Exit/move prices include H+1 growth. Each batch uses one pre-entry price.
        receiving = {target for _, target, _, _ in plan.changes if target is not None}
        receiving.update(self.pending[identity].pool for identity in plan.deposits)
        prices = {pool: self._price(pool) for pool in receiving}
        for identity, target, _, _ in plan.changes:
            p = self.positions[identity]
            if target is None:
                p.status = "exit"
                p.mature_at = uint(now + WEEK, U64)
            else:
                p.pool = target
                p.shares = p.value / prices[target]
                require(p.shares > 0, "zero-entitlement move")
                p.liability_until = uint(now + WEEK, U64)
            del self.requests[identity]
        for identity in plan.deposits:
            d = self.pending.pop(identity)
            shares = Fraction(d.amount) / prices[d.pool]
            require(shares > 0, "zero-entitlement deposit")
            self.positions[identity] = Position(d.owner, d.pool, Fraction(d.amount), shares)
        self.effective = plan.powers
        self.plan = None
        self.height = height
        return self.effective

    @transition
    def split(self, identity, owner, new_identity, shares):
        self._settled_history()
        p = self._position(identity, owner)
        self._unfrozen(identity)
        require(identity not in self.requests, "pending transition")
        shares = rational(shares)
        require(0 < shares < p.shares, "split shares")
        self._new_id(new_identity)
        ratio = shares / p.shares
        child = deepcopy(p)
        child.shares = shares
        child.value = p.value * ratio
        child.bases = {key: basis * ratio for key, basis in p.bases.items()}
        p.shares -= shares
        p.value -= child.value
        for key in p.bases:
            p.bases[key] -= child.bases[key]
        self.positions[new_identity] = child

    @transition
    def merge(self, identity, other_identity, owner):
        self._settled_history()
        require(identity != other_identity, "same claim")
        p, other = self._position(identity, owner), self._position(other_identity, owner)
        for item in (identity, other_identity):
            self._unfrozen(item)
            require(item not in self.requests, "pending transition")
        require((p.pool, p.status) == (other.pool, other.status), "incompatible books")
        p.value += other.value
        p.shares += other.shares
        p.mature_at = max(p.mature_at, other.mature_at)
        p.liability_until = max(p.liability_until, other.liability_until)
        for key, basis in other.bases.items():
            p.bases[key] = p.bases.get(key, Fraction(0)) + basis
        del self.positions[other_identity]  # its used identity remains consumed

    @transition
    def exposure(self, pool, height, now, key):
        self._settled_history()
        """Capture declared historical membership and per-lineage principal."""
        uint(height, U64, positive=True)
        self._now(now)
        require(height >= self.height, "backdated historical checkpoint")
        require(pool in self.pools and bool(key) and (pool, height) not in self.history,
                "historical checkpoint")
        require(dict(self.effective).get(pool, 0) > 0, "historical effective membership")
        self.history[(pool, height)] = (now, key)
        self.height = height
        for p in self.positions.values():
            if p.pool == pool and p.status == "bonded":
                p.bases[(pool, height)] = p.value
        self.fixture_closed = True

    @transition
    def select_evidence(self, batch, now, *, height, identity, finalized=True):
        self._settled_history()
        uint(height, U64, positive=True)
        require(finalized is True and type(identity) is str and bool(identity),
                "finalized evidence batch required")
        require(height >= self.height, "backdated evidence height")
        self._now(now)
        require(bool(batch), "empty evidence batch")
        require(all(isinstance(e, Evidence) for e in batch), "evidence shape")
        for e in batch:
            uint(e.height, U64, positive=True)
        require(len({e.identity for e in batch}) == len(batch), "duplicate batch evidence identity")
        canonical = tuple(sorted(batch, key=lambda e: (e.validator, e.height, e.category,
                                                       e.identity, e.key)))
        require(height not in self.batches or self.batches[height] == (identity, now, canonical),
                "conflicting finalized evidence batch")
        require(all(h == height or row[0] != identity for h, row in self.batches.items()),
                "evidence batch identity reused")
        grouped = {}
        for e in batch:
            require(isinstance(e, Evidence) and e.context == self.context and e.valid is True,
                    "evidence context/validity")
            require(e.category in ("duplicate-vote", "light-client-attack") and bool(e.identity),
                    "serious category/identity")
            require((e.validator, e.height) in self.history, "historical membership")
            when, key = self.history[(e.validator, e.height)]
            require(e.key == key and when <= now <= when + EVIDENCE_AGE,
                    "historical key/deadline")
            require(e.height <= height, "future offense")
            require(e.identity not in self.evidence_seen or self.evidence_seen[e.identity] == e,
                    "conflicting evidence identity")
            grouped.setdefault(e.validator, []).append(e)
        for pool, evidence in sorted(grouped.items()):
            if pool not in self.events:
                reference = min(evidence, key=lambda e: (e.height, e.category, e.identity, e.key))
                self.events[pool] = Event(reference)
                self.pools[pool].tombstoned = True
            self.evidence_seen.update((e.identity, e) for e in evidence)
        self.batches[height] = (identity, now, canonical)
        self.height = height
        return tuple((pool, self.events[pool].reference) for pool in sorted(grouped))

    @transition
    def collect_penalty(self, pool, reference):
        self._settled_history()
        require(pool in self.events and self.events[pool].reference == reference,
                "fixed serious reference")
        event = self.events[pool]
        require(not event.collected, "lifetime event already collected")
        key = (pool, reference.height)
        debits = [(p, p.bases.get(key, Fraction(0)) / 20) for p in self.positions.values()]
        require(all(amount <= p.value for p, amount in debits), "negative backing / unresolved shortfall")
        amount = sum((amount for _, amount in debits), Fraction(0))
        for p, debit in debits:
            p.value -= debit
        event.collected = True
        event.amount = amount
        due = self.treasury_carry + amount
        whole = due.numerator // due.denominator
        self.treasury = uint(self.treasury + whole)
        self.escrow -= whole
        self.treasury_carry = due - whole
        return amount

    @transition
    def redeem(self, identity, owner, amount, now, *, valid_hold=False):
        self._settled_history()
        uint(amount, U64, positive=True)
        self._now(now)
        p = self._position(identity, owner)
        require(p.status == "exit" and now >= max(p.mature_at, p.liability_until),
                "seven-day maturity/liability")
        require(valid_hold is False, "valid protocol hold")
        require(not any(not e.collected and p.bases.get((pool, e.reference.height), 0)
                        for pool, e in self.events.items()), "penalty precedes release")
        require(amount <= p.value, "fractional/other owner's reserve")
        remaining = p.value - amount
        ratio = remaining / p.value
        p.value = remaining
        p.shares *= ratio
        p.bases = {key: basis * ratio for key, basis in p.bases.items()}
        self.escrow -= amount
        self.liquid[owner] = uint(self.liquid.get(owner, 0) + amount)
        if remaining == 0:
            del self.positions[identity]
        return remaining
