//! Maintained joined NAM transfer relation. Only proof.rs exposes verification authority.
use ff::{Field, PrimeField};
use halo2_gadgets::poseidon::{
    Hash, Pow5Chip, Pow5Config,
    primitives::{ConstantLength, P128Pow5T3},
};
use halo2_proofs::{
    circuit::{AssignedCell, Layouter, SimpleFloorPlanner, Value},
    plonk::{Advice, Circuit, Column, ConstraintSystem, Error, Instance, Selector},
    poly::Rotation,
};
use pasta_curves::Fp;

use crate::note::{DEPTH, INPUTS, NF_TAG, NOTE_TAG, OUTPUTS, OWNER_TAG, TREE_TAG, hash};
pub(crate) const K: u32 = 15;

#[derive(Clone, Default)]
pub(crate) struct Note {
    pub(crate) active: Fp,
    pub(crate) asset: [Fp; 2],
    pub(crate) amount: Fp,
    pub(crate) owner: Fp,
    pub(crate) rho: Fp,
}
impl Note {
    pub(crate) fn commitment(&self) -> Fp {
        crate::note::note_hash(self.asset, self.amount, self.owner, self.rho)
    }
}
#[derive(Clone)]
pub(crate) struct Spend {
    pub(crate) note: Note,
    pub(crate) secret: Fp,
    pub(crate) siblings: [Fp; DEPTH],
    pub(crate) right: [Fp; DEPTH],
}
#[derive(Clone)]
pub(crate) struct Payment {
    pub(crate) inputs: [Spend; INPUTS],
    pub(crate) outputs: [Note; OUTPUTS],
    pub(crate) intent: [Fp; 2],
    pub(crate) contribution: Fp,
    pub(crate) fee: Fp,
    pub(crate) root: Fp,
    pub(crate) nullifiers: [Fp; INPUTS],
    pub(crate) commitments: [Fp; OUTPUTS],
    /// Adversarial diagnostic only: replace the first asset-equality bit.
    pub(crate) equality_override: Option<Fp>,
    pub(crate) unknown: bool,
}
impl Payment {
    pub(crate) fn public(&self) -> Vec<Fp> {
        [
            vec![self.root, self.fee],
            self.nullifiers.to_vec(),
            self.commitments.to_vec(),
            self.intent.to_vec(),
            vec![self.contribution],
        ]
        .concat()
    }
    pub(crate) fn refresh_effects(&mut self) {
        self.nullifiers = std::array::from_fn(|i| {
            self.inputs[i].note.active
                * hash([
                    Fp::from(NF_TAG),
                    self.inputs[i].secret,
                    self.inputs[i].note.commitment(),
                ])
        });
        self.commitments =
            std::array::from_fn(|i| self.outputs[i].active * self.outputs[i].commitment());
    }
}
type Cell = AssignedCell<Fp, Fp>;
#[derive(Clone, Debug)]
pub(crate) struct Config {
    advice: [Column<Advice>; 4],
    instance: Column<Instance>,
    arithmetic: Selector,
    range: Selector,
    poseidon: Pow5Config<Fp, 3, 2>,
}
impl Config {
    fn load(&self, l: &mut impl Layouter<Fp>, v: Value<Fp>) -> Result<Cell, Error> {
        l.assign_region(
            || "private",
            |mut r| r.assign_advice(|| "value", self.advice[0], 0, || v),
        )
    }
    fn constant(&self, l: &mut impl Layouter<Fp>, v: Fp) -> Result<Cell, Error> {
        l.assign_region(
            || "constant",
            |mut r| r.assign_advice_from_constant(|| "constant", self.advice[0], 0, v),
        )
    }
    fn equal(&self, l: &mut impl Layouter<Fp>, a: &Cell, b: &Cell) -> Result<(), Error> {
        l.assign_region(|| "equality", |mut r| r.constrain_equal(a.cell(), b.cell()))
    }
    /// Universal arithmetic gate: out = a*b+c; inputs always copy-constrained.
    fn mac(&self, l: &mut impl Layouter<Fp>, a: &Cell, b: &Cell, c: &Cell) -> Result<Cell, Error> {
        l.assign_region(
            || "multiply add",
            |mut r| {
                self.arithmetic.enable(&mut r, 0)?;
                for (i, x) in [a, b, c].iter().enumerate() {
                    x.copy_advice(|| "operand", &mut r, self.advice[i], 0)?;
                }
                r.assign_advice(
                    || "result",
                    self.advice[3],
                    0,
                    || a.value().copied() * b.value() + c.value(),
                )
            },
        )
    }
    fn bool(&self, l: &mut impl Layouter<Fp>, a: &Cell, zero: &Cell) -> Result<(), Error> {
        let aa = self.mac(l, a, a, zero)?;
        self.equal(l, &aa, a)
    }
    /// Binary decomposition, top bit first. Final accumulator equals the input.
    /// Oversized/negative canonical field representatives cannot fit.
    fn range(&self, l: &mut impl Layouter<Fp>, a: &Cell, bits: usize) -> Result<(), Error> {
        l.assign_region(
            || format!("{bits}-bit unsigned range"),
            |mut r| {
                let mut acc =
                    r.assign_advice_from_constant(|| "zero", self.advice[0], 0, Fp::ZERO)?;
                for row in 0..bits {
                    self.range.enable(&mut r, row)?;
                    let v = a.value().map(|v| {
                        let bytes = v.to_repr();
                        let bit = bits - 1 - row;
                        Fp::from(((bytes.as_ref()[bit / 8] >> (bit % 8)) & 1) as u64)
                    });
                    r.assign_advice(|| "bit", self.advice[1], row, || v)?;
                    acc = r.assign_advice(
                        || "accumulator",
                        self.advice[0],
                        row + 1,
                        || acc.value().map(|x| *x + *x) + v,
                    )?;
                }
                r.constrain_equal(acc.cell(), a.cell())
            },
        )
    }
    fn hash<const L: usize>(
        &self,
        l: &mut impl Layouter<Fp>,
        message: [Cell; L],
    ) -> Result<Cell, Error> {
        Hash::<_, _, P128Pow5T3, ConstantLength<L>, 3, 2>::init(
            Pow5Chip::construct(self.poseidon.clone()),
            l.namespace(|| "hash init"),
        )?
        .hash(l.namespace(|| "hash"), message)
    }
    /// Sound equality indicator: d*z=0 and d*inv=1-z, including d=0.
    fn is_equal(
        &self,
        l: &mut impl Layouter<Fp>,
        a: &Cell,
        b: &Cell,
        z: &Cell,
        one: &Cell,
        minus: &Cell,
        override_bit: Option<Fp>,
    ) -> Result<Cell, Error> {
        let d = self.mac(l, b, minus, a)?;
        let inv = self.load(l, d.value().map(|v| v.invert().unwrap_or(Fp::ZERO)))?;
        let eq = self.load(
            l,
            d.value()
                .map(|v| override_bit.unwrap_or(if *v == Fp::ZERO { Fp::ONE } else { Fp::ZERO })),
        )?;
        self.bool(l, &eq, z)?;
        let product = self.mac(l, &d, &eq, z)?;
        self.equal(l, &product, z)?;
        let sum = self.mac(l, &d, &inv, &eq)?;
        self.equal(l, &sum, one)?;
        Ok(eq)
    }
}
#[derive(Clone)]
struct AssignedNote {
    active: Cell,
    asset: [Cell; 2],
    amount: Cell,
    owner: Cell,
    cm: Cell,
}
impl Payment {
    fn value(&self, v: Fp) -> Value<Fp> {
        if self.unknown {
            Value::unknown()
        } else {
            Value::known(v)
        }
    }
    fn note(
        &self,
        c: &Config,
        l: &mut impl Layouter<Fp>,
        n: &Note,
        zero: &Cell,
        one: &Cell,
        minus: &Cell,
    ) -> Result<AssignedNote, Error> {
        let active = c.load(l, self.value(n.active))?;
        c.bool(l, &active, zero)?;
        let off = c.mac(l, &active, minus, one)?;
        let a0 = c.load(l, self.value(n.asset[0]))?;
        c.range(l, &a0, 128)?;
        let a1 = c.load(l, self.value(n.asset[1]))?;
        c.range(l, &a1, 128)?;
        let amount = c.load(l, self.value(n.amount))?;
        c.range(l, &amount, 64)?;
        let own = c.load(l, self.value(n.owner))?;
        let rho = c.load(l, self.value(n.rho))?;
        for x in [&a0, &a1, &amount, &own, &rho] {
            let disabled = c.mac(l, &off, x, zero)?;
            c.equal(l, &disabled, zero)?;
        }
        let inv = c.load(l, amount.value().map(|x| x.invert().unwrap_or(Fp::ZERO)))?;
        let positive = c.mac(l, &amount, &inv, zero)?;
        c.equal(l, &positive, &active)?;
        let tag = c.constant(l, Fp::from(NOTE_TAG))?;
        let cm = c.hash(
            l,
            [
                tag,
                a0.clone(),
                a1.clone(),
                amount.clone(),
                own.clone(),
                rho,
            ],
        )?;
        Ok(AssignedNote {
            active,
            asset: [a0, a1],
            amount,
            owner: own,
            cm,
        })
    }
    fn expose_effect(
        &self,
        c: &Config,
        l: &mut impl Layouter<Fp>,
        effect: &Cell,
        active: &Cell,
        zero: &Cell,
        row: usize,
    ) -> Result<(), Error> {
        let public = c.mac(l, effect, active, zero)?;
        let inv = c.load(l, public.value().map(|x| x.invert().unwrap_or(Fp::ZERO)))?;
        let nz = c.mac(l, &public, &inv, zero)?;
        c.equal(l, &nz, active)?;
        l.constrain_instance(public.cell(), c.instance, row)
    }
}
impl Circuit<Fp> for Payment {
    type Config = Config;
    type FloorPlanner = SimpleFloorPlanner;
    fn without_witnesses(&self) -> Self {
        let mut c = self.clone();
        c.unknown = true;
        c.equality_override = None;
        c
    }
    fn configure(meta: &mut ConstraintSystem<Fp>) -> Config {
        let advice = std::array::from_fn(|_| meta.advice_column());
        for a in advice {
            meta.enable_equality(a);
        }
        let instance = meta.instance_column();
        meta.enable_equality(instance);
        let constants = meta.fixed_column();
        meta.enable_constant(constants);
        let arithmetic = meta.selector();
        meta.create_gate("out=a*b+c", |m| {
            let v: Vec<_> = advice
                .iter()
                .map(|a| m.query_advice(*a, Rotation::cur()))
                .collect();
            vec![
                m.query_selector(arithmetic)
                    * (v[0].clone() * v[1].clone() + v[2].clone() - v[3].clone()),
            ]
        });
        let range = meta.selector();
        meta.create_gate("unsigned binary decomposition", |m| {
            let s = m.query_selector(range);
            let a = m.query_advice(advice[0], Rotation::cur());
            let next = m.query_advice(advice[0], Rotation::next());
            let bit = m.query_advice(advice[1], Rotation::cur());
            vec![
                s.clone()
                    * bit.clone()
                    * (bit.clone() - halo2_proofs::plonk::Expression::Constant(Fp::ONE)),
                s * (next - a.clone() - a - bit),
            ]
        });
        let state = std::array::from_fn(|_| meta.advice_column());
        let partial = meta.advice_column();
        let rc_a = std::array::from_fn(|_| meta.fixed_column());
        let rc_b = std::array::from_fn(|_| meta.fixed_column());
        let poseidon = Pow5Chip::configure::<P128Pow5T3>(meta, state, partial, rc_a, rc_b);
        Config {
            advice,
            instance,
            arithmetic,
            range,
            poseidon,
        }
    }
    fn synthesize(&self, c: Config, mut l: impl Layouter<Fp>) -> Result<(), Error> {
        let zero = c.constant(&mut l, Fp::ZERO)?;
        let one = c.constant(&mut l, Fp::ONE)?;
        let minus = c.constant(&mut l, -Fp::ONE)?;
        let root = c.load(&mut l, self.value(self.root))?;
        l.constrain_instance(root.cell(), c.instance, 0)?;
        let fee = c.load(&mut l, self.value(self.fee))?;
        c.range(&mut l, &fee, 64)?;
        l.constrain_instance(fee.cell(), c.instance, 1)?;
        // The complete SHA-256 intent is represented without field reduction.
        // Copy to instance makes the ownership knowledge proof authorize this exact
        // body through the Fiat-Shamir transcript, without a second signature.
        for i in 0..2 {
            let intent = c.load(&mut l, self.value(self.intent[i]))?;
            c.range(&mut l, &intent, 128)?;
            l.constrain_instance(intent.cell(), c.instance, 2 + INPUTS + OUTPUTS + i)?;
        }
        let contribution = c.load(&mut l, self.value(self.contribution))?;
        c.bool(&mut l, &contribution, &zero)?;
        l.constrain_instance(contribution.cell(), c.instance, 4 + INPUTS + OUTPUTS)?;
        let mut notes = vec![];
        for (i, spend) in self.inputs.iter().enumerate() {
            let n = self.note(&c, &mut l, &spend.note, &zero, &one, &minus)?;
            let secret = c.load(&mut l, self.value(spend.secret))?;
            let inv = c.load(
                &mut l,
                secret.value().map(|s| s.invert().unwrap_or(Fp::ZERO)),
            )?;
            let valid_secret = c.mac(&mut l, &secret, &inv, &zero)?;
            let required = c.mac(&mut l, &valid_secret, &n.active, &zero)?;
            c.equal(&mut l, &required, &n.active)?;
            let tag = c.constant(&mut l, Fp::from(OWNER_TAG))?;
            let own = c.hash(&mut l, [tag, secret.clone()])?;
            let diff = c.mac(&mut l, &own, &minus, &n.owner)?;
            let authorized = c.mac(&mut l, &diff, &n.active, &zero)?;
            c.equal(&mut l, &authorized, &zero)?;
            let tag = c.constant(&mut l, Fp::from(NF_TAG))?;
            let nf = c.hash(&mut l, [tag, secret, n.cm.clone()])?;
            self.expose_effect(&c, &mut l, &nf, &n.active, &zero, 2 + i)?;
            let mut node = n.cm.clone();
            for level in 0..DEPTH {
                let sibling = c.load(&mut l, self.value(spend.siblings[level]))?;
                let right = c.load(&mut l, self.value(spend.right[level]))?;
                c.bool(&mut l, &right, &zero)?;
                let diff = c.mac(&mut l, &sibling, &minus, &node)?;
                let right_child = c.mac(&mut l, &diff, &right, &sibling)?; // right=1 -> node
                let diff = c.mac(&mut l, &node, &minus, &sibling)?;
                let left_child = c.mac(&mut l, &diff, &right, &node)?; // right=1 -> sibling
                // right is the boolean position bit: 1 means this node is the right child.
                let tag = c.constant(&mut l, Fp::from(TREE_TAG))?;
                let height = c.constant(&mut l, Fp::from(level as u64))?;
                node = c.hash(&mut l, [tag, height, left_child, right_child])?;
            }
            let diff = c.mac(&mut l, &root, &minus, &node)?;
            let membership = c.mac(&mut l, &diff, &n.active, &zero)?;
            c.equal(&mut l, &membership, &zero)?;
            notes.push(n);
        }
        for (i, note) in self.outputs.iter().enumerate() {
            let n = self.note(&c, &mut l, note, &zero, &one, &minus)?;
            self.expose_effect(&c, &mut l, &n.cm, &n.active, &zero, 2 + INPUTS + i)?;
            notes.push(n);
        }
        // Canonical compressed lists map to an active prefix, never holes. The
        // same active cells govern ownership, membership, accounting and effects.
        for group in [&notes[..INPUTS], &notes[INPUTS..]] {
            for pair in group.windows(2) {
                let off = c.mac(&mut l, &pair[0].active, &minus, &one)?;
                let hole = c.mac(&mut l, &off, &pair[1].active, &zero)?;
                c.equal(&mut l, &hole, &zero)?;
            }
        }
        // A conditional contribution may move only CEC, including its change.
        // Inactive assets are already constrained zero by note().
        for n in &notes {
            for limb in &n.asset {
                let non_native = c.mac(&mut l, &contribution, limb, &zero)?;
                c.equal(&mut l, &non_native, &zero)?;
            }
        }
        // Complete union via every note's private asset, plus a mandatory CEC row.
        // Redundant same-asset rows are intentional; no host grouping or witness row list.
        let mut keys: Vec<_> = notes.iter().map(|n| n.asset.clone()).collect();
        keys.push([zero.clone(), zero.clone()]);
        for (row, key) in keys.iter().enumerate() {
            let mut balance = zero.clone();
            for (j, n) in notes.iter().enumerate() {
                let override_bit = if row == 0 && j == 0 {
                    self.equality_override
                } else {
                    None
                };
                let e0 = c.is_equal(
                    &mut l,
                    &key[0],
                    &n.asset[0],
                    &zero,
                    &one,
                    &minus,
                    override_bit,
                )?;
                let e1 = c.is_equal(&mut l, &key[1], &n.asset[1], &zero, &one, &minus, None)?;
                let matches = c.mac(&mut l, &e0, &e1, &zero)?;
                let amount = if j < INPUTS {
                    n.amount.clone()
                } else {
                    c.mac(&mut l, &n.amount, &minus, &zero)?
                };
                balance = c.mac(&mut l, &matches, &amount, &balance)?;
            }
            let e0 = c.is_equal(&mut l, &key[0], &zero, &zero, &one, &minus, None)?;
            let e1 = c.is_equal(&mut l, &key[1], &zero, &zero, &one, &minus, None)?;
            let is_cec = c.mac(&mut l, &e0, &e1, &zero)?;
            let fee_term = c.mac(&mut l, &fee, &is_cec, &zero)?;
            c.equal(&mut l, &balance, &fee_term)?;
        }
        Ok(())
    }
}
