//! Small local arithmetic adapter and upstream Poseidon gadget. No monetary engine.
use ff::{Field, PrimeField};
use halo2_gadgets::poseidon::{
    Hash, Pow5Chip, Pow5Config,
    primitives::{ConstantLength, P128Pow5T3},
};
use halo2_proofs::{
    circuit::{AssignedCell, Layouter, Value},
    plonk::{Advice, Column, ConstraintSystem, Error, Instance, Selector},
    poly::Rotation,
};
use pasta_curves::Fp;
pub(crate) type Cell = AssignedCell<Fp, Fp>;
#[derive(Clone, Debug)]
pub(crate) struct Config {
    a: [Column<Advice>; 4],
    pub(crate) instance: Column<Instance>,
    mac: Selector,
    range: Selector,
    poseidon: Pow5Config<Fp, 3, 2>,
}
impl Config {
    pub(crate) fn configure(m: &mut ConstraintSystem<Fp>) -> Self {
        let a = std::array::from_fn(|_| m.advice_column());
        let instance = m.instance_column();
        m.enable_equality(instance);
        for c in a {
            m.enable_equality(c);
        }
        let fixed = m.fixed_column();
        m.enable_constant(fixed);
        let mac = m.selector();
        m.create_gate("out=a*b+c", |m| {
            let s = m.query_selector(mac);
            let v = a.map(|c| m.query_advice(c, Rotation::cur()));
            vec![s * (v[3].clone() - v[0].clone() * v[1].clone() - v[2].clone())]
        });
        let range = m.selector();
        m.create_gate("binary range", |m| {
            let s = m.query_selector(range);
            let x = m.query_advice(a[0], Rotation::cur());
            let bit = m.query_advice(a[1], Rotation::cur());
            let next = m.query_advice(a[0], Rotation::next());
            vec![
                s.clone()
                    * bit.clone()
                    * (bit.clone() - halo2_proofs::plonk::Expression::Constant(Fp::ONE)),
                s * (next - x.clone() - x - bit),
            ]
        });
        let state = std::array::from_fn(|_| m.advice_column());
        let partial = m.advice_column();
        let ra = std::array::from_fn(|_| m.fixed_column());
        let rb = std::array::from_fn(|_| m.fixed_column());
        let poseidon = Pow5Chip::configure::<P128Pow5T3>(m, state, partial, ra, rb);
        Self {
            a,
            instance,
            mac,
            range,
            poseidon,
        }
    }
    pub(crate) fn load(&self, l: &mut impl Layouter<Fp>, v: Value<Fp>) -> Result<Cell, Error> {
        l.assign_region(
            || "private",
            |mut r| r.assign_advice(|| "value", self.a[0], 0, || v),
        )
    }
    pub(crate) fn constant(&self, l: &mut impl Layouter<Fp>, v: Fp) -> Result<Cell, Error> {
        l.assign_region(
            || "constant",
            |mut r| r.assign_advice_from_constant(|| "constant", self.a[0], 0, v),
        )
    }
    pub(crate) fn equal(&self, l: &mut impl Layouter<Fp>, a: &Cell, b: &Cell) -> Result<(), Error> {
        l.assign_region(|| "equal", |mut r| r.constrain_equal(a.cell(), b.cell()))
    }
    pub(crate) fn mac(
        &self,
        l: &mut impl Layouter<Fp>,
        a: &Cell,
        b: &Cell,
        c: &Cell,
    ) -> Result<Cell, Error> {
        l.assign_region(
            || "mac",
            |mut r| {
                self.mac.enable(&mut r, 0)?;
                for (i, v) in [a, b, c].iter().enumerate() {
                    v.copy_advice(|| "operand", &mut r, self.a[i], 0)?;
                }
                r.assign_advice(
                    || "result",
                    self.a[3],
                    0,
                    || a.value().copied() * b.value() + c.value(),
                )
            },
        )
    }
    pub(crate) fn add(&self, l: &mut impl Layouter<Fp>, a: &Cell, b: &Cell) -> Result<Cell, Error> {
        let one = self.constant(l, Fp::ONE)?;
        self.mac(l, a, &one, b)
    }
    pub(crate) fn sub(&self, l: &mut impl Layouter<Fp>, a: &Cell, b: &Cell) -> Result<Cell, Error> {
        let minus = self.constant(l, -Fp::ONE)?;
        self.mac(l, b, &minus, a)
    }
    pub(crate) fn mul(&self, l: &mut impl Layouter<Fp>, a: &Cell, b: &Cell) -> Result<Cell, Error> {
        let z = self.constant(l, Fp::ZERO)?;
        self.mac(l, a, b, &z)
    }
    pub(crate) fn boolean(&self, l: &mut impl Layouter<Fp>, a: &Cell) -> Result<(), Error> {
        let aa = self.mul(l, a, a)?;
        self.equal(l, &aa, a)
    }
    pub(crate) fn nonzero(&self, l: &mut impl Layouter<Fp>, a: &Cell) -> Result<(), Error> {
        let inv = self.load(l, a.value().map(|a| a.invert().unwrap_or(Fp::ZERO)))?;
        let p = self.mul(l, a, &inv)?;
        let one = self.constant(l, Fp::ONE)?;
        self.equal(l, &p, &one)
    }
    pub(crate) fn range(
        &self,
        l: &mut impl Layouter<Fp>,
        a: &Cell,
        bits: usize,
    ) -> Result<(), Error> {
        l.assign_region(
            || "unsigned range",
            |mut r| {
                let mut acc = r.assign_advice_from_constant(|| "zero", self.a[0], 0, Fp::ZERO)?;
                for row in 0..bits {
                    self.range.enable(&mut r, row)?;
                    let v = a.value().map(|v| {
                        let b = v.to_repr();
                        let bit = bits - 1 - row;
                        Fp::from(((b[bit / 8] >> (bit % 8)) & 1) as u64)
                    });
                    r.assign_advice(|| "bit", self.a[1], row, || v)?;
                    acc = r.assign_advice(
                        || "acc",
                        self.a[0],
                        row + 1,
                        || acc.value().map(|v| *v + *v) + v,
                    )?;
                }
                r.constrain_equal(acc.cell(), a.cell())
            },
        )
    }
    pub(crate) fn hash<const N: usize>(
        &self,
        l: &mut impl Layouter<Fp>,
        x: [Cell; N],
    ) -> Result<Cell, Error> {
        Hash::<_, _, P128Pow5T3, ConstantLength<N>, 3, 2>::init(
            Pow5Chip::construct(self.poseidon.clone()),
            l.namespace(|| "hash init"),
        )?
        .hash(l.namespace(|| "hash"), x)
    }
    pub(crate) fn tagged<const N: usize>(
        &self,
        l: &mut impl Layouter<Fp>,
        tag: u64,
        x: [Cell; N],
    ) -> Result<Cell, Error> {
        // Streaming fixed-size pair compression is purpose-specific, length fixed by each caller.
        let mut h = self.constant(l, Fp::from(tag))?;
        for v in x {
            h = self.hash(l, [h, v])?;
        }
        Ok(h)
    }
    pub(crate) fn tree(
        &self,
        l: &mut impl Layouter<Fp>,
        mut node: Cell,
        siblings: &[Fp],
        position: u32,
        unknown: bool,
        tag: u64,
    ) -> Result<Cell, Error> {
        for (level, sib) in siblings.iter().enumerate() {
            let sibling = self.load(
                l,
                if unknown {
                    Value::unknown()
                } else {
                    Value::known(*sib)
                },
            )?;
            let right = self.load(
                l,
                if unknown {
                    Value::unknown()
                } else {
                    Value::known(Fp::from(((position >> level) & 1) as u64))
                },
            )?;
            self.boolean(l, &right)?;
            let diff = self.sub(l, &sibling, &node)?;
            let left = self.mac(l, &diff, &right, &node)?;
            let diff = self.sub(l, &node, &sibling)?;
            let r = self.mac(l, &diff, &right, &sibling)?;
            let t = self.constant(l, Fp::from(tag))?;
            let height = self.constant(l, Fp::from(level as u64))?;
            node = self.hash(l, [t, height, left, r])?;
        }
        Ok(node)
    }
}
