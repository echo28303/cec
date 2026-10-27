use crate::{
    gadget::{Cell, Config},
    *,
};
use ff::{Field, PrimeField};
use halo2_proofs::{
    circuit::{Layouter, SimpleFloorPlanner, Value},
    plonk::{Circuit, ConstraintSystem, Error},
};
use pasta_curves::Fp;
type Result<T, E = Error> = std::result::Result<T, E>;
#[derive(Clone, Default)]
pub(crate) struct Native {
    pub(crate) asset: [Fp; 2],
    pub(crate) amount: Fp,
    pub(crate) owner: Fp,
    pub(crate) rho: Fp,
}
impl Native {
    pub(crate) fn from_opening(n: &Opening) -> Self {
        Self {
            asset: note::asset_limbs(n.asset),
            amount: Fp::from(n.amount),
            owner: n.owner.field(),
            rho: n.rho.field(),
        }
    }
    pub(crate) fn cm(&self) -> Fp {
        note::note_hash(self.asset, self.amount, self.owner, self.rho)
    }
}
/// owner,class,numerator,denominator,basis,history-height,history-time,liability-until,maturity,birth,selfbond,rho.
/// Raw fields remain crate-private; tests deliberately mutate them without builders.
#[derive(Clone)]
pub(crate) struct Claim(pub(crate) [Fp; 12]);
impl Default for Claim {
    fn default() -> Self {
        Self([Fp::ZERO; 12])
    }
}
impl Claim {
    pub(crate) fn cm(&self, b: &Binding) -> Fp {
        let mut x = Vec::new();
        x.extend(note::asset_limbs(b.identity()));
        x.extend(note::asset_limbs(b.profile));
        x.extend(note::asset_limbs(b.pool));
        x.extend(self.0);
        tagged(CLAIM_TAG, &x)
    }
}
pub(crate) fn tagged(tag: u64, x: &[Fp]) -> Fp {
    x.iter().fold(Fp::from(tag), |h, v| note::hash([h, *v]))
}
#[derive(Clone)]
pub(crate) struct Funding {
    pub(crate) public: Vec<Fp>,
    pub(crate) input: Native,
    pub(crate) secret: Fp,
    pub(crate) path: Membership,
    pub(crate) change: Native,
    pub(crate) claim: Claim,
    pub(crate) authority_salt: Fp,
    pub(crate) authority_siblings: [Fp; 2],
    pub(crate) authority_position: u32,
    pub(crate) unknown: bool,
}
#[derive(Clone)]
pub(crate) struct Continuation {
    pub(crate) public: Vec<Fp>,
    pub(crate) secret: Fp,
    pub(crate) input: Claim,
    pub(crate) path: Membership,
    pub(crate) retained: Claim,
    pub(crate) exiting: Claim,
    pub(crate) unknown: bool,
}
fn val(x: Fp, unknown: bool) -> Value<Fp> {
    if unknown {
        Value::unknown()
    } else {
        Value::known(x)
    }
}
fn publics(
    c: &Config,
    l: &mut impl Layouter<Fp>,
    p: &[Fp],
    unknown: bool,
    funding: bool,
) -> Result<Vec<Cell>, Error> {
    let mut out = vec![];
    for (i, x) in p.iter().enumerate() {
        let a = c.load(l, val(*x, unknown))?;
        if i < 6 {
            c.range(l, &a, 128)?;
        } else if funding && i == 12 {
            c.range(l, &a, 64)?;
        } else if i == 6 || (i >= 11 && (!funding || i < 15)) {
            c.range(l, &a, 32)?;
        }
        l.constrain_instance(a.cell(), c.instance, i)?;
        out.push(a);
    }
    Ok(out)
}
fn native(
    c: &Config,
    l: &mut impl Layouter<Fp>,
    n: &Native,
    own: &Cell,
    unknown: bool,
) -> Result<(Cell, Cell), Error> {
    let zero = c.constant(l, Fp::ZERO)?;
    let mut a = vec![];
    for v in n.asset {
        let x = c.load(l, val(v, unknown))?;
        c.range(l, &x, 128)?;
        c.equal(l, &x, &zero)?;
        a.push(x);
    }
    let amount = c.load(l, val(n.amount, unknown))?;
    c.range(l, &amount, 64)?;
    c.nonzero(l, &amount)?;
    let owner = c.load(l, val(n.owner, unknown))?;
    c.equal(l, &owner, own)?;
    let rho = c.load(l, val(n.rho, unknown))?;
    let tag = c.constant(l, Fp::from(note::NOTE_TAG))?;
    let cm = c.hash(
        l,
        [tag, a[0].clone(), a[1].clone(), amount.clone(), owner, rho],
    )?;
    c.nonzero(l, &cm)?;
    Ok((amount, cm))
}
fn authorized(
    c: &Config,
    l: &mut impl Layouter<Fp>,
    s: Fp,
    unknown: bool,
) -> Result<(Cell, Cell), Error> {
    let secret = c.load(l, val(s, unknown))?;
    c.nonzero(l, &secret)?;
    let tag = c.constant(l, Fp::from(note::OWNER_TAG))?;
    let own = c.hash(l, [tag, secret.clone()])?;
    Ok((secret, own))
}
fn rational(c: &Config, l: &mut impl Layouter<Fp>, n: &Cell, d: &Cell) -> Result<(), Error> {
    c.range(l, n, 32)?;
    c.nonzero(l, n)?;
    c.range(l, d, 2)?;
    let b = c.load(
        l,
        d.value()
            .map(|d| if *d == Fp::from(3) { Fp::ONE } else { Fp::ZERO }),
    )?;
    c.boolean(l, &b)?;
    let two = c.constant(l, Fp::from(2))?;
    let one = c.constant(l, Fp::ONE)?;
    let expected = c.mac(l, &b, &two, &one)?;
    c.equal(l, d, &expected)?;
    let q = c.load(
        l,
        n.value().map(|n| {
            let b = n.to_repr();
            Fp::from(u32::from_le_bytes(b[..4].try_into().unwrap()) as u64 / 3)
        }),
    )?;
    c.range(l, &q, 32)?;
    let r = c.load(
        l,
        n.value().map(|n| {
            let b = n.to_repr();
            Fp::from(u32::from_le_bytes(b[..4].try_into().unwrap()) as u64 % 3)
        }),
    )?;
    c.range(l, &r, 2)?;
    let three = c.constant(l, Fp::from(3))?;
    let recomposed = c.mac(l, &q, &three, &r)?;
    c.equal(l, &recomposed, n)?;
    let r1 = c.sub(l, &r, &one)?;
    let r2 = c.sub(l, &r, &two)?;
    let t = c.mul(l, &r, &r1)?;
    let t = c.mul(l, &t, &r2)?;
    let zero = c.constant(l, Fp::ZERO)?;
    c.equal(l, &t, &zero)?;
    let inv = c.load(
        l,
        r.value().zip(b.value()).map(|(r, b)| {
            if *b == Fp::ONE {
                r.invert().unwrap_or(Fp::ZERO)
            } else {
                Fp::ZERO
            }
        }),
    )?;
    let nonzero = c.mul(l, &r, &inv)?;
    c.equal(l, &nonzero, &b)
}
fn claim(
    c: &Config,
    l: &mut impl Layouter<Fp>,
    n: &Claim,
    p: &[Cell],
    own: &Cell,
    unknown: bool,
) -> Result<(Vec<Cell>, Cell), Error> {
    let mut a = vec![];
    for (i, v) in n.0.iter().enumerate() {
        let x = c.load(l, val(*v, unknown))?;
        if (1..11).contains(&i) {
            c.range(l, &x, 32)?;
        }
        a.push(x);
    }
    c.equal(l, &a[0], own)?;
    c.nonzero(l, &a[11])?;
    c.boolean(l, &a[10])?;
    rational(c, l, &a[2], &a[3])?;
    let mut fields: Vec<Cell> = p[..6].to_vec();
    fields.extend(a.clone());
    let fields: [Cell; 18] = fields.try_into().unwrap();
    let cm = c.tagged(l, CLAIM_TAG, fields)?;
    c.nonzero(l, &cm)?;
    Ok((a, cm))
}
fn fixed(c: &Config, l: &mut impl Layouter<Fp>, a: &Cell, v: u64) -> Result<(), Error> {
    let k = c.constant(l, Fp::from(v))?;
    c.equal(l, a, &k)
}
impl Circuit<Fp> for Funding {
    type Config = Config;
    type FloorPlanner = SimpleFloorPlanner;
    fn without_witnesses(&self) -> Self {
        let mut x = self.clone();
        x.unknown = true;
        x
    }
    fn configure(m: &mut ConstraintSystem<Fp>) -> Config {
        Config::configure(m)
    }
    fn synthesize(&self, c: Config, mut l: impl Layouter<Fp>) -> Result<(), Error> {
        let p = publics(&c, &mut l, &self.public, self.unknown, true)?;
        let (secret, own) = authorized(&c, &mut l, self.secret, self.unknown)?;
        let (input, cm) = native(&c, &mut l, &self.input, &own, self.unknown)?;
        let nf_tag = c.constant(&mut l, Fp::from(note::NF_TAG))?;
        let nf = c.hash(&mut l, [nf_tag, secret, cm.clone()])?;
        c.nonzero(&mut l, &nf)?;
        c.equal(&mut l, &nf, &p[8])?;
        let siblings = self.path.siblings.map(|x| x.field());
        let root = c.tree(
            &mut l,
            cm,
            &siblings,
            self.path.position,
            self.unknown,
            note::TREE_TAG,
        )?;
        c.equal(&mut l, &root, &p[7])?;
        let (change, change_cm) = native(&c, &mut l, &self.change, &own, self.unknown)?;
        c.equal(&mut l, &change_cm, &p[9])?;
        let (a, claim_cm) = claim(&c, &mut l, &self.claim, &p, &own, self.unknown)?;
        c.equal(&mut l, &claim_cm, &p[10])?;
        for i in [1, 4, 5, 6, 7, 8] {
            fixed(&c, &mut l, &a[i], 0)?;
        }
        fixed(&c, &mut l, &a[3], 1)?;
        c.equal(&mut l, &a[2], &p[11])?;
        c.equal(&mut l, &a[9], &p[13])?;
        c.equal(&mut l, &p[6], &p[13])?;
        c.equal(&mut l, &a[10], &p[14])?;
        c.nonzero(&mut l, &p[11])?;
        let total = c.add(&mut l, &change, &p[11])?;
        let total = c.add(&mut l, &total, &p[12])?;
        c.equal(&mut l, &total, &input)?;
        c.boolean(&mut l, &p[14])?;
        let salt = c.load(&mut l, val(self.authority_salt, self.unknown))?;
        c.nonzero(&mut l, &salt)?;
        let auth = c.tagged(&mut l, AUTH_TAG, [p[4].clone(), p[5].clone(), own, salt])?;
        let root = c.tree(
            &mut l,
            auth,
            &self.authority_siblings,
            self.authority_position,
            self.unknown,
            AUTH_TREE_TAG,
        )?;
        let diff = c.sub(&mut l, &root, &p[15])?;
        let gated = c.mul(&mut l, &diff, &p[14])?;
        fixed(&c, &mut l, &gated, 0)?;
        Ok(())
    }
}
impl Circuit<Fp> for Continuation {
    type Config = Config;
    type FloorPlanner = SimpleFloorPlanner;
    fn without_witnesses(&self) -> Self {
        let mut x = self.clone();
        x.unknown = true;
        x
    }
    fn configure(m: &mut ConstraintSystem<Fp>) -> Config {
        Config::configure(m)
    }
    fn synthesize(&self, c: Config, mut l: impl Layouter<Fp>) -> Result<(), Error> {
        let p = publics(&c, &mut l, &self.public, self.unknown, false)?;
        let (secret, own) = authorized(&c, &mut l, self.secret, self.unknown)?;
        let (a, cm) = claim(&c, &mut l, &self.input, &p, &own, self.unknown)?;
        let siblings = self.path.siblings.map(|x| x.field());
        let root = c.tree(
            &mut l,
            cm.clone(),
            &siblings,
            self.path.position,
            self.unknown,
            note::TREE_TAG,
        )?;
        c.equal(&mut l, &root, &p[7])?;
        let tag = c.constant(&mut l, Fp::from(CLAIM_NF_TAG))?;
        let nf = c.hash(&mut l, [tag, secret, cm])?;
        c.nonzero(&mut l, &nf)?;
        c.equal(&mut l, &nf, &p[8])?;
        // This bounded profile consumes the actual pending funding claim; activation
        // and authenticated checkpoint facts supply its subsequent reward/exposure.
        for i in [1, 4, 5, 6, 7, 8] {
            fixed(&c, &mut l, &a[i], 0)?;
        }
        fixed(&c, &mut l, &a[3], 1)?;
        c.equal(&mut l, &a[2], &p[11])?;
        c.equal(&mut l, &a[9], &p[24])?;
        c.equal(&mut l, &p[11], &p[13])?; // selected vector owns the pre-reward backing
        let parts = c.add(&mut l, &p[15], &p[16])?;
        c.equal(&mut l, &parts, &p[14])?;
        c.nonzero(&mut l, &p[13])?;
        c.nonzero(&mut l, &p[17])?;
        c.nonzero(&mut l, &p[18])?;
        let grown = c.add(&mut l, &p[13], &p[16])?;
        let lhs = c.mul(&mut l, &p[17], &p[13])?;
        let rhs = c.mul(&mut l, &grown, &p[18])?;
        c.equal(&mut l, &lhs, &rhs)?;
        let retained_principal = c.sub(&mut l, &p[11], &p[12])?;
        c.range(&mut l, &retained_principal, 32)?;
        c.nonzero(&mut l, &retained_principal)?;
        c.nonzero(&mut l, &p[12])?;
        let window = c.constant(&mut l, Fp::from(WINDOW))?;
        let maturity = c.add(&mut l, &p[22], &window)?;
        c.equal(&mut l, &maturity, &p[23])?;
        c.equal(&mut l, &p[6], &p[21])?;
        c.equal(&mut l, &a[10], &p[25])?;
        let (r, rcm) = claim(&c, &mut l, &self.retained, &p, &own, self.unknown)?;
        let (e, ecm) = claim(&c, &mut l, &self.exiting, &p, &own, self.unknown)?;
        c.equal(&mut l, &rcm, &p[9])?;
        c.equal(&mut l, &ecm, &p[10])?;
        let delta = c.sub(&mut l, &r[11], &e[11])?;
        c.nonzero(&mut l, &delta)?;
        let delta = c.sub(&mut l, &r[11], &a[11])?;
        c.nonzero(&mut l, &delta)?;
        let delta = c.sub(&mut l, &e[11], &a[11])?;
        c.nonzero(&mut l, &delta)?;
        for (x, principal, class, mature) in [
            (&r, &retained_principal, 1, None),
            (&e, &p[12], 2, Some(&p[23])),
        ] {
            fixed(&c, &mut l, &x[1], class)?;
            c.equal(&mut l, &x[4], principal)?;
            c.equal(&mut l, &x[5], &p[19])?;
            c.equal(&mut l, &x[6], &p[20])?;
            c.equal(&mut l, &x[9], &a[9])?;
            c.equal(&mut l, &x[10], &a[10])?;
            if let Some(m) = mature {
                c.equal(&mut l, &x[7], m)?;
                c.equal(&mut l, &x[8], m)?;
            } else {
                fixed(&c, &mut l, &x[7], 0)?;
                fixed(&c, &mut l, &x[8], 0)?;
            }
            let lhs = c.mul(&mut l, &x[2], &p[18])?;
            let pg = c.mul(&mut l, principal, &p[17])?;
            let rhs = c.mul(&mut l, &pg, &x[3])?;
            c.equal(&mut l, &lhs, &rhs)?;
        }
        Ok(())
    }
}
