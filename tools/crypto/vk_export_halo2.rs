// Additive, offline-only canonical VK exporter. It is appended to halo2_proofs/src/plonk.rs.
// No verifier, prover, circuit, or key-generation instructions are modified.
impl<C: CurveAffine> VerifyingKey<C> {
    /// CEC-VK-CANONICAL-v1. Fixed widths, native canonical field/point encodings.
    pub fn cec_canonical_vk_v1(&self) -> Vec<u8> {
        fn u(out: &mut Vec<u8>, x: usize) { out.extend_from_slice(&(x as u64).to_le_bytes()); }
        fn bytes(out: &mut Vec<u8>, x: &[u8]) { u(out,x.len());out.extend_from_slice(x); }
        fn col<T: ColumnType>(out: &mut Vec<u8>, c: &Column<T>) { out.push(match (*c.column_type()).into() { Any::Advice=>0,Any::Fixed=>1,Any::Instance=>2 });u(out,c.index()); }
        fn expr<F: ff::PrimeField>(out: &mut Vec<u8>, e: &Expression<F>) {
            match e {
                Expression::Constant(f)=>{out.push(0);bytes(out,f.to_repr().as_ref());},
                Expression::Selector(s)=>{out.push(1);u(out,s.0);out.push(u8::from(s.is_simple()));},
                Expression::Fixed(q)=>{out.push(2);u(out,q.index);u(out,q.column_index);out.extend_from_slice(&q.rotation.0.to_le_bytes());},
                Expression::Advice(q)=>{out.push(3);u(out,q.index);u(out,q.column_index);out.extend_from_slice(&q.rotation.0.to_le_bytes());},
                Expression::Instance(q)=>{out.push(4);u(out,q.index);u(out,q.column_index);out.extend_from_slice(&q.rotation.0.to_le_bytes());},
                Expression::Negated(a)=>{out.push(5);expr(out,a);},
                Expression::Sum(a,b)=>{out.push(6);expr(out,a);expr(out,b);},
                Expression::Product(a,b)=>{out.push(7);expr(out,a);expr(out,b);},
                Expression::Scaled(a,f)=>{out.push(8);expr(out,a);bytes(out,f.to_repr().as_ref());},
            }
        }
        fn queries<T: ColumnType>(out: &mut Vec<u8>, qs: &[(Column<T>,crate::poly::Rotation)]) { u(out,qs.len());for (c,r) in qs { col(out,c);out.extend_from_slice(&r.0.to_le_bytes()); } }
        let mut out=b"CEC-VK-CANONICAL-v1\0".to_vec();
        bytes(&mut out,C::Base::MODULUS.as_bytes());bytes(&mut out,C::Scalar::MODULUS.as_bytes());
        // This is exactly the minimal pinned evaluation-domain data, plus derived degree.
        bytes(&mut out,&self.domain.cec_canonical_domain_v1());u(&mut out,self.cs_degree);
        // The native transcript representative is included to bind the actual upstream
        // verifier transcript behavior. We do not use or export Rust Debug strings.
        bytes(&mut out,self.transcript_repr.to_repr().as_ref());
        u(&mut out,self.fixed_commitments.len());for p in &self.fixed_commitments { bytes(&mut out,p.to_bytes().as_ref()); }
        let p=self.permutation.commitments();u(&mut out,p.len());for p in p { bytes(&mut out,p.to_bytes().as_ref()); }
        let cs=&self.cs;
        for n in [cs.num_fixed_columns,cs.num_advice_columns,cs.num_instance_columns,cs.num_selectors] {u(&mut out,n);}
        // Every field in upstream PinnedConstraintSystem, preserving vector order.
        let gates:Vec<_>=cs.gates.iter().flat_map(|g|g.polynomials()).collect();u(&mut out,gates.len());for e in gates { expr(&mut out,e); }
        queries(&mut out,&cs.advice_queries);queries(&mut out,&cs.instance_queries);queries(&mut out,&cs.fixed_queries);
        let columns=cs.permutation.get_columns();u(&mut out,columns.len());for c in columns {col(&mut out,&c);}
        u(&mut out,cs.lookups.len());for lookup in &cs.lookups { for exps in [&lookup.input_expressions,&lookup.table_expressions] {u(&mut out,exps.len());for e in exps {expr(&mut out,e);}}}
        u(&mut out,cs.constants.len());for c in &cs.constants {col(&mut out,c);}
        match cs.minimum_degree {None=>out.push(0),Some(n)=>{out.push(1);u(&mut out,n);}}
        // selector_map is not needed to reconstruct the verifier, but include it so
        // auxiliary key-generation metadata cannot silently drift either.
        u(&mut out,cs.selector_map.len());for c in &cs.selector_map {col(&mut out,c);}
        out
    }
}
