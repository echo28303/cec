// Additive offline exporter support; append to halo2_proofs/src/poly/domain.rs.
impl<F: ff::PrimeField> EvaluationDomain<F> {
    pub(crate) fn cec_canonical_domain_v1(&self) -> Vec<u8> {
        let mut b=Vec::new();b.extend_from_slice(&self.k.to_le_bytes());b.extend_from_slice(&self.extended_k.to_le_bytes());
        b.extend_from_slice(&(self.omega.to_repr().as_ref().len() as u64).to_le_bytes());b.extend_from_slice(self.omega.to_repr().as_ref());
        b.extend_from_slice(&self.quotient_poly_degree.to_le_bytes());b
    }
}
