// Additive offline exporter; append to orchard/src/circuit.rs.
impl VerifyingKey {
    /// Exports the public corrected key and IPA parameters in CEC canonical v1 encoding.
    pub fn cec_canonical_vk_v1(&self) -> Vec<u8> {
        assert_eq!(self.circuit_version, OrchardCircuitVersion::FixedPostNu6_2);
        let mut out=b"CEC-ORCHARD-FIXED-V2-VK-v1\0".to_vec();
        let mut params=Vec::new();self.params.write(&mut params).expect("Vec write");
        out.extend_from_slice(&(params.len() as u64).to_le_bytes());out.extend_from_slice(&params);
        let key=self.vk.cec_canonical_vk_v1();out.extend_from_slice(&(key.len() as u64).to_le_bytes());out.extend_from_slice(&key);out
    }
}
