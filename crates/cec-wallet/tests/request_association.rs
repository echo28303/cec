//! Ordinary external consumer: private construction DATA, never a payment claim.
use cec_nam::{
    note::{FieldBytes, NATIVE},
    private::{
        Association, KeyPurpose, PAYLOAD_LEN, Payload, REQUEST_PAYLOAD_LEN, RequestAssociation,
    },
};

#[test]
fn normal_consumer_private_request_payload_and_legacy_boundary() {
    let mut canonical_owner = [0; 32];
    canonical_owner[0] = 9;
    let owner = FieldBytes::new(canonical_owner).unwrap();
    for format in [2, 3] {
        let claim = RequestAssociation::new(format, [7; 32]).unwrap();
        let opening = claim.opening(&[1; 32], 0, NATIVE, 23, owner).unwrap();
        let commitment = opening.commitment().unwrap();
        let mut payload = Payload {
            context: [1; 32],
            transaction: [2; 32],
            output_index: 0,
            opening,
            association: Association {
                recipient: owner.bytes(),
                delivery_key: [3; 32],
                recovery_key: [4; 32],
                generation: 1,
                purpose: KeyPurpose::Delivery,
            },
            request: Some(claim.clone()),
        };
        let bytes = payload.encode().unwrap();
        assert_eq!(bytes.len(), REQUEST_PAYLOAD_LEN);
        let recovered = Payload::decode(&bytes).unwrap();
        assert!(recovered == payload);
        recovered
            .check_association(
                &[commitment],
                &[1; 32],
                &[2; 32],
                owner,
                &payload.association,
            )
            .unwrap();
        let mut other_request = claim.clone();
        other_request.digest[0] ^= 1;
        assert!(
            other_request
                .check(&[1; 32], 0, &payload.opening, commitment)
                .is_err()
        );
        assert!(
            claim
                .check(&[1; 32], 1, &payload.opening, commitment)
                .is_err()
        );
        payload.request = None;
        let legacy = payload.encode().unwrap();
        assert_eq!(legacy.len(), PAYLOAD_LEN);
        assert!(Payload::decode(&legacy).unwrap().request.is_none());
        let mut relabeled = bytes.to_vec();
        relabeled[b"CEC-NAM-PRIVATE".len()] = 1;
        assert!(Payload::decode(&relabeled).is_err());
    }
}
