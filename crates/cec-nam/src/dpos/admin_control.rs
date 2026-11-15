//! Current live-candidate controls. DATA decoding never grants authority. The
//! original administrator signs the completed NAM candidate, including funding
//! proof; consensus possession has its own non-voting registration domain.
use super::{Context, Id, Reader, Registration, Reject, Result, Signature, digest};
use crate::{
    genesis_partition,
    operation::{Candidate, Kind},
    put_bytes, supply,
};

const TAG: &[u8; 8] = b"CECLIVE2";
const CONTINUITY_TAG: &[u8; 8] = b"CECLIVE3";
/// Header, largest canonical bootstrap registration, and consensus possession.
/// This is below the common candidate bound and reuses its metadata policy.
pub const MAX_CONTROL_BYTES: usize =
    8 + 8 * 32 + 8 + 1 + 160 + 4 * 4 + 8 + 4 + genesis_partition::MAX_METADATA + 2 + 64;

#[derive(Clone, PartialEq, Eq)]
pub enum ControlAction {
    Register {
        registration: Registration,
        consensus_pop: [u8; 64],
    },
    FinancialEnroll {
        financial_key: Id,
        possession: [u8; 64],
    },
    RotateConsensus {
        old_key: Id,
        new_key: Id,
        possession: [u8; 64],
    },
    Retire,
    Metadata {
        metadata: String,
    },
    Pause,
    Return,
    HigherMinimum {
        minimum: u64,
    },
    /// Complete resulting pair. The staking fold owns origin/current ceilings,
    /// monotonic decreases, pending commitments and prospective effect timing.
    Commission {
        current: u32,
        maximum: u32,
    },
}
#[derive(Clone, PartialEq, Eq)]
pub struct ControlRequest {
    pub context: Context,
    pub nam_context: Id,
    pub pool: Id,
    pub request_id: Id,
    pub sequence: u64,
    pub action: ControlAction,
}
/// Signature/context/sequence evidence only. Current registry uniqueness, role
/// history, protocol minimum, monotonic minimum, commission policy and eligibility
/// remain owned by the authenticated staking fold. Fee ownership remains owned
/// by NAM's proof.
#[derive(Clone)]
pub struct CheckedControl {
    request: ControlRequest,
    candidate_identity: Id,
}
impl CheckedControl {
    pub fn request(&self) -> &ControlRequest {
        &self.request
    }
    pub fn candidate_identity(&self) -> Id {
        self.candidate_identity
    }
}
impl ControlRequest {
    fn body(&self, include_pop: bool) -> Result<Vec<u8>> {
        let ids = [
            self.context.network,
            self.context.genesis,
            self.context.configuration,
            self.context.profile,
            self.context.state_binding,
            self.nam_context,
            self.pool,
            self.request_id,
        ];
        if ids.contains(&[0; 32]) || self.sequence == 0 {
            return Err(Reject::Shape);
        }
        let mut bytes = if self.continuity_action() {
            CONTINUITY_TAG
        } else {
            TAG
        }
        .to_vec();
        for id in ids {
            bytes.extend(id);
        }
        bytes.extend(self.sequence.to_le_bytes());
        match &self.action {
            ControlAction::Register {
                registration,
                consensus_pop,
            } => {
                if registration.pool != self.pool
                    || registration.pool
                        != genesis_partition::stable_pool_id(
                            self.context.network,
                            registration.operator,
                        )
                    || registration.commission != registration.initial_commission
                    || registration.paused
                {
                    return Err(Reject::Shape);
                }
                bytes.push(1);
                bytes.extend(registration.encode()?);
                if include_pop {
                    bytes.extend(consensus_pop);
                }
            }
            ControlAction::FinancialEnroll {
                financial_key,
                possession,
            } => {
                supply::key(*financial_key)?;
                bytes.push(7);
                bytes.extend(financial_key);
                if include_pop {
                    bytes.extend(possession);
                }
            }
            ControlAction::RotateConsensus {
                old_key,
                new_key,
                possession,
            } => {
                supply::key(*old_key)?;
                supply::key(*new_key)?;
                if old_key == new_key {
                    return Err(Reject::Shape);
                }
                bytes.push(8);
                bytes.extend(old_key);
                bytes.extend(new_key);
                if include_pop {
                    bytes.extend(possession);
                }
            }
            ControlAction::Retire => bytes.push(9),
            ControlAction::Metadata { metadata } => {
                if metadata.len() > genesis_partition::MAX_METADATA {
                    return Err(Reject::Bounds);
                }
                bytes.push(2);
                put_bytes(&mut bytes, metadata.as_bytes())?;
            }
            ControlAction::Pause => bytes.push(3),
            ControlAction::Return => bytes.push(4),
            ControlAction::HigherMinimum { minimum } => {
                if *minimum == 0 {
                    return Err(Reject::Bounds);
                }
                bytes.push(5);
                bytes.extend(minimum.to_le_bytes());
            }
            ControlAction::Commission { current, maximum } => {
                if *current > genesis_partition::COMMISSION_SCALE
                    || *maximum > genesis_partition::COMMISSION_SCALE
                    || current > maximum
                {
                    return Err(Reject::Bounds);
                }
                bytes.push(6);
                bytes.extend(current.to_le_bytes());
                bytes.extend(maximum.to_le_bytes());
            }
        }
        if bytes.len() > MAX_CONTROL_BYTES {
            return Err(Reject::Bounds);
        }
        Ok(bytes)
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.body(true)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_CONTROL_BYTES {
            return Err(Reject::Bounds);
        }
        let mut r = Reader::new(bytes);
        let tag = r.array::<8>()?;
        if &tag != TAG && &tag != CONTINUITY_TAG {
            return Err(Reject::Encoding);
        }
        let context = Context {
            network: r.array()?,
            genesis: r.array()?,
            configuration: r.array()?,
            profile: r.array()?,
            state_binding: r.array()?,
        };
        let nam_context = r.array()?;
        let pool = r.array()?;
        let request_id = r.array()?;
        let sequence = r.u64()?;
        let action = match r.byte()? {
            1 => ControlAction::Register {
                registration: Registration::decode(&mut r)?,
                consensus_pop: r.array()?,
            },
            2 => ControlAction::Metadata {
                metadata: String::from_utf8(r.bytes(genesis_partition::MAX_METADATA)?)
                    .map_err(|_| Reject::Encoding)?,
            },
            3 => ControlAction::Pause,
            4 => ControlAction::Return,
            5 => ControlAction::HigherMinimum { minimum: r.u64()? },
            6 => ControlAction::Commission {
                current: r.u32()?,
                maximum: r.u32()?,
            },
            7 if &tag == CONTINUITY_TAG => ControlAction::FinancialEnroll {
                financial_key: r.array()?,
                possession: r.array()?,
            },
            8 if &tag == CONTINUITY_TAG => ControlAction::RotateConsensus {
                old_key: r.array()?,
                new_key: r.array()?,
                possession: r.array()?,
            },
            9 if &tag == CONTINUITY_TAG => ControlAction::Retire,
            _ => return Err(Reject::Encoding),
        };
        r.end()?;
        let request = Self {
            context,
            nam_context,
            pool,
            request_id,
            sequence,
            action,
        };
        if request.encode()? != bytes {
            return Err(Reject::Encoding);
        }
        Ok(request)
    }
    /// Sign before constructing the completed proof-bearing administrator
    /// candidate. Excludes PoP itself and the later administrator signature.
    pub fn registration_pop_message(&self) -> Result<Id> {
        if !matches!(self.action, ControlAction::Register { .. }) {
            return Err(Reject::Shape);
        }
        Ok(digest(
            b"CEC/DPoS/live-registration-possession/NOT-A-VOTE/v1",
            &[&self.body(false)?],
        ))
    }
    pub fn identity(&self) -> Result<Id> {
        Ok(digest(
            b"CEC/DPoS/live-control-request/v1",
            &[&self.encode()?],
        ))
    }
    pub fn continuity_action(&self) -> bool {
        matches!(
            self.action,
            ControlAction::FinancialEnroll { .. }
                | ControlAction::RotateConsensus { .. }
                | ControlAction::Retire
        )
    }
    pub fn possession_message(&self) -> Result<Id> {
        let domain: &[u8] = match self.action {
            ControlAction::FinancialEnroll { .. } => {
                b"CEC/DPoS/financial-enrollment-possession/NOT-A-VOTE/v1"
            }
            ControlAction::RotateConsensus { .. } => {
                b"CEC/DPoS/continuity-consensus-possession/NOT-A-VOTE/v1"
            }
            _ => return Err(Reject::Shape),
        };
        Ok(digest(domain, &[&self.body(false)?]))
    }
    pub fn authorization_signatures(&self) -> u64 {
        1 + u64::from(matches!(
            self.action,
            ControlAction::Register { .. }
                | ControlAction::FinancialEnroll { .. }
                | ControlAction::RotateConsensus { .. }
        ))
    }
    /// `original` must be the immutable authenticated origin registration for an
    /// existing pool, not a caller-provided replacement. No current key becomes
    /// administrator through consensus rotation or fee funding.
    pub fn verify_candidate(
        &self,
        candidate: &Candidate,
        expected: Context,
        original: Option<&Registration>,
        expected_next_sequence: u64,
    ) -> Result<CheckedControl> {
        let Kind::DposAdmin { statement } = &candidate.body.kind else {
            return Err(Reject::Shape);
        };
        if self.context != expected
            || self.nam_context != candidate.body.context.identity()
            || self.sequence != expected_next_sequence
            || *statement != self.encode()?
        {
            return Err(Reject::Context);
        }
        let operator = match (&self.action, original) {
            (
                ControlAction::Register {
                    registration,
                    consensus_pop,
                },
                None,
            ) => {
                if self.sequence != 1 {
                    return Err(Reject::Shape);
                }
                supply::key(registration.consensus)?
                    .verify_strict(
                        &self.registration_pop_message()?,
                        &Signature::from_bytes(consensus_pop),
                    )
                    .map_err(|_| Reject::Authorization)?;
                registration.operator
            }
            (ControlAction::Register { .. }, Some(_)) | (_, None) => {
                return Err(Reject::Authorization);
            }
            (_, Some(registration)) => {
                registration.encode()?;
                if registration.pool != self.pool
                    || registration.pool
                        != genesis_partition::stable_pool_id(
                            expected.network,
                            registration.operator,
                        )
                {
                    return Err(Reject::Context);
                }
                registration.operator
            }
        };
        match &self.action {
            ControlAction::FinancialEnroll {
                financial_key,
                possession,
            } => {
                if *financial_key == operator
                    || original.is_some_and(|r| r.consensus == *financial_key)
                {
                    return Err(Reject::Authorization);
                }
                supply::key(*financial_key)?
                    .verify_strict(
                        &self.possession_message()?,
                        &Signature::from_bytes(possession),
                    )
                    .map_err(|_| Reject::Authorization)?;
            }
            ControlAction::RotateConsensus {
                new_key,
                possession,
                ..
            } => {
                if *new_key == operator {
                    return Err(Reject::Authorization);
                }
                supply::key(*new_key)?
                    .verify_strict(
                        &self.possession_message()?,
                        &Signature::from_bytes(possession),
                    )
                    .map_err(|_| Reject::Authorization)?;
            }
            _ => (),
        }
        candidate.check_signature(&candidate.body.context, operator)?;
        Ok(CheckedControl {
            request: self.clone(),
            candidate_identity: candidate.identity()?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        note::FieldBytes,
        operation::{Body, Context as NamContext},
    };
    use ed25519_dalek::{Signer, SigningKey};
    use pasta_curves::Fp;

    fn fixture() -> (ControlRequest, Candidate, SigningKey, SigningKey) {
        let admin = SigningKey::from_bytes(&[71; 32]);
        let consensus = SigningKey::from_bytes(&[72; 32]);
        let nam = NamContext {
            bootstrap: [1; 32],
            genesis: [2; 32],
            proof: [3; 32],
            policy: [4; 32],
        };
        let context = Context {
            network: [5; 32],
            genesis: [6; 32],
            configuration: [7; 32],
            profile: [8; 32],
            state_binding: [9; 32],
        };
        let pool =
            genesis_partition::stable_pool_id(context.network, admin.verifying_key().to_bytes());
        let registration = Registration {
            pool,
            operator: admin.verifying_key().to_bytes(),
            consensus: consensus.verifying_key().to_bytes(),
            financial_owner: FieldBytes::from_field(Fp::from(10)),
            initial_commission: 100,
            commission: 100,
            maximum_commission: 200,
            self_bond_minimum: 1,
            metadata: String::new(),
            sequence: 0,
            paused: false,
            retired: false,
        };
        let mut request = ControlRequest {
            context,
            nam_context: nam.identity(),
            pool,
            request_id: [11; 32],
            sequence: 1,
            action: ControlAction::Register {
                registration,
                consensus_pop: [0; 64],
            },
        };
        let possession = consensus
            .sign(&request.registration_pop_message().unwrap())
            .to_bytes();
        let ControlAction::Register { consensus_pop, .. } = &mut request.action else {
            unreachable!()
        };
        *consensus_pop = possession;
        let mut candidate = Candidate {
            body: Body {
                admission: crate::operation::AdmissionPolicy::HistoricalNam2,
                context: nam,
                root: FieldBytes::from_field(Fp::from(0)),
                nullifiers: vec![],
                outputs: vec![],
                fee: 0,
                kind: Kind::DposAdmin {
                    statement: request.encode().unwrap(),
                },
            },
            proof: vec![],
            signature: None,
        };
        candidate.signature = Some(
            admin
                .sign(&candidate.authorization_message().unwrap())
                .to_bytes(),
        );
        (request, candidate, admin, consensus)
    }
    fn signed(request: &ControlRequest, template: &Candidate, key: &SigningKey) -> Candidate {
        let mut candidate = template.clone();
        candidate.body.kind = Kind::DposAdmin {
            statement: request.encode().unwrap(),
        };
        candidate.signature = Some(
            key.sign(&candidate.authorization_message().unwrap())
                .to_bytes(),
        );
        candidate
    }
    #[test]
    fn live_control_real_admin_possession_full_context_and_funding_bytes() {
        let (request, candidate, admin, consensus) = fixture();
        let checked = request
            .verify_candidate(&candidate, request.context, None, 1)
            .unwrap();
        assert!(checked.request() == &request);
        assert_eq!(checked.candidate_identity(), candidate.identity().unwrap());
        assert_eq!(
            crate::fees::candidate_resources(&candidate)
                .unwrap()
                .auth_signatures,
            2
        );
        assert!(
            request
                .verify_candidate(
                    &signed(&request, &candidate, &consensus),
                    request.context,
                    None,
                    1
                )
                .is_err()
        );
        assert!(
            request
                .verify_candidate(&candidate, request.context, None, 2)
                .is_err()
        );
        let ControlAction::Register { registration, .. } = &request.action else {
            unreachable!()
        };
        assert!(
            request
                .verify_candidate(&candidate, request.context, Some(registration), 1)
                .is_err()
        );
        for index in 0..5 {
            let mut wrong = request.context;
            let field = match index {
                0 => &mut wrong.network,
                1 => &mut wrong.genesis,
                2 => &mut wrong.configuration,
                3 => &mut wrong.profile,
                _ => &mut wrong.state_binding,
            };
            field[0] ^= 1;
            assert!(
                request
                    .verify_candidate(&candidate, wrong, None, 1)
                    .is_err()
            );
        }
        let mut no_pop = request.clone();
        let ControlAction::Register { consensus_pop, .. } = &mut no_pop.action else {
            unreachable!()
        };
        *consensus_pop = [0; 64];
        assert!(
            no_pop
                .verify_candidate(
                    &signed(&no_pop, &candidate, &admin),
                    request.context,
                    None,
                    1
                )
                .is_err()
        );
        // Authentication binds proof bytes even though cryptographic funding
        // verification is deliberately owned by the common monetary verifier.
        let mut funded = candidate.clone();
        funded.body.root = FieldBytes::from_field(Fp::from(12));
        funded.body.nullifiers = vec![FieldBytes::from_field(Fp::from(13))];
        funded.body.fee = 1;
        funded.proof = vec![1];
        funded.signature = Some(
            admin
                .sign(&funded.authorization_message().unwrap())
                .to_bytes(),
        );
        assert!(
            request
                .verify_candidate(&funded, request.context, None, 1)
                .is_ok()
        );
        funded.proof[0] ^= 1;
        assert!(
            request
                .verify_candidate(&funded, request.context, None, 1)
                .is_err()
        );
    }
    #[test]
    fn live_control_closed_canonical_grammar_and_origin_authority() {
        let (request, candidate, admin, consensus) = fixture();
        let bytes = request.encode().unwrap();
        assert!(ControlRequest::decode(&bytes).unwrap() == request);
        assert!(Candidate::decode(&candidate.encode().unwrap()).unwrap() == candidate);
        for end in 0..bytes.len() {
            assert!(ControlRequest::decode(&bytes[..end]).is_err());
        }
        let mut appended = bytes.clone();
        appended.push(0);
        assert!(ControlRequest::decode(&appended).is_err());
        let mut unknown = bytes;
        unknown[8 + 8 * 32 + 8] = 7;
        assert!(ControlRequest::decode(&unknown).is_err());
        let ControlAction::Register { registration, .. } = &request.action else {
            unreachable!()
        };
        for action in [
            ControlAction::Metadata {
                metadata: "bounded optional description".into(),
            },
            ControlAction::Pause,
            ControlAction::Return,
            ControlAction::HigherMinimum { minimum: 2 },
            ControlAction::Commission {
                current: 50,
                maximum: 100,
            },
        ] {
            let mut edit = request.clone();
            edit.action = action;
            edit.sequence = 2;
            let candidate = signed(&edit, &candidate, &admin);
            assert!(
                edit.verify_candidate(&candidate, edit.context, Some(registration), 2)
                    .is_ok()
            );
            assert_eq!(
                crate::fees::candidate_resources(&candidate)
                    .unwrap()
                    .auth_signatures,
                1
            );
            assert!(
                edit.verify_candidate(
                    &signed(&edit, &candidate, &consensus),
                    edit.context,
                    Some(registration),
                    2
                )
                .is_err()
            );
            assert!(
                edit.verify_candidate(&candidate, edit.context, None, 2)
                    .is_err()
            );
        }
        let mut oversized = request.clone();
        oversized.action = ControlAction::Metadata {
            metadata: "x".repeat(genesis_partition::MAX_METADATA + 1),
        };
        assert!(oversized.encode().is_err());
        let mut mismatch = request.clone();
        mismatch.nam_context = [99; 32];
        let mut candidate = candidate.clone();
        candidate.body.kind = Kind::DposAdmin {
            statement: mismatch.encode().unwrap(),
        };
        assert!(candidate.body.validate().is_err());
        let mut invalid = request.clone();
        let ControlAction::Register { registration, .. } = &mut invalid.action else {
            unreachable!()
        };
        registration.commission -= 1;
        assert!(invalid.encode().is_err());
    }

    #[test]
    fn live_commission_real_admin_binds_complete_pair_and_context() {
        let (mut request, template, admin, consensus) = fixture();
        let ControlAction::Register { registration, .. } = request.action.clone() else {
            unreachable!()
        };
        request.sequence = 2;
        request.action = ControlAction::Commission {
            current: 50,
            maximum: 100,
        };
        let candidate = signed(&request, &template, &admin);
        let checked = request
            .verify_candidate(&candidate, request.context, Some(&registration), 2)
            .unwrap();
        assert!(checked.request() == &request);
        assert_eq!(checked.candidate_identity(), candidate.identity().unwrap());
        assert_eq!(
            request
                .verify_candidate(&candidate, request.context, Some(&registration), 2)
                .unwrap()
                .candidate_identity(),
            checked.candidate_identity()
        );
        assert_eq!(request.authorization_signatures(), 1);
        assert_eq!(
            crate::fees::candidate_resources(&candidate)
                .unwrap()
                .auth_signatures,
            1
        );
        for key in [&consensus, &SigningKey::from_bytes(&[73; 32])] {
            assert!(
                request
                    .verify_candidate(
                        &signed(&request, &template, key),
                        request.context,
                        Some(&registration),
                        2,
                    )
                    .is_err()
            );
        }
        assert!(
            request
                .verify_candidate(&candidate, request.context, None, 2)
                .is_err()
        );
        assert!(
            request
                .verify_candidate(&candidate, request.context, Some(&registration), 3)
                .is_err()
        );
        for index in 0..5 {
            let mut wrong = request.context;
            let field = match index {
                0 => &mut wrong.network,
                1 => &mut wrong.genesis,
                2 => &mut wrong.configuration,
                3 => &mut wrong.profile,
                _ => &mut wrong.state_binding,
            };
            field[0] ^= 1;
            assert!(
                request
                    .verify_candidate(&candidate, wrong, Some(&registration), 2)
                    .is_err()
            );
        }
        for index in 0..6 {
            let mut altered = request.clone();
            match index {
                0 => altered.nam_context[0] ^= 1,
                1 => altered.pool[0] ^= 1,
                2 => altered.request_id[0] ^= 1,
                3 => altered.sequence += 1,
                4 => {
                    altered.action = ControlAction::Commission {
                        current: 49,
                        maximum: 100,
                    };
                }
                _ => {
                    altered.action = ControlAction::Commission {
                        current: 50,
                        maximum: 99,
                    };
                }
            }
            // Match the altered intent, but retain the old signature. Neither
            // member of the pair nor another signed field is mutable afterward.
            let mut changed = candidate.clone();
            changed.body.kind = Kind::DposAdmin {
                statement: altered.encode().unwrap(),
            };
            assert!(
                altered
                    .verify_candidate(&changed, request.context, Some(&registration), 2)
                    .is_err()
            );
        }
        let mut wrong_signature = candidate.clone();
        wrong_signature.signature.as_mut().unwrap()[0] ^= 1;
        assert!(
            request
                .verify_candidate(&wrong_signature, request.context, Some(&registration), 2)
                .is_err()
        );
        // Funding cryptography remains the monetary verifier's responsibility;
        // administrator authorization still binds the complete proof and fee.
        let mut funded = candidate.clone();
        funded.body.root = FieldBytes::from_field(Fp::from(12));
        funded.body.nullifiers = vec![FieldBytes::from_field(Fp::from(13))];
        funded.body.fee = 1;
        funded.proof = vec![1];
        funded = signed(&request, &funded, &admin);
        assert!(
            request
                .verify_candidate(&funded, request.context, Some(&registration), 2)
                .is_ok()
        );
        for change_proof in [false, true] {
            let mut changed = funded.clone();
            if change_proof {
                changed.proof[0] ^= 1;
            } else {
                changed.body.fee += 1;
            }
            assert!(
                request
                    .verify_candidate(&changed, request.context, Some(&registration), 2)
                    .is_err()
            );
        }
    }

    #[test]
    fn live_commission_closed_exact_integer_bounds_and_canonical_encoding() {
        let (mut request, _, _, _) = fixture();
        request.sequence = 2;
        let scale = genesis_partition::COMMISSION_SCALE;
        const PAIR_OFFSET: usize = 8 + 8 * 32 + 8 + 1;
        for (current, maximum) in [(0, 0), (0, scale), (1, 1), (20_000, 50_000), (scale, scale)] {
            request.action = ControlAction::Commission { current, maximum };
            let bytes = request.encode().unwrap();
            assert_eq!(bytes.len(), PAIR_OFFSET + 8);
            assert_eq!(&bytes[..8], b"CECLIVE2");
            assert_eq!(bytes[PAIR_OFFSET - 1], 6);
            assert_eq!(&bytes[PAIR_OFFSET..PAIR_OFFSET + 4], &current.to_le_bytes());
            assert_eq!(&bytes[PAIR_OFFSET + 4..], &maximum.to_le_bytes());
            assert!(ControlRequest::decode(&bytes).unwrap() == request);
        }
        let bytes = request.encode().unwrap();
        for end in 0..bytes.len() {
            assert!(ControlRequest::decode(&bytes[..end]).is_err());
        }
        let mut appended = bytes.clone();
        appended.push(0);
        assert!(ControlRequest::decode(&appended).is_err());
        let mut obsolete = bytes.clone();
        obsolete[..8].copy_from_slice(b"CECLIVE1");
        assert!(ControlRequest::decode(&obsolete).is_err());
        let mut unknown = bytes.clone();
        unknown[PAIR_OFFSET - 1] = 7;
        assert!(ControlRequest::decode(&unknown).is_err());
        assert!(ControlRequest::decode(&vec![0; MAX_CONTROL_BYTES + 1]).is_err());
        for (current, maximum) in [
            (scale + 1, scale),
            (0, scale + 1),
            (1, 0),
            (u32::MAX, u32::MAX),
        ] {
            request.action = ControlAction::Commission { current, maximum };
            assert!(request.encode().is_err());
            let mut invalid = bytes.clone();
            invalid[PAIR_OFFSET..PAIR_OFFSET + 4].copy_from_slice(&current.to_le_bytes());
            invalid[PAIR_OFFSET + 4..].copy_from_slice(&maximum.to_le_bytes());
            assert!(ControlRequest::decode(&invalid).is_err());
        }
    }
    #[test]
    fn b03_financial_enrollment_and_repeated_successor_authorizations() {
        let (registration_request, template, admin, consensus) = fixture();
        let ControlAction::Register { registration, .. } = registration_request.action.clone()
        else {
            unreachable!()
        };
        let financial = SigningKey::from_bytes(&[81; 32]);
        let successor1 = SigningKey::from_bytes(&[82; 32]);
        let successor2 = SigningKey::from_bytes(&[83; 32]);
        let mut request = registration_request.clone();
        for (sequence, action, pop_key) in [
            (
                2,
                ControlAction::FinancialEnroll {
                    financial_key: financial.verifying_key().to_bytes(),
                    possession: [0; 64],
                },
                &financial,
            ),
            (
                3,
                ControlAction::RotateConsensus {
                    old_key: consensus.verifying_key().to_bytes(),
                    new_key: successor1.verifying_key().to_bytes(),
                    possession: [0; 64],
                },
                &successor1,
            ),
            (
                4,
                ControlAction::RotateConsensus {
                    old_key: successor1.verifying_key().to_bytes(),
                    new_key: successor2.verifying_key().to_bytes(),
                    possession: [0; 64],
                },
                &successor2,
            ),
        ] {
            request.sequence = sequence;
            request.request_id = [sequence as u8; 32];
            request.action = action;
            let signature = pop_key
                .sign(&request.possession_message().unwrap())
                .to_bytes();
            match &mut request.action {
                ControlAction::FinancialEnroll { possession, .. }
                | ControlAction::RotateConsensus { possession, .. } => *possession = signature,
                _ => unreachable!(),
            }
            let candidate = signed(&request, &template, &admin);
            assert!(
                request
                    .verify_candidate(&candidate, request.context, Some(&registration), sequence)
                    .is_ok()
            );
            assert_eq!(&request.encode().unwrap()[..8], b"CECLIVE3");
            assert!(ControlRequest::decode(&request.encode().unwrap()).unwrap() == request);
            assert_eq!(request.authorization_signatures(), 2);
            let wrong = signed(&request, &template, pop_key);
            assert!(
                request
                    .verify_candidate(&wrong, request.context, Some(&registration), sequence)
                    .is_err()
            );
            let mut altered = request.clone();
            match &mut altered.action {
                ControlAction::FinancialEnroll { possession, .. }
                | ControlAction::RotateConsensus { possession, .. } => possession[0] ^= 1,
                _ => unreachable!(),
            }
            assert!(
                altered
                    .verify_candidate(
                        &signed(&altered, &template, &admin),
                        request.context,
                        Some(&registration),
                        sequence
                    )
                    .is_err()
            );
            let mut old_grammar = request.encode().unwrap();
            old_grammar[..8].copy_from_slice(b"CECLIVE2");
            assert!(ControlRequest::decode(&old_grammar).is_err());
            let mut replacement_root = request.encode().unwrap();
            replacement_root[8 + 8 * 32 + 8] = 10;
            assert!(ControlRequest::decode(&replacement_root).is_err());
        }
    }
}
