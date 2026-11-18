//! Emits deterministic DATA vectors for the independent Go NAM3 guard decoder.
//! The test-only keys and opaque proof bytes have no chain or monetary authority.
use cec_nam::{
    Id,
    dpos::admin::{Context as ControlContext, ControlAction, ControlRequest},
    genesis_partition::{Registration, stable_pool_id},
    note::FieldBytes,
    operation::{AdmissionPolicy, Body, Candidate, Context, Kind},
};
use ed25519_dalek::{Signer, SigningKey};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn field(value: u8) -> FieldBytes {
    let mut bytes: Id = [0; 32];
    bytes[0] = value;
    FieldBytes::new(bytes).unwrap()
}

fn main() {
    let operator = SigningKey::from_bytes(&[71; 32]);
    let consensus = SigningKey::from_bytes(&[72; 32]);
    let financial = SigningKey::from_bytes(&[73; 32]);
    let operator_public = operator.verifying_key().to_bytes();
    let financial_public = financial.verifying_key().to_bytes();
    let nam_context = Context {
        bootstrap: [1; 32],
        genesis: [2; 32],
        proof: [3; 32],
        policy: [4; 32],
    };
    let context = ControlContext {
        network: [5; 32],
        genesis: [6; 32],
        configuration: [7; 32],
        profile: [8; 32],
        state_binding: [9; 32],
    };
    let pool = stable_pool_id(context.network, operator_public);
    let origin = Registration {
        pool,
        operator: operator_public,
        consensus: consensus.verifying_key().to_bytes(),
        financial_owner: field(1),
        initial_commission: 100_000,
        commission: 100_000,
        maximum_commission: 200_000,
        self_bond_minimum: 1_000_000,
        metadata: "NAM3 guard vector".into(),
        sequence: 0,
        paused: false,
        retired: false,
    };
    let mut register = ControlRequest {
        context,
        nam_context: nam_context.identity(),
        pool,
        request_id: [10; 32],
        sequence: 1,
        action: ControlAction::Register {
            registration: origin.clone(),
            consensus_pop: [0; 64],
        },
    };
    register.action = ControlAction::Register {
        registration: origin.clone(),
        consensus_pop: consensus
            .sign(&register.registration_pop_message().unwrap())
            .to_bytes(),
    };
    let mut enroll = ControlRequest {
        request_id: [11; 32],
        sequence: 2,
        action: ControlAction::FinancialEnroll {
            financial_key: financial_public,
            possession: [0; 64],
        },
        ..register.clone()
    };
    enroll.action = ControlAction::FinancialEnroll {
        financial_key: financial_public,
        possession: financial
            .sign(&enroll.possession_message().unwrap())
            .to_bytes(),
    };

    println!("const nam3RustVectors = `");
    for (name, request, admission, funded) in [
        (
            "no_expiration",
            &enroll,
            AdmissionPolicy::NoExpiration,
            false,
        ),
        (
            "through_height",
            &enroll,
            AdmissionPolicy::ThroughHeight(7),
            false,
        ),
        (
            "funded_registration",
            &register,
            AdmissionPolicy::ThroughHeight(u64::MAX),
            true,
        ),
        (
            "historical_nam2",
            &enroll,
            AdmissionPolicy::HistoricalNam2,
            false,
        ),
    ] {
        let statement = request.encode().unwrap();
        let mut candidate = Candidate {
            body: Body {
                context: nam_context.clone(),
                root: field(if funded { 5 } else { 0 }),
                nullifiers: if funded {
                    vec![field(1), field(2)]
                } else {
                    vec![]
                },
                outputs: if funded {
                    vec![field(4), field(3)]
                } else {
                    vec![]
                },
                fee: if funded { 1 } else { 0 },
                admission,
                kind: Kind::DposAdmin { statement },
            },
            // The native application owns proof validation. This data exercises
            // nonempty proof framing and its binding in the administrator signature.
            proof: if funded {
                vec![0x61, 0x00, 0x62, 0xff]
            } else {
                vec![]
            },
            signature: None,
        };
        let message = candidate.authorization_message().unwrap();
        candidate.signature = Some(operator.sign(&message).to_bytes());
        let encoded = candidate.encode().unwrap();
        let decoded = Candidate::decode(&encoded).unwrap();
        request
            .verify_candidate(
                &decoded,
                context,
                if request.sequence == 1 {
                    None
                } else {
                    Some(&origin)
                },
                request.sequence,
            )
            .unwrap();
        println!(
            "{name} {} {} {}",
            hex(&operator_public),
            hex(&message),
            hex(&encoded)
        );
    }
    println!("`");
}
