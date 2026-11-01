use crate::wallet_store::dpos_owner_store::PlanData;
use cec_nam::{
    dpos::{Artifacts, Class, Metadata, Units, Witness},
    genesis_partition::Role,
    note::{self, FieldBytes},
};
fn field(n: u8) -> FieldBytes {
    let mut bytes = [0; 32];
    bytes[0] = n;
    FieldBytes::new(bytes).unwrap()
}
fn plan() -> PlanData {
    plan_with_role(Role::Delegation)
}
fn plan_with_role(role: Role) -> PlanData {
    let metadata = Metadata {
        pool: [1; 32],
        role,
        class: Class::Active,
        units: Units::from_atoms(1).unwrap(),
        effective_height: 1,
        maturity_seconds: 0,
        reservation: [0; 32],
        exposures: vec![],
    };
    let witness = Witness::adoption(
        [2; 32],
        [3; 32],
        [4; 32],
        field(7).field(),
        metadata,
        [5; 32],
        field(9),
    )
    .unwrap();
    PlanData::from_witness(&witness, field(9).bytes()).unwrap()
}
#[test]
fn retained_randomized_plan_roundtrip_wrong_owner_and_missing_dependency_refuse() {
    let plan = plan();
    let secret = field(7);
    let witness = plan.witness(secret).unwrap();
    assert_eq!(witness.statement.profile, Artifacts::profile());
    assert!(plan.witness(field(8)).is_err());
    let encoded = serde_json::to_vec(&plan).unwrap();
    let decoded: PlanData = serde_json::from_slice(&encoded).unwrap();
    assert!(decoded.witness(secret).unwrap().statement == witness.statement);
    assert!(
        decoded.witness(secret).unwrap().output_claims()[0]
            .commitment([2; 32], Artifacts::profile())
            .unwrap()
            == witness.output_claims()[0]
                .commitment([2; 32], Artifacts::profile())
                .unwrap()
    );
    let mut missing = plan.clone();
    missing.outputs.clear();
    assert!(missing.witness(secret).is_err());
    let mut substituted = plan.clone();
    substituted.native_root = field(10).bytes();
    assert!(substituted.witness(secret).is_err());
    let mut substituted = plan;
    substituted.outputs[0] = cec_api::encode(&[0; 207]);
    assert!(substituted.witness(secret).is_err());
}
#[test]
fn owner_commands_accept_no_private_witness_or_selected_settlement_data() {
    use crate::dpos_owner::Command;
    assert!(
        serde_json::from_str::<Command>(r#"{"op":"close","claim":"00","settlement":{}}"#).is_err()
    );
    assert!(
        serde_json::from_str::<Command>(r#"{"op":"redeem","claim":"00","payout_owner":"other"}"#)
            .is_err()
    );
    assert!(serde_json::from_str::<Command>(r#"{"op":"request","claim":"00","units":1}"#).is_ok());
    assert!(note::owner(field(7).field()).unwrap() != note::owner(field(8).field()).unwrap());
}

#[test]
fn commission_command_selects_only_public_cutoff_and_pool() {
    use crate::dpos_owner::Command;
    assert!(
        serde_json::from_str::<Command>(r#"{"op":"commission","pool":"00","through_height":240}"#)
            .is_ok()
    );
    for field in ["units", "owner", "opening", "predecessor", "candidate"] {
        let mut value = serde_json::json!({"op":"commission","pool":"00","through_height":240});
        value[field] = serde_json::json!(1);
        assert!(serde_json::from_value::<Command>(value).is_err(), "{field}");
    }
}

#[test]
fn retained_commission_selection_and_opening_roundtrip_together() {
    let original = plan_with_role(Role::SelfBond);
    let secret = field(7);
    let selected = original
        .witness(secret)
        .unwrap()
        .with_commission_selection(cec_nam::dpos::CommissionSelection {
            predecessor: 0,
            through_height: 12,
        })
        .unwrap();
    let retained = PlanData::from_witness(&selected, field(9).bytes()).unwrap();
    let decoded: PlanData =
        serde_json::from_slice(&serde_json::to_vec(&retained).unwrap()).unwrap();
    assert!(decoded.witness(secret).unwrap().statement == selected.statement);
    assert!(decoded.witness(field(8)).is_err());
    let mut changed = decoded;
    let mut statement = changed.public().unwrap();
    statement
        .commission_selection
        .as_mut()
        .unwrap()
        .through_height += 1;
    changed.statement = cec_api::encode(&statement.encode().unwrap());
    assert!(changed.witness(secret).is_err());
}
