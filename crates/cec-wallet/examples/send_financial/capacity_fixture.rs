//! Non-spending capacity check on the same authenticated owner as direct Send.
use super::*;
use cec_nam::{
    fees::ResourceUsage,
    note::{INPUTS, OUTPUTS},
};
use cec_wallet::{
    WalletError,
    native_network::{
        BatchCapacity, BatchRowInput, BatchTerms, NativeDraftPaymentPlan, ShareDraftChoice,
        ShareDraftOutcome,
    },
    send_plan_policy::Availability,
    send_planning::BatchAssessment,
};

const TOKEN_A: Id = [1; 32];
const TOKEN_B: Id = [2; 32];
const LEGS: [(usize, Id, u64); 3] = [(0, NATIVE, 1010), (0, TOKEN_A, 10), (1, TOKEN_B, 20)];

pub(super) struct CapacityDraft {
    id: Id,
    revision: Id,
    receiving: [Vec<u8>; 2],
}

/// Use the initialized payer's local recipient trust after the peers publish
/// their policies and before payer protection activates its publication owner.
pub(super) fn prepare(
    owner: &mut Owner,
    env: &SetupEnvironment<'_>,
    workers: &Workers,
) -> CapacityDraft {
    let receiving =
        ["q-receive.public", "r-receive.public"].map(|name| fs::read(root().join(name)).unwrap());
    let roots = receiving
        .each_ref()
        .map(|bundle| hex::encode(&bundle[11..43]));
    assert_ne!(roots[0], roots[1]);
    let mut reader = owner
        .wallet
        .open_recipient_trust(
            &owner.session,
            credential(),
            &workers.contact.path,
            cec_api::id(&workers.contact.sha256_hex).unwrap(),
        )
        .expect("open initialized payer recipient trust before managed publication");
    for (intended, bundle) in roots.iter().zip(&receiving) {
        let preview = owner
            .wallet
            .recipient_contact_preview(
                &owner.session,
                &mut reader,
                &owner.network,
                &owner.network.token().unwrap(),
                random(),
                intended,
                "S08 independently selected recipient",
                &[cec_api::encode(bundle)],
            )
            .unwrap();
        let (displayed, _) = owner
            .wallet
            .recipient_contact_display(&owner.session, &reader, &owner.network, &preview)
            .unwrap();
        assert_eq!(displayed.root_hex, *intended);
        let grant = owner
            .wallet
            .approve(&owner.session, preview.authorization_preview())
            .unwrap();
        owner
            .wallet
            .accept_recipient_contact(
                &owner.session,
                &mut reader,
                &owner.network,
                &preview,
                &grant,
            )
            .unwrap();
    }

    let rows = LEGS.map(|(recipient, asset, amount)| BatchRowInput {
        recipient_root: roots[recipient].clone(),
        asset_id: hex::encode(asset),
        amount: amount.to_string(),
    });
    let editor = owner
        .network
        .begin_batch_editor(
            &owner.wallet,
            &owner.session,
            &owner.account,
            &mut reader,
            &env.genesis,
        )
        .unwrap();
    let preview = editor
        .preview(
            &owner.network,
            &mut reader,
            &rows,
            BatchTerms {
                selected_fee: Some(TARGET_FEE),
                ..BatchTerms::default()
            },
        )
        .unwrap();
    editor
        .publish(&owner.network, &mut reader, &preview, |displayed| {
            let summary = displayed.summary.as_ref().unwrap();
            assert_eq!(summary.capacity, BatchCapacity::RequiresInputPlanning);
            assert_eq!(summary.proof_input_bound, INPUTS);
            assert_eq!(summary.proof_output_bound, OUTPUTS);
            assert_eq!(summary.recipient_count, 2);
            assert_eq!(summary.leg_count, LEGS.len());
        })
        .unwrap();
    let revision = random();
    let ShareDraftOutcome::Saved {
        id,
        revision: saved,
    } = editor
        .save(
            &mut owner.network,
            &mut reader,
            &preview,
            ShareDraftChoice::Create { revision },
            false,
        )
        .unwrap()
    else {
        panic!("S08 capacity draft was not saved");
    };
    assert_eq!(saved, revision);
    CapacityDraft {
        id,
        revision,
        receiving,
    }
}

pub(super) fn check(
    owner: &mut Owner,
    client: &RuntimeClient,
    env: &SetupEnvironment<'_>,
    draft: CapacityDraft,
) {
    let CapacityDraft {
        id,
        revision,
        receiving,
    } = draft;
    let saved = owner
        .network
        .draft(&owner.network.token().unwrap(), &owner.account, id)
        .unwrap();
    assert_eq!(saved.revision, revision);
    assert_eq!(saved.fields.rows.len(), LEGS.len());
    let delivery = payment_input_context(owner);
    // The editor groups rows by recipient. Bind the saved order to the exact
    // independent q/r selections, then pass their signed bytes to the planner.
    let inputs = saved
        .fields
        .rows
        .iter()
        .map(|row| {
            let (recipient, _, amount) = LEGS
                .iter()
                .find(|(_, asset, _)| hex::encode(asset) == row.payment.asset_hex)
                .unwrap();
            let bundle = &receiving[*recipient];
            assert_eq!(row.payment.amount, *amount);
            assert_eq!(row.payment.root_hex, hex::encode(&bundle[11..43]));
            assert_eq!(row.input, *bundle);
            payment_input(bundle, &delivery)
        })
        .collect::<Vec<_>>();

    let before = client.ordinary_balances().unwrap();
    assert!(before.valid());
    for (asset, available) in [(NATIVE, 1070), (TOKEN_A, 700), (TOKEN_B, 900)] {
        let row = before.assets.iter().find(|row| row.asset == asset).unwrap();
        assert_eq!(row.available_at_cut.atomic().0, available);
        assert_eq!(row.reserved_inputs.atomic().0, 0);
    }
    let counts = client.financial_dispatch_counts();
    let fee = FeeChoice::Custom {
        atoms: TARGET_FEE.to_string(),
    };
    let NativeDraftPaymentPlan::Batch(mut plan) = owner
        .network
        .plan_draft_payment(
            &owner.wallet,
            &owner.session,
            &owner.account,
            client,
            id,
            revision,
            &inputs,
            SendChoices {
                maximum: false,
                fee: fee.clone(),
                deadline: DeadlineChoice::NoExpiration,
            },
        )
        .unwrap()
    else {
        panic!("saved multi-row draft did not enter the native Batch owner");
    };
    let policy = env.genesis.ledger().descriptor().resource_policy();
    let displayed = owner
        .network
        .publish_batch_plan(
            &owner.wallet,
            &owner.session,
            &owner.account,
            client,
            &mut plan,
            &inputs,
            |summary| {
                assert_eq!(summary.draft, id);
                assert_eq!(summary.revision, revision);
                assert_eq!(summary.cut, before.cut);
                assert_eq!(summary.distinct_recipients, 2);
                assert!(matches!(&summary.fee, Availability::Available { value }
                if value.choice == fee && value.atoms == TARGET_FEE.to_string()));
                assert!(
                    matches!(&summary.admission, Availability::Available { value }
                if value.choice == DeadlineChoice::NoExpiration)
                );
                assert_eq!(summary.resource_policy_id, policy.id().unwrap());
                policy
                    .check_capacity(ResourceUsage::from_terms(summary.resource_upper_bound))
                    .unwrap();
                assert_eq!(summary.whole_assessment, BatchAssessment::InputCapacity);
                // 1010 CEC plus the fee requires two authenticated inputs, and
                // each token needs another. Each asset leaves positive change.
                assert_eq!(summary.whole_input_count, Some(4));
                assert!(usize::from(summary.whole_input_count.unwrap()) > INPUTS);
                assert_eq!(summary.whole_change_output_count, Some(3));
                assert!(
                    LEGS.len() + usize::from(summary.whole_change_output_count.unwrap()) <= OUTPUTS
                );
                assert!(summary.selected_batch.is_none() && summary.fixed_assignment.is_none());
                serde_json::to_value(summary).unwrap()
            },
        )
        .unwrap();

    let refused = owner.network.select_batch_plan(
        &owner.wallet,
        &owner.session,
        &owner.account,
        client,
        plan,
        &inputs,
        false,
    );
    assert!(matches!(refused, Err(WalletError::RecoveryGuarded)));
    assert!(matches!(
        owner.network.open_batch_selection(
            &owner.wallet,
            &owner.session,
            &owner.account,
            id,
            revision,
        ),
        Err(WalletError::RecoveryGuarded)
    ));
    let after = client.ordinary_balances().unwrap();
    assert_eq!(after, before);
    owner
        .network
        .discard_draft(
            &owner.network.token().unwrap(),
            &owner.account,
            id,
            revision,
            random(),
        )
        .unwrap();
    assert!(
        owner
            .network
            .working_draft(&owner.network.token().unwrap(), &owner.account)
            .unwrap()
            .is_none()
    );
    let counts_after = client.financial_dispatch_counts();
    assert_eq!(counts_after, counts);
    save(
        "s08-capacity-refusal.json",
        &json!({
            "displayed": displayed,
            "proof_input_bound": INPUTS,
            "proof_output_bound": OUTPUTS,
            "funding_before": before.assets,
            "funding_after": after.assets,
            "atomic_selection": refused.unwrap_err().to_string(),
            "saved_batch_selection": false,
            "unapproved_draft_discarded": true,
            "financial_dispatch_counts_before": counts,
            "financial_dispatch_counts_after": counts_after,
        }),
    );
}
