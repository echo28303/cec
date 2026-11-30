use super::*;
use crate::{ordinary_balances::OrdinaryBalanceCut, pndr_api::FeeCut};
use cec_abci::cli::NamProfileFiles;
use serde::Deserialize;
use std::{fs, time::Duration};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PublicCutSelection {
    engine: Id,
    configuration: Id,
    permit: Id,
    observer: Id,
    pin: Id,
    evaluated_at: ConsensusTime,
}

fn checked_public(path: &Path, expected: Id) -> Vec<u8> {
    let bytes = fs::read(path).unwrap();
    assert_eq!(Id::from(Sha256::digest(&bytes)), expected);
    bytes
}

#[test]
#[ignore = "requires an independently selected local public history, pin and component clock"]
fn presentation_balance_rejects_different_signed_public_cut() {
    let root = PathBuf::from(std::env::var_os("CEC_PRESENTATION_PUBLIC_CUT_CASE").unwrap());
    assert!(root.is_absolute() && root == root.canonicalize().unwrap());
    // Separate selection and private scratch prepared by the verifier. The
    // source tree never starts a wallet, creates a signer or writes history.
    let selected: PublicCutSelection =
        serde_json::from_slice(&fs::read(root.join("selection.json")).unwrap()).unwrap();
    let helper = root.join("cec-engine-observer");
    let engine = root.join("engine-genesis.json");
    checked_public(&helper, selected.observer);
    let permit = checked_public(&root.join("pndr-local-authorization.json"), selected.permit);
    let profile = NamProfileFiles::load(&root.join("profile")).unwrap();
    let genesis = Arc::new(
        ApplicationGenesis::load_dpos_s06_local(
            &helper,
            &engine,
            selected.engine,
            selected.configuration,
            profile.artifacts(),
            profile.trust(),
            &permit,
        )
        .unwrap(),
    );
    let input = NativeTrustInput::new(
        selected.pin,
        "independent signed public presentation test cut".into(),
        root.join("independent-pin.json"),
        helper,
        engine,
        root.join("history"),
        root.join("component-guard"),
        GuardMode::Create,
    )
    .unwrap();
    let chain = test_bootstrap_clock(selected.evaluated_at, || {
        NativeChainTrust::bootstrap(genesis, &input, Instant::now() + Duration::from_secs(90))
    })
    .unwrap();
    let (context, genesis, nam_context, checkpoint) = {
        let mut live = chain.live.lock().unwrap();
        let Live { trust, clock, .. } = &mut *live;
        trust
            .with_current(clock, |ledger| {
                (
                    ledger.context(),
                    ledger.genesis_hash(),
                    ledger.descriptor().nam_context().identity(),
                    FeeCut {
                        height: ledger.height(),
                        state_hash_hex: hex::encode(ledger.state_hash()),
                        block_hash_hex: ledger.block_context().engine_hash.map(hex::encode),
                    },
                )
            })
            .unwrap()
    };
    assert!(checkpoint.height > 1 && checkpoint.block_hash_hex.is_some());
    let exact = OrdinaryBalanceCut {
        cut_id: [1; 32],
        network: context.network,
        config: context.config,
        profile: context.profile,
        genesis,
        verified_height: checkpoint.height,
        private_scan_height: checkpoint.height,
        private_generation: 0,
        public_scan_count: 0,
    };
    chain
        .check_presentation_balance_cut(&exact, nam_context, &checkpoint)
        .unwrap();

    let conflicting = FeeCut {
        block_hash_hex: Some(hex::encode([0; 32])),
        ..checkpoint.clone()
    };
    assert_ne!(conflicting.block_hash_hex, checkpoint.block_hash_hex);
    assert!(matches!(
        chain.check_presentation_balance_cut(&exact, nam_context, &conflicting),
        Err(NativeTrustError::Snapshot)
    ));

    let older = FeeCut {
        height: checkpoint.height - 1,
        ..checkpoint
    };
    let older_input = OrdinaryBalanceCut {
        verified_height: older.height,
        private_scan_height: older.height,
        ..exact
    };
    assert_eq!(
        chain
            .presentation_balance_cut_is_current(&older_input, nam_context, &older)
            .unwrap(),
        false
    );
    assert!(matches!(
        chain.check_presentation_balance_cut(&older_input, nam_context, &older),
        Err(NativeTrustError::Snapshot)
    ));
}
