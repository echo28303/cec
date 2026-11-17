//! Retained signed Enrollment21/22 only: no Guard, key or signer is opened.
use super::*;
use cec_abci::client_trust::{ClientTrust, IndependentHeaderPin};
use cec_core::pndr_dpos_b10_a6_binding as a6;

struct DiagnosticClock(cec_core::block_context::ConsensusTime);
impl cec_abci::client_trust::ClientClock for DiagnosticClock {
    fn now(
        &mut self,
    ) -> Result<cec_core::block_context::ConsensusTime, cec_abci::client_trust::ClientTrustError>
    {
        Ok(self.0)
    }
}

pub(super) fn run() {
    assert_eq!(
        std::env::var("CEC_B10_A6_ENROLLMENT_PUBLIC_CURRENT_AUDIT").unwrap(),
        "1"
    );
    let root = PathBuf::from(std::env::var_os("CEC_B10_A6_ENROLLMENT_AREA").unwrap());
    assert_eq!(root, Path::new(a6::ENROLLMENT_RUN_ROOT));
    assert_eq!(root.canonicalize().unwrap(), root);
    let helper = PathBuf::from(std::env::var_os("CEC_B10_A6_ENROLLMENT_HELPER").unwrap());
    let engine = root.join("engine/config/genesis.json");
    let blocks = root.join("public/blocks");
    let mut originals = vec![
        engine.clone(),
        root.join("independent-pin-21.json"),
        root.join("independent-pin-22.json"),
    ];
    for height in 1..=22 {
        for kind in ["block", "commit", "validators"] {
            originals.push(blocks.join(format!("{kind}-{height}.json")));
        }
    }
    originals.push(blocks.join("validators-23.json"));
    let metadata = |p: &Path| {
        let m = fs::symlink_metadata(p).unwrap();
        assert!(m.is_file() && !m.file_type().is_symlink());
        (
            m.dev(),
            m.ino(),
            m.len(),
            m.mode(),
            m.uid(),
            m.nlink(),
            m.mtime(),
            m.mtime_nsec(),
            m.ctime(),
            m.ctime_nsec(),
        )
    };
    let before = originals.iter().map(|p| metadata(p)).collect::<Vec<_>>();
    let authorization = resume::private_file(&root.join("authorization.json"), 262144);
    let permit: Value = serde_json::from_slice(&authorization).unwrap();
    let profile = cec_abci::cli::NamProfileFiles::load(&root.join("proof-profile")).unwrap();
    let deadline = Instant::now() + Duration::from_secs(300);
    let mut genesis = profile
        .load_application(
            &helper,
            &engine,
            id(&permit["engine_genesis_sha256"]),
            id(&permit["config_hash_hex"]),
            Some(&authorization),
            deadline,
        )
        .unwrap();
    let rpc = signed::PublicRpc::new(blocks.clone());
    genesis
        .bind_b10_local_rpc(&engine, id(&permit["engine_genesis_sha256"]), &rpc.url())
        .unwrap();
    let pin =
        IndependentHeaderPin::from_json(&fs::read(root.join("independent-pin-21.json")).unwrap())
            .unwrap();
    let mut clock = DiagnosticClock(cec_core::block_context::ConsensusTime {
        seconds: seconds(21, 0) as i64,
        nanos: 124,
    });
    let (bootstrap, renew) = match ClientTrust::bootstrap_b10_retained_local(
        &genesis, &helper, &engine, &blocks, pin, &mut clock, deadline,
    ) {
        Ok(mut trust) => {
            clock.0.seconds = seconds(22, 0) as i64;
            let result = match trust.renew(
                &genesis, &helper, &engine, &blocks, 22, &mut clock, deadline,
            ) {
                Ok(()) => json!({"ok":true,"selected_header":trust.selected_header_height()}),
                Err(error) => json!({"ok":false,"error":format!("{error:?}")}),
            };
            (json!({"ok":true}), result)
        }
        Err(error) => (
            json!({"ok":false,"error":format!("{error:?}")}),
            json!({"ok":false,"not_run":true}),
        ),
    };
    let full = match VerifiedReplay::replay_until(&genesis, &helper, &engine, &blocks, 21, deadline)
    {
        Ok(replay) => match replay
            .verify_follow_on_until(&genesis, &helper, &engine, &blocks, deadline)
        {
            Ok(header) => {
                json!({"ok":true,"height":replay.ledger().height(),"follow_on":header.height})
            }
            Err(error) => json!({"ok":false,"stage":"follow_on22","error":format!("{error:?}")}),
        },
        Err(error) => json!({"ok":false,"stage":"full_replay21","error":format!("{error:?}")}),
    };
    for (path, identity) in originals.iter().zip(before) {
        assert_eq!(metadata(path), identity);
    }
    let record = json!({"status":"A6_ENROLLMENT_PUBLIC_CURRENT_DIAGNOSTIC","root":root,"bootstrap_signed21":bootstrap,"renew_signed22":renew,"full_replay21_follow_on22":full,"original_public_metadata_unchanged":true,"derived_public_current_cache_writes_permitted":true,"private_guards_or_keys_opened":0,"new_native_signatures":0,"new_plans_or_proofs":0,"clock_scope":"signed-offline consensus coordinates"});
    let path = root.join("public-current21-signed22-diagnostic-after-fix.json");
    retain_json(&path, &record);
    println!(
        "A6_ENROLLMENT_PUBLIC_CURRENT_DIAGNOSTIC {}",
        serde_json::to_string(&record).unwrap()
    );
    assert_eq!(
        record["bootstrap_signed21"]["ok"], true,
        "actual ClientTrust bootstrap21"
    );
    assert_eq!(
        record["renew_signed22"]["ok"], true,
        "actual ClientTrust renew22"
    );
    assert_eq!(
        record["full_replay21_follow_on22"]["ok"], true,
        "actual full replay21/follow-on22"
    );
}
