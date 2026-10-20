//! One genuine kind2 transition against disposable providers and signed offline
//! history. The height 2->3 suffix has no new payment rows or monetary effect.
use super::*;
use crate::wallet_store::pndr_recovery::PinnedArchiveWorker;
use cec_abci::pndr_publication::Transport;
use cec_abci::pndr_transport::UnixTransport;
use cec_core::pndr_publication::{Capacity, NativeBinding};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};

const SCOPE: &str =
    "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S23/exact-history-repair-01";

fn run() -> Check {
    let retained = std::env::var_os("CEC_S23_KIND2_RETAINED").is_some();
    let f = Fixture::load_mode_in_scope("kind2", retained, Path::new(SCOPE))?;
    let provider_root = PathBuf::from(
        std::env::var_os("CEC_PNDR_READINESS_PROVIDER_ROOT").ok_or("KIND2_PROVIDER")?,
    );
    let (owner_path, owner_hash) = role_env("CEC_PNDR_S17_ARCHIVE_WORKER")?;
    let owner = PinnedArchiveWorker::pin(&owner_path, owner_hash).map_err(|_| "KIND2_OWNER")?;
    // A retained run requires the same externally supervised disposable provider.
    // No fresh provisioning or wallet reset is a fallback after interruption.
    let mut owned_provider = None;
    let original;
    let backend = provider_root
        .with_extension("enrollment")
        .join("sender-recovery/original-recovery-backend");
    if !retained {
        let mut alice = f.fresh("alice", 1, 2)?;
        let mut bob = f.fresh("bob", 2, 2)?;
        let enrollment = provider_root.with_extension("enrollment");
        new_dir(&enrollment)?;
        let sender = f.recovery_enrollment(
            &mut alice,
            2,
            &owner,
            &f.raw("sender-delivery-seed.bin")?,
            &enrollment.join("sender-recovery"),
        )?;
        let recipient = f.recovery_enrollment(
            &mut bob,
            1,
            &owner,
            &f.raw("recipient-delivery-seed.bin")?,
            &enrollment.join("recipient-recovery"),
        )?;
        drop(bob);
        original = crate::wallet_store::pndr_recovery::Original(sender.original.0);
        let (provider_path, provider_hash) = role_env("CEC_PNDR_S17_PROVIDER_WORKER")?;
        let provider = ProviderProcess::start_s19(
            &provider_root,
            &sender,
            &recipient,
            &provider_path,
            provider_hash,
            &owner_path,
            owner_hash,
        )?;
        let (verifier_path, verifier_hash) = role_env("CEC_PNDR_S17_ARCHIVE_VERIFIER")?;
        let authority = f.bootstrap_native_publication_transport(
            &mut alice,
            &original,
            &provider,
            &verifier_path,
            verifier_hash,
            Arc::new(
                UnixTransport::new_for_capacity(&provider.endpoint, Capacity::S18LabV1)
                    .map_err(|_| "KIND2_TRANSPORT")?,
            ),
        )?;
        let generation = alice.wallet.store.generation();
        let selected = alice.view.selection_hash();
        need(
            f.advance(&mut alice, 3).is_err(),
            "KIND2_INTERRUPTION_REQUIRED",
        )?;
        let pending = provider_root.join("send/native-2");
        need(
            pending.join("protected-0-127").is_file()
                && pending.join("receipt-1-127").is_file()
                && !pending.join("protected-1-127").exists()
                && !pending.join("committed").exists(),
            "KIND2_PARTIAL_B_CONTROL",
        )?;
        let mut baseline = generation.to_be_bytes().to_vec();
        baseline.extend(selected);
        write_private_new(&f.cases.join("parent"), &baseline)?;
        drop((alice, authority));
        owned_provider = Some(provider);
    } else {
        original = crate::wallet_store::pndr_recovery::Original(
            read_private(&provider_root.join("alice-original"), 160)?
                .as_slice()
                .try_into()
                .map_err(|_| "KIND2_ORIGINAL")?,
        );
    }
    let authority = readiness::reconnect(&f, &provider_root, false)?;
    let mut alice = f.open_with_authority(f.cases.join("alice"), authority.clone())?;
    let parent = read_private(&f.cases.join("parent"), 40)?;
    let generation = u64::from_be_bytes(parent[..8].try_into().map_err(|_| "KIND2_PARENT")?);
    let operation = provider_root.join("send/native-2");
    let before = readiness::exact_operation(&operation)?;
    let binding = NativeBinding::parse(&read_private(&operation.join("native-binding"), 201)?)
        .map_err(|_| "KIND2_BINDING")?;
    need(
        binding.command_kind == 2 && binding.parent.as_slice() == &parent[8..],
        "KIND2_EXACT_PARENT",
    )?;
    let descriptor = read_private(&operation.join("descriptor"), 24576)?;
    let archive = read_private(&operation.join("archive"), 4 * 1024 * 1024)?;
    if alice.view.selection_hash() == binding.parent {
        // The pinned owner worker restricts all request/output paths to its
        // maintained private roots. Keep the failed first scratch intact.
        let audit = provider_root.join("kind2-candidate-audit");
        let quarantine = audit.join("quarantine");
        let recover = if quarantine.exists() {
            PinnedArchiveWorker::resume_existing_sender_archive
        } else {
            if !audit.exists() {
                new_dir(&audit)?;
            }
            PinnedArchiveWorker::recover_existing_sender_archive
        };
        let stream = read_private(&operation.join("stream"), 1_500_000)?;
        let guarded = recover(
            &owner,
            &original,
            &backend,
            &read_private(&operation.join("capsule"), 5623)?,
            &stream.chunks(65536).map(<[u8]>::to_vec).collect::<Vec<_>>(),
            &audit,
            &quarantine,
        )
        .map_err(|_| "KIND2_OWNER_IMPORT")?;
        let target = guarded
            .retained_history_candidate(
                &mut alice.wallet.store,
                &original,
                &descriptor,
                &operation.join("archive"),
                binding.clone(),
            )
            .map_err(|_| "KIND2_TARGET")?;
        need(target.height() == 3, "KIND2_TARGET_HEIGHT")?;
        let paths = f.paths(&alice.root);
        alice.view = pndr_import_history::resume_retained_history(
            &mut alice.wallet,
            &f.genesis,
            &paths.borrow(),
            target,
            Instant::now() + Duration::from_secs(300),
        )
        .map_err(|_| "KIND2_RESUME")?;
    }
    need(
        alice.view.selection_hash() == binding.head
            && alice.wallet.store.generation() == generation + 1,
        "KIND2_SELECTED_EXACT",
    )?;
    readiness::unchanged_operation(&operation, &before)?;
    drop(alice);
    let mut reopened = f.open_with_authority(
        f.cases.join("alice"),
        readiness::reconnect(&f, &provider_root, false)?,
    )?;
    need(
        reopened.view.selection_hash() == binding.head
            && reopened.wallet.store.generation() == generation + 1,
        "KIND2_REOPEN",
    )?;
    let complete = readiness::exact_operation(&operation)?;
    let transport =
        UnixTransport::new_for_capacity(&provider_root.join("c.sock"), Capacity::S18LabV1)
            .map_err(|_| "KIND2_TRANSPORT")?;
    // Reconcile the already committed identical proposal through the ordinary
    // provider's signed currentness checks, without another wallet scan/commit.
    transport
        .publish(&binding, &descriptor, &archive)
        .map_err(|_| "KIND2_COMPLETED_REENTRY")?;
    need(
        readiness::exact_operation(&operation)? == complete
            && reopened.wallet.store.generation() == generation + 1
            && reopened.view.selection_hash() == binding.head,
        "KIND2_REENTRY_NO_GROWTH",
    )?;
    reopened
        .wallet
        .store
        .check_native_writable()
        .map_err(|_| "KIND2_CURRENT_WRITER")?;
    let signals =
        PathBuf::from(std::env::var_os("CEC_PNDR_READINESS_SIGNAL_DIR").ok_or("KIND2_SIGNALS")?);
    need(
        read_private(&signals.join("kind2-reentry-unchanged"), 128)?.as_slice()
            == b"CATALOG_ACCOUNTING_PUBLICATION_UNCHANGED\n",
        "KIND2_PROVIDER_NO_GROWTH",
    )?;
    println!(
        "S23_KIND2_RESUME PASS signed_suffix=true exact_candidate=true partial_b_control=true reopen=true completed_reentry=true unchanged_catalog=true generation_delta=1 monetary_effects=0"
    );
    drop((reopened, authority, owned_provider));
    Ok(())
}

#[test]
#[ignore = "one explicit disposable signed kind2 fixture and optimized local provider"]
fn exact_kind2_resume() {
    std::panic::set_hook(Box::new(|_| eprintln!("S23_KIND2_RESUME FAIL PANIC")));
    let result = run();
    if let Err(class) = &result {
        eprintln!("S23_KIND2_RESUME FAIL {class}");
    }
    assert!(result.is_ok(), "S23_KIND2_RESUME_FAILED");
}
