//! Bounded command composition around the existing sole owner, active PNDR
//! publication authority and checked native replay. No new wallet or initializer.
use crate::{
    CurrentWallet, WalletError,
    cli::{self, CliError, Outcome},
    dpos_owner::{Command, RUN_ROOT},
    pndr_owner_runtime::{
        self as runtime, OpenMode, OwnerRuntimeConfig, PinnedFile, ReleaseSettings,
    },
    pndr_owner_services::{OwnerServiceConfig, PndrOwnerServices, RecipientServiceConfig},
    secret_store,
};
use std::{
    path::Path,
    sync::{Arc, atomic::AtomicBool},
    time::{Duration, Instant},
};
fn guarded<T, E>(value: std::result::Result<T, E>) -> crate::Result<T> {
    value.map_err(|_| WalletError::RecoveryGuarded)
}
fn id(value: &str) -> crate::Result<[u8; 32]> {
    cec_api::id(value).map_err(|_| WalletError::Artifact)
}
/// Open an already published original or restored owner through its ordinary
/// service configuration. A failure never falls back to unpublished/local data.
pub(crate) fn open(configuration: &Path) -> crate::Result<CurrentWallet> {
    open_with_services(configuration).map(|(owner, _)| owner)
}
/// Retain this same opener's service instance for a bounded nonfinancial check.
pub(crate) fn open_with_services(
    configuration: &Path,
) -> crate::Result<(CurrentWallet, PndrOwnerServices)> {
    open_with_services_selected(configuration, None)
}
/// Package-authenticated S07 reopen. The selected leaf is checked against the
/// actual held store; generic native entry points cannot bypass that selection.
pub(crate) fn open_w03_selected(
    configuration: &Path,
    identity: &dyn runtime::RestoredIdentity,
) -> crate::Result<(CurrentWallet, PndrOwnerServices)> {
    open_with_services_selected(configuration, Some(identity))
}
fn open_with_services_selected(
    configuration: &Path,
    identity: Option<&dyn runtime::RestoredIdentity>,
) -> crate::Result<(CurrentWallet, PndrOwnerServices)> {
    let raw = secret_store::read_private(configuration, 128 * 1024)?;
    let config: OwnerRuntimeConfig =
        serde_json::from_slice(&raw).map_err(|_| WalletError::Artifact)?;
    let s06_root = [
        cec_core::pndr_dpos_s06_binding::RUN_ROOT,
        cec_core::pndr_dpos_s06_binding::PREFLIGHT_ROOT,
    ]
    .into_iter()
    .chain(cec_core::pndr_s28_grant::WALLET_W03_S07_ROOTS)
    .chain(cec_core::pndr_s28_grant::WALLET_W03_S08_ROOTS)
    .find(|root| {
        config.owner_root == Path::new(root)
            || cec_core::pndr_dpos_s06_binding::restored_owner_root(Path::new(root)).as_ref()
                == Some(&config.owner_root)
            || ["p", "q"].into_iter().any(|role| {
                cec_core::pndr_dpos_s06_binding::wallet_w03_s07_restored_root(Path::new(root), role)
                    .as_ref()
                    == Some(&config.owner_root)
            })
    });
    let w03 =
        s06_root.is_some_and(|root| cec_core::pndr_s28_grant::WALLET_W03_S07_ROOTS.contains(&root));
    if w03 != identity.is_some() {
        return Err(WalletError::RecoveryGuarded);
    }
    if let Some(identity) = identity {
        identity.check_runtime_config(&config)?;
    }
    let s06 = s06_root.is_some();
    let p6 = config.owner_root == Path::new(cec_core::pndr_p6_binding::RUN_ROOT);
    let p7 = config.owner_root == Path::new(cec_core::pndr_p7_binding::RUN_ROOT);
    let p9 = config.owner_root == Path::new(cec_core::pndr_p9_binding::RUN_ROOT);
    let p10 = config.owner_root == Path::new(cec_core::pndr_p10_binding::RUN_ROOT)
        || config.owner_root == Path::new(cec_core::pndr_p10_binding::RESTORED_OWNER_ROOT);
    let p11 = config.owner_root == Path::new(cec_core::pndr_p11_binding::RUN_ROOT)
        || config.owner_root == Path::new(cec_core::pndr_p11_binding::RESTORED_OWNER_ROOT);
    let root = Path::new(if let Some(root) = s06_root {
        root
    } else if p11 {
        cec_core::pndr_p11_binding::RUN_ROOT
    } else if p10 {
        cec_core::pndr_p10_binding::RUN_ROOT
    } else if p9 {
        cec_core::pndr_p9_binding::RUN_ROOT
    } else if p7 {
        cec_core::pndr_p7_binding::RUN_ROOT
    } else if p6 {
        cec_core::pndr_p6_binding::RUN_ROOT
    } else {
        RUN_ROOT
    })
    .canonicalize()
    .map_err(|_| WalletError::Network)?;
    if config.schema != runtime::SCHEMA
        || !matches!(config.open_mode, OpenMode::Published)
        || !config.owner_root.starts_with(&root)
        || config
            .owner_root
            .canonicalize()
            .map_err(|_| WalletError::Network)?
            != config.owner_root
        || config.startup_timeout_seconds == 0
        || config.startup_timeout_seconds > 1800
    {
        return Err(WalletError::RecoveryGuarded);
    }
    for marker in [
        runtime::RESTORE_INCOMPLETE_MARKER,
        crate::pndr_owner_handoff::INCOMPLETE_MARKER,
    ] {
        match std::fs::symlink_metadata(config.keyring_directory.join(marker)) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            _ => return Err(WalletError::RecoveryGuarded),
        }
    }
    let (authorization, api_address) = match &config.release {
        ReleaseSettings::Local {
            authorization,
            api_address,
            maximum_response_bytes,
            timeout_ms,
        } if *maximum_response_bytes > 0
            && *maximum_response_bytes <= 64 * 1024 * 1024
            && *timeout_ms > 0
            && *timeout_ms <= 30000 =>
        {
            (authorization, api_address)
        }
        _ => return Err(WalletError::Network),
    };
    if !config.profile_directory.is_absolute()
        || config
            .profile_directory
            .canonicalize()
            .map_err(|_| WalletError::Artifact)?
            != config.profile_directory
    {
        return Err(WalletError::Artifact);
    }
    let helper = guarded(config.history_helper.worker())?;
    guarded(config.engine_genesis.private_bytes(32 * 1024 * 1024))?;
    let permit =
        guarded(authorization.private_bytes(cec_ledger::descriptor::MAX_DESCRIPTOR_BYTES))?;
    let profile = guarded(cec_abci::cli::NamProfileFiles::load(
        &config.profile_directory,
    ))?;
    let load = if s06 {
        cec_abci::genesis::ApplicationGenesis::load_dpos_s06_local_with_cancel
    } else if p11 {
        cec_abci::genesis::ApplicationGenesis::load_dpos_p11_local_with_cancel
    } else if p10 {
        cec_abci::genesis::ApplicationGenesis::load_dpos_p10_local_with_cancel
    } else if p9 {
        cec_abci::genesis::ApplicationGenesis::load_dpos_p9_local_with_cancel
    } else if p7 {
        cec_abci::genesis::ApplicationGenesis::load_dpos_p7_local_with_cancel
    } else if p6 {
        cec_abci::genesis::ApplicationGenesis::load_dpos_p6_local_with_cancel
    } else {
        cec_abci::genesis::ApplicationGenesis::load_dpos_i5_local_with_cancel
    };
    let genesis = Arc::new(guarded(load(
        &helper.path,
        &config.engine_genesis.path,
        id(&config.engine_genesis.sha256_hex)?,
        id(&config.expected.config_hex)?,
        profile.artifacts(),
        profile.trust(),
        &permit,
        Arc::new(AtomicBool::new(false)),
        Instant::now() + Duration::from_secs(config.startup_timeout_seconds),
    ))?);
    let context = genesis.ledger().context();
    if context.network != id(&config.expected.network_hex)?
        || context.config != id(&config.expected.config_hex)?
        || context.profile != id(&config.expected.profile_hex)?
        || genesis.ledger().genesis_hash() != id(&config.expected.genesis_hex)?
        || !genesis.ledger().descriptor().dpos_enabled()
    {
        return Err(WalletError::Network);
    }
    guarded(runtime::check_selected_runtime_workers(&genesis, &config))?;
    let selection = guarded(runtime::CheckedLocalSelection::check(
        &genesis,
        id(&authorization.sha256_hex)?,
        api_address,
    ))?;
    let api_address = api_address.parse().map_err(|_| WalletError::Network)?;
    let engine_path = config.engine_genesis.path.clone();
    let engine_hash = config.engine_genesis.sha256_hex.clone();
    let history_path = config.history_helper.path.clone();
    let block_path = config.history_blocks.clone();
    let pages = config.public_pages.clone();
    let service = config.services;
    let restored_receive = matches!(
        service.archive_codec,
        runtime::ArchiveCodecSettings::DposI5LocalV1
    ) && service.current_local_plan.is_none()
        && service.replacement_bootstrap.is_none()
        && (if s06 {
            crate::pndr_owner_services::recovery_same_pair_restore_layout(
                &service.original.path,
                &service.endpoint_root,
                &service.writer_context.path,
                &config.owner_root,
            )
        } else if p11 {
            crate::pndr_owner_services::p11_same_pair_restore_layout(
                &service.original.path,
                &service.endpoint_root,
                &service.writer_context.path,
                &config.owner_root,
            )
        } else if p10 {
            crate::pndr_owner_services::p10_same_pair_restore_layout(
                &service.original.path,
                &service.endpoint_root,
                &service.writer_context.path,
                &config.owner_root,
            )
        } else {
            crate::pndr_owner_services::i5_same_pair_restore_layout(
                &service.original.path,
                &service.endpoint_root,
                &service.writer_context.path,
                &config.owner_root,
            )
        })
        .is_some_and(|restored| {
            service.receive_enrollment.path == restored.join("original-inputs/enrollment")
        });
    if service.enrollment.path != service.endpoint_root.join("enrollment")
        || (!restored_receive
            && service.receive_enrollment.path
                != service.endpoint_root.join("own-receive-enrollment"))
        || !service.writer_context.path.starts_with(&config.owner_root)
    {
        return Err(WalletError::Network);
    }
    guarded(service.enrollment.private_bytes(16384))?;
    guarded(service.receive_enrollment.private_bytes(16384))?;
    guarded(service.writer_context.private_bytes(40))?;
    let replacement =
        service.replacement_bootstrap.is_some() && service.current_discovery_worker.is_some();
    let services = PndrOwnerServices::new(
        OwnerServiceConfig {
            current_local_plan: service.current_local_plan,
            archive_codec: service.archive_codec.into(),
            owner_root: config.owner_root.clone(),
            original: guarded(service.original.private_path(160))?,
            replacement_bootstrap: service
                .replacement_bootstrap
                .map(|p| guarded(p.private_path(262144)))
                .transpose()?,
            recovery_backend: guarded(service.recovery_backend.private_path(16384))?,
            endpoint_root: service.endpoint_root,
            receive_enrollment: service.receive_enrollment.path,
            writer_context: service.writer_context.path,
            clock: service.clock,
            recipients: service
                .recipients
                .into_iter()
                .map(|(route, s)| {
                    Ok((
                        id(&route)?,
                        RecipientServiceConfig {
                            enrollment: guarded(s.enrollment.private_path(16384))?,
                            key_cipher: guarded(s.key_cipher.private_path(65536))?,
                        },
                    ))
                })
                .collect::<crate::Result<_>>()?,
            sender_key_cipher: guarded(service.sender_key_cipher.private_path(65536))?,
            discovery_original: guarded(service.discovery_original.private_path(16384))?,
            discovery_key_cipher: guarded(service.discovery_key_cipher.private_path(65536))?,
            archive_worker: guarded(service.archive_worker.worker())?,
            archive_verifier: guarded(service.archive_verifier.worker())?,
            envelope_worker: guarded(service.envelope_worker.worker())?,
            provider_worker: guarded(service.provider_worker.worker())?,
            directory_floor: replacement.then(|| {
                config
                    .keyring_directory
                    .join(crate::pndr_owner_replacement::DIRECTORY_FLOOR)
            }),
            current_discovery_worker: service
                .current_discovery_worker
                .as_ref()
                .map(PinnedFile::worker)
                .transpose()
                .map_err(|_| WalletError::Artifact)?,
            history_helper: helper,
            engine_genesis: engine_path.clone(),
            history_blocks: block_path.clone(),
            public_pages: pages.clone(),
            required_until: service.required_until,
        },
        genesis.clone(),
    )?;
    let wallet_id: [u8; 32] =
        secret_store::read_private(&config.keyring_directory.join("llwr-wallet-id"), 32)?
            .try_into()
            .map_err(|_| WalletError::Artifact)?;
    let indexed = config
        .restored_indexed_directory
        .unwrap_or_else(|| config.wallet_directory.join("indexed-objects-v2"));
    if !indexed.starts_with(&config.owner_root) {
        return Err(WalletError::Network);
    }
    let (mut wallet, mut view) =
        services.reopen_published(&indexed, &config.keyring_directory, wallet_id, None)?;
    wallet
        .store
        .private_transport_pin(Some(selection.durable_pin()))?;
    wallet.refresh_view(&mut view)?;
    if let Some(identity) = identity {
        identity.check_store(&mut wallet.store)?;
        crate::wallet_store::pndr_recovery::audit_s06_mixed_recovery(
            &mut wallet.store,
            &mut view,
            &genesis,
        )?;
    }

    let cli = cli::Config {
        wallet_dir: config.wallet_directory,
        api_address,
        engine_genesis_file: engine_path,
        native_observer: history_path,
        history_cache: block_path,
        public_pages_v2: Some(pages),
    };
    Ok((
        CurrentWallet {
            wallet,
            view,
            config: cli,
            genesis,
        },
        services,
    ))
}
pub fn run(configuration: &Path, command: &Path) -> std::result::Result<Outcome, CliError> {
    if !configuration.is_absolute() || !command.is_absolute() {
        return Err(CliError::Configuration);
    }
    let raw = secret_store::read_private(command, 64 * 1024)?;
    let command: Command = serde_json::from_slice(&raw).map_err(|_| CliError::Command)?;
    let (mut wallet, services) = open_with_services(configuration)?;
    Ok(cli::success(
        wallet.dpos_command_with_services(command, &services)?,
    ))
}
