//! Test-only faults on fresh monetary fixtures. No original S23 path is admitted.
use super::*;
use cec_abci::pndr_publication::{self as p, Floor, Observation, Publication, Transport};
use cec_core::pndr_publication::NativeBinding;
use std::os::unix::fs::PermissionsExt;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

static ARMED: AtomicBool = AtomicBool::new(false);
static FIRED: AtomicBool = AtomicBool::new(false);

fn mode(f: &Fixture) -> Check<Option<String>> {
    let Ok(mode) = std::env::var("CEC_S23_INCLUSION_FAULT") else {
        return Ok(None);
    };
    let parent = match mode.as_str() {
        "before-local" => "i23c13",
        "before-provider" => "i23c07",
        "crash" => "i23c06",
        "after-local" => "i23c04",
        _ => return Err("INCLUSION_FAULT_MODE"),
    };
    need(
        f.source
            == Path::new("/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S17/resumption-01")
                .join(parent)
                .join("history")
            && f.cases
                == f.source
                    .parent()
                    .ok_or("INCLUSION_FAULT_PATH")?
                    .join("cases/native-final"),
        "INCLUSION_FAULT_FRESH_SCOPE",
    )?;
    Ok(Some(mode))
}

struct FaultTransport(Arc<dyn Transport>);
impl Transport for FaultTransport {
    fn check_archive_admission(
        &self,
        archive_length: u64,
        descriptor_length: usize,
    ) -> p::Result<()> {
        self.0
            .check_archive_admission(archive_length, descriptor_length)
    }
    fn observe(&self, challenge: crate::Id, floors: [Floor; 2]) -> [p::Result<Observation>; 2] {
        self.0.observe(challenge, floors)
    }
    fn current_publication(&self) -> p::Result<Publication> {
        self.0.current_publication()
    }
    fn publish(
        &self,
        candidate: &NativeBinding,
        descriptor: &[u8],
        archive: &[u8],
    ) -> p::Result<Publication> {
        if candidate.command_kind == 2
            && std::env::var("CEC_S23_INCLUSION_FAULT").as_deref() == Ok("before-provider")
            && ARMED.swap(false, Ordering::SeqCst)
        {
            FIRED.store(true, Ordering::SeqCst);
            return Err(p::Error::Unavailable);
        }
        self.0.publish(candidate, descriptor, archive)
    }
    fn escape(&self, intent: &cec_core::pndr_send_protection::EscapeIntent) -> p::Result<Vec<u8>> {
        self.0.escape(intent)
    }
    fn lookup_escapes(&self, command: crate::Id, candidate: crate::Id) -> p::Result<Vec<Vec<u8>>> {
        self.0.lookup_escapes(command, candidate)
    }
    fn before_materialize(&self, candidate: &NativeBinding) -> p::Result<()> {
        self.0.before_materialize(candidate)?;
        if candidate.command_kind == 2 && ARMED.swap(false, Ordering::SeqCst) {
            FIRED.store(true, Ordering::SeqCst);
            if std::env::var("CEC_S23_CLOSURE_CHILD").as_deref() == Ok("kill") {
                let f = Fixture::load_existing_named("native-final")
                    .map_err(|_| p::Error::Unavailable)?;
                if mode(&f).map_err(|_| p::Error::Unavailable)?.as_deref() != Some("crash") {
                    return Err(p::Error::Unavailable);
                }
                write_private_new(
                    &f.cases.join("critical-boundary"),
                    b"PROVIDERS_COMMITTED_LOCAL_PARENT\n",
                )
                .map_err(|_| p::Error::Unavailable)?;
                unsafe {
                    libc::raise(libc::SIGKILL);
                }
                return Err(p::Error::Unavailable);
            }
            return Err(p::Error::Unavailable);
        }
        Ok(())
    }
}
pub(super) fn wrap(f: &Fixture, transport: Arc<dyn Transport>) -> Check<Arc<dyn Transport>> {
    Ok(
        if matches!(
            mode(f)?.as_deref(),
            Some("before-local" | "before-provider" | "crash")
        ) {
            Arc::new(FaultTransport(transport))
        } else {
            transport
        },
    )
}

pub(super) struct Fault {
    mode: String,
    parent_publication: Arc<Publication>,
    keyring: PathBuf,
    objects: PathBuf,
    identity: crate::Id,
    parent: Vec<u8>,
    generation: u64,
    active: u16,
    outbox: Vec<u8>,
    signed: Zeroizing<Vec<u8>>,
}
fn signing_state(
    store: &mut crate::wallet_store::WalletStore,
    command: crate::Id,
) -> Check<Zeroizing<Vec<u8>>> {
    Ok(Zeroizing::new(
        serde_json::to_vec(&(
            store
                .pndr_send_request(&command)
                .map_err(|_| "INCLUSION_SIGNING_STATE")?,
            store
                .intent_data(&command)
                .map_err(|_| "INCLUSION_SIGNING_STATE")?,
            store
                .pndr_outbox(&command)
                .map_err(|_| "INCLUSION_SIGNING_STATE")?,
            store
                .pndr_frames(&command)
                .map_err(|_| "INCLUSION_SIGNING_STATE")?,
        ))
        .map_err(|_| "INCLUSION_SIGNING_STATE")?,
    ))
}
pub(super) fn arm(f: &Fixture, wallet: &mut WalletV2, command: crate::Id) -> Check<Option<Fault>> {
    let Some(mode) = mode(f)? else {
        return Ok(None);
    };
    let head = wallet
        .store
        .joint_head()
        .map_err(|_| "INCLUSION_FAULT_HEAD")?;
    let keyring = head.keyring_directory().to_path_buf();
    let objects = head.objects_directory().to_path_buf();
    let identity = head
        .wallet_identity()
        .map_err(|_| "INCLUSION_FAULT_IDENTITY")?;
    let parent = read_private(&keyring.join("current-head"), 65536)?.to_vec();
    let generation = wallet.store.generation();
    let active = wallet
        .store
        .metadata()
        .map_err(|_| "INCLUSION_FAULT_METADATA")?
        .active_ordinary;
    let outbox = wallet
        .store
        .pndr_outbox(&command)
        .map_err(|_| "INCLUSION_FAULT_OUTBOX")?
        .ok_or("INCLUSION_FAULT_OUTBOX")?
        .bytes
        .to_vec();
    let signed = signing_state(&mut wallet.store, command)?;
    FIRED.store(false, Ordering::SeqCst);
    ARMED.store(false, Ordering::SeqCst);
    if mode == "before-local" || mode == "before-provider" {
        ARMED.store(true, Ordering::SeqCst);
    } else {
        wallet
            .store
            .fail_once(crate::indexed_store::Failpoint::HeadDurable);
    }
    Ok(Some(Fault {
        parent_publication: parent_publication(f)?,
        mode,
        keyring,
        objects,
        identity,
        parent,
        generation,
        active,
        outbox,
        signed,
    }))
}

pub(super) fn observe(
    f: &Fixture,
    fault: Fault,
    c: crate::runtime_actor::pndr_send_actor::Coordinator,
    result: crate::Result<VerifiedIncremental>,
    pages: &Path,
) -> Check<crate::runtime_actor::pndr_send_actor::Coordinator> {
    need(result.is_err(), "INCLUSION_FAULT_NOT_REACHED")?;
    let selected = read_private(&fault.keyring.join("current-head"), 65536)?;
    let before = fault.mode != "after-local";
    need(
        (selected.as_slice() == fault.parent) == before,
        "INCLUSION_FAULT_LOCAL_BOUNDARY",
    )?;
    need(
        !before || FIRED.load(Ordering::SeqCst),
        "INCLUSION_FAULT_PROVIDER_COMMIT_REQUIRED",
    )?;
    ARMED.store(false, Ordering::SeqCst);
    FIRED.store(false, Ordering::SeqCst);
    let before_recovery = provider_snapshot(f, "recovery-before")?;
    let mut c = reopen_inner(
        f,
        c,
        pages,
        fault.identity,
        |indexed, keyring, authority| {
            if fault.mode == "before-local" {
                negative_checks(
                    f,
                    indexed,
                    keyring,
                    fault.identity,
                    pages,
                    authority,
                    fault.parent_publication.clone(),
                )?;
            }
            Ok(())
        },
    )?;
    let after_recovery = provider_snapshot(f, "recovery-after")?;
    if fault.mode != "before-provider" {
        need(
            before_recovery == after_recovery,
            "CLOSURE_EXACT_TARGET_PROVIDER_NO_GROWTH",
        )?;
        println!("S23_RECOVERY_PROVIDER unchanged=true");
    }
    let outbox = c
        .wallet
        .store
        .pndr_outbox(&c.command)
        .map_err(|_| "INCLUSION_FAULT_OUTBOX")?
        .ok_or("INCLUSION_FAULT_OUTBOX")?;
    need(
        outbox.bytes.as_slice() == fault.outbox
            && c.view
                .applied(&outbox.tx)
                .map_err(|_| "INCLUSION_FAULT_APPLIED")?
                .is_some()
            && c.wallet.store.generation() == fault.generation + 1
            && c.wallet
                .store
                .metadata()
                .map_err(|_| "INCLUSION_FAULT_METADATA")?
                .active_ordinary
                == fault.active,
        "INCLUSION_FAULT_REOPEN_EFFECTS",
    )?;
    need(
        signing_state(&mut c.wallet.store, c.command)? == fault.signed,
        "INCLUSION_FAULT_SIGNING_UNCHANGED",
    )?;
    println!(
        "S23_RECOVERY exact_target=true single_generation=true signing_unchanged=true outbox_unchanged=true"
    );
    Ok(c)
}

pub(super) fn reopen(
    f: &Fixture,
    c: crate::runtime_actor::pndr_send_actor::Coordinator,
    pages: &Path,
    identity: crate::Id,
) -> Check<crate::runtime_actor::pndr_send_actor::Coordinator> {
    reopen_inner(f, c, pages, identity, |indexed, keyring, authority| {
        if mode(f)?.as_deref() == Some("before-local") {
            let selected = read_private(&keyring.join("current-head"), 65536)?;
            let parent = read_private(&f.cases.join("negative-original-parent"), 65536)?;
            const MAGIC: &[u8] = b"CEC-WALLET-JOINT-HEAD-v2\n";
            need(
                selected.starts_with(MAGIC) && parent.starts_with(MAGIC),
                "CLOSURE_SELECTED_FORMAT",
            )?;
            let current: serde_json::Value = serde_json::from_slice(&selected[MAGIC.len()..])
                .map_err(|_| "CLOSURE_SELECTED_FORMAT")?;
            let old: serde_json::Value = serde_json::from_slice(&parent[MAGIC.len()..])
                .map_err(|_| "CLOSURE_SELECTED_FORMAT")?;
            need(
                current["generation"].as_u64().ok_or("CLOSURE_GENERATION")?
                    > old["generation"].as_u64().ok_or("CLOSURE_GENERATION")? + 1,
                "CLOSURE_UNRELATED_ADVANCE",
            )?;
            let context = serde_json::from_value(current["context"].clone())
                .map_err(|_| "CLOSURE_CONTEXT")?;
            let refused = cec_abci::joint_head::OpenedHistoryRecovery::open(
                keyring,
                &indexed.join("objects"),
                context,
                identity,
                authority,
            )
            .is_err();
            need(
                refused && read_private(&keyring.join("current-head"), 65536)? == selected,
                "CLOSURE_UNRELATED_HEAD_ACCEPTED",
            )?;
            println!("S23_ADVANCED unrelated_current_refused=true selected_unchanged=true");
        }
        Ok(())
    })
}
fn reopen_inner(
    f: &Fixture,
    c: crate::runtime_actor::pndr_send_actor::Coordinator,
    pages: &Path,
    identity: crate::Id,
    before_open: impl FnOnce(&Path, &Path, Arc<p::Authority>) -> Check,
) -> Check<crate::runtime_actor::pndr_send_actor::Coordinator> {
    use crate::runtime_actor::pndr_send_actor::Coordinator;
    let head = c
        .wallet
        .store
        .joint_head()
        .map_err(|_| "INCLUSION_REOPEN_HEAD")?;
    let keyring = head.keyring_directory().to_path_buf();
    let indexed = head
        .objects_directory()
        .parent()
        .ok_or("INCLUSION_REOPEN_PATH")?
        .to_path_buf();
    // Poisoned handles cannot issue identity/currentness calls. Identity was
    // independently fixed by the selected metadata before the injected fault.
    let Coordinator {
        wallet,
        view,
        crypto,
        command,
        native,
        escape,
        protection,
        protection_source,
        archive,
        dispatch,
        export,
        export_path,
        successful_sinks,
    } = c;
    drop((wallet, view));
    before_open(&indexed, &keyring, native.clone())?;
    let (wallet, view) = pndr_import_history::reopen_publication_with_history(
        &indexed,
        &keyring,
        identity,
        &f.genesis,
        &HistoryPaths {
            helper: &f.helper,
            engine_genesis: &f.source.join("engine-genesis.json"),
            blocks: &f.source.join("terminal-blocks"),
            pages,
        },
        native.clone(),
    )
    .map_err(|_| "INCLUSION_SUPPORTED_HISTORY_REOPEN")?;
    Ok(Coordinator {
        wallet,
        view,
        crypto,
        command,
        native,
        escape,
        protection,
        protection_source,
        archive,
        dispatch,
        export,
        export_path,
        successful_sinks,
    })
}

pub(super) fn provider_snapshot(f: &Fixture, label: &str) -> Check<Zeroizing<Vec<u8>>> {
    let root = f.source.parent().ok_or("CLOSURE_ROOT")?;
    let path = root.join(format!("snapshot-{label}"));
    let (program, _) = role_env("CEC_PNDR_S17_PROVIDER_WORKER")?;
    let status = std::process::Command::new(program)
        .arg("--closure-snapshot")
        .arg(root.join("f"))
        .arg(&path)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map_err(|_| "CLOSURE_PROVIDER_SNAPSHOT")?;
    need(status.success(), "CLOSURE_PROVIDER_SNAPSHOT")?;
    read_private(&path, 1024)
}
pub(super) fn completed_state(
    c: &mut crate::runtime_actor::pndr_send_actor::Coordinator,
) -> Check<Zeroizing<Vec<u8>>> {
    let store = &mut c.wallet.store;
    encode_private(&(
        store.generation(),
        store
            .financial_metadata_bytes()
            .map_err(|_| "CLOSURE_FINANCIAL")?
            .as_slice(),
        store
            .inspection_notes_and_locks()
            .map_err(|_| "CLOSURE_FINANCIAL")?,
        signing_state(store, c.command)?.as_slice(),
        store.pndr_progress().map_err(|_| "CLOSURE_PROGRESS")?,
        c.view.selection_hash(),
    ))
}

fn negative_checks(
    f: &Fixture,
    indexed: &Path,
    keyring: &Path,
    identity: crate::Id,
    pages: &Path,
    authority: Arc<p::Authority>,
    parent: Arc<Publication>,
) -> Check {
    let selected = read_private(&keyring.join("current-head"), 65536)?;
    write_private_new(&f.cases.join("negative-original-parent"), &selected)?;
    let digest: crate::Id = Sha256::digest(selected.as_slice()).into();
    let intent = keyring.join(format!("pndr-prepared-history-{}", hex::encode(digest)));
    let retained = read_private(&intent, 8 * 1024 * 1024)?;
    let backup = keyring.join("closure-test-intent-backup");
    let run = |wallet, blocks: &Path| {
        pndr_import_history::reopen_publication_with_history(
            indexed,
            keyring,
            wallet,
            &f.genesis,
            &HistoryPaths {
                helper: &f.helper,
                engine_genesis: &f.source.join("engine-genesis.json"),
                blocks,
                pages,
            },
            authority.clone(),
        )
    };
    fs::rename(&intent, &backup).map_err(|_| "CLOSURE_NEGATIVE_RETAIN")?;
    let missing = run(identity, &f.source.join("terminal-blocks")).is_err();
    fs::rename(&backup, &intent).map_err(|_| "CLOSURE_NEGATIVE_RESTORE")?;
    need(missing, "CLOSURE_MISSING_INTENT_ACCEPTED")?;
    fs::rename(&intent, &backup).map_err(|_| "CLOSURE_NEGATIVE_RETAIN")?;
    let mut altered = retained.to_vec();
    let last = altered.len().checked_sub(1).ok_or("CLOSURE_INTENT_BOUND")?;
    altered[last] ^= 1;
    write_private_new(&intent, &altered)?;
    fs::set_permissions(&intent, fs::Permissions::from_mode(0o400))
        .map_err(|_| "CLOSURE_NEGATIVE_PERMISSIONS")?;
    let corrupt = run(identity, &f.source.join("terminal-blocks")).is_err();
    fs::remove_file(&intent).map_err(|_| "CLOSURE_NEGATIVE_RESTORE")?;
    fs::rename(&backup, &intent).map_err(|_| "CLOSURE_NEGATIVE_RESTORE")?;
    need(corrupt, "CLOSURE_ALTERED_INTENT_ACCEPTED")?;
    let mut wrong = identity;
    wrong[0] ^= 1;
    need(
        run(wrong, &f.source.join("terminal-blocks")).is_err(),
        "CLOSURE_WRONG_IDENTITY_ACCEPTED",
    )?;
    need(
        run(identity, &f.source.join("absent-signed-history")).is_err(),
        "CLOSURE_MISSING_HISTORY_ACCEPTED",
    )?;
    // Fresh authorities exercise the actual recovery open; no wrapper can publish.
    let publishes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let modes = [
        (NegativeTransportMode::MissingDecision, 0),
        (NegativeTransportMode::MissingPeer, 0),
        (NegativeTransportMode::BadCertificate, 0),
        (NegativeTransportMode::ConflictingParent, 0),
        (NegativeTransportMode::MissingPeer, 1),
        (NegativeTransportMode::MissingPeer, 2),
    ];
    for (ordinal, (transport_mode, epoch)) in modes.into_iter().enumerate() {
        let candidate = negative_authority(
            f,
            transport_mode,
            parent.clone(),
            epoch,
            publishes.clone(),
            ordinal,
        )?;
        let rejected = pndr_import_history::reopen_publication_with_history(
            indexed,
            keyring,
            identity,
            &f.genesis,
            &HistoryPaths {
                helper: &f.helper,
                engine_genesis: &f.source.join("engine-genesis.json"),
                blocks: &f.source.join("terminal-blocks"),
                pages,
            },
            candidate.clone(),
        )
        .is_err();
        let selected_json: serde_json::Value =
            serde_json::from_slice(&selected[b"CEC-WALLET-JOINT-HEAD-v2\n".len()..])
                .map_err(|_| "CLOSURE_CONTEXT")?;
        let context = serde_json::from_value(selected_json["context"].clone())
            .map_err(|_| "CLOSURE_CONTEXT")?;
        let direct = cec_abci::joint_head::OpenedHistoryRecovery::open(
            keyring,
            &indexed.join("objects"),
            context,
            identity,
            candidate,
        )
        .is_err();
        need(
            rejected && direct && publishes.load(Ordering::SeqCst) == 0,
            "CLOSURE_PROVIDER_NEGATIVE_ACCEPTED",
        )?;
        need(
            read_private(&keyring.join("current-head"), 65536)? == selected,
            "CLOSURE_NEGATIVE_FINANCIAL_MUTATION",
        )?;
    }
    // Mutate owner-authenticated DATA while retaining a valid owner tag. This
    // proves structural/replay/archive checks, not merely MAC rejection.
    const MAGIC: &[u8] = b"CEC-PNDR-PREPARED-HISTORY-v1\0";
    const HEAD: &[u8] = b"CEC-WALLET-JOINT-HEAD-v2\n";
    let length_at = MAGIC.len() + 32;
    need(retained.starts_with(MAGIC), "CLOSURE_INTENT_FORMAT")?;
    let head_len = u32::from_be_bytes(
        retained[length_at..length_at + 4]
            .try_into()
            .map_err(|_| "CLOSURE_INTENT_FORMAT")?,
    ) as usize;
    let start = length_at + 4;
    let end = start + head_len;
    let head = &retained[start..end];
    need(head.starts_with(HEAD), "CLOSURE_HEAD_FORMAT")?;
    let target: serde_json::Value =
        serde_json::from_slice(&head[HEAD.len()..]).map_err(|_| "CLOSURE_HEAD_FORMAT")?;
    let identity_secret = read_private(&keyring.join("identity.txt"), 256)?;
    for field in [
        "previous_head",
        "public_record",
        "generation",
        "context",
        "archive",
    ] {
        let mut frame = if field == "archive" {
            let mut frame = retained[..retained.len() - 64].to_vec();
            let last = frame.len() - 1;
            frame[last] ^= 1;
            frame
        } else {
            let old = target.get(field).ok_or("CLOSURE_HEAD_FIELD")?;
            let mut new = old.clone();
            if field == "generation" {
                new = serde_json::json!(old.as_u64().ok_or("CLOSURE_HEAD_FIELD")? + 1);
            } else if field == "context" {
                new["network"][0] =
                    serde_json::json!(new["network"][0].as_u64().ok_or("CLOSURE_HEAD_FIELD")? ^ 1);
            } else {
                new[0] = serde_json::json!(new[0].as_u64().ok_or("CLOSURE_HEAD_FIELD")? ^ 1);
            }
            // Match the original field's bytes without reordering the Head struct.
            let raw = std::str::from_utf8(head).map_err(|_| "CLOSURE_HEAD_FORMAT")?;
            let old_text = if field == "context" {
                let at = raw.find("\"context\":{").ok_or("CLOSURE_HEAD_FIELD")? + 10;
                let to = raw[at..].find('}').ok_or("CLOSURE_HEAD_FIELD")? + at + 1;
                raw[at..to].to_owned()
            } else {
                serde_json::to_string(old).map_err(|_| "CLOSURE_HEAD_FORMAT")?
            };
            let new_text = if field == "context" {
                let old_network =
                    serde_json::to_string(&old["network"]).map_err(|_| "CLOSURE_HEAD_FORMAT")?;
                let new_network =
                    serde_json::to_string(&new["network"]).map_err(|_| "CLOSURE_HEAD_FORMAT")?;
                old_text.replacen(
                    &format!("\"network\":{old_network}"),
                    &format!("\"network\":{new_network}"),
                    1,
                )
            } else {
                serde_json::to_string(&new).map_err(|_| "CLOSURE_HEAD_FORMAT")?
            };
            let changed = raw.replacen(
                &format!("\"{field}\":{old_text}"),
                &format!("\"{field}\":{new_text}"),
                1,
            );
            need(changed.as_bytes() != head, "CLOSURE_MUTATION_REQUIRED")?;
            let mut frame = retained[..length_at].to_vec();
            frame.extend((changed.len() as u32).to_be_bytes());
            frame.extend(changed.as_bytes());
            frame.extend(&retained[end..retained.len() - 64]);
            frame
        };
        let tag = cec_core::pndr_private_intent::sign(&identity_secret, &frame)
            .ok_or("CLOSURE_INTENT_AUTH")?;
        frame.extend(tag);
        fs::rename(&intent, &backup).map_err(|_| "CLOSURE_NEGATIVE_RETAIN")?;
        write_private_new(&intent, &frame)?;
        fs::set_permissions(&intent, fs::Permissions::from_mode(0o400))
            .map_err(|_| "CLOSURE_NEGATIVE_PERMISSIONS")?;
        let refused = run(identity, &f.source.join("terminal-blocks")).is_err();
        fs::remove_file(&intent).map_err(|_| "CLOSURE_NEGATIVE_RESTORE")?;
        fs::rename(&backup, &intent).map_err(|_| "CLOSURE_NEGATIVE_RESTORE")?;
        need(refused, "CLOSURE_AUTHENTICATED_BAD_DATA_ACCEPTED")?;
    }
    // Target public record and private closure are content addressed, independently
    // of the valid authenticated intent. Missing/corrupt bytes cannot select it.
    let closure_id: crate::Id = serde_json::from_value(target["private_closure"].clone())
        .map_err(|_| "CLOSURE_HEAD_FIELD")?;
    let closure: cec_abci::joint_head::RootedPrivateSelection =
        serde_json::from_slice(&read_private(
            &indexed.join("objects").join(hex::encode(closure_id)),
            65536,
        )?)
        .map_err(|_| "CLOSURE_PRIVATE_DESCRIPTOR")?;
    let public_id: crate::Id = serde_json::from_value(target["public_record"].clone())
        .map_err(|_| "CLOSURE_HEAD_FIELD")?;
    for (ordinal, id) in [public_id, closure_id, closure.manifest_cipher_sha]
        .into_iter()
        .enumerate()
    {
        let object = indexed.join("objects").join(hex::encode(id));
        let saved = indexed.join(format!("closure-object-backup-{ordinal}"));
        let raw = read_private(&object, 1024 * 1024)?;
        fs::rename(&object, &saved).map_err(|_| "CLOSURE_NEGATIVE_RETAIN")?;
        let absent = run(identity, &f.source.join("terminal-blocks")).is_err();
        let mut corrupt = raw.to_vec();
        need(!corrupt.is_empty(), "CLOSURE_OBJECT_EMPTY")?;
        corrupt[0] ^= 1;
        write_private_new(&object, &corrupt)?;
        fs::set_permissions(&object, fs::Permissions::from_mode(0o400))
            .map_err(|_| "CLOSURE_NEGATIVE_PERMISSIONS")?;
        let altered = run(identity, &f.source.join("terminal-blocks")).is_err();
        fs::remove_file(&object).map_err(|_| "CLOSURE_NEGATIVE_RESTORE")?;
        fs::rename(&saved, &object).map_err(|_| "CLOSURE_NEGATIVE_RESTORE")?;
        need(
            absent && altered,
            "CLOSURE_RETAINED_OBJECT_NEGATIVE_ACCEPTED",
        )?;
    }
    println!(
        "S23_NEGATIVE_EXT provider_cases=6 authenticated_data_cases=5 retained_object_cases=6 publishes=0 selected_unchanged=true"
    );
    need(
        read_private(&keyring.join("current-head"), 65536)? == selected
            && read_private(&intent, 8 * 1024 * 1024)? == retained,
        "CLOSURE_NEGATIVE_FINANCIAL_MUTATION",
    )?;
    println!(
        "S23_NEGATIVE missing_intent=true altered_intent=true wrong_identity=true missing_history=true selected_unchanged=true"
    );
    Ok(())
}
pub(super) fn is_crash(f: &Fixture) -> Check<bool> {
    Ok(mode(f)?.as_deref() == Some("crash"))
}
pub(super) fn crash(
    f: &Fixture,
    mut c: crate::runtime_actor::pndr_send_actor::Coordinator,
    pages: &Path,
) -> Check<crate::runtime_actor::pndr_send_actor::Coordinator> {
    use std::os::unix::process::ExitStatusExt;
    let identity = c
        .wallet
        .store
        .joint_head()
        .map_err(|_| "CLOSURE_HEAD")?
        .wallet_identity()
        .map_err(|_| "CLOSURE_IDENTITY")?;
    let generation = c.wallet.store.generation();
    let signed = signing_state(&mut c.wallet.store, c.command)?;
    let c = reopen_inner(f, c, pages, identity, |indexed, keyring, _| {
        let selected = read_private(&keyring.join("current-head"), 65536)?;
        write_private_new(
            &f.cases.join("crash-context"),
            &serde_json::to_vec(&(indexed, keyring, identity, pages, generation))
                .map_err(|_| "CLOSURE_CONTEXT")?,
        )?;
        for phase in ["kill", "recover"] {
            let capture = f.cases.join(format!("child-{phase}"));
            let out = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&capture)
                .map_err(|_| "CLOSURE_CAPTURE")?;
            let err = out.try_clone().map_err(|_| "CLOSURE_CAPTURE")?;
            let mut child = std::process::Command::new(
                std::env::current_exe().map_err(|_| "CLOSURE_EXECUTABLE")?,
            )
            .args([
                "pndr_s17_fixture::native_history_recovery_child",
                "--ignored",
                "--exact",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("CEC_S23_CLOSURE_CHILD", phase)
            .stdout(out)
            .stderr(err)
            .spawn()
            .map_err(|_| "CLOSURE_CHILD")?;
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(240);
            let status = loop {
                if let Some(status) = child.try_wait().map_err(|_| "CLOSURE_CHILD")? {
                    break status;
                }
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err("CLOSURE_CHILD_TIMEOUT");
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            };
            if phase == "kill" {
                need(
                    status.signal() == Some(9)
                        && read_private(&f.cases.join("critical-boundary"), 128)?.as_slice()
                            == b"PROVIDERS_COMMITTED_LOCAL_PARENT\n"
                        && read_private(&keyring.join("current-head"), 65536)? == selected,
                    "CLOSURE_CRITICAL_SIGKILL",
                )?;
            } else {
                need(
                    status.success()
                        && read_private(&f.cases.join("recovered-exact"), 128)?.as_slice()
                            == b"EXACT_TARGET_VERIFIED\n",
                    "CLOSURE_FRESH_PROCESS_RECOVERY",
                )?;
            }
        }
        Ok(())
    })?;
    let mut c = c;
    need(
        c.wallet.store.generation() == generation + 1
            && signing_state(&mut c.wallet.store, c.command)? == signed,
        "CLOSURE_CRASH_EXACT_EFFECTS",
    )?;
    println!(
        "S23_CRASH signal=9 boundary=PROVIDERS_COMMITTED_LOCAL_PARENT fresh_recovery=true exact_generation=true signing_unchanged=true"
    );
    Ok(c)
}
pub(super) fn crash_child() -> Check {
    let f = Fixture::load_existing_named("native-final")?;
    need(is_crash(&f)?, "CLOSURE_CHILD_SCOPE")?;
    let phase = std::env::var("CEC_S23_CLOSURE_CHILD").map_err(|_| "CLOSURE_CHILD_PHASE")?;
    need(phase == "kill" || phase == "recover", "CLOSURE_CHILD_PHASE")?;
    let (indexed, keyring, identity, pages, generation): (
        PathBuf,
        PathBuf,
        crate::Id,
        PathBuf,
        u64,
    ) = serde_json::from_slice(&read_private(&f.cases.join("crash-context"), 8192)?)
        .map_err(|_| "CLOSURE_CONTEXT")?;
    need(
        indexed.starts_with(&f.cases)
            && keyring.starts_with(&f.cases)
            && pages.starts_with(&f.cases),
        "CLOSURE_CHILD_PATH",
    )?;
    let root = f.source.parent().ok_or("CLOSURE_ROOT")?.join("f");
    let enrollment = read_private(&root.join("enrollment"), 16384)?;
    let (pair, _, _) = crate::pndr_send_protection::enrollment_context(&enrollment)
        .map_err(|_| "CLOSURE_ENROLLMENT")?;
    let writer = read_private(&root.join("writer-context"), 40)?;
    need(writer.len() == 40, "CLOSURE_WRITER")?;
    let transport = Arc::new(
        cec_abci::pndr_transport::UnixTransport::new_for_capacity(
            &root.join("c.sock"),
            pair.capacity,
        )
        .map_err(|_| "CLOSURE_TRANSPORT")?,
    );
    let (program, hash) = role_env("CEC_PNDR_S17_ARCHIVE_VERIFIER")?;
    let verifier_root = f.cases.join(format!("child-verifier-{phase}"));
    new_dir(&verifier_root)?;
    let verifier = Arc::new(
        cec_abci::pndr_archive::Verifier::pin(&program, hash, &verifier_root, 60)
            .map_err(|_| "CLOSURE_VERIFIER")?,
    );
    let floor = Floor::genesis(&pair).map_err(|_| "CLOSURE_FLOOR")?;
    let authority = Arc::new(
        p::Authority::connect(
            pair,
            u64::from_be_bytes(writer[..8].try_into().map_err(|_| "CLOSURE_WRITER")?),
            writer[8..].try_into().map_err(|_| "CLOSURE_WRITER")?,
            [floor; 2],
            wrap(&f, transport)?,
            verifier,
        )
        .map_err(|_| "CLOSURE_AUTHORITY")?,
    );
    let paths = HistoryPaths {
        helper: &f.helper,
        engine_genesis: &f.source.join("engine-genesis.json"),
        blocks: &f.source.join("terminal-blocks"),
        pages: &pages,
    };
    let provider_before = if phase == "recover" {
        Some(provider_snapshot(&f, "crash-before")?)
    } else {
        None
    };
    let (mut wallet, _) = pndr_import_history::reopen_publication_with_history(
        &indexed, &keyring, identity, &f.genesis, &paths, authority,
    )
    .map_err(|_| "CLOSURE_CHILD_REOPEN")?;
    if phase == "kill" {
        need(
            wallet.store.generation() == generation,
            "CLOSURE_CHILD_PARENT",
        )?;
        ARMED.store(true, Ordering::SeqCst);
        let _ = pndr_import_history::advance(&mut wallet, &f.genesis, &paths, 6);
        return Err("CLOSURE_CHILD_NOT_KILLED");
    }
    need(
        wallet.store.generation() == generation + 1
            && provider_before == Some(provider_snapshot(&f, "crash-after")?),
        "CLOSURE_CHILD_EXACT_TARGET",
    )?;
    write_private_new(&f.cases.join("recovered-exact"), b"EXACT_TARGET_VERIFIED\n")
}

#[derive(Clone, Copy)]
enum NegativeTransportMode {
    MissingDecision,
    MissingPeer,
    BadCertificate,
    ConflictingParent,
}
struct NegativeTransport {
    inner: Arc<dyn Transport>,
    parent: Arc<Publication>,
    mode: NegativeTransportMode,
    publishes: Arc<std::sync::atomic::AtomicUsize>,
}
impl Transport for NegativeTransport {
    fn observe(&self, challenge: crate::Id, floors: [Floor; 2]) -> [p::Result<Observation>; 2] {
        let mut values = self.inner.observe(challenge, floors);
        if matches!(self.mode, NegativeTransportMode::MissingPeer) {
            values[1] = Err(p::Error::Unavailable);
        }
        values
    }
    fn current_publication(&self) -> p::Result<Publication> {
        match self.mode {
            NegativeTransportMode::MissingDecision => Err(p::Error::Unavailable),
            NegativeTransportMode::ConflictingParent => Ok(Publication {
                statement: self.parent.statement.clone(),
                records: self.parent.records.clone(),
            }),
            NegativeTransportMode::BadCertificate => {
                let mut value = self.inner.current_publication()?;
                let last = value.records[4].last_mut().ok_or(p::Error::Protocol)?;
                *last ^= 1;
                Ok(value)
            }
            NegativeTransportMode::MissingPeer => self.inner.current_publication(),
        }
    }
    fn publish(&self, _: &NativeBinding, _: &[u8], _: &[u8]) -> p::Result<Publication> {
        self.publishes.fetch_add(1, Ordering::SeqCst);
        Err(p::Error::Unavailable)
    }
}
fn negative_authority(
    f: &Fixture,
    transport_mode: NegativeTransportMode,
    parent: Arc<Publication>,
    epoch: u8,
    publishes: Arc<std::sync::atomic::AtomicUsize>,
    ordinal: usize,
) -> Check<Arc<p::Authority>> {
    let root = f.source.parent().ok_or("CLOSURE_ROOT")?.join("f");
    let enrollment = read_private(&root.join("enrollment"), 16384)?;
    let (pair, _, _) = crate::pndr_send_protection::enrollment_context(&enrollment)
        .map_err(|_| "CLOSURE_ENROLLMENT")?;
    let writer = read_private(&root.join("writer-context"), 40)?;
    need(writer.len() == 40, "CLOSURE_WRITER")?;
    let mut generation = u64::from_be_bytes(writer[..8].try_into().map_err(|_| "CLOSURE_WRITER")?);
    let mut session: crate::Id = writer[8..].try_into().map_err(|_| "CLOSURE_WRITER")?;
    if epoch == 1 {
        generation += 1;
    }
    if epoch == 2 {
        session[0] ^= 1;
    }
    let inner = Arc::new(
        cec_abci::pndr_transport::UnixTransport::new_for_capacity(
            &root.join("c.sock"),
            pair.capacity,
        )
        .map_err(|_| "CLOSURE_TRANSPORT")?,
    );
    let (program, hash) = role_env("CEC_PNDR_S17_ARCHIVE_VERIFIER")?;
    let dir = f.cases.join(format!("negative-verifier-{ordinal}"));
    new_dir(&dir)?;
    let verifier = Arc::new(
        cec_abci::pndr_archive::Verifier::pin(&program, hash, &dir, 60)
            .map_err(|_| "CLOSURE_VERIFIER")?,
    );
    let floor = Floor::genesis(&pair).map_err(|_| "CLOSURE_FLOOR")?;
    let transport = Arc::new(NegativeTransport {
        inner,
        parent,
        mode: transport_mode,
        publishes,
    });
    Ok(Arc::new(
        p::Authority::connect(pair, generation, session, [floor; 2], transport, verifier)
            .map_err(|_| "CLOSURE_AUTHORITY")?,
    ))
}
fn parent_publication(f: &Fixture) -> Check<Arc<Publication>> {
    let root = f.source.parent().ok_or("CLOSURE_ROOT")?.join("f");
    let enrollment = read_private(&root.join("enrollment"), 16384)?;
    let (pair, _, _) = crate::pndr_send_protection::enrollment_context(&enrollment)
        .map_err(|_| "CLOSURE_ENROLLMENT")?;
    let transport = cec_abci::pndr_transport::UnixTransport::new_for_capacity(
        &root.join("c.sock"),
        pair.capacity,
    )
    .map_err(|_| "CLOSURE_TRANSPORT")?;
    Ok(Arc::new(
        transport
            .current_publication()
            .map_err(|_| "CLOSURE_PARENT_CERTIFICATE")?,
    ))
}
