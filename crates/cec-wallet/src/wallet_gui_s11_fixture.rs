//! Setup-only operating fixture for the ordinary Linux desktop. The desktop
//! process never links this test module or receives source custody.
use super::*;
use age::{secrecy::ExposeSecret, x25519};
use cec_core::pndr_catalog_authority as catalog;
use std::{
    io::{self, Read, Write},
    os::unix::{
        fs::{FileExt, PermissionsExt},
        net::{UnixListener, UnixStream},
    },
    thread,
    time::{SystemTime, UNIX_EPOCH},
};

pub(crate) const ROLES_SCHEMA: &str = "cec-wallet-gui-s11-artifacts-v1";
const MANIFEST_SCHEMA: &str = "peerlync-recovery-operational-v1";

pub(crate) fn current_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn frame(socket: &mut UnixStream) -> io::Result<Vec<u8>> {
    let mut length = [0; 4];
    socket.read_exact(&mut length)?;
    let size = u32::from_be_bytes(length) as usize;
    if size > catalog::MAX_FRAME {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut message = vec![0; size + 4];
    message[..4].copy_from_slice(&length);
    socket.read_exact(&mut message[4..])?;
    Ok(message)
}

/// Pass through the owner's original wire bytes. An independent observer
/// verifies the provider-signed prefix and exact signed RECOVER before
/// persisting only safe original identities and hashes.
fn forward_catalog(
    mut client: UnixStream,
    original: &Path,
    enrollment: &catalog::Enrollment,
) -> io::Result<()> {
    client.set_read_timeout(Some(Duration::from_secs(15)))?;
    client.set_write_timeout(Some(Duration::from_secs(15)))?;
    let request = frame(&mut client)?;
    let mut provider = UnixStream::connect(original)?;
    provider.set_read_timeout(Some(Duration::from_secs(15)))?;
    provider.set_write_timeout(Some(Duration::from_secs(15)))?;
    provider.write_all(&request)?;
    let response = frame(&mut provider)?;
    if request.get(13) == Some(&catalog::DECIDE)
        && let Ok(reply) = catalog::Reply::parse(&response)
    {
        let verified =
            catalog::VerifiedDecision::verify(enrollment, &reply.records, &reply.payload)
                .map_err(|_| io::ErrorKind::InvalidData)?;
        if let Some(change) = verified
            .change()
            .filter(|change| change.kind == catalog::RECOVER)
        {
            let raw = reply.records.last().ok_or(io::ErrorKind::InvalidData)?;
            let record =
                catalog::Record::parse(raw, enrollment).map_err(|_| io::ErrorKind::InvalidData)?;
            let authorization_len = u16::from_be_bytes(
                request[16..18]
                    .try_into()
                    .map_err(|_| io::ErrorKind::InvalidData)?,
            ) as usize;
            if request.get(516..516 + authorization_len) != Some(record.authorization.as_slice())
                || record.identity() != verified.head()
            {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let receipt = json!({
                "schema": "cec-wallet-gui-s11-catalog-provider-receipt-v1",
                "request_sha256": hex::encode(Sha256::digest(&request)),
                "reply_sha256": hex::encode(Sha256::digest(&response)),
                "decision_head_hex": hex::encode(verified.head()),
                "predecessor_hex": hex::encode(change.predecessor),
                "lineage_hex": hex::encode(change.lineage),
                "provider_decision_index": record.index,
                "authority_epoch": verified.epoch(),
                "catalog_generation": verified.state().generation,
                "signature_and_exact_original_verified": true
            });
            let witness = root().join("witness");
            let filepath = witness.join("recover-provider-receipt.json");
            if filepath.exists() {
                let observed: serde_json::Value = serde_json::from_slice(&fs::read(&filepath)?)
                    .map_err(|_| io::ErrorKind::InvalidData)?;
                // The original can be queried or retried. A distinct durable
                // decision remains separately visible as a failed qualification.
                if observed["decision_head_hex"] != receipt["decision_head_hex"] {
                    base::save(
                        &witness.join(format!("unexpected-recover-{}.json", record.index)),
                        &receipt,
                    );
                }
            } else {
                let temporary = witness.join("recover-provider-receipt.pending");
                base::save(&temporary, &receipt);
                fs::rename(temporary, &filepath)?;
                fs::File::open(witness)?.sync_all()?;
            }
        }
    }
    client.write_all(&response)
}

fn operational_manifest(
    fixture: &NativeFixture,
    intended: &crate::wallet_recovery_package::IntendedCapture,
    mut catalog_endpoints: [PathBuf; 2],
) -> serde_json::Value {
    assert_eq!(intended.accounts.len(), 1);
    let account = &intended.accounts[0];
    let path = account.allocation.path;
    let card = &account.trust;
    let restored = Path::new(s11::RESTORED_OWNER_ROOT);
    let inputs = restored.join("original-inputs");
    let placeholder = |path| PinnedFile {
        path,
        sha256_hex: "00".repeat(32),
    };
    let endpoint = root().join("p");
    let engine = pin(fixture.engine.clone());
    let worker = |name: &str| fixture.roles[name].pin();
    let enrollment = pin(endpoint.join("enrollment"));
    let context = json!({
        "network_hex": hex::encode(account.expected.network),
        "config_hex": hex::encode(account.expected.config),
        "profile_hex": hex::encode(account.expected.profile),
        "genesis_hex": hex::encode(account.expected.genesis)
    });
    let receive_bundle = pin(root().join("trust/receive-bundle"));
    let change_bundle = pin(root().join("trust/change-bundle"));
    for (role, root_id, bundle) in [
        (1, card.receive_root, &receive_bundle),
        (2, card.change_root, &change_bundle),
    ] {
        let context = cec_crypto::pndr_nd1::Context::new(
            account.expected.network,
            account.expected.config,
            account.expected.profile,
            account.expected.genesis,
            cec_crypto::pndr_nd1::Purpose::Delivery,
            role,
            1,
        )
        .unwrap();
        crate::pndr_send_contact::CheckedReceivingPolicy::verify(
            &fs::read(&bundle.path).unwrap(),
            root_id,
            &context,
            current_seconds(),
        )
        .unwrap();
    }
    catalog_endpoints[0] = endpoint.join("audit.sock");
    let runtime = json!({
        "schema": crate::pndr_owner_runtime::SCHEMA,
        "owner_root": restored,
        "wallet_directory": restored.join("wallet"),
        "keyring_directory": restored.join("keyring"),
        "socket": restored.join("runtime.control"),
        "open_mode": "published",
        "restored_indexed_directory": null,
        "expected": context,
        "own_contact_root_hex": hex::encode(card.receive_root),
        "own_change_root_hex": hex::encode(card.change_root),
        "engine_genesis": engine,
        "profile_directory": root().join("native/profile"),
        "history_helper": worker("helper"),
        "history_blocks": restored.join("history-cache"),
        "public_pages": restored.join("public-pages"),
        "contact_history_worker": worker("contact"),
        "seal_worker": worker("seal"),
        "escrow_worker": null,
        "services": {
            "archive_codec": "dpos_i5_local_v1",
            "current_local_plan": null,
            "endpoint_root": endpoint,
            "enrollment": enrollment,
            "receive_enrollment": placeholder(inputs.join("enrollment")),
            "writer_context": placeholder(restored.join("writer-context")),
            "original": placeholder(inputs.join("original")),
            "recovery_backend": placeholder(inputs.join("software-backend")),
            "clock": root().join("clock"),
            "recipients": {},
            "sender_key_cipher": placeholder(inputs.join("change-key-cipher")),
            "discovery_original": placeholder(inputs.join("receive-discovery")),
            "discovery_key_cipher": placeholder(inputs.join("receive-key-cipher")),
            "archive_worker": worker("archive"),
            "archive_verifier": worker("verifier"),
            "envelope_worker": worker("envelope"),
            "provider_worker": worker("provider"),
            "current_discovery_worker": worker("current_discovery"),
            "required_until": card.required_until
        },
        "release": {
            "mode": "local",
            "authorization": pin(root().join("native/pndr-local-authorization.json")),
            "api_address": "127.0.0.1:29300",
            "maximum_response_bytes": 65536,
            "timeout_ms": 30000
        },
        "requests": null,
        "startup_timeout_seconds": 300,
        "proof_timeout_seconds": 300,
        "seal_timeout_ms": 30000,
        "history_target": 2
    });
    serde_json::from_value::<OwnerRuntimeConfig>(runtime.clone()).unwrap();
    json!({
        "schema": MANIFEST_SCHEMA,
        "catalog_endpoints": catalog_endpoints,
        "companion_opener": root().join("inputs/companion"),
        "account": {
            "row": 0,
            "version": path.version.as_u16(),
            "network_namespace_hex": hex::encode(path.network_namespace),
            "account_index": path.account_index,
            "purpose": path.purpose.as_u16(),
            "original_hex": hex::encode(card.original),
            "receive_root_hex": hex::encode(card.receive_root),
            "change_root_hex": hex::encode(card.change_root),
            "required_until": card.required_until
        },
        "restore_operation_hex": hex::encode(base::random()),
        "restore_destination": restored,
        "coordinator": endpoint.join("c.sock"),
        "clock": root().join("clock"),
        "archive": worker("archive"),
        "archive_verifier": worker("verifier"),
        "envelope_worker": worker("envelope"),
        "provider_worker": worker("provider"),
        "history_helper": worker("helper"),
        "engine_genesis": engine,
        "runtime": runtime,
        "recipient_root_hex": hex::encode(card.receive_root),
        "recipient_bundle": receive_bundle,
        "change_bundle": change_bundle
    })
}

#[test]
#[ignore = "dedicated fresh GUI S11 setup fixture launcher"]
fn provision_source_and_serve() {
    assert!(is_gui_s11() && !is_s06());
    let resume = std::env::var("CEC_WALLET_GUI_S11_RESUME_PROTECTION").as_deref() == Ok("1");
    if !resume {
        assert!(!root().join("a/vault").exists() && !root().join("p").exists());
    }
    let interfaces = fs::read_to_string("/proc/net/dev").unwrap();
    assert!(
        interfaces
            .lines()
            .skip(2)
            .all(|row| row.split(':').next().unwrap().trim() == "lo")
    );
    let started = Instant::now();
    let mut source = if resume {
        eprintln!("S11_SETUP_RESUMING_EXACT_STOPPED_PROTECTION");
        Source::resume_capture()
    } else {
        Source::fresh()
    };
    let mut services = source.services();
    let card = source.protect();
    assert!(source.selected.retained_recovery_trust().unwrap() == card);
    let (fixture, intended, enrollment) = journey::capture_source(source, started, false);
    assert!(intended.accounts[0].trust == card);
    let endpoints = journey::endpoints();
    let trust = root().join("trust");
    let endpoint_evidence = trust.join("receiver-endpoint-evidence");
    base::write(
        &endpoint_evidence,
        &crate::receiver_endpoint::project_gui_s11_installation(&card.original, &root().join("p"))
            .unwrap(),
    );
    let mut manifest = operational_manifest(&fixture, &intended, endpoints.clone());
    manifest["receiver_endpoint_evidence"] = serde_json::Value::Null;
    base::save(&trust.join("desktop-operational.json"), &manifest);
    let wrong_path = root().join("inputs/wrong-companion");
    let wrong_opener = x25519::Identity::generate();
    base::write(
        &wrong_path,
        wrong_opener.to_string().expose_secret().as_bytes(),
    );
    manifest["companion_opener"] = json!(wrong_path);
    base::save(&trust.join("desktop-operational-wrong.json"), &manifest);
    manifest["companion_opener"] = serde_json::Value::Null;
    manifest["receiver_endpoint_evidence"] = json!(pin(endpoint_evidence));
    // A fresh selection has already pinned the archive executable that opens
    // the receiver-only dialect. Interrupted originals keep their original
    // archive record and may select a separate reviewed reader for this step.
    manifest["receiver_archive_opener"] = json!(fixture.roles["archive"].pin());
    base::save(&trust.join("desktop-operational-resume.json"), &manifest);
    manifest["receiver_endpoint_evidence"] = serde_json::Value::Null;
    manifest["receiver_archive_opener"] = serde_json::Value::Null;
    base::save(&trust.join("desktop-operational-cold.json"), &manifest);
    let audit = root().join("p/audit.sock");
    let listener = UnixListener::bind(&audit).unwrap();
    fs::set_permissions(&audit, fs::Permissions::from_mode(0o600)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let witness = root().join("witness");
    base::save(
        &witness.join("fixture-ready.json"),
        &json!({
            "schema": "cec-wallet-gui-s11-fixture-ready-v1",
            "inner_process_pid": std::process::id(),
            "height": 2,
            "block_interval_ms": 12000,
            "epoch_blocks": 5,
            "provider_funded_until": card.required_until,
            "setup_completed_seconds": current_seconds(),
            "elapsed_ms": started.elapsed().as_millis(),
            "covered_derived": 1,
            "missing_factor_derived": 1,
            "same_original_protection_resumed": resume,
            "new_payments": 0
        }),
    );
    let clock = fs::OpenOptions::new()
        .write(true)
        .open(root().join("clock"))
        .unwrap();
    let mut last_at = 0;
    while !witness.join("stop-request").exists() {
        let now = current_seconds();
        if now > last_at {
            // Existing read-only bind mounts retain this native clock inode.
            assert_eq!(clock.write_at(&now.to_be_bytes(), 0).unwrap(), 8);
            assert!(
                services.gui_s11_live(),
                "selected fixture service exited unexpectedly"
            );
            last_at = now;
        }
        match listener.accept() {
            Ok((connection, _)) => {
                if let Err(error) = forward_catalog(connection, &endpoints[0], &enrollment)
                    && !matches!(
                        error.kind(),
                        io::ErrorKind::UnexpectedEof | io::ErrorKind::BrokenPipe
                    )
                {
                    eprintln!("S11_CATALOG_AUDIT_TRANSPORT {:?}", error.kind());
                }
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(20));
            }
            Err(_) => panic!("catalog audit relay stopped"),
        }
    }
    drop(listener);
    fs::remove_file(audit).unwrap();
    services.stop_gui_s11();
    base::save(
        &witness.join("fixture-stopped.json"),
        &json!({
            "schema": "cec-wallet-gui-s11-fixture-stopped-v1",
            "coordinator_joined": true,
            "history_joined": true,
            "audit_endpoint_removed": true
        }),
    );
}
