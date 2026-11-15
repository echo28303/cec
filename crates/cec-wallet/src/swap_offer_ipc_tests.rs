//! Real Unix transport into the production offer dispatcher and encrypted store.
//! The native context is synthetic; no native chain or financial effect runs.
use super::*;
use crate::runtime_client::{OperatorResult, RuntimeClient};
use crate::runtime_ipc::{self, ResponseStatus, RuntimeResponse, TypedRuntimeCommand, UnixServer};
use crate::swap_offer::Command as Offer;
use cec_swap_core::nam_offer::{
    Advertisement, AdvertisementFormat, BitcoinFamily, PublicExternal, SignedAdvertisement,
};
use std::os::unix::fs::PermissionsExt;
use std::time::Duration;

#[test]
fn s09_real_ipc_dispatch_retains_signed_ad_before_lost_reply_and_cli_export() {
    let original = fixture(Role::NativeContributor);
    let (store_path, store) = fresh(&original);
    drop(store);
    let root = std::env::temp_dir().join(format!("cec-s09-ipc-{}", std::process::id()));
    std::fs::create_dir(&root).unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
    let state = root.join("state");
    std::fs::create_dir(&state).unwrap();
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
    let socket = root.join("runtime.sock");
    let (channels, inbox) = runtime_ipc::bounded_actor_channels();
    let server = UnixServer::bind(&socket, channels).unwrap();
    let native = original.native.clone();
    let chain_context = context(&original);
    let actor_path = store_path.clone();
    let actual_cli = std::env::var_os("CEC_S09_CLI").map(std::path::PathBuf::from);
    if let Some(path) = &actual_cli {
        assert!(
            path.is_absolute(),
            "CEC_S09_CLI must select an absolute binary path"
        );
    }
    let phases = if actual_cli.is_some() { 6 } else { 5 };
    let actor = std::thread::spawn(move || {
        let mut store = from_engine(
            IndexedStore::component_reopen(&actor_path, chain_context.clone(), [51; 32]).unwrap(),
        );
        for phase in 0..phases {
            let message = inbox.normal.recv_timeout(Duration::from_secs(5)).unwrap();
            let TypedRuntimeCommand::Swap {
                operation: crate::swap_owner::Command::Offer { operation },
            } = &message.command
            else {
                panic!("expected offer command")
            };
            assert_eq!(operation.read_only(), phase >= 2);
            if phase >= 3 {
                assert!(matches!(
                    operation,
                    Offer::Preview { .. }
                        | Offer::Status {
                            offer_id_hex: Some(_)
                        }
                ));
            }
            let before = {
                let m = store.metadata().unwrap();
                (
                    m.operation_count,
                    m.receipt_count,
                    m.intent_count,
                    m.active_ordinary,
                )
            };
            let value = crate::swap_offer::dispatch(&mut store, operation, &native, NOW, phase < 2)
                .unwrap();
            store.audit_swap_owner().unwrap();
            if phase >= 2 {
                let m = store.metadata().unwrap();
                assert_eq!(
                    before,
                    (
                        m.operation_count,
                        m.receipt_count,
                        m.intent_count,
                        m.active_ordinary
                    )
                );
                assert!(store.pndr_workflow_operations(None, 32).unwrap().is_empty());
                assert!(store.pndr_send_commands(256).unwrap().is_empty());
            }
            if phase == 1 {
                assert_eq!(value["state"], "COMPLETED");
                assert!(value["result"]["advertisement_b64"].is_string());
                drop(message.reply); // owner committed signed bytes before reply loss
                drop(store);
                store = from_engine(
                    IndexedStore::component_reopen(&actor_path, chain_context.clone(), [51; 32])
                        .unwrap(),
                );
                store.audit_swap_owner().unwrap();
            } else {
                let mut response = RuntimeResponse::new(ResponseStatus::Observed);
                response.command_id = operation.command_id().map(str::to_owned);
                response.swap = Some(value);
                message.reply.send(response).unwrap();
            }
        }
        assert!(inbox.normal.try_recv().is_err());
    });
    let client = RuntimeClient::open(&socket, &state).unwrap();
    let identity = client
        .retain_swap(crate::swap_owner::Command::Offer {
            operation: Offer::Identity {
                command_id: "a1".repeat(16),
            },
        })
        .unwrap();
    let result = client.deliver_once(&identity).unwrap();
    let identity_hex = result.swap.unwrap()["result"]["identity_hex"]
        .as_str()
        .unwrap()
        .to_owned();
    let issuer = hex::decode(identity_hex).unwrap().try_into().unwrap();
    let advertisement = Advertisement {
        format: AdvertisementFormat::V2,
        offer_id: [211; 32],
        issuer,
        context: original.native.clone(),
        native_asset: [0; 32],
        external: PublicExternal::Bitcoin {
            genesis: [9; 32],
            protocol: BitcoinFamily::P2wshSha256TimestampCltvV1,
        },
        issuer_role: Role::NativeContributor,
        native_atoms: 123_456,
        external_atoms: 100_000,
        expires_at: NOW + 100,
    };
    let publish = client
        .retain_swap(crate::swap_owner::Command::Offer {
            operation: Offer::Publish {
                command_id: "a2".repeat(16),
                advertisement_b64: cec_api::encode(&serde_json::to_vec(&advertisement).unwrap()),
            },
        })
        .unwrap();
    assert!(client.deliver_once(&publish).unwrap().status == ResponseStatus::Unknown);
    let request_path = client.request_file(&publish).unwrap();
    let request_before = std::fs::read(&request_path).unwrap();
    let receipt_path = client.receipt_file(&publish).unwrap();
    let receipt_before = std::fs::read(&receipt_path).unwrap();
    drop(client);
    let output = root.join("result.json");
    let args = vec![
        "runtime-command".into(),
        "--socket".into(),
        socket.display().to_string(),
        "--state".into(),
        state.display().to_string(),
        "--query-retained".into(),
        request_path.display().to_string(),
        "--out".into(),
        output.display().to_string(),
    ];
    assert_eq!(crate::cli::run(&args).unwrap().exit_code, 0);
    let result: OperatorResult = serde_json::from_slice(&std::fs::read(&output).unwrap()).unwrap();
    assert_eq!(result.response.swap.as_ref().unwrap()["state"], "COMPLETED");
    assert_eq!(std::fs::read(request_path).unwrap(), request_before);
    assert_eq!(std::fs::read(receipt_path).unwrap(), receipt_before);
    let public = root.join("public.json");
    let args = vec![
        "swap-public-export".into(),
        "--input".into(),
        output.display().to_string(),
        "--out".into(),
        public.display().to_string(),
    ];
    assert_eq!(crate::cli::run(&args).unwrap().exit_code, 0);
    let bytes = std::fs::read(&public).unwrap();
    let ad = SignedAdvertisement::from_json(&bytes).unwrap();
    assert_eq!(ad.advertisement.offer_id, [211; 32]);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&bytes)
            .unwrap()
            .as_object()
            .unwrap()
            .len(),
        2
    );
    assert!(!bytes.windows(b"review".len()).any(|part| part == b"review"));
    assert!(
        !bytes
            .windows(b"terms_b64".len())
            .any(|part| part == b"terms_b64")
    );
    let write_request = |name: &str, operation: Offer| {
        let path = root.join(name);
        let request = runtime_ipc::RuntimeRequest {
            schema: runtime_ipc::SCHEMA.into(),
            command: TypedRuntimeCommand::Swap {
                operation: crate::swap_owner::Command::Offer { operation },
            },
        };
        std::fs::write(&path, serde_json::to_vec(&request).unwrap()).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        path
    };
    let preview_request = write_request(
        "preview.json",
        Offer::Preview {
            advertisement_b64: cec_api::encode(&bytes),
        },
    );
    let status_request = write_request(
        "status.json",
        Offer::Status {
            offer_id_hex: Some(hex::encode(ad.advertisement.offer_id)),
        },
    );
    let text_args = |request: &std::path::Path, output: &std::path::Path, format: &str| {
        vec![
            "runtime-command".into(),
            "--socket".into(),
            socket.display().to_string(),
            "--state".into(),
            state.display().to_string(),
            "--request".into(),
            request.display().to_string(),
            "--out".into(),
            output.display().to_string(),
            "--format".into(),
            format.into(),
        ]
    };
    // Invalid presentation requests must fail before the transport can admit
    // another mutation. The actor only accepts the remaining explicit reads.
    let mutation = write_request(
        "mutation.json",
        Offer::Identity {
            command_id: "a3".repeat(16),
        },
    );
    assert!(
        crate::cli::run(&text_args(
            &mutation,
            &root.join("mutation-result.json"),
            "text"
        ))
        .is_err()
    );
    assert!(
        crate::cli::run(&text_args(
            &status_request,
            &root.join("bad-format.json"),
            "html"
        ))
        .is_err()
    );
    std::fs::set_permissions(&preview_request, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(
        crate::cli::run(&text_args(
            &preview_request,
            &root.join("bad-permissions.json"),
            "text"
        ))
        .is_err()
    );
    std::fs::set_permissions(&preview_request, std::fs::Permissions::from_mode(0o600)).unwrap();
    let all_status = write_request("all-status.json", Offer::Status { offer_id_hex: None });
    assert!(
        crate::cli::run(&text_args(
            &all_status,
            &root.join("all-result.json"),
            "text"
        ))
        .is_err()
    );
    for (request, name, expected) in [
        (
            &preview_request,
            "preview-result.json",
            "PUBLIC_ADVERTISEMENT",
        ),
        (&status_request, "status-result.json", "OFFERED"),
    ] {
        let destination = root.join(name);
        let result = crate::cli::run(&text_args(request, &destination, "text")).unwrap();
        assert_eq!(result.exit_code, 0);
        let text = result.value.as_str().expect("text format returns a String");
        assert!(text.contains(expected));
        assert!(text.contains("Availability: UNCONFIRMED"));
        assert!(text.contains("Native settlement/eligibility: UNAVAILABLE"));
        assert!(!text.contains("agreement_b64") && !text.contains("terms_b64"));
        let retained: OperatorResult =
            serde_json::from_slice(&std::fs::read(&destination).unwrap()).unwrap();
        let projection: crate::swap_presentation::Review = serde_json::from_slice(
            &serde_json::to_vec(&retained.response.swap.as_ref().unwrap()["review"]).unwrap(),
        )
        .unwrap();
        assert!(projection.private.is_none() && projection.native.is_none());
        assert_eq!(
            std::fs::metadata(&destination)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
    if let Some(binary) = actual_cli {
        let destination = root.join("binary-status-result.json");
        let output = std::process::Command::new(binary)
            .args(text_args(&status_request, &destination, "text"))
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "actual CLI failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let text = std::str::from_utf8(&output.stdout).unwrap();
        assert!(text.starts_with("PRIVATE SWAP REVIEW"));
        assert!(text.contains("Negotiation: OFFERED"));
        assert!(!text.contains("agreement_b64") && !text.contains("terms_b64"));
        assert_eq!(
            std::fs::metadata(destination).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    actor.join().unwrap();
    drop(server);
    std::fs::remove_dir_all(root).unwrap();
    std::fs::remove_dir_all(store_path).unwrap();
}
