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
    let actor = std::thread::spawn(move || {
        let mut store = from_engine(
            IndexedStore::component_reopen(&actor_path, chain_context.clone(), [51; 32]).unwrap(),
        );
        for phase in 0..3 {
            let message = inbox.normal.recv_timeout(Duration::from_secs(5)).unwrap();
            let TypedRuntimeCommand::Swap {
                operation: crate::swap_owner::Command::Offer { operation },
            } = &message.command
            else {
                panic!("expected offer command")
            };
            assert_eq!(operation.read_only(), phase == 2);
            let value =
                crate::swap_offer::dispatch(&mut store, operation, &native, NOW, phase != 2)
                    .unwrap();
            store.audit_swap_owner().unwrap();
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
    actor.join().unwrap();
    drop(server);
    std::fs::remove_dir_all(root).unwrap();
    std::fs::remove_dir_all(store_path).unwrap();
}
