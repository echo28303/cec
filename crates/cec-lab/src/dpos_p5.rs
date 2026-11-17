//! Private fixture assembly. These codecs convey data; live writers independently
//! authenticate every report, installation and release against committed state.
use crate::{Result, id, load_genesis, write_new};
use cec_abci::observer::VerifiedReplay;
use cec_core::{
    certificate::{Certificate, Receipt, ReceiptProfile, Vote},
    handover::{Capacity, Completion, InstallAck, Manifest, Report, Transition},
    wire::{Context, Phase},
};
use serde_json::{Value, json};
use std::path::Path;

fn raw(value: &Value) -> Result<Vec<u8>> {
    let value = value.as_str().ok_or("P5_HEX")?;
    let bytes = hex::decode(value)?;
    if hex::encode(&bytes) != value {
        return Err("P5_HEX".into());
    }
    Ok(bytes)
}
fn rows(value: &Value) -> Result<&Vec<Value>> {
    Ok(value.as_array().ok_or("P5_ROWS")?)
}

fn swaps_s04_members(transition: &Transition, original: &[cec_core::Id]) -> Result<()> {
    if original.len() != 4
        || transition
            .old
            .members
            .iter()
            .map(|(key, _)| key)
            .ne(original.iter())
        || transition
            .target
            .members
            .iter()
            .map(|(key, _)| key)
            .ne(original.iter())
    {
        return Err("S04_HANDOVER_ORIGINAL_MEMBERS".into());
    }
    Ok(())
}

fn assembly_bound(capacity: Capacity) -> usize {
    let slack = if capacity == Capacity::DposS06Local {
        64 * 1024
    } else {
        16 * 1024
    };
    2 * capacity.max_completion_bytes() + slack
}

// Both entry points use the same signed codecs. Context and capacity come from
// their actual validated genesis, never from the assembly request.
fn assemble_handover(context: Context, capacity: Capacity, request: &Value) -> Result<Value> {
    assemble_handover_with_members(context, capacity, request, None)
}

fn assemble_handover_with_members(
    context: Context,
    capacity: Capacity,
    request: &Value,
    original_keys: Option<&[cec_core::Id]>,
) -> Result<Value> {
    Ok(match request["operation"].as_str() {
        Some("manifest") => {
            let mut reports = rows(&request["reports_hex"])?
                .iter()
                .map(|v| {
                    let report = Report::decode_with_capacity(&raw(v)?, capacity)?;
                    if report.transition.context != context {
                        return Err("P5_HANDOVER_CONTEXT".into());
                    }
                    if let Some(keys) = original_keys {
                        swaps_s04_members(&report.transition, keys)?;
                    }
                    Ok(report)
                })
                .collect::<Result<Vec<_>>>()?;
            reports.sort_by_key(|r| r.signer);
            let manifest = Manifest { reports };
            let encoded = manifest.encode_with_capacity(capacity)?;
            // Complete-object decoding verifies signatures, signer slots and
            // the selected projection bound. It grants no live roster authority.
            let manifest = Manifest::decode_with_capacity(&encoded, capacity)?;
            json!({"manifest_hex":hex::encode(&encoded),"root_hex":hex::encode(manifest.root_with_capacity(capacity)?),
                "old_authority":manifest.transition()?.old.tag,"target_authority":manifest.transition()?.target.tag,
                "old_members":manifest.transition()?.old.members.iter().map(|(key,power)|json!({"cec_key_hex":hex::encode(key),"power":power})).collect::<Vec<_>>(),
                "target_members":manifest.transition()?.target.members.iter().map(|(key,power)|json!({"cec_key_hex":hex::encode(key),"power":power})).collect::<Vec<_>>()})
        }
        Some("completion") => {
            let manifest =
                Manifest::decode_with_capacity(&raw(&request["manifest_hex"])?, capacity)?;
            if manifest.transition()?.context != context {
                return Err("P5_HANDOVER_CONTEXT".into());
            }
            if let Some(keys) = original_keys {
                swaps_s04_members(manifest.transition()?, keys)?;
            }
            let mut acks = rows(&request["acks_hex"])?
                .iter()
                .map(|v| Ok(InstallAck::decode(&raw(v)?)?))
                .collect::<Result<Vec<_>>>()?;
            acks.sort_by_key(|a| a.signer);
            let completion = Completion { manifest, acks };
            let encoded = completion.encode_with_capacity(capacity)?;
            // Verify every ACK's signature and exact manifest-root binding.
            let completion = Completion::decode_with_capacity(&encoded, capacity)?;
            json!({"completion_hex":hex::encode(&encoded),"root_hex":hex::encode(completion.root_with_capacity(capacity)?)})
        }
        _ => return Err("P5_ASSEMBLY_OPERATION".into()),
    })
}

#[cfg(feature = "pndr-local-network-candidate")]
mod preloaded {
    use super::*;
    use std::{
        io::{Read, Write},
        os::{
            fd::FromRawFd,
            unix::{fs::FileTypeExt, net::UnixStream},
        },
        time::{Duration, Instant},
    };

    fn remaining(deadline: Instant) -> Result<Duration> {
        deadline
            .checked_duration_since(Instant::now())
            .filter(|left| !left.is_zero())
            .ok_or_else(|| "S06_HANDOVER_ASSEMBLER_DEADLINE".into())
    }

    fn read_exact(stream: &mut UnixStream, mut bytes: &mut [u8], deadline: Instant) -> Result<()> {
        while !bytes.is_empty() {
            stream.set_read_timeout(Some(remaining(deadline)?))?;
            match stream.read(bytes) {
                Ok(0) => return Err("S06_HANDOVER_ASSEMBLER_EOF".into()),
                Ok(n) => bytes = &mut bytes[n..],
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => (),
                Err(error) => return Err(error.into()),
            }
        }
        remaining(deadline)?;
        Ok(())
    }

    fn write_all(stream: &mut UnixStream, mut bytes: &[u8], deadline: Instant) -> Result<()> {
        while !bytes.is_empty() {
            stream.set_write_timeout(Some(remaining(deadline)?))?;
            match stream.write(bytes) {
                Ok(0) => return Err("S06_HANDOVER_ASSEMBLER_WRITE".into()),
                Ok(n) => bytes = &bytes[n..],
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => (),
                Err(error) => return Err(error.into()),
            }
        }
        remaining(deadline)?;
        Ok(())
    }

    fn receive(stream: &mut UnixStream, bound: usize, deadline: Instant) -> Result<Value> {
        let mut length = [0; 4];
        read_exact(stream, &mut length, deadline)?;
        let length = u32::from_le_bytes(length) as usize;
        if length == 0 || length > bound {
            return Err("S06_HANDOVER_ASSEMBLER_FRAME_BOUND".into());
        }
        let mut bytes = vec![0; length];
        read_exact(stream, &mut bytes, deadline)?;
        let value = serde_json::from_slice(&bytes)?;
        remaining(deadline)?;
        Ok(value)
    }

    fn send(stream: &mut UnixStream, value: &Value, bound: usize, deadline: Instant) -> Result<()> {
        let bytes = serde_json::to_vec(value)?;
        if bytes.is_empty() || bytes.len() > bound {
            return Err("S06_HANDOVER_ASSEMBLER_FRAME_BOUND".into());
        }
        write_all(stream, &u32::try_from(bytes.len())?.to_le_bytes(), deadline)?;
        write_all(stream, &bytes, deadline)
    }

    fn request_shape(request: &Value, operation: &str, fields: &[&str]) -> Result<()> {
        let object = request
            .as_object()
            .ok_or("S06_HANDOVER_ASSEMBLER_REQUEST")?;
        if request["operation"].as_str() != Some(operation)
            || object.len() != fields.len()
            || fields.iter().any(|field| !object.contains_key(*field))
        {
            return Err("S06_HANDOVER_ASSEMBLER_ORDER".into());
        }
        Ok(())
    }

    fn serve(stream: &mut UnixStream, context: Context, deadline: Instant) -> Result<()> {
        let capacity = Capacity::DposS06Local;
        let bound = assembly_bound(capacity);
        send(
            stream,
            &json!({"status":"S06_HANDOVER_ASSEMBLER_READY", "frame_bound":bound}),
            4096,
            deadline,
        )?;
        let request = receive(stream, bound, deadline)?;
        request_shape(&request, "manifest", &["operation", "reports_hex"])?;
        let manifest = assemble_handover(context, capacity, &request)?;
        send(stream, &manifest, bound, deadline)?;
        let request = receive(stream, bound, deadline)?;
        request_shape(
            &request,
            "completion",
            &["operation", "manifest_hex", "acks_hex"],
        )?;
        if request["manifest_hex"] != manifest["manifest_hex"] {
            return Err("S06_HANDOVER_ASSEMBLER_MANIFEST".into());
        }
        // The parent half-closes with the second frame. Refuse any third byte,
        // including an incomplete third frame, before emitting the completion.
        loop {
            stream.set_read_timeout(Some(remaining(deadline)?))?;
            match stream.read(&mut [0; 1]) {
                Ok(0) => break,
                Ok(_) => return Err("S06_HANDOVER_ASSEMBLER_EXTRA_REQUEST".into()),
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => (),
                Err(error) => return Err(error.into()),
            }
        }
        remaining(deadline)?;
        let completion = assemble_handover(context, capacity, &request)?;
        send(stream, &completion, bound, deadline)
    }

    pub(super) fn run(run: &Path, fd: i32, timeout_ms: u64) -> Result<Value> {
        if !(1..=7_200_000).contains(&timeout_ms) {
            return Err("S06_HANDOVER_ASSEMBLER_TIMEOUT".into());
        }
        let deadline = Instant::now()
            .checked_add(Duration::from_millis(timeout_ms))
            .ok_or("S06_HANDOVER_ASSEMBLER_TIMEOUT")?;
        let root = run.parent().ok_or("P5_ROOT")?;
        if !cec_core::pndr_dpos_s06_binding::is_fixture_root(root) || run != root.join("native") {
            return Err("S06_HANDOVER_ASSEMBLER_SCOPE".into());
        }
        if fd < 3
            || !std::fs::metadata(format!("/proc/self/fd/{fd}"))?
                .file_type()
                .is_socket()
        {
            return Err("S06_HANDOVER_ASSEMBLER_FD".into());
        }
        // The single-threaded CLI owns this checked inherited socket. Duplicate
        // it with Rust's CLOEXEC clone before genesis may launch its observer.
        let inherited = unsafe { UnixStream::from_raw_fd(fd) };
        let mut stream = inherited.try_clone()?;
        drop(inherited);
        stream.peer_addr()?;
        remaining(deadline)?;
        let genesis = load_genesis(run)?;
        remaining(deadline)?;
        if !genesis.ledger().descriptor().dpos_s06_local() {
            return Err("S06_HANDOVER_ASSEMBLER_PROFILE".into());
        }
        serve(&mut stream, genesis.ledger().context(), deadline)?;
        Ok(json!({"status":"S06_HANDOVER_ASSEMBLER_COMPLETE"}))
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use cec_core::{
            certificate::Roster,
            handover::{SafetyProjection, Transition},
        };
        use libp2p_identity::Keypair;
        use std::{
            net::Shutdown,
            thread::{self, JoinHandle},
        };

        fn context() -> Context {
            Context {
                network: [1; 32],
                config: [2; 32],
                profile: [3; 32],
            }
        }

        // Genuine signed handover DATA only: the live writer still owns roster,
        // dependency, signing-history and committed-state authorization.
        fn requests(context: Context, reference: u8) -> (Value, Value) {
            let keys = (11..15)
                .map(|n| Keypair::ed25519_from_bytes([n; 32]).unwrap())
                .collect::<Vec<_>>();
            let members = keys
                .iter()
                .map(|key| (key.public().try_into_ed25519().unwrap().to_bytes(), 1))
                .collect::<Vec<_>>();
            let old = Roster::from_weighted_keys(&members, 1, [4; 32]).unwrap();
            let target = Roster::from_weighted_keys(&members, 2, [5; 32]).unwrap();
            let transition = Transition::new(context, &old, &target, [reference; 32]).unwrap();
            let reports = keys
                .iter()
                .enumerate()
                .rev()
                .map(|(signer, key)| {
                    let mut report = Report {
                        transition: transition.clone(),
                        signer: signer as u32,
                        cut: 1,
                        projection: SafetyProjection::default(),
                        dependencies: vec![],
                        signature: [0; 64],
                    };
                    report.signature = key
                        .sign(
                            &report
                                .statement_with_capacity(Capacity::DposS06Local)
                                .unwrap(),
                        )
                        .unwrap()
                        .try_into()
                        .unwrap();
                    hex::encode(report.encode_with_capacity(Capacity::DposS06Local).unwrap())
                })
                .collect::<Vec<_>>();
            let first = json!({"operation":"manifest", "reports_hex":reports});
            let manifest = assemble_handover(context, Capacity::DposS06Local, &first).unwrap();
            let root = raw(&manifest["root_hex"]).unwrap().try_into().unwrap();
            let acks = keys
                .iter()
                .enumerate()
                .rev()
                .map(|(signer, key)| {
                    let mut ack = InstallAck {
                        transition: transition.clone(),
                        signer: signer as u32,
                        manifest_root: root,
                        signature: [0; 64],
                    };
                    ack.signature = key
                        .sign(&ack.statement().unwrap())
                        .unwrap()
                        .try_into()
                        .unwrap();
                    hex::encode(ack.encode().unwrap())
                })
                .collect::<Vec<_>>();
            (
                first,
                json!({"operation":"completion", "manifest_hex":manifest["manifest_hex"], "acks_hex":acks}),
            )
        }

        fn start(deadline: Instant) -> (UnixStream, JoinHandle<std::result::Result<(), String>>) {
            let (mut server, client) = UnixStream::pair().unwrap();
            client
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            client
                .set_write_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let task = thread::spawn(move || {
                serve(&mut server, context(), deadline).map_err(|e| e.to_string())
            });
            (client, task)
        }

        fn get(client: &mut UnixStream) -> std::io::Result<Vec<u8>> {
            let mut count = [0; 4];
            client.read_exact(&mut count)?;
            let count = u32::from_le_bytes(count) as usize;
            assert!(count > 0 && count <= assembly_bound(Capacity::DposS06Local));
            let mut bytes = vec![0; count];
            client.read_exact(&mut bytes)?;
            Ok(bytes)
        }

        fn put(client: &mut UnixStream, value: &Value) {
            let bytes = serde_json::to_vec(value).unwrap();
            client
                .write_all(&(bytes.len() as u32).to_le_bytes())
                .unwrap();
            client.write_all(&bytes).unwrap();
        }

        fn ready(client: &mut UnixStream) {
            let bytes = get(client).unwrap();
            assert!(bytes.len() <= 4096);
            let value: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(
                value,
                json!({"status":"S06_HANDOVER_ASSEMBLER_READY", "frame_bound":assembly_bound(Capacity::DposS06Local)})
            );
            assert!(value["frame_bound"].as_u64().unwrap() <= 128 * 1024 * 1024);
        }

        #[test]
        fn s06_preloaded_assembler_signed_pair_matches_shared_codec() {
            let (first, second) = requests(context(), 6);
            let expected_manifest =
                assemble_handover(context(), Capacity::DposS06Local, &first).unwrap();
            let expected_completion =
                assemble_handover(context(), Capacity::DposS06Local, &second).unwrap();
            let (mut client, task) = start(Instant::now() + Duration::from_secs(5));
            ready(&mut client);
            put(&mut client, &first);
            assert_eq!(
                get(&mut client).unwrap(),
                serde_json::to_vec(&expected_manifest).unwrap()
            );
            put(&mut client, &second);
            client.shutdown(Shutdown::Write).unwrap();
            assert_eq!(
                get(&mut client).unwrap(),
                serde_json::to_vec(&expected_completion).unwrap()
            );
            assert_eq!(client.read(&mut [0; 1]).unwrap(), 0);
            task.join().unwrap().unwrap();
        }

        #[test]
        fn s06_preloaded_assembler_refuses_order_context_signature_and_bound() {
            let (first, second) = requests(context(), 6);
            let mut extra_context = first.clone();
            extra_context["context"] = json!({});
            let mut corrupt = first.clone();
            let mut report = raw(&corrupt["reports_hex"][0]).unwrap();
            *report.last_mut().unwrap() ^= 1;
            corrupt["reports_hex"][0] = json!(hex::encode(report));
            let mut foreign = context();
            foreign.network[0] ^= 1;
            for invalid in [
                second,
                extra_context,
                corrupt,
                requests(foreign, 6).0,
                json!({"operation":"receipt"}),
            ] {
                let (mut client, task) = start(Instant::now() + Duration::from_secs(5));
                ready(&mut client);
                put(&mut client, &invalid);
                client.shutdown(Shutdown::Write).unwrap();
                assert!(get(&mut client).is_err());
                assert!(task.join().unwrap().is_err());
            }
            for count in [0, assembly_bound(Capacity::DposS06Local) as u32 + 1] {
                let (mut client, task) = start(Instant::now() + Duration::from_secs(5));
                ready(&mut client);
                client.write_all(&count.to_le_bytes()).unwrap();
                assert!(get(&mut client).is_err());
                assert!(task.join().unwrap().unwrap_err().contains("FRAME_BOUND"));
            }
            let run_path = Path::new("/not-an-s06-fixture/native");
            assert!(
                run(run_path, -1, 0)
                    .unwrap_err()
                    .to_string()
                    .contains("TIMEOUT")
            );
            assert!(
                run(run_path, -1, 7_200_001)
                    .unwrap_err()
                    .to_string()
                    .contains("TIMEOUT")
            );
            assert!(
                run(run_path, -1, 1)
                    .unwrap_err()
                    .to_string()
                    .contains("SCOPE")
            );
        }

        #[test]
        fn s06_preloaded_assembler_binds_completion_and_requires_eof() {
            let (first, second) = requests(context(), 6);
            let mut wrong_root = second.clone();
            let mut ack = InstallAck::decode(&raw(&wrong_root["acks_hex"][0]).unwrap()).unwrap();
            ack.manifest_root[0] ^= 1;
            let key = Keypair::ed25519_from_bytes([11 + ack.signer as u8; 32]).unwrap();
            ack.signature = key
                .sign(&ack.statement().unwrap())
                .unwrap()
                .try_into()
                .unwrap();
            wrong_root["acks_hex"][0] = json!(hex::encode(ack.encode().unwrap()));
            let mut corrupt_ack = second.clone();
            let mut bytes = raw(&corrupt_ack["acks_hex"][0]).unwrap();
            *bytes.last_mut().unwrap() ^= 1;
            corrupt_ack["acks_hex"][0] = json!(hex::encode(bytes));
            for invalid in [
                first.clone(),
                requests(context(), 7).1,
                wrong_root,
                corrupt_ack,
            ] {
                let (mut client, task) = start(Instant::now() + Duration::from_secs(5));
                ready(&mut client);
                put(&mut client, &first);
                get(&mut client).unwrap();
                put(&mut client, &invalid);
                client.shutdown(Shutdown::Write).unwrap();
                assert!(get(&mut client).is_err());
                assert!(task.join().unwrap().is_err());
            }
            let (mut client, task) = start(Instant::now() + Duration::from_secs(5));
            ready(&mut client);
            put(&mut client, &first);
            get(&mut client).unwrap();
            put(&mut client, &second);
            client.write_all(&[1]).unwrap();
            client.shutdown(Shutdown::Write).unwrap();
            assert!(get(&mut client).is_err());
            assert!(task.join().unwrap().unwrap_err().contains("EXTRA_REQUEST"));

            // Half-close is mandatory. A missing EOF cannot renew the same
            // absolute allowance or produce a successful completion.
            let (mut client, task) = start(Instant::now() + Duration::from_millis(200));
            ready(&mut client);
            put(&mut client, &first);
            get(&mut client).unwrap();
            put(&mut client, &second);
            assert!(get(&mut client).is_err());
            assert!(task.join().unwrap().is_err());
            let (mut client, task) = start(Instant::now());
            assert!(get(&mut client).is_err());
            assert!(task.join().unwrap().unwrap_err().contains("DEADLINE"));
        }
    }
}

#[cfg(feature = "pndr-local-network-candidate")]
pub fn assemble_s06_pair(run: &Path, fd: i32, timeout_ms: u64) -> Result<Value> {
    preloaded::run(run, fd, timeout_ms)
}

// Routing only. The admitted genesis and signed codecs below authenticate all
// authority; this selects the one S05 fixture before any private file is read.
fn swaps_s08_assembly_scope(run: &Path, blocks: &Path, input: &Path, output: &Path) -> bool {
    let Some(root) = run.parent() else {
        return false;
    };
    cec_core::pndr_swaps_s08_binding::is_fixture_root(root)
        && run.as_os_str() == root.join("native").as_os_str()
        && [blocks, input, output].into_iter().all(|path| {
            path.starts_with(root)
                && path.to_str().is_some_and(|text| {
                    text.split('/')
                        .skip(1)
                        .all(|part| !matches!(part, "" | "." | ".."))
                })
        })
}
fn swaps_s18_assembly_scope(run: &Path, blocks: &Path, input: &Path, output: &Path) -> bool {
    let Some(root) = run.parent() else {
        return false;
    };
    cec_core::pndr_swaps_s18_binding::is_fixture_root(root)
        && run.as_os_str() == root.join("native").as_os_str()
        && [blocks, input, output].into_iter().all(|path| {
            path.starts_with(root)
                && path.to_str().is_some_and(|text| {
                    text.split('/')
                        .skip(1)
                        .all(|part| !matches!(part, "" | "." | ".."))
                })
        })
}
fn swaps_s09_assembly_scope(run: &Path, blocks: &Path, input: &Path, output: &Path) -> bool {
    let Some(root) = run.parent() else {
        return false;
    };
    cec_core::pndr_swaps_s09_binding::is_fixture_root(root)
        && run.as_os_str() == root.join("native").as_os_str()
        && [blocks, input, output].into_iter().all(|path| {
            path.starts_with(root)
                && path.to_str().is_some_and(|text| {
                    text.split('/')
                        .skip(1)
                        .all(|part| !matches!(part, "" | "." | ".."))
                })
        })
}
fn swaps_s07_assembly_scope(run: &Path, blocks: &Path, input: &Path, output: &Path) -> bool {
    let Some(root) = run.parent() else {
        return false;
    };
    cec_core::pndr_swaps_s07_binding::is_fixture_root(root)
        && run.as_os_str() == root.join("native").as_os_str()
        && [blocks, input, output].into_iter().all(|path| {
            path.starts_with(root)
                && path.to_str().is_some_and(|text| {
                    text.split('/')
                        .skip(1)
                        .all(|part| !matches!(part, "" | "." | ".."))
                })
        })
}
fn swaps_s06_assembly_scope(run: &Path, blocks: &Path, input: &Path, output: &Path) -> bool {
    let Some(root) = run.parent() else {
        return false;
    };
    cec_core::pndr_swaps_s06_binding::is_fixture_root(root)
        && run.as_os_str() == root.join("native").as_os_str()
        && [blocks, input, output].into_iter().all(|path| {
            path.starts_with(root)
                && path.to_str().is_some_and(|text| {
                    text.split('/')
                        .skip(1)
                        .all(|part| !matches!(part, "" | "." | ".."))
                })
        })
}
fn swaps_s05_assembly_scope(run: &Path, blocks: &Path, input: &Path, output: &Path) -> bool {
    let Some(root) = run.parent() else {
        return false;
    };
    cec_core::pndr_swaps_s05_binding::is_fixture_root(root)
        && run.as_os_str() == root.join("native").as_os_str()
        && [blocks, input, output].into_iter().all(|path| {
            path.starts_with(root)
                && path.to_str().is_some_and(|text| {
                    text.split('/')
                        .skip(1)
                        .all(|part| !matches!(part, "" | "." | ".."))
                })
        })
}

pub fn assemble(
    run: &Path,
    blocks: &Path,
    height: u64,
    input: &Path,
    output: &Path,
) -> Result<Value> {
    let root = run.parent().ok_or("P5_ROOT")?;
    let p6 = root
        == Path::new(
            "/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source/.local/CEC-DPoS/S05-P6/run-01",
        );
    let p7 = root == Path::new(cec_core::pndr_p7_binding::RUN_ROOT);
    let p9 = root == Path::new(cec_core::pndr_p9_binding::RUN_ROOT);
    let p10 = root == Path::new(cec_core::pndr_p10_binding::RUN_ROOT);
    let p11 = root == Path::new(cec_core::pndr_p11_binding::RUN_ROOT);
    let s10 = cec_core::pndr_nam_s10_binding::is_fixture_root(root);
    let s12 = cec_core::pndr_nam_s12_binding::is_fixture_root(root);
    let s06 = cec_core::pndr_dpos_s06_binding::is_fixture_root(root);
    let s04 = cec_core::pndr_swaps_s04_binding::is_fixture_root(root);
    let s05 = swaps_s05_assembly_scope(run, blocks, input, output);
    let swaps_s08 = swaps_s08_assembly_scope(run, blocks, input, output);
    let swaps_s18 = swaps_s18_assembly_scope(run, blocks, input, output);
    let swaps_s09 = swaps_s09_assembly_scope(run, blocks, input, output);
    let swaps_s07 = swaps_s07_assembly_scope(run, blocks, input, output);
    let swaps_s06 = swaps_s06_assembly_scope(run, blocks, input, output);
    if (!p6
        && !p7
        && !p9
        && !p10
        && !p11
        && !s10
        && !s12
        && !s06
        && !s04
        && !s05
        && !swaps_s08
        && !swaps_s18
        && !swaps_s09
        && !swaps_s07
        && !swaps_s06
        && root
            != Path::new(
                "/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source/.local/CEC-DPoS/S05-P5/run-01",
            ))
        || !input.starts_with(root)
        || !output.starts_with(root)
        || !blocks.starts_with(root)
        || (s04 && run != root.join("native"))
    {
        return Err("P5_PRIVATE_SCOPE".into());
    }
    // Only the independently admitted native descriptor selects capacity.
    // Neither root matching nor report/context/request bytes can widen it.
    let genesis = load_genesis(run)?;
    let descriptor = genesis.ledger().descriptor();
    let original_keys = descriptor
        .members()
        .iter()
        .map(|member| member.cec_public_key)
        .collect::<Vec<_>>();
    let capacity = if descriptor.dpos_s06_local() || descriptor.swaps_s18_local() {
        Capacity::DposS06Local
    } else {
        Capacity::Legacy
    };
    // Hex JSON expands the admitted complete transport envelopes by two.
    // Keep this one private assembly boundary separate from generic lab input.
    let bound = assembly_bound(capacity);
    let metadata = std::fs::symlink_metadata(input)?;
    if !metadata.is_file() || metadata.file_type().is_symlink() || metadata.len() > bound as u64 {
        return Err("P5_ASSEMBLY_INPUT_BOUND".into());
    }
    let request: Value = serde_json::from_slice(&std::fs::read(input)?)?;
    let operation = request["operation"]
        .as_str()
        .ok_or("P5_ASSEMBLY_OPERATION")?;
    // P6 and P7 relay handover data only. Its payments use normal owner submission.
    if p6
        || p7
        || p9
        || p10
        || p11
        || s10
        || s12
        || s06
        || s04
        || s05
        || swaps_s06
        || swaps_s08
        || swaps_s18
        || swaps_s09
        || swaps_s07
    {
        if !matches!(operation, "manifest" | "completion") || {
            !(if swaps_s08 {
                descriptor.swaps_s08_local()
            } else if swaps_s18 {
                descriptor.swaps_s18_local()
            } else if swaps_s09 {
                descriptor.swaps_s09_local()
            } else if swaps_s07 {
                descriptor.swaps_s07_local()
            } else if swaps_s06 {
                descriptor.swaps_s06_local()
            } else if s05 {
                descriptor.swaps_s05_local()
            } else if s04 {
                descriptor.swaps_s04_local()
            } else if s06 {
                genesis.ledger().descriptor().dpos_s06_local()
            } else if s12 {
                genesis.ledger().descriptor().nam_s12_local()
            } else if s10 {
                genesis.ledger().descriptor().nam_s10_local()
            } else if p11 {
                genesis.ledger().descriptor().dpos_share_recovery()
            } else if p10 {
                genesis.ledger().descriptor().dpos_reserve_recovery()
            } else if p9 {
                genesis.ledger().descriptor().dpos_reserve_capture()
            } else if p7 {
                genesis.ledger().descriptor().dpos_commission_share()
            } else {
                genesis.ledger().descriptor().dpos_owner_transfer()
            })
        } {
            return Err("P6_HANDOVER_ASSEMBLY_ONLY".into());
        }
    }
    let result = match operation {
        "manifest" | "completion" => assemble_handover_with_members(
            genesis.ledger().context(),
            capacity,
            &request,
            if s04 || s05 {
                Some(&original_keys)
            } else {
                None
            },
        )?,
        "certificate" | "receipt" => {
            if !genesis.ledger().descriptor().dpos_native_financial() {
                return Err("P5_PROFILE".into());
            }
            let history = VerifiedReplay::replay(
                &genesis,
                &run.join("bin/cec-engine-observer"),
                &run.join("engine-genesis.json"),
                blocks,
                height,
            )?;
            let ledger = history.ledger();
            if operation == "certificate" {
                let authority_height =
                    request["authority_height"].as_u64().ok_or("P5_AUTHORITY")?;
                let roster = ledger.cec_roster_at(authority_height)?;
                let votes = rows(&request["votes_hex"])?
                    .iter()
                    .map(|v| Ok(Vote::decode(&raw(v)?)?))
                    .collect::<Result<Vec<_>>>()?;
                let phase = match request["phase"].as_str() {
                    Some("reserve") => Phase::Reserve,
                    Some("publish") => Phase::Publish,
                    _ => return Err("P5_PHASE".into()),
                };
                let certificate = Certificate::collect(
                    &ledger.context(),
                    &roster,
                    phase,
                    id(request["tx_id_hex"].as_str().ok_or("P5_TX")?)?,
                    &votes,
                )?;
                json!({"certificate_hex":hex::encode(certificate.encode()?),"signature_count":certificate.signature_count(),"authority":certificate.authority_tag()})
            } else {
                let reserve_raw = raw(&request["reserve_hex"])?;
                let publish_raw = raw(&request["publish_hex"])?;
                let reserve_tag =
                    Certificate::authority_tag_from_bytes(&reserve_raw)?.ok_or("P5_AUTHORITY")?;
                let publish_tag =
                    Certificate::authority_tag_from_bytes(&publish_raw)?.ok_or("P5_AUTHORITY")?;
                let reserve_roster = ledger.cec_roster_at(reserve_tag.effective_height)?;
                let publish_roster = ledger.cec_roster_at(publish_tag.effective_height)?;
                let reserve = Certificate::decode(&reserve_raw, &reserve_roster)?;
                let publish = Certificate::decode(&publish_raw, &publish_roster)?;
                reserve.verify(&ledger.context(), &reserve_roster)?;
                publish.verify(&ledger.context(), &publish_roster)?;
                let receipt = Receipt::encode_selected(
                    &raw(&request["candidate_hex"])?,
                    &reserve,
                    &publish,
                    ReceiptProfile::Nam,
                )?;
                json!({"receipt_hex":hex::encode(receipt)})
            }
        }
        _ => return Err("P5_ASSEMBLY_OPERATION".into()),
    };
    let encoded = serde_json::to_vec(&result)?;
    if encoded.len() > bound {
        return Err("P5_ASSEMBLY_OUTPUT_BOUND".into());
    }
    write_new(output, &encoded)?;
    Ok(
        json!({"status":if s05 { "S05_HANDOVER_DATA_ASSEMBLED" } else if s04 { "S04_HANDOVER_DATA_ASSEMBLED" } else if s06 { "S06_HANDOVER_DATA_ASSEMBLED" } else if s12 { "S12_HANDOVER_DATA_ASSEMBLED" } else if s10 { "S10_HANDOVER_DATA_ASSEMBLED" } else if p9 { "P9_HANDOVER_DATA_ASSEMBLED" } else if p7 { "P7_HANDOVER_DATA_ASSEMBLED" } else if p6 { "P6_HANDOVER_DATA_ASSEMBLED" } else { "P5_DATA_ASSEMBLED" },"operation":operation,"output_bytes":std::fs::metadata(output)?.len()}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn swaps_s08_assembly_selects_only_exact_native_scope_before_io() {
        let root = Path::new(cec_core::pndr_swaps_s08_binding::RUN_ROOT);
        let run = root.join("native");
        let blocks = root.join("history");
        let input = root.join("fee-assemble-input.json");
        let output = root.join("fee-assemble-output.json");
        assert!(swaps_s08_assembly_scope(&run, &blocks, &input, &output));
        for other_run in [
            root.join("other"),
            root.join("native/child"),
            root.parent().unwrap().join("r1/native"),
            root.parent().unwrap().join("r3/native"),
            Path::new(cec_core::pndr_swaps_s04_binding::RUN_ROOT).join("native"),
        ] {
            assert!(!swaps_s08_assembly_scope(
                &other_run, &blocks, &input, &output
            ));
        }
        let other = root.parent().unwrap().join("r3/crossed.json");
        for crossed in [
            &other,
            &root.join("../r3/crossed.json"),
            &root.join("./input.json"),
        ] {
            assert!(!swaps_s08_assembly_scope(&run, crossed, &input, &output));
            assert!(!swaps_s08_assembly_scope(&run, &blocks, crossed, &output));
            assert!(!swaps_s08_assembly_scope(&run, &blocks, &input, crossed));
        }
        assert!(!swaps_s08_assembly_scope(
            &Path::new(&format!("{}/native/", root.display())),
            &blocks,
            &input,
            &output
        ));
    }
    #[test]
    fn swaps_s18_assembly_selects_only_exact_native_scope_before_io() {
        for selected_root in cec_core::pndr_swaps_s18_binding::ROOTS {
            check_swaps_s18_assembly_selects_only_exact_native_scope_before_io(selected_root);
        }
    }

    fn check_swaps_s18_assembly_selects_only_exact_native_scope_before_io(selected_root: &str) {
        let root = Path::new(selected_root);
        let run = root.join("native");
        let blocks = root.join("history");
        let input = root.join("fee-assemble-input.json");
        let output = root.join("fee-assemble-output.json");
        assert!(swaps_s18_assembly_scope(&run, &blocks, &input, &output));
        for other_run in [
            root.join("other"),
            root.join("native/child"),
            root.parent()
                .unwrap()
                .join(if selected_root.ends_with("/r2") {
                    "r3/native"
                } else {
                    "r2/native"
                }),
            Path::new(cec_core::pndr_swaps_s04_binding::RUN_ROOT).join("native"),
        ] {
            assert!(!swaps_s18_assembly_scope(
                &other_run, &blocks, &input, &output
            ));
        }
        let other = root
            .parent()
            .unwrap()
            .join(if selected_root.ends_with("/r2") {
                "r3/crossed.json"
            } else {
                "r2/crossed.json"
            });
        for crossed in [
            &other,
            &root.join("../r3/crossed.json"),
            &root.join("./input.json"),
        ] {
            assert!(!swaps_s18_assembly_scope(&run, crossed, &input, &output));
            assert!(!swaps_s18_assembly_scope(&run, &blocks, crossed, &output));
            assert!(!swaps_s18_assembly_scope(&run, &blocks, &input, crossed));
        }
        assert!(!swaps_s18_assembly_scope(
            &Path::new(&format!("{}/native/", root.display())),
            &blocks,
            &input,
            &output
        ));
    }
    #[test]
    fn swaps_s09_assembly_selects_only_exact_native_scope_before_io() {
        let root = Path::new(cec_core::pndr_swaps_s09_binding::RUN_ROOT);
        let run = root.join("native");
        let blocks = root.join("history");
        let input = root.join("fee-assemble-input.json");
        let output = root.join("fee-assemble-output.json");
        assert!(swaps_s09_assembly_scope(&run, &blocks, &input, &output));
        for other_run in [
            root.join("other"),
            root.join("native/child"),
            root.parent().unwrap().join("r3/native"),
            Path::new(cec_core::pndr_swaps_s04_binding::RUN_ROOT).join("native"),
        ] {
            assert!(!swaps_s09_assembly_scope(
                &other_run, &blocks, &input, &output
            ));
        }
        let other = root.parent().unwrap().join("r3/crossed.json");
        for crossed in [
            &other,
            &root.join("../r3/crossed.json"),
            &root.join("./input.json"),
        ] {
            assert!(!swaps_s09_assembly_scope(&run, crossed, &input, &output));
            assert!(!swaps_s09_assembly_scope(&run, &blocks, crossed, &output));
            assert!(!swaps_s09_assembly_scope(&run, &blocks, &input, crossed));
        }
        assert!(!swaps_s09_assembly_scope(
            &Path::new(&format!("{}/native/", root.display())),
            &blocks,
            &input,
            &output
        ));
    }
    #[test]
    fn swaps_s07_assembly_selects_only_exact_native_scope_before_io() {
        let root = Path::new(cec_core::pndr_swaps_s07_binding::RUN_ROOT);
        let run = root.join("native");
        let blocks = root.join("history");
        let input = root.join("fee-assemble-input.json");
        let output = root.join("fee-assemble-output.json");
        assert!(swaps_s07_assembly_scope(&run, &blocks, &input, &output));
        for other_run in [
            root.join("other"),
            root.join("native/child"),
            root.parent().unwrap().join("r3/native"),
            Path::new(cec_core::pndr_swaps_s04_binding::RUN_ROOT).join("native"),
        ] {
            assert!(!swaps_s07_assembly_scope(
                &other_run, &blocks, &input, &output
            ));
        }
        let other = root.parent().unwrap().join("r3/crossed.json");
        for crossed in [
            &other,
            &root.join("../r3/crossed.json"),
            &root.join("./input.json"),
        ] {
            assert!(!swaps_s07_assembly_scope(&run, crossed, &input, &output));
            assert!(!swaps_s07_assembly_scope(&run, &blocks, crossed, &output));
            assert!(!swaps_s07_assembly_scope(&run, &blocks, &input, crossed));
        }
        assert!(!swaps_s07_assembly_scope(
            &Path::new(&format!("{}/native/", root.display())),
            &blocks,
            &input,
            &output
        ));
    }
    #[test]
    fn swaps_s06_assembly_selects_only_exact_native_scope_before_io() {
        let root = Path::new(cec_core::pndr_swaps_s06_binding::RUN_ROOT);
        let run = root.join("native");
        let blocks = root.join("history");
        let input = root.join("fee-assemble-input.json");
        let output = root.join("fee-assemble-output.json");
        assert!(swaps_s06_assembly_scope(&run, &blocks, &input, &output));
        for other_run in [
            root.join("other"),
            root.join("native/child"),
            root.parent().unwrap().join("r1/native"),
            Path::new(cec_core::pndr_swaps_s04_binding::RUN_ROOT).join("native"),
        ] {
            assert!(!swaps_s06_assembly_scope(
                &other_run, &blocks, &input, &output
            ));
        }
        let other = root.parent().unwrap().join("r1/crossed.json");
        for crossed in [
            &other,
            &root.join("../r1/crossed.json"),
            &root.join("./input.json"),
        ] {
            assert!(!swaps_s06_assembly_scope(&run, crossed, &input, &output));
            assert!(!swaps_s06_assembly_scope(&run, &blocks, crossed, &output));
            assert!(!swaps_s06_assembly_scope(&run, &blocks, &input, crossed));
        }
        assert!(!swaps_s06_assembly_scope(
            &Path::new(&format!("{}/native/", root.display())),
            &blocks,
            &input,
            &output
        ));
    }
    #[test]
    fn swaps_s05_assembly_selects_only_exact_native_scope_before_io() {
        let root = Path::new(cec_core::pndr_swaps_s05_binding::RUN_ROOT);
        let run = root.join("native");
        let blocks = root.join("history");
        let input = root.join("fee-assemble-input.json");
        let output = root.join("fee-assemble-output.json");
        assert!(swaps_s05_assembly_scope(&run, &blocks, &input, &output));
        for other_run in [
            root.join("other"),
            root.join("native/child"),
            root.parent().unwrap().join("r2/native"),
            Path::new(cec_core::pndr_swaps_s04_binding::RUN_ROOT).join("native"),
        ] {
            assert!(!swaps_s05_assembly_scope(
                &other_run, &blocks, &input, &output
            ));
        }
        let other = root.parent().unwrap().join("r2/crossed.json");
        for crossed in [
            &other,
            &root.join("../r2/crossed.json"),
            &root.join("./input.json"),
        ] {
            assert!(!swaps_s05_assembly_scope(&run, crossed, &input, &output));
            assert!(!swaps_s05_assembly_scope(&run, &blocks, crossed, &output));
            assert!(!swaps_s05_assembly_scope(&run, &blocks, &input, crossed));
        }
        assert!(!swaps_s05_assembly_scope(
            &Path::new(&format!("{}/native/", root.display())),
            &blocks,
            &input,
            &output
        ));
    }

    #[test]
    fn swaps_s04_handover_keeps_original_slots_without_freezing_reward_powers() {
        let keys = (1..=4).map(|n| [n; 32]).collect::<Vec<_>>();
        // Only the member-key boundary is tested here. Assembly independently
        // decodes complete signed reports, and live writers validate authority.
        let mut transition = Transition {
            context: cec_core::wire::Context {
                network: [1; 32],
                config: [2; 32],
                profile: [3; 32],
            },
            old: cec_core::handover::Snapshot {
                tag: cec_core::certificate::AuthorityTag {
                    effective_height: 1,
                    identity: [4; 32],
                },
                members: keys.iter().map(|key| (*key, 10)).collect(),
            },
            target: cec_core::handover::Snapshot {
                tag: cec_core::certificate::AuthorityTag {
                    effective_height: 241,
                    identity: [5; 32],
                },
                members: keys
                    .iter()
                    .enumerate()
                    .map(|(i, key)| (*key, 11 + i as u64))
                    .collect(),
            },
            reference: [6; 32],
        };
        assert!(swaps_s04_members(&transition, &keys).is_ok());
        assert!(swaps_s04_members(&transition, &keys[..3]).is_err());
        transition.target.members.swap(0, 1);
        assert!(swaps_s04_members(&transition, &keys).is_err());
        transition.target.members.swap(0, 1);
        transition.old.members[0].0 = [7; 32];
        assert!(swaps_s04_members(&transition, &keys).is_err());
        transition.old.members[0].0 = keys[0];
        transition.target.members[3].0 = [8; 32];
        assert!(swaps_s04_members(&transition, &keys).is_err());
    }
}
