//! Deliberately separate native-engine compatibility executable; never a CEC node.
use cec_abci::{ProbeApplication, ProbeCrash, ProbeStore, verify_snapshot};
use std::{net::SocketAddr, path::PathBuf};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut arguments = std::env::args().skip(1);
    let mut directory = None;
    let mut listen = None;
    let mut replay = false;
    let mut crash = ProbeCrash::default();
    while let Some(argument) = arguments.next() {
        match argument.as_str() {
            "--store" => directory = Some(PathBuf::from(arguments.next().ok_or("missing store")?)),
            "--listen" => {
                listen = Some(
                    arguments
                        .next()
                        .ok_or("missing listen address")?
                        .parse::<SocketAddr>()?,
                )
            }
            "--verify-replay" => replay = true,
            "--crash-after-stage" => {
                crash.after_stage = Some(arguments.next().ok_or("missing height")?.parse()?)
            }
            "--crash-after-commit" => {
                crash.after_commit = Some(arguments.next().ok_or("missing height")?.parse()?)
            }
            _ => return Err("unknown argument".into()),
        }
    }
    let store = ProbeStore::open(&directory.ok_or("--store required")?)?;
    if replay {
        verify_snapshot(store.snapshot())?;
        println!(
            "{}",
            serde_json::json!({"scope":"P0 probe application replay only", "verified_height":store.snapshot().committed_height,
            "app_hash":store.snapshot().committed_hash.map(hex::encode)})
        );
        return Ok(());
    }
    let listen = listen.ok_or("--listen required")?;
    if !listen.ip().is_loopback() {
        return Err("ABCI compatibility probe must bind loopback".into());
    }
    cec_abci::transport::serve_loopback(listen, ProbeApplication::new(store, crash))?;
    Ok(())
}
