//! Finite synthetic-only publication/reconstruction utility. No network or service.
#[path = "../src/genesis_publication/synthetic.rs"]
mod synthetic;
use cec_nam as nam;
use cec_nam::genesis_publication;
use std::{error::Error, fs, io::Write, path::Path};
fn main() -> Result<(), Box<dyn Error>> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    if args.len() != 2 || !matches!(args[0].as_str(), "synthetic" | "verify") {
        return Err("usage: genesis_publication <synthetic|verify> <bundle-path>".into());
    }
    let path = Path::new(&args[1]);
    if args[0] == "synthetic" {
        let bytes = synthetic::bundle()?;
        let mut output = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)?;
        output.write_all(&bytes)?;
        output.sync_all()?;
    }
    let bytes = fs::read(path)?;
    let rebuilt = genesis_publication::reconstruct(&bytes, &synthetic::trust())?;
    let totals = rebuilt.genesis.partition().totals();
    println!(
        "synthetic publication PASS receipts={} artifact={} genesis={} partition={} issued={} bonded={} liquid={} locked={} future={}",
        rebuilt.receipts.len(),
        hex(&rebuilt.genesis.artifact_identity()),
        hex(&rebuilt.genesis.context().genesis),
        hex(&rebuilt.genesis.partition().state_digest()),
        totals.issued,
        totals.bonded,
        totals.liquid,
        totals.locked,
        totals.future_unissued
    );
    Ok(())
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
