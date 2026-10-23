//! Fixed historical public DATA endpoint, never a latest-state or verifier service.
use cec_api::{Code, Result};
#[path = "../retained_history.rs"]
mod retained_history;
use std::{path::Path, time::Duration};

async fn run() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 9
        || args[1] != "--manifest"
        || args[3] != "--manifest-sha256"
        || args[5] != "--socket"
        || args[7] != "--lifetime-seconds"
    {
        return Err(Code::Malformed);
    }
    let seconds: u64 = args[8].parse().map_err(|_| Code::Malformed)?;
    if !(1..=21600).contains(&seconds) || seconds.to_string() != args[8] {
        return Err(Code::Malformed);
    }
    let hash = cec_api::id(&args[4])?;
    // Install owned shutdown handling before accepting any connection.
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .map_err(|_| Code::Unavailable)?;
    let mut interrupt = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
        .map_err(|_| Code::Unavailable)?;
    let corpus = retained_history::corpus(Path::new(&args[2]), &hash)?;
    let archived_height = corpus.archived_height();
    let server = corpus.serve(Path::new(&args[6])).await?;
    println!("CEC_RETAINED_HISTORY_READY historical_only=true archived_height={archived_height}");
    tokio::select! {
        _ = tokio::time::sleep(Duration::from_secs(seconds)) => {},
        _ = terminate.recv() => {},
        _ = interrupt.recv() => {},
    }
    server.shutdown().await;
    println!("CEC_RETAINED_HISTORY_STOPPED");
    Ok(())
}
#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() {
    if let Err(code) = run().await {
        eprintln!("CEC_RETAINED_HISTORY_FAIL code={}", code as u16);
        std::process::exit(1);
    }
}
