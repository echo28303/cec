//! Fixed historical public DATA endpoint, never a latest-state or verifier service.
use cec_api::{Code, Result};
#[path = "../retained_history.rs"]
mod retained_history;
use std::{net::SocketAddr, path::Path, time::Duration};

enum Server {
    Unix(cec_api::http::UnixServer),
    Tcp(cec_api::http::Server),
}

fn loopback_address(raw: &str) -> Result<SocketAddr> {
    let address: SocketAddr = raw.parse().map_err(|_| Code::Malformed)?;
    if !address.ip().is_loopback() || address.port() == 0 {
        return Err(Code::Malformed);
    }
    Ok(address)
}

async fn run() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 9
        || args[1] != "--manifest"
        || args[3] != "--manifest-sha256"
        || !matches!(args[5].as_str(), "--socket" | "--address")
        || args[7] != "--lifetime-seconds"
    {
        return Err(Code::Malformed);
    }
    let address = if args[5] == "--address" {
        Some(loopback_address(&args[6])?)
    } else {
        None
    };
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
    let server = if let Some(address) = address {
        Server::Tcp(
            cec_api::http::serve(address, 4096, 8, move |request, _| {
                let response = corpus.handle(request);
                async move { response }
            })
            .await?,
        )
    } else {
        Server::Unix(corpus.serve(Path::new(&args[6])).await?)
    };
    println!("CEC_RETAINED_HISTORY_READY historical_only=true archived_height={archived_height}");
    tokio::select! {
        _ = tokio::time::sleep(Duration::from_secs(seconds)) => {},
        _ = terminate.recv() => {},
        _ = interrupt.recv() => {},
    }
    match server {
        Server::Unix(server) => server.shutdown().await,
        Server::Tcp(server) => server.shutdown().await,
    }
    println!("CEC_RETAINED_HISTORY_STOPPED");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tcp_carrier_requires_an_explicit_loopback_port() {
        assert_eq!(
            loopback_address("127.0.0.1:18447").unwrap(),
            "127.0.0.1:18447".parse::<SocketAddr>().unwrap()
        );
        assert!(loopback_address("[::1]:18447").is_ok());
        for refused in [
            "0.0.0.0:18447",
            "192.0.2.1:18447",
            "127.0.0.1:0",
            "localhost:18447",
        ] {
            assert!(matches!(loopback_address(refused), Err(Code::Malformed)));
        }
    }
}
#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() {
    if let Err(code) = run().await {
        eprintln!("CEC_RETAINED_HISTORY_FAIL code={}", code as u16);
        std::process::exit(1);
    }
}
