//! Foreground S23 connector, or explicitly selected offline route-window inspection.
//! No endpoint, bearer credential or owner material is accepted through argv/env.
use pndr_mailbox::private_gateway as gateway;
pub use pndr_mailbox::{
    Error, Metrics, admission, catalog, journal, migration, private_root, protocol, publication,
};
use std::{
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

static STOP: AtomicBool = AtomicBool::new(false);
extern "C" fn stop(_: libc::c_int) {
    STOP.store(true, Ordering::SeqCst);
}
enum Outcome {
    Stopped,
    RouteWindow {
        not_before: u64,
        expires_at: u64,
        observed: u64,
    },
}
fn inspect_windows(configs: &[gateway::Config]) -> gateway::Result<(u64, u64)> {
    if configs.len() != 4 {
        return Err(gateway::Error::Configuration);
    }
    let first = &configs[0];
    let mut window = None;
    for (config, alias) in configs
        .iter()
        .zip(pndr_mailbox::s23_bootstrap::PROVIDER_ALIASES)
    {
        let authenticated = config.route_validity()?;
        if config.alias != alias
            || config.binding != first.binding
            || config.manifest != first.manifest
            || config.expected_manifest_digest != first.expected_manifest_digest
            || window.is_some_and(|expected| expected != authenticated)
        {
            return Err(gateway::Error::Trust);
        }
        window = Some(authenticated);
    }
    window.ok_or(gateway::Error::Trust)
}
fn run() -> gateway::Result<Outcome> {
    let args: Vec<_> = std::env::args_os().collect();
    if args.get(1).is_some_and(|arg| {
        arg == "--inspect-route-window" || arg == "--inspect-effective-route-window"
    }) {
        if args.len() != 6 {
            return Err(gateway::Error::Configuration);
        }
        let configs = args[2..]
            .iter()
            .map(|path| gateway::Config::load(Path::new(path)))
            .collect::<gateway::Result<Vec<_>>>()?;
        let mut window = inspect_windows(&configs)?;
        if args[1] == "--inspect-effective-route-window" {
            let mut effective = None;
            for path in &args[2..] {
                let value = gateway::effective_route_validity(Path::new(path))?;
                if effective.is_some_and(|old| old != value) {
                    return Err(gateway::Error::Trust);
                }
                effective = Some(value);
            }
            window = effective.ok_or(gateway::Error::Trust)?;
        }
        let (not_before, expires_at) = window;
        let observed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| gateway::Error::Deadline)?
            .as_secs();
        return Ok(Outcome::RouteWindow {
            not_before,
            expires_at,
            observed,
        });
    }
    if args.len() != 2 {
        return Err(gateway::Error::Configuration);
    }
    let config = gateway::Config::load(Path::new(&args[1]))?;
    unsafe {
        libc::signal(libc::SIGTERM, stop as usize);
        libc::signal(libc::SIGINT, stop as usize);
    }
    drop(config);
    gateway::serve_loaded(Path::new(&args[1]), &STOP)?;
    Ok(Outcome::Stopped)
}
fn main() {
    match run() {
        Ok(Outcome::Stopped) => println!("PNDR_PRIVATE_GATEWAY STOPPED"),
        Ok(Outcome::RouteWindow {
            not_before,
            expires_at,
            observed,
        }) => println!(
            "{{\"schema\":\"cec-pndr-s23-route-window-inspection-v1\",\"status\":\"PASS\",\"authenticated_count\":4,\"not_before_unix_seconds\":{not_before},\"expires_at_unix_seconds\":{expires_at},\"observed_unix_seconds\":{observed},\"remaining_seconds\":{}}}",
            expires_at.saturating_sub(observed)
        ),
        Err(error) => {
            eprintln!("{error}");
            std::process::exit(1);
        }
    }
}
