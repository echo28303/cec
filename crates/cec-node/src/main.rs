fn main() {
    let result = (|| {
        let mut arguments = std::env::args().skip(1);
        if arguments.next().as_deref() != Some("--config") {
            return Err(cec_api::Code::Malformed);
        }
        let path = arguments.next().ok_or(cec_api::Code::Malformed)?;
        let mode = match arguments.next().as_deref() {
            None => "open",
            Some("--create") => "create",
            Some("--preflight") => "preflight",
            _ => return Err(cec_api::Code::Malformed),
        };
        if arguments.next().is_some() {
            return Err(cec_api::Code::Malformed);
        }
        let config = cec_node::runtime::read_config(std::path::Path::new(&path))?;
        if mode == "preflight" {
            return cec_node::runtime::preflight(&config);
        }
        let create = mode == "create";
        rayon::ThreadPoolBuilder::new()
            .num_threads(config.proof_threads)
            .build_global()
            .map_err(|_| cec_api::Code::Unavailable)?;
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .max_blocking_threads(config.verification_workers + 2)
            .enable_all()
            .build()
            .map_err(|_| cec_api::Code::Unavailable)?
            .block_on(cec_node::runtime::run(config, create))
    })();
    if let Err(code) = result {
        eprintln!("{code}");
        std::process::exit(1);
    }
}
