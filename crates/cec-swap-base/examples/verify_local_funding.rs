//! Local integration helper: public observation input via stdin, safe receipt output.
use cec_swap_base::{
    local_rpc::LocalRpc, verify_funding, BaseRpc, FinalityPolicy, Hash, Identity, Terms,
};
use serde::Deserialize;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    endpoint: std::net::SocketAddr,
    identity: Identity,
    terms: Terms,
    transaction: Hash,
}
fn run() -> Result<(), cec_swap_base::Error> {
    let input: Input =
        serde_json::from_reader(std::io::stdin()).map_err(|_| cec_swap_base::Error::Terms)?;
    let rpc = LocalRpc::new(input.endpoint)?;
    let now = rpc.finalized()?.timestamp;
    let verified = verify_funding(
        &rpc,
        &input.identity,
        &input.terms,
        input.transaction,
        &FinalityPolicy {
            maximum_head_age: 30,
            maximum_ancestry: 8192,
            synthetic_local: true,
        },
        now,
    )?;
    println!(
        "{}",
        serde_json::to_string(&verified).map_err(|_| cec_swap_base::Error::Rpc)?
    );
    Ok(())
}
fn main() {
    if let Err(e) = run() {
        eprintln!("{e}");
        std::process::exit(1)
    }
}
