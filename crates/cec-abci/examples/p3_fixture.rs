//! Real local fixture construction; all votes come from the durable writer.
use cec_abci::{
    cli::CliResult,
    generation::{FixtureValues, build_replay_spend, generate_single_validator},
};
use cec_ledger::Mode;
use std::path::Path;
fn id(s: &str) -> CliResult<[u8; 32]> {
    Ok(hex::decode(s)?
        .try_into()
        .map_err(|_| "wrong identity size")?)
}
fn main() -> CliResult<()> {
    let a = std::env::args().skip(1).collect::<Vec<_>>();
    let result=match a.first().map(String::as_str){
        Some("generate") if a.len()==5=>generate_single_validator(Path::new(&a[1]),id(&a[2])?,&a[3],match a[4].as_str(){"cec"=>Mode::Cec,"bft-control"=>Mode::BftControl,_=>return Err("unknown mode".into())},FixtureValues{funding_per_wallet:100,first_receive:60,second_receive:20,fee:1})?,
        Some("respend") if a.len()==7=>build_replay_spend(Path::new(&a[1]),Path::new(&a[2]),Path::new(&a[3]),id(&a[4])?,Path::new(&a[5]),a[6].parse()?)?,
        _=>return Err("use generate RUN COMET_PUBLIC_HEX TRANSPORT_PEER_ID MODE or respend RUN HELPER GENESIS GENESIS_SHA BLOCKS HEIGHT".into()),
    };
    println!("{}", result);
    Ok(())
}
