//! Local genuine CEC application; no fault switches or cryptographic mocks.
fn main() -> cec_abci::cli::CliResult<()> {
    cec_abci::cli::NodeOptions::parse(std::env::args().skip(1))?.execute()
}
