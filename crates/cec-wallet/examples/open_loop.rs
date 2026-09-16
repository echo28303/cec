//! Finite arrival-driven experiment using the reference wallet/observer path.
#[allow(dead_code)]
#[path = "end_to_end.rs"]
mod reference;

fn main() -> std::process::ExitCode {
    reference::load_driver_main()
}
