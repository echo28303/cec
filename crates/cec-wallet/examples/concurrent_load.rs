//! Separate finite calibration; historical open_loop remains unchanged.
#[allow(dead_code)]
#[path = "end_to_end.rs"]
mod reference;

fn main() -> std::process::ExitCode {
    reference::concurrent_driver_main()
}
