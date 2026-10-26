//! The S09 competing recovery journey requires a current NAM port. Historical
//! pre-NAM schedules are evidence, never inputs to current monetary execution.
fn main() -> std::process::ExitCode {
    eprintln!("NAM_S09_RECOVERY_SCHEDULE_PORT_REQUIRED");
    std::process::ExitCode::FAILURE
}
