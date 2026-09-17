//! Six supported payments; fixed arity with checkpoint-separated economic work.
#[allow(dead_code)]
#[path = "end_to_end.rs"]
mod reference;

fn main() -> std::process::ExitCode {
    reference::note_shapes_main(true)
}
