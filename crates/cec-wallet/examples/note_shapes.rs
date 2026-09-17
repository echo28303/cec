//! Fixed native note-shape workflows around the unchanged sequential driver.
#[allow(dead_code)]
#[path = "end_to_end.rs"]
mod reference;

fn main() -> std::process::ExitCode {
    reference::note_shapes_main(false)
}
