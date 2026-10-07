//! Standalone structural public-tree fixture; no signing keys, payments, wallet
//! secrets, native network, or VerifiedReplay capabilities are constructed.
//! After B0 freezes conclude, root may wire this module into cec-crypto; this
//! direct module inclusion uses the package's already approved dependencies.
#[path = "../src/tree_pages.rs"]
mod tree_pages;
use cec_crypto::CommitmentTree;
use std::{path::PathBuf, process::ExitCode};
use tree_pages::{PagedCommitmentTree, TreePageDescriptor, MAX_PAGED_APPEND};
fn run() -> Result<(), &'static str> {
    let args = std::env::args_os().skip(1).collect::<Vec<_>>();
    if args.len() != 2 || args[0] != "--new-public-directory" {
        return Err("ARGUMENTS");
    }
    let directory = PathBuf::from(&args[1]);
    let mut tree =
        PagedCommitmentTree::create(&directory, 8, MAX_PAGED_APPEND).map_err(|_| "TREE_CREATE")?;
    let mut scalar = CommitmentTree::default();
    for count in [1usize, 254, 1, 1, 255, 257] {
        let start = scalar.len();
        let commitments = (0..count)
            .map(|i| {
                let mut bytes = [0; 32];
                bytes[..8].copy_from_slice(&(start + i as u64).to_le_bytes());
                bytes
            })
            .collect::<Vec<_>>();
        tree.append(&commitments).map_err(|_| "TREE_APPEND")?;
        scalar.append(&commitments).map_err(|_| "SCALAR_APPEND")?;
        if tree.root().map_err(|_| "TREE_ROOT")? != scalar.root() {
            return Err("ROOT_MISMATCH");
        }
        for position in [0, scalar.len() / 2, scalar.len() - 1] {
            let paged = tree.witness(position).map_err(|_| "PAGED_WITNESS")?;
            let expected = scalar.witness(position).map_err(|_| "MEMORY_WITNESS")?;
            if paged.position() != expected.position() || paged.auth_path() != expected.auth_path()
            {
                return Err("PATH_MISMATCH");
            }
        }
    }
    let descriptor =
        TreePageDescriptor::decode(&tree.descriptor().encode()).map_err(|_| "DESCRIPTOR_CODEC")?;
    let mut reopened = PagedCommitmentTree::open(&directory, &descriptor, 4, MAX_PAGED_APPEND)
        .map_err(|_| "TREE_REOPEN")?;
    reopened.append(&[]).map_err(|_| "EMPTY_SUFFIX")?;
    let path = reopened
        .witness(scalar.len() - 1)
        .map_err(|_| "REOPEN_WITNESS")?;
    if path.auth_path()
        != scalar
            .witness(scalar.len() - 1)
            .map_err(|_| "MEMORY_WITNESS")?
            .auth_path()
    {
        return Err("REOPEN_PATH_MISMATCH");
    }
    let work = tree.work();
    println!(
        "status=PASS corpus=structural_public_commitments leaves={} pages_read={} bytes_read={} pages_written={} bytes_written={} orchard_hash_calls={} object_hash_calls={} cache_pages={}",
        tree.len(),
        work.pages_read,
        work.bytes_read,
        work.pages_written,
        work.bytes_written,
        work.orchard_hash_calls,
        work.object_hash_calls,
        tree.cache_pages()
    );
    Ok(())
}
fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(code) => {
            eprintln!("status=FAIL code={code}");
            ExitCode::FAILURE
        }
    }
}
