//! Owner-authenticated Joint transport of complete native archives.
//! Outer authentication does not establish native audit, freshness or authority.
use super::super::{FRAME_CAP, Secret};
use super::*;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};
const DESCRIPTOR_CAP: usize = 4096;
fn io<T>(r: std::io::Result<T>) -> Result<T> {
    r.map_err(|_| Error::Storage)
}

/// Explicit finite S28LocalV1 codec, never selected by fallback.
#[path = "joint_transport_s28_local_v1.rs"]
pub mod s28_local_v1;

fn need(x: bool, e: Error) -> Result<()> {
    if x { Ok(()) } else { Err(e) }
}
fn u32_read(r: &mut impl Read) -> Result<usize> {
    let mut b = [0; 4];
    io(r.read_exact(&mut b))?;
    Ok(u32::from_be_bytes(b) as usize)
}
fn bytes_read(r: &mut impl Read, n: usize, cap: usize) -> Result<Zeroizing<Vec<u8>>> {
    if n > cap {
        return Err(Error::Bounds);
    }
    let mut b = Zeroizing::new(vec![0; n]);
    io(r.read_exact(&mut b))?;
    Ok(b)
}
fn exact(r: &mut impl Read, expected: &[u8]) -> Result<()> {
    let b = bytes_read(r, expected.len(), 64)?;
    need(b.as_slice() == expected, Error::Encoding)
}
fn initial(e: &Enrollment, id: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"CEC-PNDR-S12B-ORDER\x01");
    let mut b = Vec::new();
    e.encode(&mut b);
    h.update(&b);
    h.update(id);
    h.finalize().into()
}
fn advance(prior: [u8; 32], index: u64, frame: &[u8]) -> Result<[u8; 32]> {
    let mut h = Sha256::new();
    h.update(b"CEC-PNDR-S12B-ORDER-STEP\x01");
    h.update(prior);
    h.update(index.to_be_bytes());
    h.update(
        u32::try_from(frame.len())
            .map_err(|_| Error::Bounds)?
            .to_be_bytes(),
    );
    h.update(frame);
    Ok(h.finalize().into())
}
struct Manifest {
    descriptor: Zeroizing<Vec<u8>>,
    id: [u8; 32],
    key: Secret,
    total: u64,
    archive: [u8; 32],
    count: u64,
    ordered: [u8; 32],
}
pub struct ExportMeasurements {
    pub bytes: u64,
    pub pieces: u64,
    pub max_plain_buffer: usize,
    pub max_frame: usize,
}
