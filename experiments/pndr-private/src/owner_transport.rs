//! Version dispatch for the owner executable. Each version keeps its strict
//! decoder; new output uses J3 and packedv2. No format is guessed after refusal.
use pndr_private::authority_vault::{
    recovery_contents::{
        financial_journal::{self as journal, joint as j2, joint_v3 as j3},
        packed_transport::{self as p1, v2 as p2},
    },
    *,
};
use std::{
    io::{Read, Write},
    path::Path,
};
pub const STREAM_CAP: u64 = j3::STREAM_CAP;
pub use p1::{OWNER_CAP, ROOT_CAP, admit};

pub enum Capsule {
    Legacy(j2::Capsule),
    New(j3::Capsule),
}
impl Capsule {
    pub fn decode(raw: &[u8]) -> Result<Self> {
        match raw.get(..9) {
            Some(b"PNDRS12R\x02") => Ok(Self::Legacy(j2::Capsule::decode(raw)?)),
            Some(b"PNDRS12R\x03") => Ok(Self::New(j3::Capsule::decode(raw)?)),
            _ => Err(Error::Encoding),
        }
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        match self {
            Self::Legacy(v) => v.encode(),
            Self::New(v) => v.encode(),
        }
    }
}
pub fn seal_archive(
    g: &SealingGrant,
    d: &[u8],
    input: &mut impl Read,
    output: &mut impl Write,
) -> Result<(Capsule, journal::ExportMeasurements)> {
    let (capsule, measures) = j3::seal_archive(g, d, input, output)?;
    Ok((Capsule::New(capsule), measures))
}
pub enum AuthenticatedArchive {
    Legacy(j2::AuthenticatedArchive),
    New(j3::AuthenticatedArchive),
}
impl AuthenticatedArchive {
    pub fn check_descriptor_binding(&self, d: &[u8]) -> Result<()> {
        match self {
            Self::Legacy(v) => v.check_descriptor_binding(d),
            Self::New(v) => v.check_descriptor_binding(d),
        }
    }
    pub fn write_descriptor_owner_private_new(&self, p: &Path) -> Result<()> {
        match self {
            Self::Legacy(v) => v.write_descriptor_owner_private_new(p),
            Self::New(v) => v.write_descriptor_owner_private_new(p),
        }
    }
}
pub fn authenticate_to(
    b: &SoftwareBackend,
    e: &Enrollment,
    c: &Capsule,
    input: &mut impl Read,
    path: &Path,
) -> Result<AuthenticatedArchive> {
    match c {
        Capsule::Legacy(v) => Ok(AuthenticatedArchive::Legacy(j2::authenticate_to(
            b, e, v, input, path,
        )?)),
        Capsule::New(v) => Ok(AuthenticatedArchive::New(j3::authenticate_to(
            b, e, v, input, path,
        )?)),
    }
}
pub enum PackedContent {
    Legacy(p1::PackedContent),
    New(p2::PackedContent),
}
impl PackedContent {
    pub fn pack(stream: &[u8], owner: &[u8]) -> Result<Self> {
        match stream.get(..9) {
            Some(b"PNDRS12J\x01" | b"PNDRS12J\x02") => {
                Ok(Self::Legacy(p1::PackedContent::pack(stream, owner)?))
            }
            Some(b"PNDRS12J\x03") => Ok(Self::New(p2::PackedContent::pack(stream, owner)?)),
            _ => Err(Error::Encoding),
        }
    }
    pub fn objects(&self) -> &[Vec<u8>] {
        match self {
            Self::Legacy(v) => v.objects(),
            Self::New(v) => v.objects(),
        }
    }
    pub fn footprint(&self, root: usize) -> Result<p1::VersionFootprint> {
        match self {
            Self::Legacy(v) => v.footprint(root),
            Self::New(v) => {
                let f = v.footprint(root)?;
                Ok(p1::VersionFootprint {
                    content_bytes: f.content_bytes,
                    root_bytes: f.root_bytes,
                    pieces: f.pieces,
                })
            }
        }
    }
}
pub enum ContentAssociations {
    Legacy(p1::ContentAssociations),
    New(p2::ContentAssociations),
}
impl ContentAssociations {
    pub fn from_association_bytes(
        pins: [[u8; 32]; 2],
        rows: [Vec<Vec<u8>>; 2],
        content: &PackedContent,
    ) -> Result<Self> {
        match content {
            PackedContent::Legacy(v) => Ok(Self::Legacy(
                p1::ContentAssociations::from_association_bytes(pins, rows, v)?,
            )),
            PackedContent::New(v) => Ok(Self::New(
                p2::ContentAssociations::from_association_bytes(pins, rows, v)?,
            )),
        }
    }
    pub fn check_original_grants(&self, version: usize, grants: [[[u8; 32]; 3]; 2]) -> Result<()> {
        match self {
            Self::Legacy(v) => v.check_original_grants(version, grants),
            Self::New(v) => v.check_original_grants(version, grants),
        }
    }
}
pub fn seal_root(
    g: &SealingGrant,
    content: &PackedContent,
    associations: &ContentAssociations,
    native: &Capsule,
    sidecars: [&[u8]; 3],
) -> Result<Vec<u8>> {
    match (content, associations, native) {
        (PackedContent::Legacy(c), ContentAssociations::Legacy(a), Capsule::Legacy(n)) => {
            p1::seal_root(g, c, a, n, sidecars)
        }
        (PackedContent::New(c), ContentAssociations::New(a), Capsule::New(n)) => {
            p2::seal_root(g, c, a, n, sidecars)
        }
        _ => Err(Error::Domain),
    }
}
enum Root {
    Legacy(p1::OpenedRoot),
    New(p2::OpenedRoot),
}
pub struct OpenedRoot {
    root: Root,
    native: Capsule,
}
impl OpenedRoot {
    pub fn native_capsule(&self) -> &Capsule {
        &self.native
    }
    pub fn with_sidecars<T>(&self, f: impl FnOnce([&[u8]; 3]) -> Result<T>) -> Result<T> {
        match &self.root {
            Root::Legacy(v) => v.with_sidecars(f),
            Root::New(v) => v.with_sidecars(f),
        }
    }
    pub fn reconstruct(
        &self,
        pin: &[u8; 32],
        objects: &[Vec<u8>],
        associations: &[Vec<u8>],
        native: &mut impl Write,
        owner: &mut impl Write,
    ) -> Result<()> {
        match &self.root {
            Root::Legacy(v) => v.reconstruct(pin, objects, associations, native, owner),
            Root::New(v) => v.reconstruct(pin, objects, associations, native, owner),
        }
    }
}
pub fn open_root(
    b: &SoftwareBackend,
    e: &Enrollment,
    raw: &[u8],
    pins: [[u8; 32]; 2],
) -> Result<OpenedRoot> {
    match raw.get(..8) {
        Some(b"PNDRP4R\x01") => {
            let root = p1::open_root(b, e, raw, pins)?;
            let native = Capsule::decode(&root.native_capsule().encode()?)?;
            Ok(OpenedRoot {
                root: Root::Legacy(root),
                native,
            })
        }
        Some(b"PNDRP4R\x02") => {
            let root = p2::open_root(b, e, raw, pins)?;
            let native = Capsule::decode(&root.native_capsule().encode()?)?;
            Ok(OpenedRoot {
                root: Root::New(root),
                native,
            })
        }
        _ => Err(Error::Encoding),
    }
}
