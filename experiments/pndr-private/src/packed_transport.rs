//! Inactive S12h bounded P4 transport. Only already sealed ciphertext is packed.
//! Association signatures/expiry and protected-set admission are checked by Y;
//! this layer binds their exact bytes into owner-authenticated recovery data.
#[path = "packed_transport_v2.rs"]
pub mod v2;

use super::*;
use std::io::Write;

pub const OBJECT_CAP: usize = 65536;
pub const FRAME_CAP: usize = 5307;
pub const PIECES_CAP: usize = 264;
pub const CONTENT_OBJECTS: usize = 23;
pub const OWNER_CAP: usize = 67058;
pub const ROOT_CAP: usize = 50616;
pub const INDEX_PAGE_CAP: usize = 7168;
pub const SIDECAR_CAP: usize = 8192;
const PACK_HEADER: usize = 128;
const INDEX_HEADER: usize = 512;
const RECORD: usize = 100;
const ASSOCIATION: usize = 140;
const FRAG: usize = 1668;
const PACK: &[u8] = b"PNDRP4P\x01";
const INDEX: &[u8] = b"PNDRP4I\x01";
const ROOT: &[u8] = b"PNDRP4R\x01";
const COMPONENT: &[u8] = b"PNDRS12C\x02";

fn need(value: bool, error: Error) -> Result<()> {
    if value { Ok(()) } else { Err(error) }
}
fn u32_at(r: &mut Reader<'_>) -> Result<usize> {
    Ok(u32::from_be_bytes(r.array()?) as usize)
}
fn put32(out: &mut Vec<u8>, n: usize) -> Result<()> {
    out.extend(u32::try_from(n).map_err(|_| Error::Bounds)?.to_be_bytes());
    Ok(())
}
fn zeros(r: &mut Reader<'_>, n: usize) -> Result<()> {
    need(r.take(n)?.iter().all(|b| *b == 0), Error::Encoding)
}
#[derive(Clone, PartialEq, Eq)]
struct Metadata {
    stream: [u8; 9],
    stream_len: u64,
    stream_hash: [u8; 32],
    owner_len: usize,
    owner_hash: [u8; 32],
    pieces: usize,
}
#[derive(Clone, PartialEq, Eq)]
struct Record {
    ordinal: usize,
    first: usize,
    count: usize,
    offset: usize,
    length: usize,
    hash: [u8; 32],
}
impl Record {
    fn encode(&self, out: &mut Vec<u8>) -> Result<()> {
        out.push(if self.ordinal == 22 { 2 } else { 1 });
        out.extend(
            u16::try_from(self.ordinal)
                .map_err(|_| Error::Bounds)?
                .to_be_bytes(),
        );
        put32(out, self.first)?;
        out.extend(
            u16::try_from(self.count)
                .map_err(|_| Error::Bounds)?
                .to_be_bytes(),
        );
        put32(out, self.offset)?;
        put32(out, self.length)?;
        out.extend(self.hash);
        out.extend([0; 51]);
        Ok(())
    }
    fn decode(r: &mut Reader<'_>, ordinal: usize) -> Result<Self> {
        need(
            r.byte()? == if ordinal == 22 { 2 } else { 1 },
            Error::Encoding,
        )?;
        need(
            u16::from_be_bytes(r.array()?) as usize == ordinal,
            Error::Encoding,
        )?;
        let first = u32_at(r)?;
        let count = u16::from_be_bytes(r.array()?) as usize;
        let offset = u32_at(r)?;
        let length = u32_at(r)?;
        let hash = r.array()?;
        zeros(r, 51)?;
        need(
            count <= 12
                && first <= PIECES_CAP
                && offset <= OWNER_CAP
                && length <= OWNER_CAP
                && offset.checked_add(length).is_some_and(|v| v <= OWNER_CAP),
            Error::Bounds,
        )?;
        Ok(Self {
            ordinal,
            first,
            count,
            offset,
            length,
            hash,
        })
    }
}

/// Exact request payloads are immutable after creation, so retries reuse bytes.
pub struct PackedContent {
    objects: Vec<Vec<u8>>,
    records: Vec<Record>,
    meta: Metadata,
}
impl PackedContent {
    pub fn objects(&self) -> &[Vec<u8>] {
        &self.objects
    }
    pub fn pieces(&self) -> usize {
        self.meta.pieces
    }
    pub fn footprint(&self, root_bytes: usize) -> Result<VersionFootprint> {
        need(root_bytes <= ROOT_CAP, Error::Bounds)?;
        Ok(VersionFootprint {
            content_bytes: self.objects.iter().map(|x| x.len() as u64).collect(),
            root_bytes: root_bytes as u64,
            pieces: self.meta.pieces as u64,
        })
    }
    /// P2 v1 and distinct joint v2 streams retain their original framing verbatim.
    /// Joint root creation below accepts only v2; this utility changes no P2 codec.
    pub fn pack(stream: &[u8], owner_ciphertext: &[u8]) -> Result<Self> {
        need(
            !owner_ciphertext.is_empty() && owner_ciphertext.len() <= OWNER_CAP,
            Error::Bounds,
        )?;
        // Enforce the existing complete encrypted P1 container grammar; semantic
        // owner authentication is still performed by its unchanged recovery path.
        PortableArchive::decode(owner_ciphertext)?;
        let mut r = Reader::new(stream);
        let tag = r.array::<9>()?;
        need(
            tag == *b"PNDRS12J\x01" || tag == *b"PNDRS12J\x02",
            Error::Encoding,
        )?;
        let mut frames = Vec::new();
        loop {
            let n = u32_at(&mut r)?;
            if n == 0 {
                break;
            }
            need(frames.len() < PIECES_CAP && n <= FRAME_CAP, Error::Bounds)?;
            let frame = r.take(n)?;
            parse_frame(frame)?;
            frames.push(frame);
        }
        r.end()?;
        need(!frames.is_empty(), Error::Completeness)?;
        let meta = Metadata {
            stream: tag,
            stream_len: stream.len() as u64,
            stream_hash: digest(stream),
            owner_len: owner_ciphertext.len(),
            owner_hash: digest(owner_ciphertext),
            pieces: frames.len(),
        };
        let mut objects = Vec::with_capacity(CONTENT_OBJECTS);
        let mut records = Vec::with_capacity(CONTENT_OBJECTS);
        let mut first = 0usize;
        let mut offset = 0usize;
        for ordinal in 0..CONTENT_OBJECTS {
            let count = if ordinal == 22 {
                0
            } else {
                12.min(frames.len() - first)
            };
            let length = if ordinal == 22 {
                meta.owner_len - offset
            } else {
                FRAG.min(meta.owner_len - offset)
            };
            let mut b = PACK.to_vec();
            b.extend((ordinal as u16).to_be_bytes());
            put32(&mut b, first)?;
            b.extend((count as u16).to_be_bytes());
            put32(&mut b, meta.owner_len)?;
            b.extend(meta.stream_len.to_be_bytes());
            b.extend(meta.owner_hash);
            b.extend(meta.stream_hash);
            b.extend(meta.stream);
            b.extend(0u32.to_be_bytes());
            b.resize(PACK_HEADER, 0);
            for frame in &frames[first..first + count] {
                put32(&mut b, frame.len())?;
                b.extend(*frame);
            }
            put32(&mut b, offset)?;
            put32(&mut b, length)?;
            b.extend(&owner_ciphertext[offset..offset + length]);
            need(b.len() <= OBJECT_CAP, Error::Bounds)?;
            records.push(Record {
                ordinal,
                first,
                count,
                offset,
                length,
                hash: digest(&b),
            });
            objects.push(b);
            first += count;
            offset += length;
        }
        need(
            first == frames.len() && offset == meta.owner_len,
            Error::Completeness,
        )?;
        Ok(Self {
            objects,
            records,
            meta,
        })
    }
}

/// Opaque, structurally checked real Y association bytes, not a signed receipt.
/// The caller must first verify each receipt under its independently enrolled pin.
pub struct ContentAssociations {
    pins: [[u8; 32]; 2],
    rows: [Vec<Vec<u8>>; 2],
}
impl ContentAssociations {
    /// Bind grants to the original enrolled repair scope before sealing an index.
    pub fn check_original_grants(
        &self,
        version: usize,
        original: [[[u8; 32]; 3]; 2],
    ) -> Result<()> {
        for (provider, grants) in original.iter().enumerate() {
            need(
                grants.iter().all(|g| *g != [0; 32])
                    && grants[0] != grants[1]
                    && grants[0] != grants[2]
                    && grants[1] != grants[2],
                Error::Context,
            )?;
            for (ordinal, raw) in self.rows[provider].iter().enumerate() {
                let grant = grant_slot(version, ordinal)?;
                need(raw[68..100] == grants[grant], Error::Context)?;
            }
        }
        Ok(())
    }
    pub fn from_association_bytes(
        pins: [[u8; 32]; 2],
        rows: [Vec<Vec<u8>>; 2],
        content: &PackedContent,
    ) -> Result<Self> {
        need(
            pins[0] != pins[1] && pins.iter().all(|x| *x != [0; 32]),
            Error::Context,
        )?;
        for provider in &rows {
            need(provider.len() == CONTENT_OBJECTS, Error::Completeness)?;
            let mut objects = std::collections::BTreeSet::new();
            let mut requests = std::collections::BTreeSet::new();
            for (association, object) in provider.iter().zip(&content.objects) {
                check_association(association, object)?;
                let mut r = Reader::new(association);
                need(objects.insert(r.array::<32>()?), Error::Completeness)?;
                r.take(4 + 32 + 32 + 8)?;
                need(requests.insert(r.array::<32>()?), Error::Completeness)?;
            }
        }
        Ok(Self { pins, rows })
    }
}
fn check_association(raw: &[u8], object: &[u8]) -> Result<()> {
    need(raw.len() == ASSOCIATION, Error::Encoding)?;
    let mut r = Reader::new(raw);
    need(r.array::<32>()? != [0; 32], Error::Encoding)?;
    need(
        u32_at(&mut r)? == object.len() && r.array::<32>()? == digest(object),
        Error::Completeness,
    )?;
    need(
        r.array::<32>()? != [0; 32] && r.u64()? > 0 && r.array::<32>()? != [0; 32],
        Error::Encoding,
    )?;
    r.end()
}
fn component_info(e: &Enrollment, role: u8) -> Vec<u8> {
    let mut b = b"CEC-PNDR-S12H-P4-COMPONENT\x01".to_vec();
    e.encode(&mut b);
    b.extend([4, 2, role]);
    b
}
fn seal_component(g: &SealingGrant, role: u8, plain: &[u8]) -> Result<Vec<u8>> {
    let cap = if role < 2 {
        INDEX_PAGE_CAP
    } else {
        SIDECAR_CAP
    };
    need(g.route == Route::Recovery && role < 5, Error::Permission)?;
    need(!plain.is_empty() && plain.len() <= cap, Error::Bounds)?;
    let info = component_info(&g.enrollment, role);
    let frame = encrypt(&g.public, plain, &info)?;
    let mac = tag(&g.mac, &info, &frame)?;
    let mut out = COMPONENT.to_vec();
    out.extend([4, role]);
    blob(&mut out, &frame);
    out.extend(mac);
    Ok(out)
}
fn open_component(
    b: &SoftwareBackend,
    e: &Enrollment,
    role: u8,
    raw: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    need(
        b.enrollment == *e && b.route == Route::Recovery,
        Error::Permission,
    )?;
    let cap = if role < 2 {
        INDEX_PAGE_CAP
    } else {
        SIDECAR_CAP
    };
    need(raw.len() <= cap + 1205, Error::Bounds)?;
    let mut r = Reader::new(raw);
    r.tag(COMPONENT)?;
    need(r.byte()? == 4 && r.byte()? == role, Error::Domain)?;
    let frame = r.blob(super::super::FRAME_CAP)?;
    let mac = r.array::<32>()?;
    r.end()?;
    let info = component_info(e, role);
    verify_tag(&b.mac, &info, frame, &mac)?;
    let plain = decrypt(&b.seed, frame, &info)?;
    need(!plain.is_empty() && plain.len() <= cap, Error::Bounds)?;
    Ok(plain)
}

/// Six ciphertext components. No root association or later protection receipt is
/// included; content must be uploaded before the two owner indices are sealed.
pub fn seal_root(
    g: &SealingGrant,
    content: &PackedContent,
    associations: &ContentAssociations,
    native: &financial_journal::joint::Capsule,
    sidecars: [&[u8]; 3],
) -> Result<Vec<u8>> {
    need(content.meta.stream == *b"PNDRS12J\x02", Error::Domain)?;
    let native = native.encode()?;
    let sealed_sidecars: Vec<Vec<u8>> = sidecars
        .iter()
        .enumerate()
        .map(|(i, b)| seal_component(g, i as u8 + 2, b))
        .collect::<Result<_>>()?;
    let mut index = Zeroizing::new(INDEX.to_vec());
    g.enrollment.encode(&mut index);
    index.extend(content.meta.stream);
    index.extend(content.meta.stream_len.to_be_bytes());
    index.extend(content.meta.stream_hash);
    put32(&mut index, content.meta.owner_len)?;
    index.extend(content.meta.owner_hash);
    put32(&mut index, content.meta.pieces)?;
    index.extend((CONTENT_OBJECTS as u16).to_be_bytes());
    for pin in associations.pins {
        index.extend(pin);
    }
    index.extend(digest(&native));
    for sidecar in &sealed_sidecars {
        index.extend(digest(sidecar));
    }
    need(index.len() <= INDEX_HEADER, Error::Bounds)?;
    index.resize(INDEX_HEADER, 0);
    for i in 0..CONTENT_OBJECTS {
        content.records[i].encode(&mut index)?;
        index.extend(&associations.rows[0][i]);
        index.extend(&associations.rows[1][i]);
    }
    need(
        index.len() == INDEX_HEADER + CONTENT_OBJECTS * (RECORD + 2 * ASSOCIATION),
        Error::Encoding,
    )?;
    let split = index.len().div_ceil(2);
    need(split <= INDEX_PAGE_CAP, Error::Bounds)?;
    let page0 = seal_component(g, 0, &index[..split])?;
    let page1 = seal_component(g, 1, &index[split..])?;
    let mut root = ROOT.to_vec();
    root.push(6);
    root.resize(32, 0);
    for component in [
        &native,
        &page0,
        &page1,
        &sealed_sidecars[0],
        &sealed_sidecars[1],
        &sealed_sidecars[2],
    ] {
        blob(&mut root, component);
    }
    need(root.len() <= ROOT_CAP, Error::Bounds)?;
    Ok(root)
}

/// Owner-authenticated closure information. It confers no native write authority.
pub struct OpenedRoot {
    native: financial_journal::joint::Capsule,
    meta: Metadata,
    records: Vec<Record>,
    associations: ContentAssociations,
    sidecars: [Zeroizing<Vec<u8>>; 3],
}
impl OpenedRoot {
    pub fn native_capsule(&self) -> &financial_journal::joint::Capsule {
        &self.native
    }
    /// Only an owner backend can open this object. These decrypted sidecars
    /// remain private DATA; exposing them constructs no native write authority.
    pub fn with_sidecars<T>(&self, f: impl FnOnce([&[u8]; 3]) -> Result<T>) -> Result<T> {
        f([&self.sidecars[0], &self.sidecars[1], &self.sidecars[2]])
    }
    /// Fetched association bytes must come from independently checked Y responses.
    /// Validation completes before writing either output, so refusals expose no
    /// partially reconstructed owner or native archive to the caller.
    pub fn reconstruct(
        &self,
        provider_pin: &[u8; 32],
        objects: &[Vec<u8>],
        associations: &[Vec<u8>],
        native_out: &mut impl Write,
        owner_out: &mut impl Write,
    ) -> Result<()> {
        let p = self
            .associations
            .pins
            .iter()
            .position(|pin| pin == provider_pin)
            .ok_or(Error::Context)?;
        need(
            objects.len() == CONTENT_OBJECTS && associations.len() == CONTENT_OBJECTS,
            Error::Completeness,
        )?;
        need(
            associations == self.associations.rows[p],
            Error::Completeness,
        )?;
        let (stream, owner, records, meta) = unpack(objects)?;
        need(
            records == self.records && meta == self.meta,
            Error::Completeness,
        )?;
        for (a, o) in associations.iter().zip(objects) {
            check_association(a, o)?;
        }
        native_out.write_all(&stream).map_err(|_| Error::Storage)?;
        owner_out.write_all(&owner).map_err(|_| Error::Storage)
    }
}
pub fn open_root(
    b: &SoftwareBackend,
    e: &Enrollment,
    raw: &[u8],
    expected_pins: [[u8; 32]; 2],
) -> Result<OpenedRoot> {
    need(raw.len() <= ROOT_CAP, Error::Bounds)?;
    need(expected_pins[0] != expected_pins[1], Error::Context)?;
    let mut r = Reader::new(raw);
    r.tag(ROOT)?;
    need(r.byte()? == 6, Error::Completeness)?;
    zeros(&mut r, 23)?;
    let native_raw = r.blob(5623)?;
    let native = financial_journal::joint::Capsule::decode(native_raw)?;
    let page0 = open_component(b, e, 0, r.blob(8373)?)?;
    let page1 = open_component(b, e, 1, r.blob(8373)?)?;
    let mut sidecar_raw = Vec::new();
    let mut sidecar_plain = Vec::new();
    for role in 2..5 {
        let raw = r.blob(9397)?;
        sidecar_raw.push(raw);
        sidecar_plain.push(open_component(b, e, role, raw)?);
    }
    r.end()?;
    let mut index = page0;
    index.extend_from_slice(&page1);
    need(
        index.len() == INDEX_HEADER + CONTENT_OBJECTS * (RECORD + 2 * ASSOCIATION),
        Error::Completeness,
    )?;
    let mut r = Reader::new(&index);
    r.tag(INDEX)?;
    need(Enrollment::decode(&mut r)? == *e, Error::Context)?;
    let stream = r.array()?;
    need(stream == *b"PNDRS12J\x02", Error::Domain)?;
    let stream_len = r.u64()?;
    let stream_hash = r.array()?;
    let owner_len = u32_at(&mut r)?;
    let owner_hash = r.array()?;
    let pieces = u32_at(&mut r)?;
    need(
        u16::from_be_bytes(r.array()?) as usize == CONTENT_OBJECTS,
        Error::Completeness,
    )?;
    let pins = [r.array()?, r.array()?];
    need(pins == expected_pins, Error::Context)?;
    need(r.array::<32>()? == digest(native_raw), Error::Completeness)?;
    for raw in &sidecar_raw {
        need(r.array::<32>()? == digest(raw), Error::Completeness)?;
    }
    let used = 8 + 160 + 9 + 8 + 32 + 4 + 32 + 4 + 2 + 64 + 32 + 96;
    zeros(&mut r, INDEX_HEADER - used)?;
    need(
        owner_len > 0
            && owner_len <= OWNER_CAP
            && pieces > 0
            && pieces <= PIECES_CAP
            && stream_len <= (PIECES_CAP * (FRAME_CAP + 4) + 13) as u64,
        Error::Bounds,
    )?;
    let mut records = Vec::new();
    let mut rows = [Vec::new(), Vec::new()];
    for i in 0..CONTENT_OBJECTS {
        records.push(Record::decode(&mut r, i)?);
        rows[0].push(r.take(ASSOCIATION)?.to_vec());
        rows[1].push(r.take(ASSOCIATION)?.to_vec());
    }
    r.end()?;
    Ok(OpenedRoot {
        native,
        meta: Metadata {
            stream,
            stream_len,
            stream_hash,
            owner_len,
            owner_hash,
            pieces,
        },
        records,
        associations: ContentAssociations { pins, rows },
        sidecars: sidecar_plain.try_into().map_err(|_| Error::Completeness)?,
    })
}

fn unpack(objects: &[Vec<u8>]) -> Result<(Vec<u8>, Vec<u8>, Vec<Record>, Metadata)> {
    need(objects.len() == CONTENT_OBJECTS, Error::Completeness)?;
    let mut stream = Vec::new();
    let mut owner = Vec::new();
    let mut records = Vec::new();
    let mut common: Option<Metadata> = None;
    let mut first = 0usize;
    let mut offset = 0usize;
    for (ordinal, object) in objects.iter().enumerate() {
        need(object.len() <= OBJECT_CAP, Error::Bounds)?;
        let mut r = Reader::new(object);
        r.tag(PACK)?;
        need(
            u16::from_be_bytes(r.array()?) as usize == ordinal && u32_at(&mut r)? == first,
            Error::Completeness,
        )?;
        let count = u16::from_be_bytes(r.array()?) as usize;
        let owner_len = u32_at(&mut r)?;
        let stream_len = r.u64()?;
        let owner_hash = r.array()?;
        let stream_hash = r.array()?;
        let tag = r.array::<9>()?;
        need(
            tag == *b"PNDRS12J\x01" || tag == *b"PNDRS12J\x02",
            Error::Encoding,
        )?;
        need(u32_at(&mut r)? == 0, Error::Encoding)?;
        zeros(&mut r, 23)?;
        need(
            owner_len > 0
                && owner_len <= OWNER_CAP
                && count <= 12
                && first.checked_add(count).is_some_and(|x| x <= PIECES_CAP),
            Error::Bounds,
        )?;
        let meta = Metadata {
            stream: tag,
            stream_len,
            stream_hash,
            owner_len,
            owner_hash,
            pieces: 0,
        };
        if let Some(prior) = &common {
            need(prior == &meta, Error::Completeness)?;
        } else {
            stream.extend(tag);
            common = Some(meta);
        }
        need(ordinal != 22 || count == 0, Error::Encoding)?;
        for _ in 0..count {
            let n = u32_at(&mut r)?;
            need(n <= FRAME_CAP, Error::Bounds)?;
            let frame = r.take(n)?;
            parse_frame(frame)?;
            put32(&mut stream, n)?;
            stream.extend(frame);
        }
        need(u32_at(&mut r)? == offset, Error::Completeness)?;
        let length = u32_at(&mut r)?;
        need(
            offset.checked_add(length).is_some_and(|x| x <= owner_len)
                && (ordinal == 22 || length == FRAG.min(owner_len - offset)),
            Error::Bounds,
        )?;
        owner.extend(r.take(length)?);
        r.end()?;
        records.push(Record {
            ordinal,
            first,
            count,
            offset,
            length,
            hash: digest(object),
        });
        first += count;
        offset += length;
    }
    stream.extend(0u32.to_be_bytes());
    let mut meta = common.ok_or(Error::Completeness)?;
    meta.pieces = first;
    need(
        first > 0
            && offset == meta.owner_len
            && stream.len() as u64 == meta.stream_len
            && digest(&stream) == meta.stream_hash
            && digest(&owner) == meta.owner_hash,
        Error::Completeness,
    )?;
    // Canonical packing prevents moving frames/fragments between otherwise valid objects.
    let canonical = PackedContent::pack(&stream, &owner)?;
    need(canonical.objects == objects, Error::Completeness)?;
    Ok((stream, owner, records, meta))
}

pub struct VersionFootprint {
    pub content_bytes: Vec<u64>,
    pub root_bytes: u64,
    pub pieces: u64,
}
pub struct Admission {
    pub protected_bytes: u64,
    pub protected_members: u64,
    pub grant_bytes: [u64; 3],
}
/// Ordinal23 denotes the later root; content ordinals0..22 already exist first.
pub fn grant_slot(version: usize, ordinal: usize) -> Result<usize> {
    need(version < 2 && ordinal <= CONTENT_OBJECTS, Error::Bounds)?;
    Ok(if version == 0 {
        if ordinal < 15 || ordinal == CONTENT_OBJECTS {
            0
        } else {
            1
        }
    } else if ordinal < 8 {
        1
    } else {
        2
    })
}
/// Each batch uses one original grant and <=8 stage members. Protect both full
/// content batches first, then seven remaining content objects plus final root.
pub fn protection_batches(version: usize) -> Result<[[usize; 8]; 3]> {
    need(version < 2, Error::Bounds)?;
    Ok(if version == 0 {
        [
            [0, 1, 2, 3, 4, 5, 6, 7],
            [15, 16, 17, 18, 19, 20, 21, 22],
            [8, 9, 10, 11, 12, 13, 14, 23],
        ]
    } else {
        [
            [0, 1, 2, 3, 4, 5, 6, 7],
            [8, 9, 10, 11, 12, 13, 14, 15],
            [16, 17, 18, 19, 20, 21, 22, 23],
        ]
    })
}
/// Validate measured cumulative grant occupancy, including all prior obligations.
pub fn check_grant_usage(bytes: [u64; 3], objects: [u64; 3]) -> Result<()> {
    need(
        bytes.iter().all(|n| *n <= 1048576) && objects.iter().all(|n| *n <= 64),
        Error::Bounds,
    )
}
/// Pure complete-closure preflight, called before any service reservation. Actual
/// grants, funding, terms, staging and completion reserves are still admitted by Y.
pub fn admit(versions: &[VersionFootprint], controls: &[u64]) -> Result<Admission> {
    need(
        !versions.is_empty() && versions.len() <= 2 && controls.len() <= 6,
        Error::Bounds,
    )?;
    let mut grants = [0u64; 3];
    let mut grant_objects = [0u64; 3];
    let mut total = 0u64;
    for (version, v) in versions.iter().enumerate() {
        need(
            v.content_bytes.len() == CONTENT_OBJECTS
                && v.pieces > 0
                && v.pieces <= PIECES_CAP as u64
                && v.root_bytes > 0
                && v.root_bytes <= ROOT_CAP as u64,
            Error::Bounds,
        )?;
        let root_grant = grant_slot(version, CONTENT_OBJECTS)?;
        grants[root_grant] = grants[root_grant]
            .checked_add(v.root_bytes)
            .ok_or(Error::Bounds)?;
        grant_objects[root_grant] += 1;
        total = total.checked_add(v.root_bytes).ok_or(Error::Bounds)?;
        for (i, n) in v.content_bytes.iter().enumerate() {
            need(*n > 0 && *n <= OBJECT_CAP as u64, Error::Bounds)?;
            let grant = grant_slot(version, i)?;
            grants[grant] = grants[grant].checked_add(*n).ok_or(Error::Bounds)?;
            grant_objects[grant] += 1;
            total = total.checked_add(*n).ok_or(Error::Bounds)?;
        }
    }
    for (i, n) in controls.iter().enumerate() {
        need(*n > 0 && *n <= 4096, Error::Bounds)?;
        let grant = if i < 3 { 0 } else { 2 };
        grants[grant] = grants[grant].checked_add(*n).ok_or(Error::Bounds)?;
        grant_objects[grant] += 1;
        total = total.checked_add(*n).ok_or(Error::Bounds)?;
    }
    let members = (versions.len() as u64)
        .checked_mul(24)
        .and_then(|x| x.checked_add(controls.len() as u64))
        .ok_or(Error::Bounds)?;
    need(members <= 54 && total <= 3145728, Error::Bounds)?;
    check_grant_usage(grants, grant_objects)?;
    need(
        total
            .checked_add(524288)
            .and_then(|v| v.checked_add(524288))
            .is_some_and(|v| v <= 4194304),
        Error::Bounds,
    )?;
    Ok(Admission {
        protected_bytes: total,
        protected_members: members,
        grant_bytes: grants,
    })
}
