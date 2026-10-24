//! W01 eight X cases fed only by a fresh, real Y-produced original enrollment.
//! Y signature/registration and exact FENCE/SELECT checks run in the Y bridge;
//! these tests do not replace those checks with hand-authored credential bytes.
use cec_crypto::pndr_contacts::ContactPublicKey;
use pndr_private as subject;
use std::{
    fs::OpenOptions,
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};
use subject::authority_vault::{recovery_contents as c, *};
use zeroize::Zeroizing;

fn need(value: bool) -> Result<()> {
    if value { Ok(()) } else { Err(Error::Encoding) }
}
fn refused<T>(value: Result<T>, expected: Error) -> Result<()> {
    match value {
        Err(e) if e == expected => Ok(()),
        _ => Err(Error::Encoding),
    }
}
// Parse only the bounded owner-supplied fixture carrier; the actual enrollment
// and capsule validation below uses the public production crate.
struct FixtureReader<'a> {
    bytes: &'a [u8],
    pos: usize,
}
impl<'a> FixtureReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.pos.checked_add(n).ok_or(Error::Bounds)?;
        let bytes = self.bytes.get(self.pos..end).ok_or(Error::Bounds)?;
        self.pos = end;
        Ok(bytes)
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.take(N)?.try_into().map_err(|_| Error::Bounds)
    }
    fn byte(&mut self) -> Result<u8> {
        Ok(self.array::<1>()?[0])
    }
    fn blob(&mut self, cap: usize) -> Result<&'a [u8]> {
        let n = u32::from_be_bytes(self.array()?) as usize;
        if n > cap {
            return Err(Error::Bounds);
        }
        self.take(n)
    }
    fn end(&self) -> Result<()> {
        need(self.pos == self.bytes.len())
    }
}
fn fixture_blob(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}
struct Fixture {
    enrollment: Enrollment,
    contact: ContactPublicKey,
    retrieval: Zeroizing<Vec<u8>>,
    journal: Zeroizing<Vec<u8>>,
    repair: Zeroizing<Vec<u8>>,
    recovery: SoftwareBackend,
}
impl Fixture {
    fn read() -> Result<Self> {
        let path = std::env::var_os("PNDR_W01_INPUT").ok_or(Error::Storage)?;
        let mut file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .map_err(|_| Error::Storage)?;
        let meta = file.metadata().map_err(|_| Error::Storage)?;
        need(
            meta.is_file()
                && meta.uid() == unsafe { libc::geteuid() }
                && meta.mode() & 0o777 == 0o600
                && meta.len() <= 16384,
        )?;
        let mut bytes = Zeroizing::new(Vec::new());
        Read::by_ref(&mut file)
            .take(16385)
            .read_to_end(&mut bytes)
            .map_err(|_| Error::Storage)?;
        need(bytes.len() <= 16384)?;
        let mut r = FixtureReader::new(&bytes);
        let enrollment = Enrollment {
            network: r.array()?,
            config: r.array()?,
            profile: r.array()?,
            genesis: r.array()?,
            vault: r.array()?,
        };
        let contact = cec_crypto::pndr_contacts::ContactIssuer::generate()
            .map_err(|_| Error::Key)?
            .public_key();
        let retrieval = Zeroizing::new(r.blob(c::BOOTSTRAP_CAP)?.to_vec());
        let journal = Zeroizing::new(r.blob(c::JOURNAL_EXTENSION_CAP)?.to_vec());
        let repair = Zeroizing::new(r.blob(c::REPAIR_EXTENSION_CAP)?.to_vec());
        r.end()?;
        let recovery = SoftwareBackend::enroll(enrollment.clone(), Route::Recovery)?;
        Ok(Self {
            enrollment,
            contact,
            retrieval,
            journal,
            repair,
            recovery,
        })
    }
    fn bootstrap(&self) -> Result<c::OwnerBootstrap> {
        c::OwnerBootstrap::from_retrieval(&self.enrollment, self.contact, &self.retrieval)
    }
    fn original(&self) -> Result<c::OwnerProtectedEnrollment> {
        c::OwnerProtectedEnrollment::from_original(self.bootstrap()?, &self.journal, &self.repair)
    }
    fn kit(&self) -> Result<c::ProtectedEnrollment> {
        c::seal_protected_enrollment(&self.original()?, &self.recovery.sealing_grant()?)
    }
    fn good(&self) -> Result<c::RecoveredProtectedEnrollment> {
        let encoded = self.kit()?.encode()?;
        c::open_protected_enrollment(
            &self.recovery,
            &self.enrollment,
            &c::ProtectedEnrollment::decode(&encoded)?,
        )
    }
    fn services(&self) -> Result<[[u8; 32]; 2]> {
        let mut r = FixtureReader::new(&self.journal);
        need(r.byte()? == 2)?;
        let mut services = [[0; 32]; 2];
        for service in &mut services {
            let len = u16::from_be_bytes(r.array()?) as usize;
            r.take(len)?;
            let enrollment = r.take(444)?;
            service.copy_from_slice(&enrollment[41..73]);
            r.take(370 + 370)?;
        }
        r.end()?;
        Ok(services)
    }
}

#[test]
fn w01_g1_original_before_state_roundtrip() -> Result<()> {
    let f = Fixture::read()?;
    let kit = f.kit()?.encode()?;
    need(kit.len() <= c::PROTECTED_ENROLLMENT_CAP)?;
    need(c::ProtectedEnrollment::decode(&kit)?.encode()? == kit)?;
    let before = metrics();
    let recovered = c::open_protected_enrollment(
        &f.recovery,
        &f.enrollment,
        &c::ProtectedEnrollment::decode(&kit)?,
    )?;
    let after = metrics();
    need(
        after.root_keygen == before.root_keygen
            && after.domain_keygen == before.domain_keygen
            && after.delivery_keygen == before.delivery_keygen
            && after.native_keygen == before.native_keygen,
    )?;
    need(*recovered.discovery().export_retrieval() == *f.retrieval)
}

#[test]
fn w01_g1_old_version_stays_strict() -> Result<()> {
    let f = Fixture::read()?;
    let bootstrap = c::seal_bootstrap(&f.bootstrap()?, &f.recovery.sealing_grant()?)?;
    need(
        *c::open_bootstrap(&f.recovery, &f.enrollment, &bootstrap)?.export_retrieval()
            == *f.retrieval,
    )?;
    let kit = f.kit()?.encode()?;
    need(c::RootCapsule::decode(&kit).is_err())?;
    need(c::OwnerBootstrap::parse(&kit, &f.enrollment).is_err())?;
    refused(
        c::ProtectedEnrollment::decode(&bootstrap.encode()?),
        Error::Encoding,
    )?;
    let mut future = kit.clone();
    future[8] = 2;
    refused(c::ProtectedEnrollment::decode(&future), Error::Encoding)?;
    let mut trailing = kit;
    trailing.push(0);
    refused(c::ProtectedEnrollment::decode(&trailing), Error::Encoding)
}

#[test]
fn w01_g2_enrollment_service_bootstrap_binding() -> Result<()> {
    let f = Fixture::read()?;
    drop(f.good()?);
    let kit = f.kit()?;
    for field in 0..5 {
        let mut foreign = f.enrollment.clone();
        match field {
            0 => foreign.network[0] ^= 1,
            1 => foreign.config[0] ^= 1,
            2 => foreign.profile[0] ^= 1,
            3 => foreign.genesis[0] ^= 1,
            _ => foreign.vault[0] ^= 1,
        }
        refused(
            c::open_protected_enrollment(&f.recovery, &foreign, &kit),
            Error::Context,
        )?;
    }
    let endpoint_len =
        u16::from_be_bytes(f.journal[1..3].try_into().map_err(|_| Error::Bounds)?) as usize;
    let entry = 3 + endpoint_len;
    for offset in [9, 41, 73, 105, 137, 169] {
        let mut bad = Zeroizing::new(f.journal.to_vec());
        bad[entry + offset] ^= 1;
        refused(
            c::OwnerProtectedEnrollment::from_original(f.bootstrap()?, &bad, &f.repair),
            Error::Context,
        )?;
    }
    let other = cec_crypto::pndr_contacts::ContactIssuer::generate().map_err(|_| Error::Key)?;
    let bootstrap =
        c::OwnerBootstrap::from_retrieval(&f.enrollment, other.public_key(), &f.retrieval)?;
    let other_original =
        c::OwnerProtectedEnrollment::from_original(bootstrap, &f.journal, &f.repair)?;
    let other_kit =
        c::seal_protected_enrollment(&other_original, &f.recovery.sealing_grant()?)?.encode()?;
    let original_encoded = kit.encode()?;
    let mut original_reader = FixtureReader::new(&original_encoded);
    original_reader.take(9)?;
    let original_boot = original_reader.blob(c::CAPSULE_CAP)?;
    let mut other_reader = FixtureReader::new(&other_kit);
    other_reader.take(9)?;
    other_reader.blob(c::CAPSULE_CAP)?;
    let mut spliced = b"PNDRS12K\x01".to_vec();
    fixture_blob(&mut spliced, original_boot);
    spliced.extend_from_slice(&other_kit[other_reader.pos..]);
    refused(
        c::open_protected_enrollment(
            &f.recovery,
            &f.enrollment,
            &c::ProtectedEnrollment::decode(&spliced)?,
        ),
        Error::CapsuleAuthentication,
    )
}

#[test]
fn w01_g2_required_capability_scope() -> Result<()> {
    let f = Fixture::read()?;
    drop(f.good()?);
    let endpoint_len =
        u16::from_be_bytes(f.journal[1..3].try_into().map_err(|_| Error::Bounds)?) as usize;
    let cap = 3 + endpoint_len + 444;
    let mut writer = Zeroizing::new(f.journal.to_vec());
    writer[cap + 305] = 2;
    refused(
        c::OwnerProtectedEnrollment::from_original(f.bootstrap()?, &writer, &f.repair),
        Error::Permission,
    )?;
    let mut payload_read = Zeroizing::new(f.repair.to_vec());
    payload_read[1 + 32 + 1 + 137] = 2;
    refused(
        c::OwnerProtectedEnrollment::from_original(f.bootstrap()?, &f.journal, &payload_read),
        Error::Permission,
    )?;
    let mut no_journal = Zeroizing::new(f.journal.to_vec());
    no_journal[0] = 1;
    refused(
        c::OwnerProtectedEnrollment::from_original(f.bootstrap()?, &no_journal, &f.repair),
        Error::Completeness,
    )?;
    let mut no_repair = Zeroizing::new(f.repair.to_vec());
    no_repair[33] = 0;
    refused(
        c::OwnerProtectedEnrollment::from_original(f.bootstrap()?, &f.journal, &no_repair),
        Error::Completeness,
    )
}

#[test]
fn w01_g3_journal_worker_isolation() -> Result<()> {
    let f = Fixture::read()?;
    let recovered = f.good()?;
    for service in f.services()? {
        for access in [JournalAccess::Read, JournalAccess::Recovery] {
            let grant = recovered.journal_grant(&service, access)?;
            need(grant.access() == access)?;
            let wire = grant.export_original();
            let mut r = FixtureReader::new(&wire);
            need(r.take(9)? == b"PNDRS12G\x01")?;
            let len = u16::from_be_bytes(r.array()?) as usize;
            r.take(len)?;
            r.take(444)?;
            let capability = r.take(370)?;
            need(capability[305] == if access == JournalAccess::Read { 1 } else { 3 })?;
            r.end()?;
            refused(grant.request_root_administration(), Error::Permission)?;
            refused(grant.request_live_writer(), Error::Guarded)?;
            refused(grant.request_live_spending(), Error::Guarded)?;
        }
    }
    refused(
        recovered.journal_grant(&[0; 32], JournalAccess::Read),
        Error::Context,
    )
}

#[test]
fn w01_g3_payload_and_repair_worker_isolation() -> Result<()> {
    let f = Fixture::read()?;
    let recovered = f.good()?;
    need(*recovered.discovery().export_retrieval() == *f.retrieval)?;
    refused(
        recovered.discovery().request_root_administration(),
        Error::Permission,
    )?;
    refused(recovered.discovery().request_live_writer(), Error::Guarded)?;
    for service in f.services()? {
        let repair = recovered.repair_grant(&service)?;
        let wire = repair.export_original();
        need(wire[..9] == *b"PNDRS12H\x01" && wire[9..41] == service)?;
        refused(repair.request_root_administration(), Error::Permission)?;
        refused(repair.request_live_writer(), Error::Guarded)?;
        refused(repair.request_live_spending(), Error::Guarded)?;
    }
    refused(recovered.repair_grant(&[0; 32]), Error::Context)
}

#[test]
fn w01_g4_original_read_recovery_retained() -> Result<()> {
    let f = Fixture::read()?;
    let a = f.good()?;
    let b = f.good()?;
    let root = std::env::var_os("PNDR_S12H_PRIVATE_DIR").ok_or(Error::Storage)?;
    for (index, service) in f.services()?.into_iter().enumerate() {
        for access in [JournalAccess::Read, JournalAccess::Recovery] {
            need(
                *a.journal_grant(&service, access)?.export_original()
                    == *b.journal_grant(&service, access)?.export_original(),
            )?;
            let name = match (index, access) {
                (0, JournalAccess::Read) => "w01-x-read-a.bin",
                (0, JournalAccess::Recovery) => "w01-x-recovery-a.bin",
                (1, JournalAccess::Read) => "w01-x-read-b.bin",
                _ => "w01-x-recovery-b.bin",
            };
            write_new(
                &Path::new(&root).join(name),
                &a.journal_grant(&service, access)?.export_original(),
            )?;
        }
        need(
            *a.repair_grant(&service)?.export_original()
                == *b.repair_grant(&service)?.export_original(),
        )?;
        write_new(
            &Path::new(&root).join(if index == 0 {
                "w01-x-repair-a.bin"
            } else {
                "w01-x-repair-b.bin"
            }),
            &a.repair_grant(&service)?.export_original(),
        )?;
    }
    Ok(())
}

fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|_| Error::Storage)?;
    file.write_all(bytes).map_err(|_| Error::Storage)?;
    file.sync_all().map_err(|_| Error::Storage)
}

#[test]
fn w01_g4_no_replacement_writer_from_original_kit() -> Result<()> {
    let f = Fixture::read()?;
    let recovered = f.good()?;
    refused(recovered.request_live_writer(), Error::Guarded)?;
    refused(recovered.request_live_spending(), Error::Guarded)?;
    let wire = f.kit()?.encode()?;
    let mut tampered = wire.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    refused(
        c::open_protected_enrollment(
            &f.recovery,
            &f.enrollment,
            &c::ProtectedEnrollment::decode(&tampered)?,
        ),
        Error::CapsuleAuthentication,
    )?;
    let mut truncated = wire;
    truncated.pop();
    refused(c::ProtectedEnrollment::decode(&truncated), Error::Bounds)
}
