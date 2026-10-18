//! S13 prospective owner enrollment helper; no service or native authority.
//! Invocation: s13-enroll PRIVATE_PLAN. All paths are u32BE length UTF8 blobs
//! under the S13 private attempt. PNDRS13Q\x01 role1: original, backend,
//! legacy-kit, authenticated-owner-baseline, canonical-core-enrollment,
//! four-service-scopes, new-original-envelope-out. Role2: original, backend,
//! original-envelope, canonical-out, legacy-kit-out, owner-scopes-out.
//! A role2 output is owner-authenticated enrollment DATA, never current state.
//! S20-only role3 creates a fresh original owner baseline. Paths: original,
//! recovery-backend-out, W01-carrier, native-seed, native-descriptor,
//! native-binding201, native-archive, legacy-kit-out, baseline-out,
//! delivery-generation1-public-out. Native inputs remain DATA until the native
//! verifier authenticates the archive and its public history.
use cec_crypto::pndr_contacts::ContactIssuer;
use pndr_private::{
    authority_vault::{self as v, *},
    s13_enrollment,
};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

const ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S13/attempt-01";
const S21_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S21/attempt-01";
const S20_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S20/attempt-01";
const TAG: &[u8] = b"PNDRS13Q\x01";

fn need(ok: bool, error: Error) -> Result<()> {
    if ok { Ok(()) } else { Err(error) }
}
struct Reader<'a> {
    bytes: &'a [u8],
    offset: usize,
}
impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }
    fn take(&mut self, count: usize) -> Result<&'a [u8]> {
        let end = self.offset.checked_add(count).ok_or(Error::Bounds)?;
        let bytes = self.bytes.get(self.offset..end).ok_or(Error::Encoding)?;
        self.offset = end;
        Ok(bytes)
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.take(N)?.try_into().map_err(|_| Error::Encoding)
    }
    fn byte(&mut self) -> Result<u8> {
        Ok(self.array::<1>()?[0])
    }
    fn blob(&mut self, cap: usize) -> Result<&'a [u8]> {
        let count = u32::from_be_bytes(self.array()?) as usize;
        need(count <= cap, Error::Bounds)?;
        self.take(count)
    }
    fn tag(&mut self, tag: &[u8]) -> Result<()> {
        need(self.take(tag.len())? == tag, Error::Encoding)
    }
    fn end(&self) -> Result<()> {
        need(self.offset == self.bytes.len(), Error::Encoding)
    }
    fn path(&mut self) -> Result<PathBuf> {
        let text = std::str::from_utf8(self.blob(1000)?).map_err(|_| Error::Encoding)?;
        let path = PathBuf::from(text);
        inside(&path)?;
        Ok(path)
    }
}
fn inside(path: &Path) -> Result<()> {
    let text = path.to_str().ok_or(Error::Encoding)?;
    need(
        path.is_absolute()
            && [ROOT, S20_ROOT, S21_ROOT]
                .iter()
                .any(|root| path.starts_with(root))
            && text.len() <= 1000
            && !text.contains('\0')
            && text
                .split('/')
                .skip(1)
                .all(|part| !matches!(part, "" | "." | "..")),
        Error::Storage,
    )
}
fn directory(path: &Path) -> Result<()> {
    inside(path)?;
    for ancestor in path.ancestors() {
        let meta = fs::symlink_metadata(ancestor).map_err(|_| Error::Storage)?;
        need(
            meta.is_dir() && !meta.file_type().is_symlink(),
            Error::Storage,
        )?;
        if [ROOT, S20_ROOT, S21_ROOT]
            .iter()
            .any(|root| ancestor.starts_with(root))
        {
            need(
                meta.uid() == unsafe { libc::geteuid() } && meta.mode() & 0o7777 == 0o700,
                Error::Storage,
            )?;
        }
    }
    Ok(())
}
fn stamp(meta: &fs::Metadata) -> (u64, u64, u32, u32, u64, u64, i64, i64, i64, i64) {
    (
        meta.dev(),
        meta.ino(),
        meta.uid(),
        meta.mode(),
        meta.nlink(),
        meta.len(),
        meta.mtime(),
        meta.mtime_nsec(),
        meta.ctime(),
        meta.ctime_nsec(),
    )
}
fn read(path: &Path, cap: usize) -> Result<Zeroizing<Vec<u8>>> {
    inside(path)?;
    directory(path.parent().ok_or(Error::Storage)?)?;
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| Error::Storage)?;
    let before = file.metadata().map_err(|_| Error::Storage)?;
    need(
        before.is_file()
            && before.uid() == unsafe { libc::geteuid() }
            && before.nlink() == 1
            && matches!(before.mode() & 0o7777, 0o600 | 0o400)
            && before.len() <= cap as u64,
        Error::Storage,
    )?;
    let mut bytes = Zeroizing::new(Vec::new());
    Read::by_ref(&mut file)
        .take(cap as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::Storage)?;
    need(
        bytes.len() <= cap && bytes.len() as u64 == before.len(),
        Error::Bounds,
    )?;
    need(
        stamp(&before) == stamp(&file.metadata().map_err(|_| Error::Storage)?)
            && stamp(&before) == stamp(&fs::symlink_metadata(path).map_err(|_| Error::Storage)?),
        Error::Storage,
    )?;
    directory(path.parent().ok_or(Error::Storage)?)?;
    Ok(bytes)
}
fn outputs(paths: &[PathBuf]) -> Result<()> {
    let mut unique = BTreeSet::new();
    for path in paths {
        inside(path)?;
        directory(path.parent().ok_or(Error::Storage)?)?;
        need(unique.insert(path), Error::Context)?;
        match fs::symlink_metadata(path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            _ => return Err(Error::Storage),
        }
    }
    Ok(())
}
fn write(path: &Path, bytes: &[u8]) -> Result<()> {
    outputs(&[path.to_owned()])?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| Error::Storage)?;
    file.write_all(bytes)
        .and_then(|_| file.sync_all())
        .map_err(|_| Error::Storage)?;
    File::open(path.parent().ok_or(Error::Storage)?)
        .and_then(|parent| parent.sync_all())
        .map_err(|_| Error::Storage)
}
enum Action {
    Fresh {
        carrier: PathBuf,
        native_seed: PathBuf,
        descriptor: PathBuf,
        native: PathBuf,
        archive: PathBuf,
        legacy: PathBuf,
        baseline: PathBuf,
        delivery_public: PathBuf,
    },
    Seal {
        legacy: PathBuf,
        baseline: PathBuf,
        canonical: PathBuf,
        scopes: PathBuf,
        output: PathBuf,
    },
    Open {
        envelope: PathBuf,
        canonical: PathBuf,
        legacy: PathBuf,
        scopes: PathBuf,
    },
}
struct Plan {
    original: PathBuf,
    backend: PathBuf,
    action: Action,
}
impl Plan {
    fn decode(bytes: &[u8]) -> Result<Self> {
        need(bytes.len() <= 16384, Error::Bounds)?;
        let mut r = Reader::new(bytes);
        r.tag(TAG)?;
        let role = r.byte()?;
        need(matches!(role, 1..=3), Error::Permission)?;
        let original = r.path()?;
        let backend = r.path()?;
        let action = match role {
            1 => Action::Seal {
                legacy: r.path()?,
                baseline: r.path()?,
                canonical: r.path()?,
                scopes: r.path()?,
                output: r.path()?,
            },
            2 => Action::Open {
                envelope: r.path()?,
                canonical: r.path()?,
                legacy: r.path()?,
                scopes: r.path()?,
            },
            3 => Action::Fresh {
                carrier: r.path()?,
                native_seed: r.path()?,
                descriptor: r.path()?,
                native: r.path()?,
                archive: r.path()?,
                legacy: r.path()?,
                baseline: r.path()?,
                delivery_public: r.path()?,
            },
            _ => return Err(Error::Permission),
        };
        r.end()?;
        Ok(Self {
            original,
            backend,
            action,
        })
    }
}
fn original(path: &Path) -> Result<Enrollment> {
    let raw = read(path, 160)?;
    need(raw.len() == 160, Error::Encoding)?;
    let mut r = Reader::new(&raw);
    let e = Enrollment {
        network: r.array()?,
        config: r.array()?,
        profile: r.array()?,
        genesis: r.array()?,
        vault: r.array()?,
    };
    r.end()?;
    Ok(e)
}
fn run(plan: Plan) -> Result<u8> {
    if let Action::Fresh {
        carrier,
        native_seed,
        descriptor,
        native,
        archive,
        legacy,
        baseline,
        delivery_public,
    } = &plan.action
    {
        for path in [
            &plan.original,
            &plan.backend,
            carrier,
            native_seed,
            descriptor,
            native,
            archive,
            legacy,
            baseline,
            delivery_public,
        ] {
            need(
                path.starts_with(S20_ROOT) || path.starts_with(S21_ROOT),
                Error::Permission,
            )?;
        }
        outputs(&[
            plan.backend.clone(),
            legacy.clone(),
            baseline.clone(),
            delivery_public.clone(),
        ])?;
        let e = original(&plan.original)?;
        fresh(
            &e,
            &plan.original,
            carrier,
            native_seed,
            descriptor,
            native,
            archive,
            &plan.backend,
            legacy,
            baseline,
            delivery_public,
        )?;
        return Ok(3);
    }
    let e = original(&plan.original)?;
    let before = read(&plan.backend, 234)?;
    let backend = SoftwareBackend::read_owner_private(&plan.backend, &e, Route::Recovery)?;
    need(
        before.as_slice() == read(&plan.backend, 234)?.as_slice(),
        Error::Storage,
    )?;
    match plan.action {
        Action::Seal {
            legacy,
            baseline,
            canonical,
            scopes,
            output,
        } => {
            outputs(&[output.clone()])?;
            let kit = read(&legacy, v::recovery_contents::PROTECTED_ENROLLMENT_CAP)?;
            let baseline = read(&baseline, s13_enrollment::BASELINE_CAP)?;
            let canonical = read(&canonical, s13_enrollment::MAX_CORE_BYTES)?;
            let scopes = read(&scopes, s13_enrollment::SCOPE_CAP)?;
            let sealed = s13_enrollment::seal_prospective(
                &backend, &e, &canonical, &scopes, &kit, &baseline,
            )?;
            write(&output, &sealed)?;
            need(
                read(&output, s13_enrollment::ENVELOPE_CAP)?.as_slice() == sealed,
                Error::Storage,
            )?;
            Ok(1)
        }
        Action::Open {
            envelope,
            canonical,
            legacy,
            scopes,
        } => {
            outputs(&[canonical.clone(), legacy.clone(), scopes.clone()])?;
            let sealed = read(&envelope, s13_enrollment::ENVELOPE_CAP)?;
            let opened = s13_enrollment::open_original(&backend, &e, &sealed)?;
            write(&canonical, opened.canonical_enrollment())?;
            write(&legacy, opened.legacy_recovery_kit())?;
            write(&scopes, opened.owner_private_scopes())?;
            Ok(2)
        }
        Action::Fresh { .. } => Err(Error::Permission),
    }
}

fn blob(out: &mut Vec<u8>, raw: &[u8]) -> Result<()> {
    out.extend(
        u32::try_from(raw.len())
            .map_err(|_| Error::Bounds)?
            .to_be_bytes(),
    );
    out.extend(raw);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn fresh(
    e: &Enrollment,
    original_path: &Path,
    carrier_path: &Path,
    seed_path: &Path,
    descriptor_path: &Path,
    native_path: &Path,
    archive_path: &Path,
    backend_out: &Path,
    legacy_out: &Path,
    baseline_out: &Path,
    delivery_public_out: &Path,
) -> Result<()> {
    use v::recovery_contents as c;
    let original = read(original_path, 160)?;
    let carrier = read(carrier_path, 16384)?;
    let mut input = Reader::new(&carrier);
    need(input.take(160)? == original.as_slice(), Error::Context)?;
    let retrieval = input.blob(c::BOOTSTRAP_CAP)?;
    let journals = input.blob(c::JOURNAL_EXTENSION_CAP)?;
    let repairs = input.blob(c::REPAIR_EXTENSION_CAP)?;
    input.end()?;
    let descriptor = read(descriptor_path, 4096)?;
    let native = read(native_path, 201)?;
    need(native.len() == 201, Error::Encoding)?;
    let archive = read(archive_path, 1_300_000)?;
    let archive_hash: [u8; 32] = Sha256::digest(archive.as_slice()).into();
    let mut data = Reader::new(&descriptor);
    data.tag(b"P4-JOINT-DATA-v1\0")?;
    need(data.take(160)? == original.as_slice(), Error::Context)?;
    data.take(8)?; // Native fee is verified by the native importer.
    need(u64::from_be_bytes(data.array()?) > 0, Error::Encoding)?;
    data.take(32)?; // Native context is verified by the native importer.
    let head = data.blob(4096)?;
    need(
        !head.is_empty() && !data.blob(256)?.is_empty(),
        Error::Completeness,
    )?;
    data.take(64)?;
    need(data.array::<32>()? == archive_hash, Error::Context)?;
    data.take(8)?;
    let length = u64::from_be_bytes(data.array()?);
    data.end()?;
    let head_hash: [u8; 32] = Sha256::digest(head).into();
    need(
        !archive.is_empty()
            && length == archive.len() as u64
            && native[32..64] == head_hash
            && native[161..193] == archive_hash
            && native[193..201] == length.to_be_bytes(),
        Error::Context,
    )?;
    let native_seed = read(seed_path, 32)?;
    let native_seed: &[u8; 32] = native_seed
        .as_slice()
        .try_into()
        .map_err(|_| Error::Encoding)?;
    let issuer = ContactIssuer::generate().map_err(|_| Error::Crypto)?;
    let boot = c::OwnerBootstrap::from_retrieval(e, issuer.public_key(), retrieval)?;
    let enrollment = c::OwnerProtectedEnrollment::from_original(
        c::OwnerBootstrap::parse(&boot.encode(), e)?,
        journals,
        repairs,
    )?;
    let backend = SoftwareBackend::enroll(e.clone(), Route::Recovery)?;
    let grant = backend.sealing_grant()?;
    let kit = c::seal_protected_enrollment(&enrollment, &grant)?;
    let mut discovery = [0; 96];
    discovery[..32].copy_from_slice(&e.vault);
    discovery[32..64].copy_from_slice(&boot.identity());
    getrandom::fill(&mut discovery[64..]).map_err(|_| Error::Random)?;
    let mut session = [0; 32];
    getrandom::fill(&mut session).map_err(|_| Error::Random)?;
    let owner = Owner::enroll_original_native(
        e.clone(),
        Selection {
            generation: 1,
            identity: e.vault,
            private_head: archive_hash,
            public_head: head_hash,
            writer_generation: 1,
            writer_session: session,
            required_delivery: [1, 2],
        },
        native_seed,
        discovery,
        &descriptor,
        &grant,
    )?;
    let lineage = RetainedDeliveryLineage::original(e.clone());
    let checkpoint = c::seal_checkpoint(&owner, &issuer, &boot, &owner.archive(&grant)?, &grant)?;
    let mut identity = Zeroizing::new(b"PNDRS12I\x01".to_vec());
    identity.extend(original.as_slice());
    identity.extend(boot.identity());
    blob(&mut identity, &descriptor)?;
    let mut baseline = Zeroizing::new(b"PNDRS12U\x01".to_vec());
    blob(&mut baseline, &checkpoint.encode()?)?;
    blob(&mut baseline, &identity)?;
    blob(&mut baseline, &lineage.encode_owner_private()?)?;
    blob(&mut baseline, &native)?;
    need(
        baseline.len() <= s13_enrollment::BASELINE_CAP,
        Error::Bounds,
    )?;
    // Reopen authenticated owner data before any output is exposed. These are
    // envelope checks only; genuine native-history checks remain mandatory.
    let recovered = c::open_recovery(&backend, e, kit.bootstrap_capsule(), &checkpoint, None)?;
    recovered.check_native_descriptor_bytes(&descriptor)?;
    recovered.verify_retained_delivery(&lineage)?;
    backend.write_owner_private_new(backend_out)?;
    write(legacy_out, &kit.encode()?)?;
    write(baseline_out, &baseline)?;
    write(delivery_public_out, &owner.delivery_public(1)?)
}
fn refusal_class(error: Error) -> u8 {
    match error {
        Error::Bounds => 1,
        Error::Storage => 2,
        Error::Context | Error::Domain => 3,
        Error::Encoding => 4,
        Error::Fork => 5,
        Error::Rollback => 6,
        Error::Completeness => 7,
        Error::Permission | Error::Guarded => 8,
        _ => 9,
    }
}
fn main() {
    std::panic::set_hook(Box::new(|_| eprintln!("S13_ENROLL_PANIC")));
    let before = v::metrics();
    let contact_before = cec_crypto::pndr_contacts::metrics();
    let result = std::panic::catch_unwind(|| -> Result<u8> {
        unsafe {
            libc::umask(0o077);
            let limit = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            need(
                libc::setrlimit(libc::RLIMIT_CORE, &limit) == 0,
                Error::Storage,
            )?;
        }
        let args: Vec<_> = std::env::args_os().collect();
        need(args.len() == 2, Error::Encoding)?;
        run(Plan::decode(&read(Path::new(&args[1]), 16384)?)?)
    })
    .unwrap_or(Err(Error::Storage));
    let after = v::metrics();
    let contact_after = cec_crypto::pndr_contacts::metrics();
    let counters = [
        ("ROOT_KEYGEN", before.root_keygen, after.root_keygen),
        ("DOMAIN_KEYGEN", before.domain_keygen, after.domain_keygen),
        (
            "DELIVERY_KEYGEN",
            before.delivery_keygen,
            after.delivery_keygen,
        ),
        ("NATIVE_KEYGEN", before.native_keygen, after.native_keygen),
        (
            "CREDENTIAL_RANDOM",
            before.credential_random,
            after.credential_random,
        ),
        ("CONTACT_KEYGEN", contact_before.keys, contact_after.keys),
        ("CONTACT_DRAWS", contact_before.draws, contact_after.draws),
        ("CONTACT_SIGNS", contact_before.signs, contact_after.signs),
    ];
    let constructing = matches!(&result, Ok(3));
    let mut unchanged = true;
    for (label, start, end) in counters {
        match end.checked_sub(start) {
            Some(delta) => {
                println!("S13_ENROLL_{label}={delta}");
                unchanged &= (constructing && label != "NATIVE_KEYGEN") || delta == 0;
            }
            None => {
                println!("S13_ENROLL_{label}=UNKNOWN");
                unchanged = false;
            }
        }
    }
    // These are measured wrapping operations, not native/owner-key generation.
    for (label, start, end) in [
        ("ENVELOPE_SEALS", before.seals, after.seals),
        ("ENVELOPE_OPENS", before.opens, after.opens),
    ] {
        match end.checked_sub(start) {
            Some(delta) => println!("S13_ENROLL_{label}={delta}"),
            None => {
                println!("S13_ENROLL_{label}=UNKNOWN");
                unchanged = false;
            }
        }
    }
    match if unchanged {
        result
    } else {
        Err(Error::Completeness)
    } {
        Ok(1) => println!("S13_ENROLL_PROSPECTIVE_BASELINE_ONLY=true"),
        Ok(2) => println!("S13_ENROLL_OWNER_AUTHENTICATED_CORE_DATA=true"),
        Ok(3) => println!("S20_ENROLL_FRESH_OWNER_BASELINE_NATIVE_DATA=true"),
        Ok(_) => {
            println!("S13_ENROLL_REFUSED_CLASS=4");
            std::process::exit(10);
        }
        Err(error) => {
            println!("S13_ENROLL_REFUSED_CLASS={}", refusal_class(error));
            std::process::exit(10);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unknown_role_and_version_refuse_before_paths_or_io() {
        for role in [0, 4, 5, 255] {
            let mut raw = TAG.to_vec();
            raw.push(role);
            assert!(matches!(Plan::decode(&raw), Err(Error::Permission)));
        }
        let mut raw = b"PNDRS13Q\x02".to_vec();
        raw.push(1);
        assert!(matches!(Plan::decode(&raw), Err(Error::Encoding)));
    }
    #[test]
    fn only_canonical_s13_and_s20_paths_are_admitted() {
        for root in [ROOT, S20_ROOT, S21_ROOT] {
            assert!(inside(Path::new(&format!("{root}/e/original"))).is_ok());
        }
        for path in [
            "/tmp/foreign",
            &format!("{ROOT}/../other"),
            &format!("{ROOT}/./other"),
            &format!("{ROOT}0/wrong"),
            &format!("{S20_ROOT}0/wrong"),
        ] {
            assert!(inside(Path::new(path)).is_err());
        }
    }
    #[test]
    fn fresh_constructor_refuses_historical_scope_before_io() {
        let path = PathBuf::from(format!("{ROOT}/not-opened"));
        let plan = Plan {
            original: path.clone(),
            backend: path.clone(),
            action: Action::Fresh {
                carrier: path.clone(),
                native_seed: path.clone(),
                descriptor: path.clone(),
                native: path.clone(),
                archive: path.clone(),
                legacy: path.clone(),
                baseline: path.clone(),
                delivery_public: path,
            },
        };
        assert!(matches!(run(plan), Err(Error::Permission)));
    }
    #[test]
    fn fresh_constructor_has_a_distinct_closed_plan_grammar() {
        let mut raw = TAG.to_vec();
        raw.push(3);
        for name in [
            "original",
            "backend",
            "carrier",
            "seed",
            "descriptor",
            "native",
            "archive",
            "legacy",
            "baseline",
            "public",
        ] {
            blob(&mut raw, format!("{S20_ROOT}/fresh/{name}").as_bytes()).unwrap();
        }
        assert!(matches!(
            Plan::decode(&raw).unwrap().action,
            Action::Fresh { .. }
        ));
        raw.push(0);
        assert!(matches!(Plan::decode(&raw), Err(Error::Encoding)));
    }
}
