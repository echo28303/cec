//! S17/S18 J3 and explicitly selected S25 J4/J5/J6 original-kit archive transport.
//! Providers receive only
//! the resulting hybrid capsule and stream, never this worker or its backend.
use pndr_private::authority_vault::{
    recovery_contents::financial_journal::{
        joint_v3 as j3, joint_v4 as j4, joint_v5 as j5, joint_v6 as j6,
    },
    *,
};
use std::{
    fs::{self, File, OpenOptions},
    io::{Cursor, Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

const ROOTS: [&str; 10] = [
    "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S17/attempt-01",
    "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S17/resumption-01",
    "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S18/attempt-01",
    "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S18/attempt-02",
    "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S19/attempt-01",
    "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S23/attempt-01",
    "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S25/attempt-01/offline",
    S26_ROOT,
    S28_ROOT,
    S28_SECOND_ROOT,
];
const S26_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S26/attempt-01";
const S28_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S28/run-01";
const S28_SECOND_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S28/run-02";
const TAG: &[u8] = b"PNDRS17A\x01";
const S18_TAG: &[u8] = b"PNDRS17A\x02";
// Explicit approved S25 codec selection, never an automatic retry/fallback.
const S25_J4_TAG: &[u8] = b"PNDRS17A\x03";
const S25_J5_TAG: &[u8] = b"PNDRS17A\x04";
const S25_J6_TAG: &[u8] = b"PNDRS17A\x05";
const S25_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S25/attempt-01/offline";
fn j4_scope(paths: &[&Path]) -> Result<()> {
    for path in paths {
        inside(path)?;
        need(
            path.starts_with(S25_ROOT)
                || path.starts_with(S26_ROOT)
                || path.starts_with(S28_ROOT)
                || path.starts_with(S28_SECOND_ROOT),
            Error::Permission,
        )?;
    }
    Ok(())
}
const REQUEST_CAP: usize = 16384;
const STREAM_CAP: usize = 1_500_000;
// Public golden identity of the selected finite recovery profile, shared with
// the publication codec. This checks format agreement, not service entitlement.
const S18_CAPACITY_ID: [u8; 32] = [
    176, 209, 82, 94, 94, 248, 79, 121, 54, 60, 3, 255, 78, 8, 164, 141, 60, 65, 159, 194, 2, 152,
    161, 73, 131, 157, 10, 96, 31, 108, 62, 16,
];
fn selected_intent_profile(plain: &[u8]) -> Result<()> {
    need(
        plain.starts_with(b"PNDRPUBI\x02") && plain.get(9..41) == Some(S18_CAPACITY_ID.as_slice()),
        Error::Context,
    )
}

fn need(ok: bool, error: Error) -> Result<()> {
    if ok { Ok(()) } else { Err(error) }
}
struct Request<'a> {
    bytes: &'a [u8],
    at: usize,
}
impl<'a> Request<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.at.checked_add(n).ok_or(Error::Bounds)?;
        let value = self.bytes.get(self.at..end).ok_or(Error::Encoding)?;
        self.at = end;
        Ok(value)
    }
    fn path(&mut self) -> Result<PathBuf> {
        let n = u32::from_be_bytes(self.take(4)?.try_into().map_err(|_| Error::Encoding)?) as usize;
        need(n > 0 && n <= 1000, Error::Bounds)?;
        let path = PathBuf::from(std::str::from_utf8(self.take(n)?).map_err(|_| Error::Encoding)?);
        inside(&path)?;
        Ok(path)
    }
    fn end(&self) -> Result<()> {
        need(self.at == self.bytes.len(), Error::Encoding)
    }
}
fn inside(path: &Path) -> Result<()> {
    let text = path.to_str().ok_or(Error::Storage)?;
    need(
        path.is_absolute()
            && ROOTS.iter().any(|root| path.starts_with(root))
            && text.len() <= 1000
            && text
                .split('/')
                .skip(1)
                .all(|part| !matches!(part, "" | "." | "..")),
        Error::Storage,
    )
}
fn parent(path: &Path) -> Result<()> {
    inside(path)?;
    let directory = path.parent().ok_or(Error::Storage)?;
    for part in directory.ancestors() {
        let meta = fs::symlink_metadata(part).map_err(|_| Error::Storage)?;
        need(
            meta.is_dir() && !meta.file_type().is_symlink(),
            Error::Storage,
        )?;
        if ROOTS.iter().any(|root| part.starts_with(root)) {
            need(
                meta.uid() == unsafe { libc::geteuid() } && meta.mode() & 0o7777 == 0o700,
                Error::Storage,
            )?;
        }
    }
    Ok(())
}
fn read(path: &Path, cap: usize) -> Result<Zeroizing<Vec<u8>>> {
    parent(path)?;
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| Error::Storage)?;
    let m = file.metadata().map_err(|_| Error::Storage)?;
    need(
        m.is_file()
            && m.uid() == unsafe { libc::geteuid() }
            && matches!(m.mode() & 0o7777, 0o600 | 0o400)
            && m.nlink() == 1
            && m.len() <= cap as u64,
        Error::Storage,
    )?;
    let mut bytes = Zeroizing::new(Vec::new());
    Read::by_ref(&mut file)
        .take(cap as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::Storage)?;
    let after = file.metadata().map_err(|_| Error::Storage)?;
    let named = fs::symlink_metadata(path).map_err(|_| Error::Storage)?;
    let stamp = |m: &fs::Metadata| {
        (
            m.dev(),
            m.ino(),
            m.mode(),
            m.uid(),
            m.nlink(),
            m.len(),
            m.mtime(),
            m.mtime_nsec(),
            m.ctime(),
            m.ctime_nsec(),
        )
    };
    need(
        bytes.len() <= cap
            && bytes.len() as u64 == m.len()
            && stamp(&m) == stamp(&after)
            && stamp(&m) == stamp(&named),
        Error::Storage,
    )?;
    Ok(bytes)
}
fn absent(path: &Path) -> Result<()> {
    parent(path)?;
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        _ => Err(Error::Storage),
    }
}
fn write(path: &Path, bytes: &[u8]) -> Result<()> {
    absent(path)?;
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
        .and_then(|f| f.sync_all())
        .map_err(|_| Error::Storage)
}
fn enrollment(raw: &[u8]) -> Result<Enrollment> {
    need(raw.len() == 160, Error::Encoding)?;
    let field = |at: usize| raw[at..at + 32].try_into().map_err(|_| Error::Encoding);
    Ok(Enrollment {
        network: field(0)?,
        config: field(32)?,
        profile: field(64)?,
        genesis: field(96)?,
        vault: field(128)?,
    })
}
fn delivery_record(raw: &[u8], e: &Enrollment) -> Result<Vec<u8>> {
    use cec_crypto::pndr_nd1::{Context, INFO_LEN, Purpose};
    need(
        raw.len() == 9 + 2 * INFO_LEN + 32 && raw.starts_with(b"PNDRS17K\x01"),
        Error::Encoding,
    )?;
    let note = Context::decode(&raw[9..9 + INFO_LEN]).map_err(|_| Error::Encoding)?;
    let reference =
        Context::decode(&raw[9 + INFO_LEN..9 + 2 * INFO_LEN]).map_err(|_| Error::Encoding)?;
    for context in [&note, &reference] {
        need(
            context.network() == e.network
                && context.config() == e.config
                && context.profile() == e.profile
                && context.genesis() == e.genesis,
            Error::Context,
        )?;
    }
    need(
        note.purpose() == Purpose::Note
            && reference.purpose() == Purpose::LaterReference
            && note.role() == reference.role()
            && note.generation() == reference.generation(),
        Error::Context,
    )?;
    let seed = raw[9 + 2 * INFO_LEN..]
        .try_into()
        .map_err(|_| Error::Encoding)?;
    let key = pndr_private::nd1::DeliveryKey::from_seed(seed).map_err(|_| Error::Key)?;
    Ok(key.public_key().to_vec())
}
fn run(raw: &[u8]) -> Result<u8> {
    let mut r = Request { bytes: raw, at: 0 };
    let tag = r.take(TAG.len())?;
    need(
        tag == TAG || tag == S18_TAG || tag == S25_J4_TAG || tag == S25_J5_TAG || tag == S25_J6_TAG,
        Error::Encoding,
    )?;
    let j4 = tag == S25_J4_TAG;
    let j5 = tag == S25_J5_TAG;
    let j6 = tag == S25_J6_TAG;
    let s18 = tag == S18_TAG;
    let role = r.take(1)?[0];
    need(
        matches!(role, 1..=8) && (!(j4 || j5 || j6) || matches!(role, 2 | 3)),
        Error::Permission,
    )?;
    let original_path = r.path()?;
    let backend_path = r.path()?;
    if j4 || j5 || j6 {
        j4_scope(&[&original_path, &backend_path])?;
    }
    let e = enrollment(&read(&original_path, 160)?)?;
    if role == 1 {
        r.end()?;
        absent(&backend_path)?;
        SoftwareBackend::enroll(e, Route::Recovery)?.write_owner_private_new(&backend_path)?;
        return Ok(role);
    }
    let before = read(&backend_path, 234)?;
    let backend = SoftwareBackend::read_owner_private(&backend_path, &e, Route::Recovery)?;
    need(
        before.as_slice() == read(&backend_path, 234)?.as_slice(),
        Error::Storage,
    )?;
    if role == 7 || role == 8 {
        let input = r.path()?;
        let output = r.path()?;
        let public_out = r.path()?;
        r.end()?;
        need(output != public_out, Error::Context)?;
        absent(&output)?;
        absent(&public_out)?;
        if role == 7 {
            let record = read(&input, 1024)?;
            let public = delivery_record(&record, &e)?;
            write(&output, &backend.seal_owner_coordinator_packet(0, &record)?)?;
            write(&public_out, &public)?;
        } else {
            let cipher = read(&input, 65536)?;
            let record = backend.open_owner_coordinator_packet(0, &cipher)?;
            let public = delivery_record(&record, &e)?;
            write(&output, &record)?;
            write(&public_out, &public)?;
        }
    } else if role == 6 {
        let output = r.path()?;
        r.end()?;
        write(&output, &backend.recovery_public_key()?)?;
    } else if role == 4 || role == 5 {
        let input = r.path()?;
        let output = r.path()?;
        r.end()?;
        absent(&output)?;
        if role == 4 {
            let plain = read(&input, if s18 { S18_CONTROL_PLAIN_CAP } else { 32768 })?;
            if s18 {
                selected_intent_profile(&plain)?;
            }
            let cipher = if s18 {
                backend.seal_owner_coordinator_packet_s18(0, &plain)?
            } else {
                backend.seal_owner_coordinator_packet(0, &plain)?
            };
            write(&output, &cipher)?;
        } else {
            let cipher = read(&input, 65536)?;
            let plain = if s18 {
                backend.open_owner_coordinator_packet_s18(0, &cipher)?
            } else {
                backend.open_owner_coordinator_packet(0, &cipher)?
            };
            if s18 {
                selected_intent_profile(&plain)?;
            }
            write(&output, &plain)?;
        }
    } else if role == 2 {
        let descriptor = r.path()?;
        let archive = r.path()?;
        let capsule_out = r.path()?;
        let stream_out = r.path()?;
        r.end()?;
        if j4 || j5 || j6 {
            j4_scope(&[&descriptor, &archive, &capsule_out, &stream_out])?;
        }
        need(capsule_out != stream_out, Error::Context)?;
        absent(&capsule_out)?;
        absent(&stream_out)?;
        let d = read(&descriptor, 4096)?;
        let archive = read(
            &archive,
            if j6 {
                j6::STREAM_CAP
            } else if j5 {
                j5::STREAM_CAP
            } else if j4 {
                j4::STREAM_CAP
            } else {
                j3::STREAM_CAP
            } as usize,
        )?;
        let mut stream = Vec::new();
        let capsule = if j6 {
            j6::seal_archive(
                &backend.sealing_grant()?,
                &d,
                &mut Cursor::new(&*archive),
                &mut stream,
            )?
            .0
            .encode()?
        } else if j5 {
            j5::seal_archive(
                &backend.sealing_grant()?,
                &d,
                &mut Cursor::new(&*archive),
                &mut stream,
            )?
            .0
            .encode()?
        } else if j4 {
            j4::seal_archive(
                &backend.sealing_grant()?,
                &d,
                &mut Cursor::new(&*archive),
                &mut stream,
            )?
            .0
            .encode()?
        } else {
            j3::seal_archive(
                &backend.sealing_grant()?,
                &d,
                &mut Cursor::new(&*archive),
                &mut stream,
            )?
            .0
            .encode()?
        };
        need(
            stream.len()
                <= if j6 {
                    j6::SEALED_CAP as usize
                } else if j5 {
                    j5::SEALED_CAP as usize
                } else {
                    STREAM_CAP
                },
            Error::Bounds,
        )?;
        write(&capsule_out, &capsule)?;
        write(&stream_out, &stream)?;
    } else {
        let capsule = r.path()?;
        let stream = r.path()?;
        let archive_out = r.path()?;
        let descriptor_out = r.path()?;
        r.end()?;
        if j4 || j5 || j6 {
            j4_scope(&[&capsule, &stream, &archive_out, &descriptor_out])?;
        }
        need(archive_out != descriptor_out, Error::Context)?;
        absent(&archive_out)?;
        absent(&descriptor_out)?;
        let capsule = read(&capsule, 5623)?;
        let stream = read(
            &stream,
            if j6 {
                j6::SEALED_CAP as usize
            } else if j5 {
                j5::SEALED_CAP as usize
            } else {
                STREAM_CAP
            },
        )?;
        if j6 && capsule.starts_with(b"PNDRS12R\x06") {
            let capsule = j6::Capsule::decode(&capsule)?;
            j6::authenticate_to(
                &backend,
                &e,
                &capsule,
                &mut Cursor::new(&*stream),
                &archive_out,
            )?
            .write_descriptor_owner_private_new(&descriptor_out)?;
        } else if (j5 || j6) && capsule.starts_with(b"PNDRS12R\x05") {
            let capsule = j5::Capsule::decode(&capsule)?;
            j5::authenticate_to(
                &backend,
                &e,
                &capsule,
                &mut Cursor::new(&*stream),
                &archive_out,
            )?
            .write_descriptor_owner_private_new(&descriptor_out)?;
        } else if (j4 || j5 || j6) && capsule.starts_with(b"PNDRS12R\x04") {
            let capsule = j4::Capsule::decode(&capsule)?;
            j4::authenticate_to(
                &backend,
                &e,
                &capsule,
                &mut Cursor::new(&*stream),
                &archive_out,
            )?
            .write_descriptor_owner_private_new(&descriptor_out)?;
        } else {
            // Strict J3 decoding rejects every other tag; never retry after refusal.
            let capsule = j3::Capsule::decode(&capsule)?;
            j3::authenticate_to(
                &backend,
                &e,
                &capsule,
                &mut Cursor::new(&*stream),
                &archive_out,
            )?
            .write_descriptor_owner_private_new(&descriptor_out)?;
        }
    }
    need(
        before.as_slice() == read(&backend_path, 234)?.as_slice(),
        Error::Storage,
    )?;
    Ok(role)
}
fn main() {
    std::panic::set_hook(Box::new(|_| eprintln!("S17_ARCHIVE_OWNER_PANIC")));
    let before = metrics();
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
        let mut args = std::env::args_os().skip(1);
        let request = PathBuf::from(args.next().ok_or(Error::Encoding)?);
        need(args.next().is_none(), Error::Encoding)?;
        run(&read(&request, REQUEST_CAP)?)
    })
    .unwrap_or(Err(Error::Storage));
    let after = metrics();
    let keygens = after.root_keygen.checked_sub(before.root_keygen);
    let unchanged = match result.as_ref() {
        Ok(1) => keygens == Some(1),
        Ok(_) => keygens == Some(0),
        Err(_) => true,
    } && after.native_keygen == before.native_keygen
        && after.delivery_keygen == before.delivery_keygen;
    match if unchanged {
        result
    } else {
        Err(Error::Completeness)
    } {
        Ok(role) => println!("S17_ARCHIVE_OWNER_COMPLETE={role}"),
        Err(error) => {
            let class = match error {
                Error::Storage => 1,
                Error::Bounds => 2,
                Error::Encoding => 3,
                Error::Context | Error::Domain => 4,
                Error::Completeness => 5,
                Error::CapsuleAuthentication | Error::HpkeAuthentication => 6,
                Error::Permission => 7,
                _ => 8,
            };
            println!("S17_ARCHIVE_OWNER_REFUSED_CLASS={class}");
            std::process::exit(10);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn s18_selected_intent_rejects_legacy_unknown_and_truncated_profiles() {
        let mut plain = b"PNDRPUBI\x02".to_vec();
        plain.extend(S18_CAPACITY_ID);
        assert!(selected_intent_profile(&plain).is_ok());
        assert!(selected_intent_profile(&plain[..40]).is_err());
        plain[8] = 1;
        assert!(selected_intent_profile(&plain).is_err());
        plain[8] = 2;
        plain[9] ^= 1;
        assert!(selected_intent_profile(&plain).is_err());
    }

    #[test]
    fn foreign_roles_and_paths_refuse_before_owner_access() {
        for tag in [S25_J4_TAG, S25_J5_TAG, S25_J6_TAG] {
            for role in [0, 1, 4, 5, 6, 7, 8, 9, 255] {
                let mut raw = tag.to_vec();
                raw.push(role);
                assert!(matches!(run(&raw), Err(Error::Permission)));
            }
        }
        for root in ROOTS {
            let path = PathBuf::from(root).join("private/owner");
            assert_eq!(
                j4_scope(&[&path]).is_ok(),
                root == S25_ROOT || root == S26_ROOT || root == S28_ROOT || root == S28_SECOND_ROOT
            );
        }
        for tag in [TAG, S18_TAG] {
            for role in [0, 9, 255] {
                let mut raw = tag.to_vec();
                raw.push(role);
                assert!(matches!(run(&raw), Err(Error::Permission)));
            }
        }
        assert!(inside(Path::new("/tmp/owner")).is_err());
        assert!(
            inside(Path::new(
                "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S18/resumption-01/owner"
            ))
            .is_err()
        );
        for root in ROOTS {
            assert!(inside(Path::new(&format!("{root}/../outside"))).is_err());
            assert!(inside(Path::new(&format!("{root}/private/owner"))).is_ok());
            assert!(inside(Path::new(&format!("{root}-other/private/owner"))).is_err());
        }
    }
    #[test]
    fn delivery_record_binds_original_context_generation_and_actual_key() {
        use cec_crypto::pndr_nd1::{Context, Purpose};
        let e = Enrollment {
            network: [1; 32],
            config: [2; 32],
            profile: [3; 32],
            genesis: [4; 32],
            vault: [5; 32],
        };
        let context = |purpose, generation| {
            Context::new(
                e.network, e.config, e.profile, e.genesis, purpose, 1, generation,
            )
            .expect("PUBLIC_CONTEXT")
        };
        let mut raw = Zeroizing::new(b"PNDRS17K\x01".to_vec());
        raw.extend_from_slice(&context(Purpose::Note, 1).encode());
        raw.extend_from_slice(&context(Purpose::LaterReference, 1).encode());
        raw.extend([9; 32]);
        let key = pndr_private::nd1::DeliveryKey::from_seed([9; 32]).expect("DISPOSABLE_KEY");
        assert_eq!(
            delivery_record(&raw, &e).expect("VALID_RECORD"),
            key.public_key()
        );
        let foreign = Enrollment {
            config: [7; 32],
            ..e.clone()
        };
        assert!(matches!(
            delivery_record(&raw, &foreign),
            Err(Error::Context)
        ));
        let start = 9 + cec_crypto::pndr_nd1::INFO_LEN;
        raw[start..start + cec_crypto::pndr_nd1::INFO_LEN]
            .copy_from_slice(&context(Purpose::LaterReference, 2).encode());
        assert!(matches!(delivery_record(&raw, &e), Err(Error::Context)));
        assert!(matches!(
            delivery_record(&raw[..raw.len() - 1], &e),
            Err(Error::Encoding)
        ));
    }
}
