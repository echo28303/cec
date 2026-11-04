//! S17/S18 J3 and explicitly selected S25 J4/J5/J6 original-kit archive transport.
//! Providers receive only
//! the resulting hybrid capsule and stream, never this worker or its backend.
use pndr_private::authority_vault::{
    recovery_contents::financial_journal::{
        joint_v3 as j3, joint_v4 as j4, joint_v5 as j5, joint_v6 as j6, s28_local_v1 as s28,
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

const NAM_S07_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-NAM/S07/run-03";
const NAM_S08_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-s08-dpos-i1-source/.local/CEC-NAM/S08/integration-run-01";
const NAM_S08_SECOND_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-s08-dpos-i1-source/.local/CEC-NAM/S08/integration-run-02";
const NAM_S09_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-NAM/S09/run-01";
const NAM_S10_PREFLIGHT_ROOT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-NAM/S10/preflight-03";
const NAM_S10_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-NAM/S10/run-01";
const DPOS_I5_ROOT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source/.local/CEC-DPoS/S04-I5/run-r3-01";
const DPOS_P6_ROOT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source/.local/CEC-DPoS/S05-P6/run-01";
const DPOS_P7_ROOT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source/.local/CEC-DPoS/S05-P7/run-01";
const DPOS_P9_ROOT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source/.local/CEC-DPoS/S05-P9/run-01";
const DPOS_P10_ROOT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source/.local/CEC-DPoS/S05-P10/run-04";
const DPOS_P11_ROOT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source/.local/CEC-DPoS/S05-P11/run-01";
const ROOTS: [&str; 30] = [
    "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S17/attempt-01",
    "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S17/resumption-01",
    "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S18/attempt-01",
    "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S18/attempt-02",
    "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S19/attempt-01",
    "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S23/attempt-01",
    "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S25/attempt-01/offline",
    NAM_S07_ROOT,
    NAM_S08_ROOT,
    NAM_S08_SECOND_ROOT,
    NAM_S09_ROOT,
    NAM_S10_PREFLIGHT_ROOT,
    NAM_S10_ROOT,
    DPOS_I5_ROOT,
    DPOS_P6_ROOT,
    DPOS_P7_ROOT,
    DPOS_P9_ROOT,
    DPOS_P10_ROOT,
    DPOS_P11_ROOT,
    S26_ROOT,
    S28_ROOT,
    S28_SECOND_ROOT,
    S28_THIRD_ROOT,
    S28_FOURTH_ROOT,
    S28_OFFLINE_ROOT,
    S29_ROOT,
    S29_SECOND_ROOT,
    S30_ROOT,
    S30_OPPOSITE_ROOT,
    S30_MISSING_ROOT,
];
const S26_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S26/attempt-01";
const S28_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S28/run-01";
const S28_SECOND_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S28/run-02";
const S28_THIRD_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S28/run-03";
const S28_FOURTH_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S28/run-04";
const S28_OFFLINE_ROOT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S28/capacity-recovery-01/offline";
const S29_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S29/run-01";
const S29_SECOND_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S29/run-02";
const S30_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S30/run-01";
const S30_OPPOSITE_ROOT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S30/check-b-absent-02";
const S30_MISSING_ROOT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S30/check-r2-01";
const S28_LOCAL_TAG: &[u8] = b"PNDRS17A\x06";
const DPOS_I5_TAG: &[u8] = b"PNDRS17A\x07";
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
fn s28_scope(paths: &[&Path]) -> Result<()> {
    let roots = [
        NAM_S07_ROOT,
        NAM_S08_ROOT,
        NAM_S08_SECOND_ROOT,
        NAM_S09_ROOT,
        NAM_S10_PREFLIGHT_ROOT,
        NAM_S10_ROOT,
        DPOS_I5_ROOT,
        DPOS_P6_ROOT,
        DPOS_P7_ROOT,
        DPOS_P9_ROOT,
        DPOS_P10_ROOT,
        DPOS_P11_ROOT,
        S28_THIRD_ROOT,
        S28_FOURTH_ROOT,
        S28_OFFLINE_ROOT,
        S29_ROOT,
        S29_SECOND_ROOT,
        S30_ROOT,
        S30_OPPOSITE_ROOT,
        S30_MISSING_ROOT,
    ];
    let selected = roots
        .iter()
        .find(|root| paths.first().is_some_and(|path| path.starts_with(root)))
        .ok_or(Error::Permission)?;
    for path in paths {
        inside(path)?;
        need(path.starts_with(selected), Error::Permission)?;
    }
    Ok(())
}
fn selected_s28_intent_profile(plain: &[u8]) -> Result<()> {
    selected_local_intent_profile(plain, pndr_private::s28_capacity::S28Local::identity())
}
fn selected_local_intent_profile(plain: &[u8], expected: [u8; 32]) -> Result<()> {
    let i5 = expected == pndr_private::s28_capacity::DposI5Local::identity();
    need(
        i5 || expected == pndr_private::s28_capacity::S28Local::identity(),
        Error::Context,
    )?;
    let tag: &[u8] = if i5 { b"PNDRPUBI\x04" } else { b"PNDRPUBI\x03" };
    need(
        plain.starts_with(tag) && plain.get(9..41) == Some(expected.as_slice()),
        Error::Context,
    )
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
        raw.len() == 9 + INFO_LEN + 64 && raw.starts_with(b"PNDRNAMK\x01"),
        Error::Encoding,
    )?;
    let note = Context::decode(&raw[9..9 + INFO_LEN]).map_err(|_| Error::Encoding)?;
    need(
        note.network() == e.network
            && note.config() == e.config
            && note.profile() == e.profile
            && note.genesis() == e.genesis
            && note.purpose() == Purpose::Delivery,
        Error::Context,
    )?;
    let owner = raw[9 + INFO_LEN..9 + INFO_LEN + 32]
        .try_into()
        .map_err(|_| Error::Encoding)?;
    cec_nam::note::FieldBytes::new(owner).map_err(|_| Error::Encoding)?;
    let seed = raw[9 + INFO_LEN + 32..]
        .try_into()
        .map_err(|_| Error::Encoding)?;
    let key = pndr_private::nd1::DeliveryKey::from_seed(seed).map_err(|_| Error::Key)?;
    Ok(key.public_key().to_vec())
}
fn run(raw: &[u8]) -> Result<u8> {
    let mut r = Request { bytes: raw, at: 0 };
    let tag = r.take(TAG.len())?;
    need(
        tag == TAG
            || tag == S18_TAG
            || tag == S25_J4_TAG
            || tag == S25_J5_TAG
            || tag == S25_J6_TAG
            || tag == S28_LOCAL_TAG
            || tag == DPOS_I5_TAG,
        Error::Encoding,
    )?;
    let i5 = tag == DPOS_I5_TAG;
    let local = tag == S28_LOCAL_TAG || i5;
    let capacity = if i5 {
        pndr_private::s28_capacity::DposI5Local::identity()
    } else {
        pndr_private::s28_capacity::S28Local::identity()
    };
    let j4 = tag == S25_J4_TAG;
    let j5 = tag == S25_J5_TAG;
    let j6 = tag == S25_J6_TAG;
    let s18 = tag == S18_TAG;
    let role = r.take(1)?[0];
    need(
        matches!(role, 1..=8)
            && (!(j4 || j5 || j6) || matches!(role, 2 | 3))
            && (!local || matches!(role, 2 | 3 | 4 | 5)),
        Error::Permission,
    )?;
    let original_path = r.path()?;
    let backend_path = r.path()?;
    if local {
        need(
            i5 == (original_path.starts_with(NAM_S10_PREFLIGHT_ROOT)
                || original_path.starts_with(NAM_S10_ROOT)
                || original_path.starts_with(DPOS_I5_ROOT)
                || original_path.starts_with(DPOS_P6_ROOT)
                || original_path.starts_with(DPOS_P7_ROOT)
                || original_path.starts_with(DPOS_P9_ROOT)
                || original_path.starts_with(DPOS_P10_ROOT)
                || original_path.starts_with(DPOS_P11_ROOT)),
            Error::Context,
        )?;
    }
    if j4 || j5 || j6 {
        j4_scope(&[&original_path, &backend_path])?;
    }
    // S28 binds the maintained current enrollment to its actual signed kit and
    // configurations. A request tag/root name cannot widen parser authority.
    let local_authority = if local {
        let path = r.path()?;
        let kit = r.path()?;
        let config_a = r.path()?;
        let config_b = r.path()?;
        s28_scope(&[
            &original_path,
            &backend_path,
            &path,
            &kit,
            &config_a,
            &config_b,
        ])?;
        Some((path, kit, [config_a, config_b]))
    } else {
        None
    };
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
    if let Some((current_enrollment, kit, configs)) = &local_authority {
        let current_enrollment = read(current_enrollment, 16384)?;
        let kit = read(kit, 16384)?;
        let config_a = read(&configs[0], 16384)?;
        let config_b = read(&configs[1], 16384)?;
        let mut original_bytes = [0u8; 160];
        for (slot, field) in [e.network, e.config, e.profile, e.genesis, e.vault]
            .iter()
            .enumerate()
        {
            original_bytes[slot * 32..(slot + 1) * 32].copy_from_slice(field);
        }
        // Static signed profile/config authority only. Actual provider admission
        // independently enforces current time, funding and remaining capacity.
        pndr_private::s28_grant::verify_local_archive_authority(
            &original_bytes,
            &current_enrollment,
            &kit,
            [&config_a, &config_b],
            capacity,
        )
        .map_err(|_| Error::Context)?;
    }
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
        if local {
            s28_scope(&[&original_path, &input, &output])?;
        }
        if role == 4 {
            let plain = read(
                &input,
                if local {
                    pndr_private::s28_capacity::S28Local::CONTROL_PLAINTEXT_BYTES
                } else if s18 {
                    S18_CONTROL_PLAIN_CAP
                } else {
                    32768
                },
            )?;
            if local {
                if i5 {
                    selected_local_intent_profile(&plain, capacity)?;
                } else {
                    selected_s28_intent_profile(&plain)?;
                }
            } else if s18 {
                selected_intent_profile(&plain)?;
            }
            let cipher = if local {
                backend.seal_owner_coordinator_packet_s28_local_v1(0, &plain)?
            } else if s18 {
                backend.seal_owner_coordinator_packet_s18(0, &plain)?
            } else {
                backend.seal_owner_coordinator_packet(0, &plain)?
            };
            write(&output, &cipher)?;
        } else {
            let cipher = read(
                &input,
                if local {
                    pndr_private::s28_capacity::S28Local::CONTROL_SEALED_BYTES
                } else {
                    65536
                },
            )?;
            let plain = if local {
                backend.open_owner_coordinator_packet_s28_local_v1(0, &cipher)?
            } else if s18 {
                backend.open_owner_coordinator_packet_s18(0, &cipher)?
            } else {
                backend.open_owner_coordinator_packet(0, &cipher)?
            };
            if local {
                if i5 {
                    selected_local_intent_profile(&plain, capacity)?;
                } else {
                    selected_s28_intent_profile(&plain)?;
                }
            } else if s18 {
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
        if local {
            s28_scope(&[
                &original_path,
                &descriptor,
                &archive,
                &capsule_out,
                &stream_out,
            ])?;
        }
        need(capsule_out != stream_out, Error::Context)?;
        absent(&capsule_out)?;
        absent(&stream_out)?;
        let d = read(&descriptor, 4096)?;
        if local {
            s28::check_descriptor(&d, &e)?;
        }
        let archive = read(
            &archive,
            if local {
                s28::STREAM_CAP
            } else if j6 {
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
        let capsule = if local {
            s28::seal_archive(
                &backend.sealing_grant()?,
                &d,
                &mut Cursor::new(&*archive),
                &mut stream,
            )?
            .0
            .encode()?
        } else if j6 {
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
                <= if local {
                    s28::SEALED_CAP as usize
                } else if j6 {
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
        if local {
            s28_scope(&[
                &original_path,
                &capsule,
                &stream,
                &archive_out,
                &descriptor_out,
            ])?;
        }
        need(archive_out != descriptor_out, Error::Context)?;
        absent(&archive_out)?;
        absent(&descriptor_out)?;
        let capsule = read(&capsule, 5623)?;
        if local {
            // Reject a foreign root codec before allocating its large stream.
            let _ = s28::Capsule::decode(&capsule)?;
        }
        let stream = read(
            &stream,
            if local {
                s28::SEALED_CAP as usize
            } else if j6 {
                j6::SEALED_CAP as usize
            } else if j5 {
                j5::SEALED_CAP as usize
            } else {
                STREAM_CAP
            },
        )?;
        if local {
            let capsule = s28::Capsule::decode(&capsule)?;
            s28::authenticate_to(
                &backend,
                &e,
                &capsule,
                &mut Cursor::new(&*stream),
                &archive_out,
            )?
            .write_descriptor_owner_private_new(&descriptor_out)?;
        } else if j6 && capsule.starts_with(b"PNDRS12R\x06") {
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
    fn nam_s10_archive_scope_binds_exact_fixture_and_current_capacity() {
        for root in [NAM_S10_PREFLIGHT_ROOT, NAM_S10_ROOT] {
            let root = Path::new(root);
            for owner in ["p", "q", "r"] {
                let original = root.join("w").join(owner).join("original");
                let backend = root.join("w").join(owner).join("recovery-backend");
                let enrollment = root.join(owner).join("enrollment");
                assert!(s28_scope(&[&original, &backend, &enrollment]).is_ok());
                assert!(j4_scope(&[&original]).is_err());
                let foreign = Path::new(if root == Path::new(NAM_S10_ROOT) {
                    NAM_S10_PREFLIGHT_ROOT
                } else {
                    NAM_S10_ROOT
                })
                .join("w/p/original");
                assert!(s28_scope(&[&original, &foreign]).is_err());
                // A predecessor S28 tag cannot select I5 capacity by path alone.
                let mut request = S28_LOCAL_TAG.to_vec();
                request.push(2);
                for path in [&original, &backend] {
                    let bytes = path.as_os_str().as_encoded_bytes();
                    request.extend((bytes.len() as u32).to_be_bytes());
                    request.extend(bytes);
                }
                assert!(matches!(run(&request), Err(Error::Context)));
            }
            for path in [
                root.join("w/p/../q/original"),
                PathBuf::from(format!("{}-other/w/p/original", root.display())),
                root.parent().unwrap().join("run-02/w/p/original"),
                root.parent().unwrap().join("preflight-01/w/p/original"),
                root.parent().unwrap().join("preflight-02/w/p/original"),
                root.parent().unwrap().join("preflight-04/w/p/original"),
            ] {
                assert!(inside(&path).is_err());
                assert!(s28_scope(&[&path]).is_err());
            }
        }
    }
    #[test]
    fn i5_shared_control_primitive_requires_distinct_plaintext_profile() {
        let selected = pndr_private::s28_capacity::DposI5Local::identity();
        let old = pndr_private::s28_capacity::S28Local::identity();
        let mut plain = b"PNDRPUBI\x04".to_vec();
        plain.extend(selected);
        assert!(selected_local_intent_profile(&plain, selected).is_ok());
        assert!(selected_s28_intent_profile(&plain).is_err());
        assert!(selected_local_intent_profile(&plain, old).is_err());
        plain[8] = 3;
        assert!(selected_local_intent_profile(&plain, selected).is_err());
        plain[9..41].copy_from_slice(&old);
        assert!(selected_s28_intent_profile(&plain).is_ok());
        assert!(selected_local_intent_profile(&plain, selected).is_err());
    }

    #[test]
    fn p10_archive_scope_is_exact_and_preserves_local_codec_roles() {
        let root = Path::new(DPOS_P10_ROOT);
        let original = root.join("w/operator/original");
        let imported = root.join("restored/operator/original-inputs/original");
        let provider = root.join("p/enrollment");
        for source in [&original, &imported] {
            assert!(inside(source).is_ok());
            assert!(s28_scope(&[source, &provider]).is_ok());
        }
        for other in [
            root.parent().unwrap().join("run-01/w/operator/original"),
            root.parent().unwrap().join("run-02/w/operator/original"),
            root.parent().unwrap().join("run-03/w/operator/original"),
            root.parent().unwrap().join("run-05/w/operator/original"),
            root.join("w/operator/../original"),
            PathBuf::from(format!("{DPOS_P10_ROOT}-other/w/operator/original")),
        ] {
            assert!(inside(&other).is_err());
            assert!(s28_scope(&[&other]).is_err());
        }
        assert!(s28_scope(&[&original, &Path::new(DPOS_P9_ROOT).join("p/enrollment")]).is_err());
        for tag in [S28_LOCAL_TAG, DPOS_I5_TAG] {
            let mut request = tag.to_vec();
            request.push(1);
            assert!(matches!(run(&request), Err(Error::Permission)));
        }
    }

    #[test]
    fn p11_archive_scope_preserves_same_root_and_codec_boundaries() {
        let root = Path::new(DPOS_P11_ROOT);
        let original = root.join("w/operator/original");
        let imported = root.join("restored/operator/original-inputs/original");
        let provider = root.join("p/enrollment");
        for source in [&original, &imported] {
            assert!(inside(source).is_ok());
            assert!(s28_scope(&[source, &provider]).is_ok());
        }
        for other in [
            root.parent().unwrap().join("run-02/w/operator/original"),
            root.parent().unwrap().join("run-03/w/operator/original"),
            root.join("w/operator/../original"),
            PathBuf::from(format!("{DPOS_P11_ROOT}-other/w/operator/original")),
        ] {
            assert!(inside(&other).is_err());
            assert!(s28_scope(&[&other]).is_err());
        }
        assert!(s28_scope(&[&original, &Path::new(DPOS_P10_ROOT).join("p/enrollment")]).is_err());
        for tag in [S28_LOCAL_TAG, DPOS_I5_TAG] {
            let mut request = tag.to_vec();
            request.push(1);
            assert!(matches!(run(&request), Err(Error::Permission)));
        }
    }

    /// An actual hash-pinned executable sees only synthetic private backend data
    /// under the exact P11 paths. The mount overlay leaves the real prospective
    /// restore destination absent, and hides every retained native fixture.
    #[test]
    #[ignore = "requires CEC_P11_ARCHIVE_WORKER, CEC_P11_ARCHIVE_WORKER_SHA256 and bubblewrap"]
    fn p11_frozen_binary_accepts_original_and_imported_namespaces_and_refuses_substitution() {
        use sha2::{Digest, Sha256};
        use std::{os::unix::fs::DirBuilderExt, process::Command, time::SystemTime};
        let worker =
            PathBuf::from(std::env::var_os("CEC_P11_ARCHIVE_WORKER").expect("FROZEN_WORKER"));
        let expected = std::env::var("CEC_P11_ARCHIVE_WORKER_SHA256").expect("FROZEN_WORKER_HASH");
        assert!(worker.is_absolute() && worker.canonicalize().unwrap() == worker);
        assert!(!worker.starts_with(Path::new(DPOS_P11_ROOT).parent().unwrap().parent().unwrap()));
        let metadata = fs::symlink_metadata(&worker).unwrap();
        assert!(metadata.is_file() && !metadata.file_type().is_symlink());
        assert_eq!(metadata.uid(), unsafe { libc::geteuid() });
        assert_eq!(metadata.mode() & 0o7777, 0o500);
        assert_eq!(expected.len(), 64);
        assert!(
            expected
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        );
        let check_worker = || {
            assert_eq!(
                Sha256::digest(fs::read(&worker).unwrap())
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<String>(),
                expected
            )
        };
        check_worker();
        let owned = std::env::temp_dir().join(format!(
            "cec-p11-frozen-archive-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::DirBuilder::new().mode(0o700).create(&owned).unwrap();
        assert!(fs::read_dir(&owned).unwrap().next().is_none());
        let shadow = owned.join("run");
        fs::DirBuilder::new().mode(0o700).create(&shadow).unwrap();
        let write_private = |path: &Path, bytes: &[u8]| {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)
                .unwrap();
            file.write_all(bytes).unwrap();
            file.sync_all().unwrap();
        };
        write_private(
            &owned.join("P11-ARCHIVE-PREFLIGHT"),
            b"disposable synthetic backend only\n",
        );
        for path in [
            "w",
            "w/operator",
            "restored",
            "restored/operator",
            "restored/operator/original-inputs",
        ] {
            fs::DirBuilder::new()
                .mode(0o700)
                .create(shadow.join(path))
                .unwrap();
        }
        let root = Path::new(DPOS_P11_ROOT);
        let encode = |tag: &[u8], role: u8, paths: &[&Path]| {
            let mut raw = tag.to_vec();
            raw.push(role);
            for path in paths {
                let bytes = path.to_str().unwrap().as_bytes();
                raw.extend((bytes.len() as u32).to_be_bytes());
                raw.extend(bytes);
            }
            raw
        };
        let invoke = |name: &str, raw: &[u8]| {
            write_private(&shadow.join(name), raw);
            check_worker();
            let output = Command::new("bwrap")
                .args([
                    "--ro-bind",
                    "/",
                    "/",
                    "--dev",
                    "/dev",
                    "--proc",
                    "/proc",
                    "--unshare-user",
                    "--die-with-parent",
                    "--tmpfs",
                ])
                .arg(root.parent().unwrap().parent().unwrap())
                .arg("--dir")
                .arg(root.parent().unwrap())
                .arg("--dir")
                .arg(root)
                .arg("--bind")
                .arg(&shadow)
                .arg(root)
                .arg(&worker)
                .arg(root.join(name))
                .output()
                .expect("ISOLATED_FROZEN_WORKER");
            check_worker();
            output
        };
        let context = [1u8; 160];
        for (name, relative) in [
            ("original", "w/operator"),
            ("imported", "restored/operator/original-inputs"),
        ] {
            let source = root.join(relative).join("original");
            let backend = root.join(relative).join("software-backend");
            let host_source = shadow.join(relative).join("original");
            write_private(&host_source, &context);
            let enrolled = invoke(
                &format!("{name}-enroll.request"),
                &encode(TAG, 1, &[&source, &backend]),
            );
            assert!(enrolled.status.success(), "ACTUAL_NAMESPACE_ENROLL_REFUSED");
            assert_eq!(enrolled.stdout, b"S17_ARCHIVE_OWNER_COMPLETE=1\n");
            let host_backend = shadow.join(relative).join("software-backend");
            // The host inspects synthetic bytes; no lost-device authority exists.
            let expected_enrollment = enrollment(&context).unwrap();
            SoftwareBackend::read_owner_private(
                &host_backend,
                &expected_enrollment,
                Route::Recovery,
            )
            .expect("GENUINE_BACKEND");
            let before = fs::read(&host_backend).unwrap();
            let public = root.join(relative).join("recovery-public");
            let opened = invoke(
                &format!("{name}-open.request"),
                &encode(TAG, 6, &[&source, &backend, &public]),
            );
            assert!(
                opened.status.success(),
                "ACTUAL_NAMESPACE_BACKEND_OPEN_REFUSED"
            );
            assert_eq!(opened.stdout, b"S17_ARCHIVE_OWNER_COMPLETE=6\n");
            assert!(
                !fs::read(shadow.join(relative).join("recovery-public"))
                    .unwrap()
                    .is_empty()
            );
            let wrong_source = root.join(relative).join("wrong-original");
            let mut wrong = context;
            wrong[0] ^= 1;
            write_private(&shadow.join(relative).join("wrong-original"), &wrong);
            let refused = invoke(
                &format!("{name}-owner.request"),
                &encode(TAG, 6, &[&wrong_source, &backend, &public]),
            );
            assert_eq!(refused.status.code(), Some(10));
            assert_eq!(refused.stdout, b"S17_ARCHIVE_OWNER_REFUSED_CLASS=4\n");
            let role = invoke(
                &format!("{name}-role.request"),
                &encode(DPOS_I5_TAG, 1, &[&source, &backend]),
            );
            assert_eq!(role.status.code(), Some(10));
            assert_eq!(role.stdout, b"S17_ARCHIVE_OWNER_REFUSED_CLASS=7\n");
            let codec = invoke(
                &format!("{name}-codec.request"),
                &encode(S28_LOCAL_TAG, 4, &[&source, &backend]),
            );
            assert_eq!(codec.status.code(), Some(10));
            assert_eq!(codec.stdout, b"S17_ARCHIVE_OWNER_REFUSED_CLASS=4\n");
            for (other, suffix) in [("run-02", ""), ("run-03", ""), ("run-01", "-other")] {
                let foreign = root
                    .parent()
                    .unwrap()
                    .join(format!("{other}{suffix}/w/operator/original"));
                let refused = invoke(
                    &format!("{name}-{other}{suffix}.request"),
                    &encode(TAG, 1, &[&foreign, &backend]),
                );
                assert_eq!(refused.status.code(), Some(10));
                assert_eq!(refused.stdout, b"S17_ARCHIVE_OWNER_REFUSED_CLASS=1\n");
            }
            assert_eq!(
                fs::read(&host_backend).unwrap(),
                before,
                "BACKEND_BYTES_CHANGED"
            );
        }
    }

    /// Run against the exact frozen worker before provider enrollment. The
    /// controller creates the selected mode700 run root first; this test owns
    /// only a disposable child and never opens the financial wallet or providers.
    #[test]
    #[ignore = "requires CEC_P10_ARCHIVE_WORKER and existing selected run root"]
    fn p10_frozen_binary_enrolls_and_refuses_wrong_source_role_and_roots() {
        use std::{os::unix::fs::DirBuilderExt, process::Command};
        let worker =
            PathBuf::from(std::env::var_os("CEC_P10_ARCHIVE_WORKER").expect("FROZEN_WORKER"));
        assert!(worker.is_absolute());
        let root = Path::new(DPOS_P10_ROOT);
        let metadata = fs::symlink_metadata(root).expect("SELECTED_ROOT_EXISTS");
        assert!(metadata.is_dir() && !metadata.file_type().is_symlink());
        assert_eq!(metadata.mode() & 0o7777, 0o700);
        let owned = root.join(format!("worker-preflight-{}", std::process::id()));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&owned)
            .expect("ABSENT_PRIVATE_CHILD");
        let original = owned.join("original");
        let backend = owned.join("backend");
        let context = [1u8; 160];
        write(&original, &context).expect("DISPOSABLE_ORIGINAL");
        let encode = |tag: &[u8], role: u8, paths: &[&Path]| {
            let mut raw = tag.to_vec();
            raw.push(role);
            for path in paths {
                let bytes = path.to_str().unwrap().as_bytes();
                raw.extend((bytes.len() as u32).to_be_bytes());
                raw.extend(bytes);
            }
            raw
        };
        let invoke = |name: &str, raw: &[u8]| {
            let request = owned.join(name);
            write(&request, raw).expect("NEW_PRIVATE_REQUEST");
            Command::new(&worker)
                .arg(request)
                .output()
                .expect("WORKER_PROCESS")
        };
        let enrolled = invoke("enroll.request", &encode(TAG, 1, &[&original, &backend]));
        assert!(enrolled.status.success(), "ACTUAL_ROLE1_ENROLL_REFUSED");
        assert_eq!(enrolled.stdout, b"S17_ARCHIVE_OWNER_COMPLETE=1\n");
        let expected = enrollment(&context).unwrap();
        SoftwareBackend::read_owner_private(&backend, &expected, Route::Recovery)
            .expect("GENUINE_RECOVERY_BACKEND");
        let before = read(&backend, 234).unwrap();
        let repeat = invoke("repeat.request", &encode(TAG, 1, &[&original, &backend]));
        assert_eq!(repeat.status.code(), Some(10));
        assert_eq!(repeat.stdout, b"S17_ARCHIVE_OWNER_REFUSED_CLASS=1\n");
        let wrong_original = owned.join("wrong-original");
        let mut wrong = context;
        wrong[0] ^= 1;
        write(&wrong_original, &wrong).unwrap();
        let wrong_owner = invoke(
            "wrong-owner.request",
            &encode(TAG, 4, &[&wrong_original, &backend]),
        );
        assert_eq!(wrong_owner.status.code(), Some(10));
        assert_eq!(wrong_owner.stdout, b"S17_ARCHIVE_OWNER_REFUSED_CLASS=4\n");
        for (name, path) in [
            (
                "old-root.request",
                root.parent().unwrap().join("run-01/w/operator/original"),
            ),
            (
                "old-run02.request",
                root.parent().unwrap().join("run-02/w/operator/original"),
            ),
            (
                "old-run03.request",
                root.parent().unwrap().join("run-03/w/operator/original"),
            ),
            (
                "foreign-root.request",
                root.parent().unwrap().join("run-05/w/operator/original"),
            ),
        ] {
            let refused = invoke(name, &encode(TAG, 1, &[&path, &backend]));
            assert_eq!(refused.status.code(), Some(10));
            assert_eq!(refused.stdout, b"S17_ARCHIVE_OWNER_REFUSED_CLASS=1\n");
        }
        let role = invoke(
            "wrong-role.request",
            &encode(DPOS_I5_TAG, 1, &[&original, &backend]),
        );
        assert_eq!(role.status.code(), Some(10));
        assert_eq!(role.stdout, b"S17_ARCHIVE_OWNER_REFUSED_CLASS=7\n");
        let codec = invoke(
            "wrong-codec.request",
            &encode(S28_LOCAL_TAG, 4, &[&original, &backend]),
        );
        assert_eq!(codec.status.code(), Some(10));
        assert_eq!(codec.stdout, b"S17_ARCHIVE_OWNER_REFUSED_CLASS=4\n");
        assert!(
            read(&backend, 234).unwrap().as_slice() == before.as_slice(),
            "BACKEND_BYTES_CHANGED"
        );
    }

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
    fn s28_selected_scope_profile_and_roles_fail_closed() {
        let mut plain = b"PNDRPUBI\x03".to_vec();
        plain.extend(pndr_private::s28_capacity::S28Local::identity());
        assert!(selected_s28_intent_profile(&plain).is_ok());
        assert!(selected_s28_intent_profile(&plain[..40]).is_err());
        plain[8] = 2;
        assert!(selected_s28_intent_profile(&plain).is_err());
        for root in [
            NAM_S07_ROOT,
            NAM_S08_ROOT,
            NAM_S08_SECOND_ROOT,
            NAM_S09_ROOT,
            NAM_S10_PREFLIGHT_ROOT,
            NAM_S10_ROOT,
            DPOS_I5_ROOT,
            DPOS_P6_ROOT,
            DPOS_P7_ROOT,
            DPOS_P9_ROOT,
            DPOS_P10_ROOT,
            DPOS_P11_ROOT,
            S28_THIRD_ROOT,
            S28_FOURTH_ROOT,
            S28_OFFLINE_ROOT,
            S29_ROOT,
            S29_SECOND_ROOT,
            S30_ROOT,
            S30_OPPOSITE_ROOT,
            S30_MISSING_ROOT,
        ] {
            assert!(s28_scope(&[&PathBuf::from(root).join("private/input")]).is_ok());
        }
        assert!(
            s28_scope(&[
                &PathBuf::from(DPOS_P7_ROOT).join("private/input"),
                &PathBuf::from(DPOS_P6_ROOT).join("private/output"),
            ])
            .is_err()
        );
        for root in [
            S28_ROOT,
            S28_SECOND_ROOT,
            "/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source/.local/CEC-DPoS/S04-I5/run-01",
            "/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source/.local/CEC-DPoS/S04-I5/run-r1-01",
            "/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source/.local/CEC-DPoS/S04-I5/run-r2-01",
            "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S28/run-05",
            "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S29/run-03",
            "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S30/run-02",
            "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S30/check-b-absent-03",
            "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S30/check-r2-02",
        ] {
            assert!(s28_scope(&[&PathBuf::from(root).join("private/input")]).is_err());
        }
        assert!(
            s28_scope(&[
                &PathBuf::from(S28_THIRD_ROOT).join("a"),
                &PathBuf::from(S28_FOURTH_ROOT).join("b")
            ])
            .is_err()
        );
        assert!(
            s28_scope(&[
                &PathBuf::from(S29_ROOT).join("a"),
                &PathBuf::from(S29_SECOND_ROOT).join("b")
            ])
            .is_err()
        );
        for (left, right) in [
            (S30_ROOT, S30_OPPOSITE_ROOT),
            (S30_OPPOSITE_ROOT, S30_MISSING_ROOT),
            (DPOS_I5_ROOT, NAM_S08_SECOND_ROOT),
        ] {
            assert!(
                s28_scope(&[
                    &PathBuf::from(left).join("a"),
                    &PathBuf::from(right).join("b")
                ])
                .is_err()
            );
        }
        for role in [0, 1, 6, 7, 8, 9, 255] {
            let mut raw = S28_LOCAL_TAG.to_vec();
            raw.push(role);
            assert!(matches!(run(&raw), Err(Error::Permission)));
        }
    }
    #[test]
    fn current_nam_recovery_archive_scope_keeps_original_and_successor_in_one_run() {
        let selected = Path::new(NAM_S09_ROOT);
        let original = selected.join("w/q/original");
        let materialized = selected.join("restored/bob/original-inputs/enrollment");
        let output = selected.join("restored/bob/archive.cipher");
        assert!(s28_scope(&[&original, &materialized, &output]).is_ok());
        assert!(j4_scope(&[&materialized]).is_err());
        for foreign in [
            selected.parent().unwrap().join("run-02/original"),
            selected.join("restored/../original"),
            Path::new(NAM_S08_SECOND_ROOT).join("w/q/original"),
            Path::new(DPOS_P11_ROOT).join("restored/operator/original"),
        ] {
            assert!(s28_scope(&[&materialized, &foreign]).is_err());
        }
        for role in [0, 1, 6, 7, 8, 9, 255] {
            let mut request = S28_LOCAL_TAG.to_vec();
            request.push(role);
            assert!(matches!(run(&request), Err(Error::Permission)));
        }
    }

    #[test]
    fn current_nam_archive_scope_admits_only_original_s07_run() {
        let selected = Path::new(NAM_S07_ROOT);
        let paths = [
            selected.join("alice/original"),
            selected.join("alice/recovery-backend"),
            selected.join("p/enrollment"),
        ];
        assert!(s28_scope(&paths.iter().map(PathBuf::as_path).collect::<Vec<_>>()).is_ok());
        for root in [
            "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-NAM/S06/run-01",
            "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-NAM/S06/run-02",
            "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-NAM/S07/run-01",
            "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-NAM/S07/run-02",
            "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-NAM/S07/run-04",
        ] {
            let foreign = Path::new(root).join("alice/original");
            assert!(inside(&foreign).is_err());
            assert!(s28_scope(&[&foreign]).is_err());
        }
        assert!(s28_scope(&[&paths[0], &Path::new(S28_THIRD_ROOT).join("p/enrollment")]).is_err());
        assert!(s28_scope(&[&selected.join("alice/../original")]).is_err());
    }

    #[test]
    fn current_nam_archive_scope_admits_exact_s08_run_without_mixing() {
        let selected = Path::new(NAM_S08_SECOND_ROOT);
        let paths = [
            selected.join("issuer/original"),
            selected.join("issuer/recovery-backend"),
            selected.join("p/enrollment"),
        ];
        assert!(s28_scope(&paths.iter().map(PathBuf::as_path).collect::<Vec<_>>()).is_ok());
        for foreign in [
            selected
                .parent()
                .unwrap()
                .join("integration-run-03/issuer/original"),
            selected.parent().unwrap().join("issuer/original"),
            PathBuf::from(format!("{NAM_S08_ROOT}-other/issuer/original")),
            PathBuf::from(
                "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-NAM/S08/integration-run-01/issuer/original",
            ),
            selected.join("issuer/../original"),
        ] {
            assert!(inside(&foreign).is_err());
            assert!(s28_scope(&[&foreign]).is_err());
        }
        for foreign in [
            Path::new(NAM_S07_ROOT).join("alice/original"),
            Path::new(NAM_S08_ROOT).join("issuer/original"),
            Path::new(S28_THIRD_ROOT).join("p/enrollment"),
        ] {
            assert!(s28_scope(&[&paths[0], &foreign]).is_err());
            assert!(s28_scope(&[&foreign, &paths[0]]).is_err());
        }
        assert!(j4_scope(&[&paths[0]]).is_err());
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
        let mut raw = Zeroizing::new(b"PNDRNAMK\x01".to_vec());
        raw.extend_from_slice(&context(Purpose::Delivery, 1).encode());
        raw.extend([1; 32]);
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
        raw[9..9 + cec_crypto::pndr_nd1::INFO_LEN]
            .copy_from_slice(&context(Purpose::Recovery, 1).encode());
        assert!(matches!(delivery_record(&raw, &e), Err(Error::Context)));
        assert!(matches!(
            delivery_record(&raw[..raw.len() - 1], &e),
            Err(Error::Encoding)
        ));
    }
}
