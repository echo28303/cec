//! One canonical native-approved disclosure delivered to the compiled CLI.
//! The inherited channel contains selected DATA, never session or grant authority.
use crate::{
    WalletError,
    pndr_disclosure::{DisclosureExport, DisclosureSelector},
    pndr_envelope::PinnedWorker,
};
use serde::{Deserialize, Serialize};
use std::{
    io::{Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::{fs::MetadataExt, net::UnixStream, process::CommandExt},
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, WalletError>;
const SCHEMA: &str = "cec-native-approved-disclosure-cli-v1";
const MAX_FRAME: usize = 32 * 1024;
/// Open immutable executable selected from the caller's independent role manifest.
/// This capability conveys no wallet authorization or selected receipt.
pub struct CompiledDisclosureCli(PinnedWorker);
impl CompiledDisclosureCli {
    pub fn pin(path: &Path, expected_sha256: [u8; 32]) -> Result<Self> {
        PinnedWorker::pin(path, expected_sha256)
            .map(Self)
            .map_err(|_| WalletError::Artifact)
    }
    pub(crate) fn publish(
        &self,
        destination: &Path,
        parent_identity: (u64, u64),
        export: DisclosureExport,
        deadline: Instant,
    ) -> Result<()> {
        if deadline <= Instant::now() {
            return Err(WalletError::RecoveryGuarded);
        }
        let selector = export.selector.clone();
        let digest = export.preview_digest;
        let envelope = ApprovedReceipt {
            schema: SCHEMA.into(),
            destination: destination.into(),
            parent_device: parent_identity.0,
            parent_inode: parent_identity.1,
            export,
        };
        let raw = Zeroizing::new(serde_json::to_vec(&envelope).map_err(|_| WalletError::Artifact)?);
        if raw.len() > MAX_FRAME {
            return Err(WalletError::Limit);
        }
        let (mut coordinator, child_input) = UnixStream::pair().map_err(|_| WalletError::Io)?;
        coordinator
            .set_write_timeout(Some(
                deadline
                    .saturating_duration_since(Instant::now())
                    .min(Duration::from_secs(1)),
            ))
            .map_err(|_| WalletError::Io)?;
        // Keep the executable above stdio even if the caller started with a
        // vacant stdin/stdout descriptor. This duplicates the already pinned inode.
        let duplicate =
            unsafe { libc::fcntl(self.0.executable().as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3) };
        if duplicate < 0 {
            return Err(WalletError::Io);
        }
        let executable = unsafe { OwnedFd::from_raw_fd(duplicate) };
        let executable_fd = executable.as_raw_fd();
        let mut command = Command::new(format!("/proc/self/fd/{executable_fd}"));
        let (source, id) = match &selector {
            DisclosureSelector::Incoming { transaction_id, .. } => {
                ("incoming", hex::encode(transaction_id))
            }
            DisclosureSelector::Outgoing { workflow_id, .. } => {
                ("outgoing", hex::encode(workflow_id))
            }
        };
        let input: OwnedFd = child_input.into();
        command
            .args([
                "disclosure-export",
                "--coordinator-fd",
                "0",
                "--source",
                source,
                "--id",
                &id,
                "--output-index",
                &selector.output_index().to_string(),
                "--include-change",
                if selector.include_change() {
                    "true"
                } else {
                    "false"
                },
                "--preview-digest",
                &hex::encode(digest),
                "--out",
            ])
            .arg(destination)
            .env_clear()
            .stdin(Stdio::from(input))
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        // Only stdin and the independently pinned executable survive exec.
        unsafe {
            command.pre_exec(move || {
                libc::umask(0o077);
                let limit = libc::rlimit {
                    rlim_cur: 0,
                    rlim_max: 0,
                };
                if libc::setrlimit(libc::RLIMIT_CORE, &limit) != 0
                    || libc::close_range(3, u32::MAX, libc::CLOSE_RANGE_CLOEXEC as libc::c_int) != 0
                    || libc::fcntl(executable_fd, libc::F_SETFD, 0) < 0
                {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = OwnedCli(command.spawn().map_err(|_| WalletError::Io)?);
        // Once the original export was consumed, every delivery/write failure is
        // uncertain. No alternate exporter or second grant is attempted here.
        coordinator
            .write_all(&raw)
            .and_then(|_| coordinator.shutdown(std::net::Shutdown::Write))
            .map_err(|_| WalletError::PersistenceUncertain)?;
        loop {
            if let Some(status) = child
                .0
                .try_wait()
                .map_err(|_| WalletError::PersistenceUncertain)?
            {
                return if status.success() && Instant::now() <= deadline {
                    Ok(())
                } else {
                    Err(WalletError::PersistenceUncertain)
                };
            }
            if Instant::now() >= deadline {
                return Err(WalletError::PersistenceUncertain);
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}
struct OwnedCli(Child);
impl Drop for OwnedCli {
    fn drop(&mut self) {
        if self.0.try_wait().ok().flatten().is_none() {
            let _ = self.0.kill();
        }
        let _ = self.0.wait();
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ApprovedReceipt {
    schema: String,
    destination: PathBuf,
    parent_device: u64,
    parent_inode: u64,
    export: DisclosureExport,
}
impl ApprovedReceipt {
    fn matches(
        &self,
        selector: &DisclosureSelector,
        digest: &[u8; 32],
        destination: &Path,
    ) -> bool {
        self.schema == SCHEMA
            && self.destination == destination
            && self.export.valid_for(selector, digest)
    }
    fn publish(
        self,
        selector: &DisclosureSelector,
        digest: &[u8; 32],
        destination: &Path,
    ) -> Result<()> {
        if !self.matches(selector, digest, destination) {
            return Err(WalletError::RecoveryGuarded);
        }
        let parent = destination.parent().ok_or(WalletError::Permissions)?;
        let metadata = std::fs::symlink_metadata(parent).map_err(|_| WalletError::Permissions)?;
        if metadata.dev() != self.parent_device || metadata.ino() != self.parent_inode {
            return Err(WalletError::Permissions);
        }
        crate::runtime_client::PrivateBinaryOutput::write_captured(
            destination,
            &self.export.record,
            (self.parent_device, self.parent_inode),
        )
        .map_err(|_| WalletError::PersistenceUncertain)
    }
}
/// Only the compiled CLI consumes this inherited Unix socket at stdin. Kernel
/// credentials bind its connected peer to the actual native parent process.
pub(crate) fn consume_stdin(
    selector: DisclosureSelector,
    digest: [u8; 32],
    destination: &Path,
) -> Result<()> {
    // Duplicate only the inherited descriptor; a closed/non-socket stdin refuses.
    let duplicate = unsafe { libc::fcntl(0, libc::F_DUPFD_CLOEXEC, 3) };
    if duplicate < 0 {
        return Err(WalletError::RecoveryGuarded);
    }
    // SAFETY: fcntl returned one new owned live descriptor.
    let stream = unsafe { UnixStream::from_raw_fd(duplicate) };
    authenticate_coordinator(&stream, unsafe { libc::getppid() })?;
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(|_| WalletError::Io)?;
    let mut raw = Zeroizing::new(Vec::new());
    stream
        .take(MAX_FRAME as u64 + 1)
        .read_to_end(&mut raw)
        .map_err(|_| WalletError::Io)?;
    if raw.len() > MAX_FRAME {
        return Err(WalletError::Limit);
    }
    let envelope: ApprovedReceipt =
        serde_json::from_slice(&raw).map_err(|_| WalletError::Artifact)?;
    envelope.publish(&selector, &digest, destination)
}
fn authenticate_coordinator(stream: &UnixStream, parent: libc::pid_t) -> Result<()> {
    let mut credentials = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let checked = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut credentials as *mut libc::ucred).cast(),
            &mut length,
        )
    };
    if checked != 0
        || length as usize != std::mem::size_of::<libc::ucred>()
        || credentials.uid != unsafe { libc::geteuid() }
        || credentials.pid != parent
    {
        return Err(WalletError::RecoveryGuarded);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::DirBuilderExt;
    #[test]
    fn coordinator_channel_checks_actual_kernel_peer_and_exact_receipt_destination() {
        let (left, _right) = UnixStream::pair().unwrap();
        assert!(authenticate_coordinator(&left, std::process::id() as libc::pid_t).is_ok());
        assert!(authenticate_coordinator(&left, std::process::id() as libc::pid_t + 1).is_err());
        let root =
            std::env::temp_dir().join(format!("cec-disclosure-cli-{}-{}", std::process::id(), {
                use rand_core::RngCore;
                rand_core::OsRng.next_u64()
            }));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .unwrap();
        let root = root.canonicalize().unwrap();
        let destination = root.join("receipt.cec");
        let meta = std::fs::symlink_metadata(&root).unwrap();
        let record = cec_disclosure::SelectedOutputDisclosureV1 {
            context: cec_nam::operation::Context {
                bootstrap: [1; 32],
                genesis: [2; 32],
                proof: [3; 32],
                policy: [4; 32],
            },
            transaction: [5; 32],
            output_index: 0,
            opening: cec_nam::note::Opening {
                asset: cec_nam::note::NATIVE,
                amount: 40,
                owner: cec_nam::note::FieldBytes::new(
                    crate::nam_owner_from_seed(&[6; 32]).unwrap(),
                )
                .unwrap(),
                rho: cec_nam::note::FieldBytes::new([7; 32]).unwrap(),
            },
        }
        .encode()
        .unwrap();
        let selector = DisclosureSelector::Incoming {
            transaction_id: [5; 32],
            output_index: 0,
            include_change: false,
        };
        let envelope = || ApprovedReceipt {
            schema: SCHEMA.into(),
            destination: destination.clone(),
            parent_device: meta.dev(),
            parent_inode: meta.ino(),
            export: DisclosureExport {
                selector: selector.clone(),
                preview_digest: [9; 32],
                record: record.to_vec(),
            },
        };
        assert!(
            envelope()
                .publish(&selector, &[8; 32], &destination)
                .is_err()
        );
        assert!(
            envelope()
                .publish(&selector, &[9; 32], &root.join("different.cec"))
                .is_err()
        );
        let mut changed = selector.clone();
        if let DisclosureSelector::Incoming { output_index, .. } = &mut changed {
            *output_index = 1;
        }
        assert!(
            envelope()
                .publish(&changed, &[9; 32], &destination)
                .is_err()
        );
        let mut wrong_parent = envelope();
        wrong_parent.parent_inode ^= 1;
        assert!(
            wrong_parent
                .publish(&selector, &[9; 32], &destination)
                .is_err()
        );
        assert!(!destination.exists());
        envelope()
            .publish(&selector, &[9; 32], &destination)
            .unwrap();
        assert_eq!(std::fs::read(&destination).unwrap(), record.as_slice());
        assert!(
            envelope()
                .publish(&selector, &[9; 32], &destination)
                .is_err()
        );
        std::fs::remove_file(destination).unwrap();
        std::fs::remove_dir(root).unwrap();
    }
}
