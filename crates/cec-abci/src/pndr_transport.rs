//! Bounded owner-only IPC to the source-bound separate-graph coordinator.
//! All returned data is still untrusted until Authority verifies both domains.
use crate::pndr_publication::{Error, Floor, Observation, Publication, Result, Transport};
use cec_core::pndr_publication::{Capacity, Id, NativeBinding};
use std::{
    fs,
    io::{Read, Write},
    os::unix::{
        fs::{FileTypeExt, MetadataExt},
        net::UnixStream,
    },
    path::{Path, PathBuf},
    time::Duration,
};
const REQUEST: &[u8] = b"PNDR-NATIVE-COORD-v1\n";
const RESPONSE: &[u8] = b"PNDR-NATIVE-COORD-RESULT-v1\n";
const MAX_RESPONSE: usize = 65536;
const MAX_REQUEST: usize = 64 * 1024 * 1024 + 32768;
pub struct UnixTransport {
    endpoint: PathBuf,
    capacity: Capacity,
}
impl UnixTransport {
    pub fn new(endpoint: &Path) -> Result<Self> {
        Self::new_for_capacity(endpoint, Capacity::Legacy)
    }
    pub fn new_for_capacity(endpoint: &Path, capacity: Capacity) -> Result<Self> {
        validate_endpoint(endpoint)?;
        Ok(Self {
            endpoint: endpoint.to_path_buf(),
            capacity,
        })
    }
    fn request(&self, op: u8, body: &[u8]) -> Result<Vec<u8>> {
        validate_endpoint(&self.endpoint)?;
        if body.len() > MAX_REQUEST {
            return Err(Error::Protocol);
        }
        let mut stream = UnixStream::connect(&self.endpoint).map_err(|_| Error::Unavailable)?;
        stream
            .set_read_timeout(Some(Duration::from_secs(600)))
            .map_err(|_| Error::Io)?;
        stream
            .set_write_timeout(Some(Duration::from_secs(600)))
            .map_err(|_| Error::Io)?;
        let ambiguous = || {
            if op == 3 || op == 17 {
                Error::UnknownDecision
            } else {
                Error::Unavailable
            }
        };
        stream
            .write_all(REQUEST)
            .and_then(|_| stream.write_all(&[op]))
            .and_then(|_| stream.write_all(&(body.len() as u64).to_be_bytes()))
            .and_then(|_| stream.write_all(body))
            .map_err(|_| ambiguous())?;
        stream
            .shutdown(std::net::Shutdown::Write)
            .map_err(|_| ambiguous())?;
        let mut magic = vec![0; RESPONSE.len()];
        stream.read_exact(&mut magic).map_err(|_| ambiguous())?;
        if magic != RESPONSE {
            return Err(Error::Protocol);
        }
        let mut status = [0];
        stream.read_exact(&mut status).map_err(|_| ambiguous())?;
        let mut length = [0; 8];
        stream.read_exact(&mut length).map_err(|_| ambiguous())?;
        let length = usize::try_from(u64::from_be_bytes(length)).map_err(|_| Error::Protocol)?;
        if length > MAX_RESPONSE {
            return Err(Error::Protocol);
        }
        let mut out = vec![0; length];
        stream.read_exact(&mut out).map_err(|_| ambiguous())?;
        let mut tail = [0];
        if stream.read(&mut tail).map_err(|_| ambiguous())? != 0 {
            return Err(Error::Protocol);
        }
        status_result(status[0])?;
        Ok(out)
    }
}
impl Transport for UnixTransport {
    fn observe(&self, challenge: Id, floors: [Floor; 2]) -> [Result<Observation>; 2] {
        let mut request = challenge.to_vec();
        for floor in floors {
            request.extend(floor.revision.to_be_bytes());
            request.extend(floor.cut);
        }
        let raw = match self.request(1, &request) {
            Ok(v) => v,
            Err(e) => return [Err(e), Err(e)],
        };
        let mut reader = Reader::new(&raw);
        let result = (|| -> Result<[Result<Observation>; 2]> {
            let mut one = || -> Result<Result<Observation>> {
                let status = reader.byte()?;
                let blob = reader.blob(MAX_RESPONSE)?;
                if status != 0 {
                    if !blob.is_empty() {
                        return Err(Error::Protocol);
                    }
                    return Ok(Err(status_error(status)?));
                }
                Ok(Ok(observation(blob)?))
            };
            let outcomes = [one()?, one()?];
            reader.end()?;
            Ok(outcomes)
        })();
        match result {
            Ok(v) => v,
            Err(e) => [Err(e), Err(e)],
        }
    }
    fn current_publication(&self) -> Result<Publication> {
        publication(&self.request(2, &[])?, self.capacity)
    }
    fn publish(
        &self,
        candidate: &NativeBinding,
        descriptor: &[u8],
        archive: &[u8],
    ) -> Result<Publication> {
        if descriptor.is_empty() || descriptor.len() > 24576 || archive.len() > 64 * 1024 * 1024 {
            return Err(Error::Protocol);
        }
        let mut request = candidate.encode().to_vec();
        request.extend((descriptor.len() as u32).to_be_bytes());
        request.extend(descriptor);
        request.extend((archive.len() as u64).to_be_bytes());
        request.extend(archive);
        let result = self
            .request(3, &request)
            .and_then(|raw| publication(&raw, self.capacity));
        // Descriptor contains native owner material. Never leave a routine log.
        for byte in &mut request {
            unsafe {
                std::ptr::write_volatile(byte, 0);
            }
        }
        result
    }
    fn escape(&self, intent: &cec_core::pndr_send_protection::EscapeIntent) -> Result<Vec<u8>> {
        self.request(17, &intent.encode().map_err(|_| Error::Protocol)?)
    }
    fn lookup_escapes(&self, command: Id, candidate: Id) -> Result<Vec<Vec<u8>>> {
        let mut body = command.to_vec();
        body.extend(candidate);
        let raw = self.request(23, &body)?;
        let mut r = Reader::new(&raw);
        let n = r.byte()? as usize;
        if n > 16 {
            return Err(Error::Protocol);
        }
        let records = (0..n)
            .map(|_| r.blob(1024).map(|v| v.to_vec()))
            .collect::<Result<Vec<_>>>()?;
        r.end()?;
        Ok(records)
    }
    fn before_materialize(&self, candidate: &NativeBinding) -> Result<()> {
        if !self.request(4, &candidate.encode())?.is_empty() {
            return Err(Error::Protocol);
        }
        Ok(())
    }
}
fn status_error(status: u8) -> Result<Error> {
    Ok(match status {
        1 => Error::Unavailable,
        2 => Error::Guarded,
        3 => Error::Stale,
        4 => Error::Fork,
        5 => Error::Protocol,
        6 => Error::Permissions,
        7 => Error::Io,
        8 => Error::UnknownDecision,
        9 => Error::Historical,
        _ => return Err(Error::Protocol),
    })
}
fn status_result(status: u8) -> Result<()> {
    if status == 0 {
        Ok(())
    } else {
        Err(status_error(status)?)
    }
}
fn observation(raw: &[u8]) -> Result<Observation> {
    let mut r = Reader::new(raw);
    let snapshot = r.blob(1024)?.to_vec();
    let n = r.byte()? as usize;
    if n > 48 {
        return Err(Error::Protocol);
    }
    let suffix = (0..n)
        .map(|_| r.blob(512).map(|v| v.to_vec()))
        .collect::<Result<Vec<_>>>()?;
    r.end()?;
    Ok(Observation { snapshot, suffix })
}
/// Decode bounded publication DATA; callers must authenticate all five records.
pub fn publication(raw: &[u8], capacity: Capacity) -> Result<Publication> {
    let mut r = Reader::new(raw);
    let statement = r.blob(capacity.max_statement())?.to_vec();
    if r.byte()? != 5 {
        return Err(Error::Protocol);
    }
    let mut record = || r.blob(512).map(|v| v.to_vec());
    let records = [record()?, record()?, record()?, record()?, record()?];
    r.end()?;
    Ok(Publication { statement, records })
}
struct Reader<'a> {
    raw: &'a [u8],
    at: usize,
}
impl<'a> Reader<'a> {
    fn new(raw: &'a [u8]) -> Self {
        Self { raw, at: 0 }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.at.checked_add(n).ok_or(Error::Protocol)?;
        let out = self.raw.get(self.at..end).ok_or(Error::Protocol)?;
        self.at = end;
        Ok(out)
    }
    fn byte(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn blob(&mut self, max: usize) -> Result<&'a [u8]> {
        let n = u32::from_be_bytes(self.take(4)?.try_into().map_err(|_| Error::Protocol)?) as usize;
        if n > max {
            return Err(Error::Protocol);
        }
        self.take(n)
    }
    fn end(&self) -> Result<()> {
        if self.at == self.raw.len() {
            Ok(())
        } else {
            Err(Error::Protocol)
        }
    }
}
fn validate_endpoint(path: &Path) -> Result<()> {
    use std::os::unix::ffi::OsStrExt;
    if !path.is_absolute() || path.as_os_str().as_bytes().len() > 100 {
        return Err(Error::Permissions);
    }
    let owner = fs::metadata("/proc/self").map_err(|_| Error::Io)?.uid();
    let metadata = fs::symlink_metadata(path).map_err(|_| Error::Unavailable)?;
    let parent = path.parent().ok_or(Error::Permissions)?;
    let directory = fs::symlink_metadata(parent).map_err(|_| Error::Io)?;
    if !metadata.file_type().is_socket()
        || metadata.uid() != owner
        || metadata.mode() & 0o777 != 0o600
        || !directory.is_dir()
        || directory.uid() != owner
        || directory.mode() & 0o777 != 0o700
    {
        return Err(Error::Permissions);
    }
    if parent.canonicalize().map_err(|_| Error::Io)? != parent {
        return Err(Error::Permissions);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        os::unix::{
            fs::{DirBuilderExt, PermissionsExt},
            net::UnixListener,
        },
        sync::atomic::{AtomicU64, Ordering},
        time::Instant,
    };

    static NEXT: AtomicU64 = AtomicU64::new(0);
    struct Scratch(PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_file(self.0.join("c.sock"));
            let _ = fs::remove_dir(&self.0);
        }
    }

    fn lookup_reply(status: u8, bytes: &[u8]) -> Result<Vec<Vec<u8>>> {
        let root = std::env::temp_dir()
            .canonicalize()
            .map_err(|_| Error::Io)?
            .join(format!(
                "pndr-lookup-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .map_err(|_| Error::Io)?;
        let scratch = Scratch(root);
        let endpoint = scratch.0.join("c.sock");
        let listener = UnixListener::bind(&endpoint).map_err(|_| Error::Io)?;
        fs::set_permissions(&endpoint, fs::Permissions::from_mode(0o600)).map_err(|_| Error::Io)?;
        listener.set_nonblocking(true).map_err(|_| Error::Io)?;
        let bytes = bytes.to_vec();
        let server = std::thread::spawn(move || -> Result<()> {
            let deadline = Instant::now() + Duration::from_secs(2);
            let mut stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(e)
                        if e.kind() == std::io::ErrorKind::WouldBlock
                            && Instant::now() < deadline =>
                    {
                        std::thread::sleep(Duration::from_millis(5))
                    }
                    Err(_) => return Err(Error::Io),
                }
            };
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .map_err(|_| Error::Io)?;
            stream
                .set_write_timeout(Some(Duration::from_secs(2)))
                .map_err(|_| Error::Io)?;
            let mut magic = vec![0; REQUEST.len()];
            let mut op = [0];
            let mut length = [0; 8];
            let mut body = [0; 64];
            stream.read_exact(&mut magic).map_err(|_| Error::Io)?;
            stream.read_exact(&mut op).map_err(|_| Error::Io)?;
            stream.read_exact(&mut length).map_err(|_| Error::Io)?;
            stream.read_exact(&mut body).map_err(|_| Error::Io)?;
            let mut expected = [1; 64];
            expected[32..].fill(2);
            let mut tail = [0];
            if magic != REQUEST
                || op != [23]
                || u64::from_be_bytes(length) != 64
                || body != expected
                || stream.read(&mut tail).map_err(|_| Error::Io)? != 0
            {
                return Err(Error::Protocol);
            }
            stream.write_all(RESPONSE).map_err(|_| Error::Io)?;
            stream.write_all(&[status]).map_err(|_| Error::Io)?;
            stream
                .write_all(&(bytes.len() as u64).to_be_bytes())
                .map_err(|_| Error::Io)?;
            stream.write_all(&bytes).map_err(|_| Error::Io)?;
            Ok(())
        });
        let result = UnixTransport::new(&endpoint)
            .and_then(|transport| transport.lookup_escapes([1; 32], [2; 32]));
        server.join().map_err(|_| Error::Io)??;
        result
    }

    #[test]
    fn publication_statement_read_bound_uses_selected_capacity() {
        let statement = vec![0; Capacity::Legacy.max_statement() + 1];
        let mut raw = (statement.len() as u32).to_be_bytes().to_vec();
        raw.extend(&statement);
        raw.push(5);
        for _ in 0..5 {
            raw.extend(0u32.to_be_bytes());
        }
        assert!(matches!(
            publication(&raw, Capacity::Legacy),
            Err(Error::Protocol)
        ));
        // Transport returns bounded DATA; Authority still authenticates its contents.
        assert_eq!(
            publication(&raw, Capacity::S18LabV1).unwrap().statement,
            statement
        );
        let over = (Capacity::S18LabV1.max_statement() as u32 + 1).to_be_bytes();
        assert!(matches!(
            publication(&over, Capacity::S18LabV1),
            Err(Error::Protocol)
        ));
    }

    #[test]
    fn escape_lookup_empty_and_nonempty_reply_frames() -> Result<()> {
        assert!(lookup_reply(0, &[0])?.is_empty());
        assert_eq!(
            lookup_reply(0, &[1, 0, 0, 0, 3, 7, 8, 9])?,
            vec![vec![7, 8, 9]]
        );
        Ok(())
    }

    #[test]
    fn escape_lookup_rejects_malformed_and_error_frames() {
        for raw in [
            &[][..],
            &[0, 9],
            &[17],
            &[1, 0, 0, 0, 4, 7],
            &[1, 0, 0, 4, 1],
        ] {
            assert!(matches!(lookup_reply(0, raw), Err(Error::Protocol)));
        }
        for status in 1..=9 {
            assert!(
                matches!((lookup_reply(status, &[0]), status_error(status)), (Err(actual), Ok(expected)) if actual == expected)
            );
        }
        assert!(matches!(lookup_reply(255, &[0]), Err(Error::Protocol)));
    }
}
