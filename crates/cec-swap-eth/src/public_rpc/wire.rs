use super::*;
use std::time::SystemTime;

enum Connection {
    Plain(TcpStream),
    Tls(Box<rustls::StreamOwned<rustls::ClientConnection, DeadlineSocket>>),
}
// rustls can perform several underlying reads inside one Stream::read or TLS
// handshake. Recalculate the absolute deadline at every actual socket operation,
// so a peer trickling partial TLS records cannot renew the timeout indefinitely.
struct DeadlineSocket {
    stream: TcpStream,
    end: Instant,
}
impl DeadlineSocket {
    fn timeout(&self) -> std::io::Result<()> {
        let remaining = self
            .end
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::TimedOut))?;
        self.stream.set_read_timeout(Some(remaining))?;
        self.stream.set_write_timeout(Some(remaining))
    }
}
impl Read for DeadlineSocket {
    fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
        self.timeout()?;
        self.stream.read(bytes)
    }
}
impl Write for DeadlineSocket {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.timeout()?;
        self.stream.write(bytes)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.timeout()?;
        self.stream.flush()
    }
}
impl Connection {
    fn socket(&self) -> &TcpStream {
        match self {
            Self::Plain(s) => s,
            Self::Tls(s) => &s.sock.stream,
        }
    }
    fn timeout(&self, end: Instant) -> Result<(), RpcError> {
        let remaining = end
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or(RpcError::Timeout)?;
        self.socket()
            .set_read_timeout(Some(remaining))
            .map_err(|_| RpcError::Disconnected)?;
        self.socket()
            .set_write_timeout(Some(remaining))
            .map_err(|_| RpcError::Disconnected)
    }
    fn read_some(&mut self, out: &mut [u8], end: Instant) -> Result<usize, RpcError> {
        self.timeout(end)?;
        match self {
            Self::Plain(s) => s.read(out),
            Self::Tls(s) => s.read(out),
        }
        .map_err(io_error)
    }
    fn exact(&mut self, out: &mut [u8], end: Instant) -> Result<(), RpcError> {
        let mut at = 0;
        while at < out.len() {
            let n = self.read_some(&mut out[at..], end)?;
            if n == 0 {
                return Err(RpcError::Malformed);
            }
            at += n;
        }
        Ok(())
    }
    fn write(&mut self, bytes: &[u8], end: Instant) -> Result<(), RpcError> {
        let mut at = 0;
        while at < bytes.len() {
            self.timeout(end)?;
            let n = match self {
                Self::Plain(s) => s.write(&bytes[at..]),
                Self::Tls(s) => s.write(&bytes[at..]),
            }
            .map_err(io_error)?;
            if n == 0 {
                return Err(RpcError::Disconnected);
            }
            at += n;
        }
        self.timeout(end)?;
        match self {
            Self::Plain(s) => s.flush(),
            Self::Tls(s) => s.flush(),
        }
        .map_err(io_error)
    }
    fn line(&mut self, end: Instant, budget: &mut usize) -> Result<Vec<u8>, RpcError> {
        let mut line = Vec::new();
        loop {
            if *budget == 0 {
                return Err(RpcError::HeaderLimit);
            }
            let mut byte = [0];
            self.exact(&mut byte, end)?;
            *budget -= 1;
            line.push(byte[0]);
            if line.ends_with(b"\r\n") {
                line.truncate(line.len() - 2);
                return Ok(line);
            }
            if byte[0] == b'\n' {
                return Err(RpcError::Malformed);
            }
        }
    }
}
fn io_error(e: std::io::Error) -> RpcError {
    match e.kind() {
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => RpcError::Timeout,
        _ => RpcError::Disconnected,
    }
}
pub(super) fn exchange(
    endpoint: &Endpoint,
    tls: &Arc<rustls::ClientConfig>,
    body: &[u8],
    end: Instant,
    guard: &mut dyn FnMut() -> bool,
    submit: bool,
) -> Result<Vec<u8>, RpcError> {
    let connect_end = end.min(Instant::now() + CONNECT_TIMEOUT);
    let timeout = connect_end
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or(RpcError::Timeout)?;
    let socket = TcpStream::connect_timeout(&endpoint.address, timeout).map_err(io_error)?;
    socket
        .set_nodelay(true)
        .map_err(|_| RpcError::Disconnected)?;
    let mut connection = if endpoint.tls {
        let name = rustls::pki_types::ServerName::try_from(endpoint.host.clone())
            .map_err(|_| RpcError::Tls)?;
        let mut conn =
            rustls::ClientConnection::new(tls.clone(), name).map_err(|_| RpcError::Tls)?;
        let mut socket = DeadlineSocket {
            stream: socket,
            end: connect_end,
        };
        while conn.is_handshaking() {
            let remaining = connect_end
                .checked_duration_since(Instant::now())
                .filter(|d| !d.is_zero())
                .ok_or(RpcError::Timeout)?;
            socket
                .stream
                .set_read_timeout(Some(remaining))
                .map_err(|_| RpcError::Disconnected)?;
            socket
                .stream
                .set_write_timeout(Some(remaining))
                .map_err(|_| RpcError::Disconnected)?;
            conn.complete_io(&mut socket)
                .map_err(|e| match io_error(e) {
                    RpcError::Timeout => RpcError::Timeout,
                    _ => RpcError::Tls,
                })?;
        }
        socket.end = end;
        Connection::Tls(Box::new(rustls::StreamOwned::new(conn, socket)))
    } else {
        Connection::Plain(socket)
    };
    let host = if endpoint.host.contains(':') {
        format!("[{}]", endpoint.host)
    } else {
        endpoint.host.clone()
    };
    let mut headers = Zeroizing::new(format!(
        "POST {} HTTP/1.1\r\nHost: {}:{}\r\nContent-Type: application/json\r\nAccept-Encoding: identity\r\nContent-Length: {}\r\nConnection: close\r\n",
        endpoint.path,
        host,
        endpoint.address.port(),
        body.len()
    ));
    if let Some(token) = &endpoint.bearer {
        headers.push_str("Authorization: Bearer ");
        headers.push_str(token);
        headers.push_str("\r\n");
    }
    headers.push_str("\r\n");
    if headers.len() > HEADER_CAP {
        return Err(RpcError::HeaderLimit);
    }
    connection.write(headers.as_bytes(), end)?;
    // No body byte can reach the stream before this fresh guard. Serialization,
    // TCP/TLS negotiation, and HTTP header writes all precede this check.
    if !guard() {
        return Err(RpcError::GuardRejected);
    }
    let outcome = (|| {
        connection.write(body, end)?;
        receive(&mut connection, end)
    })();
    if submit {
        match outcome {
            Err(RpcError::Timeout | RpcError::Disconnected | RpcError::Malformed) => {
                Err(RpcError::SubmissionUnknown)
            }
            other => other,
        }
    } else {
        outcome
    }
}
fn receive(connection: &mut Connection, end: Instant) -> Result<Vec<u8>, RpcError> {
    let mut budget = HEADER_CAP;
    let status = connection.line(end, &mut budget)?;
    let status = std::str::from_utf8(&status).map_err(|_| RpcError::Malformed)?;
    let fields: Vec<_> = status.splitn(3, ' ').collect();
    if fields.len() != 3 || !["HTTP/1.1", "HTTP/1.0"].contains(&fields[0]) || fields[1].len() != 3 {
        return Err(RpcError::Malformed);
    }
    let status: u16 = fields[1].parse().map_err(|_| RpcError::Malformed)?;
    let mut length = None;
    let mut chunked = false;
    let mut retry = None;
    let mut retry_overflow = false;
    let mut seen = std::collections::BTreeSet::new();
    loop {
        let line = connection.line(end, &mut budget)?;
        if line.is_empty() {
            break;
        }
        let line = std::str::from_utf8(&line).map_err(|_| RpcError::Malformed)?;
        let (key, value) = line.split_once(':').ok_or(RpcError::Malformed)?;
        if key.is_empty()
            || !key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
            || value.bytes().any(|b| b < 0x20 && b != b'\t' || b == 0x7f)
        {
            return Err(RpcError::Malformed);
        }
        let key = key.to_ascii_lowercase();
        let value = value.trim();
        if [
            "content-length",
            "transfer-encoding",
            "content-encoding",
            "retry-after",
        ]
        .contains(&key.as_str())
            && !seen.insert(key.clone())
        {
            return Err(RpcError::Malformed);
        }
        match key.as_str() {
            "content-length" => {
                if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(RpcError::Malformed);
                }
                let n: usize = value.parse().map_err(|_| RpcError::ResponseLimit)?;
                if n > RESPONSE_CAP {
                    return Err(RpcError::ResponseLimit);
                }
                length = Some(n);
            }
            "transfer-encoding" => {
                if !value.eq_ignore_ascii_case("chunked") {
                    return Err(RpcError::Malformed);
                }
                chunked = true;
            }
            "content-encoding" if !value.eq_ignore_ascii_case("identity") => {
                return Err(RpcError::Compression);
            }
            "retry-after" => {
                retry = retry_after(value, Instant::now(), SystemTime::now());
                // Never shorten an unrepresentable but valid supplied wait.
                retry_overflow = retry.is_none()
                    && !value.is_empty()
                    && value.bytes().all(|b| b.is_ascii_digit());
            }
            _ => {}
        }
    }
    if length.is_some() && chunked {
        return Err(RpcError::Malformed);
    }
    if (300..400).contains(&status) {
        return Err(RpcError::Redirect);
    }
    if status == 401 || status == 403 {
        return Err(RpcError::Authentication);
    }
    if [429, 503].contains(&status) {
        if retry_overflow {
            return Err(RpcError::RateLimitedBeyondDeadline);
        }
        return Err(retry.map_or(RpcError::HttpStatus(status), |retry_at| {
            RpcError::RateLimited { retry_at }
        }));
    }
    if status != 200 {
        return Err(RpcError::HttpStatus(status));
    }
    if chunked {
        let mut response = Vec::new();
        loop {
            let line = connection.line(end, &mut budget)?;
            let line = std::str::from_utf8(&line).map_err(|_| RpcError::Malformed)?;
            let size = line.split(';').next().ok_or(RpcError::Malformed)?;
            if size.is_empty() || !size.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(RpcError::Malformed);
            }
            let n = usize::from_str_radix(size, 16).map_err(|_| RpcError::ResponseLimit)?;
            if n == 0 {
                // Trailer bytes share the same aggregate header limit.
                while !connection.line(end, &mut budget)?.is_empty() {}
                return Ok(response);
            }
            let total = response
                .len()
                .checked_add(n)
                .filter(|n| *n <= RESPONSE_CAP)
                .ok_or(RpcError::ResponseLimit)?;
            let at = response.len();
            response.resize(total, 0);
            connection.exact(&mut response[at..], end)?;
            let mut crlf = [0; 2];
            connection.exact(&mut crlf, end)?;
            if crlf != *b"\r\n" {
                return Err(RpcError::Malformed);
            }
        }
    }
    if let Some(n) = length {
        let mut response = vec![0; n];
        connection.exact(&mut response, end)?;
        return Ok(response);
    }
    let mut response = Vec::new();
    let mut chunk = [0; 8192];
    loop {
        let n = connection.read_some(&mut chunk, end)?;
        if n == 0 {
            return Ok(response);
        }
        if response
            .len()
            .checked_add(n)
            .is_none_or(|n| n > RESPONSE_CAP)
        {
            return Err(RpcError::ResponseLimit);
        }
        response.extend_from_slice(&chunk[..n]);
    }
}
pub(super) fn retry_after(value: &str, now: Instant, wall_now: SystemTime) -> Option<Instant> {
    let duration = if !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) {
        Duration::from_secs(value.parse().ok()?)
    } else {
        let at = httpdate::parse_http_date(value).ok()?;
        at.duration_since(wall_now).unwrap_or(Duration::ZERO)
    };
    now.checked_add(duration)
}
