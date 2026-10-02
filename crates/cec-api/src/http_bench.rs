//! Opt-in local benchmark observations. No request contents or protocol inputs.
use std::{fs::OpenOptions, io::Write, os::unix::fs::OpenOptionsExt};

unsafe extern "C" {
    fn clock_gettime(clock: i32, value: *mut Timespec) -> i32;
}
#[repr(C)]
struct Timespec {
    seconds: i64,
    nanoseconds: i64,
}
pub(super) fn now() -> Option<u64> {
    if std::env::var_os("CEC_BENCH_HTTP_EVENTS").is_none() {
        return None;
    }
    let mut t = Timespec {
        seconds: 0,
        nanoseconds: 0,
    };
    // Linux CLOCK_MONOTONIC; this benchmark uses one host and time namespace.
    if unsafe { clock_gettime(1, &mut t) } != 0 {
        return None;
    }
    u64::try_from(t.seconds)
        .ok()?
        .checked_mul(1_000_000_000)?
        .checked_add(u64::try_from(t.nanoseconds).ok()?)
}
pub(super) fn emit(value: serde_json::Value) {
    let Some(path) = std::env::var_os("CEC_BENCH_HTTP_EVENTS") else {
        return;
    };
    let path = std::path::Path::new(&path);
    if !path.is_absolute() {
        return;
    }
    // The coordinator owns the private output directory. Failures are exposed
    // by a fixed diagnostic; completeness is checked against all CLI attempts.
    let result = (|| -> std::io::Result<()> {
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .custom_flags(0x20000)
            .open(path)?; // O_NOFOLLOW on Linux
        let mut bytes = serde_json::to_vec(&value)?;
        bytes.push(b'\n');
        file.write_all(&bytes)
    })();
    if result.is_err() {
        eprintln!("BENCH_HTTP_EVENT_IO_ERROR");
    }
}
pub(super) struct Span {
    pub start_ns: Option<u64>,
    pub connect_ns: Option<u64>,
    pub handshake_ns: Option<u64>,
    pub request_bytes: usize,
    pub response_bytes: Option<usize>,
    pub succeeded: bool,
    pub operation: &'static str,
}
impl Span {
    pub fn new(body: &[u8]) -> Self {
        let enabled = std::env::var_os("CEC_BENCH_HTTP_EVENTS").is_some();
        let operation = if enabled {
            let v = serde_json::from_slice::<serde_json::Value>(body).ok();
            match v.as_ref().and_then(|v| v["operation"].as_str()) {
                Some("get_network") => "get_network",
                Some("submit_payment") => "submit_payment",
                Some("get_artifact") => "get_artifact",
                Some("get_payment_status") => "get_payment_status",
                Some("stream_checkpoints") => "stream_checkpoints",
                Some("get_health") => "get_health",
                Some("get_metrics") => "get_metrics",
                _ => "other_rpc",
            }
        } else {
            "disabled"
        };
        Self {
            start_ns: now(),
            connect_ns: None,
            handshake_ns: None,
            request_bytes: body.len(),
            response_bytes: None,
            succeeded: false,
            operation,
        }
    }
}
impl Drop for Span {
    fn drop(&mut self) {
        if self.start_ns.is_none() {
            return;
        }
        emit(
            serde_json::json!({"schema":"cec-bench-http-v1", "clock":"CLOCK_MONOTONIC",
            "pid":std::process::id(), "stage":"http_rpc", "operation":self.operation,
            "start_ns":self.start_ns,"connected_ns":self.connect_ns,"handshake_ns":self.handshake_ns,
            "end_ns":now(),"request_bytes":self.request_bytes,"response_bytes":self.response_bytes,
            "succeeded":self.succeeded}),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn disabled_rpc_observer_retains_no_request_material() {
        let span = Span::new(br#"{"operation":"submit_payment","payment_b64":"private"}"#);
        assert!(span.start_ns.is_none());
        assert_eq!(span.operation, "disabled");
        assert!(span.response_bytes.is_none());
    }
}
