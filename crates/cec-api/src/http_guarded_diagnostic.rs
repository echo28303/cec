//! Closed observations for the selected guarded call before API error collapse.
//! No request, destination, exception text, or inferred receipt is retained.
use super::*;
use crate::private_transport::PrivateTransportError;
use std::sync::Mutex;

#[derive(Clone, Copy)]
pub(super) enum Stage {
    Serialize,
    Runtime,
    RequestValidation,
    InitialGuard,
    SocksConnect,
    WriteGuard,
    HttpHandshake,
    HttpSendResponse,
    HttpStatus,
    HttpBody,
    Decode,
}
impl Stage {
    fn label(self) -> &'static str {
        match self {
            Self::Serialize => "SERIALIZE",
            Self::Runtime => "RUNTIME",
            Self::RequestValidation => "REQUEST_VALIDATION",
            Self::InitialGuard => "INITIAL_GUARD",
            Self::SocksConnect => "SOCKS_CONNECT",
            Self::WriteGuard => "WRITE_GUARD",
            Self::HttpHandshake => "HTTP_HANDSHAKE",
            Self::HttpSendResponse => "HTTP_SEND_RESPONSE",
            Self::HttpStatus => "HTTP_STATUS",
            Self::HttpBody => "HTTP_BODY",
            Self::Decode => "DECODE",
        }
    }
}

enum Failure {
    Budget,
    Guard(Code),
    Transport(PrivateTransportError),
}
struct State {
    stage: Stage,
    failure: Option<Failure>,
    http_status: Option<u16>,
    socks_reply: Option<u8>,
    initial_guards: u64,
    write_guards: u64,
    guard_elapsed: Duration,
}
pub(super) struct Diagnostic {
    started: Instant,
    parent: Instant,
    state: Mutex<State>,
}
impl Diagnostic {
    pub(super) fn new(parent: Instant) -> Self {
        Self {
            started: Instant::now(),
            parent,
            state: Mutex::new(State {
                stage: Stage::Serialize,
                failure: None,
                http_status: None,
                socks_reply: None,
                initial_guards: 0,
                write_guards: 0,
                guard_elapsed: Duration::ZERO,
            }),
        }
    }
    pub(super) fn stage(&self, stage: Stage) {
        if let Ok(mut state) = self.state.lock() {
            if state.failure.is_none() {
                state.stage = stage;
            }
        }
    }
    pub(super) fn budget_refused(&self) {
        if let Ok(mut state) = self.state.lock() {
            if state.failure.is_none() {
                state.failure = Some(Failure::Budget);
            }
        }
    }
    pub(super) fn transport(&self, error: PrivateTransportError) {
        if let Ok(mut state) = self.state.lock() {
            state.socks_reply = error
                .socks_reply()
                .map(crate::private_transport::SocksReply::code);
            if state.failure.is_none() {
                state.failure = Some(Failure::Transport(error));
            }
        }
    }
    pub(super) fn http_status(&self, status: u16) {
        if let Ok(mut state) = self.state.lock() {
            state.http_status = Some(status);
        }
    }
    pub(super) fn guard<T>(&self, initial: bool, guard: impl FnOnce() -> Result<T>) -> Result<T> {
        let previous = self.state.lock().ok().map(|mut state| {
            let previous = state.stage;
            if initial {
                state.initial_guards = state.initial_guards.saturating_add(1);
                state.stage = Stage::InitialGuard;
            } else {
                state.write_guards = state.write_guards.saturating_add(1);
                state.stage = Stage::WriteGuard;
            }
            previous
        });
        // Never hold the diagnostic lock while executing caller authorization.
        let started = Instant::now();
        let result = guard();
        if let Ok(mut state) = self.state.lock() {
            state.guard_elapsed = state.guard_elapsed.saturating_add(started.elapsed());
            if let Err(error) = &result {
                if state.failure.is_none() {
                    state.failure = Some(Failure::Guard(*error));
                }
            } else if state.failure.is_none() {
                // Successful authorization restores the surrounding HTTP phase.
                if let Some(previous) = previous {
                    state.stage = previous;
                }
            }
        }
        result
    }
    pub(super) fn line(&self, error: Code, io_remaining_ms: Option<u128>) -> String {
        let now = Instant::now();
        let elapsed_ms = now.saturating_duration_since(self.started).as_millis();
        let parent_remaining_ms = self.parent.saturating_duration_since(now).as_millis();
        let optional =
            |value: Option<u128>| value.map_or_else(|| "UNKNOWN".to_owned(), |v| v.to_string());
        match self.state.lock() {
            Ok(state) => {
                let class = match &state.failure {
                    Some(Failure::Budget) => "BUDGET_REFUSAL".to_owned(),
                    Some(Failure::Guard(code)) => format!("GUARD_{code}"),
                    Some(Failure::Transport(error)) => error.to_string(),
                    None => error.to_string(),
                };
                format!(
                    "API_GUARDED_HTTP_DIAGNOSTIC stage={} class={class} api_code={} http_status={} socks_reply={} initial_guard_count={} write_guard_count={} guard_elapsed_ms={} elapsed_ms={elapsed_ms} parent_remaining_ms={parent_remaining_ms} io_remaining_ms={} handler_entry=UNKNOWN remote_receipt=UNKNOWN",
                    state.stage.label(),
                    error as u16,
                    optional(state.http_status.map(u128::from)),
                    optional(state.socks_reply.map(u128::from)),
                    state.initial_guards,
                    state.write_guards,
                    state.guard_elapsed.as_millis(),
                    optional(io_remaining_ms),
                )
            }
            Err(_) => format!(
                "API_GUARDED_HTTP_DIAGNOSTIC stage=UNKNOWN class=UNKNOWN api_code={} http_status=UNKNOWN socks_reply=UNKNOWN initial_guard_count=UNKNOWN write_guard_count=UNKNOWN guard_elapsed_ms=UNKNOWN elapsed_ms={elapsed_ms} parent_remaining_ms={parent_remaining_ms} io_remaining_ms={} handler_entry=UNKNOWN remote_receipt=UNKNOWN",
                error as u16,
                optional(io_remaining_ms)
            ),
        }
    }
}
