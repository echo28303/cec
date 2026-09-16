//! Bounded socket transport around the pinned upstream ABCI application trait.
//!
//! Upstream's `ServerBuilder::read_buf_size` limits each read, not the total
//! protobuf frame, and its dispatcher assumes a present request variant. This
//! transport validates both before invoking that dispatcher. It serves only the
//! loopback engine boundary and is unrelated to CEC peer/payment transport.

use prost::Message;
use std::{
    io::{self, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
    time::Duration,
};
use tendermint_abci::Application;
use tendermint_proto::v0_38::abci::{Request, Response, request, response};

pub const MAX_ABCI_FRAME_BYTES: usize = 1024 * 1024;
pub const MAX_ABCI_CONNECTIONS: usize = 8;

fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

fn read_request(mut input: impl Read) -> io::Result<Option<Request>> {
    let mut length = 0_u64;
    for index in 0..10 {
        let mut byte = [0_u8];
        match input.read_exact(&mut byte) {
            Err(error) if index == 0 && error.kind() == io::ErrorKind::UnexpectedEof => {
                return Ok(None);
            }
            result => result?,
        }
        if index == 9 && byte[0] > 1 {
            return Err(invalid("overflowing ABCI length"));
        }
        length |= u64::from(byte[0] & 0x7f) << (index * 7);
        if byte[0] & 0x80 == 0 {
            if index > 0 && byte[0] == 0 {
                return Err(invalid("nonminimal ABCI length"));
            }
            let length = usize::try_from(length).map_err(|_| invalid("oversized ABCI length"))?;
            if length > MAX_ABCI_FRAME_BYTES {
                return Err(invalid("ABCI frame exceeds limit"));
            }
            let mut body = vec![0_u8; length];
            input.read_exact(&mut body)?;
            let request =
                Request::decode(body.as_slice()).map_err(|_| invalid("invalid ABCI protobuf"))?;
            if request.value.is_none() {
                return Err(invalid("absent or unsupported ABCI request variant"));
            }
            return Ok(Some(request));
        }
    }
    Err(invalid("unterminated ABCI length"))
}

fn handle_client<App: Application>(mut stream: TcpStream, app: App) -> io::Result<()> {
    // This probe's work is tiny. The timeout bounds a local partial-frame sender;
    // a real CEC application must choose its documented execution budget.
    stream.set_read_timeout(Some(Duration::from_secs(30)))?;
    stream.set_write_timeout(Some(Duration::from_secs(30)))?;
    while let Some(request) = read_request(&mut stream)? {
        let response = dispatch(&app, request)?;
        let bytes = response.encode_length_delimited_to_vec();
        if bytes.len() > MAX_ABCI_FRAME_BYTES {
            return Err(invalid("ABCI response exceeds limit"));
        }
        stream.write_all(&bytes)?;
        stream.flush()?;
    }
    Ok(())
}

fn dispatch<App: Application>(app: &App, request: Request) -> io::Result<Response> {
    use request::Value as Request;
    use response::Value as ResponseValue;
    let value = match request
        .value
        .ok_or_else(|| invalid("missing ABCI request"))?
    {
        Request::Echo(value) => ResponseValue::Echo(app.echo(value)),
        Request::Flush(_) => ResponseValue::Flush(app.flush()),
        Request::Info(value) => ResponseValue::Info(app.info(value)),
        Request::InitChain(value) => ResponseValue::InitChain(app.init_chain(value)),
        Request::Query(value) => ResponseValue::Query(app.query(value)),
        Request::CheckTx(value) => ResponseValue::CheckTx(app.check_tx(value)),
        Request::Commit(_) => ResponseValue::Commit(app.commit()),
        Request::ListSnapshots(_) => ResponseValue::ListSnapshots(app.list_snapshots()),
        Request::OfferSnapshot(value) => ResponseValue::OfferSnapshot(app.offer_snapshot(value)),
        Request::LoadSnapshotChunk(value) => {
            ResponseValue::LoadSnapshotChunk(app.load_snapshot_chunk(value))
        }
        Request::ApplySnapshotChunk(value) => {
            ResponseValue::ApplySnapshotChunk(app.apply_snapshot_chunk(value))
        }
        Request::PrepareProposal(value) => {
            ResponseValue::PrepareProposal(app.prepare_proposal(value))
        }
        Request::ProcessProposal(value) => {
            ResponseValue::ProcessProposal(app.process_proposal(value))
        }
        Request::ExtendVote(value) => ResponseValue::ExtendVote(app.extend_vote(value)),
        Request::VerifyVoteExtension(value) => {
            ResponseValue::VerifyVoteExtension(app.verify_vote_extension(value))
        }
        Request::FinalizeBlock(value) => ResponseValue::FinalizeBlock(app.finalize_block(value)),
    };
    Ok(Response { value: Some(value) })
}

struct ConnectionGuard(Arc<AtomicUsize>);

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

pub fn serve_loopback<App: Application>(address: SocketAddr, app: App) -> io::Result<()> {
    if !address.ip().is_loopback() {
        return Err(invalid("ABCI must bind loopback"));
    }
    let listener = TcpListener::bind(address)?;
    let connections = Arc::new(AtomicUsize::new(0));
    for incoming in listener.incoming() {
        let stream = incoming?;
        if connections
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |count| {
                (count < MAX_ABCI_CONNECTIONS).then_some(count + 1)
            })
            .is_err()
        {
            continue;
        }
        let guard = ConnectionGuard(Arc::clone(&connections));
        let app = app.clone();
        thread::Builder::new()
            .name("cec-abci-probe".to_owned())
            .spawn(move || {
                let _guard = guard;
                // Hostile/closed connections receive no successful ABCI reply.
                // Raw request bytes are never included in logs.
                let _ = handle_client(stream, app);
            })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use tendermint_proto::v0_38::abci::{RequestInfo, request};

    #[test]
    fn exact_native_frame_round_trip() {
        let message = Request {
            value: Some(request::Value::Info(RequestInfo::default())),
        };
        assert_eq!(
            read_request(Cursor::new(message.encode_length_delimited_to_vec())).unwrap(),
            Some(message)
        );
        assert_eq!(read_request(Cursor::new(Vec::<u8>::new())).unwrap(), None);
    }

    #[test]
    fn rejects_lengths_before_payload_allocation() {
        for bytes in [
            vec![0xff; 10],
            vec![0x80, 0],
            vec![0x81],
            vec![0xff, 0xff, 0x7f],
        ] {
            assert!(read_request(Cursor::new(bytes)).is_err());
        }
    }

    #[test]
    fn rejects_empty_unknown_and_truncated_request() {
        for bytes in [vec![0], vec![2, 0xf8, 0x07], vec![10, 1]] {
            assert!(read_request(Cursor::new(bytes)).is_err());
        }
    }
}
