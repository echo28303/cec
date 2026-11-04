//! Current owner-local request framing and finite service dispatch.
use super::*;

// The handler has already run exactly once. A dead requester loses only its
// response connection; it neither proves non-exposure nor asks us to repeat
// work. Keep the ordinary listener available for explicit exact reconciliation.
pub(super) fn write_response(stream: &mut impl Write, response: &[u8]) -> Result<()> {
    match stream.write_all(response) {
        Ok(()) => Ok(()),
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset
            ) =>
        {
            Ok(())
        }
        Err(_) => Err(Error::PersistenceUncertain),
    }
}

// A retirement request returns its stream without replying. The caller first
// drops the owner authority and listener, then acknowledges completion.
pub(super) fn serve_request(
    listener: &UnixListener,
    driver: &mut Driver,
    enabled: bool,
    can_retire: bool,
) -> Result<Option<UnixStream>> {
    let (mut stream, _) = match listener.accept() {
        Ok(stream) => stream,
        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => return Ok(None),
        _ => return Err(Error::StorageUnavailable),
    };
    if !s26::peer_allowed(&stream) {
        return Err(Error::Denied);
    }
    stream
        .set_read_timeout(Some(Duration::from_secs(120)))
        .map_err(|_| Error::StorageUnavailable)?;
    stream
        .set_write_timeout(Some(Duration::from_secs(120)))
        .map_err(|_| Error::StorageUnavailable)?;
    let mut magic = [0; QUERY.len()];
    let mut op = [0];
    let mut length = [0; 8];
    stream
        .read_exact(&mut magic)
        .and_then(|_| stream.read_exact(&mut op))
        .and_then(|_| stream.read_exact(&mut length))
        .map_err(|_| Error::StorageUnavailable)?;
    l::need(magic.as_slice() == QUERY)?;
    let n = usize::try_from(u64::from_be_bytes(length)).map_err(|_| Error::Invalid)?;
    l::need(coordinator_request_length_allowed(
        driver.sender.pair.capacity,
        n,
    ))?;
    let mut body = zeroize::Zeroizing::new(vec![0; n]);
    stream
        .read_exact(&mut body)
        .map_err(|_| Error::StorageUnavailable)?;
    if enabled && can_retire && op == [29] && body.is_empty() {
        let current = driver.sender.current()?;
        certificate(&driver.sender.pair, &current)?;
        return Ok(Some(stream));
    }
    // Bob's sender authority remains unavailable until Alice's is dropped.
    // S17-only mutation/fault controls are not an S18 interface.
    let result = if !enabled || matches!(op[0], 25..=29) {
        Err(Error::Denied)
    } else {
        driver.handle(op[0], &body)
    };
    write_response(
        &mut stream,
        &bounded_native_response(driver.sender.pair.capacity, result),
    )?;
    Ok(None)
}
