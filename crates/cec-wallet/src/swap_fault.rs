//! Fixed local acceptance kill points. Normal builds contain only a no-op.
pub(crate) fn selected(point: &'static str) -> bool {
    cfg!(feature = "local-fault-tests")
        && std::env::var_os("CEC_SWAP_LOCAL_FAULT_POINT").as_deref()
            == Some(std::ffi::OsStr::new(point))
}
#[cfg(not(feature = "local-fault-tests"))]
pub(crate) fn point(_: &'static str) -> crate::Result<()> {
    Ok(())
}

#[cfg(feature = "local-fault-tests")]
pub(crate) fn point(point: &'static str) -> crate::Result<()> {
    if std::env::var_os("CEC_SWAP_LOCAL_FAULT_POINT").as_deref()
        == Some(std::ffi::OsStr::new(point))
    {
        let marker =
            std::env::var_os("CEC_SWAP_LOCAL_FAULT_MARKER").ok_or(crate::WalletError::Artifact)?;
        if !std::path::Path::new(&marker).is_absolute() {
            return Err(crate::WalletError::Artifact);
        }
    }
    // One maintained implementation publishes a fully written/fsynced pending
    // file by an atomic no-overwrite hard link before the driver can observe it.
    cec_swap_core::local_fault::checkpoint(point, None).map_err(|_| crate::WalletError::Io)
}
