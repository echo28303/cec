//! Pinned byte-only bridge to the maintained separate-graph coordinator.
//! Loading it starts no service. All returned records remain untrusted inputs
//! to the ordinary wallet, publication and archive validators.
use crate::{Result, WalletError};
use cec_core::{Id, pndr_in_process::ComponentScope};
use sha2::{Digest, Sha256};
use std::{
    ffi::{CString, c_void},
    fs::{File, OpenOptions},
    io::Read,
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::Path,
    sync::Arc,
};

type Create = unsafe extern "C" fn(*const u8, usize, *mut *mut c_void, *mut *mut c_void) -> i32;
type Exchange =
    unsafe extern "C" fn(*mut c_void, u8, *const u8, usize, usize, *mut *mut c_void) -> i32;
type Data = unsafe extern "C" fn(*const c_void, *mut usize) -> *const u8;
type Free = unsafe extern "C" fn(*mut c_void);
type Destroy = unsafe extern "C" fn(*mut c_void) -> i32;

pub(crate) struct Coordinator {
    library: *mut c_void,
    handle: *mut c_void,
    exchange: Exchange,
    data: Data,
    free: Free,
    destroy: Destroy,
    _pinned: File,
    scope: ComponentScope,
    enrollment: Vec<u8>,
}
// The pinned ABI owns a Mutex around the coordinator and each provider Store.
// No Rust object/allocation crosses it; all calls finish before the Arc drops.
unsafe impl Send for Coordinator {}
unsafe impl Sync for Coordinator {}

impl Coordinator {
    pub(crate) fn create(
        library_path: &Path,
        library_sha: Id,
        scope: ComponentScope,
        owner_worker: &Path,
        worker_sha: Id,
        origin: u64,
        now: u64,
    ) -> Result<Arc<Self>> {
        scope
            .check_current()
            .map_err(|_| WalletError::Permissions)?;
        let mut file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(library_path)
            .map_err(|_| WalletError::Permissions)?;
        let m = file.metadata().map_err(|_| WalletError::Io)?;
        if !m.is_file()
            || m.uid() != unsafe { libc::geteuid() }
            || m.mode() & 0o222 != 0
            || m.mode() & 0o7000 != 0
            || m.len() == 0
            || m.len() > 1024 * 1024 * 1024
        {
            return Err(WalletError::Permissions);
        }
        let mut hash = Sha256::new();
        let mut bytes = [0; 65536];
        loop {
            let n = file.read(&mut bytes).map_err(|_| WalletError::Io)?;
            if n == 0 {
                break;
            }
            hash.update(&bytes[..n]);
        }
        if Id::from(hash.finalize()) != library_sha {
            return Err(WalletError::Artifact);
        }
        let selected = CString::new(format!("/proc/self/fd/{}", file.as_raw_fd())).unwrap();
        // SAFETY: immutable hashed file remains pinned until after dlclose.
        let library = unsafe { libc::dlopen(selected.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
        if library.is_null() {
            return Err(WalletError::Artifact);
        }
        let symbol = |name: &'static std::ffi::CStr| -> Result<*mut c_void> {
            let pointer = unsafe { libc::dlsym(library, name.as_ptr()) };
            if pointer.is_null() {
                Err(WalletError::Artifact)
            } else {
                Ok(pointer)
            }
        };
        let result = (|| {
            // SAFETY: this versioned, pinned library declares these exact C signatures.
            let create: Create =
                unsafe { std::mem::transmute(symbol(c"cec_pndr_inprocess_create")?) };
            let exchange: Exchange =
                unsafe { std::mem::transmute(symbol(c"cec_pndr_inprocess_exchange")?) };
            let data: Data =
                unsafe { std::mem::transmute(symbol(c"cec_pndr_inprocess_buffer_data")?) };
            let free: Free =
                unsafe { std::mem::transmute(symbol(c"cec_pndr_inprocess_buffer_free")?) };
            let destroy: Destroy =
                unsafe { std::mem::transmute(symbol(c"cec_pndr_inprocess_destroy")?) };
            let mut config = b"CEC-PNDR-INPROCESS-ABI\x01".to_vec();
            for path in [
                scope.root().to_path_buf(),
                scope.root().join("original"),
                scope.root().join("owner-backend"),
                owner_worker.to_path_buf(),
            ] {
                let raw = path.to_str().ok_or(WalletError::Permissions)?.as_bytes();
                if raw.len() > 1000 {
                    return Err(WalletError::Limit);
                }
                config.extend((raw.len() as u32).to_be_bytes());
                config.extend(raw);
            }
            config.extend(worker_sha);
            config.extend(scope.original());
            config.extend(scope.original());
            config.extend(scope.session());
            config.extend(origin.to_be_bytes());
            config.extend(now.to_be_bytes());
            let mut handle = std::ptr::null_mut();
            let mut buffer = std::ptr::null_mut();
            let status = unsafe { create(config.as_ptr(), config.len(), &mut handle, &mut buffer) };
            let enrollment = copy_response(data, free, buffer, 16384);
            if status != 0 || handle.is_null() {
                #[cfg(test)]
                eprintln!("PNDR_INPROCESS_CREATE_REFUSED status={status}");
                if !handle.is_null() {
                    unsafe {
                        destroy(handle);
                    }
                }
                return Err(WalletError::RecoveryGuarded);
            }
            let enrollment = match enrollment {
                Ok(value) => value,
                Err(error) => {
                    unsafe {
                        destroy(handle);
                    }
                    return Err(error);
                }
            };
            let (pair, _, _) = match crate::pndr_send_protection::enrollment_context(&enrollment) {
                Ok(value) => value,
                Err(_) => {
                    unsafe {
                        destroy(handle);
                    }
                    return Err(WalletError::Artifact);
                }
            };
            if pair.original != scope.original()
                || pair.capacity != cec_core::pndr_publication::Capacity::DposI5LocalV1
            {
                unsafe {
                    destroy(handle);
                }
                return Err(WalletError::RecoveryGuarded);
            }
            Ok((handle, exchange, data, free, destroy, enrollment))
        })();
        let (handle, exchange, data, free, destroy, enrollment) = match result {
            Ok(value) => value,
            Err(error) => {
                unsafe {
                    libc::dlclose(library);
                }
                return Err(error);
            }
        };
        Ok(Arc::new(Self {
            library,
            handle,
            exchange,
            data,
            free,
            destroy,
            _pinned: file,
            scope,
            enrollment,
        }))
    }
    pub(crate) fn enrollment(&self) -> &[u8] {
        &self.enrollment
    }
    pub(crate) fn route(self: &Arc<Self>) -> Result<cec_abci::pndr_transport::InProcessScope> {
        cec_abci::pndr_transport::in_process_scope(self.scope.clone(), self.clone())
            .map_err(|_| WalletError::RecoveryGuarded)
    }
}
fn copy_response(data: Data, free: Free, buffer: *mut c_void, maximum: usize) -> Result<Vec<u8>> {
    if buffer.is_null() {
        return Err(WalletError::Artifact);
    }
    let mut length = 0;
    let pointer = unsafe { data(buffer, &mut length) };
    let value = if length > maximum || (length != 0 && pointer.is_null()) {
        Err(WalletError::Limit)
    } else if length == 0 {
        Ok(Vec::new())
    } else {
        Ok(unsafe { std::slice::from_raw_parts(pointer, length) }.to_vec())
    };
    unsafe {
        free(buffer);
    }
    value
}
impl cec_abci::pndr_transport::InProcessExchange for Coordinator {
    fn exchange(
        &self,
        operation: u8,
        body: &[u8],
        maximum: usize,
    ) -> cec_abci::pndr_publication::Result<Vec<u8>> {
        use cec_abci::pndr_publication::Error;
        self.scope.check_current().map_err(|_| Error::Permissions)?;
        let mut buffer = std::ptr::null_mut();
        let status = unsafe {
            (self.exchange)(
                self.handle,
                operation,
                body.as_ptr(),
                body.len(),
                maximum,
                &mut buffer,
            )
        };
        if status != 0 {
            if !buffer.is_null() {
                unsafe {
                    (self.free)(buffer);
                }
            }
            return Err(if status == 8 {
                Error::UnknownDecision
            } else {
                Error::Guarded
            });
        }
        copy_response(self.data, self.free, buffer, maximum).map_err(|_| Error::UnknownDecision)
    }
}
impl Drop for Coordinator {
    fn drop(&mut self) {
        // Destruction closes only this owned coordinator and Store handles.
        unsafe {
            (self.destroy)(self.handle);
            libc::dlclose(self.library);
        }
    }
}
