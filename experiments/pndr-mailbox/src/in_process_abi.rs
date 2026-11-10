//! Version 1 C boundary for the synchronous maintained coordinator.
//!
//! Create wire: `CEC-PNDR-INPROCESS-ABI\x01`, four u32-BE UTF8 path
//! blobs (root, owner-original, SoftwareBackend file, immutable owner worker),
//! worker SHA256[32], sender original[160], recipient original[160], session[32],
//! policy origin u64-BE, fixed logical now u64-BE. No Rust value crosses this ABI.
//!
//! All non-null caller pointers must refer to readable/writable memory for the
//! declared lengths. Opaque handles must come from this loaded library, remain
//! live throughout a call and be destroyed exactly once without concurrent use.
//! Calls on one coordinator serialize. Each response is allocated exactly once;
//! its data remain valid until this library's buffer_free. Never dlclose while
//! a coordinator, buffer or call is live. Status 0 is success; 1..9 are Error.
use crate::{
    Error, Result,
    coordinator_common::{InProcessCoordinator, InProcessInputs},
};
use std::{
    ffi::c_void,
    panic::{AssertUnwindSafe, catch_unwind},
    ptr,
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
};
use zeroize::Zeroizing;
const MAX_CONFIG: usize = 4 * (4 + 4096) + 512;
struct Handle {
    coordinator: Mutex<InProcessCoordinator>,
    poisoned: AtomicBool,
}
struct Buffer(Zeroizing<Vec<u8>>);
// The foreign transport may call from different threads; serialize the Driver
// and prove its owned Store/context graph is safe to move behind that lock.
const _: fn() = || {
    fn check<T: Send + Sync>() {}
    check::<Handle>();
};

unsafe fn input<'a>(raw: *const u8, length: usize, maximum: usize) -> Result<&'a [u8]> {
    if length > maximum || length > isize::MAX as usize || (raw.is_null() && length != 0) {
        return Err(Error::Invalid);
    }
    if length == 0 {
        return Ok(&[]);
    }
    // SAFETY: caller promises a readable allocation; length was bounded above.
    Ok(unsafe { std::slice::from_raw_parts(raw, length) })
}
fn config(raw: &[u8]) -> Result<InProcessInputs> {
    let mut c = crate::laboratory::Cursor::new(raw);
    c.tag(b"CEC-PNDR-INPROCESS-ABI\x01")?;
    let path = |c: &mut crate::laboratory::Cursor<'_>| -> Result<std::path::PathBuf> {
        let raw = c.blob(4096)?;
        let text = std::str::from_utf8(raw).map_err(|_| Error::Invalid)?;
        if text.is_empty() || text.as_bytes().contains(&0) {
            return Err(Error::Invalid);
        }
        let path = std::path::PathBuf::from(text);
        if !path.is_absolute()
            || !path.components().all(|p| {
                matches!(
                    p,
                    std::path::Component::RootDir | std::path::Component::Normal(_)
                )
            })
        {
            return Err(Error::Denied);
        }
        Ok(path)
    };
    let inputs = InProcessInputs {
        root: path(&mut c)?,
        owner_original: path(&mut c)?,
        owner_backend: path(&mut c)?,
        owner_worker: path(&mut c)?,
        owner_worker_hash: c.array()?,
        originals: [c.array()?, c.array()?],
        session: c.array()?,
        origin: u64::from_be_bytes(c.array()?),
        now: u64::from_be_bytes(c.array()?),
    };
    c.end()?;
    Ok(inputs)
}
fn status(result: std::thread::Result<Result<()>>) -> i32 {
    match result {
        Ok(Ok(())) => 0,
        Ok(Err(error)) => error as i32,
        Err(_) => Error::PersistenceUncertain as i32,
    }
}

/// See module-level pointer and lifetime contract.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cec_pndr_inprocess_create(
    raw: *const u8,
    length: usize,
    out_handle: *mut *mut c_void,
    out_buffer: *mut *mut c_void,
) -> i32 {
    if out_handle.is_null() || out_buffer.is_null() || out_handle == out_buffer {
        return Error::Invalid as i32;
    }
    unsafe {
        ptr::write(out_handle, ptr::null_mut());
        ptr::write(out_buffer, ptr::null_mut());
    }
    status(catch_unwind(AssertUnwindSafe(|| {
        let raw = unsafe { input(raw, length, MAX_CONFIG)? };
        let coordinator = InProcessCoordinator::create(config(raw)?)?;
        let enrollment = Zeroizing::new(coordinator.enrollment()?);
        let handle = Box::new(Handle {
            coordinator: Mutex::new(coordinator),
            poisoned: AtomicBool::new(false),
        });
        let buffer = Box::new(Buffer(enrollment));
        unsafe {
            ptr::write(out_handle, Box::into_raw(handle).cast());
            ptr::write(out_buffer, Box::into_raw(buffer).cast());
        }
        Ok(())
    })))
}

/// Dispatches exactly once. A refusal or missing reply never asserts not-sent.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cec_pndr_inprocess_exchange(
    handle: *mut c_void,
    op: u8,
    raw: *const u8,
    length: usize,
    maximum: usize,
    out_buffer: *mut *mut c_void,
) -> i32 {
    if handle.is_null() || out_buffer.is_null() {
        return Error::Invalid as i32;
    }
    unsafe {
        ptr::write(out_buffer, ptr::null_mut());
    }
    let handle = unsafe { &*handle.cast::<Handle>() };
    if handle.poisoned.load(Ordering::SeqCst) {
        return Error::PersistenceUncertain as i32;
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        let cap = crate::publication::wire::S28Local::MAX_INVENTORY_BYTES;
        if maximum > cap {
            return Err(Error::Invalid);
        }
        let request = unsafe { input(raw, length, cap)? };
        let mut coordinator = handle
            .coordinator
            .lock()
            .map_err(|_| Error::PersistenceUncertain)?;
        if handle.poisoned.load(Ordering::SeqCst) {
            return Err(Error::PersistenceUncertain);
        }
        let response = coordinator.handle(op, request, maximum)?;
        let buffer = Box::new(Buffer(response));
        unsafe {
            ptr::write(out_buffer, Box::into_raw(buffer).cast());
        }
        Ok(())
    }));
    if result.is_err() || matches!(&result, Ok(Err(Error::PersistenceUncertain))) {
        handle.poisoned.store(true, Ordering::SeqCst);
    }
    status(result)
}

/// Borrows response bytes. Does not execute or re-execute an operation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cec_pndr_inprocess_buffer_data(
    buffer: *const c_void,
    out_length: *mut usize,
) -> *const u8 {
    if buffer.is_null() || out_length.is_null() {
        return ptr::null();
    }
    match catch_unwind(AssertUnwindSafe(|| {
        let buffer = unsafe { &*buffer.cast::<Buffer>() };
        unsafe {
            ptr::write(out_length, buffer.0.len());
        }
        buffer.0.as_ptr()
    })) {
        Ok(raw) => raw,
        Err(_) => ptr::null(),
    }
}
/// Releases one response using the allocator of the creating library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cec_pndr_inprocess_buffer_free(buffer: *mut c_void) {
    if !buffer.is_null() {
        let _ = catch_unwind(AssertUnwindSafe(|| unsafe {
            drop(Box::from_raw(buffer.cast::<Buffer>()));
        }));
    }
}
/// Closes all owned Stores. Does not remove retained data or contact a provider.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cec_pndr_inprocess_destroy(handle: *mut c_void) -> i32 {
    if handle.is_null() {
        return Error::Invalid as i32;
    }
    status(catch_unwind(AssertUnwindSafe(|| {
        unsafe {
            drop(Box::from_raw(handle.cast::<Handle>()));
        }
        Ok(())
    })))
}
