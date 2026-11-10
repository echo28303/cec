//! Reviewed ABI subset from immutable libfido2 1.14.0 public fido.h/es256.h.
//! Symbols resolve before use; API and every C object stay on the owning thread.
use super::*;
use std::{
    ffi::{CStr, CString},
    marker::PhantomData,
    ptr,
    rc::Rc,
};
type P = *mut libc::c_void;
type S = *const libc::c_char;
unsafe extern "C" fn discard_log(_: S) {}
struct Api {
    library: P,
    _thread_only: PhantomData<Rc<()>>,
    fido_init: unsafe extern "C" fn(i32) -> (),
    fido_set_log_handler: unsafe extern "C" fn(unsafe extern "C" fn(S)) -> (),
    fido_dev_new: unsafe extern "C" fn() -> P,
    fido_dev_free: unsafe extern "C" fn(*mut P) -> (),
    fido_dev_open: unsafe extern "C" fn(P, S) -> i32,
    fido_dev_close: unsafe extern "C" fn(P) -> i32,
    fido_dev_set_timeout: unsafe extern "C" fn(P, i32) -> i32,
    fido_dev_cancel: unsafe extern "C" fn(P) -> i32,
    fido_dev_is_fido2: unsafe extern "C" fn(P) -> bool,
    fido_dev_has_pin: unsafe extern "C" fn(P) -> bool,
    fido_dev_supports_pin: unsafe extern "C" fn(P) -> bool,
    fido_dev_info_new: unsafe extern "C" fn(usize) -> P,
    fido_dev_info_free: unsafe extern "C" fn(*mut P, usize) -> (),
    fido_dev_info_manifest: unsafe extern "C" fn(P, usize, *mut usize) -> i32,
    fido_dev_info_ptr: unsafe extern "C" fn(P, usize) -> P,
    fido_dev_info_path: unsafe extern "C" fn(P) -> S,
    fido_dev_info_product_string: unsafe extern "C" fn(P) -> S,
    fido_cbor_info_new: unsafe extern "C" fn() -> P,
    fido_cbor_info_free: unsafe extern "C" fn(*mut P) -> (),
    fido_dev_get_cbor_info: unsafe extern "C" fn(P, P) -> i32,
    fido_cbor_info_extensions_len: unsafe extern "C" fn(P) -> usize,
    fido_cbor_info_extensions_ptr: unsafe extern "C" fn(P) -> *const S,
    fido_cbor_info_protocols_len: unsafe extern "C" fn(P) -> usize,
    fido_cbor_info_protocols_ptr: unsafe extern "C" fn(P) -> *const u8,
    fido_cbor_info_algorithm_count: unsafe extern "C" fn(P) -> usize,
    fido_cbor_info_algorithm_cose: unsafe extern "C" fn(P, usize) -> i32,
    fido_cbor_info_algorithm_type: unsafe extern "C" fn(P, usize) -> S,
    fido_cbor_info_aaguid_len: unsafe extern "C" fn(P) -> usize,
    fido_cbor_info_aaguid_ptr: unsafe extern "C" fn(P) -> *const u8,
    fido_cbor_info_fwversion: unsafe extern "C" fn(P) -> u64,
    fido_cred_new: unsafe extern "C" fn() -> P,
    fido_cred_free: unsafe extern "C" fn(*mut P) -> (),
    fido_cred_set_type: unsafe extern "C" fn(P, i32) -> i32,
    fido_cred_set_clientdata_hash: unsafe extern "C" fn(P, *const u8, usize) -> i32,
    fido_cred_set_rp: unsafe extern "C" fn(P, S, S) -> i32,
    fido_cred_set_user: unsafe extern "C" fn(P, *const u8, usize, S, S, S) -> i32,
    fido_cred_set_rk: unsafe extern "C" fn(P, i32) -> i32,
    fido_cred_set_uv: unsafe extern "C" fn(P, i32) -> i32,
    fido_cred_set_extensions: unsafe extern "C" fn(P, i32) -> i32,
    fido_dev_make_cred: unsafe extern "C" fn(P, P, S) -> i32,
    fido_cred_flags: unsafe extern "C" fn(P) -> u8,
    fido_cred_type: unsafe extern "C" fn(P) -> i32,
    fido_cred_fmt: unsafe extern "C" fn(P) -> S,
    fido_cred_rp_id: unsafe extern "C" fn(P) -> S,
    fido_cred_id_len: unsafe extern "C" fn(P) -> usize,
    fido_cred_id_ptr: unsafe extern "C" fn(P) -> *const u8,
    fido_cred_pubkey_len: unsafe extern "C" fn(P) -> usize,
    fido_cred_pubkey_ptr: unsafe extern "C" fn(P) -> *const u8,
    fido_cred_authdata_raw_len: unsafe extern "C" fn(P) -> usize,
    fido_cred_authdata_raw_ptr: unsafe extern "C" fn(P) -> *const u8,
    fido_cred_clientdata_hash_len: unsafe extern "C" fn(P) -> usize,
    fido_cred_clientdata_hash_ptr: unsafe extern "C" fn(P) -> *const u8,
    fido_cred_x5c_len: unsafe extern "C" fn(P) -> usize,
    fido_cred_verify: unsafe extern "C" fn(P) -> i32,
    fido_cred_verify_self: unsafe extern "C" fn(P) -> i32,
    fido_assert_new: unsafe extern "C" fn() -> P,
    fido_assert_free: unsafe extern "C" fn(*mut P) -> (),
    fido_assert_set_rp: unsafe extern "C" fn(P, S) -> i32,
    fido_assert_set_clientdata_hash: unsafe extern "C" fn(P, *const u8, usize) -> i32,
    fido_assert_allow_cred: unsafe extern "C" fn(P, *const u8, usize) -> i32,
    fido_assert_set_up: unsafe extern "C" fn(P, i32) -> i32,
    fido_assert_set_uv: unsafe extern "C" fn(P, i32) -> i32,
    fido_assert_set_extensions: unsafe extern "C" fn(P, i32) -> i32,
    fido_assert_set_hmac_salt: unsafe extern "C" fn(P, *const u8, usize) -> i32,
    fido_dev_get_assert: unsafe extern "C" fn(P, P, S) -> i32,
    fido_assert_count: unsafe extern "C" fn(P) -> usize,
    fido_assert_flags: unsafe extern "C" fn(P, usize) -> u8,
    fido_assert_id_len: unsafe extern "C" fn(P, usize) -> usize,
    fido_assert_id_ptr: unsafe extern "C" fn(P, usize) -> *const u8,
    fido_assert_authdata_raw_len: unsafe extern "C" fn(P, usize) -> usize,
    fido_assert_authdata_raw_ptr: unsafe extern "C" fn(P, usize) -> *const u8,
    fido_assert_clientdata_hash_len: unsafe extern "C" fn(P) -> usize,
    fido_assert_clientdata_hash_ptr: unsafe extern "C" fn(P) -> *const u8,
    fido_assert_hmac_secret_len: unsafe extern "C" fn(P, usize) -> usize,
    fido_assert_hmac_secret_ptr: unsafe extern "C" fn(P, usize) -> *const u8,
    fido_assert_verify: unsafe extern "C" fn(P, usize, i32, P) -> i32,
    es256_pk_new: unsafe extern "C" fn() -> P,
    es256_pk_free: unsafe extern "C" fn(*mut P) -> (),
    es256_pk_from_ptr: unsafe extern "C" fn(P, *const u8, usize) -> i32,
}
impl Api {
    fn load() -> Result<Self> {
        // libfido2 checks presence, not value, of FIDO_DEBUG. Refuse inherited
        // debugging without racing a process-global environment mutation.
        if std::env::var_os("FIDO_DEBUG").is_some() {
            return Err(Error::Unsupported);
        }
        let library =
            unsafe { libc::dlopen(c"libfido2.so.1".as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
        if library.is_null() {
            return Err(Error::Unavailable);
        }
        unsafe fn symbol(library: P, name: &CStr) -> Result<P> {
            let p = unsafe { libc::dlsym(library, name.as_ptr()) };
            if p.is_null() {
                Err(Error::Unavailable)
            } else {
                Ok(p)
            }
        }
        let loaded: Result<Self> = (|| unsafe {
            Ok(Self {
                library,
                _thread_only: PhantomData,
                fido_init: std::mem::transmute::<P, unsafe extern "C" fn(i32) -> ()>(symbol(
                    library,
                    c"fido_init",
                )?),
                fido_set_log_handler: std::mem::transmute::<
                    P,
                    unsafe extern "C" fn(unsafe extern "C" fn(S)) -> (),
                >(symbol(library, c"fido_set_log_handler")?),
                fido_dev_new: std::mem::transmute::<P, unsafe extern "C" fn() -> P>(symbol(
                    library,
                    c"fido_dev_new",
                )?),
                fido_dev_free: std::mem::transmute::<P, unsafe extern "C" fn(*mut P) -> ()>(
                    symbol(library, c"fido_dev_free")?,
                ),
                fido_dev_open: std::mem::transmute::<P, unsafe extern "C" fn(P, S) -> i32>(symbol(
                    library,
                    c"fido_dev_open",
                )?),
                fido_dev_close: std::mem::transmute::<P, unsafe extern "C" fn(P) -> i32>(symbol(
                    library,
                    c"fido_dev_close",
                )?),
                fido_dev_set_timeout: std::mem::transmute::<P, unsafe extern "C" fn(P, i32) -> i32>(
                    symbol(library, c"fido_dev_set_timeout")?,
                ),
                fido_dev_cancel: std::mem::transmute::<P, unsafe extern "C" fn(P) -> i32>(symbol(
                    library,
                    c"fido_dev_cancel",
                )?),
                fido_dev_is_fido2: std::mem::transmute::<P, unsafe extern "C" fn(P) -> bool>(
                    symbol(library, c"fido_dev_is_fido2")?,
                ),
                fido_dev_has_pin: std::mem::transmute::<P, unsafe extern "C" fn(P) -> bool>(
                    symbol(library, c"fido_dev_has_pin")?,
                ),
                fido_dev_supports_pin: std::mem::transmute::<P, unsafe extern "C" fn(P) -> bool>(
                    symbol(library, c"fido_dev_supports_pin")?,
                ),
                fido_dev_info_new: std::mem::transmute::<P, unsafe extern "C" fn(usize) -> P>(
                    symbol(library, c"fido_dev_info_new")?,
                ),
                fido_dev_info_free: std::mem::transmute::<
                    P,
                    unsafe extern "C" fn(*mut P, usize) -> (),
                >(symbol(library, c"fido_dev_info_free")?),
                fido_dev_info_manifest: std::mem::transmute::<
                    P,
                    unsafe extern "C" fn(P, usize, *mut usize) -> i32,
                >(symbol(
                    library,
                    c"fido_dev_info_manifest",
                )?),
                fido_dev_info_ptr: std::mem::transmute::<P, unsafe extern "C" fn(P, usize) -> P>(
                    symbol(library, c"fido_dev_info_ptr")?,
                ),
                fido_dev_info_path: std::mem::transmute::<P, unsafe extern "C" fn(P) -> S>(symbol(
                    library,
                    c"fido_dev_info_path",
                )?),
                fido_dev_info_product_string: std::mem::transmute::<P, unsafe extern "C" fn(P) -> S>(
                    symbol(library, c"fido_dev_info_product_string")?,
                ),
                fido_cbor_info_new: std::mem::transmute::<P, unsafe extern "C" fn() -> P>(symbol(
                    library,
                    c"fido_cbor_info_new",
                )?),
                fido_cbor_info_free: std::mem::transmute::<P, unsafe extern "C" fn(*mut P) -> ()>(
                    symbol(library, c"fido_cbor_info_free")?,
                ),
                fido_dev_get_cbor_info: std::mem::transmute::<P, unsafe extern "C" fn(P, P) -> i32>(
                    symbol(library, c"fido_dev_get_cbor_info")?,
                ),
                fido_cbor_info_extensions_len: std::mem::transmute::<
                    P,
                    unsafe extern "C" fn(P) -> usize,
                >(symbol(
                    library,
                    c"fido_cbor_info_extensions_len",
                )?),
                fido_cbor_info_extensions_ptr: std::mem::transmute::<
                    P,
                    unsafe extern "C" fn(P) -> *const S,
                >(symbol(
                    library,
                    c"fido_cbor_info_extensions_ptr",
                )?),
                fido_cbor_info_protocols_len: std::mem::transmute::<
                    P,
                    unsafe extern "C" fn(P) -> usize,
                >(symbol(
                    library,
                    c"fido_cbor_info_protocols_len",
                )?),
                fido_cbor_info_protocols_ptr: std::mem::transmute::<
                    P,
                    unsafe extern "C" fn(P) -> *const u8,
                >(symbol(
                    library,
                    c"fido_cbor_info_protocols_ptr",
                )?),
                fido_cbor_info_algorithm_count: std::mem::transmute::<
                    P,
                    unsafe extern "C" fn(P) -> usize,
                >(symbol(
                    library,
                    c"fido_cbor_info_algorithm_count",
                )?),
                fido_cbor_info_algorithm_cose: std::mem::transmute::<
                    P,
                    unsafe extern "C" fn(P, usize) -> i32,
                >(symbol(
                    library,
                    c"fido_cbor_info_algorithm_cose",
                )?),
                fido_cbor_info_algorithm_type: std::mem::transmute::<
                    P,
                    unsafe extern "C" fn(P, usize) -> S,
                >(symbol(
                    library,
                    c"fido_cbor_info_algorithm_type",
                )?),
                fido_cbor_info_aaguid_len: std::mem::transmute::<P, unsafe extern "C" fn(P) -> usize>(
                    symbol(library, c"fido_cbor_info_aaguid_len")?,
                ),
                fido_cbor_info_aaguid_ptr: std::mem::transmute::<
                    P,
                    unsafe extern "C" fn(P) -> *const u8,
                >(symbol(
                    library,
                    c"fido_cbor_info_aaguid_ptr",
                )?),
                fido_cbor_info_fwversion: std::mem::transmute::<P, unsafe extern "C" fn(P) -> u64>(
                    symbol(library, c"fido_cbor_info_fwversion")?,
                ),
                fido_cred_new: std::mem::transmute::<P, unsafe extern "C" fn() -> P>(symbol(
                    library,
                    c"fido_cred_new",
                )?),
                fido_cred_free: std::mem::transmute::<P, unsafe extern "C" fn(*mut P) -> ()>(
                    symbol(library, c"fido_cred_free")?,
                ),
                fido_cred_set_type: std::mem::transmute::<P, unsafe extern "C" fn(P, i32) -> i32>(
                    symbol(library, c"fido_cred_set_type")?,
                ),
                fido_cred_set_clientdata_hash: std::mem::transmute::<
                    P,
                    unsafe extern "C" fn(P, *const u8, usize) -> i32,
                >(symbol(
                    library,
                    c"fido_cred_set_clientdata_hash",
                )?),
                fido_cred_set_rp: std::mem::transmute::<P, unsafe extern "C" fn(P, S, S) -> i32>(
                    symbol(library, c"fido_cred_set_rp")?,
                ),
                fido_cred_set_user: std::mem::transmute::<
                    P,
                    unsafe extern "C" fn(P, *const u8, usize, S, S, S) -> i32,
                >(symbol(library, c"fido_cred_set_user")?),
                fido_cred_set_rk: std::mem::transmute::<P, unsafe extern "C" fn(P, i32) -> i32>(
                    symbol(library, c"fido_cred_set_rk")?,
                ),
                fido_cred_set_uv: std::mem::transmute::<P, unsafe extern "C" fn(P, i32) -> i32>(
                    symbol(library, c"fido_cred_set_uv")?,
                ),
                fido_cred_set_extensions: std::mem::transmute::<
                    P,
                    unsafe extern "C" fn(P, i32) -> i32,
                >(symbol(
                    library,
                    c"fido_cred_set_extensions",
                )?),
                fido_dev_make_cred: std::mem::transmute::<P, unsafe extern "C" fn(P, P, S) -> i32>(
                    symbol(library, c"fido_dev_make_cred")?,
                ),
                fido_cred_flags: std::mem::transmute::<P, unsafe extern "C" fn(P) -> u8>(symbol(
                    library,
                    c"fido_cred_flags",
                )?),
                fido_cred_type: std::mem::transmute::<P, unsafe extern "C" fn(P) -> i32>(symbol(
                    library,
                    c"fido_cred_type",
                )?),
                fido_cred_fmt: std::mem::transmute::<P, unsafe extern "C" fn(P) -> S>(symbol(
                    library,
                    c"fido_cred_fmt",
                )?),
                fido_cred_rp_id: std::mem::transmute::<P, unsafe extern "C" fn(P) -> S>(symbol(
                    library,
                    c"fido_cred_rp_id",
                )?),
                fido_cred_id_len: std::mem::transmute::<P, unsafe extern "C" fn(P) -> usize>(
                    symbol(library, c"fido_cred_id_len")?,
                ),
                fido_cred_id_ptr: std::mem::transmute::<P, unsafe extern "C" fn(P) -> *const u8>(
                    symbol(library, c"fido_cred_id_ptr")?,
                ),
                fido_cred_pubkey_len: std::mem::transmute::<P, unsafe extern "C" fn(P) -> usize>(
                    symbol(library, c"fido_cred_pubkey_len")?,
                ),
                fido_cred_pubkey_ptr: std::mem::transmute::<P, unsafe extern "C" fn(P) -> *const u8>(
                    symbol(library, c"fido_cred_pubkey_ptr")?,
                ),
                fido_cred_authdata_raw_len: std::mem::transmute::<
                    P,
                    unsafe extern "C" fn(P) -> usize,
                >(symbol(
                    library,
                    c"fido_cred_authdata_raw_len",
                )?),
                fido_cred_authdata_raw_ptr: std::mem::transmute::<
                    P,
                    unsafe extern "C" fn(P) -> *const u8,
                >(symbol(
                    library,
                    c"fido_cred_authdata_raw_ptr",
                )?),
                fido_cred_clientdata_hash_len: std::mem::transmute::<
                    P,
                    unsafe extern "C" fn(P) -> usize,
                >(symbol(
                    library,
                    c"fido_cred_clientdata_hash_len",
                )?),
                fido_cred_clientdata_hash_ptr: std::mem::transmute::<
                    P,
                    unsafe extern "C" fn(P) -> *const u8,
                >(symbol(
                    library,
                    c"fido_cred_clientdata_hash_ptr",
                )?),
                fido_cred_x5c_len: std::mem::transmute::<P, unsafe extern "C" fn(P) -> usize>(
                    symbol(library, c"fido_cred_x5c_len")?,
                ),
                fido_cred_verify: std::mem::transmute::<P, unsafe extern "C" fn(P) -> i32>(symbol(
                    library,
                    c"fido_cred_verify",
                )?),
                fido_cred_verify_self: std::mem::transmute::<P, unsafe extern "C" fn(P) -> i32>(
                    symbol(library, c"fido_cred_verify_self")?,
                ),
                fido_assert_new: std::mem::transmute::<P, unsafe extern "C" fn() -> P>(symbol(
                    library,
                    c"fido_assert_new",
                )?),
                fido_assert_free: std::mem::transmute::<P, unsafe extern "C" fn(*mut P) -> ()>(
                    symbol(library, c"fido_assert_free")?,
                ),
                fido_assert_set_rp: std::mem::transmute::<P, unsafe extern "C" fn(P, S) -> i32>(
                    symbol(library, c"fido_assert_set_rp")?,
                ),
                fido_assert_set_clientdata_hash: std::mem::transmute::<
                    P,
                    unsafe extern "C" fn(P, *const u8, usize) -> i32,
                >(symbol(
                    library,
                    c"fido_assert_set_clientdata_hash",
                )?),
                fido_assert_allow_cred: std::mem::transmute::<
                    P,
                    unsafe extern "C" fn(P, *const u8, usize) -> i32,
                >(symbol(
                    library,
                    c"fido_assert_allow_cred",
                )?),
                fido_assert_set_up: std::mem::transmute::<P, unsafe extern "C" fn(P, i32) -> i32>(
                    symbol(library, c"fido_assert_set_up")?,
                ),
                fido_assert_set_uv: std::mem::transmute::<P, unsafe extern "C" fn(P, i32) -> i32>(
                    symbol(library, c"fido_assert_set_uv")?,
                ),
                fido_assert_set_extensions: std::mem::transmute::<
                    P,
                    unsafe extern "C" fn(P, i32) -> i32,
                >(symbol(
                    library,
                    c"fido_assert_set_extensions",
                )?),
                fido_assert_set_hmac_salt: std::mem::transmute::<
                    P,
                    unsafe extern "C" fn(P, *const u8, usize) -> i32,
                >(symbol(
                    library,
                    c"fido_assert_set_hmac_salt",
                )?),
                fido_dev_get_assert: std::mem::transmute::<P, unsafe extern "C" fn(P, P, S) -> i32>(
                    symbol(library, c"fido_dev_get_assert")?,
                ),
                fido_assert_count: std::mem::transmute::<P, unsafe extern "C" fn(P) -> usize>(
                    symbol(library, c"fido_assert_count")?,
                ),
                fido_assert_flags: std::mem::transmute::<P, unsafe extern "C" fn(P, usize) -> u8>(
                    symbol(library, c"fido_assert_flags")?,
                ),
                fido_assert_id_len: std::mem::transmute::<P, unsafe extern "C" fn(P, usize) -> usize>(
                    symbol(library, c"fido_assert_id_len")?,
                ),
                fido_assert_id_ptr: std::mem::transmute::<
                    P,
                    unsafe extern "C" fn(P, usize) -> *const u8,
                >(symbol(library, c"fido_assert_id_ptr")?),
                fido_assert_authdata_raw_len: std::mem::transmute::<
                    P,
                    unsafe extern "C" fn(P, usize) -> usize,
                >(symbol(
                    library,
                    c"fido_assert_authdata_raw_len",
                )?),
                fido_assert_authdata_raw_ptr: std::mem::transmute::<
                    P,
                    unsafe extern "C" fn(P, usize) -> *const u8,
                >(symbol(
                    library,
                    c"fido_assert_authdata_raw_ptr",
                )?),
                fido_assert_clientdata_hash_len: std::mem::transmute::<
                    P,
                    unsafe extern "C" fn(P) -> usize,
                >(symbol(
                    library,
                    c"fido_assert_clientdata_hash_len",
                )?),
                fido_assert_clientdata_hash_ptr: std::mem::transmute::<
                    P,
                    unsafe extern "C" fn(P) -> *const u8,
                >(symbol(
                    library,
                    c"fido_assert_clientdata_hash_ptr",
                )?),
                fido_assert_hmac_secret_len: std::mem::transmute::<
                    P,
                    unsafe extern "C" fn(P, usize) -> usize,
                >(symbol(
                    library,
                    c"fido_assert_hmac_secret_len",
                )?),
                fido_assert_hmac_secret_ptr: std::mem::transmute::<
                    P,
                    unsafe extern "C" fn(P, usize) -> *const u8,
                >(symbol(
                    library,
                    c"fido_assert_hmac_secret_ptr",
                )?),
                fido_assert_verify: std::mem::transmute::<
                    P,
                    unsafe extern "C" fn(P, usize, i32, P) -> i32,
                >(symbol(library, c"fido_assert_verify")?),
                es256_pk_new: std::mem::transmute::<P, unsafe extern "C" fn() -> P>(symbol(
                    library,
                    c"es256_pk_new",
                )?),
                es256_pk_free: std::mem::transmute::<P, unsafe extern "C" fn(*mut P) -> ()>(
                    symbol(library, c"es256_pk_free")?,
                ),
                es256_pk_from_ptr: std::mem::transmute::<
                    P,
                    unsafe extern "C" fn(P, *const u8, usize) -> i32,
                >(symbol(library, c"es256_pk_from_ptr")?),
            })
        })();
        if loaded.is_err() {
            unsafe {
                libc::dlclose(library);
            }
        }
        let api = loaded?;
        unsafe {
            (api.fido_init)(2);
            (api.fido_set_log_handler)(discard_log);
        };
        Ok(api)
    }
    fn provenance(&self) -> Result<String> {
        let mut info = std::mem::MaybeUninit::<libc::Dl_info>::uninit();
        if unsafe { libc::dladdr(self.fido_init as *const libc::c_void, info.as_mut_ptr()) } == 0 {
            return Err(Error::Unavailable);
        }
        let info = unsafe { info.assume_init() };
        c_string(info.dli_fname, 4096)
    }
}
impl Drop for Api {
    fn drop(&mut self) {
        unsafe {
            libc::dlclose(self.library);
        }
    }
}
struct Object<'a> {
    p: P,
    free: unsafe extern "C" fn(*mut P),
    _api: &'a Api,
}
impl<'a> Object<'a> {
    fn new(api: &'a Api, p: P, free: unsafe extern "C" fn(*mut P)) -> Result<Self> {
        if p.is_null() {
            Err(Error::Unavailable)
        } else {
            Ok(Self { p, free, _api: api })
        }
    }
}
impl Drop for Object<'_> {
    fn drop(&mut self) {
        unsafe {
            (self.free)(&mut self.p);
        }
    }
}
struct Device<'a>(Object<'a>);
impl Drop for Device<'_> {
    fn drop(&mut self) {
        unsafe {
            (self.0._api.fido_dev_close)(self.0.p);
        }
    }
}
fn c_string(p: S, max: usize) -> Result<String> {
    if p.is_null() {
        return Err(Error::Unsupported);
    }
    let n = unsafe { libc::strnlen(p, max + 1) };
    if n > max {
        return Err(Error::Unsupported);
    }
    Ok(String::from_utf8_lossy(unsafe { std::slice::from_raw_parts(p.cast(), n) }).into_owned())
}
unsafe fn bytes<'a>(p: *const u8, n: usize, min: usize, max: usize) -> Result<&'a [u8]> {
    if p.is_null() || n < min || n > max {
        return Err(Error::WrongCredential);
    }
    Ok(unsafe { std::slice::from_raw_parts(p, n) })
}
fn ok(r: i32) -> Result<()> {
    if r == 0 {
        Ok(())
    } else {
        Err(status_error(r, false, false))
    }
}
pub(super) fn status_error(r: i32, deadline: bool, cancelled: bool) -> Error {
    if cancelled {
        return Error::Cancelled;
    }
    if deadline {
        return Error::Deadline;
    }
    match r {
        0x31 | 0x33 => Error::PinInvalid,
        0x32 | 0x34 => Error::PinBlocked,
        0x35 | 0x36 | 0x37 | 0x38 => Error::PinPrerequisite,
        0x22 | 0x2e | -6 => Error::WrongCredential,
        0x16 | 0x26 | 0x2b | 0x2c => Error::Unsupported,
        0x27 | 0x30 => Error::Denied,
        0x2d => Error::Cancelled,
        0x05 | 0x2f | 0x3a => Error::Deadline,
        _ => Error::Io,
    }
}
fn call(control: &Control, r: i32) -> Result<()> {
    control.check()?;
    ok(r)
}
fn open<'a>(api: &'a Api, hint: &DeviceHint, timeout: i32) -> Result<Device<'a>> {
    let object = Object::new(api, unsafe { (api.fido_dev_new)() }, api.fido_dev_free)?;
    ok(unsafe { (api.fido_dev_set_timeout)(object.p, timeout) })?;
    if unsafe { (api.fido_dev_open)(object.p, hint.path.as_ptr()) } != 0 {
        return Err(Error::Absent);
    }
    Ok(Device(object))
}
pub(super) fn discover() -> Result<Vec<DeviceHint>> {
    let api = Api::load()?;
    let list = unsafe { (api.fido_dev_info_new)(16) };
    if list.is_null() {
        return Err(Error::Unavailable);
    }
    struct List<'a>(&'a Api, P);
    impl Drop for List<'_> {
        fn drop(&mut self) {
            unsafe {
                (self.0.fido_dev_info_free)(&mut self.1, 16);
            }
        }
    }
    let guard = List(&api, list);
    let mut n = 0;
    ok(unsafe { (api.fido_dev_info_manifest)(list, 16, &mut n) })?;
    if n > 16 {
        return Err(Error::Unsupported);
    }
    let mut found = Vec::new();
    for i in 0..n {
        let p = unsafe { (api.fido_dev_info_ptr)(list, i) };
        if p.is_null() {
            return Err(Error::Unavailable);
        }
        let path = c_string(unsafe { (api.fido_dev_info_path)(p) }, 4096)?;
        // libfido2 also supports NFC, BLE, pcsc, and Windows. This profile does not.
        if !path.starts_with("/dev/hidraw")
            || !path[11..].bytes().all(|c| c.is_ascii_digit())
            || path.len() == 11
        {
            continue;
        }
        let product = c_string(unsafe { (api.fido_dev_info_product_string)(p) }, 128)?;
        found.push(DeviceHint {
            path: CString::new(path).map_err(|_| Error::Unsupported)?,
            product,
        });
    }
    drop(guard);
    Ok(found)
}
pub(super) fn inspect(hint: &DeviceHint) -> Result<DeviceCapabilities> {
    let api = Api::load()?;
    let device = open(&api, hint, 5000)?;
    capabilities(&api, &device, hint, None)
}
fn capabilities(
    api: &Api,
    device: &Device<'_>,
    hint: &DeviceHint,
    control: Option<&Control>,
) -> Result<DeviceCapabilities> {
    let d = device.0.p;
    if let Some(control) = control {
        ok(unsafe { (api.fido_dev_set_timeout)(d, control.timeout_ms()?) })?;
    }
    let ctap2 = unsafe { (api.fido_dev_is_fido2)(d) };
    if !ctap2 {
        return Err(Error::Unsupported);
    }
    let info = Object::new(
        api,
        unsafe { (api.fido_cbor_info_new)() },
        api.fido_cbor_info_free,
    )?;
    ok(unsafe { (api.fido_dev_get_cbor_info)(d, info.p) })?;
    let n = unsafe { (api.fido_cbor_info_extensions_len)(info.p) };
    let p = unsafe { (api.fido_cbor_info_extensions_ptr)(info.p) };
    if n > 64 || (n > 0 && p.is_null()) {
        return Err(Error::Unsupported);
    }
    let mut hmac_secret = false;
    for i in 0..n {
        if c_string(unsafe { *p.add(i) }, 64)? == "hmac-secret" {
            hmac_secret = true;
        }
    }
    let n = unsafe { (api.fido_cbor_info_protocols_len)(info.p) };
    let p = unsafe { (api.fido_cbor_info_protocols_ptr)(info.p) };
    let pin_protocols = if n == 0 {
        Vec::new()
    } else {
        unsafe { bytes(p, n, 1, 8)? }.to_vec()
    };
    let n = unsafe { (api.fido_cbor_info_algorithm_count)(info.p) };
    if n > 64 {
        return Err(Error::Unsupported);
    }
    // CTAP2.0 may omit algorithms; ES256 is mandatory there and actual makeCredential verifies support.
    let mut es256 = n == 0;
    for i in 0..n {
        if unsafe { (api.fido_cbor_info_algorithm_cose)(info.p, i) } == -7
            && c_string(
                unsafe { (api.fido_cbor_info_algorithm_type)(info.p, i) },
                32,
            )? == "public-key"
        {
            es256 = true;
        }
    }
    let aaguid = unsafe {
        bytes(
            (api.fido_cbor_info_aaguid_ptr)(info.p),
            (api.fido_cbor_info_aaguid_len)(info.p),
            16,
            16,
        )?
    }
    .try_into()
    .map_err(|_| Error::Unsupported)?;
    let fw = unsafe { (api.fido_cbor_info_fwversion)(info.p) };
    Ok(DeviceCapabilities {
        library_path: api.provenance()?,
        product: hint.product.clone(),
        ctap2,
        hmac_secret,
        client_pin_set: unsafe { (api.fido_dev_supports_pin)(d) && (api.fido_dev_has_pin)(d) },
        pin_protocols,
        es256,
        aaguid,
        firmware_version: if fw == 0 { None } else { Some(fw) },
    })
}
fn require_capabilities(c: &DeviceCapabilities) -> Result<()> {
    if !c.ctap2 || !c.hmac_secret || !c.es256 || !c.pin_protocols.iter().any(|p| *p == 1 || *p == 2)
    {
        return Err(Error::Unsupported);
    }
    if !c.client_pin_set {
        return Err(Error::PinPrerequisite);
    }
    Ok(())
}

pub(super) fn register(
    hint: &DeviceHint,
    vault: [u8; 32],
    slot: [u8; 16],
    control: &Control,
) -> Result<HardwareDescriptor> {
    let api = Api::load()?;
    let device = open(&api, hint, control.timeout_ms()?)?;
    require_capabilities(&capabilities(&api, &device, hint, Some(control))?)?;
    control.check()?;
    let user = random::<32>();
    let hmac_salt = random::<32>();
    let kdf_salt = random::<32>();
    let mut context = Vec::new();
    context.extend_from_slice(&vault);
    context.extend_from_slice(&slot);
    let challenge = challenge(control, &context);
    let cred = Object::new(&api, unsafe { (api.fido_cred_new)() }, api.fido_cred_free)?;
    unsafe {
        ok((api.fido_cred_set_type)(cred.p, -7))?;
        ok((api.fido_cred_set_clientdata_hash)(
            cred.p,
            challenge.as_ptr(),
            32,
        ))?;
        ok((api.fido_cred_set_rp)(
            cred.p,
            c"cec-wallet-local.dev.invalid".as_ptr(),
            c"CEC local vault development".as_ptr(),
        ))?;
        ok((api.fido_cred_set_user)(
            cred.p,
            user.as_ptr(),
            32,
            c"CEC local vault".as_ptr(),
            c"CEC local vault".as_ptr(),
            ptr::null(),
        ))?;
        ok((api.fido_cred_set_rk)(cred.p, 1))?; // FIDO_OPT_FALSE
        ok((api.fido_cred_set_uv)(cred.p, 2))?; // FIDO_OPT_TRUE, translated to Client PIN token by libfido2
        ok((api.fido_cred_set_extensions)(cred.p, 1))?;
    }
    let pin = prompt_pin(control)?;
    control.check()?;
    let io_ms = control.timeout_ms()?;
    ok(unsafe { (api.fido_dev_set_timeout)(device.0.p, io_ms) })?;
    let io_deadline = Instant::now() + Duration::from_millis(io_ms as u64);
    let r = unsafe { (api.fido_dev_make_cred)(device.0.p, cred.p, pin.as_ptr().cast()) };
    if r != 0 {
        // The request crossed the authenticator boundary. Keep its durable intent
        // even for a reported rejection; no automatic reenrollment is authorized.
        let mut error = status_error(
            r,
            Instant::now() >= control.deadline,
            control.cancelled.load(Ordering::Acquire),
        )
        .enrollment_uncertain(EnrollmentStage::MakeCredential, Some(r));
        // RX is not intrinsically a timeout. Classify it only when this exact
        // finite I/O budget elapsed, while retaining the actual provider status.
        if r == -2
            && Instant::now() >= io_deadline
            && Instant::now() < control.deadline
            && !control.cancelled.load(Ordering::Acquire)
        {
            error = Error::EnrollmentUncertainDetails {
                stage: EnrollmentStage::MakeCredential,
                cause: EnrollmentCause::IoTimeout,
                status: Some(r),
            };
        }
        return Err(error);
    }
    // From this point any failed validation/late revocation has a created-or-uncertain
    // credential. No automatic new credential or deletion is attempted.
    let mut stage = EnrollmentStage::ResponseContext;
    let mut status = None;
    let after_creation = (|| {
        unsafe {
            if (api.fido_cred_flags)(cred.p) & 5 != 5
                || (api.fido_cred_type)(cred.p) != -7
                || c_string((api.fido_cred_rp_id)(cred.p), 64)? != RP
            {
                return Err(Error::WrongCredential);
            }
            stage = EnrollmentStage::AuthenticatorData;
            let raw = bytes(
                (api.fido_cred_authdata_raw_ptr)(cred.p),
                (api.fido_cred_authdata_raw_len)(cred.p),
                37,
                8192,
            )?;
            let expected = Sha256::digest(RP.as_bytes());
            if raw[..32] != expected[..] || raw[32] & 0x80 == 0 {
                return Err(Error::WrongCredential);
            }
            stage = EnrollmentStage::CeremonyChallenge;
            if bytes(
                (api.fido_cred_clientdata_hash_ptr)(cred.p),
                (api.fido_cred_clientdata_hash_len)(cred.p),
                32,
                32,
            )? != challenge
            {
                return Err(Error::WrongCredential);
            }
            // Packed attestation only; certificates are signature verification inputs,
            // not a vendor trust chain. Self-attestation is separately verified.
            stage = EnrollmentStage::AttestationFormat;
            if c_string((api.fido_cred_fmt)(cred.p), 32)? != "packed" {
                return Err(Error::Unsupported);
            }
            stage = EnrollmentStage::AttestationVerification;
            let verified = if (api.fido_cred_x5c_len)(cred.p) > 0 {
                (api.fido_cred_verify)(cred.p)
            } else {
                (api.fido_cred_verify_self)(cred.p)
            };
            if verified != 0 {
                status = Some(verified);
                return Err(Error::EnrollmentUncertainDetails {
                    stage,
                    cause: EnrollmentCause::VerificationRejected,
                    status,
                });
            }
            stage = EnrollmentStage::CredentialMetadata;
            let credential = bytes(
                (api.fido_cred_id_ptr)(cred.p),
                (api.fido_cred_id_len)(cred.p),
                1,
                MAX_CREDENTIAL_ID,
            )?
            .to_vec();
            let public_key = bytes(
                (api.fido_cred_pubkey_ptr)(cred.p),
                (api.fido_cred_pubkey_len)(cred.p),
                64,
                64,
            )?
            .try_into()
            .map_err(|_| Error::WrongCredential)?;
            let descriptor = HardwareDescriptor {
                vault,
                slot,
                hmac_salt,
                kdf_salt,
                user,
                credential,
                public_key,
            };
            stage = EnrollmentStage::DescriptorEncoding;
            HardwareDescriptor::decode(&descriptor.encode())?;
            // Persist this exact public receipt before a separate assertion worker.
            Ok(descriptor)
        }
    })();
    // A successful makeCredential with unusable/uncertain output must never look
    // like a harmless absent-device failure that callers might automatically retry.
    after_creation.map_err(|error| match error {
        Error::EnrollmentUncertainDetails { .. } => error,
        _ => error.enrollment_uncertain(stage, status),
    })
}
pub(super) fn authenticate(
    hint: &DeviceHint,
    descriptor: HardwareDescriptor,
    control: &Control,
) -> Result<HardwareMaterial> {
    authenticate_with(
        hint,
        &HardwareAssertionIdentity {
            credential: &descriptor.credential,
            public_key: &descriptor.public_key,
        },
        control,
        &descriptor.hmac_salt,
        &descriptor.encode(),
        false,
        |secret| control.material(descriptor.clone(), secret),
    )
}
/// Shared verified assertion boundary. The callback sees only a fresh exact
/// extension result after all existing credential, PIN, UP/UV and signature checks.
pub(super) fn authenticate_with<T>(
    hint: &DeviceHint,
    descriptor: &HardwareAssertionIdentity<'_>,
    control: &Control,
    hmac_salt: &[u8; 32],
    challenge_context: &[u8],
    package: bool,
    material: impl FnOnce(&[u8]) -> Result<T>,
) -> Result<T> {
    let api = Api::load()?;
    // Reject invalid stored curve points before a device/PIN ceremony.
    let pk = Object::new(&api, unsafe { (api.es256_pk_new)() }, api.es256_pk_free)?;
    if unsafe { (api.es256_pk_from_ptr)(pk.p, descriptor.public_key.as_ptr(), 64) } != 0 {
        return Err(Error::Descriptor);
    }

    let device = open(&api, hint, control.timeout_ms()?)?;
    require_capabilities(&capabilities(&api, &device, hint, Some(control))?)?;
    control.check()?;
    let pin = prompt_pin_for(control, package)?;
    assertion(
        &api,
        &device,
        descriptor,
        control,
        &pin,
        hmac_salt,
        challenge_context,
        material,
    )
}
fn assertion<T>(
    api: &Api,
    device: &Device<'_>,
    descriptor: &HardwareAssertionIdentity<'_>,
    control: &Control,
    pin: &[u8],
    hmac_salt: &[u8; 32],
    challenge_context: &[u8],
    material: impl FnOnce(&[u8]) -> Result<T>,
) -> Result<T> {
    control.check()?;
    let challenge = challenge(control, challenge_context);
    let assertion = Object::new(
        api,
        unsafe { (api.fido_assert_new)() },
        api.fido_assert_free,
    )?;
    unsafe {
        ok((api.fido_assert_set_rp)(
            assertion.p,
            c"cec-wallet-local.dev.invalid".as_ptr(),
        ))?;
        ok((api.fido_assert_set_clientdata_hash)(
            assertion.p,
            challenge.as_ptr(),
            32,
        ))?;
        ok((api.fido_assert_allow_cred)(
            assertion.p,
            descriptor.credential.as_ptr(),
            descriptor.credential.len(),
        ))?;
        ok((api.fido_assert_set_up)(assertion.p, 2))?;
        ok((api.fido_assert_set_uv)(assertion.p, 2))?;
        ok((api.fido_assert_set_extensions)(assertion.p, 1))?;
        ok((api.fido_assert_set_hmac_salt)(
            assertion.p,
            hmac_salt.as_ptr(),
            32,
        ))?;
        ok((api.fido_dev_set_timeout)(
            device.0.p,
            control.timeout_ms()?,
        ))?;
        let r = (api.fido_dev_get_assert)(device.0.p, assertion.p, pin.as_ptr().cast());
        if control.cancelled.load(Ordering::Acquire) {
            // Same owning thread only. Never races RX, close, or free.
            let _ = (api.fido_dev_set_timeout)(device.0.p, 1000);
            let _ = (api.fido_dev_cancel)(device.0.p);
            return Err(Error::Cancelled);
        }
        control.check()?;
        if matches!(r, 0x35..=0x38) {
            return Err(Error::AssertionPinPrerequisite { status: r });
        }
        call(control, r)?;
        if (api.fido_assert_count)(assertion.p) != 1
            || (api.fido_assert_flags)(assertion.p, 0) & 5 != 5
        {
            return Err(Error::WrongCredential);
        }
        if bytes(
            (api.fido_assert_id_ptr)(assertion.p, 0),
            (api.fido_assert_id_len)(assertion.p, 0),
            1,
            MAX_CREDENTIAL_ID,
        )? != descriptor.credential
        {
            return Err(Error::WrongCredential);
        }
        let raw = bytes(
            (api.fido_assert_authdata_raw_ptr)(assertion.p, 0),
            (api.fido_assert_authdata_raw_len)(assertion.p, 0),
            37,
            8192,
        )?;
        let expected = Sha256::digest(RP.as_bytes());
        if raw[..32] != expected[..] {
            return Err(Error::WrongCredential);
        }
        if bytes(
            (api.fido_assert_clientdata_hash_ptr)(assertion.p),
            (api.fido_assert_clientdata_hash_len)(assertion.p),
            32,
            32,
        )? != challenge
        {
            return Err(Error::WrongCredential);
        }
        let pk = Object::new(api, (api.es256_pk_new)(), api.es256_pk_free)?;
        ok((api.es256_pk_from_ptr)(
            pk.p,
            descriptor.public_key.as_ptr(),
            64,
        ))?;
        ok((api.fido_assert_verify)(assertion.p, 0, -7, pk.p))?;
        let n = (api.fido_assert_hmac_secret_len)(assertion.p, 0);
        let p = (api.fido_assert_hmac_secret_ptr)(assertion.p, 0);
        if n != 32 || p.is_null() {
            return Err(Error::MalformedSecret);
        }
        // Copy only the exact 32-byte extension result into zeroizing ownership;
        // libfido2's fido_assert_free wipes its internal blob before release.
        let secret = Zeroizing::new(
            <[u8; 32]>::try_from(std::slice::from_raw_parts(p, n))
                .map_err(|_| Error::MalformedSecret)?,
        );
        material(&*secret)
    }
}
