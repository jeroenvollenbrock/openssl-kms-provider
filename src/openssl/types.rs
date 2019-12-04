//! OpenSSL type definitions and FFI declarations
//!
//! This module contains OpenSSL-specific types, structs, and extern "C" function declarations.

use libc::{c_char, c_int, c_uchar, c_uint, c_void};
use std::ptr;

// ============================================================================
// Type Aliases
// ============================================================================

pub type OSSL_CORE_HANDLE = *mut c_void;
pub type OSSL_CORE_CTX = *mut c_void;
pub type OSSL_CORE_BIO = *mut c_void;
pub type OSSL_PARAM_BLD = *mut c_void;
pub type OSSL_CALLBACK = extern "C" fn(*const OSSL_PARAM, *mut c_void) -> c_int;
pub type OSSL_PASSPHRASE_CALLBACK = extern "C" fn(*mut c_char, usize, *mut usize, *const c_void, *mut c_void) -> c_int;

// ============================================================================
// OSSL_PARAM struct
// ============================================================================

#[repr(C)]
pub struct OSSL_PARAM {
    pub key: *const c_char,
    pub data_type: c_uint,
    pub data: *mut c_void,
    pub data_size: usize,
    pub return_size: usize,
}

impl Default for OSSL_PARAM {
    fn default() -> Self {
        Self {
            key: ptr::null(),
            data_type: 0,
            data: ptr::null_mut(),
            data_size: 0,
            return_size: 0,
        }
    }
}

// SAFETY: OSSL_PARAM contains pointers to constant data which are safe to share between threads
unsafe impl Send for OSSL_PARAM {}
unsafe impl Sync for OSSL_PARAM {}

// ============================================================================
// OSSL_DISPATCH struct
// ============================================================================

#[repr(C)]
pub struct OSSL_DISPATCH {
    pub function_id: c_uint,
    pub function: *const c_void,
}

// SAFETY: OSSL_DISPATCH contains function pointers which are safe to share between threads
// These are read-only dispatch tables that are initialized once and never modified
unsafe impl Send for OSSL_DISPATCH {}
unsafe impl Sync for OSSL_DISPATCH {}

// ============================================================================
// OSSL_ALGORITHM struct
// ============================================================================

#[repr(C)]
#[derive(Copy, Clone)]
pub struct OSSL_ALGORITHM {
    pub algorithm_names: *const c_char,
    pub property_definition: *const c_char,
    pub implementation: *const OSSL_DISPATCH,
    pub algorithm_description: *const c_char,
}

// SAFETY: OSSL_ALGORITHM contains function pointers and constant strings which are safe to share between threads
unsafe impl Send for OSSL_ALGORITHM {}
unsafe impl Sync for OSSL_ALGORITHM {}

// ============================================================================
// Provider context structure
// ============================================================================

#[repr(C)]
pub struct OSSL_PROVIDER_CTX {
    pub handle: OSSL_CORE_HANDLE,
}

// ============================================================================
// External OpenSSL Functions - BIO
// ============================================================================

extern "C" {
    pub fn BIO_new_from_core_bio(libctx: *mut c_void, coreio: OSSL_CORE_BIO) -> *mut c_void;
    pub fn BIO_new_mem_buf(buf: *const c_void, len: c_int) -> *mut c_void;
    pub fn BIO_write(bio: *mut c_void, data: *const c_void, len: c_int) -> c_int;
    pub fn BIO_read(bio: *mut c_void, data: *mut c_void, len: c_int) -> c_int;
    pub fn BIO_free(bio: *mut c_void) -> c_int;
}

// ============================================================================
// External OpenSSL Functions - EVP
// ============================================================================

extern "C" {
    pub fn EVP_MD_get_type(md: *const c_void) -> c_int;
}

// ============================================================================
// External OpenSSL Functions - RSA
// ============================================================================

extern "C" {
    pub fn d2i_RSA_PUBKEY_bio(bp: *mut c_void, rsa: *mut *mut c_void) -> *mut c_void;
    pub fn RSA_get0_key(r: *const c_void, n: *mut *const c_void, e: *mut *const c_void, d: *mut *const c_void);
    pub fn RSA_free(rsa: *mut c_void);
}

// ============================================================================
// External OpenSSL Functions - EC
// ============================================================================

extern "C" {
    pub fn d2i_EC_PUBKEY_bio(bp: *mut c_void, ec_key: *mut *mut c_void) -> *mut c_void;
    pub fn EC_KEY_get0_group(key: *const c_void) -> *const c_void;
    pub fn EC_KEY_get0_public_key(key: *const c_void) -> *const c_void;
    pub fn EC_KEY_free(key: *mut c_void);
    pub fn EC_GROUP_get_curve_name(group: *const c_void) -> c_int;
    pub fn EC_POINT_point2oct(
        group: *const c_void,
        p: *const c_void,
        form: c_int,
        buf: *mut c_uchar,
        len: usize,
        ctx: *mut c_void,
    ) -> usize;
}

// ============================================================================
// External OpenSSL Functions - BIGNUM
// ============================================================================

extern "C" {
    pub fn BN_num_bits(a: *const c_void) -> c_int;
    pub fn BN_bn2bin(a: *const c_void, to: *mut c_uchar) -> c_int;
}

// ============================================================================
// External OpenSSL Functions - Objects
// ============================================================================

extern "C" {
    pub fn OBJ_nid2sn(n: c_int) -> *const c_char;
}

// ============================================================================
// Helper Functions
// ============================================================================

/// Convert raw bytes to Vec (from C buffer)
///
/// # Safety
/// The pointer must be valid for reading `elts` elements of type T
pub unsafe fn from_buf_raw<T: Clone>(ptr: *const T, elts: usize) -> Vec<T> {
    std::slice::from_raw_parts(ptr, elts).to_vec()
}

/// Convert a Result to OpenSSL provider result codes
pub fn result_to_ossl<T, E>(result: Result<T, E>) -> c_int {
    use super::constants::{OSSL_PROVIDER_FAILURE, OSSL_PROVIDER_SUCCESS};
    match result {
        Ok(_) => OSSL_PROVIDER_SUCCESS,
        Err(_) => OSSL_PROVIDER_FAILURE,
    }
}
