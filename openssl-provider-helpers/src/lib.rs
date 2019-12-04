/* Copyright (C) 2023 Jeroen Vollenbrock <jeroen@vollenbrock.nl>
 *
 * SPDX-License-Identifier: MIT
 *
 * Rust FFI bindings for the openssl-provider-helpers C library (opensslmissing)
 * This library provides helper functions for OpenSSL 3.0+ providers,
 * particularly for RSA signature operations and OAEP decryption.
 * The actual implementation is in C and built via build.rs.
 */

use std::os::raw::{c_char, c_int, c_uchar, c_void};

/// Opaque OpenSSL types - we don't need their internal structure
#[repr(C)]
pub struct EVP_MD {
    _private: [u8; 0],
}

#[repr(C)]
pub struct EVP_MD_CTX {
    _private: [u8; 0],
}

#[repr(C)]
pub struct OSSL_LIB_CTX {
    _private: [u8; 0],
}

#[repr(C)]
pub struct OSSL_PARAM {
    _private: [u8; 0],
}

/// Signature context structure
#[repr(C)]
pub struct OsslmSigCtx {
    pub md: *mut EVP_MD,
    pub mctx: *mut EVP_MD_CTX,
    pub mgf1: *mut EVP_MD,
    pub padding: c_int,
    pub salt_len: c_int,
    pub libctx: *mut OSSL_LIB_CTX,
}

/// Decryption context structure
#[repr(C)]
pub struct OsslmDecCtx {
    pub padding: c_int,
    pub md: *mut EVP_MD,
    pub mgfmd: *mut EVP_MD,
    pub label: *mut c_uchar,
    pub label_size: usize,
    pub libctx: *mut OSSL_LIB_CTX,
}

/// Type alias for signature sign function pointer
pub type OsslFuncSignatureSignFn = unsafe extern "C" fn(
    ctx: *mut c_void,
    sig: *mut c_uchar,
    siglen: *mut usize,
    sigsize: usize,
    tbs: *const c_uchar,
    tbslen: usize,
) -> c_int;

extern "C" {
    /// Convert a digest to a form suitable for signing (adds DigestInfo for RSA)
    ///
    /// # Safety
    /// All pointers must be valid. The caller is responsible for freeing `to_sign`.
    pub fn osslm_rsa_digest_to_sign(
        md: *mut EVP_MD,
        digest: *const c_uchar,
        digest_len: c_int,
        to_sign: *mut *mut c_uchar,
        to_sign_len: *mut usize,
    ) -> c_int;

    /// Allocate and convert big-endian to host byte order
    ///
    /// # Safety
    /// All pointers must be valid. The caller must free `dst` using `bn_b2h_free`.
    pub fn bn_b2h_alloc(dst: *mut *mut c_uchar, src: *mut c_uchar, len: c_int) -> c_int;

    /// Free memory allocated by `bn_b2h_alloc`
    ///
    /// # Safety
    /// `src` must have been allocated by `bn_b2h_alloc`.
    pub fn bn_b2h_free(src: *mut c_uchar);

    /// Apply RSA signature padding (PKCS#1 v1.5 or PSS)
    ///
    /// # Safety
    /// All pointers must be valid. `padded` must have at least `padsize` bytes allocated.
    pub fn osslm_rsa_signature_pad(
        sctx: *mut OsslmSigCtx,
        padded: *mut c_uchar,
        padsize: c_int,
        from: *const c_uchar,
        fsize: c_int,
    ) -> c_int;

    /// Remove OAEP padding from RSA decryption
    ///
    /// # Safety
    /// All pointers must be valid. `to` must have sufficient space allocated.
    pub fn osslm_rsa_unpad_oaep(
        ctx: *mut OsslmDecCtx,
        to: *mut c_uchar,
        tosize: *mut usize,
        from: *const c_uchar,
        fromsize: c_int,
    ) -> c_int;

    /// Free decryption context
    ///
    /// # Safety
    /// `ctx` must be a valid pointer to an `OsslmDecCtx`.
    pub fn osslm_decryption_freectx(ctx: *mut OsslmDecCtx);

    /// Set parameters for decryption context
    ///
    /// # Safety
    /// All pointers must be valid. `params` must be a valid OSSL_PARAM array.
    pub fn osslm_decryption_set_params(dctx: *mut OsslmDecCtx, params: *const OSSL_PARAM) -> c_int;

    /// Get settable parameters for decryption
    ///
    /// # Safety
    /// All pointers must be valid or null.
    pub fn osslm_decryption_settable_params(ctx: *mut c_void, provctx: *mut c_void) -> *const OSSL_PARAM;

    /// Initialize signature digest operation
    ///
    /// # Safety
    /// All pointers must be valid. `mdname` must be a valid null-terminated C string.
    pub fn osslm_signature_digest_init(ctx: *mut OsslmSigCtx, mdname: *const c_char, params: *const OSSL_PARAM) -> c_int;

    /// Update signature digest with data
    ///
    /// # Safety
    /// All pointers must be valid. `data` must point to at least `datalen` bytes.
    pub fn osslm_signature_digest_update(ctx: *mut OsslmSigCtx, data: *const c_uchar, datalen: usize) -> c_int;

    /// Finalize signature digest and sign
    ///
    /// # Safety
    /// All pointers must be valid. `sig` must have at least `sigsize` bytes allocated.
    pub fn osslm_signature_digest_final(
        ctx: *mut OsslmSigCtx,
        sig: *mut c_uchar,
        siglen: *mut usize,
        sigsize: usize,
        rsa: c_int,
        ssf: OsslFuncSignatureSignFn,
        sctx: *mut c_void,
    ) -> c_int;

    /// Duplicate signature context
    ///
    /// # Safety
    /// Both pointers must be valid.
    pub fn osslm_signature_dupctx(oldctx: *mut OsslmSigCtx, newctx: *mut OsslmSigCtx) -> c_int;

    /// Free signature context
    ///
    /// # Safety
    /// `sctx` must be a valid pointer to an `OsslmSigCtx`.
    pub fn osslm_signature_freectx(sctx: *mut OsslmSigCtx);

    /// Get parameters from signature context
    ///
    /// # Safety
    /// All pointers must be valid. `params` must be a valid OSSL_PARAM array.
    pub fn osslm_signature_get_params(ctx: *mut OsslmSigCtx, ecc: c_int, params: *mut OSSL_PARAM) -> c_int;

    /// Set parameters for signature context
    ///
    /// # Safety
    /// All pointers must be valid. `params` must be a valid OSSL_PARAM array.
    pub fn osslm_signature_set_params(ctx: *mut OsslmSigCtx, params: *const OSSL_PARAM) -> c_int;

    /// Get gettable parameters for signature
    ///
    /// # Safety
    /// All pointers must be valid or null.
    pub fn osslm_signature_gettable_params(ctx: *mut c_void, pctx: *mut c_void) -> *const OSSL_PARAM;

    /// Get settable parameters for signature
    ///
    /// # Safety
    /// All pointers must be valid or null.
    pub fn osslm_signature_settable_params(ctx: *mut c_void, pctx: *mut c_void) -> *const OSSL_PARAM;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_struct_sizes() {
        // Ensure structs have the expected layout
        assert_eq!(
            std::mem::size_of::<OsslmSigCtx>(),
            std::mem::size_of::<usize>() * 4 + std::mem::size_of::<c_int>() * 2
        );
        assert_eq!(
            std::mem::size_of::<OsslmDecCtx>(),
            std::mem::size_of::<usize>() * 5 + std::mem::size_of::<c_int>() * 2
        );
    }
}
