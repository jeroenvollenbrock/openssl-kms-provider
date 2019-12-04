//! Signature operations for KMS provider
//!
//! This module implements OSSL_OP_SIGNATURE operations using AWS KMS for signing.

use crate::constants::*;
use crate::kms::*;
use crate::openssl::*;
use crate::KMSKeyData;
use libc::{c_char, c_int, c_uchar, c_void};
use log::{debug, error, trace};
use openssl_provider_helpers;
use std::ptr;

// ============================================================================
// Signature context
// ============================================================================

#[repr(C)]
pub struct KMSSignCtx {
    /// Pointer to key data (borrowed, not owned)
    pub key: *mut KMSKeyData,
    pub sctx: openssl_provider_helpers::OsslmSigCtx,
}

// ============================================================================
// Signature Functions
// ============================================================================

pub extern "C" fn kms_sig_newctx(provctx: *mut c_void, _propq: *const c_char) -> *mut c_void {
    let ctx = Box::new(KMSSignCtx {
        key: ptr::null_mut(),
        sctx: openssl_provider_helpers::OsslmSigCtx {
            md: ptr::null_mut(),
            mctx: ptr::null_mut(),
            mgf1: ptr::null_mut(),
            padding: 0,
            salt_len: 0,
            libctx: provctx as *mut openssl_provider_helpers::OSSL_LIB_CTX,
        },
    });
    Box::into_raw(ctx) as *mut c_void
}

pub extern "C" fn kms_sig_freectx(ctx: *mut c_void) {
    if !ctx.is_null() {
        let _ = unsafe { Box::from_raw(ctx as *mut KMSSignCtx) };
    }
}

pub extern "C" fn kms_sig_dupctx(ctx: *const c_void) -> *mut c_void {
    trace!("kms_sig_dupctx called");
    if ctx.is_null() {
        return ptr::null_mut();
    }
    unsafe {
        let oldctx = &*(ctx as *const KMSSignCtx);
        let mut newctx = Box::new(KMSSignCtx {
            key: oldctx.key,
            sctx: openssl_provider_helpers::OsslmSigCtx {
                md: ptr::null_mut(),
                mctx: ptr::null_mut(),
                mgf1: ptr::null_mut(),
                padding: 0,
                salt_len: 0,
                libctx: oldctx.sctx.libctx,
            },
        });

        if openssl_provider_helpers::osslm_signature_dupctx(&oldctx.sctx as *const _ as *mut _, &mut newctx.sctx) == 0 {
            return ptr::null_mut();
        }

        Box::into_raw(newctx) as *mut c_void
    }
}

pub extern "C" fn kms_sig_sign_init(ctx: *mut c_void, keydata: *const c_void, _params: *const OSSL_PARAM) -> c_int {
    trace!("kms_sig_sign_init called");
    if ctx.is_null() {
        error!("NULL context in kms_sig_sign_init");
        return OSSL_PROVIDER_FAILURE;
    }

    let sig_ctx = unsafe { &mut *(ctx as *mut KMSSignCtx) };
    sig_ctx.key = keydata as *mut KMSKeyData;

    OSSL_PROVIDER_SUCCESS
}

pub extern "C" fn kms_sig_sign(
    ctx: *mut c_void,
    sig: *mut c_uchar,
    siglen: *mut usize,
    sigsize: usize,
    tbs: *const c_uchar,
    tbslen: usize,
) -> c_int {
    trace!("kms_sig_sign called");

    if ctx.is_null() || siglen.is_null() {
        error!("Invalid parameters in kms_sig_sign");
        return OSSL_PROVIDER_FAILURE;
    }

    let sig_ctx = unsafe { &mut *(ctx as *mut KMSSignCtx) };

    if sig_ctx.key.is_null() {
        error!("No key set in signature context");
        return OSSL_PROVIDER_FAILURE;
    }

    let key_data = unsafe { &*sig_ctx.key };

    // If sig is NULL, caller is querying signature length
    if sig.is_null() {
        let sig_len = if key_data.key_type == NID_rsaEncryption {
            // RSA
            key_data.key_bits as usize / 8
        } else {
            // EC - estimate max DER size based on key bits
            // DER signature is SEQUENCE of two INTEGERs (r and s)
            // Each integer can be up to (bits/8 + 1) bytes with sign bit
            // Plus DER overhead: SEQUENCE (3 bytes) + 2x INTEGER tags (2x3 bytes)
            let coordinate_bytes = (key_data.key_bits as usize).div_ceil(8);
            9 + 2 * (coordinate_bytes + 1)
        };
        unsafe {
            *siglen = sig_len;
        }
        return OSSL_PROVIDER_SUCCESS;
    }

    // Build signing algorithm
    let padding = if sig_ctx.sctx.padding != 0 {
        sig_ctx.sctx.padding
    } else {
        RSA_PKCS1_PADDING
    };

    // Get the digest NID from the context
    let digest_nid = if !sig_ctx.sctx.md.is_null() {
        unsafe { EVP_MD_get_type(sig_ctx.sctx.md as *const c_void) }
    } else {
        // For EC keys, match digest to key size
        if key_data.key_type == NID_X9_62_id_ecPublicKey {
            // EC
            match key_data.key_bits {
                256 => NID_sha256, // NID_sha256
                384 => NID_sha384, // NID_sha384
                521 => NID_sha512, // NID_sha512 for P-521
                _ => NID_sha256,   // default to SHA256
            }
        } else {
            NID_sha256 // NID_sha256 for RSA
        }
    };

    let algorithm = match crate::kms::build_signing_algorithm(key_data.key_type, padding, digest_nid) {
        Ok(alg) => alg,
        Err(e) => {
            error!("Failed to build signing algorithm: {}", e);
            return OSSL_PROVIDER_FAILURE;
        }
    };

    let key_id = key_data.key_id.clone();

    trace!("Signing {} bytes with key {} using {}", tbslen, key_id, algorithm);

    let message = unsafe { std::slice::from_raw_parts(tbs, tbslen) }.to_vec();

    let signing_alg = match get_signing_algorithm(&algorithm) {
        Ok(alg) => alg,
        Err(e) => {
            error!("Invalid signing algorithm {}: {}", algorithm, e);
            return OSSL_PROVIDER_FAILURE;
        }
    };

    // Call KMS Sign API with MessageType::Digest when in digest mode
    let result = execute_kms_operation(move |client| async move {
        client
            .sign()
            .key_id(key_id)
            .message(aws_sdk_kms::primitives::Blob::new(message))
            .signing_algorithm(signing_alg)
            .message_type(aws_sdk_kms::types::MessageType::Digest)
            .send()
            .await
            .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)
    });

    match result {
        Ok(output) => {
            let signature = match output.signature() {
                Some(s) => s.as_ref(),
                None => {
                    error!("KMS Sign returned no signature");
                    return OSSL_PROVIDER_FAILURE;
                }
            };

            unsafe {
                if signature.len() > sigsize {
                    error!("Signature buffer too small: {} < {}", sigsize, signature.len());
                    return OSSL_PROVIDER_FAILURE;
                }
                std::ptr::copy_nonoverlapping(signature.as_ptr(), sig, signature.len());
                *siglen = signature.len();
            }

            debug!("Signature generated: {} bytes", signature.len());
            OSSL_PROVIDER_SUCCESS
        }
        Err(e) => {
            error!("KMS Sign failed: {:?}", e);
            OSSL_PROVIDER_FAILURE
        }
    }
}

pub extern "C" fn kms_sig_digest_sign_init(ctx: *mut c_void, mdname: *const c_char, key: *mut c_void, params: *const OSSL_PARAM) -> c_int {
    kms_sig_sign_init(ctx, key, params);

    let sig_ctx = unsafe { &mut *(ctx as *mut KMSSignCtx) };
    if sig_ctx.key.is_null() {
        return OSSL_PROVIDER_FAILURE;
    }

    let key_data = unsafe { &*sig_ctx.key };
    if !mdname.is_null() && key_data.key_type == NID_X9_62_id_ecPublicKey {
        let requested_nid = crate::kms::digest_name_to_nid(unsafe { std::ffi::CStr::from_ptr(mdname) }.to_str().unwrap_or("")).unwrap_or(0);
        let expected_nid = match key_data.key_bits {
            256 => NID_sha256,
            384 => NID_sha384,
            521 => NID_sha512,
            _ => NID_sha256,
        };
        if requested_nid != expected_nid {
            return OSSL_PROVIDER_FAILURE;
        }
    }

    unsafe {
        let sig_ctx = &mut *(ctx as *mut KMSSignCtx);
        openssl_provider_helpers::osslm_signature_digest_init(
            &mut sig_ctx.sctx,
            mdname,
            params as *const openssl_provider_helpers::OSSL_PARAM,
        )
    }
}

pub extern "C" fn kms_sig_digest_sign_update(ctx: *mut c_void, data: *const c_uchar, datalen: usize) -> c_int {
    trace!("kms_sig_digest_sign_update called with {} bytes", datalen);
    if ctx.is_null() {
        return OSSL_PROVIDER_FAILURE;
    }
    unsafe {
        let sig_ctx = &mut *(ctx as *mut KMSSignCtx);
        openssl_provider_helpers::osslm_signature_digest_update(&mut sig_ctx.sctx, data, datalen)
    }
}

// Wrapper to match the function signature expected by osslm_signature_digest_final
extern "C" fn kms_sig_sign_wrapper(
    ctx: *mut c_void,
    sig: *mut c_uchar,
    siglen: *mut usize,
    sigsize: usize,
    tbs: *const c_uchar,
    tbslen: usize,
) -> c_int {
    kms_sig_sign(ctx, sig, siglen, sigsize, tbs, tbslen)
}

pub extern "C" fn kms_sig_digest_sign_final(ctx: *mut c_void, sig: *mut c_uchar, siglen: *mut usize, sigsize: usize) -> c_int {
    trace!("kms_sig_digest_sign_final called");

    unsafe {
        let sig_ctx = &mut *(ctx as *mut KMSSignCtx);

        // Pass 0 to get raw digest - KMS handles DigestInfo wrapping with MessageType::Digest
        openssl_provider_helpers::osslm_signature_digest_final(
            &mut sig_ctx.sctx,
            sig,
            siglen,
            sigsize,
            0, // Always 0 for KMS - no local DigestInfo wrapping needed
            kms_sig_sign_wrapper,
            ctx,
        )
    }
}

pub extern "C" fn kms_sig_get_ctx_params(ctx: *mut c_void, params: *mut OSSL_PARAM) -> c_int {
    trace!("kms_sig_get_ctx_params called");
    if ctx.is_null() {
        return OSSL_PROVIDER_FAILURE;
    }

    unsafe {
        let sig_ctx = &mut *(ctx as *mut KMSSignCtx);
        let is_ecc = if sig_ctx.key.is_null() {
            false
        } else {
            (*sig_ctx.key).key_type == NID_X9_62_id_ecPublicKey
        };

        openssl_provider_helpers::osslm_signature_get_params(
            &mut sig_ctx.sctx,
            if is_ecc { 1 } else { 0 },
            params as *mut openssl_provider_helpers::OSSL_PARAM,
        )
    }
}

pub extern "C" fn kms_sig_set_ctx_params(ctx: *mut c_void, params: *const OSSL_PARAM) -> c_int {
    trace!("kms_sig_set_ctx_params called");
    if ctx.is_null() {
        return OSSL_PROVIDER_FAILURE;
    }

    unsafe {
        let sig_ctx = &mut *(ctx as *mut KMSSignCtx);
        openssl_provider_helpers::osslm_signature_set_params(&mut sig_ctx.sctx, params as *const openssl_provider_helpers::OSSL_PARAM)
    }
}

pub extern "C" fn kms_sig_gettable_ctx_params(ctx: *mut c_void, provctx: *mut c_void) -> *const OSSL_PARAM {
    unsafe { openssl_provider_helpers::osslm_signature_gettable_params(ctx, provctx) as *const OSSL_PARAM }
}

pub extern "C" fn kms_sig_settable_ctx_params(ctx: *mut c_void, provctx: *mut c_void) -> *const OSSL_PARAM {
    unsafe { openssl_provider_helpers::osslm_signature_settable_params(ctx, provctx) as *const OSSL_PARAM }
}

// ============================================================================
// Dispatch Table
// ============================================================================

#[no_mangle]
pub static SIGNATURE_FUNCTIONS: [OSSL_DISPATCH; 13] = [
    OSSL_DISPATCH {
        function_id: OSSL_FUNC_SIGNATURE_NEWCTX,
        function: kms_sig_newctx as *const c_void,
    },
    OSSL_DISPATCH {
        function_id: OSSL_FUNC_SIGNATURE_FREECTX,
        function: kms_sig_freectx as *const c_void,
    },
    OSSL_DISPATCH {
        function_id: OSSL_FUNC_SIGNATURE_DUPCTX,
        function: kms_sig_dupctx as *const c_void,
    },
    OSSL_DISPATCH {
        function_id: OSSL_FUNC_SIGNATURE_SIGN_INIT,
        function: kms_sig_sign_init as *const c_void,
    },
    OSSL_DISPATCH {
        function_id: OSSL_FUNC_SIGNATURE_SIGN,
        function: kms_sig_sign as *const c_void,
    },
    OSSL_DISPATCH {
        function_id: OSSL_FUNC_SIGNATURE_DIGEST_SIGN_INIT,
        function: kms_sig_digest_sign_init as *const c_void,
    },
    OSSL_DISPATCH {
        function_id: OSSL_FUNC_SIGNATURE_DIGEST_SIGN_UPDATE,
        function: kms_sig_digest_sign_update as *const c_void,
    },
    OSSL_DISPATCH {
        function_id: OSSL_FUNC_SIGNATURE_DIGEST_SIGN_FINAL,
        function: kms_sig_digest_sign_final as *const c_void,
    },
    OSSL_DISPATCH {
        function_id: OSSL_FUNC_SIGNATURE_GET_CTX_PARAMS,
        function: kms_sig_get_ctx_params as *const c_void,
    },
    OSSL_DISPATCH {
        function_id: OSSL_FUNC_SIGNATURE_SET_CTX_PARAMS,
        function: kms_sig_set_ctx_params as *const c_void,
    },
    OSSL_DISPATCH {
        function_id: OSSL_FUNC_SIGNATURE_GETTABLE_CTX_PARAMS,
        function: kms_sig_gettable_ctx_params as *const c_void,
    },
    OSSL_DISPATCH {
        function_id: OSSL_FUNC_SIGNATURE_SETTABLE_CTX_PARAMS,
        function: kms_sig_settable_ctx_params as *const c_void,
    },
    OSSL_DISPATCH {
        function_id: 0, // Terminator
        function: ptr::null(),
    },
];

// ============================================================================
// Signature Algorithm Tables
// ============================================================================

static SIGNATURE_RSA_ALGORITHM: OSSL_ALGORITHM = OSSL_ALGORITHM {
    algorithm_names: OSSL_PKEY_RSA.as_ptr() as *const c_char,
    property_definition: PROVIDER_PROPERTY.as_ptr() as *const c_char,
    implementation: &SIGNATURE_FUNCTIONS as *const _ as *const OSSL_DISPATCH,
    algorithm_description: ptr::null(),
};

static SIGNATURE_ECDSA_ALGORITHM: OSSL_ALGORITHM = OSSL_ALGORITHM {
    algorithm_names: OSSL_PKEY_EC.as_ptr() as *const c_char,
    property_definition: PROVIDER_PROPERTY.as_ptr() as *const c_char,
    implementation: &SIGNATURE_FUNCTIONS as *const _ as *const OSSL_DISPATCH,
    algorithm_description: ptr::null(),
};

pub static SIGNATURE_ALGORITHMS: [OSSL_ALGORITHM; 3] = [
    SIGNATURE_RSA_ALGORITHM,
    SIGNATURE_ECDSA_ALGORITHM,
    OSSL_ALGORITHM {
        algorithm_names: ptr::null(),
        property_definition: ptr::null(),
        implementation: ptr::null(),
        algorithm_description: ptr::null(),
    },
];

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_signature_context_creation() {
        // Create a new signature context
        let ctx = kms_sig_newctx(ptr::null_mut(), ptr::null());
        assert!(!ctx.is_null());

        // Verify the context is properly initialized
        let sig_ctx = unsafe { &*(ctx as *const KMSSignCtx) };
        assert!(sig_ctx.key.is_null());

        // Free the context
        kms_sig_freectx(ctx);
    }

    #[test]
    fn test_signature_init_without_key() {
        let ctx = kms_sig_newctx(ptr::null_mut(), ptr::null());

        // Initialize with null key - should succeed (key set later)
        let result = kms_sig_sign_init(ctx, ptr::null(), ptr::null());
        assert_eq!(result, OSSL_PROVIDER_SUCCESS);

        kms_sig_freectx(ctx);
    }

    #[test]
    fn test_signature_sign_without_key() {
        let ctx = kms_sig_newctx(ptr::null_mut(), ptr::null());
        kms_sig_sign_init(ctx, ptr::null(), ptr::null());

        let mut sig = [0u8; 256];
        let mut siglen = 0usize;
        let tbs = b"test message";

        // Attempt to sign without a key - should fail
        let result = kms_sig_sign(ctx, sig.as_mut_ptr(), &mut siglen as *mut usize, 256, tbs.as_ptr(), tbs.len());
        assert_eq!(result, OSSL_PROVIDER_FAILURE);

        kms_sig_freectx(ctx);
    }

    #[test]
    fn test_signature_sign_length_query() {
        let ctx = kms_sig_newctx(ptr::null_mut(), ptr::null());

        // Create a mock key data
        let key_data = Box::new(crate::kms::KMSKeyData {
            key_id: "test-key".to_string(),
            key_type: NID_rsaEncryption,
            key_bits: 2048,
            public_key_der: vec![0u8; 32],
        });
        let key_ptr = Box::into_raw(key_data);

        kms_sig_sign_init(ctx, key_ptr as *const c_void, ptr::null());

        let mut siglen = 0usize;
        let tbs = b"test message";

        // Query signature length (sig = NULL)
        let result = kms_sig_sign(ctx, ptr::null_mut(), &mut siglen as *mut usize, 0, tbs.as_ptr(), tbs.len());

        assert_eq!(result, OSSL_PROVIDER_SUCCESS);
        assert_eq!(siglen, 256); // 2048 bits / 8 = 256 bytes

        kms_sig_freectx(ctx);
        unsafe {
            let _ = Box::from_raw(key_ptr);
        }
    }

    #[test]
    fn test_ec_signature_length_query() {
        let ctx = kms_sig_newctx(ptr::null_mut(), ptr::null());

        // Create a mock EC key data
        let key_data = Box::new(crate::kms::KMSKeyData {
            key_id: "test-ec-key".to_string(),
            key_type: NID_X9_62_id_ecPublicKey,
            key_bits: 256,
            public_key_der: vec![0u8; 64],
        });
        let key_ptr = Box::into_raw(key_data);

        kms_sig_sign_init(ctx, key_ptr as *const c_void, ptr::null());

        let mut siglen = 0usize;
        let tbs = b"test message";

        // Query signature length for EC key
        let result = kms_sig_sign(ctx, ptr::null_mut(), &mut siglen as *mut usize, 0, tbs.as_ptr(), tbs.len());

        assert_eq!(result, OSSL_PROVIDER_SUCCESS);
        // EC P-256: 9 + 2 * (32 + 1) = 75 bytes max DER signature
        assert!(siglen > 64 && siglen < 80);

        kms_sig_freectx(ctx);
        unsafe {
            let _ = Box::from_raw(key_ptr);
        }
    }

    #[test]
    fn test_signature_null_context_handling() {
        // Null context should return FAILURE
        let result = kms_sig_sign_init(ptr::null_mut(), ptr::null(), ptr::null());
        assert_eq!(result, OSSL_PROVIDER_FAILURE);

        let mut siglen = 0usize;
        let result = kms_sig_sign(ptr::null_mut(), ptr::null_mut(), &mut siglen as *mut usize, 0, ptr::null(), 0);
        assert_eq!(result, OSSL_PROVIDER_FAILURE);
    }

    #[test]
    fn test_signature_algorithms_array() {
        // Verify the algorithm array is properly structured
        assert!(!SIGNATURE_ALGORITHMS[0].algorithm_names.is_null());
        assert!(!SIGNATURE_ALGORITHMS[1].algorithm_names.is_null());
        // Last entry should be the terminator
        assert!(SIGNATURE_ALGORITHMS[2].algorithm_names.is_null());
    }
}
