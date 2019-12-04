//! Asymmetric cipher (encryption/decryption) operations for KMS provider
//!
//! This module implements OSSL_OP_ASYM_CIPHER operations using AWS KMS for RSA decryption.
//! Similar to the TPM2 provider, encryption is handled by OpenSSL's default implementation
//! since it only requires the public key.

use crate::constants::*;
use crate::kms::*;
use crate::openssl::*;
use crate::KMSKeyData;
use libc::{c_char, c_int, c_uchar, c_void};
use log::{debug, error, trace};
use std::ptr;

// ============================================================================
// Asymmetric cipher context
// ============================================================================

/// Decryption context following the TPM2 provider pattern
#[repr(C)]
pub struct KMSDecryptionCtx {
    /// Pointer to the key data (borrowed, not owned)
    pub key: *mut KMSKeyData,
    /// OpenSSL decryption context for padding/digest parameters
    pub dctx: openssl_provider_helpers::OsslmDecCtx,
}

// ============================================================================
// Context Management
// ============================================================================

/// Create a new decryption context
pub extern "C" fn kms_decryption_newctx(libctx: *mut c_void) -> *mut c_void {
    trace!("kms_decryption_newctx");

    let ctx = Box::new(KMSDecryptionCtx {
        key: ptr::null_mut(),
        dctx: openssl_provider_helpers::OsslmDecCtx {
            padding: 0,
            md: ptr::null_mut(),
            mgfmd: ptr::null_mut(),
            label: ptr::null_mut(),
            label_size: 0,
            libctx: libctx as *mut openssl_provider_helpers::OSSL_LIB_CTX,
        },
    });

    Box::into_raw(ctx) as *mut c_void
}

/// Free the decryption context
pub extern "C" fn kms_decryption_freectx(ctx: *mut c_void) {
    trace!("kms_decryption_freectx");

    if ctx.is_null() {
        return;
    }

    unsafe {
        let dctx = &mut *(ctx as *mut KMSDecryptionCtx);
        openssl_provider_helpers::osslm_decryption_freectx(&mut dctx.dctx);
        let _ = Box::from_raw(ctx as *mut KMSDecryptionCtx);
    }
}

// ============================================================================
// Decrypt Init / Decrypt
// ============================================================================

/// Initialize decryption with a key
pub extern "C" fn kms_decryption_init(ctx: *mut c_void, key: *mut c_void, _params: *const OSSL_PARAM) -> c_int {
    trace!("kms_decryption_init");

    if ctx.is_null() {
        error!("NULL context in kms_decryption_init");
        return OSSL_PROVIDER_FAILURE;
    }

    let dctx = unsafe { &mut *(ctx as *mut KMSDecryptionCtx) };
    dctx.key = key as *mut KMSKeyData;

    if !dctx.key.is_null() {
        let key_data = unsafe { &*dctx.key };
        trace!("Decrypt init: key_id={}", key_data.key_id);
    }

    OSSL_PROVIDER_SUCCESS
}

/// Perform RSA decryption using KMS
pub extern "C" fn kms_decryption(
    ctx: *mut c_void,
    out: *mut c_uchar,
    outlen: *mut usize,
    outsize: usize,
    input: *const c_uchar,
    input_len: usize,
) -> c_int {
    trace!("kms_decryption: input_len={}, outsize={}", input_len, outsize);

    if ctx.is_null() || outlen.is_null() {
        error!("Invalid parameters in kms_decryption");
        return OSSL_PROVIDER_FAILURE;
    }

    let dctx = unsafe { &mut *(ctx as *mut KMSDecryptionCtx) };

    if dctx.key.is_null() {
        error!("No key set in decryption context");
        return OSSL_PROVIDER_FAILURE;
    }

    let key_data = unsafe { &*dctx.key };

    // If out is NULL, caller is querying plaintext length
    if out.is_null() {
        // Maximum plaintext size is the key size in bytes
        let size = key_data.key_bits as usize / 8;
        unsafe { *outlen = size };
        return OSSL_PROVIDER_SUCCESS;
    }

    if input.is_null() || input_len == 0 {
        error!("Invalid input in kms_decryption");
        return OSSL_PROVIDER_FAILURE;
    }

    // Determine padding mode (default to OAEP for decryption)
    let padding = if dctx.dctx.padding != 0 {
        dctx.dctx.padding
    } else {
        RSA_PKCS1_OAEP_PADDING
    };

    // Get digest NID for algorithm selection
    // Default to SHA-1 for OAEP to match OpenSSL's default behavior
    let digest_nid = if !dctx.dctx.md.is_null() {
        unsafe { EVP_MD_get_type(dctx.dctx.md as *mut c_void) }
    } else {
        NID_sha1 // Default to SHA-1 (OpenSSL's default for OAEP)
    };

    // Build the KMS encryption algorithm from padding and digest
    let algorithm_str = match build_encryption_algorithm(padding, digest_nid) {
        Ok(alg) => alg,
        Err(e) => {
            error!("Failed to build decryption algorithm: {}", e);
            return OSSL_PROVIDER_FAILURE;
        }
    };

    let encryption_algorithm = match get_encryption_algorithm(&algorithm_str) {
        Ok(alg) => alg,
        Err(e) => {
            error!("Unsupported decryption algorithm: {}", e);
            return OSSL_PROVIDER_FAILURE;
        }
    };

    let ciphertext = unsafe { from_buf_raw(input, input_len) };
    let key_id = key_data.key_id.clone();

    trace!("Decrypting {} bytes with key {} using {}", input_len, key_id, algorithm_str);

    // Call KMS to decrypt
    let result = execute_kms_operation(move |client| async move {
        let output = client
            .decrypt()
            .key_id(&key_id)
            .ciphertext_blob(aws_sdk_kms::primitives::Blob::new(ciphertext))
            .encryption_algorithm(encryption_algorithm)
            .send()
            .await?;

        output
            .plaintext()
            .ok_or("plaintext was not returned")
            .cloned()
            .map_err(|e| Box::new(std::io::Error::new(std::io::ErrorKind::InvalidData, e)) as Box<dyn std::error::Error + Send + Sync>)
    });

    match result {
        Ok(plaintext) => {
            let plaintext_data = plaintext.as_ref();

            if plaintext_data.len() > outsize {
                error!("Output buffer too small: need {}, have {}", plaintext_data.len(), outsize);
                return OSSL_PROVIDER_FAILURE;
            }

            unsafe {
                ptr::copy_nonoverlapping(plaintext_data.as_ptr(), out, plaintext_data.len());
                *outlen = plaintext_data.len();
            }

            debug!("Decryption successful: {} bytes", plaintext_data.len());
            OSSL_PROVIDER_SUCCESS
        }
        Err(e) => {
            error!("Decryption failed: {}", e);
            OSSL_PROVIDER_FAILURE
        }
    }
}

// ============================================================================
// Encrypt Init / Encrypt (using public key only - no KMS needed)
// ============================================================================

// External OpenSSL functions for RSA encryption using public key
extern "C" {
    fn EVP_PKEY_free(pkey: *mut c_void);
    fn d2i_PUBKEY(pkey: *mut *mut c_void, der: *mut *const c_uchar, len: c_int) -> *mut c_void;
    fn EVP_PKEY_CTX_new(pkey: *mut c_void, e: *mut c_void) -> *mut c_void;
    fn EVP_PKEY_CTX_free(ctx: *mut c_void);
    fn EVP_PKEY_encrypt_init(ctx: *mut c_void) -> c_int;
    fn EVP_PKEY_encrypt(ctx: *mut c_void, out: *mut c_uchar, outlen: *mut usize, input: *const c_uchar, inlen: usize) -> c_int;
    fn EVP_PKEY_CTX_set_rsa_padding(ctx: *mut c_void, padding: c_int) -> c_int;
    fn EVP_PKEY_CTX_set_rsa_oaep_md(ctx: *mut c_void, md: *mut c_void) -> c_int;
}

/// Initialize encryption with a key
pub extern "C" fn kms_encryption_init(ctx: *mut c_void, key: *mut c_void, _params: *const OSSL_PARAM) -> c_int {
    trace!("kms_encryption_init");

    if ctx.is_null() {
        error!("NULL context in kms_encryption_init");
        return OSSL_PROVIDER_FAILURE;
    }

    let dctx = unsafe { &mut *(ctx as *mut KMSDecryptionCtx) };
    dctx.key = key as *mut KMSKeyData;

    if !dctx.key.is_null() {
        let key_data = unsafe { &*dctx.key };
        trace!("Encrypt init: key_id={}", key_data.key_id);
    }

    OSSL_PROVIDER_SUCCESS
}

/// Perform RSA encryption using OpenSSL with the public key
/// This doesn't require KMS - we have the public key locally
pub extern "C" fn kms_encryption(
    ctx: *mut c_void,
    out: *mut c_uchar,
    outlen: *mut usize,
    outsize: usize,
    input: *const c_uchar,
    input_len: usize,
) -> c_int {
    trace!("kms_encryption: input_len={}, outsize={}", input_len, outsize);

    if ctx.is_null() || outlen.is_null() {
        error!("Invalid parameters in kms_encryption");
        return OSSL_PROVIDER_FAILURE;
    }

    let dctx = unsafe { &mut *(ctx as *mut KMSDecryptionCtx) };

    if dctx.key.is_null() {
        error!("No key set in encryption context");
        return OSSL_PROVIDER_FAILURE;
    }

    let key_data = unsafe { &*dctx.key };

    // If out is NULL, caller is querying ciphertext length
    if out.is_null() {
        // RSA ciphertext is always the key size in bytes
        let size = key_data.key_bits as usize / 8;
        unsafe { *outlen = size };
        return OSSL_PROVIDER_SUCCESS;
    }

    if input.is_null() || input_len == 0 {
        error!("Invalid input in kms_encryption");
        return OSSL_PROVIDER_FAILURE;
    }

    // Use OpenSSL's EVP API to encrypt with the public key
    unsafe {
        // Parse the DER-encoded public key
        let der_data = key_data.public_key_der.as_ptr();
        let mut der_ptr = der_data;
        let pkey = d2i_PUBKEY(ptr::null_mut(), &mut der_ptr, key_data.public_key_der.len() as c_int);

        if pkey.is_null() {
            error!("Failed to parse public key DER");
            return OSSL_PROVIDER_FAILURE;
        }

        // Create encryption context
        let pkey_ctx = EVP_PKEY_CTX_new(pkey, ptr::null_mut());
        if pkey_ctx.is_null() {
            EVP_PKEY_free(pkey);
            error!("Failed to create EVP_PKEY_CTX");
            return OSSL_PROVIDER_FAILURE;
        }

        // Initialize encryption
        if EVP_PKEY_encrypt_init(pkey_ctx) <= 0 {
            EVP_PKEY_CTX_free(pkey_ctx);
            EVP_PKEY_free(pkey);
            error!("Failed to initialize encryption");
            return OSSL_PROVIDER_FAILURE;
        }

        // Set padding mode
        let padding = if dctx.dctx.padding != 0 {
            dctx.dctx.padding
        } else {
            RSA_PKCS1_OAEP_PADDING // Default to OAEP for encryption
        };

        if EVP_PKEY_CTX_set_rsa_padding(pkey_ctx, padding) <= 0 {
            EVP_PKEY_CTX_free(pkey_ctx);
            EVP_PKEY_free(pkey);
            error!("Failed to set RSA padding");
            return OSSL_PROVIDER_FAILURE;
        }

        // Set OAEP digest if applicable
        if padding == RSA_PKCS1_OAEP_PADDING
            && !dctx.dctx.md.is_null()
            && EVP_PKEY_CTX_set_rsa_oaep_md(pkey_ctx, dctx.dctx.md as *mut c_void) <= 0
        {
            EVP_PKEY_CTX_free(pkey_ctx);
            EVP_PKEY_free(pkey);
            error!("Failed to set OAEP digest");
            return OSSL_PROVIDER_FAILURE;
        }

        // Perform encryption
        let mut enc_len = outsize;
        let ret = EVP_PKEY_encrypt(pkey_ctx, out, &mut enc_len, input, input_len);

        EVP_PKEY_CTX_free(pkey_ctx);
        EVP_PKEY_free(pkey);

        if ret <= 0 {
            error!("RSA encryption failed");
            return OSSL_PROVIDER_FAILURE;
        }

        *outlen = enc_len;
        debug!("Encryption successful: {} bytes", enc_len);
        OSSL_PROVIDER_SUCCESS
    }
}

/// Set context parameters (padding, digest, etc.)
pub extern "C" fn kms_decryption_set_params(ctx: *mut c_void, params: *const OSSL_PARAM) -> c_int {
    trace!("kms_decryption_set_params");

    if ctx.is_null() {
        return OSSL_PROVIDER_FAILURE;
    }

    let dctx = unsafe { &mut *(ctx as *mut KMSDecryptionCtx) };

    unsafe { openssl_provider_helpers::osslm_decryption_set_params(&mut dctx.dctx, params as *const openssl_provider_helpers::OSSL_PARAM) }
}

// ============================================================================
// Dispatch Table
// ============================================================================

#[no_mangle]
pub static ASYM_CIPHER_FUNCTIONS: [OSSL_DISPATCH; 9] = [
    OSSL_DISPATCH {
        function_id: OSSL_FUNC_ASYM_CIPHER_NEWCTX,
        function: kms_decryption_newctx as *const c_void,
    },
    OSSL_DISPATCH {
        function_id: OSSL_FUNC_ASYM_CIPHER_FREECTX,
        function: kms_decryption_freectx as *const c_void,
    },
    OSSL_DISPATCH {
        function_id: OSSL_FUNC_ASYM_CIPHER_ENCRYPT_INIT,
        function: kms_encryption_init as *const c_void,
    },
    OSSL_DISPATCH {
        function_id: OSSL_FUNC_ASYM_CIPHER_ENCRYPT,
        function: kms_encryption as *const c_void,
    },
    OSSL_DISPATCH {
        function_id: OSSL_FUNC_ASYM_CIPHER_DECRYPT_INIT,
        function: kms_decryption_init as *const c_void,
    },
    OSSL_DISPATCH {
        function_id: OSSL_FUNC_ASYM_CIPHER_DECRYPT,
        function: kms_decryption as *const c_void,
    },
    OSSL_DISPATCH {
        function_id: OSSL_FUNC_ASYM_CIPHER_SET_CTX_PARAMS,
        function: kms_decryption_set_params as *const c_void,
    },
    OSSL_DISPATCH {
        function_id: OSSL_FUNC_ASYM_CIPHER_SETTABLE_CTX_PARAMS,
        function: openssl_provider_helpers::osslm_decryption_settable_params as *const c_void,
    },
    OSSL_DISPATCH {
        function_id: 0,
        function: ptr::null(),
    },
];

// ============================================================================
// Algorithm Table
// ============================================================================

#[no_mangle]
pub static ASYM_CIPHER_ALGORITHMS: [OSSL_ALGORITHM; 2] = [
    OSSL_ALGORITHM {
        algorithm_names: OSSL_PKEY_RSA.as_ptr() as *const c_char,
        property_definition: PROVIDER_PROPERTY.as_ptr() as *const c_char,
        implementation: &ASYM_CIPHER_FUNCTIONS as *const _ as *const OSSL_DISPATCH,
        algorithm_description: ptr::null(),
    },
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
    fn test_decryption_context_creation() {
        let ctx = kms_decryption_newctx(ptr::null_mut());
        assert!(!ctx.is_null());

        let dctx = unsafe { &*(ctx as *const KMSDecryptionCtx) };
        assert!(dctx.key.is_null());

        kms_decryption_freectx(ctx);
    }

    #[test]
    fn test_decryption_init_with_key() {
        let ctx = kms_decryption_newctx(ptr::null_mut());

        let key_data = Box::new(crate::kms::KMSKeyData {
            key_id: "test-decrypt-key".to_string(),
            key_type: NID_rsaEncryption,
            key_bits: 4096,
            public_key_der: vec![0u8; 512],
        });
        let key_ptr = Box::into_raw(key_data);

        let result = kms_decryption_init(ctx, key_ptr as *mut c_void, ptr::null());
        assert_eq!(result, OSSL_PROVIDER_SUCCESS);

        let dctx = unsafe { &*(ctx as *const KMSDecryptionCtx) };
        assert!(!dctx.key.is_null());

        kms_decryption_freectx(ctx);
        unsafe {
            let _ = Box::from_raw(key_ptr);
        }
    }

    #[test]
    fn test_encryption_init_with_key() {
        let ctx = kms_decryption_newctx(ptr::null_mut());

        let key_data = Box::new(crate::kms::KMSKeyData {
            key_id: "test-encrypt-key".to_string(),
            key_type: NID_rsaEncryption,
            key_bits: 2048,
            public_key_der: vec![0u8; 256],
        });
        let key_ptr = Box::into_raw(key_data);

        let result = kms_encryption_init(ctx, key_ptr as *mut c_void, ptr::null());
        assert_eq!(result, OSSL_PROVIDER_SUCCESS);

        kms_decryption_freectx(ctx);
        unsafe {
            let _ = Box::from_raw(key_ptr);
        }
    }

    #[test]
    fn test_decryption_without_key() {
        let ctx = kms_decryption_newctx(ptr::null_mut());
        kms_decryption_init(ctx, ptr::null_mut(), ptr::null());

        let input = [0u8; 256];
        let mut output = [0u8; 256];
        let mut outlen = 0usize;

        // Attempt to decrypt without a key - should fail
        let result = kms_decryption(
            ctx,
            output.as_mut_ptr(),
            &mut outlen as *mut usize,
            256,
            input.as_ptr(),
            input.len(),
        );
        assert_eq!(result, OSSL_PROVIDER_FAILURE);

        kms_decryption_freectx(ctx);
    }

    #[test]
    fn test_decryption_length_query() {
        let ctx = kms_decryption_newctx(ptr::null_mut());

        let key_data = Box::new(crate::kms::KMSKeyData {
            key_id: "test-key".to_string(),
            key_type: NID_rsaEncryption,
            key_bits: 2048,
            public_key_der: vec![0u8; 256],
        });
        let key_ptr = Box::into_raw(key_data);

        kms_decryption_init(ctx, key_ptr as *mut c_void, ptr::null());

        let input = [0u8; 256];
        let mut outlen = 0usize;

        // Query output length (output = NULL)
        let result = kms_decryption(ctx, ptr::null_mut(), &mut outlen as *mut usize, 0, input.as_ptr(), input.len());

        assert_eq!(result, OSSL_PROVIDER_SUCCESS);
        assert_eq!(outlen, 256); // Key size in bytes

        kms_decryption_freectx(ctx);
        unsafe {
            let _ = Box::from_raw(key_ptr);
        }
    }

    #[test]
    fn test_null_context_handling() {
        let result = kms_decryption_init(ptr::null_mut(), ptr::null_mut(), ptr::null());
        assert_eq!(result, OSSL_PROVIDER_FAILURE);

        let result = kms_encryption_init(ptr::null_mut(), ptr::null_mut(), ptr::null());
        assert_eq!(result, OSSL_PROVIDER_FAILURE);
    }

    #[test]
    fn test_algorithm_array_structure() {
        // Verify the algorithm array is properly structured
        assert!(!ASYM_CIPHER_ALGORITHMS[0].algorithm_names.is_null());
        // Last entry should be the terminator
        assert!(ASYM_CIPHER_ALGORITHMS[1].algorithm_names.is_null());
    }

    #[test]
    fn test_dispatch_functions_array() {
        // Verify the dispatch table has the expected functions
        let mut found_newctx = false;
        let mut found_freectx = false;
        let mut found_encrypt = false;
        let mut found_decrypt = false;

        for dispatch in ASYM_CIPHER_FUNCTIONS.iter() {
            match dispatch.function_id {
                OSSL_FUNC_ASYM_CIPHER_NEWCTX => found_newctx = true,
                OSSL_FUNC_ASYM_CIPHER_FREECTX => found_freectx = true,
                OSSL_FUNC_ASYM_CIPHER_ENCRYPT => found_encrypt = true,
                OSSL_FUNC_ASYM_CIPHER_DECRYPT => found_decrypt = true,
                0 => break, // Terminator
                _ => {}
            }
        }

        assert!(found_newctx, "Missing NEWCTX function");
        assert!(found_freectx, "Missing FREECTX function");
        assert!(found_encrypt, "Missing ENCRYPT function");
        assert!(found_decrypt, "Missing DECRYPT function");
    }
}
