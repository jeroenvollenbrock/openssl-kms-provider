//! Store operations for KMS provider
//!
//! This module implements OSSL_OP_STORE operations for loading KMS keys via URI.

use crate::constants::*;
use crate::kms::*;
use crate::openssl::*;
use crate::KMSKeyData;
use libc::{c_char, c_int, c_void};
use log::{debug, error, trace};
use std::ffi::CStr;
use std::ptr;

// ============================================================================
// Store context
// ============================================================================

#[repr(C)]
pub struct KMSStoreCtx {
    pub key_id: String,
    pub eof: bool,
    pub expect: c_int,
}

// ============================================================================
// Store Functions
// ============================================================================

pub extern "C" fn kms_store_open(_provctx: *mut c_void, uri: *const c_char) -> *mut c_void {
    trace!("kms_store_open called");

    if uri.is_null() {
        trace!("store_open: URI is null");
        return ptr::null_mut();
    }

    let uri_str = unsafe {
        match CStr::from_ptr(uri).to_str() {
            Ok(s) => s,
            Err(_) => {
                trace!("store_open: Failed to parse URI");
                return ptr::null_mut();
            }
        }
    };

    trace!("Store open URI: {}", uri_str);

    // Check if URI starts with our scheme prefix
    if !uri_str.starts_with(STORE_URI_PREFIX) {
        trace!("URI doesn't start with {}", STORE_URI_PREFIX);
        return ptr::null_mut();
    }

    let key_id = &uri_str[STORE_URI_PREFIX.len()..]; // Skip prefix

    let ctx = Box::new(KMSStoreCtx {
        key_id: key_id.to_string(),
        eof: false,
        expect: 0,
    });

    Box::into_raw(ctx) as *mut c_void
}

pub extern "C" fn kms_store_load(
    ctx: *mut c_void,
    object_cb: OSSL_CALLBACK,
    object_cbarg: *mut c_void,
    _pw_cb: OSSL_PASSPHRASE_CALLBACK,
    _pw_cbarg: *mut c_void,
) -> c_int {
    trace!("kms_store_load called");

    if ctx.is_null() {
        return OSSL_PROVIDER_FAILURE;
    }

    let store_ctx = unsafe { &mut *(ctx as *mut KMSStoreCtx) };

    if store_ctx.eof {
        return OSSL_PROVIDER_FAILURE;
    }

    store_ctx.eof = true;

    let key_id = &store_ctx.key_id;
    trace!("Loading KMS key: {}", key_id);

    // Fetch the public key from KMS using kms-common
    let key_id_owned = key_id.clone();
    let result = execute_kms_operation(move |client| async move {
        client
            .get_public_key()
            .key_id(key_id_owned)
            .send()
            .await
            .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)
    });

    match result {
        Ok(output) => {
            // Determine key type and size from metadata
            let key_spec = output.key_spec();
            let (key_type, key_bits, key_type_str) = match key_spec {
                Some(aws_sdk_kms::types::KeySpec::Rsa2048) => (NID_rsaEncryption, 2048, "RSA"),
                Some(aws_sdk_kms::types::KeySpec::Rsa3072) => (NID_rsaEncryption, 3072, "RSA"),
                Some(aws_sdk_kms::types::KeySpec::Rsa4096) => (NID_rsaEncryption, 4096, "RSA"),
                Some(aws_sdk_kms::types::KeySpec::EccNistP256) => (NID_X9_62_id_ecPublicKey, 256, "EC"),
                Some(aws_sdk_kms::types::KeySpec::EccNistP384) => (NID_X9_62_id_ecPublicKey, 384, "EC"),
                Some(aws_sdk_kms::types::KeySpec::EccNistP521) => (NID_X9_62_id_ecPublicKey, 521, "EC"),
                _ => {
                    error!("Unsupported key spec: {:?}", key_spec);
                    return OSSL_PROVIDER_FAILURE;
                }
            };

            // Extract the public key DER data
            let public_key_der = match output.public_key() {
                Some(blob) => blob.as_ref().to_vec(),
                None => {
                    error!("No public key data in KMS response");
                    return OSSL_PROVIDER_FAILURE;
                }
            };

            // Create key data
            let key_data = Box::new(KMSKeyData {
                key_id: key_id.clone(),
                key_type,
                key_bits,
                public_key_der,
            });
            let key_data_ptr = Box::into_raw(key_data);

            trace!("Created key data at {:p}: type={}, bits={}", key_data_ptr, key_type, key_bits);

            // Build OSSL_PARAM array for the object callback
            let object_type: c_int = OSSL_OBJECT_PKEY;
            let key_type_bytes = if key_type == NID_rsaEncryption {
                OSSL_PKEY_RSA
            } else {
                OSSL_PKEY_EC
            };

            let params = ParamBuilder::new()
                .add_int(OSSL_OBJECT_PARAM_TYPE, &object_type)
                .add_utf8_string(OSSL_OBJECT_PARAM_DATA_TYPE, key_type_bytes)
                .add_octet_string(
                    OSSL_OBJECT_PARAM_REFERENCE,
                    key_data_ptr as *const c_void,
                    std::mem::size_of::<KMSKeyData>(),
                )
                .build();

            trace!(
                "Calling object callback: type={}, data_type={}, reference={:p}",
                object_type,
                key_type_str,
                key_data_ptr
            );

            // Call the callback with the parameters
            let ret = object_cb(params.as_ptr(), object_cbarg);

            trace!("Object callback returned: {}", ret);

            // If callback failed, clean up the key data
            if ret == 0 {
                error!("Object callback failed");
                let _ = unsafe { Box::from_raw(key_data_ptr) };
                return OSSL_PROVIDER_FAILURE;
            }

            debug!("Key loaded successfully: type={}, bits={}", key_type, key_bits);
            OSSL_PROVIDER_SUCCESS
        }
        Err(e) => {
            error!("Failed to fetch key from KMS: {}", e);

            OSSL_PROVIDER_FAILURE
        }
    }
}

pub extern "C" fn kms_store_eof(ctx: *mut c_void) -> c_int {
    trace!("kms_store_eof called");

    if ctx.is_null() {
        return 1;
    }

    let store_ctx = unsafe { &*(ctx as *const KMSStoreCtx) };
    if store_ctx.eof {
        1
    } else {
        0
    }
}

pub extern "C" fn kms_store_close(ctx: *mut c_void) -> c_int {
    trace!("kms_store_close called");

    if !ctx.is_null() {
        let _ = unsafe { Box::from_raw(ctx as *mut KMSStoreCtx) };
    }

    OSSL_PROVIDER_SUCCESS
}

pub extern "C" fn kms_store_set_ctx_params(ctx: *mut c_void, params: *const OSSL_PARAM) -> c_int {
    trace!("kms_store_set_ctx_params called");

    if ctx.is_null() || params.is_null() {
        return OSSL_PROVIDER_FAILURE;
    }

    let store_ctx = unsafe { &mut *(ctx as *mut KMSStoreCtx) };

    // Parse OSSL_STORE_PARAM_EXPECT if provided
    unsafe {
        if let Some(param) = find_param(params, OSSL_STORE_PARAM_EXPECT) {
            if let Some(expect_val) = get_param_int(param) {
                store_ctx.expect = expect_val;
                trace!("Store expect: {}", store_ctx.expect);
            }
        }
    }

    OSSL_PROVIDER_SUCCESS
}

// ============================================================================
// Store Dispatch Table
// ============================================================================

pub static STORE_FUNCTIONS: [OSSL_DISPATCH; 6] = [
    OSSL_DISPATCH {
        function_id: OSSL_FUNC_STORE_OPEN,
        function: kms_store_open as *const c_void,
    },
    OSSL_DISPATCH {
        function_id: OSSL_FUNC_STORE_LOAD,
        function: kms_store_load as *const c_void,
    },
    OSSL_DISPATCH {
        function_id: OSSL_FUNC_STORE_EOF,
        function: kms_store_eof as *const c_void,
    },
    OSSL_DISPATCH {
        function_id: OSSL_FUNC_STORE_CLOSE,
        function: kms_store_close as *const c_void,
    },
    OSSL_DISPATCH {
        function_id: OSSL_FUNC_STORE_SET_CTX_PARAMS,
        function: kms_store_set_ctx_params as *const c_void,
    },
    OSSL_DISPATCH {
        function_id: 0,
        function: ptr::null(),
    },
];

// ============================================================================
// Store Algorithm Table
// ============================================================================

static STORE_ALGORITHM: OSSL_ALGORITHM = OSSL_ALGORITHM {
    algorithm_names: STORE_SCHEME.as_ptr() as *const c_char,
    property_definition: PROVIDER_PROPERTY.as_ptr() as *const c_char,
    implementation: &STORE_FUNCTIONS as *const _ as *const OSSL_DISPATCH,
    algorithm_description: ptr::null(),
};

pub static STORE_ALGORITHMS: [OSSL_ALGORITHM; 2] = [
    STORE_ALGORITHM,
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
    fn test_store_open_with_valid_uri() {
        let uri = b"aws-kms:12345678-1234-1234-1234-123456789012\0";
        let ctx = kms_store_open(ptr::null_mut(), uri.as_ptr() as *const c_char);

        assert!(!ctx.is_null(), "Store context should be created for valid URI");

        // Clean up
        let store_ctx = unsafe { Box::from_raw(ctx as *mut KMSStoreCtx) };
        assert_eq!(store_ctx.key_id, "12345678-1234-1234-1234-123456789012");
        assert!(!store_ctx.eof);
    }

    #[test]
    fn test_store_open_with_null_uri() {
        let ctx = kms_store_open(ptr::null_mut(), ptr::null());
        assert!(ctx.is_null(), "Store context should be null for null URI");
    }

    #[test]
    fn test_store_open_with_invalid_scheme() {
        let uri = b"file:///path/to/key\0";
        let ctx = kms_store_open(ptr::null_mut(), uri.as_ptr() as *const c_char);
        assert!(ctx.is_null(), "Store context should be null for non-aws-kms URI");
    }

    #[test]
    fn test_store_open_with_arn_uri() {
        let uri = b"aws-kms:arn:aws:kms:us-east-1:123456789012:key/12345678-1234-1234-1234-123456789012\0";
        let ctx = kms_store_open(ptr::null_mut(), uri.as_ptr() as *const c_char);

        assert!(!ctx.is_null());

        let store_ctx = unsafe { Box::from_raw(ctx as *mut KMSStoreCtx) };
        assert_eq!(
            store_ctx.key_id,
            "arn:aws:kms:us-east-1:123456789012:key/12345678-1234-1234-1234-123456789012"
        );
    }

    #[test]
    fn test_store_eof_initial_state() {
        let uri = b"aws-kms:test-key\0";
        let ctx = kms_store_open(ptr::null_mut(), uri.as_ptr() as *const c_char);
        assert!(!ctx.is_null());

        // Initially not at EOF
        assert_eq!(kms_store_eof(ctx), 0);

        // Clean up
        kms_store_close(ctx);
    }

    #[test]
    fn test_store_eof_null_context() {
        // Null context returns EOF (1)
        assert_eq!(kms_store_eof(ptr::null_mut()), 1);
    }

    #[test]
    fn test_store_close_with_null() {
        // Should not crash with null context
        let result = kms_store_close(ptr::null_mut());
        assert_eq!(result, OSSL_PROVIDER_SUCCESS);
    }

    #[test]
    fn test_store_close_with_valid_context() {
        let uri = b"aws-kms:test-key\0";
        let ctx = kms_store_open(ptr::null_mut(), uri.as_ptr() as *const c_char);
        assert!(!ctx.is_null());

        let result = kms_store_close(ctx);
        assert_eq!(result, OSSL_PROVIDER_SUCCESS);
    }

    #[test]
    fn test_store_set_ctx_params_null_context() {
        // Create a null-terminated params array
        let params = ParamBuilder::new().build();
        let result = kms_store_set_ctx_params(ptr::null_mut(), params.as_ptr());
        assert_eq!(result, OSSL_PROVIDER_FAILURE);
    }

    #[test]
    fn test_store_set_ctx_params_null_params() {
        let uri = b"aws-kms:test-key\0";
        let ctx = kms_store_open(ptr::null_mut(), uri.as_ptr() as *const c_char);
        assert!(!ctx.is_null());

        let result = kms_store_set_ctx_params(ctx, ptr::null());
        assert_eq!(result, OSSL_PROVIDER_FAILURE);

        kms_store_close(ctx);
    }

    #[test]
    fn test_store_algorithms_table_structure() {
        assert_eq!(STORE_ALGORITHMS.len(), 2);

        // First entry should be the aws-kms store
        assert!(!STORE_ALGORITHMS[0].algorithm_names.is_null());
        assert!(!STORE_ALGORITHMS[0].property_definition.is_null());
        assert!(!STORE_ALGORITHMS[0].implementation.is_null());

        // Last entry should be null terminator
        assert!(STORE_ALGORITHMS[1].algorithm_names.is_null());
        assert!(STORE_ALGORITHMS[1].property_definition.is_null());
        assert!(STORE_ALGORITHMS[1].implementation.is_null());
    }

    #[test]
    fn test_store_dispatch_table_structure() {
        assert_eq!(STORE_FUNCTIONS.len(), 6);

        // Last entry should be null terminator
        assert_eq!(STORE_FUNCTIONS[5].function_id, 0);
        assert!(STORE_FUNCTIONS[5].function.is_null());

        // Verify function IDs
        assert_eq!(STORE_FUNCTIONS[0].function_id, OSSL_FUNC_STORE_OPEN);
        assert_eq!(STORE_FUNCTIONS[1].function_id, OSSL_FUNC_STORE_LOAD);
        assert_eq!(STORE_FUNCTIONS[2].function_id, OSSL_FUNC_STORE_EOF);
        assert_eq!(STORE_FUNCTIONS[3].function_id, OSSL_FUNC_STORE_CLOSE);
        assert_eq!(STORE_FUNCTIONS[4].function_id, OSSL_FUNC_STORE_SET_CTX_PARAMS);
    }
}
