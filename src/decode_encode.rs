//! Encoder and Decoder operations for KMS keys
//!
//! This module implements OSSL_OP_ENCODER and OSSL_OP_DECODER operations.

use crate::constants::*;
use crate::openssl::*;
use crate::store::{kms_store_close, kms_store_load, kms_store_open};
use crate::KMSKeyData;
use libc::{c_char, c_int, c_void};
use log::{error, trace};
use std::ptr;

// ============================================================================
// Passthrough context functions
// ============================================================================

/// Passthrough newctx - just returns the provider context
pub extern "C" fn kms_passthrough_newctx(provctx: *mut c_void) -> *mut c_void {
    provctx
}

/// Passthrough freectx - does nothing since we don't own the context
pub extern "C" fn kms_passthrough_freectx(_ctx: *mut c_void) {}

// ============================================================================
// Encoder Functions (text output only)
// ============================================================================

/// Encode KMS key information as text for display
pub extern "C" fn kms_encode_text(
    ctx: *mut c_void,
    out: OSSL_CORE_BIO,
    key: *const c_void,
    _key_abstract: *const OSSL_PARAM,
    _selection: c_int,
    _cb: OSSL_PASSPHRASE_CALLBACK,
    _cbarg: *mut c_void,
) -> c_int {
    trace!("kms_encode_text called");

    if key.is_null() {
        error!("kms_encode_text: key is null");
        return OSSL_PROVIDER_FAILURE;
    }

    unsafe {
        let key_data = &*(key as *const KMSKeyData);
        let bio = BIO_new_from_core_bio(ctx, out);

        if bio.is_null() {
            error!("kms_encode_text: failed to create BIO");
            return OSSL_PROVIDER_FAILURE;
        }

        // Determine key type from OpenSSL key_type field
        let key_type_str = if key_data.key_type == 6 {
            // NID_rsaEncryption
            format!("RSA ({})", key_data.key_bits)
        } else if key_data.key_type == 408 {
            // NID_X9_62_id_ecPublicKey
            format!("EC ({})", key_data.key_bits)
        } else {
            format!("Unknown (type={}, bits={})", key_data.key_type, key_data.key_bits)
        };

        let info = format!("AWS KMS {} key\nKey ID: {}\n", key_type_str, key_data.key_id);

        BIO_write(bio, info.as_ptr() as *const c_void, info.len() as c_int);
        BIO_free(bio);

        OSSL_PROVIDER_SUCCESS
    }
}

// ============================================================================
// Decoder Functions
// ============================================================================

/// Decode text input that may contain a KMS ARN/URI
pub extern "C" fn kms_text_decode(
    ctx: *mut c_void,
    cin: OSSL_CORE_BIO,
    _selection: c_int,
    data_cb: OSSL_CALLBACK,
    data_cbarg: *mut c_void,
    pw_cb: OSSL_PASSPHRASE_CALLBACK,
    pw_cbarg: *mut c_void,
) -> c_int {
    trace!("kms_text_decode called");

    unsafe {
        let bio = BIO_new_from_core_bio(ctx, cin);
        if bio.is_null() {
            return 0; // stop decoding
        }

        // Read text from BIO
        let mut buffer = [0u8; 4096];
        let bytes_read = BIO_read(bio, buffer.as_mut_ptr() as *mut c_void, buffer.len() as c_int);
        BIO_free(bio);

        if bytes_read <= 0 {
            return 1; // carry on decoding
        }

        let data = &buffer[..bytes_read as usize];
        let text = match std::str::from_utf8(data) {
            Ok(s) => s.trim(),
            Err(_) => return 1, // not text, carry on
        };

        // Try to extract KMS identifier from text
        let kms_id = if text.starts_with(STORE_URI_PREFIX) {
            // Plain text format
            text
        } else {
            return 1; // not our format, carry on
        };

        trace!("kms_text_decode: recognized KMS identifier: {}", kms_id);

        // Use store interface to load the key
        let store = kms_store_open(ctx, kms_id.as_ptr() as *const c_char);
        let ret = kms_store_load(store, data_cb, data_cbarg, pw_cb, pw_cbarg);
        kms_store_close(store);

        ret
    }
}

/// Decode plain URI format (aws-kms://...) from input
pub extern "C" fn kms_uri_decode(
    ctx: *mut c_void,
    cin: OSSL_CORE_BIO,
    _selection: c_int,
    data_cb: OSSL_CALLBACK,
    data_cbarg: *mut c_void,
    pw_cb: OSSL_PASSPHRASE_CALLBACK,
    pw_cbarg: *mut c_void,
) -> c_int {
    trace!("kms_uri_decode called");

    unsafe {
        let bio = BIO_new_from_core_bio(ctx, cin);
        if bio.is_null() {
            return 0;
        }

        // Read URI from BIO
        let mut buffer = [0u8; 1024];
        let bytes_read = BIO_read(bio, buffer.as_mut_ptr() as *mut c_void, buffer.len() as c_int);
        BIO_free(bio);

        if bytes_read <= 0 {
            return 1; // carry on decoding
        }

        let data = &buffer[..bytes_read as usize];
        let uri_str = match std::str::from_utf8(data) {
            Ok(s) => s.trim(),
            Err(_) => return 1,
        };

        // Check if this is a KMS URI
        if !uri_str.starts_with(STORE_URI_PREFIX) {
            return 1; // not our format, carry on
        }

        trace!("kms_uri_decode: recognized KMS URI: {}", uri_str);

        // Use store interface to load the key
        let store = kms_store_open(ctx, uri_str.as_ptr() as *const c_char);
        let ret = kms_store_load(store, data_cb, data_cbarg, pw_cb, pw_cbarg);
        kms_store_close(store);

        ret
    }
}

// ============================================================================
// Encoder Dispatch Table (text output only)
// ============================================================================

pub static ENCODER_TEXT_FUNCTIONS: [OSSL_DISPATCH; 4] = [
    OSSL_DISPATCH {
        function_id: OSSL_FUNC_ENCODER_NEWCTX,
        function: kms_passthrough_newctx as *const c_void,
    },
    OSSL_DISPATCH {
        function_id: OSSL_FUNC_ENCODER_FREECTX,
        function: kms_passthrough_freectx as *const c_void,
    },
    OSSL_DISPATCH {
        function_id: OSSL_FUNC_ENCODER_ENCODE,
        function: kms_encode_text as *const c_void,
    },
    OSSL_DISPATCH {
        function_id: 0,
        function: ptr::null(),
    },
];

// ============================================================================
// Decoder Dispatch Tables
// ============================================================================

pub static DECODER_TEXT_FUNCTIONS: [OSSL_DISPATCH; 4] = [
    OSSL_DISPATCH {
        function_id: OSSL_FUNC_DECODER_NEWCTX,
        function: kms_passthrough_newctx as *const c_void,
    },
    OSSL_DISPATCH {
        function_id: OSSL_FUNC_DECODER_FREECTX,
        function: kms_passthrough_freectx as *const c_void,
    },
    OSSL_DISPATCH {
        function_id: OSSL_FUNC_DECODER_DECODE,
        function: kms_text_decode as *const c_void,
    },
    OSSL_DISPATCH {
        function_id: 0,
        function: ptr::null(),
    },
];

pub static DECODER_URI_FUNCTIONS: [OSSL_DISPATCH; 4] = [
    OSSL_DISPATCH {
        function_id: OSSL_FUNC_DECODER_NEWCTX,
        function: kms_passthrough_newctx as *const c_void,
    },
    OSSL_DISPATCH {
        function_id: OSSL_FUNC_DECODER_FREECTX,
        function: kms_passthrough_freectx as *const c_void,
    },
    OSSL_DISPATCH {
        function_id: OSSL_FUNC_DECODER_DECODE,
        function: kms_uri_decode as *const c_void,
    },
    OSSL_DISPATCH {
        function_id: 0,
        function: ptr::null(),
    },
];

// ============================================================================
// Encoder Algorithm Tables (text output only)
// ============================================================================

pub static ENCODER_ALGORITHMS: [OSSL_ALGORITHM; 3] = [
    OSSL_ALGORITHM {
        algorithm_names: OSSL_PKEY_RSA.as_ptr() as *const c_char,
        property_definition: PROVIDER_PROPERTY_TEXT.as_ptr() as *const c_char,
        implementation: &ENCODER_TEXT_FUNCTIONS as *const _ as *const OSSL_DISPATCH,
        algorithm_description: ptr::null(),
    },
    OSSL_ALGORITHM {
        algorithm_names: OSSL_PKEY_EC.as_ptr() as *const c_char,
        property_definition: PROVIDER_PROPERTY_TEXT.as_ptr() as *const c_char,
        implementation: &ENCODER_TEXT_FUNCTIONS as *const _ as *const OSSL_DISPATCH,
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
// Decoder Algorithm Tables
// ============================================================================

pub static DECODER_ALGORITHMS: [OSSL_ALGORITHM; 4] = [
    // Decode text/PEM format with KMS ARN
    OSSL_ALGORITHM {
        algorithm_names: ALGORITHM_DER.as_ptr() as *const c_char,
        property_definition: PROVIDER_PROPERTY_PEM.as_ptr() as *const c_char,
        implementation: &DECODER_TEXT_FUNCTIONS as *const _ as *const OSSL_DISPATCH,
        algorithm_description: ptr::null(),
    },
    // Decode plain URI format for RSA keys
    OSSL_ALGORITHM {
        algorithm_names: OSSL_PKEY_RSA.as_ptr() as *const c_char,
        property_definition: PROVIDER_PROPERTY_DER.as_ptr() as *const c_char,
        implementation: &DECODER_URI_FUNCTIONS as *const _ as *const OSSL_DISPATCH,
        algorithm_description: ptr::null(),
    },
    // Decode plain URI format for EC keys
    OSSL_ALGORITHM {
        algorithm_names: OSSL_PKEY_EC.as_ptr() as *const c_char,
        property_definition: PROVIDER_PROPERTY_DER.as_ptr() as *const c_char,
        implementation: &DECODER_URI_FUNCTIONS as *const _ as *const OSSL_DISPATCH,
        algorithm_description: ptr::null(),
    },
    OSSL_ALGORITHM {
        algorithm_names: ptr::null(),
        property_definition: ptr::null(),
        implementation: ptr::null(),
        algorithm_description: ptr::null(),
    },
];
