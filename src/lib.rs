#![allow(non_snake_case, non_upper_case_globals, non_camel_case_types)]
// Allow pointer dereferences in extern "C" functions - these are OpenSSL callbacks
// that cannot be marked as `unsafe` but are inherently unsafe at the FFI boundary
#![allow(clippy::not_unsafe_ptr_arg_deref)]
// TODO: Enable this for better unsafe clarity (requires adding unsafe blocks inside unsafe fns)
// #![deny(unsafe_op_in_unsafe_fn)]

//! OpenSSL 3 Provider Implementation for AWS KMS
//!
//! This provider implements the OpenSSL 3 provider interface, allowing KMS keys
//! to be used transparently through the EVP layer.
//!
//! # Overview
//!
//! This crate provides an OpenSSL 3 provider that delegates cryptographic operations
//! to AWS Key Management Service (KMS). It supports:
//!
//! - **RSA/ECDSA signing and verification** - Using KMS asymmetric keys
//! - **RSA encryption/decryption** - PKCS#1 v1.5 and OAEP padding
//! - **Key management** - Loading keys via `aws-kms:` URI scheme
//! - **Asymmetric cipher operations** - Through the EVP layer
//!
//! # Usage
//!
//! Load the provider in OpenSSL:
//! ```bash
//! openssl list -providers -provider-path target/release -provider libkms_provider
//! ```
//!
//! Use a KMS key:
//! ```bash
//! openssl pkeyutl -sign -inkey "aws-kms:alias/my-key" -in data.txt -out sig.bin
//! ```
//!
//! # Security
//!
//! This provider handles sensitive cryptographic operations. The private key material
//! never leaves AWS KMS - only public key data is cached locally for verification.

// Module declarations - OpenSSL FFI layer (must come first for macros)
#[macro_use]
pub mod openssl;

// Provider-specific constants
pub mod constants;

// KMS integration
pub mod kms;
pub use kms::KMSKeyData;

// Provider implementation modules
pub mod decode_encode;
pub mod decryption;
pub mod keymgmt;
mod keymgmt_ec;
mod keymgmt_rsa;
mod keymgmt_shared;
pub mod signatures;
pub mod store;

use constants::*;
use libc::{c_int, c_void};
use log::{error, info, trace};
use openssl::*;
use std::ptr;

use decode_encode::{DECODER_ALGORITHMS, ENCODER_ALGORITHMS};
use decryption::ASYM_CIPHER_ALGORITHMS;
use keymgmt::KEYMGMT_ALGORITHMS;
use signatures::SIGNATURE_ALGORITHMS;
use store::STORE_ALGORITHMS;

// ============================================================================
// Provider Functions
// ============================================================================

extern "C" fn kms_provider_query_operation(_provctx: *mut c_void, operation_id: c_int, _no_cache: *mut c_int) -> *const OSSL_ALGORITHM {
    //info!("kms_provider_query_operation called with op_id: {}", operation_id);

    match operation_id {
        OSSL_OP_KEYMGMT => {
            //trace!("Returning KEYMGMT algorithms");
            &KEYMGMT_ALGORITHMS as *const _ as *const OSSL_ALGORITHM
        }
        OSSL_OP_SIGNATURE => {
            trace!("Returning SIGNATURE algorithms");
            &SIGNATURE_ALGORITHMS as *const _ as *const OSSL_ALGORITHM
        }
        OSSL_OP_ASYM_CIPHER => {
            trace!("Returning ASYM_CIPHER algorithms");
            &ASYM_CIPHER_ALGORITHMS as *const _ as *const OSSL_ALGORITHM
        }
        OSSL_OP_STORE => {
            trace!("Returning STORE algorithms");
            &STORE_ALGORITHMS as *const _ as *const OSSL_ALGORITHM
        }
        OSSL_OP_ENCODER => {
            trace!("Returning ENCODER algorithms");
            &ENCODER_ALGORITHMS as *const _ as *const OSSL_ALGORITHM
        }
        OSSL_OP_DECODER => {
            //trace!("Returning DECODER algorithms");
            &DECODER_ALGORITHMS as *const _ as *const OSSL_ALGORITHM
        }
        _ => ptr::null(),
    }
}

extern "C" fn kms_provider_gettable_params(_provctx: *mut c_void) -> *const OSSL_PARAM {
    trace!("kms_provider_gettable_params called");
    // Return pointer to parameter descriptors for standard provider parameters
    static PARAMS: [OSSL_PARAM; 3] = param_descriptors![
        param_descriptor_utf8_string(OSSL_PROV_PARAM_NAME),
        param_descriptor_utf8_string(OSSL_PROV_PARAM_VERSION),
    ];
    PARAMS.as_ptr()
}

extern "C" fn kms_provider_get_params(_provctx: *mut c_void, params: *mut OSSL_PARAM) -> c_int {
    trace!("kms_provider_get_params called");

    if params.is_null() {
        return OSSL_PROVIDER_SUCCESS;
    }

    // Provide values for requested parameters
    unsafe {
        let mut p = params;
        while !(*p).key.is_null() {
            let key = std::ffi::CStr::from_ptr((*p).key);
            trace!("Provider param requested: {:?}", key);
            match key.to_bytes() {
                b"name" => {
                    set_param_utf8_string(&mut *p, PROVIDER_NAME);
                    trace!("Set name parameter");
                }
                b"version" => {
                    set_param_utf8_string(&mut *p, PROVIDER_VERSION);
                    trace!("Set version parameter");
                }
                _ => {
                    trace!("Unknown provider param: {:?}", key);
                }
            }
            p = p.add(1);
        }
    }

    OSSL_PROVIDER_SUCCESS
}

extern "C" fn kms_provider_teardown(provctx: *mut c_void) {
    trace!("kms_provider_teardown called");

    if !provctx.is_null() {
        unsafe {
            extern "C" {
                fn OSSL_LIB_CTX_free(ctx: *mut c_void);
            }
            OSSL_LIB_CTX_free(provctx);
            trace!("Provider context freed");
        }
    }
}

// ============================================================================
// Provider Dispatch Table
// ============================================================================

#[no_mangle]
pub static PROVIDER_DISPATCH_TABLE: [OSSL_DISPATCH; 5] = [
    OSSL_DISPATCH {
        function_id: OSSL_FUNC_PROVIDER_TEARDOWN,
        function: kms_provider_teardown as *const c_void,
    },
    OSSL_DISPATCH {
        function_id: OSSL_FUNC_PROVIDER_GETTABLE_PARAMS,
        function: kms_provider_gettable_params as *const c_void,
    },
    OSSL_DISPATCH {
        function_id: OSSL_FUNC_PROVIDER_GET_PARAMS,
        function: kms_provider_get_params as *const c_void,
    },
    OSSL_DISPATCH {
        function_id: OSSL_FUNC_PROVIDER_QUERY_OPERATION,
        function: kms_provider_query_operation as *const c_void,
    },
    OSSL_DISPATCH {
        function_id: 0, // Terminator
        function: ptr::null(),
    },
];

// ============================================================================
// Provider Initialization Entry Point
// ============================================================================

/// Provider initialization function called by OpenSSL when loading the provider
#[no_mangle]
pub extern "C" fn OSSL_provider_init(
    handle: OSSL_CORE_HANDLE,
    in_: *const OSSL_DISPATCH,
    out: *mut *const OSSL_DISPATCH,
    provctx: *mut *mut c_void,
) -> c_int {
    let _ = env_logger::try_init_from_env("OPENSSL_PROVIDER_KMS_LOG");
    info!("Initializing KMS provider for OpenSSL 3");

    if out.is_null() {
        error!("Invalid output parameter");
        return OSSL_PROVIDER_FAILURE;
    }

    // Return our dispatch table to OpenSSL
    unsafe {
        let table_ptr = &PROVIDER_DISPATCH_TABLE as *const _ as *const OSSL_DISPATCH;
        trace!("Setting dispatch table at {:p}", table_ptr);
        *out = table_ptr;
    }

    // Create provider context using OSSL_LIB_CTX_new_from_dispatch
    // This is critical for the provider to function properly
    let libctx = unsafe {
        extern "C" {
            fn OSSL_LIB_CTX_new_from_dispatch(handle: OSSL_CORE_HANDLE, dispatch: *const OSSL_DISPATCH) -> *mut c_void;
        }
        OSSL_LIB_CTX_new_from_dispatch(handle, in_)
    };

    if libctx.is_null() {
        error!("Failed to create OSSL_LIB_CTX from dispatch");
        return OSSL_PROVIDER_FAILURE;
    }

    // Set the provider context
    if !provctx.is_null() {
        unsafe {
            *provctx = libctx;
        }
        trace!("Provider context set at {:p}", libctx);
    }

    info!("KMS provider initialized successfully");
    OSSL_PROVIDER_SUCCESS
}
