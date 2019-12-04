//! RSA-specific key management export operations
//!
//! This module handles RSA public key export for the KMS provider.

use crate::constants::*;
use crate::openssl::*;
use crate::KMSKeyData;
use libc::{c_int, c_void};
use log::{error, trace};
use std::ptr;

/// Export RSA public key components (N and E) from DER-encoded public key
pub extern "C" fn kms_keymgmt_export_rsa(
    keydata: *const c_void,
    selection: c_int,
    param_cb: *const c_void,
    param_cbarg: *mut c_void,
) -> c_int {
    trace!("kms_keymgmt_export_rsa called with selection: {}", selection);

    if keydata.is_null() || param_cb.is_null() {
        error!("kms_keymgmt_export_rsa: keydata or param_cb is null");
        return OSSL_PROVIDER_FAILURE;
    }

    // If private key is requested, return success but don't export anything.
    // This forces OpenSSL to use our asymcipher/signature provider for private key operations.
    // When OpenSSL wants encryption (which only needs public key), it will retry with
    // just OSSL_KEYMGMT_SELECT_PUBLIC_KEY and we'll export then.
    if (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0 {
        trace!("kms_keymgmt_export_rsa: private key requested, return success without exporting");
        return OSSL_PROVIDER_SUCCESS;
    }

    // Export public key when purely public key is requested
    if (selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) == 0 {
        trace!("kms_keymgmt_export_rsa: public key not requested, skipping");
        return OSSL_PROVIDER_SUCCESS;
    }

    unsafe {
        let key_data = &*(keydata as *const KMSKeyData);

        if key_data.public_key_der.is_empty() {
            error!("kms_keymgmt_export_rsa: no public key DER data available");
            return OSSL_PROVIDER_FAILURE;
        }

        trace!(
            "kms_keymgmt_export_rsa: parsing {} bytes of DER data for key {}",
            key_data.public_key_der.len(),
            key_data.key_id
        );

        // Parse DER data to extract RSA components using OpenSSL
        let bio = BIO_new_mem_buf(
            key_data.public_key_der.as_ptr() as *const c_void,
            key_data.public_key_der.len() as c_int,
        );

        if bio.is_null() {
            error!("kms_keymgmt_export_rsa: failed to create memory BIO");
            return OSSL_PROVIDER_FAILURE;
        }

        let rsa = d2i_RSA_PUBKEY_bio(bio, ptr::null_mut());
        BIO_free(bio);

        if rsa.is_null() {
            error!("kms_keymgmt_export_rsa: failed to parse RSA public key from DER");
            return OSSL_PROVIDER_FAILURE;
        }

        // Extract N and E from the RSA key
        let mut n_ptr: *const c_void = ptr::null();
        let mut e_ptr: *const c_void = ptr::null();
        let mut d_ptr: *const c_void = ptr::null();

        RSA_get0_key(rsa, &mut n_ptr, &mut e_ptr, &mut d_ptr);

        if n_ptr.is_null() || e_ptr.is_null() {
            error!("kms_keymgmt_export_rsa: failed to extract RSA components");
            RSA_free(rsa);
            return OSSL_PROVIDER_FAILURE;
        }

        // Get sizes and convert BIGNUMs to binary (BN_num_bytes is a macro)
        let n_size = ((BN_num_bits(n_ptr) + 7) / 8) as usize;
        let e_size = ((BN_num_bits(e_ptr) + 7) / 8) as usize;

        let mut n_bytes = vec![0u8; n_size];
        let mut e_bytes = vec![0u8; e_size];

        BN_bn2bin(n_ptr, n_bytes.as_mut_ptr());
        BN_bn2bin(e_ptr, e_bytes.as_mut_ptr());

        // BN_bn2bin outputs big-endian bytes, but OSSL_PARAM expects native endianness
        #[cfg(target_endian = "little")]
        {
            n_bytes.reverse();
            e_bytes.reverse();
        }

        trace!("kms_keymgmt_export_rsa: extracted N ({} bytes) and E ({} bytes)", n_size, e_size);

        // Create parameters for RSA components
        let params = ParamBuilder::new()
            .add_uint(OSSL_PKEY_PARAM_RSA_N, n_bytes.as_ptr(), n_size)
            .add_uint(OSSL_PKEY_PARAM_RSA_E, e_bytes.as_ptr(), e_size)
            .build();

        // Call the callback
        let callback = std::mem::transmute::<*const c_void, OSSL_CALLBACK>(param_cb);
        let result = callback(params.as_ptr(), param_cbarg);

        // Cleanup
        RSA_free(rsa);

        if result == 1 {
            trace!("kms_keymgmt_export_rsa: successfully exported RSA components");
            OSSL_PROVIDER_SUCCESS
        } else {
            error!("kms_keymgmt_export_rsa: callback failed with result: {}", result);
            OSSL_PROVIDER_FAILURE
        }
    }
}

/// Return the export types for RSA keys
pub extern "C" fn kms_keymgmt_export_types_rsa(_selection: c_int) -> *const OSSL_PARAM {
    trace!("kms_keymgmt_export_types_rsa called");
    // Return RSA parameter export types
    static EXPORT_TYPES: [OSSL_PARAM; 3] = [
        param_descriptor_uint(OSSL_PKEY_PARAM_RSA_N),
        param_descriptor_uint(OSSL_PKEY_PARAM_RSA_E),
        param_end(),
    ];
    EXPORT_TYPES.as_ptr()
}

// ============================================================================
// RSA Dispatch Table
// ============================================================================

#[no_mangle]
pub static KEYMGMT_RSA_FUNCTIONS: [OSSL_DISPATCH; 8] = [
    OSSL_DISPATCH {
        function_id: crate::keymgmt_shared::OSSL_FUNC_KEYMGMT_LOAD,
        function: crate::keymgmt_shared::kms_keymgmt_load as *const c_void,
    },
    OSSL_DISPATCH {
        function_id: crate::keymgmt_shared::OSSL_FUNC_KEYMGMT_FREE,
        function: crate::keymgmt_shared::kms_keymgmt_free as *const c_void,
    },
    OSSL_DISPATCH {
        function_id: crate::keymgmt_shared::OSSL_FUNC_KEYMGMT_HAS,
        function: crate::keymgmt_shared::kms_keymgmt_has as *const c_void,
    },
    OSSL_DISPATCH {
        function_id: crate::keymgmt_shared::OSSL_FUNC_KEYMGMT_GET_PARAMS,
        function: crate::keymgmt_shared::kms_keymgmt_get_params as *const c_void,
    },
    OSSL_DISPATCH {
        function_id: crate::keymgmt_shared::OSSL_FUNC_KEYMGMT_GETTABLE_PARAMS,
        function: crate::keymgmt_shared::kms_keymgmt_gettable_params as *const c_void,
    },
    OSSL_DISPATCH {
        function_id: crate::keymgmt_shared::OSSL_FUNC_KEYMGMT_EXPORT,
        function: kms_keymgmt_export_rsa as *const c_void,
    },
    OSSL_DISPATCH {
        function_id: crate::keymgmt_shared::OSSL_FUNC_KEYMGMT_EXPORT_TYPES,
        function: kms_keymgmt_export_types_rsa as *const c_void,
    },
    OSSL_DISPATCH {
        function_id: 0, // Terminator
        function: ptr::null(),
    },
];

// ============================================================================
// RSA Algorithm Definition
// ============================================================================

use libc::c_char;

pub static KEYMGMT_RSA_ALGORITHM: OSSL_ALGORITHM = OSSL_ALGORITHM {
    algorithm_names: OSSL_PKEY_RSA.as_ptr() as *const c_char,
    property_definition: PROVIDER_PROPERTY.as_ptr() as *const c_char,
    implementation: &KEYMGMT_RSA_FUNCTIONS as *const _ as *const OSSL_DISPATCH,
    algorithm_description: ptr::null(),
};
