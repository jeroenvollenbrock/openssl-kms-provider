//! EC-specific key management export operations
//!
//! This module handles EC public key export for the KMS provider.

use crate::constants::*;
use crate::openssl::*;
use crate::KMSKeyData;
use libc::{c_int, c_void};
use log::{error, trace};
use std::ptr;

/// Export EC public key components (group name and public key point) from DER-encoded public key
pub extern "C" fn kms_keymgmt_export_ec(
    keydata: *const c_void,
    selection: c_int,
    param_cb: *const c_void,
    param_cbarg: *mut c_void,
) -> c_int {
    trace!("kms_keymgmt_export_ec called with selection: {}", selection);

    if keydata.is_null() || param_cb.is_null() {
        error!("kms_keymgmt_export_ec: keydata or param_cb is null");
        return OSSL_PROVIDER_FAILURE;
    }

    // If private key is requested along with public key, don't export anything
    // This forces OpenSSL to use our signature provider for private key operations
    if (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0 {
        trace!("kms_keymgmt_export_ec: private key requested, return success without exporting");
        return OSSL_PROVIDER_SUCCESS;
    }

    // Only export if purely public key is requested
    if (selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) == 0 {
        trace!("kms_keymgmt_export_ec: not a public key selection, skipping");
        return OSSL_PROVIDER_SUCCESS; // Return success but don't export anything
    }

    unsafe {
        let key_data = &*(keydata as *const KMSKeyData);

        if key_data.public_key_der.is_empty() {
            error!("kms_keymgmt_export_ec: no public key DER data available");
            return OSSL_PROVIDER_FAILURE;
        }

        trace!(
            "kms_keymgmt_export_ec: parsing {} bytes of DER data for key {}",
            key_data.public_key_der.len(),
            key_data.key_id
        );

        // Parse DER data to extract EC components using OpenSSL
        let bio = BIO_new_mem_buf(
            key_data.public_key_der.as_ptr() as *const c_void,
            key_data.public_key_der.len() as c_int,
        );

        if bio.is_null() {
            error!("kms_keymgmt_export_ec: failed to create memory BIO");
            return OSSL_PROVIDER_FAILURE;
        }

        let ec_key = d2i_EC_PUBKEY_bio(bio, ptr::null_mut());
        BIO_free(bio);

        if ec_key.is_null() {
            error!("kms_keymgmt_export_ec: failed to parse EC public key from DER");
            return OSSL_PROVIDER_FAILURE;
        }

        // Extract group and public key point from EC_KEY
        let group = EC_KEY_get0_group(ec_key);
        let point = EC_KEY_get0_public_key(ec_key);

        if group.is_null() || point.is_null() {
            error!("kms_keymgmt_export_ec: failed to extract EC components");
            EC_KEY_free(ec_key);
            return OSSL_PROVIDER_FAILURE;
        }

        // Get the curve name (NID) and convert to string
        let nid = EC_GROUP_get_curve_name(group);
        if nid == 0 {
            error!("kms_keymgmt_export_ec: failed to get curve name");
            EC_KEY_free(ec_key);
            return OSSL_PROVIDER_FAILURE;
        }

        let curve_name_ptr = OBJ_nid2sn(nid);
        if curve_name_ptr.is_null() {
            error!("kms_keymgmt_export_ec: failed to convert NID to curve name");
            EC_KEY_free(ec_key);
            return OSSL_PROVIDER_FAILURE;
        }

        let curve_name = std::ffi::CStr::from_ptr(curve_name_ptr).to_bytes();
        trace!("kms_keymgmt_export_ec: curve name: {}", String::from_utf8_lossy(curve_name));

        // Convert EC_POINT to octet string (uncompressed format)
        // First get the required size
        let point_size = EC_POINT_point2oct(group, point, POINT_CONVERSION_UNCOMPRESSED, ptr::null_mut(), 0, ptr::null_mut());

        if point_size == 0 {
            error!("kms_keymgmt_export_ec: failed to get point size");
            EC_KEY_free(ec_key);
            return OSSL_PROVIDER_FAILURE;
        }

        let mut point_bytes = vec![0u8; point_size];
        let actual_size = EC_POINT_point2oct(
            group,
            point,
            POINT_CONVERSION_UNCOMPRESSED,
            point_bytes.as_mut_ptr(),
            point_size,
            ptr::null_mut(),
        );

        if actual_size != point_size {
            error!("kms_keymgmt_export_ec: point conversion size mismatch");
            EC_KEY_free(ec_key);
            return OSSL_PROVIDER_FAILURE;
        }

        trace!("kms_keymgmt_export_ec: extracted curve name and point ({} bytes)", point_size);

        // Create a null-terminated curve name string for the parameter
        let mut curve_name_with_null = curve_name.to_vec();
        curve_name_with_null.push(0);

        // Create parameters for EC components
        let params = ParamBuilder::new()
            .add_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, &curve_name_with_null)
            .add_octet_string(OSSL_PKEY_PARAM_PUB_KEY, point_bytes.as_ptr() as *const c_void, point_bytes.len())
            .build();

        // Call the callback
        let callback = std::mem::transmute::<*const c_void, OSSL_CALLBACK>(param_cb);
        let result = callback(params.as_ptr(), param_cbarg);

        // Cleanup
        EC_KEY_free(ec_key);

        if result == 1 {
            trace!("kms_keymgmt_export_ec: successfully exported EC components");
            OSSL_PROVIDER_SUCCESS
        } else {
            error!("kms_keymgmt_export_ec: callback failed with result: {}", result);
            OSSL_PROVIDER_FAILURE
        }
    }
}

/// Return the export types for EC keys
pub extern "C" fn kms_keymgmt_export_types_ec(_selection: c_int) -> *const OSSL_PARAM {
    trace!("kms_keymgmt_export_types_ec called");
    // Return EC parameter export types
    static EXPORT_TYPES: [OSSL_PARAM; 3] = [
        param_descriptor_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME),
        param_descriptor_octet_string(OSSL_PKEY_PARAM_PUB_KEY),
        param_end(),
    ];
    EXPORT_TYPES.as_ptr()
}

// ============================================================================
// EC Dispatch Table
// ============================================================================

use libc::c_char;

#[no_mangle]
pub static KEYMGMT_EC_FUNCTIONS: [OSSL_DISPATCH; 8] = [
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
        function: kms_keymgmt_export_ec as *const c_void,
    },
    OSSL_DISPATCH {
        function_id: crate::keymgmt_shared::OSSL_FUNC_KEYMGMT_EXPORT_TYPES,
        function: kms_keymgmt_export_types_ec as *const c_void,
    },
    OSSL_DISPATCH {
        function_id: 0, // Terminator
        function: ptr::null(),
    },
];

// ============================================================================
// EC Algorithm Definition
// ============================================================================

pub static KEYMGMT_EC_ALGORITHM: OSSL_ALGORITHM = OSSL_ALGORITHM {
    algorithm_names: OSSL_PKEY_EC.as_ptr() as *const c_char,
    property_definition: PROVIDER_PROPERTY.as_ptr() as *const c_char,
    implementation: &KEYMGMT_EC_FUNCTIONS as *const _ as *const OSSL_DISPATCH,
    algorithm_description: ptr::null(),
};
