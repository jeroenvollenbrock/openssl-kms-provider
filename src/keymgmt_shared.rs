//! Shared key management functions and constants
//!
//! This module contains the common keymgmt operations shared between RSA and EC.

use crate::kms::KEYS;
use crate::openssl::*;
use crate::KMSKeyData;
use libc::{c_int, c_uchar, c_void};
use log::{error, trace};
use std::ptr;

// Re-export selection constants for other modules
pub use crate::openssl::constants::{
    OSSL_FUNC_KEYMGMT_EXPORT, OSSL_FUNC_KEYMGMT_EXPORT_TYPES, OSSL_FUNC_KEYMGMT_FREE, OSSL_FUNC_KEYMGMT_GETTABLE_PARAMS,
    OSSL_FUNC_KEYMGMT_GET_PARAMS, OSSL_FUNC_KEYMGMT_HAS, OSSL_FUNC_KEYMGMT_LOAD, OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS,
    OSSL_KEYMGMT_SELECT_OTHER_PARAMETERS, OSSL_KEYMGMT_SELECT_PRIVATE_KEY, OSSL_KEYMGMT_SELECT_PUBLIC_KEY,
};

// ============================================================================
// Shared Key Management Functions
// ============================================================================

pub extern "C" fn kms_keymgmt_free(keydata: *mut c_void) {
    trace!("kms_keymgmt_free called");
    if !keydata.is_null() {
        let pkey_addr = keydata as usize;
        // Remove from global KEYS hashmap
        if let Some(key_id) = KEYS.lock().unwrap().remove(&pkey_addr) {
            trace!("Removed key {} from keystore at address {:p}", key_id, keydata);
        }
        let _ = unsafe { Box::from_raw(keydata as *mut KMSKeyData) };
    }
}

pub extern "C" fn kms_keymgmt_load(object: *const c_uchar, object_len: usize) -> *mut c_void {
    trace!("kms_keymgmt_load called");

    if object.is_null() {
        error!("kms_keymgmt_load: object is null");
        return ptr::null_mut();
    }

    if object_len != std::mem::size_of::<KMSKeyData>() {
        error!(
            "kms_keymgmt_load: invalid object_len (expected {}, got {})",
            std::mem::size_of::<KMSKeyData>(),
            object_len
        );
        return ptr::null_mut();
    }

    // OpenSSL has copied our KMSKeyData to a temporary location
    // We need to read it and create a new copy in our own memory
    let source_key_data = unsafe { &*(object as *const KMSKeyData) };

    trace!("kms_keymgmt_load: copying key data for key: {}", source_key_data.key_id);

    // Create a new KMSKeyData copy that we own
    let key_data = Box::new(KMSKeyData {
        key_id: source_key_data.key_id.clone(),
        key_type: source_key_data.key_type,
        key_bits: source_key_data.key_bits,
        public_key_der: source_key_data.public_key_der.clone(),
    });
    let key_data_ptr = Box::into_raw(key_data);

    trace!("Loaded and copied key from store to {:p}", key_data_ptr);

    // Register the key data pointer in the global KEYS hashmap like the engine does
    // This allows us to look up the key ID later during operations
    let key_data_ref = unsafe { &*key_data_ptr };
    let pkey_addr = key_data_ptr as usize;
    KEYS.lock().unwrap().insert(pkey_addr, key_data_ref.key_id.clone());
    trace!("Registered key {} at address {:p}", key_data_ref.key_id, key_data_ptr);

    key_data_ptr as *mut c_void
}

pub extern "C" fn kms_keymgmt_has(keydata: *const c_void, selection: c_int) -> c_int {
    trace!("kms_keymgmt_has called with selection: {}", selection);

    if keydata.is_null() {
        return 0;
    }

    // For KMS keys, we have:
    // - Public key (we can fetch it from KMS)
    // - Private key (KMS can sign with it, even though we don't have the raw key material)
    // - No domain parameters for RSA keys

    if (selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0 {
        trace!("kms_keymgmt_has: has public key");
        return 1;
    }

    if (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0 {
        trace!("kms_keymgmt_has: has private key (for signing)");
        return 1;
    }

    if (selection & OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS) != 0 {
        trace!("kms_keymgmt_has: no domain parameters for RSA");
        return 0;
    }

    if (selection & OSSL_KEYMGMT_SELECT_OTHER_PARAMETERS) != 0 {
        trace!("kms_keymgmt_has: no other parameters");
        return 0;
    }

    // If no specific selection is requested, we have something
    if selection == 0 {
        trace!("kms_keymgmt_has: has key material");
        return 1;
    }

    trace!("kms_keymgmt_has: selection {} not supported", selection);
    0
}

pub extern "C" fn kms_keymgmt_get_params(keydata: *const c_void, params: *mut OSSL_PARAM) -> c_int {
    trace!("kms_keymgmt_get_params called");

    if keydata.is_null() || params.is_null() {
        error!("kms_keymgmt_get_params: null parameters");
        return OSSL_PROVIDER_FAILURE;
    }

    let key_data = unsafe { &*(keydata as *const KMSKeyData) };

    // Handle OSSL_PKEY_PARAM_MAX_SIZE and other parameters using helper functions
    // We iterate through the params array directly to avoid borrow checker issues
    unsafe {
        let mut p = params;
        while !(*p).key.is_null() {
            let key_slice = std::ffi::CStr::from_ptr((*p).key).to_bytes_with_nul();

            if key_slice == OSSL_PKEY_PARAM_MAX_SIZE {
                let max_size: c_int = (key_data.key_bits / 8) as c_int;
                if !set_param_int(&mut *p, max_size) {
                    error!("kms_keymgmt_get_params: failed to set max-size param");
                    return OSSL_PROVIDER_FAILURE;
                }
                trace!("kms_keymgmt_get_params: set max-size to {}", max_size);
            } else if key_slice == OSSL_PKEY_PARAM_BITS {
                let bits: c_int = key_data.key_bits as c_int;
                if !set_param_int(&mut *p, bits) {
                    error!("kms_keymgmt_get_params: failed to set bits param");
                    return OSSL_PROVIDER_FAILURE;
                }
                trace!("kms_keymgmt_get_params: set bits to {}", bits);
            } else if key_slice == OSSL_PKEY_PARAM_SECURITY_BITS {
                let security_bits: c_int = match key_data.key_bits {
                    2048 => 112,
                    3072 => 128,
                    4096 => 152,
                    _ => 112,
                };
                if !set_param_int(&mut *p, security_bits) {
                    error!("kms_keymgmt_get_params: failed to set security-bits param");
                    return OSSL_PROVIDER_FAILURE;
                }
                trace!("kms_keymgmt_get_params: set security-bits to {}", security_bits);
            } else if key_slice == OSSL_PKEY_PARAM_DEFAULT_DIGEST {
                if let Some(nid) = crate::kms::get_default_digest_from_key(key_data) {
                    if !set_param_utf8_string(&mut *p, nid) {
                        error!("kms_keymgmt_get_params: failed to set default-digest param");
                        return OSSL_PROVIDER_FAILURE;
                    }
                    trace!("kms_keymgmt_get_params: set default-digest for key {}", key_data.key_id);
                }
            } else if key_slice == OSSL_PKEY_PARAM_MANDATORY_DIGEST {
                if let Some(nid) = crate::kms::get_mandatory_digest_from_key(key_data) {
                    if !set_param_utf8_string(&mut *p, nid) {
                        error!("kms_keymgmt_get_params: failed to set mandatory-digest param");
                        return OSSL_PROVIDER_FAILURE;
                    }
                    trace!("kms_keymgmt_get_params: set mandatory-digest for key {}", key_data.key_id);
                }
            } else {
                trace!("kms_keymgmt_get_params: ignoring unknown param: {:?}", key_slice);
            }

            p = p.offset(1);
        }
    }

    OSSL_PROVIDER_SUCCESS
}

pub extern "C" fn kms_keymgmt_gettable_params(_provctx: *mut c_void) -> *const OSSL_PARAM {
    trace!("kms_keymgmt_gettable_params called");
    // Return empty parameter list for now - could be extended to support
    // parameters like "bits", "security-bits", etc.
    static GETTABLE_PARAMS: [OSSL_PARAM; 1] = [param_end()];
    GETTABLE_PARAMS.as_ptr()
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kms::NID_rsaEncryption;

    fn create_test_key_data(key_id: &str, key_type: c_int, key_bits: c_int) -> *mut KMSKeyData {
        let key_data = Box::new(KMSKeyData {
            key_id: key_id.to_string(),
            key_type,
            key_bits,
            public_key_der: vec![0u8; 32], // Dummy public key
        });
        Box::into_raw(key_data)
    }

    #[test]
    fn test_keymgmt_free_null() {
        // Should not crash with null pointer
        kms_keymgmt_free(ptr::null_mut());
    }

    #[test]
    fn test_keymgmt_free_valid() {
        let key_data = create_test_key_data("test-key", NID_rsaEncryption, 2048);

        // Register in KEYS first
        let addr = key_data as usize;
        KEYS.lock().unwrap().insert(addr, "test-key".to_string());

        // Free should remove from KEYS and deallocate
        kms_keymgmt_free(key_data as *mut c_void);

        // Verify removed from KEYS
        assert!(!KEYS.lock().unwrap().contains_key(&addr));
    }

    #[test]
    fn test_keymgmt_load_null() {
        let result = kms_keymgmt_load(ptr::null(), 0);
        assert!(result.is_null());
    }

    #[test]
    fn test_keymgmt_load_wrong_size() {
        let dummy = [0u8; 8];
        let result = kms_keymgmt_load(dummy.as_ptr(), dummy.len());
        assert!(result.is_null(), "Should reject wrong object_len");
    }

    #[test]
    fn test_keymgmt_has_null_keydata() {
        let result = kms_keymgmt_has(ptr::null(), OSSL_KEYMGMT_SELECT_PUBLIC_KEY);
        assert_eq!(result, 0);
    }

    #[test]
    fn test_keymgmt_has_public_key() {
        let key_data = create_test_key_data("test-key", NID_rsaEncryption, 2048);

        let result = kms_keymgmt_has(key_data as *const c_void, OSSL_KEYMGMT_SELECT_PUBLIC_KEY);
        assert_eq!(result, 1, "KMS keys should have public key");

        // Cleanup
        let _ = unsafe { Box::from_raw(key_data) };
    }

    #[test]
    fn test_keymgmt_has_private_key() {
        let key_data = create_test_key_data("test-key", NID_rsaEncryption, 2048);

        let result = kms_keymgmt_has(key_data as *const c_void, OSSL_KEYMGMT_SELECT_PRIVATE_KEY);
        assert_eq!(result, 1, "KMS keys should have private key (for signing)");

        let _ = unsafe { Box::from_raw(key_data) };
    }

    #[test]
    fn test_keymgmt_has_no_domain_params() {
        let key_data = create_test_key_data("test-key", NID_rsaEncryption, 2048);

        let result = kms_keymgmt_has(key_data as *const c_void, OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS);
        assert_eq!(result, 0, "RSA keys should not have domain parameters");

        let _ = unsafe { Box::from_raw(key_data) };
    }

    #[test]
    fn test_keymgmt_has_no_other_params() {
        let key_data = create_test_key_data("test-key", NID_rsaEncryption, 2048);

        let result = kms_keymgmt_has(key_data as *const c_void, OSSL_KEYMGMT_SELECT_OTHER_PARAMETERS);
        assert_eq!(result, 0);

        let _ = unsafe { Box::from_raw(key_data) };
    }

    #[test]
    fn test_keymgmt_has_zero_selection() {
        let key_data = create_test_key_data("test-key", NID_rsaEncryption, 2048);

        let result = kms_keymgmt_has(key_data as *const c_void, 0);
        assert_eq!(result, 1, "Zero selection should return 1 if key material exists");

        let _ = unsafe { Box::from_raw(key_data) };
    }

    #[test]
    fn test_keymgmt_get_params_null() {
        let result = kms_keymgmt_get_params(ptr::null(), ptr::null_mut());
        assert_eq!(result, OSSL_PROVIDER_FAILURE);
    }

    #[test]
    fn test_keymgmt_gettable_params_not_null() {
        let result = kms_keymgmt_gettable_params(ptr::null_mut());
        assert!(!result.is_null());
    }

    #[test]
    fn test_selection_constants() {
        // Verify selection constants are correct bits
        assert_eq!(OSSL_KEYMGMT_SELECT_PRIVATE_KEY, 0x01);
        assert_eq!(OSSL_KEYMGMT_SELECT_PUBLIC_KEY, 0x02);
        assert_eq!(OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS, 0x04);
        assert_eq!(OSSL_KEYMGMT_SELECT_OTHER_PARAMETERS, 0x80);
    }

    #[test]
    fn test_function_ids() {
        // Verify OpenSSL function IDs match expected values
        assert_eq!(OSSL_FUNC_KEYMGMT_LOAD, 8);
        assert_eq!(OSSL_FUNC_KEYMGMT_FREE, 10);
        assert_eq!(OSSL_FUNC_KEYMGMT_GET_PARAMS, 11);
        assert_eq!(OSSL_FUNC_KEYMGMT_GETTABLE_PARAMS, 12);
        assert_eq!(OSSL_FUNC_KEYMGMT_HAS, 21);
        assert_eq!(OSSL_FUNC_KEYMGMT_EXPORT, 42);
        assert_eq!(OSSL_FUNC_KEYMGMT_EXPORT_TYPES, 43);
    }
}
