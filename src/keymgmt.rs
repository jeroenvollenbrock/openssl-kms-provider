//! Key management operations for KMS provider
//!
//! This module implements the OSSL_OP_KEYMGMT operations for managing KMS keys.
//!
use crate::keymgmt_ec;
use crate::keymgmt_rsa;
use crate::types::*;
use std::ptr;

// ============================================================================
// Combined Keymgmt Algorithm Tables
// ============================================================================

pub static KEYMGMT_ALGORITHMS: [OSSL_ALGORITHM; 3] = [
    keymgmt_rsa::KEYMGMT_RSA_ALGORITHM,
    keymgmt_ec::KEYMGMT_EC_ALGORITHM,
    OSSL_ALGORITHM {
        algorithm_names: ptr::null(),
        property_definition: ptr::null(),
        implementation: ptr::null(),
        algorithm_description: ptr::null(),
    },
];
