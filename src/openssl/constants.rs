//! OpenSSL constant definitions
//!
//! This module contains all OpenSSL-specific constants including NIDs, padding modes,
//! function IDs, and operation types.

use libc::{c_int, c_uint};

// ============================================================================
// Provider Result Codes
// ============================================================================

pub const OSSL_PROVIDER_SUCCESS: c_int = 1;
pub const OSSL_PROVIDER_FAILURE: c_int = 0;

// ============================================================================
// OSSL_OP_* Operation Type IDs
// ============================================================================

pub const OSSL_OP_KEYMGMT: c_int = 10;
pub const OSSL_OP_SIGNATURE: c_int = 12;
pub const OSSL_OP_ASYM_CIPHER: c_int = 13;
pub const OSSL_OP_ENCODER: c_int = 20;
pub const OSSL_OP_DECODER: c_int = 21;
pub const OSSL_OP_STORE: c_int = 22;

// ============================================================================
// OSSL_FUNC_PROVIDER_* Provider Function IDs
// ============================================================================

pub const OSSL_FUNC_PROVIDER_TEARDOWN: c_uint = 1024;
pub const OSSL_FUNC_PROVIDER_GETTABLE_PARAMS: c_uint = 1025;
pub const OSSL_FUNC_PROVIDER_GET_PARAMS: c_uint = 1026;
pub const OSSL_FUNC_PROVIDER_QUERY_OPERATION: c_uint = 1027;

// ============================================================================
// OSSL_FUNC_KEYMGMT_* Key Management Function IDs
// ============================================================================

pub const OSSL_FUNC_KEYMGMT_LOAD: c_uint = 8;
pub const OSSL_FUNC_KEYMGMT_FREE: c_uint = 10;
pub const OSSL_FUNC_KEYMGMT_GET_PARAMS: c_uint = 11;
pub const OSSL_FUNC_KEYMGMT_GETTABLE_PARAMS: c_uint = 12;
pub const OSSL_FUNC_KEYMGMT_HAS: c_uint = 21;
pub const OSSL_FUNC_KEYMGMT_EXPORT: c_uint = 42;
pub const OSSL_FUNC_KEYMGMT_EXPORT_TYPES: c_uint = 43;

// ============================================================================
// OSSL_FUNC_SIGNATURE_* Signature Function IDs
// ============================================================================

pub const OSSL_FUNC_SIGNATURE_NEWCTX: c_uint = 1;
pub const OSSL_FUNC_SIGNATURE_SIGN_INIT: c_uint = 2;
pub const OSSL_FUNC_SIGNATURE_SIGN: c_uint = 3;
pub const OSSL_FUNC_SIGNATURE_DIGEST_SIGN_INIT: c_uint = 8;
pub const OSSL_FUNC_SIGNATURE_DIGEST_SIGN_UPDATE: c_uint = 9;
pub const OSSL_FUNC_SIGNATURE_DIGEST_SIGN_FINAL: c_uint = 10;
pub const OSSL_FUNC_SIGNATURE_FREECTX: c_uint = 16;
pub const OSSL_FUNC_SIGNATURE_DUPCTX: c_uint = 17;
pub const OSSL_FUNC_SIGNATURE_GET_CTX_PARAMS: c_uint = 18;
pub const OSSL_FUNC_SIGNATURE_GETTABLE_CTX_PARAMS: c_uint = 19;
pub const OSSL_FUNC_SIGNATURE_SET_CTX_PARAMS: c_uint = 20;
pub const OSSL_FUNC_SIGNATURE_SETTABLE_CTX_PARAMS: c_uint = 21;

// ============================================================================
// OSSL_FUNC_ASYM_CIPHER_* Asymmetric Cipher Function IDs
// ============================================================================

pub const OSSL_FUNC_ASYM_CIPHER_NEWCTX: c_uint = 1;
pub const OSSL_FUNC_ASYM_CIPHER_ENCRYPT_INIT: c_uint = 2;
pub const OSSL_FUNC_ASYM_CIPHER_ENCRYPT: c_uint = 3;
pub const OSSL_FUNC_ASYM_CIPHER_DECRYPT_INIT: c_uint = 4;
pub const OSSL_FUNC_ASYM_CIPHER_DECRYPT: c_uint = 5;
pub const OSSL_FUNC_ASYM_CIPHER_FREECTX: c_uint = 6;
pub const OSSL_FUNC_ASYM_CIPHER_SET_CTX_PARAMS: c_uint = 10;
pub const OSSL_FUNC_ASYM_CIPHER_SETTABLE_CTX_PARAMS: c_uint = 11;

// ============================================================================
// OSSL_FUNC_STORE_* Store Function IDs
// ============================================================================

pub const OSSL_FUNC_STORE_OPEN: c_uint = 1;
pub const OSSL_FUNC_STORE_SET_CTX_PARAMS: c_uint = 4;
pub const OSSL_FUNC_STORE_LOAD: c_uint = 5;
pub const OSSL_FUNC_STORE_EOF: c_uint = 6;
pub const OSSL_FUNC_STORE_CLOSE: c_uint = 7;

// ============================================================================
// OSSL_FUNC_ENCODER_* Encoder Function IDs
// ============================================================================

pub const OSSL_FUNC_ENCODER_NEWCTX: c_uint = 1;
pub const OSSL_FUNC_ENCODER_FREECTX: c_uint = 2;
pub const OSSL_FUNC_ENCODER_ENCODE: c_uint = 11;

// ============================================================================
// OSSL_FUNC_DECODER_* Decoder Function IDs
// ============================================================================

pub const OSSL_FUNC_DECODER_NEWCTX: c_uint = 1;
pub const OSSL_FUNC_DECODER_FREECTX: c_uint = 2;
pub const OSSL_FUNC_DECODER_DECODE: c_uint = 11;

// ============================================================================
// OSSL_KEYMGMT_SELECT_* Key Selection Constants
// ============================================================================

pub const OSSL_KEYMGMT_SELECT_PRIVATE_KEY: c_int = 0x01;
pub const OSSL_KEYMGMT_SELECT_PUBLIC_KEY: c_int = 0x02;
pub const OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS: c_int = 0x04;
pub const OSSL_KEYMGMT_SELECT_OTHER_PARAMETERS: c_int = 0x80;

// ============================================================================
// RSA Padding Modes
// ============================================================================

pub const RSA_PKCS1_PADDING: c_int = 1;
pub const RSA_NO_PADDING: c_int = 3;
pub const RSA_PKCS1_OAEP_PADDING: c_int = 4;
pub const RSA_PKCS1_PSS_PADDING: c_int = 6;

// ============================================================================
// OpenSSL NIDs (Numeric IDentifiers)
// ============================================================================

pub const NID_rsaEncryption: c_int = 6;
pub const NID_X9_62_id_ecPublicKey: c_int = 408;

// Digest NIDs
pub const NID_sha1: c_int = 64;
pub const NID_sha256: c_int = 672;
pub const NID_sha384: c_int = 673;
pub const NID_sha512: c_int = 674;

// EC Curve NIDs
pub const NID_X9_62_prime256v1: c_int = 415; // P-256
pub const NID_secp384r1: c_int = 715; // P-384
pub const NID_secp521r1: c_int = 716; // P-521

// ============================================================================
// EC Point Conversion Form
// ============================================================================

pub const POINT_CONVERSION_UNCOMPRESSED: c_int = 4;

// ============================================================================
// Store Object Type
// ============================================================================

pub const OSSL_OBJECT_PKEY: c_int = 2;

// ============================================================================
// OSSL_PARAM Type Constants
// ============================================================================

pub const OSSL_PARAM_END: c_uint = 0;
pub const OSSL_PARAM_INTEGER: c_uint = 1;
pub const OSSL_PARAM_UNSIGNED_INTEGER: c_uint = 2;
pub const OSSL_PARAM_REAL: c_uint = 3;
pub const OSSL_PARAM_UTF8_STRING: c_uint = 4;
pub const OSSL_PARAM_OCTET_STRING: c_uint = 5;
pub const OSSL_PARAM_UTF8_PTR: c_uint = 6;
pub const OSSL_PARAM_OCTET_PTR: c_uint = 7;

// ============================================================================
// OSSL_PKEY Key Type Names
// ============================================================================

pub const OSSL_PKEY_RSA: &[u8] = b"RSA\0";
pub const OSSL_PKEY_EC: &[u8] = b"EC\0";

// ============================================================================
// Algorithm Names
// ============================================================================

pub const ALGORITHM_DER: &[u8] = b"DER\0";

// ============================================================================
// Provider Parameter Names
// ============================================================================

pub const OSSL_PROV_PARAM_NAME: &[u8] = b"name\0";
pub const OSSL_PROV_PARAM_VERSION: &[u8] = b"version\0";

// ============================================================================
// RSA Parameter Names
// ============================================================================

pub const OSSL_PKEY_PARAM_RSA_N: &[u8] = b"n\0";
pub const OSSL_PKEY_PARAM_RSA_E: &[u8] = b"e\0";

// ============================================================================
// EC Parameter Names
// ============================================================================

pub const OSSL_PKEY_PARAM_GROUP_NAME: &[u8] = b"group\0";
pub const OSSL_PKEY_PARAM_PUB_KEY: &[u8] = b"pub\0";

// ============================================================================
// Common Key Parameter Names
// ============================================================================

pub const OSSL_PKEY_PARAM_MAX_SIZE: &[u8] = b"max-size\0";
pub const OSSL_PKEY_PARAM_BITS: &[u8] = b"bits\0";
pub const OSSL_PKEY_PARAM_SECURITY_BITS: &[u8] = b"security-bits\0";
pub const OSSL_PKEY_PARAM_DEFAULT_DIGEST: &[u8] = b"default-digest\0";
pub const OSSL_PKEY_PARAM_MANDATORY_DIGEST: &[u8] = b"mandatory-digest\0";

// ============================================================================
// Signature Parameter Names
// ============================================================================

pub const OSSL_SIGNATURE_PARAM_ALGORITHM_ID: &[u8] = b"algorithm-id\0";
pub const OSSL_SIGNATURE_PARAM_DIGEST: &[u8] = b"digest\0";
pub const OSSL_SIGNATURE_PARAM_PAD_MODE: &[u8] = b"pad-mode\0";

// ============================================================================
// Asymmetric Cipher Parameter Names
// ============================================================================

pub const OSSL_ASYM_CIPHER_PARAM_PAD_MODE: &[u8] = b"pad-mode\0";
pub const OSSL_ASYM_CIPHER_PARAM_OAEP_DIGEST: &[u8] = b"oaep-digest\0";

// ============================================================================
// Object Parameter Names
// ============================================================================

pub const OSSL_OBJECT_PARAM_TYPE: &[u8] = b"type\0";
pub const OSSL_OBJECT_PARAM_DATA_TYPE: &[u8] = b"data-type\0";
pub const OSSL_OBJECT_PARAM_REFERENCE: &[u8] = b"reference\0";

// ============================================================================
// Store Parameter Names
// ============================================================================

pub const OSSL_STORE_PARAM_EXPECT: &[u8] = b"expect\0";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_provider_result_codes() {
        assert_eq!(OSSL_PROVIDER_SUCCESS, 1);
        assert_eq!(OSSL_PROVIDER_FAILURE, 0);
    }

    #[test]
    fn test_padding_modes() {
        assert_eq!(RSA_PKCS1_PADDING, 1);
        assert_eq!(RSA_PKCS1_PSS_PADDING, 6);
        assert_eq!(RSA_PKCS1_OAEP_PADDING, 4);
    }

    #[test]
    fn test_key_nids() {
        assert_eq!(NID_rsaEncryption, 6);
        assert_eq!(NID_X9_62_id_ecPublicKey, 408);
    }

    #[test]
    fn test_digest_nids() {
        assert_eq!(NID_sha256, 672);
        assert_eq!(NID_sha384, 673);
        assert_eq!(NID_sha512, 674);
    }
}
