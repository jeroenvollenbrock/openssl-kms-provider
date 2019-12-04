//! KMS integration logic for the OpenSSL 3 provider.
//!
//! This module provides the AWS KMS client, runtime, and helper functions
//! for cryptographic operations.

#![allow(non_snake_case, non_upper_case_globals, non_camel_case_types)]

use aws_sdk_kms::Client as KmsClient;
use lazy_static::lazy_static;
use libc::c_int;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

pub mod mock;

// ============================================================================
// KMS Key Data Structure
// ============================================================================

/// Key data structure for KMS-managed keys
#[repr(C)]
#[derive(Clone)]
pub struct KMSKeyData {
    /// The KMS key ID or ARN
    pub key_id: String,
    /// Key type NID (NID_rsaEncryption or NID_X9_62_id_ecPublicKey)
    pub key_type: c_int,
    /// Key size in bits
    pub key_bits: c_int,
    /// DER-encoded public key data
    pub public_key_der: Vec<u8>,
}

lazy_static! {
    /// Shared Tokio runtime to avoid nested runtime issues
    pub static ref SHARED_RT: tokio::runtime::Runtime = {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .expect("Failed to create shared Tokio runtime")
    };
}

/// Global KMS client (initialized on first use via OnceLock for thread safety)
static KMS_CLIENT: OnceLock<Arc<KmsClient>> = OnceLock::new();

lazy_static! {
    /// Map of pkey pointers to KMS key identifiers
    pub static ref KEYS: Mutex<HashMap<usize, String>> = Mutex::new(HashMap::new());
}

/// Generic result type for KMS operations
pub type KmsResult<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// Initialize KMS client synchronously (blocking on the shared runtime)
fn init_kms_client() -> Arc<KmsClient> {
    SHARED_RT.block_on(async {
        let config = aws_config::defaults(aws_config::BehaviorVersion::latest()).load().await;
        Arc::new(KmsClient::new(&config))
    })
}

/// Get the global KMS client, initializing it if necessary
pub fn get_kms_client() -> Arc<KmsClient> {
    KMS_CLIENT.get_or_init(init_kms_client).clone()
}

/// Execute an AWS KMS operation with consistent error handling using shared runtime
pub fn execute_kms_operation<F, Fut, T>(operation: F) -> Result<T, String>
where
    F: FnOnce(Arc<KmsClient>) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = KmsResult<T>> + Send + 'static,
    T: Send + 'static,
{
    // Get the global KMS client (Arc clone)
    let client = get_kms_client();

    // Use a channel to communicate result back from the runtime
    let (tx, rx) = std::sync::mpsc::channel();

    // Spawn the operation on the shared runtime
    let _handle = SHARED_RT.spawn(async move {
        let result = operation(client).await;
        let _ = tx.send(result);
    });

    // Wait for result
    rx.recv().map_err(|e| format!("Channel receive error: {}", e))?.map_err(|e| {
        // Extract meaningful error information from AWS SDK errors
        let error_str = format!("{:?}", e);

        // Try to extract the message from ServiceError
        if let Some(start) = error_str.find("message: Some(\"") {
            if let Some(end) = error_str[start + 15..].find("\")") {
                let message = &error_str[start + 15..start + 15 + end];
                return message.to_string();
            }
        }

        // Fallback to the full debug representation if we can't parse it
        error_str
    })
}

// ============================================================================
// Algorithm Conversion Functions
// ============================================================================

/// Convert algorithm string to AWS KMS SigningAlgorithmSpec
pub fn get_signing_algorithm(alg_str: &str) -> Result<aws_sdk_kms::types::SigningAlgorithmSpec, String> {
    match alg_str {
        "RSASSA_PKCS1_V1_5_SHA_256" => Ok(aws_sdk_kms::types::SigningAlgorithmSpec::RsassaPkcs1V15Sha256),
        "RSASSA_PKCS1_V1_5_SHA_384" => Ok(aws_sdk_kms::types::SigningAlgorithmSpec::RsassaPkcs1V15Sha384),
        "RSASSA_PKCS1_V1_5_SHA_512" => Ok(aws_sdk_kms::types::SigningAlgorithmSpec::RsassaPkcs1V15Sha512),
        "RSASSA_PSS_SHA_256" => Ok(aws_sdk_kms::types::SigningAlgorithmSpec::RsassaPssSha256),
        "RSASSA_PSS_SHA_384" => Ok(aws_sdk_kms::types::SigningAlgorithmSpec::RsassaPssSha384),
        "RSASSA_PSS_SHA_512" => Ok(aws_sdk_kms::types::SigningAlgorithmSpec::RsassaPssSha512),
        "ECDSA_SHA_256" => Ok(aws_sdk_kms::types::SigningAlgorithmSpec::EcdsaSha256),
        "ECDSA_SHA_384" => Ok(aws_sdk_kms::types::SigningAlgorithmSpec::EcdsaSha384),
        "ECDSA_SHA_512" => Ok(aws_sdk_kms::types::SigningAlgorithmSpec::EcdsaSha512),
        _ => Err(format!("unsupported signing algorithm: {}", alg_str)),
    }
}

/// Convert algorithm string to AWS KMS EncryptionAlgorithmSpec
pub fn get_encryption_algorithm(alg_str: &str) -> Result<aws_sdk_kms::types::EncryptionAlgorithmSpec, String> {
    match alg_str {
        "RSAES_OAEP_SHA_1" => Ok(aws_sdk_kms::types::EncryptionAlgorithmSpec::RsaesOaepSha1),
        "RSAES_OAEP_SHA_256" => Ok(aws_sdk_kms::types::EncryptionAlgorithmSpec::RsaesOaepSha256),
        _ => Err(format!("unsupported encryption algorithm: {}", alg_str)),
    }
}

// Re-export OpenSSL constants from openssl module for convenience
pub use crate::openssl::constants::{
    NID_X9_62_id_ecPublicKey, NID_rsaEncryption, NID_sha1, NID_sha256, NID_sha384, NID_sha512, RSA_PKCS1_OAEP_PADDING, RSA_PKCS1_PADDING,
    RSA_PKCS1_PSS_PADDING,
};

// ============================================================================
// Algorithm Building Functions (for provider use)
// ============================================================================

/// Convert padding mode integer to algorithm string component
pub fn padding_to_algorithm_part(padding: c_int, is_signing: bool) -> Result<&'static str, String> {
    match (padding, is_signing) {
        (RSA_PKCS1_PADDING, true) => Ok("PKCS1_V1_5"),
        (RSA_PKCS1_PSS_PADDING, true) => Ok("PSS"),
        (RSA_PKCS1_OAEP_PADDING, false) => Ok("OAEP"),
        _ => Err(format!("unsupported padding mode: {}", padding)),
    }
}

/// Convert NID digest to algorithm string component
pub fn nid_to_digest_string(nid: c_int) -> Result<&'static str, String> {
    match nid {
        NID_sha1 => Ok("SHA_1"),
        NID_sha256 => Ok("SHA_256"),
        NID_sha384 => Ok("SHA_384"),
        NID_sha512 => Ok("SHA_512"),
        _ => Err(format!("unsupported digest NID: {}", nid)),
    }
}

/// Build signing algorithm string from key type, padding, and digest
pub fn build_signing_algorithm(key_type: c_int, padding: c_int, digest_nid: c_int) -> Result<String, String> {
    match key_type {
        NID_rsaEncryption => {
            let padding_part = padding_to_algorithm_part(padding, true)?;
            let digest_part = nid_to_digest_string(digest_nid)?;
            Ok(format!("RSASSA_{}_{}", padding_part, digest_part))
        }
        NID_X9_62_id_ecPublicKey => {
            let digest_part = nid_to_digest_string(digest_nid)?;
            Ok(format!("ECDSA_{}", digest_part))
        }
        _ => Err(format!("unsupported key type: {}", key_type)),
    }
}

/// Build encryption algorithm string from padding and digest
pub fn build_encryption_algorithm(padding: c_int, digest_nid: c_int) -> Result<String, String> {
    if padding != RSA_PKCS1_OAEP_PADDING {
        return Err(format!("unsupported encryption padding: {}", padding));
    }
    let digest_part = nid_to_digest_string(digest_nid)?;
    Ok(format!("RSAES_OAEP_{}", digest_part))
}

/// Parse digest name from string (e.g., "SHA256" -> NID_sha256)
pub fn digest_name_to_nid(name: &str) -> Result<c_int, String> {
    match name.to_uppercase().as_str() {
        "SHA1" | "SHA-1" => Ok(NID_sha1),
        "SHA256" | "SHA-256" | "SHA2-256" => Ok(NID_sha256),
        "SHA384" | "SHA-384" | "SHA2-384" => Ok(NID_sha384),
        "SHA512" | "SHA-512" | "SHA2-512" => Ok(NID_sha512),
        _ => Err(format!("unknown digest name: {}", name)),
    }
}

pub fn get_default_digest_from_key(key: &KMSKeyData) -> Option<&'static [u8]> {
    match key.key_type {
        NID_rsaEncryption => match key.key_bits {
            2048 | 3072 => Some(b"SHA256\0"),
            4096 => Some(b"SHA512\0"),
            _ => None,
        },
        NID_X9_62_id_ecPublicKey => match key.key_bits {
            256 => Some(b"SHA256\0"),
            384 => Some(b"SHA384\0"),
            521 => Some(b"SHA512\0"),
            _ => None,
        },
        _ => None,
    }
}
pub fn get_mandatory_digest_from_key(key: &KMSKeyData) -> Option<&'static [u8]> {
    match key.key_type {
        NID_X9_62_id_ecPublicKey => match key.key_bits {
            256 => Some(b"SHA-256\0"),
            384 => Some(b"SHA-384\0"),
            521 => Some(b"SHA-512\0"),
            _ => None,
        },
        _ => None,
    }
}

/// Parse padding mode from string (e.g., "pkcs1" -> RSA_PKCS1_PADDING)
pub fn padding_name_to_mode(name: &str) -> Result<c_int, String> {
    match name.to_lowercase().as_str() {
        "pkcs1" | "pkcs1v15" => Ok(RSA_PKCS1_PADDING),
        "oaep" => Ok(RSA_PKCS1_OAEP_PADDING),
        "pss" => Ok(RSA_PKCS1_PSS_PADDING),
        _ => Err(format!("unknown padding name: {}", name)),
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_get_signing_algorithm() {
        assert!(get_signing_algorithm("RSASSA_PKCS1_V1_5_SHA_256").is_ok());
        assert!(get_signing_algorithm("ECDSA_SHA_256").is_ok());
        assert!(get_signing_algorithm("INVALID").is_err());
    }

    #[test]
    fn test_get_encryption_algorithm() {
        assert!(get_encryption_algorithm("RSAES_OAEP_SHA_1").is_ok());
        assert!(get_encryption_algorithm("RSAES_OAEP_SHA_256").is_ok());
        assert!(get_encryption_algorithm("INVALID").is_err());
    }

    #[test]
    fn test_build_signing_algorithm_rsa() {
        let alg = build_signing_algorithm(NID_rsaEncryption, RSA_PKCS1_PADDING, NID_sha256).unwrap();
        assert_eq!(alg, "RSASSA_PKCS1_V1_5_SHA_256");

        let alg = build_signing_algorithm(NID_rsaEncryption, RSA_PKCS1_PSS_PADDING, NID_sha384).unwrap();
        assert_eq!(alg, "RSASSA_PSS_SHA_384");
    }

    #[test]
    fn test_build_signing_algorithm_ec() {
        let alg = build_signing_algorithm(NID_X9_62_id_ecPublicKey, 0, NID_sha256).unwrap();
        assert_eq!(alg, "ECDSA_SHA_256");

        let alg = build_signing_algorithm(NID_X9_62_id_ecPublicKey, 0, NID_sha512).unwrap();
        assert_eq!(alg, "ECDSA_SHA_512");
    }

    #[test]
    fn test_build_encryption_algorithm() {
        let alg = build_encryption_algorithm(RSA_PKCS1_OAEP_PADDING, NID_sha1).unwrap();
        assert_eq!(alg, "RSAES_OAEP_SHA_1");

        let alg = build_encryption_algorithm(RSA_PKCS1_OAEP_PADDING, NID_sha256).unwrap();
        assert_eq!(alg, "RSAES_OAEP_SHA_256");

        // Non-OAEP padding should fail
        assert!(build_encryption_algorithm(RSA_PKCS1_PADDING, NID_sha256).is_err());
    }

    #[test]
    fn test_digest_name_to_nid() {
        assert_eq!(digest_name_to_nid("SHA256").unwrap(), NID_sha256);
        assert_eq!(digest_name_to_nid("SHA-384").unwrap(), NID_sha384);
        assert_eq!(digest_name_to_nid("sha512").unwrap(), NID_sha512);
        assert!(digest_name_to_nid("MD5").is_err());
    }

    #[test]
    fn test_padding_name_to_mode() {
        assert_eq!(padding_name_to_mode("pkcs1").unwrap(), RSA_PKCS1_PADDING);
        assert_eq!(padding_name_to_mode("OAEP").unwrap(), RSA_PKCS1_OAEP_PADDING);
        assert_eq!(padding_name_to_mode("pss").unwrap(), RSA_PKCS1_PSS_PADDING);
        assert!(padding_name_to_mode("invalid").is_err());
    }
}
