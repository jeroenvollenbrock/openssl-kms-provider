//! KMS Provider-specific constants
//!
//! This module contains constants specific to the AWS KMS provider implementation.
//! Generic OpenSSL constants are in the openssl module.

// ============================================================================
// Provider Information
// ============================================================================

pub const PROVIDER_NAME: &[u8] = b"AWS KMS Provider\0";
pub const PROVIDER_VERSION: &[u8] = b"1.0.0\0";

// ============================================================================
// Provider Properties
// ============================================================================

pub const PROVIDER_PROPERTY: &[u8] = b"provider=aws-kms\0";
pub const PROVIDER_PROPERTY_TEXT: &[u8] = b"provider=aws-kms,output=text\0";
pub const PROVIDER_PROPERTY_PEM: &[u8] = b"provider=aws-kms,input=pem\0";
pub const PROVIDER_PROPERTY_DER: &[u8] = b"provider=aws-kms,input=der\0";

// ============================================================================
// Store Scheme
// ============================================================================

/// Store scheme name for algorithm registration
pub const STORE_SCHEME: &[u8] = b"aws-kms\0";

/// URI prefix for KMS key references ("aws-kms:")
pub const STORE_URI_PREFIX: &str = "aws-kms:";
