//! Mock KMS client for testing without AWS connectivity
//!
//! This module provides a mock implementation of KMS operations for testing.
//! It simulates signing, decryption, and key retrieval operations locally.

use lazy_static::lazy_static;
use std::collections::HashMap;
use std::sync::Mutex;

// Re-export common types needed for mock operations
pub use aws_sdk_kms::primitives::Blob;

/// A mock key with pre-computed values for testing
#[derive(Clone, Debug)]
pub struct MockKey {
    /// Key ID
    pub key_id: String,
    /// Key type: "RSA" or "EC"
    pub key_type: String,
    /// Key size in bits
    pub key_bits: u32,
    /// DER-encoded public key (SubjectPublicKeyInfo format)
    pub public_key_der: Vec<u8>,
    /// For testing: map of message hash -> signature (for deterministic tests)
    pub signatures: HashMap<Vec<u8>, Vec<u8>>,
}

lazy_static! {
    /// Mock key store for testing
    pub static ref MOCK_KEYS: Mutex<HashMap<String, MockKey>> = Mutex::new(HashMap::new());
    /// Flag to enable mock mode
    static ref MOCK_ENABLED: Mutex<bool> = Mutex::new(false);
}

/// Enable mock mode for testing
pub fn enable_mock() {
    *MOCK_ENABLED.lock().unwrap() = true;
}

/// Disable mock mode
pub fn disable_mock() {
    *MOCK_ENABLED.lock().unwrap() = false;
}

/// Check if mock mode is enabled
pub fn is_mock_enabled() -> bool {
    *MOCK_ENABLED.lock().unwrap()
}

/// Register a mock key for testing
pub fn register_mock_key(key: MockKey) {
    MOCK_KEYS.lock().unwrap().insert(key.key_id.clone(), key);
}

/// Clear all mock keys
pub fn clear_mock_keys() {
    MOCK_KEYS.lock().unwrap().clear();
}

/// Get a mock key by ID
pub fn get_mock_key(key_id: &str) -> Option<MockKey> {
    MOCK_KEYS.lock().unwrap().get(key_id).cloned()
}

/// Generate a deterministic "signature" for testing
/// This creates a hash-based signature that's verifiable without real KMS
pub fn mock_sign(key_id: &str, message: &[u8], algorithm: &str) -> Result<Vec<u8>, String> {
    let keys = MOCK_KEYS.lock().unwrap();
    let key = keys.get(key_id).ok_or_else(|| format!("Mock key not found: {}", key_id))?;

    // Check if we have a pre-registered signature for this message
    if let Some(sig) = key.signatures.get(message) {
        return Ok(sig.clone());
    }

    // Generate a deterministic "signature" based on key_id, message, and algorithm
    // This isn't cryptographically valid but allows consistent test results
    let mut sig_input = Vec::new();
    sig_input.extend_from_slice(key_id.as_bytes());
    sig_input.extend_from_slice(message);
    sig_input.extend_from_slice(algorithm.as_bytes());

    // Simple hash-based signature simulation
    let hash = simple_hash(&sig_input);

    // Pad to key size
    let sig_len = key.key_bits as usize / 8;
    let mut signature = vec![0u8; sig_len];
    for (i, &b) in hash.iter().enumerate() {
        signature[i % sig_len] ^= b;
    }

    Ok(signature)
}

/// Mock decryption - for testing, just XOR with a key-derived value
pub fn mock_decrypt(key_id: &str, ciphertext: &[u8], _algorithm: &str) -> Result<Vec<u8>, String> {
    let keys = MOCK_KEYS.lock().unwrap();
    let key = keys.get(key_id).ok_or_else(|| format!("Mock key not found: {}", key_id))?;

    // For mock: the "plaintext" is stored at the beginning, XOR'd with key hash
    // In real tests, you'd register expected input/output pairs
    let key_hash = simple_hash(key_id.as_bytes());
    let max_plaintext_len = key.key_bits as usize / 8 - 42; // OAEP overhead

    // Mock: assume ciphertext contains XOR'd plaintext at start
    let mut plaintext = Vec::new();
    for (i, &b) in ciphertext.iter().take(max_plaintext_len).enumerate() {
        plaintext.push(b ^ key_hash[i % key_hash.len()]);
    }

    // Trim trailing zeros (mock padding removal)
    while plaintext.last() == Some(&0) {
        plaintext.pop();
    }

    Ok(plaintext)
}

/// Simple hash for mock purposes (NOT cryptographic!)
fn simple_hash(data: &[u8]) -> Vec<u8> {
    let mut hash = vec![0u8; 32];
    for (i, &b) in data.iter().enumerate() {
        hash[i % 32] = hash[i % 32].wrapping_add(b).wrapping_mul(31);
    }
    hash
}

/// Create a mock RSA-4096 key with a test public key
/// Returns a MockKey with a valid-looking (but non-functional) public key structure
pub fn create_mock_rsa_key(key_id: &str, bits: u32) -> MockKey {
    // This is a placeholder - in real tests you'd use actual test keys
    // The public key DER here is just zeroes of appropriate length for structure
    let pubkey_len = bits as usize / 8 + 32; // Approximate DER overhead

    MockKey {
        key_id: key_id.to_string(),
        key_type: "RSA".to_string(),
        key_bits: bits,
        public_key_der: vec![0u8; pubkey_len],
        signatures: HashMap::new(),
    }
}

/// Create a mock EC key
pub fn create_mock_ec_key(key_id: &str, curve_bits: u32) -> MockKey {
    let point_len = (curve_bits as usize).div_ceil(8) * 2 + 1; // Uncompressed point

    MockKey {
        key_id: key_id.to_string(),
        key_type: "EC".to_string(),
        key_bits: curve_bits,
        public_key_der: vec![0u8; point_len + 32], // Approximate DER overhead
        signatures: HashMap::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mock_key_registration() {
        let key = create_mock_rsa_key("test-key-1", 2048);
        register_mock_key(key.clone());

        let retrieved = get_mock_key("test-key-1");
        assert!(retrieved.is_some());
        assert_eq!(retrieved.unwrap().key_bits, 2048);

        clear_mock_keys();
        assert!(get_mock_key("test-key-1").is_none());
    }

    #[test]
    fn test_mock_sign() {
        let key = create_mock_rsa_key("test-sign-key", 2048);
        register_mock_key(key);
        enable_mock();

        let sig1 = mock_sign("test-sign-key", b"hello", "RSASSA_PKCS1_V1_5_SHA_256").unwrap();
        let sig2 = mock_sign("test-sign-key", b"hello", "RSASSA_PKCS1_V1_5_SHA_256").unwrap();

        // Signatures should be deterministic for the same input
        assert_eq!(sig1, sig2);
        assert_eq!(sig1.len(), 256); // 2048 bits = 256 bytes

        disable_mock();
        clear_mock_keys();
    }

    #[test]
    fn test_mock_enable_disable() {
        assert!(!is_mock_enabled());
        enable_mock();
        assert!(is_mock_enabled());
        disable_mock();
        assert!(!is_mock_enabled());
    }
}
