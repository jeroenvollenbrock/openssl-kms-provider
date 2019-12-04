# Examples

This directory contains practical examples demonstrating the AWS KMS OpenSSL Provider in various scenarios.

## Prerequisites

Before running any example:

1. **Build the provider**:
   ```bash
   cargo build --release
   ```

2. **Set up AWS credentials**:
   ```bash
   export AWS_ACCESS_KEY_ID=your-access-key
   export AWS_SECRET_ACCESS_KEY=your-secret-key
   export AWS_REGION=us-east-1
   ```

## Examples

### 🔐 [Signing](./signing/)

Sign and verify files using KMS keys. Demonstrates:
- Digital signatures with SHA-256/384/512
- Signature verification with public key
- Tampering detection

```bash
./examples/signing/demo.sh <your-kms-key-id>
```

### 🔒 [Encryption](./encryption/)

Encrypt and decrypt files using RSA KMS keys. Demonstrates:
- Hybrid encryption (RSA + AES)
- OAEP padding
- Secure key exchange patterns

```bash
./examples/encryption/demo.sh <your-rsa-kms-key-id>
```

### 🏛️ [PKI & mTLS](./pki-mtls/)

Set up a complete PKI infrastructure with KMS-protected keys. Demonstrates:
- Creating a Root CA with KMS key
- Issuing server and client certificates
- Mutual TLS (mTLS) authentication

```bash
./examples/pki-mtls/demo.sh <ca-key-id> <server-key-id> <client-key-id>
```

### 📦 [Node.js](./nodejs/)

Use the KMS provider with Node.js applications. Includes:
- mTLS client (`mtls-client.mjs`)
- HTTPS server with KMS certificate (`https-server.mjs`)
- Sign and verify operations (`sign-verify.mjs`)

```bash
export KMS_KEY_ID=your-key-id
node examples/nodejs/mtls-client.mjs
```

## Creating KMS Keys

You'll need asymmetric KMS keys. Create them via AWS Console or CLI:

```bash
# Create an RSA signing key
aws kms create-key \
    --key-spec RSA_2048 \
    --key-usage SIGN_VERIFY \
    --description "Demo signing key"

# Create an RSA encryption key
aws kms create-key \
    --key-spec RSA_2048 \
    --key-usage ENCRYPT_DECRYPT \
    --description "Demo encryption key"

# Create an EC signing key
aws kms create-key \
    --key-spec ECC_NIST_P256 \
    --key-usage SIGN_VERIFY \
    --description "Demo EC signing key"
```

## Troubleshooting

### Provider not loading

Check that `OPENSSL_MODULES` points to the directory containing the provider:
```bash
export OPENSSL_MODULES=/path/to/target/release
```

### AWS authentication errors

Verify your credentials:
```bash
aws sts get-caller-identity
```

### Enable debug logging

```bash
export OPENSSL_PROVIDER_KMS_LOG=debug
```
