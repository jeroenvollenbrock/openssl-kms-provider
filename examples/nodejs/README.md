# Node.js Examples with AWS KMS Provider

This directory contains Node.js examples demonstrating how to use the AWS KMS OpenSSL provider with Node.js applications.

## Prerequisites

1. **Node.js 18+**: Required for native OpenSSL 3.x provider support
2. **KMS Provider**: Built and available in your path
3. **AWS Credentials**: Configured via environment variables
4. **Client Certificate**: Generated using your KMS key (see `../pki-mtls` example)

## Environment Setup

```bash
# Point to the provider
export OPENSSL_MODULES=/path/to/provider
export OPENSSL_CONF=/path/to/openssl-kms-standalone.cnf

# Set your KMS key ID
export KMS_KEY_ID="your-key-id-or-arn"

# Path to your client certificate
export CERT_PATH="./client-cert.pem"
```

## Examples

### 1. HTTPS Client with mTLS (`mtls-client.mjs`)

Demonstrates making HTTPS requests using a client certificate backed by KMS.

```bash
node mtls-client.mjs
```

This example:
- Loads a client certificate from a file
- Uses the KMS key as the private key (never leaves KMS)
- Makes an HTTPS request to a server requiring client authentication

### 2. HTTPS Server with KMS (`https-server.mjs`)

Demonstrates running an HTTPS server with a KMS-backed server certificate.

```bash
node https-server.mjs
```

This example:
- Starts an HTTPS server on port 8443
- Uses a KMS key for TLS
- Optionally requires client certificate authentication

### 3. Document Signing (`sign-verify.mjs`)

Demonstrates signing and verifying data using the Node.js crypto module with KMS.

```bash
node sign-verify.mjs
```

## How It Works

Node.js 18+ uses OpenSSL 3.x, which supports the provider architecture. When you specify a key URI like `aws-kms:your-key-id`, OpenSSL:

1. Recognizes the `aws-kms:` scheme
2. Loads the KMS provider
3. Routes cryptographic operations to AWS KMS

The private key never leaves KMS - all signing/decryption happens via the KMS API.

## Troubleshooting

### "Provider not found" error

Ensure `OPENSSL_MODULES` points to the directory containing `libkms_provider.so` (or `.dylib` on macOS).

### "Key not found" error

Check that:
- `KMS_KEY_ID` is set correctly
- Your AWS credentials have permission to use the key
- The key is in the correct region

### Enable debug logging

```bash
export OPENSSL_PROVIDER_KMS_LOG=debug
node your-script.mjs
```
