# File Signing with AWS KMS

This example demonstrates signing and verifying files using AWS KMS asymmetric keys.

## Prerequisites

1. **AWS KMS Key**: An RSA or EC asymmetric KMS key configured for SIGN_VERIFY operations
2. **AWS Credentials**: Configured via environment variables or AWS CLI
3. **OpenSSL 3.x**: With the KMS provider installed

## Quick Start

```bash
# Set up the provider
source ../prepare.sh

# Sign a file
./demo.sh <your-kms-key-id>
```

## What This Demo Does

1. Creates a sample file to sign
2. Signs the file using your KMS key (private key never leaves KMS)
3. Extracts the public key from KMS
4. Verifies the signature locally using the public key
5. Demonstrates tampering detection

## Manual Usage

### Sign a file

```bash
export KMS_KEY_ID="your-key-id"

# Sign with SHA-256
openssl dgst -sha256 -sign "aws-kms:${KMS_KEY_ID}" -out signature.bin document.txt

# Sign with SHA-512
openssl dgst -sha512 -sign "aws-kms:${KMS_KEY_ID}" -out signature.bin document.txt
```

### Verify a signature

```bash
# First, extract the public key
openssl pkey -in "aws-kms:${KMS_KEY_ID}" -pubout -out public-key.pem

# Verify the signature
openssl dgst -sha256 -verify public-key.pem -signature signature.bin document.txt
```

## Supported Key Types

| Key Type | Algorithms |
|----------|------------|
| RSA 2048/3072/4096 | PKCS#1 v1.5, PSS with SHA-256/384/512 |
| ECC P-256 | ECDSA with SHA-256 |
| ECC P-384 | ECDSA with SHA-384 |
| ECC P-521 | ECDSA with SHA-512 |
