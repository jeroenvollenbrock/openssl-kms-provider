# PKI & Mutual TLS with AWS KMS

This example demonstrates setting up a complete PKI infrastructure and mTLS authentication using AWS KMS to protect all private keys.

## Overview

This demo creates:
1. A **Root CA** with its private key in KMS
2. A **Server certificate** signed by the CA (key also in KMS)
3. A **Client certificate** signed by the CA (key also in KMS)
4. An HTTPS server with mTLS enabled
5. A client that authenticates using its KMS-backed certificate

## Prerequisites

1. **Three AWS KMS Keys**: 
   - One for the Root CA (RSA or EC, SIGN_VERIFY)
   - One for the server (RSA or EC, SIGN_VERIFY)
   - One for the client (RSA or EC, SIGN_VERIFY)

2. **AWS Credentials**: Configured via environment variables or AWS CLI

3. **OpenSSL 3.x**: With the KMS provider installed

## Quick Start

```bash
# Set up the provider
source ../prepare.sh

# Run the complete demo
./demo.sh <ca-key-id> <server-key-id> <client-key-id>
```

## What This Demo Does

1. **Creates a Root CA** - Self-signed certificate with KMS-protected private key
2. **Issues a Server Certificate** - Signed by the CA, with KMS-protected key
3. **Issues a Client Certificate** - Signed by the CA, with KMS-protected key  
4. **Starts an HTTPS Server** - Requires client certificate authentication
5. **Connects with mTLS Client** - Authenticates using KMS-backed client certificate

## Manual Steps

### 1. Create the Root CA

```bash
export CA_KEY_ID="your-ca-key-id"

# Generate CA certificate (valid for 10 years)
openssl req -new -x509 -days 3650 \
    -subj "/CN=KMS Demo Root CA/O=Demo Organization" \
    -key "aws-kms:${CA_KEY_ID}" \
    -out ca-cert.pem
```

### 2. Create a Server Certificate

```bash
export SERVER_KEY_ID="your-server-key-id"

# Generate CSR
openssl req -new \
    -subj "/CN=localhost/O=Demo Organization" \
    -key "aws-kms:${SERVER_KEY_ID}" \
    -out server.csr

# Sign with CA (creates server certificate)
openssl x509 -req -days 365 \
    -in server.csr \
    -CA ca-cert.pem \
    -CAkey "aws-kms:${CA_KEY_ID}" \
    -CAcreateserial \
    -extfile <(echo "subjectAltName=DNS:localhost,IP:127.0.0.1") \
    -out server-cert.pem
```

### 3. Create a Client Certificate

```bash
export CLIENT_KEY_ID="your-client-key-id"

# Generate CSR
openssl req -new \
    -subj "/CN=Demo Client/O=Demo Organization" \
    -key "aws-kms:${CLIENT_KEY_ID}" \
    -out client.csr

# Sign with CA
openssl x509 -req -days 365 \
    -in client.csr \
    -CA ca-cert.pem \
    -CAkey "aws-kms:${CA_KEY_ID}" \
    -CAcreateserial \
    -out client-cert.pem
```

### 4. Test with curl

```bash
# Test mTLS connection (requires a server running with the certs)
curl --cacert ca-cert.pem \
     --cert client-cert.pem \
     --key "aws-kms:${CLIENT_KEY_ID}" \
     https://localhost:8443/
```

## Security Benefits

- **CA private key in KMS**: Root of trust is protected by HSM
- **Server key in KMS**: Server compromise doesn't expose the key
- **Client key in KMS**: Client credentials are protected
- **Full audit trail**: Every signing operation logged in CloudTrail
- **Easy revocation**: Disable IAM access to immediately revoke any key
