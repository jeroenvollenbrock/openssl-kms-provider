# AWS KMS OpenSSL Provider - Prebuilt Bundle

This bundle contains the prebuilt AWS KMS OpenSSL 3.x provider library and configuration files.

## Contents

- `libkms_provider.so` (Linux) / `libkms_provider.dylib` (macOS) - The provider library
- `openssl-kms.cnf` - Configuration snippet to include in existing OpenSSL config
- `openssl-kms-standalone.cnf` - Standalone OpenSSL configuration for quick testing

## Quick Start

1. **Set up AWS credentials** - Ensure you have AWS credentials configured (via environment variables, `~/.aws/credentials`, or IAM role)

2. **Create or identify a KMS key** - Note the key ID or ARN of an asymmetric KMS key

3. **Configure and test**:
   ```bash
   export KMS_KEY_ID=<your-key-id-or-arn>
   export OPENSSL_CONF=$(pwd)/openssl-kms-standalone.cnf
   export OPENSSL_MODULES=$(pwd)

   # Test: display the public key
   openssl pkey -in "aws-kms:${KMS_KEY_ID}" -pubout -text
   ```

## Installation Options

### Option 1: System-wide Installation (Linux)

```bash
# Copy library to OpenSSL modules directory
sudo cp libkms_provider.so /usr/lib64/ossl-modules/

# Copy config to OpenSSL config directory
sudo cp openssl-kms.cnf /etc/pki/tls/openssl.d/
```

### Option 2: Application-specific

Set environment variables to point to the bundle location:

```bash
export OPENSSL_MODULES=/path/to/bundle
export OPENSSL_CONF=/path/to/bundle/openssl-kms-standalone.cnf
```

## AWS Lambda Layer

This bundle can be used directly as an **AWS Lambda Layer**:

1. Upload the zip file as a Lambda Layer
2. The library will be available at `/opt/libkms_provider.so`
3. Configure your Lambda function:
   ```bash
   OPENSSL_MODULES=/opt
   OPENSSL_CONF=/opt/openssl-kms-standalone.cnf
   ```
4. Ensure your Lambda execution role has permissions to use the KMS key:
   ```json
   {
     "Effect": "Allow",
     "Action": [
       "kms:Sign",
       "kms:Verify", 
       "kms:Decrypt",
       "kms:GetPublicKey"
     ],
     "Resource": "arn:aws:kms:*:*:key/*"
   }
   ```

## Usage Examples

### Sign a file

```bash
openssl dgst -sha256 -sign "aws-kms:${KMS_KEY_ID}" -out signature.bin data.txt
```

### Create a self-signed certificate

```bash
openssl req -new -x509 -days 365 -subj '/CN=My KMS Key/' -sha256 \
    -key "aws-kms:${KMS_KEY_ID}" -out cert.pem
```

### Create a Certificate Signing Request (CSR)

```bash
openssl req -new -subj '/CN=My KMS Key/' -sha256 \
    -key "aws-kms:${KMS_KEY_ID}" -out request.csr
```

### Decrypt data (RSA keys only)

```bash
openssl pkeyutl -decrypt -inkey "aws-kms:${KMS_KEY_ID}" \
    -in encrypted.bin -out decrypted.bin \
    -pkeyopt rsa_padding_mode:oaep -pkeyopt rsa_oaep_md:SHA256
```

## Supported Key Types

| Key Type | Sign | Verify | Decrypt | Encrypt |
|----------|------|--------|---------|---------|
| RSA 2048/3072/4096 | ✅ | ✅ | ✅ | ✅ |
| ECC P-256/P-384/P-521 | ✅ | ✅ | ❌ | ❌ |

## Debugging

Enable debug logging:

```bash
export OPENSSL_PROVIDER_KMS_LOG=kms_provider=debug
```

For trace-level logging:

```bash
export OPENSSL_PROVIDER_KMS_LOG=trace
```

## More Information

For full documentation, see the [project repository](https://github.com/jeroenvollenbrock/openssl-kms-provider).
