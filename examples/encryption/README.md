# File Encryption/Decryption with AWS KMS

This directory contains scripts for encrypting and decrypting files using AWS KMS asymmetric keys directly via the AWS CLI.

## Prerequisites

1. **AWS KMS Key**: You need an RSA asymmetric KMS key configured for ENCRYPT/DECRYPT operations
   - Key spec: RSA_2048, RSA_3072, or RSA_4096
   - Key usage: ENCRYPT_DECRYPT

2. **AWS Credentials**: Ensure your AWS credentials are configured
   ```bash
   export AWS_ACCESS_KEY_ID=your-access-key
   export AWS_SECRET_ACCESS_KEY=your-secret-key
   export AWS_REGION=us-east-1
   ```

3. **AWS CLI**: Install the AWS CLI
   ```bash
   # macOS
   brew install awscli
   
   # Or download from AWS
   # https://aws.amazon.com/cli/
   ```

## Scripts

### encrypt-file.sh

Encrypts a file using an AWS KMS asymmetric key.

**Usage:**
```bash
./encrypt-file.sh <kms-key-id> <input-file> <output-file>
```

**Examples:**
```bash
# Using Key ID
./encrypt-file.sh 12345678-1234-1234-1234-123456789012 secret.txt secret.txt.enc

# Using Key Alias
./encrypt-file.sh alias/my-rsa-key document.pdf document.pdf.enc

# Using Key ARN
./encrypt-file.sh arn:aws:kms:us-east-1:123456789012:key/12345678-1234-1234-1234-123456789012 data.json data.json.enc
```

### decrypt-file.sh

Decrypts a file that was encrypted with an AWS KMS asymmetric key.

**Usage:**
```bash
./decrypt-file.sh <kms-key-id> <encrypted-file> <output-file>
```

**Examples:**
```bash
# Using Key ID
./decrypt-file.sh 12345678-1234-1234-1234-123456789012 secret.txt.enc secret.txt

# Using Key Alias
./decrypt-file.sh alias/my-rsa-key document.pdf.enc document.pdf

# Using Key ARN
./decrypt-file.sh arn:aws:kms:us-east-1:123456789012:key/12345678-1234-1234-1234-123456789012 data.json.enc data.json
```

### demo.sh

Demonstrates the complete encryption/decryption workflow by:
1. Creating a test file
2. Encrypting it with KMS
3. Decrypting it with KMS
4. Verifying the results match

**Usage:**
```bash
./demo.sh <kms-key-id>
```

**Example:**
```bash
./demo.sh alias/my-rsa-key
```

## Important Notes

### File Size Limitations

AWS KMS asymmetric encryption has a maximum plaintext size based on the key size:
- **RSA_2048**: Maximum 214 bytes (2048 bits / 8 - 42 bytes padding)
- **RSA_3072**: Maximum 342 bytes (3072 bits / 8 - 42 bytes padding)
- **RSA_4096**: Maximum 470 bytes (4096 bits / 8 - 42 bytes padding)

For larger files, you should use **envelope encryption**:
1. Generate a data encryption key (DEK) using KMS
2. Encrypt the file with the DEK using symmetric encryption (AES)
3. Encrypt the DEK with KMS
4. Store both the encrypted file and encrypted DEK

### Security Considerations

- The private key never leaves AWS KMS
- All encryption/decryption operations are logged in AWS CloudTrail
- You need appropriate KMS permissions (kms:Encrypt, kms:Decrypt)
- Both encryption and decryption operations are performed by KMS (not locally)
- The encryption algorithm used is RSAES_OAEP_SHA_256

### Performance

- **Encryption**: Requires API call to KMS
- **Decryption**: Requires API call to KMS
- Both operations have network latency (typically 100-500ms per operation)

## Troubleshooting

### "Unable to locate credentials"
- Configure AWS credentials: `aws configure`
- Or set environment variables (AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY)
- Check your AWS credentials have KMS permissions

### "KMS key not found" or "AccessDeniedException"
- Verify the KMS key ID is correct
- Check your AWS credentials and permissions
- Ensure the key is an asymmetric key with ENCRYPT_DECRYPT usage
- Verify you're using the correct AWS region

### "Message too long"
- The file exceeds the maximum size for direct KMS encryption
- Use envelope encryption for larger files

### AWS Credentials Issues
```bash
# Check your AWS configuration
aws sts get-caller-identity

# Set credentials explicitly
export AWS_ACCESS_KEY_ID=...
export AWS_SECRET_ACCESS_KEY=...
export AWS_REGION=us-east-1
```

## Creating a KMS Key for Testing

```bash
# Create an RSA key for encryption/decryption
aws kms create-key \
    --key-usage ENCRYPT_DECRYPT \
    --key-spec RSA_2048 \
    --description "Test key for OpenSSL KMS provider"

# Create an alias for easier reference
aws kms create-alias \
    --alias-name alias/openssl-test-key \
    --target-key-id <key-id-from-previous-command>
```

## See Also

- [AWS KMS Developer Guide](https://docs.aws.amazon.com/kms/latest/developerguide/)
- [OpenSSL pkeyutl command](https://www.openssl.org/docs/man3.0/man1/openssl-pkeyutl.html)
- Main project [README](../../../README.md)
