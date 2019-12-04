#!/bin/bash
set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
. "${SCRIPT_DIR}/../prepare.sh" "$1"

if [ $# -lt 3 ]; then
    echo "Usage: $0 <kms-key-id> <encrypted-file> <output-file>"
    echo ""
    echo "Decrypts a file using AWS KMS asymmetric key via OpenSSL provider"
    echo ""
    echo "Examples:"
    echo "  $0 12345678-1234-1234-1234-123456789012 encrypted.bin plaintext.txt"
    echo "  $0 alias/my-rsa-key document.pdf.enc document.pdf"
    exit 1
fi

KMS_KEY_ID="$1"
ENCRYPTED_FILE="$2"
OUTPUT_FILE="$3"

# Check if KMS_KEY_ID is provided
if [ -z "$KMS_KEY_ID" ]; then
    echo "Error: No KMS Key ID provided."
    exit 1
fi

# Check if encrypted file exists
if [ ! -f "$ENCRYPTED_FILE" ]; then
    echo "Error: Encrypted file '$ENCRYPTED_FILE' not found."
    exit 1
fi


echo "Decrypting file: $ENCRYPTED_FILE"
echo "Using KMS Key: $KMS_KEY_ID"
echo "Output file: $OUTPUT_FILE"
echo ""

# Read encrypted content
CIPHERTEXT=$(cat "$ENCRYPTED_FILE")

# Decrypt the file using OpenSSL with KMS provider
# The KMS key is referenced with the aws-kms: prefix
openssl pkeyutl -decrypt \
    -inkey "aws-kms:${KMS_KEY_ID}" \
    -in "$ENCRYPTED_FILE" \
    -out "$OUTPUT_FILE"


if [ $? -eq 0 ]; then
    echo "✓ File decrypted successfully!"
    echo "Decrypted file: $OUTPUT_FILE"
    echo "Encrypted size: $(wc -c < "$ENCRYPTED_FILE") bytes"
    echo "Decrypted size: $(wc -c < "$OUTPUT_FILE") bytes"
else
    echo "✗ Decryption failed!"
    exit 1
fi
