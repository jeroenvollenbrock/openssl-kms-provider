#!/bin/bash
set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
. "${SCRIPT_DIR}/../prepare.sh" "$1"

if [ $# -lt 3 ]; then
    echo "Usage: $0 <kms-key-id> <input-file> <output-file>"
    echo ""
    echo "Encrypts a file using AWS KMS asymmetric key via OpenSSL provider"
    echo ""
    echo "Examples:"
    echo "  $0 12345678-1234-1234-1234-123456789012 plaintext.txt encrypted.bin"
    echo "  $0 alias/my-rsa-key document.pdf document.pdf.enc"
    exit 1
fi

KMS_KEY_ID="$1"
INPUT_FILE="$2"
OUTPUT_FILE="$3"

# Check if KMS_KEY_ID is provided
if [ -z "$KMS_KEY_ID" ]; then
    echo "Error: No KMS Key ID provided."
    exit 1
fi

# Check if input file exists
if [ ! -f "$INPUT_FILE" ]; then
    echo "Error: Input file '$INPUT_FILE' not found."
    exit 1
fi


echo "Encrypting file: $INPUT_FILE"
echo "Using KMS Key: $KMS_KEY_ID"
echo "Output file: $OUTPUT_FILE"
echo ""

# Read file content and encode as base64
FILE_CONTENT=$(cat "$INPUT_FILE" | base64)

# Encrypt the file using OpenSSL with KMS provider
# The KMS key is referenced with the aws-kms: prefix
openssl pkeyutl -encrypt \
    -pubin \
    -inkey "aws-kms:${KMS_KEY_ID}" \
    -in "$INPUT_FILE" \
    -out "$OUTPUT_FILE"

if [ $? -eq 0 ]; then
    echo "✓ File encrypted successfully!"
    echo "Encrypted file: $OUTPUT_FILE"
    echo "Original size: $(wc -c < "$INPUT_FILE") bytes"
    echo "Encrypted size: $(wc -c < "$OUTPUT_FILE") bytes"
else
    echo "✗ Encryption failed!"
    exit 1
fi
