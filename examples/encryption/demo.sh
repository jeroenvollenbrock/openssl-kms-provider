#!/bin/bash
set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

echo "=========================================="
echo "KMS File Encryption/Decryption Demo"
echo "=========================================="
echo ""

# Check if KMS_KEY_ID is provided as argument
if [ $# -lt 1 ]; then
    echo "Usage: $0 <kms-key-id>"
    echo ""
    echo "This script demonstrates encrypting and decrypting a file using AWS KMS"
    echo ""
    echo "Examples:"
    echo "  $0 12345678-1234-1234-1234-123456789012"
    echo "  $0 alias/my-rsa-key"
    exit 1
fi

KMS_KEY_ID="$1"

# Source the prepare script to set up environment
. "${SCRIPT_DIR}/../prepare.sh"

# Set up output directory
OUTPUT_DIR="${SCRIPT_DIR}/../../target/example/encryption"
mkdir -p "$OUTPUT_DIR"
cd "$OUTPUT_DIR"

# Create a test file
TEST_FILE="./test-plaintext.txt"
ENCRYPTED_FILE="./test-encrypted.bin"
DECRYPTED_FILE="./test-decrypted.txt"

echo "Step 1: Creating test file..."
echo "Hello from AWS KMS OpenSSL Provider 123!" > "$TEST_FILE"
echo "This is a test file for encryption/decryption." >> "$TEST_FILE"
echo "Timestamp: $(date)" >> "$TEST_FILE"
echo "✓ Created: $TEST_FILE"
echo ""

echo "Step 2: Encrypting the file..."
"${SCRIPT_DIR}/encrypt-file.sh" "$KMS_KEY_ID" "$TEST_FILE" "$ENCRYPTED_FILE"
echo ""

echo "Step 3: Decrypting the file..."
"${SCRIPT_DIR}/decrypt-file.sh" "$KMS_KEY_ID" "$ENCRYPTED_FILE" "$DECRYPTED_FILE"
echo ""

echo "Step 4: Verifying the decryption..."
if diff -q "$TEST_FILE" "$DECRYPTED_FILE" > /dev/null; then
    echo "✓ SUCCESS! Files match perfectly."
    echo ""
    echo "Original content:"
    cat "$TEST_FILE"
    echo ""
    echo "Decrypted content:"
    cat "$DECRYPTED_FILE"
else
    echo "✗ ERROR: Files do not match!"
    exit 1
fi

echo ""
echo "=========================================="
echo "Demo completed successfully!"
echo "=========================================="
echo ""
echo "Files created in ${OUTPUT_DIR}:"
echo "  - test-plaintext.txt"
echo "  - test-encrypted.bin"
echo "  - test-decrypted.txt"
echo ""
echo "To clean up: rm -rf ${OUTPUT_DIR}"
