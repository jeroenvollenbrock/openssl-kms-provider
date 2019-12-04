#!/bin/bash
set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

echo "=========================================="
echo "KMS File Signing & Verification Demo"
echo "=========================================="
echo ""

if [ $# -lt 1 ]; then
    echo "Usage: $0 <kms-key-id>"
    echo ""
    echo "This script demonstrates signing and verifying files using AWS KMS"
    echo ""
    echo "Examples:"
    echo "  $0 12345678-1234-1234-1234-123456789012"
    echo "  $0 alias/my-signing-key"
    exit 1
fi

KMS_KEY_ID="$1"

# Source the prepare script to set up environment
. "${SCRIPT_DIR}/../prepare.sh"

# Set up output directory
OUTPUT_DIR="${SCRIPT_DIR}/../../target/example/signing"
mkdir -p "$OUTPUT_DIR"
cd "$OUTPUT_DIR"

# Create test files
DOCUMENT="./document.txt"
SIGNATURE="./signature.bin"
PUBLIC_KEY="./public-key.pem"

echo "Step 1: Creating a document to sign..."
cat > "$DOCUMENT" << EOF
IMPORTANT DOCUMENT
==================
This document was signed using AWS KMS.
The private key never left the HSM.

Timestamp: $(date -u +"%Y-%m-%dT%H:%M:%SZ")
Signed by: KMS Key ${KMS_KEY_ID}
EOF
echo "✓ Created: $DOCUMENT"
cat "$DOCUMENT"
echo ""

echo "Step 2: Signing the document with KMS..."
openssl dgst -sha256 -sign "aws-kms:${KMS_KEY_ID}" -out "$SIGNATURE" "$DOCUMENT"
echo "✓ Signature created: $SIGNATURE ($(wc -c < "$SIGNATURE" | tr -d ' ') bytes)"
echo ""

echo "Step 3: Extracting public key from KMS..."
openssl pkey -in "aws-kms:${KMS_KEY_ID}" -pubout -out "$PUBLIC_KEY"
echo "✓ Public key saved: $PUBLIC_KEY"
echo ""

echo "Step 4: Verifying the signature..."
if openssl dgst -sha256 -verify "$PUBLIC_KEY" -signature "$SIGNATURE" "$DOCUMENT"; then
    echo "✓ Signature verification PASSED"
else
    echo "✗ Signature verification FAILED"
    exit 1
fi
echo ""

echo "Step 5: Demonstrating tampering detection..."
TAMPERED="./tampered.txt"
cp "$DOCUMENT" "$TAMPERED"
echo "TAMPERED CONTENT" >> "$TAMPERED"

echo "Verifying signature against tampered document..."
if openssl dgst -sha256 -verify "$PUBLIC_KEY" -signature "$SIGNATURE" "$TAMPERED"; then
    echo "✗ ERROR: Tampered document was incorrectly verified!"
    exit 1
else
    echo "✓ Tampering detected - signature verification correctly failed"
fi
echo ""

echo "=========================================="
echo "Demo completed successfully!"
echo "=========================================="
echo ""
echo "Files created in ${OUTPUT_DIR}:"
echo "  - document.txt (original document)"
echo "  - signature.bin (digital signature)"
echo "  - public-key.pem (public key for verification)"
echo "  - tampered.txt (tampered document for testing)"
echo ""
echo "To clean up: rm -rf ${OUTPUT_DIR}"
