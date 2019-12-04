#!/bin/bash
set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
CERTS_DIR="${SCRIPT_DIR}/../../target/example/pki-mtls"

if [ $# -lt 1 ]; then
    echo "Usage: $0 <server-key-id> [port]"
    echo ""
    echo "Starts an mTLS server using certificates from the PKI demo"
    echo ""
    echo "Arguments:"
    echo "  server-key-id  The KMS key ID used to create the server certificate"
    echo "  port           Optional port number (default: 8443)"
    echo ""
    echo "Example:"
    echo "  $0 alias/demo-server"
    echo "  $0 alias/demo-server 8443"
    exit 1
fi

SERVER_KEY_ID="$1"
PORT="${2:-8443}"

# Check if certificates exist
if [ ! -f "${CERTS_DIR}/server-cert.pem" ] || [ ! -f "${CERTS_DIR}/ca-cert.pem" ]; then
    echo "Error: Certificates not found in ${CERTS_DIR}"
    echo "Please run demo.sh first to generate the PKI certificates."
    exit 1
fi

# Source the prepare script
. "${SCRIPT_DIR}/../prepare.sh"

echo "Starting mTLS server on port ${PORT}..."
echo "Server certificate: ${CERTS_DIR}/server-cert.pem"
echo "CA certificate: ${CERTS_DIR}/ca-cert.pem"
echo "Server key: aws-kms:${SERVER_KEY_ID}"
echo ""
echo "Press Ctrl+C to stop the server"
echo ""

openssl s_server -accept "${PORT}" \
    -cert "${CERTS_DIR}/server-cert.pem" \
    -key "aws-kms:${SERVER_KEY_ID}" \
    -CAfile "${CERTS_DIR}/ca-cert.pem" \
    -Verify 1 \
    -www
