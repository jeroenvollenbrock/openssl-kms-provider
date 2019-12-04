#!/bin/bash
set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
CERTS_DIR="${SCRIPT_DIR}/../../target/example/pki-mtls"

if [ $# -lt 1 ]; then
    echo "Usage: $0 <client-key-id> [host:port]"
    echo ""
    echo "Connects to an mTLS server using certificates from the PKI demo"
    echo ""
    echo "Arguments:"
    echo "  client-key-id  The KMS key ID used to create the client certificate"
    echo "  host:port      Optional server address (default: localhost:8443)"
    echo ""
    echo "Example:"
    echo "  $0 alias/demo-client"
    echo "  $0 alias/demo-client localhost:8443"
    exit 1
fi

CLIENT_KEY_ID="$1"
SERVER="${2:-localhost:8443}"

# Check if certificates exist
if [ ! -f "${CERTS_DIR}/client-cert.pem" ] || [ ! -f "${CERTS_DIR}/ca-cert.pem" ]; then
    echo "Error: Certificates not found in ${CERTS_DIR}"
    echo "Please run demo.sh first to generate the PKI certificates."
    exit 1
fi

# Source the prepare script
. "${SCRIPT_DIR}/../prepare.sh"

echo "Connecting to mTLS server at ${SERVER}..."
echo "Client certificate: ${CERTS_DIR}/client-cert.pem"
echo "CA certificate: ${CERTS_DIR}/ca-cert.pem"
echo "Client key: aws-kms:${CLIENT_KEY_ID}"
echo ""

openssl s_client -connect "${SERVER}" \
    -cert "${CERTS_DIR}/client-cert.pem" \
    -key "aws-kms:${CLIENT_KEY_ID}" \
    -CAfile "${CERTS_DIR}/ca-cert.pem" \
    -sigalgs "ECDSA+SHA512:ECDSA+SHA384:ECDSA+SHA256:RSA-PSS+SHA512:RSA-PSS+SHA384:RSA-PSS+SHA256:RSA+SHA512:RSA+SHA384:RSA+SHA256" \
    -verify_return_error
