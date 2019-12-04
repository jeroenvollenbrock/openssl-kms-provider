#!/bin/bash
set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
CERTS_DIR="${SCRIPT_DIR}/../../target/example/pki-mtls"

echo "=========================================="
echo "PKI & Mutual TLS Demo with AWS KMS"
echo "=========================================="
echo ""

if [ $# -lt 3 ]; then
    echo "Usage: $0 <ca-key-id> <server-key-id> <client-key-id>"
    echo ""
    echo "This script demonstrates setting up a complete PKI with KMS-protected keys"
    echo ""
    echo "You need three KMS asymmetric keys configured for SIGN_VERIFY:"
    echo "  - CA key: Used to sign the root certificate and issue other certs"
    echo "  - Server key: Used for the HTTPS server"
    echo "  - Client key: Used for mTLS client authentication"
    echo ""
    echo "Example:"
    echo "  $0 alias/demo-ca alias/demo-server alias/demo-client"
    exit 1
fi

CA_KEY_ID="$1"
SERVER_KEY_ID="$2"
CLIENT_KEY_ID="$3"

# Source the prepare script
. "${SCRIPT_DIR}/../prepare.sh"

# Create certs directory
mkdir -p "$CERTS_DIR"
cd "$CERTS_DIR"

echo "Using KMS Keys:"
echo "  CA:     ${CA_KEY_ID}"
echo "  Server: ${SERVER_KEY_ID}"
echo "  Client: ${CLIENT_KEY_ID}"
echo ""

# Step 1: Create Root CA
echo "Step 1: Creating Root CA certificate..."

# Create CA extensions file
cat > ca-ext.cnf << EOF
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
EOF

openssl req -new -x509 -days 3650 \
    -subj "/CN=KMS Demo Root CA/O=Demo Organization/C=US" \
    -key "aws-kms:${CA_KEY_ID}" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -out ca-cert.pem

echo "✓ Created: ca-cert.pem"
openssl x509 -in ca-cert.pem -noout -subject -issuer
echo ""

# Step 2: Create Server Certificate
echo "Step 2: Creating Server certificate..."

# Create CSR
openssl req -new \
    -subj "/CN=localhost/O=Demo Organization/C=US" \
    -key "aws-kms:${SERVER_KEY_ID}" \
    -out server.csr

# Create extensions file for SAN
cat > server-ext.cnf << EOF
basicConstraints = critical, CA:FALSE
subjectAltName = DNS:localhost, IP:127.0.0.1
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
EOF

# Sign with CA
openssl x509 -req -days 365 \
    -in server.csr \
    -CA ca-cert.pem \
    -CAkey "aws-kms:${CA_KEY_ID}" \
    -CAcreateserial \
    -extfile server-ext.cnf \
    -out server-cert.pem

echo "✓ Created: server-cert.pem"
openssl x509 -in server-cert.pem -noout -subject
echo ""

# Step 3: Create Client Certificate
echo "Step 3: Creating Client certificate..."

# Create CSR
openssl req -new \
    -subj "/CN=Demo Client/O=Demo Organization/C=US" \
    -key "aws-kms:${CLIENT_KEY_ID}" \
    -out client.csr

# Create extensions file
cat > client-ext.cnf << EOF
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = clientAuth
EOF

# Sign with CA
openssl x509 -req -days 365 \
    -in client.csr \
    -CA ca-cert.pem \
    -CAkey "aws-kms:${CA_KEY_ID}" \
    -CAcreateserial \
    -extfile client-ext.cnf \
    -out client-cert.pem 

echo "✓ Created: client-cert.pem"
openssl x509 -in client-cert.pem -noout -subject
echo ""

# Step 4: Verify the certificate chain
echo "Step 4: Verifying certificate chain..."
echo "Server certificate:"
openssl verify -CAfile ca-cert.pem server-cert.pem
echo "Client certificate:"
openssl verify -CAfile ca-cert.pem client-cert.pem
echo ""

# Clean up temp files
rm -f server.csr client.csr server-ext.cnf client-ext.cnf ca-ext.cnf ca-cert.srl

echo "=========================================="
echo "PKI Setup Complete!"
echo "=========================================="
echo ""
echo "Generated certificates in ${CERTS_DIR}:"
echo "  - ca-cert.pem     (Root CA certificate)"
echo "  - server-cert.pem (Server certificate)"
echo "  - client-cert.pem (Client certificate)"
echo ""
echo "All private keys remain securely in AWS KMS."
echo ""
echo "To start the mTLS server:"
echo "  ./server.sh ${SERVER_KEY_ID}"
echo ""
echo "To connect as a client (in another terminal):"
echo "  ./client.sh ${CLIENT_KEY_ID}"
echo ""
echo "Or see the nodejs/ example for a Node.js mTLS client."
