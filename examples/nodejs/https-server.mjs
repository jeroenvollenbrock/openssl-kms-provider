#!/usr/bin/env node
/**
 * HTTPS Server Example with mTLS
 * 
 * Demonstrates running an HTTPS server with a KMS-backed server certificate
 * and optional client certificate authentication.
 */

import https from 'https';
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

// Configuration from environment
const KMS_KEY_ID = process.env.SERVER_KEY_ID || process.env.KMS_KEY_ID || process.argv[2];
const CERT_PATH = process.env.SERVER_CERT_PATH || path.join(__dirname, '../../target/example/pki-mtls/server-cert.pem');
const CA_PATH = process.env.CA_PATH || path.join(__dirname, '../../target/example/pki-mtls/ca-cert.pem');
const PORT = parseInt(process.env.PORT || '8443', 10);
const REQUIRE_CLIENT_CERT = process.env.REQUIRE_CLIENT_CERT !== 'false';

console.log('╔══════════════════════════════════════════╗');
console.log('║   HTTPS Server with AWS KMS Provider     ║');
console.log('╚══════════════════════════════════════════╝\n');

// Validate configuration
if (!KMS_KEY_ID) {
    console.error('❌ Error: SERVER_KEY_ID or KMS_KEY_ID environment variable is required');
    process.exit(1);
}

console.log('Configuration:');
console.log(`  Port:              ${PORT}`);
console.log(`  KMS Key ID:        ${KMS_KEY_ID}`);
console.log(`  Server Cert:       ${CERT_PATH}`);
console.log(`  CA Bundle:         ${CA_PATH}`);
console.log(`  Require mTLS:      ${REQUIRE_CLIENT_CERT}\n`);

// Check files exist
if (!fs.existsSync(CERT_PATH)) {
    console.error(`❌ Server certificate not found: ${CERT_PATH}`);
    console.error('   Run the pki-mtls demo first to generate certificates.');
    process.exit(1);
}

// Load certificates
const cert = fs.readFileSync(CERT_PATH);
let ca = undefined;
if (fs.existsSync(CA_PATH)) {
    ca = fs.readFileSync(CA_PATH);
}

// Server options
const options = {
    cert: cert,
    key: `aws-kms:${KMS_KEY_ID}`,  // KMS-backed private key
    ca: ca,
    requestCert: REQUIRE_CLIENT_CERT,
    rejectUnauthorized: REQUIRE_CLIENT_CERT,
};

// Create server
const server = https.createServer(options, (req, res) => {
    const clientCert = req.socket.getPeerCertificate();
    const authenticated = req.socket.authorized;
    
    console.log(`[${new Date().toISOString()}] ${req.method} ${req.url}`);
    
    if (REQUIRE_CLIENT_CERT) {
        if (authenticated) {
            console.log(`  ✓ Client authenticated: ${clientCert.subject?.CN || 'unknown'}`);
        } else {
            console.log(`  ✗ Client not authenticated: ${req.socket.authorizationError}`);
        }
    }
    
    // Build response
    const response = {
        message: 'Hello from KMS-backed HTTPS server!',
        timestamp: new Date().toISOString(),
        tls: {
            version: req.socket.getProtocol(),
            cipher: req.socket.getCipher()?.name,
        },
        client: REQUIRE_CLIENT_CERT ? {
            authenticated: authenticated,
            subject: clientCert.subject,
            issuer: clientCert.issuer,
        } : 'mTLS not required',
    };
    
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(response, null, 2));
});

server.on('error', (err) => {
    console.error('❌ Server error:', err.message);
    process.exit(1);
});

server.listen(PORT, () => {
    console.log('✓ Server started successfully!\n');
    console.log(`Listening on https://localhost:${PORT}/\n`);
    console.log('Test with:');
    if (REQUIRE_CLIENT_CERT) {
        console.log(`  node mtls-client.mjs`);
        console.log('  or:');
        console.log(`  curl --cacert ${CA_PATH} \\`);
        console.log(`       --cert ${path.join(__dirname, '../pki-mtls/certs/client-cert.pem')} \\`);
        console.log(`       --key "aws-kms:\${CLIENT_KEY_ID}" \\`);
        console.log(`       https://localhost:${PORT}/`);
    } else {
        console.log(`  curl -k https://localhost:${PORT}/`);
    }
    console.log('\nPress Ctrl+C to stop the server.');
});
