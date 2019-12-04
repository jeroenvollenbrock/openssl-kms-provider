#!/usr/bin/env node
/**
 * mTLS Client Example
 * 
 * Demonstrates making HTTPS requests with client certificate authentication
 * where the private key is stored in AWS KMS.
 */

import https from 'https';
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

// Configuration from environment
const KMS_KEY_ID = process.env.KMS_KEY_ID || process.argv[2];
const CERT_PATH = process.env.CERT_PATH || path.join(__dirname, '../../target/example/pki-mtls/client-cert.pem');
const CA_PATH = process.env.CA_PATH || path.join(__dirname, '../../target/example/pki-mtls/ca-cert.pem');
const TARGET_URL = process.env.TARGET_URL || 'https://localhost:8443/';

console.log('╔══════════════════════════════════════════╗');
console.log('║   mTLS Client with AWS KMS Provider      ║');
console.log('╚══════════════════════════════════════════╝\n');

// Validate configuration
if (!KMS_KEY_ID) {
    console.error('❌ Error: KMS_KEY_ID environment variable is required');
    console.error('   Export it with: export KMS_KEY_ID=your-key-id');
    process.exit(1);
}

console.log('Configuration:');
console.log(`  KMS Key ID:   ${KMS_KEY_ID}`);
console.log(`  Certificate:  ${CERT_PATH}`);
console.log(`  CA Bundle:    ${CA_PATH}`);
console.log(`  Target URL:   ${TARGET_URL}\n`);

// Check files exist
if (!fs.existsSync(CERT_PATH)) {
    console.error(`❌ Certificate not found: ${CERT_PATH}`);
    console.error('   Run the pki-mtls demo first to generate certificates.');
    process.exit(1);
}

// Load certificates
const cert = fs.readFileSync(CERT_PATH);
let ca = undefined;
if (fs.existsSync(CA_PATH)) {
    ca = fs.readFileSync(CA_PATH);
    console.log('✓ Loaded CA certificate for server verification');
}

console.log('✓ Loaded client certificate');
console.log('✓ Using KMS key for private key operations\n');

// Parse URL
const url = new URL(TARGET_URL);

// Create HTTPS agent with mTLS configuration
const agent = new https.Agent({
    cert: cert,
    key: `aws-kms:${KMS_KEY_ID}`,  // KMS-backed private key
    ca: ca,
    rejectUnauthorized: ca !== undefined,  // Only verify if we have a CA
});

console.log(`Making request to ${TARGET_URL}...\n`);

const req = https.request({
    hostname: url.hostname,
    port: url.port || 443,
    path: url.pathname,
    method: 'GET',
    agent: agent,
    headers: {
        'User-Agent': 'KMS-mTLS-Client/1.0',
    },
}, (res) => {
    console.log('✓ Connection established');
    console.log(`  Status: ${res.statusCode} ${res.statusMessage}`);
    console.log(`  Server: ${res.headers.server || 'unknown'}\n`);

    let body = '';
    res.on('data', chunk => body += chunk);
    res.on('end', () => {
        console.log('Response body:');
        console.log('─'.repeat(40));
        
        // Try to pretty-print JSON
        try {
            const json = JSON.parse(body);
            console.log(JSON.stringify(json, null, 2));
        } catch {
            console.log(body);
        }
        
        console.log('─'.repeat(40));
        console.log('\n✅ mTLS request completed successfully!');
    });
});

req.on('error', (err) => {
    console.error('❌ Request failed:', err.message);
    
    if (err.code === 'ECONNREFUSED') {
        console.error('\nIs the server running? Try:');
        console.error('  node https-server.mjs');
    } else if (err.message.includes('certificate')) {
        console.error('\nCertificate issue. Check:');
        console.error('  - CA certificate matches the server');
        console.error('  - Client certificate is valid');
    }
    
    process.exit(1);
});

req.end();
