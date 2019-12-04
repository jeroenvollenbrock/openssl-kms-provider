#!/usr/bin/env node
/**
 * Sign and Verify Example
 * 
 * Demonstrates signing data using the Node.js crypto module
 * with a KMS-backed private key.
 */

import crypto from 'crypto';

const KMS_KEY_ID = process.env.KMS_KEY_ID || process.argv[2];

console.log('╔══════════════════════════════════════════╗');
console.log('║   Sign & Verify with AWS KMS Provider    ║');
console.log('╚══════════════════════════════════════════╝\n');

if (!KMS_KEY_ID) {
    console.error('❌ Error: KMS_KEY_ID environment variable is required');
    console.error('   Export it with: export KMS_KEY_ID=your-key-id');
    process.exit(1);
}

console.log(`Using KMS Key: ${KMS_KEY_ID}\n`);

// Data to sign
const data = Buffer.from('This message was signed using AWS KMS. The private key never left the HSM.');

console.log('Step 1: Creating signature...');
console.log(`  Data: "${data.toString()}"`);

// Create signature using KMS key
const sign = crypto.createSign('SHA256');
sign.update(data);

let signature;
try {
    // The key URI tells OpenSSL to use the KMS provider
    signature = sign.sign(`aws-kms:${KMS_KEY_ID}`);
    console.log(`  ✓ Signature created (${signature.length} bytes)`);
    console.log(`  ✓ Signature (base64): ${signature.toString('base64').substring(0, 50)}...`);
} catch (err) {
    console.error(`  ❌ Signing failed: ${err.message}`);
    process.exit(1);
}

console.log('\nStep 2: Extracting public key from KMS...');
const pubkey = crypto.createPublicKey(`aws-kms:${KMS_KEY_ID}`);
const publicKeyPem = pubkey.export({ type: 'spki', format: 'pem' });

console.log('  ✓ Public key extracted:');
console.log(publicKeyPem.substring(0, 100) + '...');

console.log('\nStep 3: Verifying signature...');

// Verify the signature using the public key
const verify = crypto.createVerify('RSA-SHA256');
verify.update(data);

const isValid = verify.verify(publicKeyPem, signature);

if (isValid) {
    console.log('  ✓ Signature is VALID');
} else {
    console.log('  ❌ Signature is INVALID');
    process.exit(1);
}

console.log('\nStep 4: Testing tampering detection...');

const tamperedData = Buffer.from('This message was MODIFIED.');
const verifyTampered = crypto.createVerify('SHA256');
verifyTampered.update(tamperedData);

const isTamperedValid = verifyTampered.verify(publicKeyPem, signature);

if (!isTamperedValid) {
    console.log('  ✓ Tampered data correctly rejected');
} else {
    console.log('  ❌ ERROR: Tampered data was incorrectly accepted!');
    process.exit(1);
}

console.log('\n✅ All tests passed!');
console.log('\nKey points:');
console.log('  • The private key never left AWS KMS');
console.log('  • Signing was performed via the KMS Sign API');
console.log('  • Verification was done locally with the public key');
console.log('  • Every sign operation is logged in CloudTrail');
