/**
 * Simple Usage Example for EdDSA Implementation
 * 
 * This file demonstrates how to import and use the EdDSA module
 * for basic signing and verification operations.
 */

const { generateKeyPair, sign, verify, bufferToHex } = require('./eddsa.js');

console.log('========================================');
console.log('EdDSA Usage Example');
console.log('========================================\n');

// Example 1: Basic Signing and Verification
console.log('Example 1: Basic Message Signing\n');

// Generate a new key pair
const keyPair = generateKeyPair();
console.log('Generated new key pair');
console.log('Public key:', bufferToHex(keyPair.publicKey));
console.log();

// Sign a message
const message = 'Hello from EdDSA!';
const signature = sign(message, keyPair);
console.log('Signed message:', message);
console.log('Signature:', bufferToHex(signature));
console.log();

// Verify the signature
const isValid = verify(message, signature, keyPair.publicKey, keyPair.publicKeyDer);
console.log('Signature verification:', isValid ? '✓ VALID' : '✗ INVALID');
console.log('\n');

// Example 2: Simulating Message Transfer
console.log('========================================');
console.log('Example 2: Secure Message Transfer\n');

// Alice creates her key pair
const aliceKeys = generateKeyPair();
console.log('Alice generated her key pair');

// Alice signs a message
const aliceMessage = 'Transfer $100 to Bob';
const aliceSignature = sign(aliceMessage, aliceKeys);
console.log('Alice signed:', aliceMessage);
console.log();

// Alice sends to Bob:
// - The message
// - The signature
// - Her public key (distributed separately or verified through PKI)

// Bob receives and verifies
console.log('Bob receives the message and signature');
const bobVerifies = verify(aliceMessage, aliceSignature, aliceKeys.publicKey, aliceKeys.publicKeyDer);
console.log('Bob\'s verification result:', bobVerifies ? '✓ VALID (Bob trusts the message)' : '✗ INVALID');
console.log('\n');

// Example 3: Detecting Tampering
console.log('========================================');
console.log('Example 3: Tampering Detection\n');

// Eve intercepts and modifies the message
const modifiedMessage = 'Transfer $1000 to Eve';  // Modified!
console.log('Eve modified the message to:', modifiedMessage);

// Bob tries to verify with the modified message
const eveAttempt = verify(modifiedMessage, aliceSignature, aliceKeys.publicKey, aliceKeys.publicKeyDer);
console.log('Verification with modified message:', eveAttempt ? '✓ VALID' : '✗ INVALID (Tampering detected!)');
console.log('\n');

// Example 4: Multiple Signers
console.log('========================================');
console.log('Example 4: Multiple Signers\n');

const bobKeys = generateKeyPair();
const charlieKeys = generateKeyPair();

const doc = 'Terms and Conditions v1.0';

// Each person signs the document
const bobSig = sign(doc, bobKeys);
const charlieSig = sign(doc, charlieKeys);

console.log('Document:', doc);
console.log();
console.log('Bob signs the document');
console.log('  Bob\'s signature:', bufferToHex(bobSig).substring(0, 40) + '...');
console.log('  Bob\'s verification:', verify(doc, bobSig, bobKeys.publicKey, bobKeys.publicKeyDer) ? '✓' : '✗');
console.log();

console.log('Charlie signs the document');
console.log('  Charlie\'s signature:', bufferToHex(charlieSig).substring(0, 40) + '...');
console.log('  Charlie\'s verification:', verify(doc, charlieSig, charlieKeys.publicKey, charlieKeys.publicKeyDer) ? '✓' : '✗');
console.log();

console.log('Note: Different signers produce different signatures for the same document');
console.log('Each signature can be independently verified with the respective public key');
console.log('\n');

// Example 5: JSON Data Signing
console.log('========================================');
console.log('Example 5: Signing JSON Data\n');

const jsonData = {
    user: 'alice@example.com',
    action: 'login',
    timestamp: new Date().toISOString(),
    ip: '192.168.1.100'
};

// Convert JSON to string for signing
const jsonString = JSON.stringify(jsonData, null, 2);
console.log('JSON Data:');
console.log(jsonString);
console.log();

// Sign the JSON
const jsonSignature = sign(jsonString, aliceKeys);
console.log('Signature:', bufferToHex(jsonSignature).substring(0, 40) + '...');
console.log();

// Verify the JSON
const jsonValid = verify(jsonString, jsonSignature, aliceKeys.publicKey, aliceKeys.publicKeyDer);
console.log('Verification:', jsonValid ? '✓ VALID' : '✗ INVALID');
console.log('\n');

console.log('========================================');
console.log('All examples completed successfully!');
console.log('========================================');
