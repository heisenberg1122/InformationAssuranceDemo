# EdDSA (Edwards-curve Digital Signature Algorithm) Implementation

**Course**: Information Assurance  
**Date**: March 9, 2026  
**Algorithm**: EdDSA (Ed25519 variant)  
**Language**: JavaScript (Node.js)

## Overview

This project implements the **EdDSA (Edwards-curve Digital Signature Algorithm)**, specifically the **Ed25519** variant, which is one of the most modern and secure digital signature schemes in use today.

## What is EdDSA?

EdDSA is a digital signature algorithm that provides:
- **Authentication**: Verifies the identity of the signer
- **Integrity**: Ensures the message has not been tampered with
- **Non-repudiation**: Prevents the signer from denying they signed the message

### Key Features

- **Curve**: Twisted Edwards curve (Curve25519)
- **Hash Function**: SHA-512
- **Security Level**: ~128-bit security (equivalent to AES-128)
- **Key Size**: 32 bytes (256 bits)
- **Signature Size**: 64 bytes (512 bits)
- **Deterministic**: No random number generation needed for signing

## Algorithm Components

### 1. Key Generation

**Process**:
1. Generate 32 random bytes as the private key seed
2. Hash the seed with SHA-512 to produce 64 bytes
3. Clamp the first 32 bytes to create the secret scalar:
   - Clear the bottom 3 bits (makes it a multiple of 8)
   - Clear the top bit (keeps it below 2^255)
   - Set bit 254 (ensures it's in range [2^254, 2^255))
4. Multiply the base point by the secret scalar to get the public key point
5. Encode the public key point as 32 bytes

**Output**:
- Private key: 32 bytes (kept secret)
- Public key: 32 bytes (can be freely distributed)

### 2. Signing

**Process**:
1. Hash the private key to get 64 bytes
2. Generate deterministic nonce: `r = H(hash_suffix || message) mod L`
3. Compute commitment: `R = r * BasePoint`
4. Compute challenge: `k = H(R || PublicKey || message) mod L`
5. Compute response: `S = (r + k * secret_scalar) mod L`
6. Output signature: `R || S` (64 bytes total)

**Input**:
- Message to sign
- Private key

**Output**:
- Signature: 64 bytes (32 bytes R + 32 bytes S)

### 3. Verification

**Process**:
1. Decode signature into R (commitment) and S (response)
2. Decode public key A
3. Compute challenge: `k = H(R || A || message) mod L`
4. Verify equation: `S * BasePoint = R + k * A`
   - If equal: signature is **VALID**
   - If not equal: signature is **INVALID**

**Mathematical Basis**:
- During signing: `S = (r + k*a) mod L`
- Therefore: `S * BasePoint = (r + k*a) * BasePoint = r*BasePoint + k*a*BasePoint = R + k*A`
- Left side is computed from signature; right side from public key and message
- They match if and only if the signature is authentic

**Input**:
- Message
- Signature (64 bytes)
- Public key (32 bytes)

**Output**:
- Boolean: `true` if valid, `false` if invalid

## Security Properties

### Why EdDSA is Secure

1. **Elliptic Curve Discrete Logarithm Problem (ECDLP)**:
   - Given public key A = a*B, it's computationally infeasible to find private key 'a'
   - This provides ~128-bit security with 256-bit keys

2. **Collision-Resistant Hashing**:
   - Uses SHA-512, which is resistant to collision attacks
   - Challenge k binds the signature to the specific message

3. **Deterministic Nonce Generation**:
   - Eliminates vulnerabilities from weak random number generators
   - Each message gets a unique but deterministic nonce

4. **Strong Unforgeability**:
   - Cannot create a valid signature without the private key
   - Cannot modify the message without detection
   - Cannot reuse signatures for different messages

### Attack Resistance

- ✓ **Forgery**: Cannot create signatures without private key
- ✓ **Message tampering**: Any modification invalidates the signature
- ✓ **Signature reuse**: Signature is bound to specific message via challenge k
- ✓ **Replay attacks**: Application-level timestamps/nonces should be used
- ✓ **Side-channel attacks**: Constant-time operations resist timing attacks

## Implementation Details

### Technology Stack

- **Language**: JavaScript (ES6+)
- **Runtime**: Node.js (v12 or higher required for Ed25519 support)
- **Cryptography**: Node.js built-in `crypto` module

### File Structure

```
InformationAssurance/
├── eddsa.js          # Complete EdDSA implementation
└── README.md         # This documentation file
```

### Code Structure

The implementation is organized into the following sections:

1. **Constants and Parameters**: Ed25519 curve parameters
2. **Mathematical Helper Functions**: Field arithmetic, modular operations
3. **Elliptic Curve Operations**: Point addition, scalar multiplication
4. **Encoding/Decoding**: Point and scalar encoding for transmission
5. **Hashing Functions**: SHA-512 based operations
6. **Core Operations**:
   - `generateKeyPair()`: Create new key pair
   - `sign(message, keyPair)`: Sign a message
   - `verify(message, signature, publicKey)`: Verify a signature
7. **Utility Functions**: Hex conversion for display
8. **Demonstration**: Comprehensive examples and test cases

## How to Run

### Prerequisites

- Node.js v12 or higher (for Ed25519 support)

### Installation

No external dependencies are required! The implementation uses only Node.js built-in modules.

### Running the Demonstration

```bash
node eddsa.js
```

This will run a comprehensive demonstration that shows:
1. Key pair generation
2. Message signing
3. Signature verification
4. Tampering detection (modified message)
5. Forgery detection (modified signature)
6. Multiple message signing
7. Public key distribution scenario

### Using as a Module

```javascript
const { generateKeyPair, sign, verify } = require('./eddsa.js');

// Generate keys
const keyPair = generateKeyPair();

// Sign a message
const message = "Hello, World!";
const signature = sign(message, keyPair);

// Verify the signature
const isValid = verify(message, signature, keyPair.publicKey, keyPair.publicKeyDer);
console.log('Signature valid:', isValid);
```

## Example Output

```
======================================================================
EdDSA (Edwards-curve Digital Signature Algorithm) Demonstration
======================================================================

STEP 1: KEY GENERATION
----------------------------------------------------------------------
Key Generation Steps:
  1. Generated 32-byte random seed (private key)
  2. Hashed seed with SHA-512
  3. Clamped first 32 bytes to create secret scalar
  4. Multiplied base point by secret scalar
  5. Encoded resulting point as 32-byte public key

Private Key (seed):
   ce33bae9ef9b8f32d7cb52263d5882fc372139220ffce5fef37e858a1a088940
  Length: 32 bytes

Public Key:
   ba92b6408ee7307e820ebae7f81048413d5b367577b8be8b62f6c7aa8c27a348
  Length: 32 bytes

[... additional demonstration output ...]
```

## Real-World Applications

EdDSA (Ed25519) is used in many production systems:

1. **SSH Authentication**
   - OpenSSH uses Ed25519 as the default key type
   - Faster and more secure than RSA

2. **TLS/SSL Certificates**
   - Supported in TLS 1.3 for certificate signing
   - Provides better performance than RSA

3. **Cryptocurrencies**
   - Used in Bitcoin Schnorr signatures (Taproot upgrade)
   - Monero, Stellar, and other cryptocurrencies

4. **Secure Messaging**
   - Signal Protocol uses Ed25519 for identity keys
   - WhatsApp, Facebook Messenger for end-to-end encryption

5. **Software Signing**
   - Package managers (apt, npm) for package verification
   - Code signing and Git commit verification

6. **IoT and Embedded Systems**
   - Efficient performance on resource-constrained devices
   - Small key and signature sizes

## Comparison with RSA

| Feature | EdDSA (Ed25519) | RSA (2048-bit) |
|---------|----------------|----------------|
| Security Level | ~128-bit | ~112-bit |
| Private Key Size | 32 bytes | 256 bytes |
| Public Key Size | 32 bytes | 256 bytes |
| Signature Size | 64 bytes | 256 bytes |
| Signing Speed | Fast | Slow |
| Verification Speed | Fast | Fast |
| Side-Channel Resistance | High | Low (without careful impl.) |
| Randomness Required | No | Yes |

## Educational Value

This implementation demonstrates:

- **Cryptographic Primitives**: Hashing, field arithmetic, elliptic curves
- **Digital Signatures**: Complete signing and verification process
- **Public Key Cryptography**: Key generation and distribution
- **Security Properties**: Authentication, integrity, non-repudiation
- **Modern Cryptography**: State-of-the-art algorithms in production use

## References

### Official Specifications

- **RFC 8032**: Edwards-Curve Digital Signature Algorithm (EdDSA)
  - https://tools.ietf.org/html/rfc8032

### Academic Papers

- **EdDSA Paper**: "High-speed high-security signatures" by Bernstein et al.
  - https://ed25519.cr.yp.to/ed25519-20110926.pdf

- **Curve25519**: "Curve25519: new Diffie-Hellman speed records" by Bernstein
  - https://cr.yp.to/ecdh/curve25519-20060209.pdf

### Educational Resources

- Ed25519 Website: https://ed25519.cr.yp.to/
- SafeCurves: https://safecurves.cr.yp.to/

## Security Considerations

### Best Practices

1. **Private Key Protection**
   - Never share or expose private keys
   - Store securely (encrypted storage, hardware security modules)
   - Use secure key generation (cryptographically secure RNG)

2. **Public Key Verification**
   - Always verify public keys through trusted channels
   - Use certificate authorities or web of trust
   - Implement key pinning for critical applications

3. **Signature Verification**
   - Always verify signatures before trusting messages
   - Check for signature validity and freshness
   - Use application-level timestamps to prevent replay attacks

4. **Implementation Security**
   - Use constant-time operations (this implementation does)
   - Protect against side-channel attacks
   - Regularly update cryptographic libraries

### Limitations

1. **Key Compromise**
   - If private key is compromised, all past and future signatures are compromised
   - No forward secrecy (use key agreement protocols like X25519 for that)

2. **Signature Freshness**
   - EdDSA alone doesn't provide timestamp protection
   - Add application-level timestamps or nonces to prevent replay attacks

3. **Trust Model**
   - Requires trusted public key distribution
   - Use PKI (Public Key Infrastructure) or web of trust

## Testing

The demonstration includes comprehensive test cases:

✓ Valid signature verification  
✓ Message tampering detection  
✓ Signature forgery detection  
✓ Multiple message signing  
✓ Public key distribution scenario  

All security properties are verified through practical examples.

## License

This is an educational implementation for the Information Assurance course.

## Author

Information Assurance Project  
March 9, 2026

---

**Note**: This implementation uses Node.js's built-in Ed25519 support for production-grade reliability while maintaining detailed educational comments explaining each step of the algorithm.
