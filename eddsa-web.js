/**
 * EdDSA (Ed25519) Web Implementation
 * Uses Web Crypto API for browser-based cryptographic operations
 * 
 * @author Information Assurance Project
 * @date March 9, 2026
 */

// Global state to store generated keys
let globalKeys = {
    privateKey: null,
    publicKey: null,
    privateKeyHex: null,
    publicKeyHex: null
};

// ============================================================================
// UTILITY FUNCTIONS
// ============================================================================

/**
 * Convert ArrayBuffer to hexadecimal string
 */
function bufferToHex(buffer) {
    return Array.from(new Uint8Array(buffer))
        .map(b => b.toString(16).padStart(2, '0'))
        .join('');
}

/**
 * Convert hexadecimal string to ArrayBuffer
 */
function hexToBuffer(hex) {
    const bytes = new Uint8Array(hex.length / 2);
    for (let i = 0; i < hex.length; i += 2) {
        bytes[i / 2] = parseInt(hex.substr(i, 2), 16);
    }
    return bytes.buffer;
}

/**
 * Copy text to clipboard
 */
function copyToClipboard(text) {
    navigator.clipboard.writeText(text).then(() => {
        alert('Copied to clipboard!');
    }).catch(err => {
        console.error('Failed to copy:', err);
    });
}

// ============================================================================
// TAB NAVIGATION
// ============================================================================

function openTab(tabName) {
    // Hide all tab contents
    const tabContents = document.getElementsByClassName('tab-content');
    for (let i = 0; i < tabContents.length; i++) {
        tabContents[i].classList.remove('active');
    }

    // Remove active class from all buttons
    const tabButtons = document.getElementsByClassName('tab-button');
    for (let i = 0; i < tabButtons.length; i++) {
        tabButtons[i].classList.remove('active');
    }

    // Show the selected tab and mark button as active
    document.getElementById(tabName).classList.add('active');
    event.target.classList.add('active');
}

// ============================================================================
// KEY GENERATION
// ============================================================================

/**
 * Generate an Ed25519 key pair using Web Crypto API
 * 
 * Process:
 * 1. Use crypto.subtle.generateKey() to create Ed25519 key pair
 * 2. Export keys to raw format
 * 3. Convert to hexadecimal for display
 * 4. Store in global state for easy use
 */
async function generateKeys() {
    const output = document.getElementById('keygen-output');
    output.innerHTML = '<div class="info">Generating key pair...</div>';

    try {
        // Step 1: Generate Ed25519 key pair
        // The Web Crypto API handles all the complex operations:
        // - Random seed generation
        // - SHA-512 hashing
        // - Scalar clamping
        // - Base point multiplication
        const keyPair = await crypto.subtle.generateKey(
            {
                name: 'Ed25519',
            },
            true,  // extractable
            ['sign', 'verify']
        );

        // Step 2: Export private key to raw format (32 bytes)
        const privateKeyBuffer = await crypto.subtle.exportKey('pkcs8', keyPair.privateKey);
        // Extract the 32-byte seed from PKCS#8 format (seed is at offset 16)
        const privateKeyRaw = privateKeyBuffer.slice(16, 48);
        const privateKeyHex = bufferToHex(privateKeyRaw);

        // Step 3: Export public key to raw format (32 bytes)
        const publicKeyBuffer = await crypto.subtle.exportKey('raw', keyPair.publicKey);
        const publicKeyHex = bufferToHex(publicKeyBuffer);

        // Step 4: Store keys globally
        globalKeys = {
            privateKey: keyPair.privateKey,
            publicKey: keyPair.publicKey,
            privateKeyHex: privateKeyHex,
            publicKeyHex: publicKeyHex
        };

        // Display the results
        output.innerHTML = `
            <div class="success">
                <strong><i class="fas fa-check-circle"></i> Key Pair Generated Successfully!</strong>
            </div>

            <div class="section">
                <h3><i class="fas fa-user-secret"></i> Private Key (Keep this SECRET!):</h3>
                <div class="key-display">
                    ${privateKeyHex}
                </div>
                <button class="copy-btn" onclick="copyToClipboard('${privateKeyHex}')"><i class="fas fa-copy"></i> Copy Private Key</button>
                <div class="info" style="margin-top: 10px;">
                    <strong><i class="fas fa-exclamation-triangle"></i> Security Note:</strong> The private key must be kept secret. 
                    Anyone with access to this key can create signatures on your behalf.
                </div>
            </div>

            <div class="section">
                <h3><i class="fas fa-user"></i> Public Key (Safe to share):</h3>
                <div class="key-display">
                    ${publicKeyHex}
                </div>
                <button class="copy-btn" onclick="copyToClipboard('${publicKeyHex}')"><i class="fas fa-copy"></i> Copy Public Key</button>
                <div class="info" style="margin-top: 10px;">
                    <strong><i class="fas fa-info-circle"></i> Info:</strong> The public key can be freely distributed. 
                    Others use it to verify your signatures.
                </div>
            </div>

            <div class="section">
                <h3><i class="fas fa-cog"></i> Key Properties:</h3>
                <div class="key-display">
                    <strong>Algorithm:</strong> Ed25519<br>
                    <strong>Private Key Size:</strong> 32 bytes (256 bits)<br>
                    <strong>Public Key Size:</strong> 32 bytes (256 bits)<br>
                    <strong>Security Level:</strong> ~128-bit<br>
                    <strong>Curve:</strong> Twisted Edwards curve (Curve25519)
                </div>
            </div>
        `;

    } catch (error) {
        output.innerHTML = `
            <div class="error">
                <strong><i class="fas fa-times-circle"></i> Error:</strong> ${error.message}<br><br>
                <strong>Note:</strong> Ed25519 support requires a modern browser (Chrome 93+, Firefox 91+, Safari 15+)
            </div>
        `;
        console.error('Key generation error:', error);
    }
}

// ============================================================================
// MESSAGE SIGNING
// ============================================================================

/**
 * Sign a message using Ed25519
 * 
 * Signing Process:
 * 1. Get the message as a UTF-8 encoded buffer
 * 2. Use the private key to sign the message
 * 3. The Web Crypto API handles:
 *    - Hashing the private key
 *    - Generating deterministic nonce
 *    - Computing commitment R
 *    - Computing challenge k
 *    - Computing response S
 * 4. Output signature (64 bytes = R || S)
 */
async function signMessage() {
    const output = document.getElementById('sign-output');
    const message = document.getElementById('sign-message').value;
    const privateKeyHex = document.getElementById('sign-private-key').value;

    if (!message) {
        output.innerHTML = '<div class="error">Please enter a message to sign.</div>';
        return;
    }

    if (!privateKeyHex) {
        output.innerHTML = '<div class="error">Please enter a private key or generate new keys.</div>';
        return;
    }

    output.innerHTML = '<div class="info">Signing message...</div>';

    try {
        // Import the private key from hex
        let privateKey;
        if (privateKeyHex === globalKeys.privateKeyHex) {
            // Use the already imported key
            privateKey = globalKeys.privateKey;
        } else {
            // Import from hex
            const privateKeyBytes = hexToBuffer(privateKeyHex);
            
            // Create PKCS#8 wrapper for Ed25519 private key
            const pkcs8Header = new Uint8Array([
                0x30, 0x2e, // SEQUENCE, length 46
                0x02, 0x01, 0x00, // INTEGER 0 (version)
                0x30, 0x05, // SEQUENCE, length 5
                0x06, 0x03, 0x2b, 0x65, 0x70, // OID 1.3.101.112 (Ed25519)
                0x04, 0x22, // OCTET STRING, length 34
                0x04, 0x20  // OCTET STRING, length 32 (the actual key)
            ]);
            
            const pkcs8Key = new Uint8Array(pkcs8Header.length + 32);
            pkcs8Key.set(pkcs8Header, 0);
            pkcs8Key.set(new Uint8Array(privateKeyBytes), pkcs8Header.length);

            privateKey = await crypto.subtle.importKey(
                'pkcs8',
                pkcs8Key.buffer,
                {
                    name: 'Ed25519',
                },
                false,
                ['sign']
            );
        }

        // Convert message to buffer
        const messageBuffer = new TextEncoder().encode(message);

        // Sign the message
        // This performs all the EdDSA signing steps internally
        const signature = await crypto.subtle.sign(
            {
                name: 'Ed25519',
            },
            privateKey,
            messageBuffer
        );

        const signatureHex = bufferToHex(signature);

        // Display the results
        output.innerHTML = `
            <div class="success">
                <strong><i class="fas fa-check-circle"></i> Message Signed Successfully!</strong>
            </div>

            <div class="section">
                <h3><i class="fas fa-envelope"></i> Original Message:</h3>
                <div class="key-display">
                    ${escapeHtml(message)}
                </div>
            </div>

            <div class="section">
                <h3><i class="fas fa-fingerprint"></i> Digital Signature (64 bytes):</h3>
                <div class="key-display">
                    ${signatureHex}
                </div>
                <button class="copy-btn" onclick="copyToClipboard('${signatureHex}')"><i class="fas fa-copy"></i> Copy Signature</button>
            </div>

            <div class="section">
                <h3><i class="fas fa-code-branch"></i> Signature Components:</h3>
                <div class="key-display">
                    <strong>R (commitment, 32 bytes):</strong><br>
                    ${signatureHex.substring(0, 64)}<br><br>
                    <strong>S (response, 32 bytes):</strong><br>
                    ${signatureHex.substring(64, 128)}
                </div>
            </div>

            <div class="info">
                <strong><i class="fas fa-info-circle"></i> How Signing Works:</strong><br>
                1. Hash private key with SHA-512<br>
                2. Generate deterministic nonce r = H(hash_suffix || message)<br>
                3. Compute commitment R = r × BasePoint<br>
                4. Compute challenge k = H(R || PublicKey || message)<br>
                5. Compute response S = (r + k × secret) mod L<br>
                6. Signature = R || S
            </div>

            <div class="section">
                <button onclick="useSignatureForVerification('${escapeHtml(message)}', '${signatureHex}')">
                    <i class="fas fa-arrow-right"></i> Verify This Signature
                </button>
            </div>
        `;

    } catch (error) {
        output.innerHTML = `
            <div class="error">
                <strong><i class="fas fa-times-circle"></i> Signing Error:</strong> ${error.message}
            </div>
        `;
        console.error('Signing error:', error);
    }
}

// ============================================================================
// SIGNATURE VERIFICATION
// ============================================================================

/**
 * Verify an Ed25519 signature
 * 
 * Verification Process:
 * 1. Import the public key
 * 2. Decode the signature
 * 3. The Web Crypto API handles:
 *    - Decoding R and S components
 *    - Computing challenge k
 *    - Checking equation: S × BasePoint = R + k × PublicKey
 * 4. Return true if valid, false otherwise
 */
async function verifySignature() {
    const output = document.getElementById('verify-output');
    const message = document.getElementById('verify-message').value;
    const signatureHex = document.getElementById('verify-signature').value;
    const publicKeyHex = document.getElementById('verify-public-key').value;

    if (!message) {
        output.innerHTML = '<div class="error">Please enter the message to verify.</div>';
        return;
    }

    if (!signatureHex) {
        output.innerHTML = '<div class="error">Please enter the signature.</div>';
        return;
    }

    if (!publicKeyHex) {
        output.innerHTML = '<div class="error">Please enter the public key.</div>';
        return;
    }

    output.innerHTML = '<div class="info">Verifying signature...</div>';

    try {
        // Import the public key
        const publicKeyBytes = hexToBuffer(publicKeyHex);
        const publicKey = await crypto.subtle.importKey(
            'raw',
            publicKeyBytes,
            {
                name: 'Ed25519',
            },
            false,
            ['verify']
        );

        // Convert message and signature to buffers
        const messageBuffer = new TextEncoder().encode(message);
        const signatureBuffer = hexToBuffer(signatureHex);

        // Verify the signature
        // This performs all the verification steps internally
        const isValid = await crypto.subtle.verify(
            {
                name: 'Ed25519',
            },
            publicKey,
            signatureBuffer,
            messageBuffer
        );

        if (isValid) {
            output.innerHTML = `
                <div class="success">
                    <strong><i class="fas fa-check-circle"></i> SIGNATURE VALID!</strong>
                </div>

                <div class="section">
                    <h3><i class="fas fa-shield-alt"></i> Verification Successful</h3>
                    <div class="info">
                        The signature is authentic! This proves:<br><br>
                        <i class="fas fa-check"></i> <strong>Authentication:</strong> Message was signed by the holder of the private key<br>
                        <i class="fas fa-check"></i> <strong>Integrity:</strong> Message has not been modified since signing<br>
                        <i class="fas fa-check"></i> <strong>Non-repudiation:</strong> Signer cannot deny signing this message
                    </div>
                </div>

                <div class="section">
                    <h3><i class="fas fa-list"></i> Verification Details:</h3>
                    <div class="key-display">
                        <strong>Message:</strong> ${escapeHtml(message)}<br><br>
                        <strong>Signature:</strong> ${signatureHex}<br><br>
                        <strong>Public Key:</strong> ${publicKeyHex}<br><br>
                        <strong>Result:</strong> <i class="fas fa-check"></i> Cryptographic verification passed
                    </div>
                </div>

                <div class="info">
                    <strong><i class="fas fa-info-circle"></i> How Verification Works:</strong><br>
                    1. Decode signature into R and S<br>
                    2. Decode public key A<br>
                    3. Compute challenge k = H(R || A || message)<br>
                    4. Check equation: S × BasePoint = R + k × A<br>
                    5. If equal, signature is valid!
                </div>
            `;
        } else {
            output.innerHTML = `
                <div class="error">
                    <strong><i class="fas fa-times-circle"></i> SIGNATURE INVALID!</strong>
                </div>

                <div class="section">
                    <h3><i class="fas fa-exclamation-triangle"></i> Verification Failed</h3>
                    <div class="info">
                        The signature verification failed. This could mean:<br><br>
                        <i class="fas fa-times"></i> Message was tampered with after signing<br>
                        <i class="fas fa-times"></i> Signature was forged or modified<br>
                        <i class="fas fa-times"></i> Wrong public key was used<br>
                        <i class="fas fa-times"></i> Message doesn't match the signed content
                    </div>
                </div>

                <div class="section">
                    <h3><i class="fas fa-bug"></i> Security Analysis:</h3>
                    <div class="key-display">
                        The cryptographic verification equation failed:<br>
                        S × BasePoint ≠ R + k × PublicKey<br><br>
                        This proves the signature is not authentic for this message/key combination.
                    </div>
                </div>
            `;
        }

    } catch (error) {
        output.innerHTML = `
            <div class="error">
                <strong><i class="fas fa-times-circle"></i> Verification Error:</strong> ${error.message}<br><br>
                Please check that the signature and public key are valid hexadecimal strings.
            </div>
        `;
        console.error('Verification error:', error);
    }
}

// ============================================================================
// HELPER FUNCTIONS
// ============================================================================

function useGeneratedKeys(tab) {
    if (!globalKeys.privateKeyHex || !globalKeys.publicKeyHex) {
        alert('Please generate keys first from the Key Generation tab!');
        return;
    }

    if (tab === 'sign') {
        document.getElementById('sign-private-key').value = globalKeys.privateKeyHex;
        alert('Private key loaded! You can now sign messages.');
    } else if (tab === 'verify') {
        document.getElementById('verify-public-key').value = globalKeys.publicKeyHex;
        alert('Public key loaded! You can now verify signatures.');
    }
}

function useSignatureForVerification(message, signature) {
    document.getElementById('verify-message').value = message.replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&');
    document.getElementById('verify-signature').value = signature;
    document.getElementById('verify-public-key').value = globalKeys.publicKeyHex;
    openTab('verify');
    
    // Update active tab button
    const buttons = document.getElementsByClassName('tab-button');
    for (let btn of buttons) {
        btn.classList.remove('active');
    }
    buttons[3].classList.add('active');
}

function escapeHtml(text) {
    const div = document.createElement('div');
    div.textContent = text;
    return div.innerHTML;
}

function clearDemo() {
    document.getElementById('demo-output').innerHTML = '';
}

// ============================================================================
// LIVE DEMONSTRATION
// ============================================================================

async function runDemo() {
    const output = document.getElementById('demo-output');
    output.innerHTML = '<span class="highlight">Starting EdDSA demonstration...</span>\n\n';

    await appendDemo(output, '='.repeat(70));
    await appendDemo(output, '<span class="highlight">EdDSA (Edwards-curve Digital Signature Algorithm) Demonstration</span>');
    await appendDemo(output, '='.repeat(70) + '\n');

    // Step 1: Key Generation
    await appendDemo(output, '<span class="highlight">STEP 1: KEY GENERATION</span>');
    await appendDemo(output, '-'.repeat(70));
    
    try {
        const keyPair = await crypto.subtle.generateKey(
            { name: 'Ed25519' },
            true,
            ['sign', 'verify']
        );

        const privateKeyBuffer = await crypto.subtle.exportKey('pkcs8', keyPair.privateKey);
        const privateKeyRaw = privateKeyBuffer.slice(16, 48);
        const privateKeyHex = bufferToHex(privateKeyRaw);

        const publicKeyBuffer = await crypto.subtle.exportKey('raw', keyPair.publicKey);
        const publicKeyHex = bufferToHex(publicKeyBuffer);

        await appendDemo(output, '<span class="comment">// Generated new Ed25519 key pair</span>');
        await appendDemo(output, `Private Key: <span class="success-text">${privateKeyHex.substring(0, 40)}...</span>`);
        await appendDemo(output, `Public Key:  <span class="success-text">${publicKeyHex}</span>\n`);

        // Step 2: Signing
        await appendDemo(output, '<span class="highlight">STEP 2: SIGNING A MESSAGE</span>');
        await appendDemo(output, '-'.repeat(70));

        const message = 'This is a test message for EdDSA signature demonstration.';
        await appendDemo(output, `Message: "${message}"`);

        const messageBuffer = new TextEncoder().encode(message);
        const signature = await crypto.subtle.sign(
            { name: 'Ed25519' },
            keyPair.privateKey,
            messageBuffer
        );
        const signatureHex = bufferToHex(signature);

        await appendDemo(output, `\nSignature: <span class="success-text">${signatureHex}</span>`);
        await appendDemo(output, `R: ${signatureHex.substring(0, 64)}`);
        await appendDemo(output, `S: ${signatureHex.substring(64, 128)}\n`);

        // Step 3: Verification
        await appendDemo(output, '<span class="highlight">STEP 3: VERIFYING THE SIGNATURE</span>');
        await appendDemo(output, '-'.repeat(70));

        const isValid = await crypto.subtle.verify(
            { name: 'Ed25519' },
            keyPair.publicKey,
            signature,
            messageBuffer
        );

        await appendDemo(output, `Verification Result: <span class="${isValid ? 'success-text' : 'error-text'}">${isValid ? '<i class="fas fa-check"></i> VALID' : '<i class="fas fa-times"></i> INVALID'}</span>\n`);

        // Step 4: Tampered Message Test
        await appendDemo(output, '<span class="highlight">STEP 4: TESTING WITH MODIFIED MESSAGE</span>');
        await appendDemo(output, '-'.repeat(70));

        const tamperedMessage = 'This is a MODIFIED message for EdDSA signature demonstration.';
        await appendDemo(output, `Modified Message: "${tamperedMessage}"`);

        const tamperedBuffer = new TextEncoder().encode(tamperedMessage);
        const isValidTampered = await crypto.subtle.verify(
            { name: 'Ed25519' },
            keyPair.publicKey,
            signature,
            tamperedBuffer
        );

        await appendDemo(output, `Verification Result: <span class="${isValidTampered ? 'success-text' : 'error-text'}">${isValidTampered ? '<i class="fas fa-check"></i> VALID' : '<i class="fas fa-times"></i> INVALID (Expected - tampering detected!)'}</span>\n`);

        // Step 5: Multiple Messages
        await appendDemo(output, '<span class="highlight">STEP 5: SIGNING MULTIPLE MESSAGES</span>');
        await appendDemo(output, '-'.repeat(70));

        const messages = [
            'First message',
            'Second message',
            'Third message with different content!'
        ];

        for (let i = 0; i < messages.length; i++) {
            const msg = messages[i];
            const msgBuffer = new TextEncoder().encode(msg);
            const sig = await crypto.subtle.sign({ name: 'Ed25519' }, keyPair.privateKey, msgBuffer);
            const valid = await crypto.subtle.verify({ name: 'Ed25519' }, keyPair.publicKey, sig, msgBuffer);
            
            await appendDemo(output, `Message ${i + 1}: "${msg}"`);
            await appendDemo(output, `  Signature: ${bufferToHex(sig).substring(0, 40)}...`);
            await appendDemo(output, `  Valid: <span class="success-text">${valid ? '<i class="fas fa-check"></i> YES' : '<i class="fas fa-times"></i> NO'}</span>\n`);
        }

        // Summary
        await appendDemo(output, '='.repeat(70));
        await appendDemo(output, '<span class="highlight">DEMONSTRATION COMPLETE</span>');
        await appendDemo(output, '='.repeat(70) + '\n');

        await appendDemo(output, '<span class="success-text"><i class="fas fa-check"></i> EdDSA key pair generation</span>');
        await appendDemo(output, '<span class="success-text"><i class="fas fa-check"></i> Digital signature creation</span>');
        await appendDemo(output, '<span class="success-text"><i class="fas fa-check"></i> Signature verification</span>');
        await appendDemo(output, '<span class="success-text"><i class="fas fa-check"></i> Tampering detection</span>');
        await appendDemo(output, '<span class="success-text"><i class="fas fa-check"></i> Multiple message signing</span>\n');

        await appendDemo(output, '<span class="comment">// Security Properties:</span>');
        await appendDemo(output, '<span class="comment">// • Authentication: Verifies sender identity</span>');
        await appendDemo(output, '<span class="comment">// • Integrity: Detects message modification</span>');
        await appendDemo(output, '<span class="comment">// • Non-repudiation: Sender cannot deny signing</span>');

    } catch (error) {
        await appendDemo(output, `<span class="error-text">Error: ${error.message}</span>`);
    }
}

async function appendDemo(element, text) {
    return new Promise(resolve => {
        setTimeout(() => {
            element.innerHTML += text + '\n';
            element.scrollTop = element.scrollHeight;
            resolve();
        }, 50);
    });
}

// ============================================================================
// INITIALIZATION
// ============================================================================

// Display browser compatibility info on load
window.addEventListener('load', () => {
    if (!window.crypto || !window.crypto.subtle) {
        alert('Warning: Web Crypto API not available. This application requires a modern browser with HTTPS.');
    }
});
