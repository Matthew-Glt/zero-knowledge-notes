/* ── Crypto Module ──
   Web Crypto API: PBKDF2 key derivation, AES-KW key unwrap,
   AES-256-GCM encryption/decryption.

   All crypto happens in the browser. The server never sees
   plaintext, passwords, or encryption keys.
*/

const Crypto = (() => {
    const PBKDF2_ITERATIONS = 600000;
    const SALT_LENGTH = 16;
    const IV_LENGTH = 12; // 96 bits for GCM

    /**
     * Derive a key from the password using PBKDF2.
     * This key is used to unwrap the encryption key (not to encrypt notes directly).
     * @param {string} password
     * @param {string} saltHex - hex-encoded salt
     * @returns {Promise<CryptoKey>} - AES-KW key for unwrapping
     */
    async function deriveKey(password, saltHex) {
        const salt = hexToBytes(saltHex);
        const enc = new TextEncoder();
        const keyMaterial = await crypto.subtle.importKey(
            'raw',
            enc.encode(password),
            'PBKDF2',
            false,
            ['deriveKey']
        );
        return crypto.subtle.deriveKey(
            {
                name: 'PBKDF2',
                salt,
                iterations: PBKDF2_ITERATIONS,
                hash: 'SHA-256'
            },
            keyMaterial,
            { name: 'AES-KW', length: 256 },
            false,
            ['unwrapKey']
        );
    }

    /**
     * Unwrap the encryption key using the derived key.
     * @param {string} wrappedKeyHex - hex-encoded wrapped key
     * @param {CryptoKey} derivedKey - PBKDF2-derived AES-KW key
     * @returns {Promise<CryptoKey>} - AES-GCM encryption key
     */
    async function unwrapKey(wrappedKeyHex, derivedKey) {
        const wrappedKey = hexToBytes(wrappedKeyHex);
        return crypto.subtle.unwrapKey(
            'raw',
            wrappedKey,
            derivedKey,
            { name: 'AES-KW' },
            { name: 'AES-GCM', length: 256 },
            false,
            ['encrypt', 'decrypt']
        );
    }

    /**
     * Encrypt a plaintext object.
     * @param {CryptoKey} encryptionKey - AES-GCM key
     * @param {object} plaintextObject - The data to encrypt (title, content, tags, pinned)
     * @returns {Promise<{ciphertext: string, iv: string, authTag: string}>}
     */
    async function encryptNote(encryptionKey, plaintextObject) {
        const enc = new TextEncoder();
        const iv = crypto.getRandomValues(new Uint8Array(IV_LENGTH));
        const data = enc.encode(JSON.stringify(plaintextObject));

        const encrypted = await crypto.subtle.encrypt(
            { name: 'AES-GCM', iv },
            encryptionKey,
            data
        );

        // AES-GCM returns ciphertext || auth_tag (last 16 bytes)
        const authTag = new Uint8Array(encrypted.slice(-16));
        const ciphertext = new Uint8Array(encrypted.slice(0, -16));

        return {
            ciphertext: bytesToHex(ciphertext),
            iv: bytesToHex(iv),
            authTag: bytesToHex(authTag)
        };
    }

    /**
     * Decrypt a ciphertext back to a plaintext object.
     * @param {CryptoKey} encryptionKey - AES-GCM key
     * @param {string} ciphertextHex - hex-encoded ciphertext
     * @param {string} ivHex - hex-encoded IV
     * @param {string} authTagHex - hex-encoded auth tag
     * @returns {Promise<object>}
     */
    async function decryptNote(encryptionKey, ciphertextHex, ivHex, authTagHex) {
        const iv = hexToBytes(ivHex);
        const authTag = hexToBytes(authTagHex);
        const ciphertext = hexToBytes(ciphertextHex);

        // AES-GCM expects ciphertext || auth_tag concatenated
        const combined = new Uint8Array(ciphertext.length + authTag.length);
        combined.set(ciphertext);
        combined.set(authTag, ciphertext.length);

        const decrypted = await crypto.subtle.decrypt(
            { name: 'AES-GCM', iv },
            encryptionKey,
            combined
        );

        const dec = new TextDecoder();
        return JSON.parse(dec.decode(decrypted));
    }

    /**
     * Compute SHA-256(password + salt) for the auth proof.
     * Both password and salt are treated as strings (salt is the hex string,
     * not decoded bytes). This matches the server-side computation.
     * @param {string} password
     * @param {string} saltHex - hex salt (used as-is, not decoded)
     * @returns {Promise<string>} - hex-encoded SHA-256 hash
     */
    async function computeAuthProof(password, saltHex) {
        const enc = new TextEncoder();
        const data = enc.encode(password + saltHex);
        const hash = await crypto.subtle.digest('SHA-256', data);
        return bytesToHex(new Uint8Array(hash));
    }

    // ── Helpers ──

    function hexToBytes(hex) {
        const bytes = new Uint8Array(hex.length / 2);
        for (let i = 0; i < hex.length; i += 2) {
            bytes[i / 2] = parseInt(hex.substring(i, i + 2), 16);
        }
        return bytes;
    }

    function bytesToHex(bytes) {
        return Array.from(bytes)
            .map(b => b.toString(16).padStart(2, '0'))
            .join('');
    }

    return {
        deriveKey,
        unwrapKey,
        encryptNote,
        decryptNote,
        computeAuthProof,
        hexToBytes,
        bytesToHex
    };
})();
