// shared/crypto.h
// Encryption layer — AES-128-CBC via OpenSSL EVP.
// Replaces the XOR cipher from Phase 3a.
// Same key and IV derivation must exist on both agent and server.

#pragma once

#include <cstdint>
#include <cstddef>
#include <cstring>
#include <openssl/evp.h>
#include <openssl/rand.h>

// ── Key ───────────────────────────────────────────────────────────────────────
// AES-128 uses a 16-byte (128-bit) key.
// Hardcoded for now — in a real implant this is embedded at compile time
// or derived from a handshake.
// NEVER reuse this key in a real deployment.
static const uint8_t AES_KEY[16] = {
    0x4B, 0x61, 0x6C, 0x69, 0x4C, 0x69, 0x6E, 0x75,
    0x78, 0x52, 0x6F, 0x63, 0x6B, 0x73, 0x21, 0x00
};
// Spells "KaliLinuxRocks!\0" in ASCII — obvious on purpose so you remember
// to change it. A real key is random bytes from /dev/urandom.

// ── IV size and block size ────────────────────────────────────────────────────
static const int AES_BLOCK = 16;   // AES always uses 16-byte blocks
static const int IV_SIZE   = 16;   // IV is one block

// ── aes_encrypt ───────────────────────────────────────────────────────────────
// Encrypts `plaintext` of `plain_len` bytes.
// Output format: [ IV (16 bytes) ][ ciphertext (padded to block size) ]
// Returns the total output length, or -1 on error.
// Caller must allocate out_buf with at least plain_len + 16 + 16 bytes
// (16 for IV, up to 16 for PKCS#7 padding block).
inline int aes_encrypt(const uint8_t* plaintext, int plain_len,
                       uint8_t* out_buf) {
    // Generate a random IV — different every call
    // RAND_bytes is OpenSSL's cryptographically secure random
    uint8_t iv[IV_SIZE];
    if (RAND_bytes(iv, IV_SIZE) != 1) return -1;

    // Write IV as first 16 bytes of output — receiver needs it to decrypt
    memcpy(out_buf, iv, IV_SIZE);

    // Set up the EVP context — OpenSSL's generic cipher handle
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return -1;

    // EVP_EncryptInit_ex — initialize for AES-128-CBC
    // EVP_aes_128_cbc() is the cipher selector
    // nullptr for engine = use default
    // AES_KEY and iv are our key and IV
    if (EVP_EncryptInit_ex(ctx, EVP_aes_128_cbc(), nullptr, AES_KEY, iv) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }

    int out_len = 0;
    int final_len = 0;

    // EVP_EncryptUpdate — encrypt the data
    // out_buf + IV_SIZE = write ciphertext after the IV
    // &out_len = how many bytes were written this call
    if (EVP_EncryptUpdate(ctx, out_buf + IV_SIZE, &out_len,
                          plaintext, plain_len) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }

    // EVP_EncryptFinal_ex — flush the final padded block
    // PKCS#7 padding is added here automatically
    if (EVP_EncryptFinal_ex(ctx, out_buf + IV_SIZE + out_len, &final_len) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }

    EVP_CIPHER_CTX_free(ctx);  // always free the context — it holds key material

    // Total output = IV + ciphertext + padding block
    return IV_SIZE + out_len + final_len;
}

// ── aes_decrypt ───────────────────────────────────────────────────────────────
// Decrypts data encrypted by aes_encrypt.
// Input format: [ IV (16 bytes) ][ ciphertext ]
// out_buf must be at least in_len bytes.
// Returns plaintext length, or -1 on error.
inline int aes_decrypt(const uint8_t* in_buf, int in_len,
                       uint8_t* out_buf) {
    // Need at least IV + one block
    if (in_len < IV_SIZE + AES_BLOCK) return -1;

    // Extract IV from the first 16 bytes
    const uint8_t* iv         = in_buf;
    const uint8_t* ciphertext = in_buf + IV_SIZE;
    int            cipher_len = in_len - IV_SIZE;

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return -1;

    // EVP_DecryptInit_ex — same cipher, same key, extracted IV
    if (EVP_DecryptInit_ex(ctx, EVP_aes_128_cbc(), nullptr, AES_KEY, iv) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }

    int out_len   = 0;
    int final_len = 0;

    // EVP_DecryptUpdate — decrypt the ciphertext
    if (EVP_DecryptUpdate(ctx, out_buf, &out_len,
                          ciphertext, cipher_len) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }

    // EVP_DecryptFinal_ex — strips PKCS#7 padding, writes final bytes
    // This will FAIL if the key is wrong or data is corrupted — padding check
    if (EVP_DecryptFinal_ex(ctx, out_buf + out_len, &final_len) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }

    EVP_CIPHER_CTX_free(ctx);
    return out_len + final_len;  // actual plaintext length without padding
}