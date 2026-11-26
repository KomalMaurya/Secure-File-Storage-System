#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace SecureStorage {

namespace Crypto {

// Constants
constexpr size_t AES_256_KEY_SIZE = 32;       // 256 bits
constexpr size_t AES_GCM_IV_SIZE = 12;        // 96 bits recommended for GCM
constexpr size_t AES_GCM_TAG_SIZE = 16;       // 128 bits
constexpr size_t PBKDF2_SALT_SIZE = 16;       // 128 bits
constexpr int PBKDF2_ITERATIONS = 100000;     // Standard recommended rounds
constexpr size_t SHA256_DIGEST_LENGTH = 32;

/**
 * Computes the SHA-256 hash of a memory buffer and returns it as a lowercase hex string.
 */
std::string compute_sha256(const std::vector<uint8_t>& data);

/**
 * Computes the SHA-256 hash of a file on disk (streamed in chunks to support arbitrary file sizes).
 * Returns empty string on file read failure.
 */
std::string compute_file_sha256(const std::string& filepath);

/**
 * Converts a byte buffer to a hex string.
 */
std::string to_hex(const uint8_t* data, size_t len);
std::string to_hex(const std::vector<uint8_t>& data);

/**
 * Converts a hex string to a byte vector.
 */
std::vector<uint8_t> from_hex(const std::string& hex_str);

/**
 * Cryptographically secure pseudo-random byte generator using OpenSSL RAND_bytes.
 */
bool generate_random_bytes(uint8_t* buffer, size_t length);
std::vector<uint8_t> generate_salt(size_t length = PBKDF2_SALT_SIZE);
std::vector<uint8_t> generate_iv(size_t length = AES_GCM_IV_SIZE);

/**
 * Derives a 256-bit key from a user password and salt using PBKDF2-HMAC-SHA256.
 */
bool derive_key_pbkdf2(
    const std::string& password,
    const std::vector<uint8_t>& salt,
    int iterations,
    std::vector<uint8_t>& out_key
);

/**
 * Encrypts plaintext using AES-256-GCM.
 * Outputs ciphertext and a 16-byte authentication tag.
 * Optional Associated Authenticated Data (AAD) can also be supplied.
 */
bool encrypt_aes_256_gcm(
    const std::vector<uint8_t>& plaintext,
    const std::vector<uint8_t>& key,
    const std::vector<uint8_t>& iv,
    std::vector<uint8_t>& ciphertext,
    std::vector<uint8_t>& tag,
    const std::vector<uint8_t>& aad = {}
);

/**
 * Decrypts ciphertext and verifies the 16-byte authentication tag using AES-256-GCM.
 * Returns false if tag verification fails or if any decryption error occurs.
 */
bool decrypt_aes_256_gcm(
    const std::vector<uint8_t>& ciphertext,
    const std::vector<uint8_t>& key,
    const std::vector<uint8_t>& iv,
    const std::vector<uint8_t>& tag,
    std::vector<uint8_t>& plaintext,
    const std::vector<uint8_t>& aad = {}
);

/**
 * Compares two strings or hashes in constant time to prevent timing attacks.
 */
bool constant_time_compare(const std::string& a, const std::string& b);

/**
 * Securely cleanses sensitive memory using OPENSSL_cleanse.
 */
void secure_memzero(void* ptr, size_t len);

} // namespace Crypto

} // namespace SecureStorage
