#include "crypto_utils.hpp"

#include <fstream>
#include <sstream>
#include <iomanip>
#include <stdexcept>
#include <cstring>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/crypto.h>

namespace SecureStorage {
namespace Crypto {

std::string to_hex(const uint8_t* data, size_t len) {
    std::ostringstream oss;
    for (size_t i = 0; i < len; ++i) {
        oss << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(data[i]);
    }
    return oss.str();
}

std::string to_hex(const std::vector<uint8_t>& data) {
    return to_hex(data.data(), data.size());
}

std::vector<uint8_t> from_hex(const std::string& hex_str) {
    std::vector<uint8_t> bytes;
    if (hex_str.length() % 2 != 0) {
        return bytes;
    }
    bytes.reserve(hex_str.length() / 2);
    for (size_t i = 0; i < hex_str.length(); i += 2) {
        std::string byteString = hex_str.substr(i, 2);
        char* end = nullptr;
        unsigned long val = std::strtoul(byteString.c_str(), &end, 16);
        if (end != byteString.c_str() + 2) {
            bytes.clear();
            return bytes;
        }
        bytes.push_back(static_cast<uint8_t>(val));
    }
    return bytes;
}

std::string compute_sha256(const std::vector<uint8_t>& data) {
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx) {
        throw std::runtime_error("Failed to create EVP_MD_CTX for SHA-256");
    }

    if (1 != EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr)) {
        EVP_MD_CTX_free(ctx);
        throw std::runtime_error("EVP_DigestInit_ex failed");
    }

    if (!data.empty()) {
        if (1 != EVP_DigestUpdate(ctx, data.data(), data.size())) {
            EVP_MD_CTX_free(ctx);
            throw std::runtime_error("EVP_DigestUpdate failed");
        }
    }

    unsigned char hash[EVP_MAX_MD_SIZE];
    unsigned int hash_len = 0;
    if (1 != EVP_DigestFinal_ex(ctx, hash, &hash_len)) {
        EVP_MD_CTX_free(ctx);
        throw std::runtime_error("EVP_DigestFinal_ex failed");
    }

    EVP_MD_CTX_free(ctx);
    return to_hex(hash, hash_len);
}

std::string compute_file_sha256(const std::string& filepath) {
    std::ifstream file(filepath, std::ios::binary);
    if (!file.is_open()) {
        return "";
    }

    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx) {
        return "";
    }

    if (1 != EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr)) {
        EVP_MD_CTX_free(ctx);
        return "";
    }

    constexpr size_t BUFFER_SIZE = 64 * 1024; // 64 KB chunk
    std::vector<char> buffer(BUFFER_SIZE);

    while (file.good()) {
        file.read(buffer.data(), BUFFER_SIZE);
        std::streamsize bytes_read = file.gcount();
        if (bytes_read > 0) {
            if (1 != EVP_DigestUpdate(ctx, buffer.data(), bytes_read)) {
                EVP_MD_CTX_free(ctx);
                return "";
            }
        }
    }

    unsigned char hash[EVP_MAX_MD_SIZE];
    unsigned int hash_len = 0;
    if (1 != EVP_DigestFinal_ex(ctx, hash, &hash_len)) {
        EVP_MD_CTX_free(ctx);
        return "";
    }

    EVP_MD_CTX_free(ctx);
    return to_hex(hash, hash_len);
}

bool generate_random_bytes(uint8_t* buffer, size_t length) {
    if (!buffer || length == 0) return false;
    return (1 == RAND_bytes(buffer, static_cast<int>(length)));
}

std::vector<uint8_t> generate_salt(size_t length) {
    std::vector<uint8_t> salt(length);
    if (!generate_random_bytes(salt.data(), length)) {
        throw std::runtime_error("Failed to generate cryptographically secure random salt");
    }
    return salt;
}

std::vector<uint8_t> generate_iv(size_t length) {
    std::vector<uint8_t> iv(length);
    if (!generate_random_bytes(iv.data(), length)) {
        throw std::runtime_error("Failed to generate cryptographically secure random IV");
    }
    return iv;
}

bool derive_key_pbkdf2(
    const std::string& password,
    const std::vector<uint8_t>& salt,
    int iterations,
    std::vector<uint8_t>& out_key
) {
    out_key.assign(AES_256_KEY_SIZE, 0);

    int ret = PKCS5_PBKDF2_HMAC(
        password.c_str(),
        static_cast<int>(password.length()),
        salt.data(),
        static_cast<int>(salt.size()),
        iterations,
        EVP_sha256(),
        static_cast<int>(out_key.size()),
        out_key.data()
    );

    return (ret == 1);
}

bool encrypt_aes_256_gcm(
    const std::vector<uint8_t>& plaintext,
    const std::vector<uint8_t>& key,
    const std::vector<uint8_t>& iv,
    std::vector<uint8_t>& ciphertext,
    std::vector<uint8_t>& tag,
    const std::vector<uint8_t>& aad
) {
    if (key.size() != AES_256_KEY_SIZE) return false;
    if (iv.size() != AES_GCM_IV_SIZE) return false;

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return false;

    bool success = false;
    do {
        if (1 != EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr)) break;
        if (1 != EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(iv.size()), nullptr)) break;
        if (1 != EVP_EncryptInit_ex(ctx, nullptr, nullptr, key.data(), iv.data())) break;

        // Process Additional Authenticated Data (AAD) if present
        if (!aad.empty()) {
            int dummy_len = 0;
            if (1 != EVP_EncryptUpdate(ctx, nullptr, &dummy_len, aad.data(), static_cast<int>(aad.size()))) {
                break;
            }
        }

        ciphertext.resize(plaintext.size());
        int out_len = 0;
        if (!plaintext.empty()) {
            if (1 != EVP_EncryptUpdate(ctx, ciphertext.data(), &out_len, plaintext.data(), static_cast<int>(plaintext.size()))) {
                break;
            }
        }

        int final_len = 0;
        if (1 != EVP_EncryptFinal_ex(ctx, ciphertext.data() + out_len, &final_len)) break;
        ciphertext.resize(out_len + final_len);

        tag.assign(AES_GCM_TAG_SIZE, 0);
        if (1 != EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, static_cast<int>(AES_GCM_TAG_SIZE), tag.data())) break;

        success = true;
    } while (false);

    EVP_CIPHER_CTX_free(ctx);
    return success;
}

bool decrypt_aes_256_gcm(
    const std::vector<uint8_t>& ciphertext,
    const std::vector<uint8_t>& key,
    const std::vector<uint8_t>& iv,
    const std::vector<uint8_t>& tag,
    std::vector<uint8_t>& plaintext,
    const std::vector<uint8_t>& aad
) {
    if (key.size() != AES_256_KEY_SIZE) return false;
    if (iv.size() != AES_GCM_IV_SIZE) return false;
    if (tag.size() != AES_GCM_TAG_SIZE) return false;

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return false;

    bool success = false;
    do {
        if (1 != EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr)) break;
        if (1 != EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(iv.size()), nullptr)) break;
        if (1 != EVP_DecryptInit_ex(ctx, nullptr, nullptr, key.data(), iv.data())) break;

        // Process AAD if present
        if (!aad.empty()) {
            int dummy_len = 0;
            if (1 != EVP_DecryptUpdate(ctx, nullptr, &dummy_len, aad.data(), static_cast<int>(aad.size()))) {
                break;
            }
        }

        plaintext.resize(ciphertext.size());
        int out_len = 0;
        if (!ciphertext.empty()) {
            if (1 != EVP_DecryptUpdate(ctx, plaintext.data(), &out_len, ciphertext.data(), static_cast<int>(ciphertext.size()))) {
                break;
            }
        }

        // Set expected GCM tag
        // Note: const_cast is required by the OpenSSL API for tag pointer in older/some headers
        if (1 != EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, static_cast<int>(tag.size()), const_cast<uint8_t*>(tag.data()))) {
            break;
        }

        int final_len = 0;
        int ret = EVP_DecryptFinal_ex(ctx, plaintext.data() + out_len, &final_len);
        if (ret <= 0) {
            // Authentication failed: ciphertext or tag has been modified, or wrong key/IV!
            plaintext.clear();
            break;
        }

        plaintext.resize(out_len + final_len);
        success = true;
    } while (false);

    EVP_CIPHER_CTX_free(ctx);
    return success;
}

bool constant_time_compare(const std::string& a, const std::string& b) {
    if (a.length() != b.length()) return false;
    return (CRYPTO_memcmp(a.data(), b.data(), a.length()) == 0);
}

void secure_memzero(void* ptr, size_t len) {
    if (ptr && len > 0) {
        OPENSSL_cleanse(ptr, len);
    }
}

} // namespace Crypto
} // namespace SecureStorage
