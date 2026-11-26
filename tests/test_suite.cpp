#include "crypto_utils.hpp"
#include "storage_vault.hpp"
#include "metadata.hpp"

#include <iostream>
#include <cassert>
#include <filesystem>
#include <fstream>
#include <vector>
#include <string>

namespace fs = std::filesystem;
using namespace SecureStorage;

// Test counters
static int g_tests_run = 0;
static int g_tests_passed = 0;

#define TEST_ASSERT(cond, msg) \
    do { \
        g_tests_run++; \
        if (cond) { \
            g_tests_passed++; \
            std::cout << "  \033[32m✔ PASS\033[0m: " << msg << "\n"; \
        } else { \
            std::cerr << "  \033[31m✖ FAIL\033[0m: " << msg << " (line " << __LINE__ << ")\n"; \
        } \
    } while(0)

void test_sha256_known_vectors() {
    std::cout << "\n\033[1m[TEST SUITE 1] SHA-256 Cryptographic Hashing Vectors\033[0m\n";

    // NIST Test vector 1: "abc"
    std::string text1 = "abc";
    std::vector<uint8_t> data1(text1.begin(), text1.end());
    std::string hash1 = Crypto::compute_sha256(data1);
    TEST_ASSERT(hash1 == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", "SHA-256 of 'abc'");

    // Empty buffer test
    std::vector<uint8_t> data_empty;
    std::string hash_empty = Crypto::compute_sha256(data_empty);
    TEST_ASSERT(hash_empty == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "SHA-256 of empty string");

    // File hashing test
    std::string temp_file = "test_files/sample_hash_test.txt";
    fs::create_directories("test_files");
    {
        std::ofstream out(temp_file, std::ios::binary);
        out << "abc";
    }
    std::string file_hash = Crypto::compute_file_sha256(temp_file);
    TEST_ASSERT(file_hash == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", "File chunk streaming SHA-256 matches memory calculation");
}

void test_crypto_aes_gcm_and_pbkdf2() {
    std::cout << "\n\033[1m[TEST SUITE 2] PBKDF2 Key Derivation & AES-256-GCM\033[0m\n";

    std::string password = "CorrectHorseBatteryStaple123!";
    std::vector<uint8_t> salt = Crypto::generate_salt();
    TEST_ASSERT(salt.size() == Crypto::PBKDF2_SALT_SIZE, "Generated 16-byte random salt");

    std::vector<uint8_t> key;
    bool kdf_ok = Crypto::derive_key_pbkdf2(password, salt, 10000, key);
    TEST_ASSERT(kdf_ok && key.size() == Crypto::AES_256_KEY_SIZE, "PBKDF2-HMAC-SHA256 derived 256-bit key");

    std::string secret_msg = "Top secret payload: financial balance & confidential records.";
    std::vector<uint8_t> plaintext(secret_msg.begin(), secret_msg.end());
    std::vector<uint8_t> iv = Crypto::generate_iv();
    std::vector<uint8_t> ciphertext, tag;
    std::vector<uint8_t> aad = {'f', 'i', 'l', 'e', '.', 't', 'x', 't'};

    bool enc_ok = Crypto::encrypt_aes_256_gcm(plaintext, key, iv, ciphertext, tag, aad);
    TEST_ASSERT(enc_ok && !ciphertext.empty() && tag.size() == Crypto::AES_GCM_TAG_SIZE, "AES-256-GCM encryption succeeded with 16-byte tag");

    // Decrypt with correct key
    std::vector<uint8_t> decrypted;
    bool dec_ok = Crypto::decrypt_aes_256_gcm(ciphertext, key, iv, tag, decrypted, aad);
    TEST_ASSERT(dec_ok && decrypted == plaintext, "Decryption with correct key restored exact original plaintext");

    // Tamper test 1: Modify ciphertext byte
    std::vector<uint8_t> tampered_ciphertext = ciphertext;
    tampered_ciphertext[0] ^= 0x55;
    std::vector<uint8_t> tampered_dec;
    bool dec_tampered = Crypto::decrypt_aes_256_gcm(tampered_ciphertext, key, iv, tag, tampered_dec, aad);
    TEST_ASSERT(!dec_tampered, "Tampered ciphertext rejected by AES-GCM authentication tag");

    // Tamper test 2: Wrong password
    std::vector<uint8_t> wrong_key;
    Crypto::derive_key_pbkdf2("WrongPassword123!", salt, 10000, wrong_key);
    std::vector<uint8_t> wrong_key_dec;
    bool dec_wrong_key = Crypto::decrypt_aes_256_gcm(ciphertext, wrong_key, iv, tag, wrong_key_dec, aad);
    TEST_ASSERT(!dec_wrong_key, "Decryption with wrong password rejected");
}

void test_vault_end_to_end_flow() {
    std::cout << "\n\033[1m[TEST SUITE 3] End-to-End Vault Workflow (Upload -> Hash -> Retrieve -> Verify)\033[0m\n";

    std::string test_vault_dir = "test_vault";
    fs::remove_all(test_vault_dir);

    StorageVault vault(test_vault_dir);
    TEST_ASSERT(vault.initialize(), "StorageVault initialized in test_vault");

    // Create a sample document
    std::string sample_path = "test_files/confidential_contract.txt";
    std::string contract_content = "CONFIDENTIAL AGREEMENT: Project Pilgrimage Secure Storage System specification.";
    {
        std::ofstream out(sample_path, std::ios::binary);
        out << contract_content;
    }

    std::string expected_hash = Crypto::compute_file_sha256(sample_path);
    std::string password = "VaultMasterPassword2026";

    // 1. Upload & Store
    auto store_res = vault.store_file(sample_path, password, "contract_v1");
    TEST_ASSERT(store_res.success, "File successfully uploaded and encrypted into vault");
    TEST_ASSERT(store_res.original_sha256 == expected_hash, "Vault calculated exact original SHA-256 hash");
    TEST_ASSERT(fs::exists(store_res.encrypted_path), "Encrypted container file exists in vault/files/");

    // Verify catalog contains the record
    auto records = vault.list_files();
    TEST_ASSERT(records.size() == 1, "Catalog has 1 file record");
    TEST_ASSERT(records[0].alias == "contract_v1", "Catalog preserved custom alias");
    TEST_ASSERT(records[0].original_sha256 == expected_hash, "Catalog stored original SHA-256 hash");

    // 2. Retrieve & Verify
    std::string retrieved_path = "retrieved_contract.txt";
    fs::remove(retrieved_path);

    auto ret_res = vault.retrieve_file("contract_v1", retrieved_path, password);
    TEST_ASSERT(ret_res.success, "Vault retrieved and decrypted file");
    TEST_ASSERT(ret_res.integrity_verified, "Retrieve verified that file hasn't changed (hash match)");
    TEST_ASSERT(ret_res.computed_sha256 == expected_hash, "Retrieved file hash matches expected hash exactly");

    // Verify content on disk
    std::ifstream in(retrieved_path, std::ios::binary);
    std::string retrieved_content((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    TEST_ASSERT(retrieved_content == contract_content, "Retrieved file content is byte-for-byte identical to original");

    // 3. Verification Command Tests
    // (a) Internal vault archive verification
    auto v_internal = vault.verify_file("contract_v1", password);
    TEST_ASSERT(v_internal.success && v_internal.hashes_match && v_internal.gcm_tag_valid, "Internal vault archive verified intact");

    // (b) External retrieved file verification (untampered)
    auto v_external = vault.verify_file("contract_v1", "", retrieved_path);
    TEST_ASSERT(v_external.success && v_external.hashes_match, "External retrieved file verified unchanged");

    // (c) Tamper detection on external file!
    {
        std::ofstream tamper(retrieved_path, std::ios::binary | std::ios::app);
        tamper << " [MODIFIED BY ATTACKER]";
    }
    auto v_tampered = vault.verify_file("contract_v1", "", retrieved_path);
    TEST_ASSERT(!v_tampered.success, "Tamper detected on external file: verification rejected altered file");
    TEST_ASSERT(!v_tampered.hashes_match, "Tampered file hash mismatch detected");

    // (d) Wrong password retrieval test
    std::string wrong_out = "wrong_out.txt";
    auto ret_wrong = vault.retrieve_file("contract_v1", wrong_out, "IncorrectPassword");
    TEST_ASSERT(!ret_wrong.success, "Retrieval with incorrect password fails cleanly");
    TEST_ASSERT(!fs::exists(wrong_out), "No output file created when decryption fails");

    // Clean up
    fs::remove(retrieved_path);
}

void test_binary_and_large_file() {
    std::cout << "\n\033[1m[TEST SUITE 4] Binary & Large File Test\033[0m\n";

    std::string test_vault_dir = "test_vault_bin";
    fs::remove_all(test_vault_dir);

    StorageVault vault(test_vault_dir);
    vault.initialize();

    // Generate 512 KB of pseudorandom binary data
    std::string bin_path = "test_files/random_payload.bin";
    size_t bin_size = 512 * 1024;
    std::vector<uint8_t> bin_data(bin_size);
    for (size_t i = 0; i < bin_size; ++i) {
        bin_data[i] = static_cast<uint8_t>((i * 31 + 7) & 0xFF);
    }
    {
        std::ofstream out(bin_path, std::ios::binary);
        out.write(reinterpret_cast<const char*>(bin_data.data()), bin_data.size());
    }

    std::string orig_hash = Crypto::compute_file_sha256(bin_path);
    std::string pwd = "BinaryTestPassphrase!#4";

    auto store_res = vault.store_file(bin_path, pwd, "payload_512k");
    TEST_ASSERT(store_res.success, "512 KB binary file stored & encrypted");
    TEST_ASSERT(store_res.original_sha256 == orig_hash, "512 KB binary file SHA-256 matches");

    std::string ret_path = "retrieved_payload.bin";
    fs::remove(ret_path);
    auto ret_res = vault.retrieve_file("payload_512k", ret_path, pwd);
    TEST_ASSERT(ret_res.success, "512 KB binary file retrieved & decrypted");
    TEST_ASSERT(ret_res.integrity_verified, "512 KB binary file integrity verified");
    TEST_ASSERT(Crypto::compute_file_sha256(ret_path) == orig_hash, "Retrieved binary file SHA-256 matches original");

    // Clean up
    fs::remove(ret_path);
    fs::remove_all(test_vault_dir);
}

int main() {
    std::cout << "\033[36m=========================================================\n";
    std::cout << "  RUNNING SECURE FILE STORAGE SYSTEM COMPREHENSIVE TESTS\n";
    std::cout << "=========================================================\033[0m\n";

    try {
        test_sha256_known_vectors();
        test_crypto_aes_gcm_and_pbkdf2();
        test_vault_end_to_end_flow();
        test_binary_and_large_file();

        std::cout << "\n\033[36m=========================================================\033[0m\n";
        std::cout << "\033[1mTEST SUMMARY: "
                  << g_tests_passed << " / " << g_tests_run << " tests passed.\033[0m\n";

        if (g_tests_passed == g_tests_run) {
            std::cout << "\033[32m✔ ALL TESTS PASSED SUCCESSFULLY!\033[0m\n";
            std::cout << "\033[36m=========================================================\033[0m\n";
            return 0;
        } else {
            std::cerr << "\033[31m✖ SOME TESTS FAILED!\033[0m\n";
            return 1;
        }
    } catch (const std::exception& e) {
        std::cerr << "Test exception caught: " << e.what() << "\n";
        return 1;
    }
}
