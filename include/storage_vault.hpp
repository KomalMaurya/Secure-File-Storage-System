#pragma once

#include "metadata.hpp"
#include <string>
#include <vector>
#include <memory>

namespace SecureStorage {

struct StoreResult {
    bool success = false;
    std::string file_id;
    std::string original_filename;
    std::string alias;
    uint64_t original_size = 0;
    std::string original_sha256;
    std::string encrypted_path;
    std::string error_message;
};

struct RetrieveResult {
    bool success = false;
    std::string file_id;
    std::string original_filename;
    std::string output_path;
    uint64_t bytes_written = 0;
    std::string expected_sha256;
    std::string computed_sha256;
    bool integrity_verified = false;
    std::string error_message;
};

struct VerifyResult {
    bool success = false;
    std::string file_id;
    std::string filename;
    std::string checked_target; // e.g. "Vault Archive" or external file path
    std::string baseline_sha256;
    std::string computed_sha256;
    bool hashes_match = false;
    bool gcm_tag_valid = false;
    bool integrity_intact = false;
    std::string error_message;
};

class StorageVault {
public:
    explicit StorageVault(const std::string& vault_root = "./vault");
    ~StorageVault() = default;

    /**
     * Initializes vault directory layout and loads catalog.
     */
    bool initialize();

    /**
     * Securely stores an uploaded file.
     * Computes SHA-256, encrypts with AES-256-GCM using PBKDF2-derived key, writes encrypted container, updates catalog.
     */
    StoreResult store_file(
        const std::string& source_path,
        const std::string& password,
        const std::string& alias = ""
    );

    /**
     * Retrieves an encrypted file, decrypts it, writes to output_path, and verifies SHA-256 integrity against baseline.
     */
    RetrieveResult retrieve_file(
        const std::string& id_or_name,
        const std::string& output_path,
        const std::string& password
    );

    /**
     * Verifies that the file hasn't changed.
     * If external_path is empty: verifies the internal vault container integrity & GCM auth tag.
     * If external_path is non-empty: verifies that the external file on disk matches the baseline SHA-256 hash.
     */
    VerifyResult verify_file(
        const std::string& id_or_name,
        const std::string& password = "",
        const std::string& external_path = ""
    );

    /**
     * Lists all files currently stored in the vault.
     */
    std::vector<FileRecord> list_files() const;

    /**
     * Deletes a file from the vault (both encrypted container and catalog record).
     */
    bool delete_file(const std::string& id_or_name);

    /**
     * Finds a record by ID, alias, or original filename.
     */
    std::optional<FileRecord> find_record(const std::string& query) const;

    std::string get_vault_root() const { return vault_root_; }

private:
    std::string vault_root_;
    std::string files_dir_;
    std::string catalog_path_;
    MetadataCatalog catalog_;

    bool write_container(
        const std::string& path,
        const std::vector<uint8_t>& salt,
        const std::vector<uint8_t>& iv,
        const std::vector<uint8_t>& tag,
        const std::vector<uint8_t>& ciphertext
    );

    bool read_container(
        const std::string& path,
        std::vector<uint8_t>& salt,
        std::vector<uint8_t>& iv,
        std::vector<uint8_t>& tag,
        std::vector<uint8_t>& ciphertext
    );
};

} // namespace SecureStorage
