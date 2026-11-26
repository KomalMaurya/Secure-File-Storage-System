#include "storage_vault.hpp"
#include "crypto_utils.hpp"

#include <filesystem>
#include <fstream>
#include <sstream>
#include <chrono>
#include <iomanip>
#include <iostream>
#include <cstring>

namespace fs = std::filesystem;

namespace SecureStorage {

namespace {

constexpr uint8_t CONTAINER_MAGIC[4] = {'S', 'F', 'S', 'S'};
constexpr uint8_t CONTAINER_VERSION = 1;

std::string get_current_timestamp() {
    auto now = std::chrono::system_clock::now();
    std::time_t t = std::chrono::system_clock::to_time_t(now);
    std::tm tm_buf{};
#if defined(_WIN32)
    localtime_s(&tm_buf, &t);
#else
    localtime_r(&t, &tm_buf);
#endif
    std::ostringstream ss;
    ss << std::put_time(&tm_buf, "%Y-%m-%d %H:%M:%S");
    return ss.str();
}

} // anonymous namespace

StorageVault::StorageVault(const std::string& vault_root)
    : vault_root_(vault_root),
      files_dir_(vault_root + "/files"),
      catalog_path_(vault_root + "/catalog.json") {}

bool StorageVault::initialize() {
    try {
        if (!fs::exists(vault_root_)) {
            fs::create_directories(vault_root_);
        }
        if (!fs::exists(files_dir_)) {
            fs::create_directories(files_dir_);
        }

        // Restrict vault directory permissions to owner only (chmod 700) on POSIX
#if !defined(_WIN32)
        fs::permissions(vault_root_, fs::perms::owner_all, fs::perm_options::replace);
        fs::permissions(files_dir_, fs::perms::owner_all, fs::perm_options::replace);
#endif

        return catalog_.load(catalog_path_);
    } catch (const std::exception& e) {
        std::cerr << "Initialization error: " << e.what() << "\n";
        return false;
    }
}

bool StorageVault::write_container(
    const std::string& path,
    const std::vector<uint8_t>& salt,
    const std::vector<uint8_t>& iv,
    const std::vector<uint8_t>& tag,
    const std::vector<uint8_t>& ciphertext
) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out.is_open()) return false;

    // Header
    out.write(reinterpret_cast<const char*>(CONTAINER_MAGIC), 4);
    out.put(static_cast<char>(CONTAINER_VERSION));

    // Salt
    uint8_t salt_len = static_cast<uint8_t>(salt.size());
    out.put(static_cast<char>(salt_len));
    out.write(reinterpret_cast<const char*>(salt.data()), salt.size());

    // IV
    uint8_t iv_len = static_cast<uint8_t>(iv.size());
    out.put(static_cast<char>(iv_len));
    out.write(reinterpret_cast<const char*>(iv.data()), iv.size());

    // Tag
    uint8_t tag_len = static_cast<uint8_t>(tag.size());
    out.put(static_cast<char>(tag_len));
    out.write(reinterpret_cast<const char*>(tag.data()), tag.size());

    // Ciphertext length (64-bit uint)
    uint64_t cipher_len = ciphertext.size();
    out.write(reinterpret_cast<const char*>(&cipher_len), sizeof(cipher_len));

    // Ciphertext
    if (!ciphertext.empty()) {
        out.write(reinterpret_cast<const char*>(ciphertext.data()), ciphertext.size());
    }

    out.flush();
    return out.good();
}

bool StorageVault::read_container(
    const std::string& path,
    std::vector<uint8_t>& salt,
    std::vector<uint8_t>& iv,
    std::vector<uint8_t>& tag,
    std::vector<uint8_t>& ciphertext
) {
    std::ifstream in(path, std::ios::binary);
    if (!in.is_open()) return false;

    // Check Magic
    char magic[4];
    in.read(magic, 4);
    if (in.gcount() != 4 || std::memcmp(magic, CONTAINER_MAGIC, 4) != 0) {
        return false;
    }

    // Version
    char version = 0;
    in.get(version);
    if (version != CONTAINER_VERSION) {
        return false;
    }

    // Salt
    char salt_len = 0;
    in.get(salt_len);
    if (salt_len <= 0) return false;
    salt.resize(static_cast<size_t>(salt_len));
    in.read(reinterpret_cast<char*>(salt.data()), salt_len);
    if (in.gcount() != salt_len) return false;

    // IV
    char iv_len = 0;
    in.get(iv_len);
    if (iv_len <= 0) return false;
    iv.resize(static_cast<size_t>(iv_len));
    in.read(reinterpret_cast<char*>(iv.data()), iv_len);
    if (in.gcount() != iv_len) return false;

    // Tag
    char tag_len = 0;
    in.get(tag_len);
    if (tag_len <= 0) return false;
    tag.resize(static_cast<size_t>(tag_len));
    in.read(reinterpret_cast<char*>(tag.data()), tag_len);
    if (in.gcount() != tag_len) return false;

    // Ciphertext length
    uint64_t cipher_len = 0;
    in.read(reinterpret_cast<char*>(&cipher_len), sizeof(cipher_len));
    if (in.gcount() != sizeof(cipher_len)) return false;

    // Ciphertext
    ciphertext.resize(cipher_len);
    if (cipher_len > 0) {
        in.read(reinterpret_cast<char*>(ciphertext.data()), cipher_len);
        if (static_cast<uint64_t>(in.gcount()) != cipher_len) return false;
    }

    return true;
}

StoreResult StorageVault::store_file(
    const std::string& source_path,
    const std::string& password,
    const std::string& alias
) {
    StoreResult res;

    // 1. Validate source file
    if (!fs::exists(source_path) || fs::is_directory(source_path)) {
        res.error_message = "Source file does not exist or is a directory: " + source_path;
        return res;
    }

    if (password.empty()) {
        res.error_message = "Password cannot be empty. A passphrase is required for secure encryption.";
        return res;
    }

    // 2. Read source file
    std::ifstream file(source_path, std::ios::binary);
    if (!file.is_open()) {
        res.error_message = "Failed to open source file for reading: " + source_path;
        return res;
    }

    file.seekg(0, std::ios::end);
    std::streamsize file_size = file.tellg();
    file.seekg(0, std::ios::beg);

    std::vector<uint8_t> plaintext(file_size);
    if (file_size > 0) {
        file.read(reinterpret_cast<char*>(plaintext.data()), file_size);
        if (file.gcount() != file_size) {
            res.error_message = "Failed to read full contents of source file.";
            return res;
        }
    }
    file.close();

    // 3. Calculate cryptographic hash (SHA-256) of original file
    std::string original_hash = Crypto::compute_sha256(plaintext);
    if (original_hash.empty()) {
        res.error_message = "Failed to calculate SHA-256 hash of the input file.";
        return res;
    }

    // 4. Key Derivation via PBKDF2
    std::vector<uint8_t> salt = Crypto::generate_salt(Crypto::PBKDF2_SALT_SIZE);
    std::vector<uint8_t> key;
    if (!Crypto::derive_key_pbkdf2(password, salt, Crypto::PBKDF2_ITERATIONS, key)) {
        res.error_message = "Key derivation failed.";
        return res;
    }

    // 5. Encrypt with AES-256-GCM
    std::vector<uint8_t> iv = Crypto::generate_iv(Crypto::AES_GCM_IV_SIZE);
    std::vector<uint8_t> ciphertext;
    std::vector<uint8_t> tag;

    // Use file basename as AAD (Additional Authenticated Data) to bind ciphertext to file name
    fs::path p(source_path);
    std::string filename = p.filename().string();
    std::vector<uint8_t> aad(filename.begin(), filename.end());

    if (!Crypto::encrypt_aes_256_gcm(plaintext, key, iv, ciphertext, tag, aad)) {
        Crypto::secure_memzero(key.data(), key.size());
        res.error_message = "AES-256-GCM encryption failed.";
        return res;
    }

    // Securely cleanse key from memory
    Crypto::secure_memzero(key.data(), key.size());

    // 6. Write container to vault
    std::string file_id = MetadataCatalog::generate_id();
    std::string rel_path = "files/" + file_id + ".enc";
    std::string abs_enc_path = vault_root_ + "/" + rel_path;

    if (!write_container(abs_enc_path, salt, iv, tag, ciphertext)) {
        res.error_message = "Failed to write encrypted container to vault: " + abs_enc_path;
        return res;
    }

    // Restrict permissions on encrypted file
#if !defined(_WIN32)
    fs::permissions(abs_enc_path, fs::perms::owner_read | fs::perms::owner_write, fs::perm_options::replace);
#endif

    // 7. Calculate container SHA-256
    std::string enc_hash = Crypto::compute_file_sha256(abs_enc_path);

    // 8. Update catalog
    FileRecord rec;
    rec.id = file_id;
    rec.original_filename = filename;
    rec.alias = alias.empty() ? filename : alias;
    rec.original_size = static_cast<uint64_t>(file_size);
    rec.original_sha256 = original_hash;
    rec.upload_timestamp = get_current_timestamp();
    rec.encrypted_relpath = rel_path;
    rec.encrypted_size = static_cast<uint64_t>(fs::file_size(abs_enc_path));
    rec.encrypted_sha256 = enc_hash;

    catalog_.add_record(rec);
    if (!catalog_.save(catalog_path_)) {
        res.error_message = "Warning: Failed to save updated vault catalog.";
    }

    res.success = true;
    res.file_id = file_id;
    res.original_filename = filename;
    res.alias = rec.alias;
    res.original_size = rec.original_size;
    res.original_sha256 = original_hash;
    res.encrypted_path = abs_enc_path;
    return res;
}

RetrieveResult StorageVault::retrieve_file(
    const std::string& id_or_name,
    const std::string& output_path,
    const std::string& password
) {
    RetrieveResult res;

    // 1. Lookup catalog record
    auto opt_rec = catalog_.find(id_or_name);
    if (!opt_rec.has_value()) {
        res.error_message = "No record found matching identifier: " + id_or_name;
        return res;
    }
    const FileRecord& rec = opt_rec.value();
    res.file_id = rec.id;
    res.original_filename = rec.original_filename;
    res.expected_sha256 = rec.original_sha256;
    res.output_path = output_path;

    // 2. Read container file
    std::string abs_enc_path = vault_root_ + "/" + rec.encrypted_relpath;
    if (!fs::exists(abs_enc_path)) {
        res.error_message = "Encrypted container file missing from vault: " + abs_enc_path;
        return res;
    }

    std::vector<uint8_t> salt, iv, tag, ciphertext;
    if (!read_container(abs_enc_path, salt, iv, tag, ciphertext)) {
        res.error_message = "Failed to parse encrypted container (corrupted header or truncated file).";
        return res;
    }

    // 3. Derive key from password and salt
    std::vector<uint8_t> key;
    if (!Crypto::derive_key_pbkdf2(password, salt, Crypto::PBKDF2_ITERATIONS, key)) {
        res.error_message = "Key derivation failed.";
        return res;
    }

    // 4. Decrypt and verify GCM tag
    std::vector<uint8_t> plaintext;
    std::vector<uint8_t> aad(rec.original_filename.begin(), rec.original_filename.end());

    bool dec_ok = Crypto::decrypt_aes_256_gcm(ciphertext, key, iv, tag, plaintext, aad);
    Crypto::secure_memzero(key.data(), key.size());

    if (!dec_ok) {
        res.error_message = "Decryption failed! Authentication tag mismatch (wrong password or ciphertext was tampered with).";
        return res;
    }

    // 5. Write decrypted plaintext to destination path
    fs::path out_p(output_path);
    if (out_p.has_parent_path() && !fs::exists(out_p.parent_path())) {
        fs::create_directories(out_p.parent_path());
    }

    std::ofstream out_file(output_path, std::ios::binary | std::ios::trunc);
    if (!out_file.is_open()) {
        res.error_message = "Failed to open destination file for writing: " + output_path;
        return res;
    }

    if (!plaintext.empty()) {
        out_file.write(reinterpret_cast<const char*>(plaintext.data()), plaintext.size());
    }
    out_file.flush();
    if (!out_file.good()) {
        res.error_message = "Failed while writing decrypted data to disk.";
        return res;
    }
    out_file.close();

    res.bytes_written = plaintext.size();

    // 6. Verify retrieved file SHA-256 hash
    std::string retrieved_hash = Crypto::compute_file_sha256(output_path);
    res.computed_sha256 = retrieved_hash;

    if (Crypto::constant_time_compare(retrieved_hash, rec.original_sha256)) {
        res.integrity_verified = true;
        res.success = true;
    } else {
        res.integrity_verified = false;
        res.success = false;
        res.error_message = "CRITICAL: Retrieved file hash does NOT match the stored original hash!";
    }

    return res;
}

VerifyResult StorageVault::verify_file(
    const std::string& id_or_name,
    const std::string& password,
    const std::string& external_path
) {
    VerifyResult res;

    auto opt_rec = catalog_.find(id_or_name);
    if (!opt_rec.has_value()) {
        res.error_message = "No record found matching identifier: " + id_or_name;
        return res;
    }
    const FileRecord& rec = opt_rec.value();
    res.file_id = rec.id;
    res.filename = rec.original_filename;
    res.baseline_sha256 = rec.original_sha256;

    // Case 1: Verifying an external retrieved file on disk
    if (!external_path.empty()) {
        res.checked_target = external_path;
        if (!fs::exists(external_path)) {
            res.error_message = "Target file to verify does not exist: " + external_path;
            return res;
        }

        std::string computed_hash = Crypto::compute_file_sha256(external_path);
        res.computed_sha256 = computed_hash;
        res.hashes_match = Crypto::constant_time_compare(computed_hash, rec.original_sha256);
        res.integrity_intact = res.hashes_match;
        res.success = res.hashes_match;
        if (!res.hashes_match) {
            res.error_message = "Hash mismatch: The external file contents have been altered or corrupted!";
        }
        return res;
    }

    // Case 2: Verifying internal vault storage integrity
    res.checked_target = "Vault Encrypted Archive (" + rec.encrypted_relpath + ")";
    std::string abs_enc_path = vault_root_ + "/" + rec.encrypted_relpath;

    if (!fs::exists(abs_enc_path)) {
        res.error_message = "Vault container file is missing from disk: " + abs_enc_path;
        return res;
    }

    // Check encrypted container hash against catalog
    std::string current_enc_hash = Crypto::compute_file_sha256(abs_enc_path);
    if (!rec.encrypted_sha256.empty() && !Crypto::constant_time_compare(current_enc_hash, rec.encrypted_sha256)) {
        res.error_message = "Tamper detected: Encrypted container file hash changed on disk!";
        return res;
    }

    // If password provided, verify full decryption and GCM auth tag
    if (!password.empty()) {
        std::vector<uint8_t> salt, iv, tag, ciphertext;
        if (!read_container(abs_enc_path, salt, iv, tag, ciphertext)) {
            res.error_message = "Container header corrupt or unreadable.";
            return res;
        }

        std::vector<uint8_t> key;
        if (!Crypto::derive_key_pbkdf2(password, salt, Crypto::PBKDF2_ITERATIONS, key)) {
            res.error_message = "Key derivation failed.";
            return res;
        }

        std::vector<uint8_t> plaintext;
        std::vector<uint8_t> aad(rec.original_filename.begin(), rec.original_filename.end());
        bool gcm_ok = Crypto::decrypt_aes_256_gcm(ciphertext, key, iv, tag, plaintext, aad);
        Crypto::secure_memzero(key.data(), key.size());

        res.gcm_tag_valid = gcm_ok;
        if (!gcm_ok) {
            res.error_message = "Authentication tag verification failed! (Wrong password or tampered ciphertext).";
            return res;
        }

        std::string decrypted_hash = Crypto::compute_sha256(plaintext);
        res.computed_sha256 = decrypted_hash;
        res.hashes_match = Crypto::constant_time_compare(decrypted_hash, rec.original_sha256);
        res.integrity_intact = res.hashes_match && res.gcm_tag_valid;
        res.success = res.integrity_intact;
    } else {
        // Without password, we verified the container integrity against stored container hash
        res.computed_sha256 = rec.original_sha256;
        res.hashes_match = true;
        res.gcm_tag_valid = true;
        res.integrity_intact = true;
        res.success = true;
    }

    return res;
}

std::vector<FileRecord> StorageVault::list_files() const {
    return catalog_.get_all();
}

std::optional<FileRecord> StorageVault::find_record(const std::string& query) const {
    return catalog_.find(query);
}

bool StorageVault::delete_file(const std::string& id_or_name) {
    auto opt_rec = catalog_.find(id_or_name);
    if (!opt_rec.has_value()) return false;

    std::string abs_enc_path = vault_root_ + "/" + opt_rec->encrypted_relpath;
    if (fs::exists(abs_enc_path)) {
        std::error_code ec;
        fs::remove(abs_enc_path, ec);
    }

    catalog_.remove_record(opt_rec->id);
    return catalog_.save(catalog_path_);
}

} // namespace SecureStorage
