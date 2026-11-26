#pragma once

#include <string>
#include <vector>
#include <optional>
#include <cstdint>

namespace SecureStorage {

struct FileRecord {
    std::string id;
    std::string original_filename;
    std::string alias;
    uint64_t original_size = 0;
    std::string original_sha256;
    std::string upload_timestamp;
    std::string encrypted_relpath;
    uint64_t encrypted_size = 0;
    std::string encrypted_sha256;
};

class MetadataCatalog {
public:
    MetadataCatalog() = default;

    /**
     * Loads the catalog from disk.
     * Returns true if loaded successfully (or if file doesn't exist yet, returns true and initializes empty).
     */
    bool load(const std::string& catalog_path);

    /**
     * Saves the catalog to disk as formatted JSON.
     */
    bool save(const std::string& catalog_path) const;

    /**
     * Adds or updates a file record.
     */
    void add_record(const FileRecord& record);

    /**
     * Removes a record by ID or alias.
     */
    bool remove_record(const std::string& id_or_alias);

    /**
     * Finds a record by exact ID, or alias, or original filename.
     */
    std::optional<FileRecord> find(const std::string& query) const;

    /**
     * Returns all records currently in the catalog.
     */
    const std::vector<FileRecord>& get_all() const { return records_; }

    /**
     * Generates a unique record ID.
     */
    static std::string generate_id();

    /**
     * Formats bytes into human-readable string (e.g. 1.25 MB).
     */
    static std::string format_size(uint64_t bytes);

private:
    std::vector<FileRecord> records_;
};

} // namespace SecureStorage
