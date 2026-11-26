#pragma once

#include "storage_vault.hpp"
#include <string>
#include <vector>

namespace SecureStorage {

class CLI {
public:
    explicit CLI(StorageVault& vault);

    /**
     * Entry point to parse command-line arguments.
     * Returns process exit code (0 = success, non-zero = failure).
     */
    int run(int argc, char* argv[]);

    /**
     * Runs the interactive terminal UI.
     */
    void run_interactive();

    /**
     * Securely prompts for a password with echo disabled.
     */
    static std::string prompt_password(const std::string& prompt, bool confirm = false);

private:
    StorageVault& vault_;

    // Command handlers
    int handle_upload(const std::string& file_path, const std::string& password, const std::string& alias);
    int handle_retrieve(const std::string& id_or_name, const std::string& output_path, const std::string& password);
    int handle_verify(const std::string& id_or_name, const std::string& external_file, const std::string& password);
    int handle_list();
    int handle_delete(const std::string& id_or_name);

    void print_banner() const;
    void print_help(const char* program_name) const;
    void print_file_table(const std::vector<FileRecord>& records) const;
};

} // namespace SecureStorage
