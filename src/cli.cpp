#include "cli.hpp"
#include "crypto_utils.hpp"

#include <iostream>
#include <iomanip>
#include <sstream>
#include <vector>
#include <filesystem>

#if !defined(_WIN32)
#include <termios.h>
#include <unistd.h>
#endif

namespace fs = std::filesystem;

namespace SecureStorage {

namespace {

// ANSI Color Codes
const std::string RESET   = "\033[0m";
const std::string BOLD    = "\033[1m";
const std::string RED     = "\033[31m";
const std::string GREEN   = "\033[32m";
const std::string YELLOW  = "\033[33m";
const std::string BLUE    = "\033[34m";
const std::string MAGENTA = "\033[35m";
const std::string CYAN    = "\033[36m";
const std::string WHITE   = "\033[37m";

} // anonymous namespace

CLI::CLI(StorageVault& vault) : vault_(vault) {}

std::string CLI::prompt_password(const std::string& prompt, bool confirm) {
    while (true) {
        std::cout << prompt;
        std::cout.flush();

        std::string password;
#if !defined(_WIN32)
        termios old_t{}, new_t{};
        tcgetattr(STDIN_FILENO, &old_t);
        new_t = old_t;
        new_t.c_lflag &= ~(ECHO);
        tcsetattr(STDIN_FILENO, TCSANOW, &new_t);

        std::getline(std::cin, password);

        tcsetattr(STDIN_FILENO, TCSANOW, &old_t);
        std::cout << "\n";
#else
        std::getline(std::cin, password);
#endif

        if (password.empty()) {
            std::cout << RED << "Password cannot be empty. Please try again." << RESET << "\n";
            continue;
        }

        if (!confirm) {
            return password;
        }

        std::cout << "Confirm passphrase: ";
        std::cout.flush();

        std::string confirm_pwd;
#if !defined(_WIN32)
        tcsetattr(STDIN_FILENO, TCSANOW, &new_t);
        std::getline(std::cin, confirm_pwd);
        tcsetattr(STDIN_FILENO, TCSANOW, &old_t);
        std::cout << "\n";
#else
        std::getline(std::cin, confirm_pwd);
#endif

        if (password == confirm_pwd) {
            return password;
        } else {
            std::cout << RED << "Passphrases do not match. Please try again." << RESET << "\n";
        }
    }
}

void CLI::print_banner() const {
    std::cout << CYAN << BOLD;
    std::cout << "╔═══════════════════════════════════════════════════════════════════╗\n";
    std::cout << "║            SECURE FILE STORAGE & INTEGRITY SYSTEM                ║\n";
    std::cout << "║           AES-256-GCM Encryption  •  SHA-256 Hashing            ║\n";
    std::cout << "╚═══════════════════════════════════════════════════════════════════╝\n";
    std::cout << RESET;
}

void CLI::print_help(const char* program_name) const {
    print_banner();
    std::cout << BOLD << "USAGE:" << RESET << "\n";
    std::cout << "  " << program_name << " [COMMAND] [OPTIONS]\n\n";

    std::cout << BOLD << "COMMANDS:" << RESET << "\n";
    std::cout << "  " << GREEN << "upload" << RESET << "   Store a file securely with AES-256-GCM and SHA-256\n";
    std::cout << "           Options: -f, --file <path>       (Required: input file path)\n";
    std::cout << "                    -p, --password <pwd>    (Optional: prompt if omitted)\n";
    std::cout << "                    -a, --alias <name>      (Optional: custom file alias)\n\n";

    std::cout << "  " << GREEN << "retrieve" << RESET << " Retrieve & decrypt a file, verifying hash integrity\n";
    std::cout << "           Options: -i, --id <id_or_name>   (Required: File ID or alias)\n";
    std::cout << "                    -o, --output <path>     (Required: destination output path)\n";
    std::cout << "                    -p, --password <pwd>    (Optional: prompt if omitted)\n\n";

    std::cout << "  " << GREEN << "verify" << RESET << "   Verify that a retrieved or archived file has not changed\n";
    std::cout << "           Options: -i, --id <id_or_name>   (Required: File ID or alias)\n";
    std::cout << "                    -f, --file <path>       (Optional: verify external file copy)\n";
    std::cout << "                    -p, --password <pwd>    (Optional: for vault decrypt test)\n\n";

    std::cout << "  " << GREEN << "list" << RESET << "     List all stored files with their hashes, sizes, and IDs\n\n";

    std::cout << "  " << GREEN << "delete" << RESET << "   Remove a file from the vault and catalog\n";
    std::cout << "           Options: -i, --id <id_or_name>   (Required: File ID or alias)\n\n";

    std::cout << "  " << GREEN << "interactive" << RESET << " Launch the interactive terminal menu\n\n";

    std::cout << BOLD << "EXAMPLES:" << RESET << "\n";
    std::cout << "  " << program_name << " upload -f document.pdf\n";
    std::cout << "  " << program_name << " list\n";
    std::cout << "  " << program_name << " retrieve -i file_6789abcd_1234 -o retrieved_doc.pdf\n";
    std::cout << "  " << program_name << " verify -i file_6789abcd_1234 -f retrieved_doc.pdf\n";
    std::cout << "\n";
}

void CLI::print_file_table(const std::vector<FileRecord>& records) const {
    if (records.empty()) {
        std::cout << YELLOW << "No files are currently stored in the vault." << RESET << "\n";
        return;
    }

    std::cout << "\n" << BOLD << "STORED FILES IN VAULT (" << records.size() << "):" << RESET << "\n";
    std::cout << std::string(105, '-') << "\n";
    std::cout << std::left 
              << std::setw(24) << "ID"
              << std::setw(20) << "Filename"
              << std::setw(12) << "Size"
              << std::setw(20) << "Upload Date"
              << "SHA-256 Hash" << "\n";
    std::cout << std::string(105, '-') << "\n";

    for (const auto& r : records) {
        std::string short_hash = r.original_sha256.length() > 24 
            ? r.original_sha256.substr(0, 10) + "..." + r.original_sha256.substr(r.original_sha256.length() - 10)
            : r.original_sha256;

        std::string fname = r.original_filename;
        if (fname.length() > 18) fname = fname.substr(0, 15) + "...";

        std::string id_col = r.id;
        if (id_col.length() < 24) id_col.append(24 - id_col.length(), ' ');

        std::string fname_col = fname;
        if (fname_col.length() < 20) fname_col.append(20 - fname_col.length(), ' ');

        std::string size_col = MetadataCatalog::format_size(r.original_size);
        if (size_col.length() < 12) size_col.append(12 - size_col.length(), ' ');

        std::string date_col = r.upload_timestamp;
        if (date_col.length() < 20) date_col.append(20 - date_col.length(), ' ');

        std::cout << CYAN << id_col << RESET
                  << fname_col
                  << size_col
                  << date_col
                  << YELLOW << short_hash << RESET << "\n";
    }
    std::cout << std::string(105, '-') << "\n\n";
}

int CLI::handle_upload(const std::string& file_path, const std::string& password_arg, const std::string& alias) {
    if (file_path.empty()) {
        std::cerr << RED << "Error: Missing required argument --file (-f)." << RESET << "\n";
        return 1;
    }

    if (!fs::exists(file_path)) {
        std::cerr << RED << "Error: File not found: " << file_path << RESET << "\n";
        return 1;
    }

    std::string password = password_arg;
    if (password.empty()) {
        std::cout << CYAN << "Encrypting '" << file_path << "' with AES-256-GCM." << RESET << "\n";
        password = prompt_password("Enter encryption passphrase: ", true);
    }

    std::cout << "\n" << BLUE << "[1/4] Calculating cryptographic hash (SHA-256)..." << RESET << "\n";
    std::string preview_hash = Crypto::compute_file_sha256(file_path);
    std::cout << "      Original SHA-256: " << YELLOW << BOLD << preview_hash << RESET << "\n";

    std::cout << BLUE << "[2/4] Deriving 256-bit AES key via PBKDF2 (100,000 iterations)..." << RESET << "\n";
    std::cout << BLUE << "[3/4] Encrypting with AES-256-GCM (Authenticated Encryption)..." << RESET << "\n";

    auto result = vault_.store_file(file_path, password, alias);
    if (!result.success) {
        std::cerr << RED << "Upload failed: " << result.error_message << RESET << "\n";
        return 1;
    }

    std::cout << BLUE << "[4/4] Writing encrypted container and updating catalog..." << RESET << "\n\n";

    std::cout << GREEN << BOLD << "✔ FILE SUCCESSFULLY UPLOADED & STORED SECURELY" << RESET << "\n";
    std::cout << "─────────────────────────────────────────────────────────────\n";
    std::cout << "  " << BOLD << "File ID:          " << RESET << CYAN << result.file_id << RESET << "\n";
    std::cout << "  " << BOLD << "Filename:         " << RESET << result.original_filename << "\n";
    if (!result.alias.empty() && result.alias != result.original_filename) {
        std::cout << "  " << BOLD << "Alias:            " << RESET << result.alias << "\n";
    }
    std::cout << "  " << BOLD << "Original Size:    " << RESET << MetadataCatalog::format_size(result.original_size) << "\n";
    std::cout << "  " << BOLD << "Calculated Hash:  " << RESET << YELLOW << BOLD << result.original_sha256 << RESET << "\n";
    std::cout << "  " << BOLD << "Vault Location:   " << RESET << result.encrypted_path << "\n";
    std::cout << "─────────────────────────────────────────────────────────────\n\n";

    return 0;
}

int CLI::handle_retrieve(const std::string& id_or_name, const std::string& output_path, const std::string& password_arg) {
    if (id_or_name.empty()) {
        std::cerr << RED << "Error: Missing required argument --id (-i)." << RESET << "\n";
        return 1;
    }
    if (output_path.empty()) {
        std::cerr << RED << "Error: Missing required argument --output (-o)." << RESET << "\n";
        return 1;
    }

    std::string password = password_arg;
    if (password.empty()) {
        password = prompt_password("Enter decryption passphrase: ", false);
    }

    std::cout << "\n" << BLUE << "[1/4] Locating file in secure vault..." << RESET << "\n";
    std::cout << BLUE << "[2/4] Parsing encrypted container & deriving key..." << RESET << "\n";
    std::cout << BLUE << "[3/4] Decrypting AES-256-GCM & verifying authentication tag..." << RESET << "\n";

    auto result = vault_.retrieve_file(id_or_name, output_path, password);
    if (!result.success) {
        std::cerr << "\n" << RED << BOLD << "✖ RETRIEVAL FAILED: " << result.error_message << RESET << "\n\n";
        return 1;
    }

    std::cout << BLUE << "[4/4] Recalculating cryptographic hash on retrieved file..." << RESET << "\n\n";

    std::cout << GREEN << BOLD << "✔ FILE RETRIEVED AND INTEGRITY VERIFIED" << RESET << "\n";
    std::cout << "─────────────────────────────────────────────────────────────\n";
    std::cout << "  " << BOLD << "File ID:          " << RESET << CYAN << result.file_id << RESET << "\n";
    std::cout << "  " << BOLD << "Destination:      " << RESET << result.output_path << "\n";
    std::cout << "  " << BOLD << "Bytes Written:    " << RESET << MetadataCatalog::format_size(result.bytes_written) << "\n";
    std::cout << "  " << BOLD << "Original Hash:    " << RESET << YELLOW << result.expected_sha256 << RESET << "\n";
    std::cout << "  " << BOLD << "Retrieved Hash:   " << RESET << YELLOW << result.computed_sha256 << RESET << "\n";
    std::cout << "  " << BOLD << "Integrity Match:  " << RESET << GREEN << BOLD << "✔ MATCH - FILE UNCHANGED" << RESET << "\n";
    std::cout << "─────────────────────────────────────────────────────────────\n\n";

    return 0;
}

int CLI::handle_verify(const std::string& id_or_name, const std::string& external_file, const std::string& password_arg) {
    if (id_or_name.empty()) {
        std::cerr << RED << "Error: Missing required argument --id (-i)." << RESET << "\n";
        return 1;
    }

    std::cout << "\n" << BLUE << "Starting integrity verification..." << RESET << "\n";

    auto result = vault_.verify_file(id_or_name, password_arg, external_file);
    if (!result.success) {
        std::cerr << RED << BOLD << "✖ VERIFICATION FAILED: " << result.error_message << RESET << "\n\n";
        return 1;
    }

    std::cout << GREEN << BOLD << "✔ INTEGRITY CHECK PASSED" << RESET << "\n";
    std::cout << "─────────────────────────────────────────────────────────────\n";
    std::cout << "  " << BOLD << "File ID:          " << RESET << CYAN << result.file_id << RESET << "\n";
    std::cout << "  " << BOLD << "Filename:         " << RESET << result.filename << "\n";
    std::cout << "  " << BOLD << "Target Checked:   " << RESET << result.checked_target << "\n";
    std::cout << "  " << BOLD << "Baseline SHA-256: " << RESET << YELLOW << result.baseline_sha256 << RESET << "\n";
    std::cout << "  " << BOLD << "Computed SHA-256: " << RESET << YELLOW << result.computed_sha256 << RESET << "\n";
    std::cout << "  " << BOLD << "Hash Match:       " << RESET << (result.hashes_match ? (GREEN + "✔ YES") : (RED + "✖ NO")) << RESET << "\n";
    std::cout << "  " << BOLD << "Integrity State:  " << RESET << GREEN << BOLD << "VERIFIED (0 Changes Detected)" << RESET << "\n";
    std::cout << "─────────────────────────────────────────────────────────────\n\n";

    return 0;
}

int CLI::handle_list() {
    auto records = vault_.list_files();
    print_file_table(records);
    return 0;
}

int CLI::handle_delete(const std::string& id_or_name) {
    if (id_or_name.empty()) {
        std::cerr << RED << "Error: Missing required argument --id (-i)." << RESET << "\n";
        return 1;
    }

    if (vault_.delete_file(id_or_name)) {
        std::cout << GREEN << "Successfully deleted record and encrypted file: " << id_or_name << RESET << "\n";
        return 0;
    } else {
        std::cerr << RED << "Failed to delete record: " << id_or_name << " (Not found)" << RESET << "\n";
        return 1;
    }
}

void CLI::run_interactive() {
    print_banner();

    while (true) {
        std::cout << BOLD << "MAIN MENU:" << RESET << "\n";
        std::cout << "  " << GREEN << "1." << RESET << " Store / Upload File\n";
        std::cout << "  " << GREEN << "2." << RESET << " Retrieve & Decrypt File\n";
        std::cout << "  " << GREEN << "3." << RESET << " Verify File Integrity (Check Hashes)\n";
        std::cout << "  " << GREEN << "4." << RESET << " List All Stored Files\n";
        std::cout << "  " << GREEN << "5." << RESET << " Delete a Stored File\n";
        std::cout << "  " << RED   << "6." << RESET << " Exit\n\n";
        std::cout << "Select option [1-6]: ";
        std::cout.flush();

        std::string choice;
        if (!std::getline(std::cin, choice)) break;

        if (choice == "1") {
            std::cout << "\nEnter path to file to upload: ";
            std::string path;
            std::getline(std::cin, path);
            if (path.empty()) continue;

            std::cout << "Enter optional alias (press Enter to use original filename): ";
            std::string alias;
            std::getline(std::cin, alias);

            std::string pwd = prompt_password("Enter encryption passphrase: ", true);
            handle_upload(path, pwd, alias);
        } else if (choice == "2") {
            handle_list();
            std::cout << "Enter File ID or Name to retrieve: ";
            std::string id;
            std::getline(std::cin, id);
            if (id.empty()) continue;

            auto rec = vault_.find_record(id);
            std::string default_out = rec.has_value() ? "retrieved_" + rec->original_filename : "retrieved_output.dat";
            std::cout << "Enter destination path [Default: " << default_out << "]: ";
            std::string out_path;
            std::getline(std::cin, out_path);
            if (out_path.empty()) out_path = default_out;

            std::string pwd = prompt_password("Enter decryption passphrase: ", false);
            handle_retrieve(id, out_path, pwd);
        } else if (choice == "3") {
            handle_list();
            std::cout << "Enter File ID or Name to verify: ";
            std::string id;
            std::getline(std::cin, id);
            if (id.empty()) continue;

            std::cout << "Enter path to retrieved file on disk (or press Enter to verify vault archive directly): ";
            std::string ext_path;
            std::getline(std::cin, ext_path);

            std::string pwd;
            if (ext_path.empty()) {
                pwd = prompt_password("Enter encryption passphrase (for internal vault decrypt test, or Enter to skip): ", false);
            }
            handle_verify(id, ext_path, pwd);
        } else if (choice == "4") {
            handle_list();
        } else if (choice == "5") {
            handle_list();
            std::cout << "Enter File ID or Name to delete: ";
            std::string id;
            std::getline(std::cin, id);
            if (!id.empty()) {
                handle_delete(id);
            }
        } else if (choice == "6" || choice == "exit" || choice == "quit") {
            std::cout << CYAN << "Goodbye!\n" << RESET;
            break;
        } else {
            std::cout << YELLOW << "Invalid choice. Please select 1-6.\n" << RESET;
        }
    }
}

int CLI::run(int argc, char* argv[]) {
    if (argc < 2) {
        run_interactive();
        return 0;
    }

    std::string command = argv[1];

    if (command == "--help" || command == "-h" || command == "help") {
        print_help(argv[0]);
        return 0;
    }

    if (command == "interactive" || command == "--interactive" || command == "-i") {
        run_interactive();
        return 0;
    }

    if (command == "list") {
        return handle_list();
    }

    std::string file_arg;
    std::string id_arg;
    std::string output_arg;
    std::string password_arg;
    std::string alias_arg;

    for (int i = 2; i < argc; ++i) {
        std::string arg = argv[i];
        if ((arg == "-f" || arg == "--file") && i + 1 < argc) {
            file_arg = argv[++i];
        } else if ((arg == "-i" || arg == "--id") && i + 1 < argc) {
            id_arg = argv[++i];
        } else if ((arg == "-o" || arg == "--output") && i + 1 < argc) {
            output_arg = argv[++i];
        } else if ((arg == "-p" || arg == "--password") && i + 1 < argc) {
            password_arg = argv[++i];
        } else if ((arg == "-a" || arg == "--alias") && i + 1 < argc) {
            alias_arg = argv[++i];
        }
    }

    if (command == "upload" || command == "store") {
        return handle_upload(file_arg, password_arg, alias_arg);
    } else if (command == "retrieve" || command == "download") {
        return handle_retrieve(id_arg, output_arg, password_arg);
    } else if (command == "verify") {
        return handle_verify(id_arg, file_arg, password_arg);
    } else if (command == "delete" || command == "remove") {
        return handle_delete(id_arg);
    } else {
        std::cerr << RED << "Unknown command: " << command << RESET << "\n";
        print_help(argv[0]);
        return 1;
    }
}

} // namespace SecureStorage
