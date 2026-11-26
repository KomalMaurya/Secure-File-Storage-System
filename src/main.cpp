#include "storage_vault.hpp"
#include "cli.hpp"
#include <iostream>

int main(int argc, char* argv[]) {
    try {
        SecureStorage::StorageVault vault("./vault");
        if (!vault.initialize()) {
            std::cerr << "Fatal Error: Failed to initialize secure storage vault.\n";
            return 1;
        }

        SecureStorage::CLI cli(vault);
        return cli.run(argc, argv);
    } catch (const std::exception& e) {
        std::cerr << "Unhandled Exception: " << e.what() << "\n";
        return 1;
    }
}
