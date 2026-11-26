# Secure File Storage & Verification System in C++

A robust, cryptographic C++17 application designed to upload, securely store (encrypt), hash, retrieve (decrypt), and verify the integrity of files.

---

## Features

- **Authenticated Encryption**: Uses **AES-256-GCM** (Galois/Counter Mode) with a 128-bit authentication tag to ensure confidentiality, authenticity, and tamper detection.
- **Strong Key Derivation**: Uses **PBKDF2-HMAC-SHA256** with **100,000 rounds** and a cryptographically secure 16-byte random salt per file.
- **Cryptographic Hashing**: Computes **SHA-256** hashes of original files using chunk-based streaming (supporting arbitrary file sizes).
- **Integrity Verification**:
  - Automatically re-computes SHA-256 upon retrieval and verifies equality with the baseline hash.
  - Constant-time hash comparison (`constant_time_compare`) to prevent timing side-channel attacks.
  - Detects even a 1-bit modification to retrieved files or vault containers.
- **Dual Interface**:
  - **CLI Mode**: Direct commands for scripting and automation (`upload`, `retrieve`, `verify`, `list`, `delete`).
  - **Interactive Terminal UI**: Menu-driven interface with masked passphrase entry (no password echo).
- **Self-Contained Encrypted Containers**: Files stored on disk use a binary container format (`SFSS` v1) with embedded salt, IV, authentication tag, and ciphertext.
- **Zero Third-Party Library Bloat**: Uses standard C++17 and industry-standard OpenSSL (`libcrypto`).

---

## Security Architecture

```
                  ┌────────────────────────┐
                  │    User Source File    │
                  └───────────┬────────────┘
                              │
                    SHA-256   │  Read Bytes
                              ▼
            ┌──────────────────────────────────┐
            │ Original Cryptographic Hash      │  ───► Recorded in Catalog
            └──────────────────────────────────┘
                              │
      Passphrase ──► PBKDF2-HMAC-SHA256 (100k rounds)
                              │
                   256-bit AES Key + 96-bit IV
                              ▼
            ┌──────────────────────────────────┐
            │       AES-256-GCM Encryption     │
            └──────────────────────────────────┘
                              │
                ┌─────────────┴─────────────┐
                ▼                           ▼
        Ciphertext Bytes             16-byte GCM Tag
                │                           │
                └─────────────┬─────────────┘
                              ▼
        ┌───────────────────────────────────────────┐
        │        Binary Container: .enc File        │
        │ [SFSS Magic | Salt | IV | Tag | Cipher]   │
        └───────────────────────────────────────────┘
```

### Encrypted File Container Layout (`.enc`)

| Offset | Field | Length | Description |
|---|---|---|---|
| 0 | Magic Header | 4 bytes | ASCII `'S'`, `'F'`, `'S'`, `'S'` |
| 4 | Format Version | 1 byte | `0x01` |
| 5 | Salt Length | 1 byte | `0x10` (16 bytes) |
| 6 | Salt | 16 bytes | Cryptographically secure random salt |
| 22 | IV Length | 1 byte | `0x0C` (12 bytes) |
| 23 | Initialization Vector | 12 bytes | AES-GCM 96-bit IV / Nonce |
| 35 | Tag Length | 1 byte | `0x10` (16 bytes) |
| 36 | Authentication Tag | 16 bytes | AES-GCM 128-bit integrity tag |
| 52 | Ciphertext Length | 8 bytes | 64-bit uint (Little-Endian) |
| 60 | Ciphertext | N bytes | Encrypted payload |

---

## Project Structure

```
.
├── Makefile                # Build system with OpenSSL auto-detection
├── README.md               # Documentation and usage guide
├── include/
│   ├── crypto_utils.hpp    # OpenSSL EVP encryption, PBKDF2, SHA-256
│   ├── metadata.hpp        # File record catalog and JSON persistence
│   ├── storage_vault.hpp   # Core vault storage engine
│   └── cli.hpp             # CLI argument parsing and interactive UI
├── src/
│   ├── crypto_utils.cpp    # Cryptographic implementations
│   ├── metadata.cpp        # Catalog serializer & parser
│   ├── storage_vault.cpp   # File storage, decryption & verification
│   ├── cli.cpp             # Command-line interface and formatting
│   └── main.cpp            # Application entry point
├── tests/
│   └── test_suite.cpp      # Automated unit and integration test suite
└── vault/                  # Secure storage directory (created on init)
    ├── catalog.json        # Vault metadata index
    └── files/              # Encrypted containers (.enc)
```

---

## Building the Application

### Prerequisites
- Clang++ or G++ supporting **C++17**
- OpenSSL (v1.1+, v3.x, or v4.x)
- `make`

On macOS (via Homebrew):
```bash
brew install openssl
```

### Compile
```bash
make all
```
This produces the executable: `./secure_storage`.

### Run Test Suite
```bash
make test
```
Runs 31 tests covering NIST test vectors, PBKDF2 key derivation, AES-256-GCM encryption/decryption, tamper detection, and end-to-end vault operations.

### Clean
```bash
make clean
```

---

## Usage Guide

### 1. Upload & Store a File Securely
Computes the SHA-256 hash, encrypts the file with AES-256-GCM, and archives it in `./vault/`:

```bash
./secure_storage upload --file confidential.pdf --password "MySecretPassphrase123" --alias "contract"
```
*Note: If `--password` is omitted, the application securely prompts for the passphrase with terminal echo disabled.*

### 2. List Stored Files in Vault
Displays all records with IDs, original filenames, sizes, timestamps, and SHA-256 hashes:

```bash
./secure_storage list
```

### 3. Retrieve & Decrypt a File
Decrypts the file, restores original content, recalculates its SHA-256, and verifies integrity:

```bash
./secure_storage retrieve --id contract --output retrieved_contract.pdf --password "MySecretPassphrase123"
```

### 4. Verify File Integrity
Verify that a retrieved copy on disk or an internal vault archive has not been modified:

```bash
# Verify retrieved external file against baseline hash:
./secure_storage verify --id contract --file retrieved_contract.pdf

# Verify internal vault encrypted archive:
./secure_storage verify --id contract --password "MySecretPassphrase123"
```

If the file is altered even by a single bit, verification fails:
```
✖ VERIFICATION FAILED: Hash mismatch: The external file contents have been altered or corrupted!
```

### 5. Interactive Mode
Run without arguments or pass `interactive`:
```bash
./secure_storage interactive
```
Presents a user-friendly terminal menu:
```
MAIN MENU:
  1. Store / Upload File
  2. Retrieve & Decrypt File
  3. Verify File Integrity (Check Hashes)
  4. List All Stored Files
  5. Delete a Stored File
  6. Exit
```

### 6. Delete a Stored File
Removes the file from the vault and updates the catalog:
```bash
./secure_storage delete --id contract
```
