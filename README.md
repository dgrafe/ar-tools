# ar-tools

C++ tooling for the [Arweave](https://arweave.org) blockchain, engineered for
bit-level compatibility with the Arweave ecosystem (arweave-js, ardrive,
js-human-crypto-keys).

## Project Goals

`ar-tools` provides a C++ library (`libartools`) and three command-line
utilities (`ar-wallet`, `ar-drive`, `ar-fuse`) that interoperate with the
Arweave ecosystem:

- **Arweave/ArDrive compatibility**: Wallet keys derived from BIP-39 mnemonics
  are **bit-compatible** with `ipfs-shipyard/js-human-crypto-keys`, the
  reference implementation of the Arweave ecosystem. The same mnemonic always
  yields the same RSA key and therefore the same wallet address.
- **Deterministic key derivation**: The RSA key is derived as a pure function
  of the BIP-39 root seed (HMAC-DRBG per SP 800-90A plus the forge PRIMEINC
  prime sweep), rather than through OpenSSL's own key generation.
- **Wallet formats**: PEM (PKCS#8/PKCS#1) and JWK (RFC 7517) are supported and
  mutually convertible.
- **Network access**: TLS client for requests to Arweave gateways (balance
  queries, transaction anchors, transaction prices, token transfers).
- **Turbo payments**: top up ArDrive Turbo credits by converting AR
  (`top-up-turbo`) or by claiming a crypto payment sent to one of the Turbo
  payment service's receive addresses (`claim-payment`). The receive
  addresses are queried dynamically (`payment-addresses`).
- **ArFS read path**: list drives, inspect drive metadata, list files and
  folders, download and decrypt file data, and sync a drive's state to a local
  cache. Reads are accelerated by persisted drive-state and snapshot caches
  shared between `ar-drive` and `ar-fuse`.
- **ArFS write path**: create public and private drives and upload their
  metadata to the ArDrive Turbo service as ANS-104 DataItems.
- **FUSE filesystem (`ar-fuse`)**: a first-class design goal, not an
  afterthought. `ar-fuse` mounts an ArFS drive as a local filesystem so you can
  browse, read, and write a drive with ordinary tools (`ls`, `cat`, `cp`,
  `mkdir`). It shares the read/write path and caches with `ar-drive`, so the
  CLI and the filesystem behave identically.

## Project Structure

```
ar-tools/
├── CMakeLists.txt              # CMake build configuration
├── LICENSE                     # GPL-3.0 license
├── README.md
├── docs/                       # User and library documentation
│   ├── ar-wallet.md
│   ├── ar-drive.md
│   ├── ar-fuse.md
│   └── library.md
├── ar-wallet/
│   ├── main.cpp                # ar-wallet CLI dispatch
│   ├── Usage.{h,cpp}           # usage/help text
│   ├── Commands.h              # command handler declarations
│   ├── WalletCommands.cpp      # balance/send/top-up/payment commands
│   └── KeyCommands.cpp         # key creation/conversion commands
├── ar-drive/
│   ├── main.cpp                # ar-drive CLI dispatch
│   ├── Usage.{h,cpp}           # usage/help text
│   ├── Common.{h,cpp}          # shared options, gateway and drive helpers
│   ├── Commands.h              # command handler declarations
│   ├── DriveCommands.cpp       # read/sync commands
│   └── WriteCommands.cpp       # create/upload/rename/move commands
├── ar-fuse/
│   ├── main.cpp                # ar-fuse CLI and mount lifecycle
│   ├── FuseContext.h           # shared filesystem state
│   ├── FuseOps.{h,cpp}         # FUSE callbacks and operations table
├── libartools/
│   ├── inc/                    # Public headers
│   │   ├── Error.h             # ErrorCode + Result<T> (std::expected)
│   │   ├── cli/                # Shared CLI helpers (options, secrets, wallet loading)
│   │   ├── crypto/
│   │   │   ├── aesctr.h        # AES-256-CTR encryption/decryption (ArFS)
│   │   │   ├── aesgcm.h        # AES-256-GCM encryption/decryption
│   │   │   ├── argon2id_v1.h   # Argon2id password stretching (ArFS v0.16)
│   │   │   ├── base64.h        # Base64 encoding
│   │   │   ├── base64url.h     # Base64url encoding (RFC 7515)
│   │   │   ├── bip39.h         # BIP-39 mnemonics + deterministic RSA derivation
│   │   │   ├── deep_hash.h     # Arweave deepHash (SHA-384 merkle root)
│   │   │   ├── hkdf.h          # HKDF-SHA256 key derivation (RFC 5869)
│   │   │   ├── jwk.h           # JWK import/export
│   │   │   ├── pem.h           # PEM import/export, RSA-PSS signing/verification
│   │   │   ├── sha256.h        # SHA-256 hashing
│   │   │   └── sha384.h        # SHA-384 hashing
│   │   ├── arfs/
│   │   │   ├── ANS104.h        # ANS-104 DataItem format (Avro tags, signature data)
│   │   │   ├── ArfsWriter.h    # ArFS write path (create drives, upload to Turbo)
│   │   │   ├── DataItem.h      # ANS-104 DataItem creation, signing, serialization
│   │   │   ├── DriveCache.h    # Shared drive-state + snapshot cache helper
│   │   │   ├── DriveKey.h      # ArFS drive key derivation (HKDF + argon2id-v1)
│   │   │   ├── DriveKeyVersions.h # ArFS v0.17 drive key versions (key ring)
│   │   │   ├── DriveReader.h   # ArFS drive reading/sync + file data decryption
│   │   │   ├── DriveStateCache.h # Persisted drive state cache (JSON)
│   │   │   ├── Drives.h        # ArFS drive listing + private drive decryption
│   │   │   ├── Entities.h      # ArFS entity structs (drive, folder, file)
│   │   │   ├── Metadata.h      # ArFS metadata JSON serialization
│   │   │   ├── Revisions.h     # ArFS entity revisions
│   │   │   ├── Snapshot.h      # ArFS snapshot parsing + in-memory cache
│   │   │   ├── Tags.h          # ArFS tag name constants
│   │   │   ├── TurboUpload.h   # ANS-104 DataItem upload to Turbo
│   │   │   └── UUID.h          # UUID v4 generation/validation
│   │   ├── protocol/
│   │   │   ├── ClaimPayment.h          # Claim a crypto payment to Turbo
│   │   │   ├── GetBalance.h            # Balance query via the Arweave gateway
│   │   │   ├── GetPaymentAddresses.h   # Turbo crypto receive addresses
│   │   │   ├── GetPrice.h              # Transaction price (fee) query
│   │   │   ├── GetTurboBalance.h       # ArDrive Turbo (winc) balance query
│   │   │   ├── GetTxAnchor.h           # Transaction anchor query
│   │   │   ├── TopUpTurbo.h            # Top up Turbo credits with AR
│   │   │   └── Transaction.h           # Signed v2 token-transfer transaction
│   │   ├── transport/
│   │   │   └── TLSClient.h     # TLS client (OpenSSL)
│   │   ├── types.h             # Shared type definitions
│   │   └── wallet.h            # Wallet abstraction (address, balance, signing)
│   └── src/                    # Implementations (mirrors inc/)
└── tests/                      # GoogleTest unit tests
    ├── BASE64_tests.cpp
    ├── BASE64url_tests.cpp
    ├── BIP39_tests.cpp
    ├── Crypto_tests.cpp
    ├── PEM_tests.cpp
    ├── Protocol_tests.cpp
    ├── SHA256_tests.cpp
    ├── SHA384_tests.cpp
    ├── Transaction_tests.cpp
    ├── WalletRecovery_tests.cpp
    ├── ArfsMetadata_tests.cpp      # ArFS UUID, tags, entities, metadata JSON
    ├── ArfsDriveReader_tests.cpp   # ArFS DriveReader (query, parse, state)
    ├── ArfsSnapshot_tests.cpp      # ArFS snapshot parsing + cache
    ├── ArfsCrypto_tests.cpp        # ArFS AES-CTR + argon2id-v1
    ├── ArfsDriveKey_tests.cpp      # ArFS drive key derivation (known-answer)
    ├── ArfsDriveStateCache_tests.cpp # Drive state cache serialization
    ├── ArfsDataItem_tests.cpp      # ANS-104 DataItem creation, signing, format
    ├── Error_tests.cpp             # Result<T> + CLI exit-code mapping
    └── main.cpp
```

## Dependencies

| Dependency | Purpose | Notes |
|---|---|---|
| **CMake ≥ 3.25** | Build system | |
| **C++23 compiler** | Language standard (`std::expected`) | tested with GCC 15 / Clang 21 |
| **OpenSSL >= 3.0 (libssl-dev)** | Cryptography (RSA, SHA-256, HMAC, TLS) | `find_package(OpenSSL 3.0 REQUIRED)` |
| **GoogleTest (libgtest-dev)** | Unit tests | `find_package(GTest REQUIRED)` |
| **RapidJSON (rapidjson-dev)** | JSON parsing (JWK, ArFS metadata, GraphQL, caches) | header-only; system package preferred, otherwise FetchContent (pinned commit) |
| **libargon2 (libargon2-dev)** | Argon2id password stretching (ArFS v0.16) | found via pkg-config or `find_library` |
| **FUSE3 (libfuse3-dev)** | FUSE filesystem for `ar-fuse` (optional) | only built when FUSE3 is available |
| **clang-tidy** | Static analysis (optional) | POSIX/Windows; use with Ninja or Makefiles generator |
| **cppcheck** | Static analysis (optional) | POSIX/Windows; use with Ninja or Makefiles generator |

## Building

```bash
# Configure (once)
cmake -S . -B build

# Build
cmake --build build -j$(nproc)

# Run unit tests
cd build && ctest --output-on-failure
```

> **Note**: If RapidJSON is not installed as a system package, CMake fetches a
> pinned RapidJSON commit via FetchContent and exposes only its headers (no
> subdirectory build, no install step). The pinned commit is newer than v1.1.0
> because v1.1.0 does not compile with C++23.

The build artifacts are placed in `build/`:
- `build/libartools.so` – the library
- `build/ar-wallet` – the wallet CLI utility
- `build/ar-drive` – the ArFS drives CLI utility
- `build/ar-fuse` – the FUSE filesystem CLI utility (only when FUSE3 is available)
- `build/tests/ar-test` – the test binary

### Static analysis (clang-tidy + cppcheck)

`clang-tidy` and `cppcheck` are integrated into the build for both POSIX and
Windows targets. CMake's clang-tidy/cppcheck integration requires **Ninja** or
a **Makefiles** generator (the Visual Studio and Xcode generators are not
supported by CMake for these tools; on Windows use `-G Ninja`, e.g. from a
Visual Studio Developer Prompt with MSVC or clang-cl).

```bash
# POSIX / default generator (must be Ninja or Makefiles)
cmake --preset analysis
cmake --build --preset analysis

# Cross-platform preset using Ninja (also works on Windows with MSVC/clang-cl)
cmake --preset analysis-ninja
cmake --build --preset analysis-ninja

# Same, treating static-analysis findings as build errors
cmake --preset analysis-werror
cmake --build --preset analysis-werror
```

Manual configuration:

```bash
cmake -S . -B build-analysis -G Ninja \
  -DARTOOLS_ENABLE_CLANG_TIDY=ON \
  -DARTOOLS_ENABLE_CPPCHECK=ON
cmake --build build-analysis
```

Options:

- `ARTOOLS_ENABLE_CLANG_TIDY=ON` – run `clang-tidy` during compilation using
  the project `.clang-tidy` check set
- `ARTOOLS_ENABLE_CPPCHECK=ON` – run `cppcheck` during compilation with
  warning/style/performance/portability checks (`--platform=unix64` on POSIX,
  `--platform=win64` on 64-bit Windows)
- `ARTOOLS_STATIC_ANALYSIS_WERROR=ON` – fail the build on findings
  (`clang-tidy --warnings-as-errors=*`, `cppcheck --error-exitcode=1`)
- `ARTOOLS_CLANG_TIDY_EXECUTABLE` / `ARTOOLS_CPPCHECK_EXECUTABLE` – explicit
  tool paths if they are not in `PATH`
- `ARTOOLS_CLANG_TIDY_EXTRA_ARGS` / `ARTOOLS_CPPCHECK_EXTRA_ARGS` –
  additional semicolon-separated tool arguments

Both tools see the platform-specific source selection from CMake (for example
`TcpSocketPosix.cpp` on POSIX or `TcpSocketWin32.cpp` on Windows). Inline
suppressions are supported (`// cppcheck-suppress ...`, `// NOLINT...`).

## Documentation

- [ar-wallet](docs/ar-wallet.md) — wallet management, balances, transfers,
  Turbo top-ups, payment claims
- [ar-drive](docs/ar-drive.md) — ArFS drives: browsing, downloading, syncing,
  creating drives/folders/snapshots/manifests, uploading files/folders
- [ar-fuse](docs/ar-fuse.md) — mounting an ArFS drive as a local FUSE
  filesystem
- [libartools](docs/library.md) — C++ library API (protocol helpers, ArFS
  reading/writing, caches, drive key derivation)

## Exit Codes

All CLI tools map failure categories to stable exit codes (see
[libartools](docs/library.md#error-handling-result)):

| Code | Meaning |
|---|---|
| `0` | Success |
| `1` | Generic error |
| `2` | Invalid argument |
| `3` | Network error |
| `4` | Protocol error |
| `5` | I/O error |
| `6` | Bad drive password |

## References

The ArFS implementation follows the official ArFS specification:

- **ArFS documentation**: <https://docs.ar.io/build/advanced/arfs/>
- **ArFS reading data**: <https://docs.ar.io/build/advanced/arfs/reading-data/>
- **ArFS reference implementation** (ardrive-web):
  <https://github.com/ardriveapp/ardrive-web/blob/dev/docs/ArweaveFS.md>
- **Arweave GraphQL**: <https://docs.ar.io/build/advanced/arweave-graphql/>

## Security Notes

- **Arweave is permanent, append-only storage.** Every uploaded data
  transaction and metadata revision stays publicly retrievable forever.
  `rename`/`move` only create a new metadata revision with the same entity id —
  the previous name/parent revision remains on-chain and publicly visible.
  `isHidden` is a client-side display hint, not deletion, and there is no way
  to delete or retract already-uploaded data. For **private** drives only the
  AES-256-GCM ciphertext is stored; once the password or key is known (or
  leaked) the data is readable permanently.
- The mnemonic is only shown when creating a wallet (`create-*`) and is the
  only way to restore a wallet **without** a PEM/JWK file. Store it securely
  and offline. It **cannot** be reconstructed from a PEM/JWK (one-way
  function: mnemonic → root seed → RSA key).
- A wallet can be restored from a PEM or JWK file at any time; the mnemonic
  is only required if no such file exists.
- Mnemonic phrases are validated against the **BIP-39 checksum**: a mistyped
  word is rejected instead of silently deriving a different (empty) wallet.
- `create-pem`, `create-jwk`, `pem-to-jwk` and `jwk-to-pem` refuse to
  overwrite an existing file unless `--force` is given.
- Written key files (PEM/JWK) are created atomically with **owner-only
  permissions** (`0600`), so other users on the system cannot read the
  private key.
- Sensitive in-memory state (mnemonic, root seed, DRBG state) is
  cryptographically overwritten (`OPENSSL_cleanse`) when a BIP-39 instance is
  destroyed.
- Mnemonic input via `--mnemonic` prompts interactively with the terminal echo
  disabled, so the phrase does not appear in the shell history, process list or
  scrollback. For scripts, use `--mnemonic-file <path>` (first line of an
  owner-only `0600` regular file) or `--mnemonic-stdin` (pipe/secret manager).
  Passing a phrase as an option value (`--mnemonic "<phrase>"`) is rejected on
  purpose: command-line arguments are visible in the process list and shell
  history.
- Drive passwords support the same three sources: `--password` (prompts with
  echo disabled), `--password-file <path>` (owner-only `0600` file) and
  `--password-stdin` (pipe/secret manager); the sources are mutually exclusive.
  An inline password value is rejected. This applies to `ar-drive` and
  `ar-fuse mount`.
- CLI secrets are held in a wiping string type (`SecretString`), which calls
  `OPENSSL_cleanse` on destruction. Interactive reads restore terminal echo
  with an RAII guard, even on errors. Examples for `--password-stdin`/
  `--password-file` and `--mnemonic-stdin`/`--mnemonic-file` are in
  [docs/ar-drive.md](docs/ar-drive.md), [docs/ar-fuse.md](docs/ar-fuse.md) and
  [docs/ar-wallet.md](docs/ar-wallet.md).
- `send` checks the wallet balance locally before signing: an amount that
  exceeds the balance plus the transaction fee is rejected without a network
  submission.
- Network requests enforce TLS ≥ 1.2 with certificate and hostname
  verification, and use a 30-second connect/read/write timeout so a stalled
  gateway cannot hang the client.

## License

This project is licensed under the **GNU General Public License v3.0 or later**
(GPL-3.0-or-later). See [LICENSE](LICENSE).

