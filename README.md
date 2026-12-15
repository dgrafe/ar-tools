# ar-tools

C++ tooling for the [Arweave](https://arweave.org) blockchain, engineered for
bit-level compatibility with the Arweave ecosystem (arweave-js, ardrive,
js-human-crypto-keys).

## Project Goals

`ar-tools` provides a C++ library (`libartools`) and a command-line utility
(`ar-wallet`) that interoperate with the Arweave ecosystem:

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
├── ar-wallet/
│   └── main.cpp                # ar-wallet CLI utility
├── ar-drive/
│   └── main.cpp                # ar-drive CLI utility (ArFS drives)
├── ar-fuse/
│   └── main.cpp                # ar-fuse CLI utility (FUSE filesystem, optional)
├── libartools/
│   ├── inc/                    # Public headers
│   │   ├── crypto/
│   │   │   ├── aesgcm.h        # AES-256-GCM encryption/decryption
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
│   │   │   ├── GetBalance.h      # Balance query via the Arweave gateway
│   │   │   ├── GetPrice.h        # Transaction price (fee) query
│   │   │   ├── GetTurboBalance.h # ArDrive Turbo (winc) balance query
│   │   │   ├── GetTxAnchor.h     # Transaction anchor query
│   │   │   ├── TopUpTurbo.h      # Top up Turbo credits with AR
│   │   │   └── Transaction.h     # Signed v2 token-transfer transaction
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
    └── main.cpp
```

## Dependencies

| Dependency | Purpose | Notes |
|---|---|---|
| **CMake ≥ 3.25** | Build system | |
| **C++20 compiler** | Language standard | tested with GCC 15 / Clang 21 |
| **OpenSSL (libssl-dev)** | Cryptography (RSA, SHA-256, HMAC, TLS) | `find_package(OpenSSL REQUIRED)` |
| **GoogleTest (libgtest-dev)** | Unit tests | `find_package(GTest REQUIRED)` |
| **RapidJSON (rapidjson-dev)** | JSON parsing for JWK | header-only; system package preferred, otherwise FetchContent (v1.1.0) |
| **libargon2 (libargon2-dev)** | Argon2id password stretching (ArFS v0.16) | found via pkg-config or `find_library` |
| **FUSE3 (libfuse3-dev)** | FUSE filesystem for `ar-fuse` (optional) | only built when FUSE3 is available |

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
> pinned release (v1.1.0) via FetchContent. Under CMake ≥ 4 the option
> `-DCMAKE_POLICY_VERSION_MINIMUM=3.5` may be required.

The build artifacts are placed in `build/`:
- `build/libartools.so` – the library
- `build/ar-wallet` – the wallet CLI utility
- `build/ar-drive` – the ArFS drives CLI utility
- `build/ar-fuse` – the FUSE filesystem CLI utility (only when FUSE3 is available)
- `build/tests/ar-test` – the test binary

## User Documentation: `ar-wallet`

`ar-wallet` is a command-line utility for managing Arweave wallets.

### Invocation

```
ar-wallet <command> [global options]
```

### Commands

| Command | Description |
|---|---|
| `balance` | Prints the wallet balance in AR and ArDrive Turbo credits |
| `address` | Prints the wallet address |
| `send --target <addr> --quantity <amt> [--unit <unit>]` | Sends AR tokens to another wallet |
| `top-up-turbo --quantity <amt> [--unit <unit>]` | Tops up ArDrive Turbo credits with AR |
| `payment-addresses` | Prints the Turbo payment service's crypto receive addresses |
| `claim-payment --token <token> --tx-id <id>` | Claims a payment made to a Turbo crypto address |
| `create-pem --out <path> [--force]` | Creates a new wallet and saves it as PEM |
| `create-jwk --out <path> [--force]` | Creates a new wallet and saves it as JWK |
| `create-mnemonic` | Creates a new wallet and prints mnemonic + address |
| `pem-to-jwk --pem <in> --out <path> [--force]` | Converts PEM → JWK |
| `jwk-to-pem --jwk <in> --out <path> [--force]` | Converts JWK → PEM |
| `help` | Shows the help |
| `version` | Shows the version |

Each command provides command-specific help: `ar-wallet <command> --help`.

### Global Options (Wallet Source)

| Option | Description |
|---|---|
| `--mnemonic ["<phrase>"]` | Loads the wallet from a BIP-39 phrase; without a phrase, prompts interactively |
| `--jwk <path>` | Loads the wallet from a JWK file |
| `--pem <path>` | Loads the wallet from a PEM file (overrides the default) |
| `--force` | Overwrites an existing output file (with `create-pem`, `create-jwk`, `pem-to-jwk`, `jwk-to-pem`) |
| `--gateway <host[:port]>` | Uses a custom Arweave gateway for network queries (`balance`, `send`); default: `arweave.net:443` |

If **no** source is given, the default wallet at `~/.ar-tools/wallet.pem` is
used.

### Examples

```bash
# Create a new wallet as PEM (prints mnemonic + address)
ar-wallet create-pem --out ~/.ar-tools/wallet.pem

# Create a new wallet as JWK
ar-wallet create-jwk --out wallet.json

# Generate a mnemonic only (with address)
ar-wallet create-mnemonic

# Show the wallet address (default wallet)
ar-wallet address

# Query the balance (default wallet)
ar-wallet balance

# Query the balance of a wallet from a JWK file
ar-wallet balance --jwk wallet.json

# Query the balance via a custom gateway
ar-wallet balance --gateway arweave.net:443

# Send 1.5 AR to another wallet (default wallet)
ar-wallet send --target <address> --quantity 1.5

# Send 1000000000000 Winston to another wallet
ar-wallet send --target <address> --quantity 1000000000000 --unit winston

# Send AR using a specific wallet source
ar-wallet send --target <address> --quantity 0.5 --pem wallet.pem

# Send AR via a custom gateway
ar-wallet send --target <address> --quantity 0.5 --gateway arweave.net:443

# Top up 1 AR of ArDrive Turbo credits (default wallet)
ar-wallet top-up-turbo --quantity 1.1

# Top up 500000000000 Winston of Turbo credits
ar-wallet top-up-turbo --quantity 500000000000 --unit winston

# Show the Turbo payment service's crypto receive addresses
ar-wallet payment-addresses

# Claim a payment made to a Turbo crypto address (e.g. USDC on Base)
ar-wallet claim-payment --token base-usdc --tx-id <transaction-id>

# Load a wallet from a mnemonic (interactive input)
ar-wallet address --mnemonic

# Convert PEM to JWK
ar-wallet pem-to-jwk --pem wallet.pem --out wallet.json

# Convert JWK to PEM (overwrite an existing file)
ar-wallet jwk-to-pem --jwk wallet.json --out wallet.pem --force
```

### Querying Balances (`balance`)

The `balance` command prints two balances for the wallet:

1. **AR balance** — the on-chain AR balance, queried via
   `GET /wallet/<address>/balance` on `arweave.net` (or a custom gateway via
   `--gateway`). If the gateway is unreachable or returns an error, `0 AR` is
   shown.
2. **Turbo balance** — the ArDrive Turbo (winc) credit balance, queried via
   `GET /v1/account/balance/arweave?address=<address>` on
   `payment.ardrive.io`. The value is shown in credits (10^12 winc = 1
   credit). If the wallet has no Turbo account or the response is invalid,
   `0.0` credits is shown.

```
ar-wallet balance [global options]
```

Example output:

```
AR balance: 1.23456 AR
Turbo balance: 0.412620266518 credits
```

### Sending Tokens (`send`)

The `send` command transfers AR tokens to another wallet address. It performs
the following steps automatically:

1. Fetches the current transaction anchor (`GET /tx_anchor`) for replay
   protection.
2. Fetches the current transaction fee (`GET /price/0/<target>`) for a pure
   token transfer with no data.
3. Builds a signed **v2** token-transfer transaction and submits it to the
   network (`POST /tx`).

The transaction is signed per the Arweave specification: a merkle root
(`deepHash`) of the SHA-384 hashes of the transaction fields is computed and
signed with **RSA-PSS using SHA-256** (fixed 32-byte salt). The transaction
`id` is the SHA-256 hash of the signature.

```
ar-wallet send --target <address> --quantity <amount> [--unit <unit>]
```

| Option | Description |
|---|---|
| `--target <address>` | Recipient wallet address (required) |
| `--quantity <amount>` | Amount to send (required) |
| `--unit <unit>` | `AR` (default) or `winston` |
| `--gateway <host[:port]>` | Custom Arweave gateway (default: `arweave.net:443`) |

> **Note**: `send` makes live network requests and submits a real transaction.
> It requires the wallet to hold sufficient balance to cover the amount plus
> the transaction fee.

### Topping up Turbo credits

The ArDrive Turbo (winc) credit balance can be topped up in **two ways**:

1. **Convert existing AR tokens** — send AR from an Arweave wallet to the
   Turbo payment service's Arweave address (`top-up-turbo`).
2. **Claim a crypto transaction** — send a supported crypto token (e.g. USDC
   on Base) to one of the Turbo payment service's receive addresses, then
   claim the transaction (`claim-payment`).

Both paths credit the sender's Turbo account. The receive addresses are
advertised dynamically by the payment service via `GET /v1/info` and can be
shown with `payment-addresses`.

#### Option 1: Convert existing AR tokens (`top-up-turbo`)

The `top-up-turbo` command converts AR from the wallet into Turbo credits. It
resolves the Turbo Arweave receive address dynamically from the payment
service, sends the given amount to it, and claims the resulting credits (see
`protocol::TopUpTurbo` below).

```
ar-wallet top-up-turbo --quantity <amount> [--unit <unit>]
```

| Option | Description |
|---|---|
| `--quantity <amount>` | Amount to top up (required) |
| `--unit <unit>` | `AR` (default) or `winston` |
| `--gateway <host[:port]>` | Custom Arweave gateway (default: `arweave.net:443`) |

> **Note**: `top-up-turbo` makes live network requests, submits a real
> transaction and claims the credits. It requires the wallet to hold
> sufficient balance to cover the amount plus the transaction fee.

#### Option 2: Claim a crypto transaction (`claim-payment`)

The `claim-payment` command claims a payment that was sent to one of the
Turbo payment service's crypto receive addresses. After sending a supported
token (e.g. USDC on Base) to the advertised address, the transaction id is
posted to the payment service so the credits are credited.

```
ar-wallet claim-payment --token <token> --tx-id <id>
```

| Option | Description |
|---|---|
| `--token <token>` | Token type (e.g. `arweave`, `base-usdc`, `ethereum`, `solana`) |
| `--tx-id <id>` | The transaction id of the payment (required) |
| `--gateway <host[:port]>` | Custom Turbo payment service (default: `payment.ardrive.io:443`) |

The service reads the transaction from the token's chain, verifies it pays
the service, prices it and credits the sender (or the address named in the
payment's credit-destination memo/tag). The claim is accepted when the
service returns HTTP 200 ("Transaction credited") or 202 ("Transaction
pending").

##### Example: Top up with USDC on Base

1. **Show the receive addresses** to find the Base USDC address:

   ```
   ar-wallet payment-addresses
   ```

   Output (excerpt):

   ```
   base-usdc: 0x6A0A10FFD285c971B841bee8892878c0d583Bf67
   ```

2. **Send USDC on Base** to the advertised `base-usdc` address from a wallet
   that holds USDC on Base. The transaction must contain exactly one
   `transfer`/`transferChecked` of the USDC mint into the associated token
   account derived from the Turbo address, and the recipient's balance delta
   must equal the instruction amount.

3. **Claim the transaction** by posting its id to the payment service:

   ```
   ar-wallet claim-payment --token base-usdc --tx-id <transaction-id>
   ```

   Output:

   ```
   claim: Transaction credited
   ```

4. **Verify the balance**:

   ```
   ar-wallet balance
   ```

   ```
   AR balance: 1.23456 AR
   Turbo balance: 0.412620266518 credits
   ```

##### On-chain credit destination

When you send a crypto payment to a Turbo receive address, the credits are
credited to the **sender** of the payment by default. To credit a **different**
Turbo account (e.g. an Arweave wallet), the transaction itself must carry the
target Arweave address as extra on-chain data. The exact mechanism depends on
the chain:

**1. Solana (`solana` / `solana-usdc`) — via the SPL Memo**

- **On-chain embedding:** Add an instruction of the SPL Memo program to the
  Solana transaction with the exact text
  `turboCreditDestinationAddress=<your_arweave_address>`.
- **Evaluation by Turbo:** The payment service loads the full transaction from
  the Solana RPC, parses the instructions and extracts the Arweave address
  behind `turboCreditDestinationAddress=` with a regex/parser.
- **Validation & credit:** The service checks that the string is a valid
  Arweave address (a 43-character base64url string) and credits the Winston
  credits directly to that Arweave account. If the memo is missing, the
  credits land on the Turbo account of the Solana sender address instead.

**2. EVM chains (`base-usdc`, `base-eth`, `ethereum`, `polygon`) — via calldata**

- **Appending to the transaction data (`data`):** On EVM-compatible networks
  the mapping works analogously via the `data` field (calldata) of the
  transaction.
- **Native transfers (ETH / POL):** For a native coin transfer to the Turbo
  treasury address, the target address
  (`turboCreditDestinationAddress=<your_arweave_address>`, or the hex-encoded
  address depending on the SDK version) is written directly into the `data`
  field of the transaction.
- **ERC-20 token transfers (e.g. USDC on Base):** Since the `data` field
  already contains the `transfer(address,uint256)` function call, the Turbo
  SDK appends the UTF-8-encoded string
  `turboCreditDestinationAddress=<your_arweave_address>` as extra bytes at the
  **end** of the regular ERC-20 calldata. EVM token contracts ignore excess
  calldata bytes on `transfer`, but the Turbo payment service reads them when
  verifying the `tx_id`.

> **Important**: The `claim-payment` command posts the transaction id to the
> payment service, but it **cannot** change the credit destination. The
> destination is determined solely by the transaction itself (the sender, or
> the address named in the memo/calldata). Always include the
> `turboCreditDestinationAddress=<your_arweave_address>` data in the payment
> transaction so the credits land on the intended Arweave wallet.

### Topping up Turbo credits (`protocol::TopUpTurbo`)

The `protocol::TopUpTurbo` helper tops up the ArDrive Turbo (winc) credit
balance with AR. It performs the following steps automatically:

1. Resolves the Turbo Arweave receive address dynamically from the payment
   service (`GET /v1/info`), unless an explicit address is given.
2. Fetches the current transaction anchor (`GET /tx_anchor`) and fee
   (`GET /price/0/<turbo-address>`) from the Arweave gateway.
3. Builds and submits a signed **v2** token-transfer transaction of the given
   quantity (in Winston) to the resolved Turbo Arweave address.
4. Remembers the transaction id.
5. Claims the credits by posting the transaction id to the Turbo payment
   service (`POST /v1/account/balance/arweave` with `{"tx_id": "<id>"}`),
   which reads the transaction from the chain, verifies it pays the service,
   prices it and credits the sender's Turbo account.

```cpp
artools::wallet::WalletInstance_t wallet = /* ... */;
artools::protocol::TopUpTurbo topUp(*wallet, 1000000000000ULL); // 1 AR
std::cout << "transaction id: " << topUp.getTransactionId() << std::endl;
std::cout << "claim: " << topUp.getMessage() << std::endl;
```

The claim is accepted when the service returns HTTP 200 ("Transaction
credited") or 202 ("Transaction pending").

### Claiming a crypto payment (`protocol::ClaimPayment`)

The `protocol::ClaimPayment` helper claims a payment that was sent to one of
the Turbo payment service's crypto receive addresses. It posts the
transaction id to the payment service so the credits are credited:

1. Builds the JSON body `{"tx_id": "<id>"}`.
2. Posts it to `POST /v1/account/balance/{token}` on the Turbo payment
   service.
3. The service reads the transaction from the token's chain, verifies it pays
   the service, prices it and credits the sender (or the address named in the
   payment's credit-destination memo/tag).

```cpp
artools::protocol::ClaimPayment claim("base-usdc", "transaction-id");
std::cout << "claim: " << claim.getMessage() << std::endl;
```

The claim is accepted when the service returns HTTP 200 ("Transaction
credited") or 202 ("Transaction pending").

### Payment receive addresses (`protocol::GetPaymentAddresses`)

The `protocol::GetPaymentAddresses` helper queries the Turbo payment service
for the crypto receive addresses it accepts for top-ups. It issues a
`GET /v1/info` request and parses the `addresses` object, which maps each
supported token (e.g. `arweave`, `ethereum`, `solana`, `base-usdc`) to the
wallet address that must be paid to top up Turbo credits.

```cpp
artools::protocol::GetPaymentAddresses info;
std::string baseUsdc = info.getAddress("base-usdc");
std::string gateway = info.getGateway(); // e.g. "https://turbo-gateway.com"
```

### ArFS Drives (`arfs::Drives`)

The `arfs::Drives` helper lists the ArFS drives owned by a wallet. It queries
the Arweave GraphQL endpoint for transactions tagged `Entity-Type=drive`,
groups them by `Drive-Id` (keeping only the newest transaction per drive, so
renames are handled) and fetches the drive name from the metadata JSON.

```cpp
// List public drives (no wallet needed).
artools::arfs::Drives drives;
auto list = drives.listDrives("WALLET_ADDRESS");

// List drives including private ones (wallet + password).
artools::crypto::PEM wallet("wallet.pem");
artools::arfs::Drives drivesWithWallet(wallet);
auto list2 = drivesWithWallet.listDrives("WALLET_ADDRESS", "drive-password");
```

Private drives encrypt their metadata with **AES-256-GCM**; the drive key is
derived per the ArFS specification (see [ArFS drive key
derivation](#arfs-drive-key-derivation) below).

## User Documentation: `ar-drive`

`ar-drive` is a command-line utility for reading and writing ArFS drives:
listing the drives owned by a wallet, inspecting a drive's metadata, listing
its files and folders, downloading file data, syncing a drive's state to a
local cache, and creating new drives. It shares the wallet-loading options
with `ar-wallet`.

### Invocation

```
ar-drive <command> [global options]
```

### Commands

| Command | Description |
|---|---|
| `list-drives [--password <pw>]` | Lists the ArFS drives of the wallet |
| `drive-info <drive-id\|drive-name> [--password <pw>]` | Shows a drive's metadata |
| `list-files <drive-id\|drive-name> [--password <pw>]` | Lists the files and folders of a drive |
| `download <drive-id\|drive-name> <file-id\|file-name> [--password <pw>] [--out <path>\|--stdout]` | Downloads a file's data |
| `sync <drive-id\|drive-name> [--password <pw>] [--cache <path>]` | Syncs a drive's state to a local cache |
| `create-drive <name> [--private] [--password <pw>]` | Creates a new drive (public or private) |
| `create-folder <drive-id> <name> [--parent <folder-id>] [--password <pw>]` | Creates a folder inside a drive |
| `create-snapshot <drive-id> [--password <pw>]` | Creates a snapshot of a drive |
| `create-manifest <drive-id> [--folder <folder-id>] [--password <pw>]` | Creates a path manifest for a folder |
| `upload <drive-id> <path> [--parent <folder-id>] [--content-type <type>] [--password <pw>]` | Uploads a file to a drive |
| `upload-folder <drive-id> <path> [--parent <folder-id>] [--password <pw>]` | Recursively uploads a directory to a drive |
| `help` | Shows the help |
| `version` | Shows the version |

Each command provides command-specific help: `ar-drive <command> --help`.

> **Tip**: Run `sync` once for a drive to cache its state locally
> (`~/.ar-tools/cache/<drive-id>.json`). Subsequent `drive-info`, `list-files`
> and `download` calls for that drive then read the cached state instead of
> querying the gateway, which makes them considerably faster. Run `sync` again
> to refresh the cache with the latest on-chain state. `sync` also persists the
> drive's snapshot (`~/.ar-tools/cache/<drive-id>.snapshot.json`), which lets
> later reads seed the state from the snapshot and only fetch the transactions
> after its `Block-End`.
>
> **Important**: `drive-info`, `list-files` and `download` read the cached
> state. If the drive was changed **outside** `ar-drive` (e.g. from the ArDrive
> web app, or by another client), run `sync` first to refresh the cache, or the
> cached state may be stale and newly added files/folders will not be visible.

### Global Options (Wallet Source)

| Option | Description |
|---|---|
| `--mnemonic ["<phrase>"]` | Loads the wallet from a BIP-39 phrase; without a phrase, prompts interactively |
| `--jwk <path>` | Loads the wallet from a JWK file |
| `--pem <path>` | Loads the wallet from a PEM file (overrides the default) |
| `--gateway <host[:port]>` | Custom Arweave gateway (default: `turbo-gateway.com:443`) |
| `--owner <address>` | An explicit owner address for resolving public drive names without a wallet |

A **public** drive needs no wallet at all, so you can read it without any
wallet option. A **private** (encrypted) drive needs the owning wallet; if no
wallet option is given, `ar-drive` falls back to the default wallet at
`~/.ar-tools/wallet.pem`.

To resolve a **public** drive by name without a wallet, pass the owner's
address with `--owner`:

### Examples

```bash
# List the drives of the default wallet
ar-drive list-drives

# List drives including private ones (with password)
ar-drive list-drives --password "drive-password"

# List drives of a wallet from a JWK file
ar-drive list-drives --jwk wallet.json

# List drives without a password (public drives are named, private are "(encrypted)")
ar-drive list-drives --mnemonic "your mnemonic phrase"

# List the drives of an address without a wallet (public drives only)
ar-drive list-drives --owner fOVzBRTBnyt4VrUUYadBH8yras_-jhgpmNgg-5b3vEw

# Resolve a public drive by name using its owner's address (no wallet needed)
ar-drive list-files "Nested Manifest Test" \
    --owner fOVzBRTBnyt4VrUUYadBH8yras_-jhgpmNgg-5b3vEw

# Show a public drive's metadata (no wallet needed)
ar-drive drive-info 37d46929-9f13-4eaf-9037-c64ed2b63388

# List the files of a public drive (no wallet needed)
ar-drive list-files 37d46929-9f13-4eaf-9037-c64ed2b63388

# Download a file from a public drive (no wallet needed)
ar-drive download 37d46929-9f13-4eaf-9037-c64ed2b63388 1.txt

# Show a private drive's metadata (by UUID)
ar-drive drive-info 0a8f3584-66d6-4f12-be10-95356efd0356 --password "pw"

# Show a drive's metadata (by name)
ar-drive drive-info "My Drive" --password "pw"

# List the files and folders of a drive
ar-drive list-files 0a8f3584-66d6-4f12-be10-95356efd0356 --password "pw"

# Download a file's data to the file name
ar-drive download 0a8f3584-66d6-4f12-be10-95356efd0356 \
    7810287d-2ef4-4aa9-b616-2ee8a4650e37 --password "pw"

# Download a file's data by file name
ar-drive download 0a8f3584-66d6-4f12-be10-95356efd0356 \
    lorem.txt --password "pw"

# Download a file's data to a specific path
ar-drive download 0a8f3584-66d6-4f12-be10-95356efd0356 \
    7810287d-2ef4-4aa9-b616-2ee8a4650e37 --password "pw" --out /tmp/lorem.txt

# Download a file's data to stdout (for piping/redirecting)
ar-drive download 0a8f3584-66d6-4f12-be10-95356efd0356 \
    lorem.txt --password "pw" --stdout | cat

# Pipe a downloaded file into another command
ar-drive download 0a8f3584-66d6-4f12-be10-95356efd0356 \
    lorem.txt --password "pw" --stdout | wc -c

# Redirect a downloaded file to a file via the shell
ar-drive download 0a8f3584-66d6-4f12-be10-95356efd0356 \
    lorem.txt --password "pw" --stdout > /tmp/lorem.txt

# Download a file's data to a demo file name
ar-drive download 0a8f3584-66d6-4f12-be10-95356efd0356 \
    7810287d-2ef4-4aa9-b616-2ee8a4650e37 --password "pw" --out lorem-demo.txt

# Sync a drive's state to the default cache (~/.ar-tools/cache/<drive-id>.json)
ar-drive sync 0a8f3584-66d6-4f12-be10-95356efd0356 --password "pw"

# Sync a drive's state to a custom cache path
ar-drive sync 0a8f3584-66d6-4f12-be10-95356efd0356 --password "pw" \
    --cache /tmp/drive-cache.json

# Create a new public drive
ar-drive create-drive "My New Drive" --mnemonic "your mnemonic phrase"

# Create a new private (encrypted) drive
ar-drive create-drive "My Private Drive" --private \
    --password "drive-password" --mnemonic "your mnemonic phrase"

# Create a top-level folder inside a drive
ar-drive create-folder 0a8f3584-66d6-4f12-be10-95356efd0356 "My Folder" \
    --password "pw" --mnemonic "your mnemonic phrase"

# Create a nested folder inside an existing folder
ar-drive create-folder 0a8f3584-66d6-4f12-be10-95356efd0356 "Sub Folder" \
    --parent <parent-folder-id> --password "pw" --mnemonic "your mnemonic phrase"

# Create a snapshot of a drive
ar-drive create-snapshot 0a8f3584-66d6-4f12-be10-95356efd0356 \
    --password "pw" --mnemonic "your mnemonic phrase"

# Upload a file to the drive root
ar-drive upload 0a8f3584-66d6-4f12-be10-95356efd0356 /path/to/file.txt \
    --password "pw" --mnemonic "your mnemonic phrase"

# Upload a file into a specific folder
ar-drive upload 0a8f3584-66d6-4f12-be10-95356efd0356 /path/to/photo.jpg \
    --parent <folder-id> --content-type image/jpeg \
    --password "pw" --mnemonic "your mnemonic phrase"
```

After a `sync`, subsequent `drive-info`, `list-files` and `download` calls for
that drive read the cached state from disk instead of querying the gateway,
which speeds them up considerably. Run `sync` again to refresh the cache with
the latest on-chain state.

Private drives are decrypted when a password is given; without it their names
are shown as `(encrypted)` (the name exists but is encrypted) and private file
data cannot be downloaded. Public drives are always listed with their names,
even without a password.

With `--stdout`, the file's raw data is written to standard output so it can
be piped or redirected. The status message is written to standard error, so
`stdout` carries only the file data. `--stdout` and `--out` are mutually
exclusive.

### Referencing drives and files

Drives and files can be referenced either by their **UUID** or by their
**name**:

- **Drives** accept a `Drive-Id` UUID (e.g. `0a8f3584-66d6-4f12-be10-95356efd0356`)
  or a drive name (e.g. `"My Drive"`). A name is resolved by listing the
  wallet's drives and using the first drive whose name matches.
- **Files** accept a `File-Id` UUID (e.g. `7810287d-2ef4-4aa9-b616-2ee8a4650e37`)
  or a file name (e.g. `lorem.txt`). A name is matched against the files of
  the drive. Since file names are not unique within a drive, a name that
  matches **more than one** file is rejected as ambiguous and all matching
  UUIDs are listed, so you can pick the right one by UUID.

```bash
# Drive by UUID
ar-drive drive-info 0a8f3584-66d6-4f12-be10-95356efd0356 --password "pw"

# Drive by name
ar-drive drive-info "My Drive" --password "pw"

# File by UUID
ar-drive download 0a8f3584-66d6-4f12-be10-95356efd0356 \
    7810287d-2ef4-4aa9-b616-2ee8a4650e37 --password "pw"

# File by name
ar-drive download 0a8f3584-66d6-4f12-be10-95356efd0356 \
    lorem.txt --password "pw"
```

### Creating drives (`create-drive`)

The `create-drive` command creates a new ArFS drive. It builds the Drive and
Root Folder metadata, wraps each in an ANS-104 DataItem and uploads both to
the ArDrive Turbo upload service (`upload.ardrive.io`). A **public** drive
stores its metadata in plaintext; a **private** drive encrypts it with
**AES-256-GCM** under a drive key derived from the wallet and the drive
password (see [ArFS drive key derivation](#arfs-drive-key-derivation)).

```
ar-drive create-drive <name> [--private] [--password <pw>]
```

| Option | Description |
|---|---|
| `<name>` | The drive name (also used as the root folder name) |
| `--private` | Create a private (encrypted) drive |
| `--password <pw>` | The drive password (required for private drives) |

`create-drive` always needs a wallet (to sign the DataItems), so a wallet
source (`--mnemonic`/`--jwk`/`--pem`) or the default PEM file is required. On
success it prints the new `Drive-Id`:

```
Created drive 'My New Drive' (caf94dfb-a2d6-494c-9c9a-4ac09b83eae5) [public]
Created drive 'My Private Drive' (5fe3137e-1a88-48f9-86ba-d201e52d3f26) [private]
```

> **Note**: `create-drive` makes live network requests and uploads real
> transactions to Turbo. Small uploads (≤ 105 KiB) are free under Turbo's
> free-tier allowance; larger ones consume Turbo credits.

### Creating folders (`create-folder`)

The `create-folder` command creates a new folder inside a drive. It builds
the Folder metadata, wraps it in an ANS-104 DataItem and uploads it to Turbo.
A **private** drive's folder metadata is encrypted with **AES-256-GCM** under
the drive key.

```
ar-drive create-folder <drive-id> <name> [--parent <folder-id>] [--password <pw>]
```

| Option | Description |
|---|---|
| `<drive-id>` | The drive's UUID |
| `<name>` | The folder name |
| `--parent <folder-id>` | The parent folder's UUID; without it, the folder is created at the drive root |
| `--password <pw>` | The drive password (required for private drives) |

`create-folder` always needs a wallet (to sign the DataItems). On success it
prints the new `Folder-Id`:

```
Created folder 'My Folder' (329b42e1-8dca-40cf-8a47-6e347daf9894) [private]
```

> **Note**: Like `create-drive`, `create-folder` makes live network requests
> and uploads a real transaction to Turbo.

### Creating snapshots (`create-snapshot`)

The `create-snapshot` command creates an ArFS snapshot of a drive. It fetches
all of the drive's transactions from the gateway, rolls them up into a
snapshot JSON body (`txSnapshots` array with each transaction's `gqlNode` and
`jsonMetadata`), wraps it in an ANS-104 DataItem and uploads it to Turbo. For
private drives the metadata is base64url-encoded.

```
ar-drive create-snapshot <drive-id> [--password <pw>]
```

| Option | Description |
|---|---|
| `<drive-id>` | The drive's UUID |
| `--password <pw>` | The drive password (required for private drives) |

`create-snapshot` always needs a wallet (to sign the DataItems). On success it
prints the new `Snapshot-Id`:

```
Created snapshot 'bea78536-b3a9-448b-9b50-7f8351e64c57' for drive 5fe3137e-1a88-48f9-86ba-d201e52d3f26
```

A snapshot lets later reads seed the drive's state from the snapshot and only
fetch the transactions after its `Block-End`, which speeds up reading large
drives. Only mined transactions (block height > 0) are included in the
snapshot.

> **Note**: A transaction must be **mined** (confirmed in a block) before it
> can be included in a snapshot. Uploads are asynchronous — a freshly uploaded
> file/folder may not be mined yet. To create a complete snapshot, wait for
> the uploads to be mined (a few minutes), then run `create-snapshot` again.
> Unmined transactions are skipped and will be picked up on the next read
> (they are fetched after the snapshot's `Block-End`).

> **Note**: Like `create-drive`/`create-folder`, `create-snapshot` makes live
> network requests and uploads a real transaction to Turbo.

### Uploading files (`upload`)

The `upload` command uploads a file to a drive. It uploads the file's data as
a **data transaction**, then uploads the file's metadata (referencing the data
transaction id) as a **metadata transaction**. For a private drive both are
encrypted with the file key derived from the drive key and the file id.

```
ar-drive upload <drive-id> <path> [--parent <folder-id>] [--content-type <type>] [--file-id <id>] [--password <pw>]
```

| Option | Description |
|---|---|
| `<drive-id>` | The drive's UUID |
| `<path>` | The local file path to upload |
| `--parent <folder-id>` | The parent folder's UUID; without it, the file is uploaded to the drive root |
| `--content-type <type>` | The file's MIME type; inferred from the file extension if omitted |
| `--file-id <id>` | An existing File-Id to **update** in place (new revision with the same File-Id); without it, a new file is created |
| `--password <pw>` | The drive password (required for private drives) |

`upload` always needs a wallet (to sign the DataItems). On success it prints
the `File-Id`:

```
Uploaded file 'upload-test.txt' (74fb38d5-e392-4700-a758-be3401137365) [private]
```

The data transaction carries the file's MIME type as its `Content-Type` tag,
so the gateway can serve the file correctly at `arweave.net/{data tx id}`. The
MIME type is inferred from the file extension (via `ArfsWriter::contentTypeForName`)
or set explicitly with `--content-type`.

**Updating a file**: Passing `--file-id <id>` updates an existing file in
place. A new revision with the same `File-Id` is uploaded (the ArFS revision
model), so readers pick up the newest version. Without `--file-id`, a new file
is created. `ar-fuse` does this automatically: copying a file over an existing
one with the same name updates it.

> **Note**: After uploading, run `sync` to refresh the drive-state cache so
> `list-files`/`download` see the new file (they read the cached state).

### Uploading folders (`upload-folder`)

The `upload-folder` command recursively uploads a local directory to a drive.
It creates a folder for each subdirectory and uploads each file, preserving
the directory structure.

```
ar-drive upload-folder <drive-id> <path> [--parent <folder-id>] [--password <pw>]
```

| Option | Description |
|---|---|
| `<drive-id>` | The drive's UUID |
| `<path>` | The local directory to upload |
| `--parent <folder-id>` | The parent folder's UUID; without it, the folder is uploaded to the drive root |
| `--password <pw>` | The drive password (required for private drives) |

`upload-folder` always needs a wallet (to sign the DataItems). On success it
prints the id of the created top-level folder:

```
Uploaded folder '/tmp/test-upload-folder' (f69a53c6-6898-46ca-b2be-092c273e681d) [private]
```

`ar-fuse` supports the same via `cp -r`: copying a directory into the mount
creates the folders (`mkdir`) and uploads the files (`create`/`write`/`release`).

### Reading ArFS drives (`arfs::DriveReader`)

The `arfs::DriveReader` class reads and synchronises an ArFS drive from an
Arweave gateway. It queries the gateway's GraphQL endpoint for all
transactions tagged with a given `Drive-Id`, groups them by entity UUID
keeping only the newest revision per entity, and reconstructs the drive's
current state (folders and files). Private drives are decrypted with the
owning wallet and the drive password.

```cpp
artools::crypto::PEM wallet("wallet.pem");
artools::arfs::DriveReader reader(wallet);
auto state = reader.readDrive("0a8f3584-66d6-4f12-be10-95356efd0356", "pw");

// Download and decrypt a file's data.
std::string data = reader.fetchFileData(
    "0a8f3584-66d6-4f12-be10-95356efd0356",   // drive id
    "7810287d-2ef4-4aa9-b616-2ee8a4650e37",   // file id
    "WBC5Ta-X4FuGOJPZcBjbm3XIKM1M-1j3YxpFqn3fsXI", // data transaction id
    "AES256-GCM",                             // cipher
    "OxPT7M87zpgB956Z",                       // metadata Cipher-IV
    "2",                                      // signature type
    "",                                       // drive key derivation
    "pw");                                    // password
```

For private files, `fetchFileData` reads the data transaction's own
`Cipher-IV` tag (which differs from the metadata transaction's) and decrypts
the data with the file key derived from the drive key and the file id.

### Drive caches and snapshots

`ar-drive` and `ar-fuse` share two persisted caches per drive under
`~/.ar-tools/cache/`:

- **Drive-state cache** (`<drive-id>.json`) — the reconstructed drive state
  (drive entity, folders, files). A private drive's cache is encrypted with
  the drive password. Written by `sync` (and by `ar-fuse` on a cold mount);
  read by `drive-info`, `list-files`, `download` and `ar-fuse` to avoid
  re-fetching the whole drive.
- **Snapshot cache** (`<drive-id>.snapshot.json`) — the newest ArFS snapshot
  for the drive. A snapshot rolls up a drive's metadata over a block range
  (`Block-Start`/`Block-End`), so a reader seeds the state from it and only
  fetches the transactions after its `Block-End`.

The shared logic is exposed as `arfs::loadOrSyncDrive()`:

```cpp
// Load the drive state, using the caches when available. When the drive-state
// cache is empty, fetch fresh from the gateway (seeded from the snapshot
// cache) and, with sync=true, write the result back to the drive-state cache.
artools::crypto::PEM wallet("wallet.pem");
auto state = artools::arfs::loadOrSyncDrive(
    &wallet, "arweave.net", "443",
    "0a8f3584-66d6-4f12-be10-95356efd0356",  // drive id
    "pw",                                     // password
    "~/.ar-tools/cache",                      // cache dir
    /*sync=*/true);
```

A snapshot's `jsonMetadata` is the base64url-encoded ciphertext for private
drives; `DriveReader` decodes it before decrypting so snapshot-seeded reads
work for private drives too.

### ArFS drive key derivation

Private drives encrypt their metadata with **AES-256-GCM**. The drive key is
derived per the ArFS specification:

1. The wallet signs the signing key `"drive" || driveIdBytes` (the drive UUID
   parsed into its 16 raw bytes) with its private key. The signature scheme
   depends on the drive's `Signature-Type` tag:
   - **v1** (type `1` or absent): SHA-256 hash then **unsalted RSA-PSS**
     (`PEM::signRaw`).
   - **v2** (type `2`): the **ANS-104 DataItem** deepHash of the signing key
     (arbundles `getSignatureData`), signed with unsalted RSA-PSS.
2. **HKDF-SHA256** derives a 256-bit drive key from the signature (input key
   material), an empty salt and the drive password as the info.
3. The metadata is decrypted with **AES-256-GCM** using the drive key and the
   `Cipher-IV` tag.

For ArFS v0.16+ drives (`Drive-Key-Derivation: argon2id-v1`), the password is
first stretched with **Argon2id** before HKDF. ArFS v0.17 adds **Drive Key
Versions**: a password change writes a Drive Key entity carrying the drive's
earlier keys, encrypted under the new one, so a reader with the newest
password can recover every key the drive ever had.

The generic primitives are exposed as reusable classes:

- `crypto::DeepHash` — the Arweave deepHash algorithm (SHA-384 merkle root
  over nested blobs/lists), used for transaction and DataItem signing.
- `arfs::ANS104` — the ANS-104 DataItem format: Avro tag serialization
  (`encodeTags`) and the signature-data deepHash (`getSignatureData`).
- `crypto::HKDF` — HKDF-SHA256 key derivation (RFC 5869).
- `crypto::AESGCM` — AES-256-GCM authenticated decryption.
- `crypto::Argon2idV1` — Argon2id password stretching (ArFS v0.16).
- `arfs::DriveKeyVersions` — ArFS v0.17 drive key versions (key ring).

### Writing ArFS entities (`arfs::ArfsWriter`)

The `arfs::ArfsWriter` class writes ArFS entities (drives, folders, files) to
Arweave via the ArDrive Turbo upload service. It builds the ArFS metadata
JSON, encrypts it for private drives, wraps it in an ANS-104 DataItem and
uploads it to Turbo.

```cpp
artools::crypto::PEM wallet("wallet.pem");
artools::arfs::ArfsWriter writer;

// Create a public drive.
std::string driveId = writer.createDrive(wallet, "My Drive", false, "");

// Create a private (encrypted) drive.
std::string privateDriveId =
    writer.createDrive(wallet, "My Private Drive", true, "drive-password");
```

The write path builds on two lower-level classes:

- `arfs::DataItem` — creates, signs and serializes an ANS-104 DataItem. The
  binary format matches arbundles exactly: a 2-byte little-endian signature
  type, the RSA-PSS signature (478-byte salt), the owner (RSA modulus), the
  optional target/anchor, the Avro-encoded tags (with little-endian tag
  counts), and the data. The signature is over the deepHash of the signature
  data; the DataItem id is the SHA-256 of the signature.
- `arfs::TurboUpload` — uploads a signed DataItem to a Turbo upload service
  (`POST /v1/tx` on `upload.ardrive.io` by default).

## User Documentation: `ar-fuse`

`ar-fuse` mounts an ArFS drive as a **FUSE filesystem**, so you can browse and
read a drive's files as if they were local. It is built only when FUSE3
(`libfuse3-dev`) is available.

### Invocation

```
ar-fuse <command> [options]
```

### Commands

| Command | Description |
|---|---|
| `mount <drive-id\|drive-name> <mountpoint> [--password <pw>] [--buffer <dir>]` | Mounts an ArFS drive as a FUSE filesystem |
| `help` | Shows the help |
| `version` | Shows the version |

### Global Options (Wallet Source)

| Option | Description |
|---|---|
| `--mnemonic ["<phrase>"]` | Loads the wallet from a BIP-39 phrase; without a phrase, prompts interactively |
| `--jwk <path>` | Loads the wallet from a JWK file |
| `--pem <path>` | Loads the wallet from a PEM file |
| `--gateway <host[:port]>` | Custom Arweave gateway (default: `turbo-gateway.com:443`) |

Unlike `ar-drive`/`ar-wallet`, `ar-fuse` does **not** fall back to the default
PEM file. A **public** drive needs no wallet at all, so you can mount it
without any wallet option. A **private** drive requires the owning wallet
(`--mnemonic`/`--jwk`/`--pem`) and the drive password.

### Examples

```bash
# Mount a public drive (no wallet needed)
ar-fuse mount 37d46929-9f13-4eaf-9037-c64ed2b63388 /mnt/ardrive

# Mount a private drive (wallet + password)
ar-fuse mount 0a8f3584-66d6-4f12-be10-95356efd0356 /mnt/ardrive \
    --jwk wallet.json --password "pw"

# Mount a private drive by name with a custom buffer directory
ar-fuse mount "My Drive" /mnt/ardrive --jwk wallet.json --password "pw" \
    --buffer /tmp/ardrive-cache

# Browse the mounted drive
ls /mnt/ardrive/testdrive/
cat /mnt/ardrive/testdrive/lorem.txt

# Create a top-level folder (mkdir)
mkdir /mnt/ardrive/testdrive/NewFolder

# Create a nested folder inside an existing folder
mkdir /mnt/ardrive/testdrive/ExistingFolder/SubFolder

# Upload a file by copying it into the mount (top-level)
cp /path/to/file.txt /mnt/ardrive/testdrive/file.txt

# Upload a file into a specific folder
cp /path/to/photo.jpg /mnt/ardrive/testdrive/ExistingFolder/photo.jpg

# Unmount when done
fusermount3 -u /mnt/ardrive
```

### How it works

- The drive's folder tree is built from its state. On mount, `ar-fuse` uses
  the shared drive-state cache (`~/.ar-tools/cache/<drive-id>.json`); if it is
  empty, the state is fetched fresh from the gateway (a sync), seeded from the
  snapshot cache, and written back to the drive-state cache so the next mount
  is served from disk.
- File data is fetched **lazily**: on the first read of a file, the data is
  downloaded from the gateway and written to a local **buffer directory**
  (default `~/.ar-tools/fuse/<drive-id>/`). Subsequent reads are served from
  the buffer without network access.
- **`mkdir` creates folders** on the drive: it calls `ArfsWriter::createFolder`
  to upload a new Folder entity to Turbo, then updates the in-memory state so
  the new folder is visible immediately. Both top-level folders (under the
  drive root) and nested folders (inside an existing folder) are supported.
  Creating a folder requires the owning wallet (a public drive has no wallet
  to sign with, so `mkdir` returns `EPERM`).
- **Copying a file into the mount uploads it**: `cp` (or any write that
  creates a file) buffers the data and, on close, uploads it via
  `ArfsWriter::createFile` (a data transaction + a metadata transaction). The
  new file is then visible in the mount immediately. Only sequential writes
  from offset 0 are supported — dynamically extending an existing file is not
  supported. Uploading requires the owning wallet. The file's MIME type is
  inferred from its extension (`ArfsWriter::contentTypeForName`) and set on
  the data transaction's `Content-Type` tag.
- The mount root contains a single directory named after the drive; folders
  and files appear beneath it.

### Requirements

- FUSE3 (`libfuse3-dev`) must be installed to build `ar-fuse`.
- Mounting requires the `/dev/fuse` device and appropriate permissions (root,
  or `user_allow_other` in `/etc/fuse.conf`).

## References

The ArFS implementation follows the official ArFS specification:

- **ArFS documentation**: <https://docs.ar.io/build/advanced/arfs/>
- **ArFS reading data**: <https://docs.ar.io/build/advanced/arfs/reading-data/>
- **ArFS reference implementation** (ardrive-web):
  <https://github.com/ardriveapp/ardrive-web/blob/dev/docs/ArweaveFS.md>
- **Arweave GraphQL**: <https://docs.ar.io/build/advanced/arweave-graphql/>

## Security Notes

- The mnemonic is only shown when creating a wallet (`create-*`) and is the
  only way to restore a wallet **without** a PEM/JWK file. Store it securely
  and offline. It **cannot** be reconstructed from a PEM/JWK (one-way
  function: mnemonic → root seed → RSA key).
- A wallet can be restored from a PEM or JWK file at any time; the mnemonic
  is only required if no such file exists.
- Mnemonic phrases are validated against the **BIP-39 checksum**: a mistyped
  word is rejected instead of silently deriving a different (empty) wallet.
- `create-pem`/`create-jwk` refuse to overwrite an existing file unless
  `--force` is given.
- Written key files (PEM/JWK) are created atomically with **owner-only
  permissions** (`0600`), so other users on the system cannot read the
  private key.
- Sensitive in-memory state (mnemonic, root seed, DRBG state) is
  cryptographically overwritten (`OPENSSL_cleanse`) when a BIP-39 instance is
  destroyed.
- The interactive mnemonic input (`--mnemonic` without an argument) prevents
  the phrase from appearing in the shell history, and disables the terminal
  echo so it does not remain in the scrollback either. Prefer it over passing
  the phrase as a command-line argument, which is visible in the process list.
- The drive password (`--password`) is likewise visible in the process list
  and shell history when passed as a command-line argument. Prefer `--password`
  **without** a value, which prompts interactively with the terminal echo
  disabled. The same applies to `ar-fuse mount`.
- `send` checks the wallet balance locally before signing: an amount that
  exceeds the balance plus the transaction fee is rejected without a network
  submission.
- Network requests enforce TLS ≥ 1.2 with certificate and hostname
  verification, and use a 30-second connect/read/write timeout so a stalled
  gateway cannot hang the client.

## License

This project is licensed under the **GNU General Public License v3.0 or later**
(GPL-3.0-or-later). See [LICENSE](LICENSE).

