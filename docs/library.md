## Error handling (`Result`)

Public APIs that can fail at runtime return `artools::Result<T>`, an alias for
`std::expected<T, artools::Error>` (C++23). `Error` carries a stable category
(`ErrorCode`) and a human-readable message:

```cpp
auto drive = artools::arfs::Metadata::driveFromJson(json);
if (!drive) {
  // drive.error().code is e.g. ErrorCode::Parse
  std::cerr << "invalid metadata: " << drive.error().message << "\n";
} else {
  std::cout << "drive: " << drive->name << "\n";
}
```

`ErrorCode` categories: `Network`, `Protocol`, `Parse`, `Io`, `NotFound`,
`BadPassword`, `InvalidArgument`, `Crypto`, `Unknown`.

Result-based APIs include:

- `Metadata::driveFromJson()` / `folderFromJson()` / `fileFromJson()`
- `SnapshotParser::parse()`
- `DriveReader::parseRevisions()`
- `protocol::GetBalance::query()`
- `wallet::WalletInstance::tryGetBalance()`
- `cli::loadWalletResult()`

The throwing API remains as wrappers around the result-based core using
`artools::unwrapOrThrow()`; the `GetBalance` constructors and `cli::loadWallet`
are marked deprecated. The CLI maps error categories to stable process exit
codes via `cli::exitCodeFor()`: `0` success, `1` generic, `2` invalid
argument, `3` network, `4` protocol, `5` I/O, `6` bad password.

# libartools

## Topping up Turbo credits (`protocol::TopUpTurbo`)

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

## Claiming a crypto payment (`protocol::ClaimPayment`)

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

## Payment receive addresses (`protocol::GetPaymentAddresses`)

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

## ArFS Drives (`arfs::Drives`)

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

## Reading ArFS drives (`arfs::DriveReader`)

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

## Drive caches and snapshots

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

## ArFS drive key derivation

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

## Writing ArFS entities (`arfs::ArfsWriter`)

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

To rename or move an existing entity, `ArfsWriter` uploads a new revision with
the same entity id and the updated `name`/`Parent-Folder-Id`:

```cpp
// Upload a new File-Id revision (no new data transaction).
artools::arfs::FileEntity file = state.files.at(fileId);
file.name = "renamed.txt";
writer.updateFile(wallet, driveId, file, isPrivate, "pw");

// Upload a new Folder-Id revision with a new name and/or parent folder.
artools::arfs::FolderEntity folder = state.folders.at(folderId);
folder.name = "New Name";
folder.parentFolderId = targetFolderId;
writer.updateFolder(wallet, driveId, folder, isPrivate, "pw");
```

Arweave is append-only permanent storage: `updateFile`/`updateFolder` do not
delete anything, and all previous revisions remain publicly retrievable
forever. For private drives the new metadata revision is encrypted with the
drive/file key exactly like the original.

The write path builds on two lower-level classes:

- `arfs::DataItem` — creates, signs and serializes an ANS-104 DataItem. The
  binary format matches arbundles exactly: a 2-byte little-endian signature
  type, the RSA-PSS signature (478-byte salt), the owner (RSA modulus), the
  optional target/anchor, the Avro-encoded tags (with little-endian tag
  counts), and the data. The signature is over the deepHash of the signature
  data; the DataItem id is the SHA-256 of the signature.
- `arfs::TurboUpload` — uploads a signed DataItem to a Turbo upload service
  (`POST /v1/tx` on `upload.ardrive.io` by default).
