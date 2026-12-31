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

## TLS and HTTP transport (`transport::TLSClient`)

`transport::TLSClient` is the synchronous HTTPS transport used by the protocol
and ArFS helpers. One instance owns one TCP/TLS connection. The constructor
resolves the host, connects, verifies the peer certificate and performs the
TLS handshake; construction fails with `std::runtime_error` if any step fails.
Instances are non-copyable and non-movable.

### Module layout

The implementation is split into small, single-purpose layers:

| Component | Responsibility |
|---|---|
| `TLSClient` (`TLSClient.h/.cpp`) | Public API and orchestration of one request/response exchange |
| `HttpRequest.cpp` | Validates and serialises `HttpRequest` into an HTTP/1.1 request, including CRLF-injection checks |
| `HttpParser.h/.cpp` | Validates response heads, framing and chunked bodies; implements `StreamResponseReader`, which is shared by `stream()`, `exchange()` and the raw `read()` compatibility API |
| `Deadline.h` | Overall deadline and per-I/O idle timeout shared by connect, handshake and read/write |
| `TcpSocket.h` + `TcpSocketPosix.cpp` / `TcpSocketWin32.cpp` | RAII socket, fail-fast non-blocking connect, socket timeouts and platform error helpers |
| `TlsConnection.h/.cpp` | Ownership of `TcpSocket`, `SSL_CTX`/`SSL`, verification, SNI, TLS I/O and best-effort shutdown |

Data flow for a structured request:

```text
TLSClient::exchange/stream
  -> buildHttpRequest()                  (HttpRequest.cpp)
  -> TlsConnection::write()              (SSL_write with deadline)
  -> TlsConnection::readSome()           (SSL_read with deadline)
  -> StreamResponseReader::feed/finish() (HttpParser.cpp)
  -> BodySink callback                   (exchange collects into std::string,
                                          stream forwards to caller)
```

The legacy raw API (`write()` / `read()`) remains for callers that need raw
HTTP bytes. `read()` feeds the same `StreamResponseReader` and trims the raw
buffer to the bytes belonging to the complete response, so it does not
duplicate the framing state machine.

### Timeouts and lifecycle

- The default overall deadline is **5 minutes** (`TLSClient` constructor
  parameter). Each individual socket operation uses at most a **30 second idle
  timeout**, capped by the remaining overall time.
- The deadline covers TCP connect, TLS handshake and all reads/writes. Timeouts
  throw `std::runtime_error`; there is no automatic retry or reconnect.
- Requests send `Connection: close`, so an instance is intended for one
  request/response exchange (plus optional reads of that response). A failed
  exchange leaves the connection in an unspecified state and it should not be
  reused.
- Destruction attempts a non-blocking `SSL_shutdown()` and then closes the
  socket through `TcpSocket` RAII.
- `TLSClient` is **not thread-safe**. Calls on one instance must be serialised;
  `BodySink` callbacks run synchronously on the calling thread and exceptions
  from the sink propagate out of `stream()`/`exchange()`.

### Request and response semantics

- `exchange(request, maxBytes)` returns status, headers and the decoded body as
  a `std::string`.
- `stream(request, sink, maxBytes)` emits decoded body chunks through `BodySink`
  and returns status, headers and the decoded byte count. It is intended for
  large responses and avoids buffering the complete body.
- For `exchange()`/`stream()`, `maxBytes` limits the **decoded body** (default
  256 MiB). The raw `read()` path limits the complete raw response size.
- `HttpResponse::header(name)` performs case-insensitive lookup; stored header
  names are lowercase. `HttpResponse::ok()` is true for status 200-299.
- `HttpRequest` defaults to `GET /` with `Accept: application/json`. The builder
  adds `Host`, `User-Agent`, optional `Accept`/`Content-Type`, caller headers,
  `Content-Length` when applicable and `Connection: close`.
- Request validation rejects empty method/host/path, whitespace/CR/LF injection
  in method/host/path/headers and invalid header names.

### HTTP validation and limits

The response parser is intentionally strict:

- Response headers are limited to **64 KiB**; the header block must end with
  `\r\n\r\n`. Folded headers are rejected.
- Status codes must be three digits in the range 100-599.
- `Content-Length` must be a decimal number without overflow; conflicting values
  are rejected.
- `Transfer-Encoding` accepts only `identity` and a final `chunked` token;
  combining `Content-Length` with `Transfer-Encoding` is rejected.
- Chunked bodies support chunk extensions and trailers, validate CRLF
  delimiters and detect truncation. Chunk-size lines and trailer lines are
  limited to **8 KiB** each.
- Responses without `Content-Length` or `Transfer-Encoding` are read until the
  peer closes the connection. Clean TLS close is required; unexpected EOF
  without a proper close is reported as a TLS error.
- Truncated or malformed responses throw `std::runtime_error`. Error messages
  use operation prefixes such as `Connection failed`, `TLS handshake failed`,
  `TLS read failed` and `TLS stream failed`.
- Static helpers `extractPayload()`, `getHttpStatusCode()` and the
  `ensureHttpSuccess()` overloads operate on already-received bytes and do not
  perform network I/O. `ensureHttpSuccess()` extracts at most 513 body bytes
  for the error message, so large error responses do not cause a full body
  copy.

### Memory behavior

- `TLSClient` has no large preallocated members. Each read path uses a **16 KiB**
  stack buffer (`SSL_RECORD_SIZE`); OpenSSL allocates its own connection state.
- The serialised request is a local buffer in `sendRequest()` and is released
  immediately after `write()` completes. Building it transiently holds the
  caller's `HttpRequest::body`, the intermediate raw string and the returned
  byte vector. There is no request-size limit.
- Response headers are limited to 64 KiB logically. Because the limit is
  checked after appending a read chunk, the header buffer can transiently reach
  about 80 KiB before throwing; it is released after header parsing.
- `stream()` does not buffer the decoded body; memory use is controlled by the
  caller's `BodySink`.
- `exchange()` buffers the decoded body up to `maxBytes`. For a known
  `Content-Length` up to 1 MiB, the string reserves that exact size; larger or
  unknown-length bodies grow geometrically with the requested capacity capped
  at `maxBytes`. Error paths free the partially collected body on unwinding.
- Raw `read()` writes into the caller's vector. `clear()` retains its existing
  capacity, the raw response size is limited by `maxBytes`, and the capacity is
  not shrunk after the call.
- Chunked framing keeps only a small look-ahead buffer (normally about one
  16 KiB read). Overlong chunk-size or trailer lines fail at the 8 KiB limit
  instead of growing without bound.

### TLS security

- OpenSSL **3.0+** is required. TLS 1.2 is the minimum protocol version.
- Peer certificates are verified against the system trust store
  (`SSL_CTX_set_default_verify_paths()`).
- Hostnames are verified with DNS SAN matching via `SSL_set1_host()` and sent
  as SNI. IP literals are verified as IP SANs via
  `X509_VERIFY_PARAM_set1_ip_asc()` and are not sent as SNI.
- There is no option to disable certificate or hostname verification.
- OpenSSL error handling checks `SSL_get_error()` before draining the OpenSSL
  error queue so timeout and socket errors are classified correctly.

### Platform layer and maintenance

The transport core (`TLSClient`, `TlsConnection`, `HttpParser`, `Deadline`) is
platform-independent and contains no `#ifdef _WIN32`. CMake selects exactly one
socket implementation (`TcpSocketPosix.cpp` or `TcpSocketWin32.cpp`); both
implement the same `TcpSocket` methods and platform helper functions declared
in `TcpSocket.h`. Porting to another platform means implementing that interface
and adding the source file to the CMake `WIN32`/non-`WIN32` selection.

Typical maintenance points:

- timeouts and idle caps: `Deadline.h`
- connect/socket behavior: platform `TcpSocket*.cpp`
- TLS/OpenSSL policy and verification: `TlsConnection.cpp`
- request validation/serialisation: `HttpRequest.cpp`
- HTTP framing, chunking and size limits: `HttpParser.h/.cpp`
- public API and orchestration: `TLSClient.h/.cpp`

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
