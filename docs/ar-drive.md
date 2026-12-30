# ar-drive

`ar-drive` is a command-line utility for reading and writing ArFS drives:
listing the drives owned by a wallet, inspecting a drive's metadata, listing
its files and folders, downloading file data, syncing a drive's state to a
local cache, and creating drives, folders, snapshots, manifests and file
uploads. It shares the wallet-loading options with `ar-wallet`.

## Invocation

```
ar-drive <command> [global options]
```

## Commands

| Command | Description |
|---|---|
| `list-drives [--password]` | Lists the ArFS drives of the wallet |
| `drive-info <drive-id\|drive-name> [--password]` | Shows a drive's metadata |
| `list-files <drive-id\|drive-name> [--password]` | Lists the files and folders of a drive |
| `download <drive-id\|drive-name> <file-id\|file-name> [--password] [--out <path>\|--stdout]` | Downloads a file's data |
| `sync <drive-id\|drive-name> [--password] [--cache <path>]` | Syncs a drive's state to a local cache |
| `create-drive <name> [--private] [--password]` | Creates a new drive (public or private) |
| `create-folder <drive-id> <name> [--parent <folder-id>] [--password]` | Creates a folder inside a drive |
| `create-snapshot <drive-id> [--password]` | Creates a snapshot of a drive |
| `create-manifest <drive-id> [--folder <folder-id>] [--password]` | Creates a path manifest for a folder |
| `upload <drive-id> <path> [--parent <folder-id>] [--content-type <type>] [--password]` | Uploads a file to a drive |
| `upload-folder <drive-id> <path> [--parent <folder-id>] [--password]` | Recursively uploads a directory to a drive |
| `rename <drive-id\|drive-name> <file-or-folder-id\|name> <new-name> [--parent <folder-id>] [--password]` | Renames (and optionally moves) a file or folder via a new ArFS revision |
| `move <drive-id\|drive-name> <file-or-folder-id\|name> <folder-id\|folder-name> [--password]` | Moves a file or folder to another folder via a new ArFS revision |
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

## Global Options (Wallet Source)

| Option | Description |
|---|---|
| `--mnemonic` | Prompts for a BIP-39 phrase with terminal echo disabled |
| `--mnemonic-file <path>` | Loads the wallet from the first line of a mnemonic file (must be owner-only, `0600`) |
| `--mnemonic-stdin` | Reads the mnemonic phrase from stdin |
| `--jwk <path>` | Loads the wallet from a JWK file |
| `--pem <path>` | Loads the wallet from a PEM file (overrides the default) |
| `--gateway <host[:port]>` | Custom Arweave gateway (default: `turbo-gateway.com:443`) |
| `--owner <address>` | An explicit owner address for resolving public drive names without a wallet |

### Password Options

Commands that access private drives accept the drive password from one of three
mutually exclusive sources:

| Option | Description |
|---|---|
| `--password` | Prompts interactively; terminal echo is disabled (recommended for humans) |
| `--password-file <path>` | Reads the first line (CR/LF trimmed) from a regular, non-symlink file owned by the current user with `0600` permissions |
| `--password-stdin` | Reads the password from stdin (for pipes and secret managers) |

An inline password value (`--password <pw>`) is rejected: command-line
arguments are visible in process listings and shell history.

### Non-interactive Examples (stdin and files)

Both the drive password and the wallet mnemonic can be supplied without
placing them on the command line. The first line is read; CR/LF are trimmed.
Keep secret files owner-only (`0600`).

```bash
# Drive password from a file via stdin (file should be 0600)
ar-drive list-drives --password-stdin < ~/.config/ar-drive/test-drive.pw

# Drive password from a secret manager
pass show ar-drive/test-drive | ar-drive drive-info "My Private Drive" \
    --jwk wallet.json --password-stdin

# Drive password via --password-file (regular, non-symlink, owner-only 0600)
ar-drive drive-info "My Private Drive" --jwk wallet.json \
    --password-file ~/.config/ar-drive/test-drive.pw

# Mnemonic from a file via stdin (file should be 0600)
ar-drive list-drives --mnemonic-stdin < ~/.config/ar-tools/mnemonic.txt

# Mnemonic from a secret manager
pass show ar-tools/mnemonic | ar-drive create-folder <drive-id> archive \
    --mnemonic-stdin

# Mnemonic via --mnemonic-file (regular, non-symlink, owner-only 0600)
ar-drive create-drive "My New Drive" --mnemonic-file ~/.config/ar-tools/mnemonic.txt
```

Avoid `echo`/`printf` of secrets directly in an interactive shell, because the
command ends up in the shell history; use a `0600` file, a pipe from your secret
manager, or the interactive prompts (`--password`, `--mnemonic`).

If a private drive needs both a wallet mnemonic and a password, avoid mixing
`--password-stdin` with an interactive `--mnemonic` prompt: both read from
stdin. Use `--jwk`/`--pem` with `--password-stdin`, or `--mnemonic-file` with
`--password-stdin`/`--password-file`. (If both `--mnemonic-stdin` and
`--password-stdin` are used, provide the mnemonic line first, then the
password line.)

A **public** drive needs no wallet at all, so you can read it without any
wallet option. A **private** (encrypted) drive needs the owning wallet; if no
wallet option is given, `ar-drive` falls back to the default wallet at
`~/.ar-tools/wallet.pem`.

To resolve a **public** drive by name without a wallet, pass the owner's
address with `--owner`.

## Examples

```bash
# List the drives of the default wallet
ar-drive list-drives

# List drives including private ones (with password)
ar-drive list-drives --password

# List drives of a wallet from a JWK file
ar-drive list-drives --jwk wallet.json

# List drives without a password (public drives are named, private are "(encrypted)")
ar-drive list-drives --mnemonic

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
ar-drive drive-info 0a8f3584-66d6-4f12-be10-95356efd0356 --password

# Show a drive's metadata (by name)
ar-drive drive-info "My Drive" --password

# List the files and folders of a drive
ar-drive list-files 0a8f3584-66d6-4f12-be10-95356efd0356 --password

# Download a file's data to the file name
ar-drive download 0a8f3584-66d6-4f12-be10-95356efd0356 \
    7810287d-2ef4-4aa9-b616-2ee8a4650e37 --password

# Download a file's data by file name
ar-drive download 0a8f3584-66d6-4f12-be10-95356efd0356 \
    lorem.txt --password

# Download a file's data to a specific path
ar-drive download 0a8f3584-66d6-4f12-be10-95356efd0356 \
    7810287d-2ef4-4aa9-b616-2ee8a4650e37 --password --out /tmp/lorem.txt

# Download a file's data to stdout (for piping/redirecting)
ar-drive download 0a8f3584-66d6-4f12-be10-95356efd0356 \
    lorem.txt --password --stdout | cat

# Pipe a downloaded file into another command
ar-drive download 0a8f3584-66d6-4f12-be10-95356efd0356 \
    lorem.txt --password --stdout | wc -c

# Redirect a downloaded file to a file via the shell
ar-drive download 0a8f3584-66d6-4f12-be10-95356efd0356 \
    lorem.txt --password --stdout > /tmp/lorem.txt

# Download a file's data to a demo file name
ar-drive download 0a8f3584-66d6-4f12-be10-95356efd0356 \
    7810287d-2ef4-4aa9-b616-2ee8a4650e37 --password --out lorem-demo.txt

# Sync a drive's state to the default cache (~/.ar-tools/cache/<drive-id>.json)
ar-drive sync 0a8f3584-66d6-4f12-be10-95356efd0356 --password

# Sync a drive's state to a custom cache path
ar-drive sync 0a8f3584-66d6-4f12-be10-95356efd0356 --password \
    --cache /tmp/drive-cache.json

# Create a new public drive
ar-drive create-drive "My New Drive" --mnemonic

# Create a new private (encrypted) drive
ar-drive create-drive "My Private Drive" --private \
    --password --mnemonic

# Create a top-level folder inside a drive
ar-drive create-folder 0a8f3584-66d6-4f12-be10-95356efd0356 "My Folder" \
    --password --mnemonic

# Create a nested folder inside an existing folder
ar-drive create-folder 0a8f3584-66d6-4f12-be10-95356efd0356 "Sub Folder" \
    --parent <parent-folder-id> --password --mnemonic

# Create a snapshot of a drive
ar-drive create-snapshot 0a8f3584-66d6-4f12-be10-95356efd0356 \
    --password --mnemonic

# Upload a file to the drive root
ar-drive upload 0a8f3584-66d6-4f12-be10-95356efd0356 /path/to/file.txt \
    --password --mnemonic

# Upload a file into a specific folder
ar-drive upload 0a8f3584-66d6-4f12-be10-95356efd0356 /path/to/photo.jpg \
    --parent <folder-id> --content-type image/jpeg \
    --password --mnemonic

# Create a path manifest for a folder
ar-drive create-manifest 0a8f3584-66d6-4f12-be10-95356efd0356 \
    --folder <folder-id> --password --mnemonic

# Rename a file or folder (new revision, same entity id)
ar-drive rename 0a8f3584-66d6-4f12-be10-95356efd0356 lorem.txt lorem-renamed.txt \
    --password --mnemonic

# Rename and move a folder in one step
ar-drive rename 0a8f3584-66d6-4f12-be10-95356efd0356 "My Folder" "New Name" \
    --parent <folder-id> --password --mnemonic

# Move a file or folder to another folder (name unchanged)
ar-drive move 0a8f3584-66d6-4f12-be10-95356efd0356 "New Name" "My Folder" \
    --password --mnemonic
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

## Referencing drives and files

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
ar-drive drive-info 0a8f3584-66d6-4f12-be10-95356efd0356 --password

# Drive by name
ar-drive drive-info "My Drive" --password

# File by UUID
ar-drive download 0a8f3584-66d6-4f12-be10-95356efd0356 \
    7810287d-2ef4-4aa9-b616-2ee8a4650e37 --password

# File by name
ar-drive download 0a8f3584-66d6-4f12-be10-95356efd0356 \
    lorem.txt --password
```

## Creating drives (`create-drive`)

The `create-drive` command creates a new ArFS drive. It builds the Drive and
Root Folder metadata, wraps each in an ANS-104 DataItem and uploads both to
the ArDrive Turbo upload service (`upload.ardrive.io`). A **public** drive
stores its metadata in plaintext; a **private** drive encrypts it with
**AES-256-GCM** under a drive key derived from the wallet and the drive
password (see [ArFS drive key derivation](library.md#arfs-drive-key-derivation)).

```
ar-drive create-drive <name> [--private] [--password]
```

| Option | Description |
|---|---|
| `<name>` | The drive name (also used as the root folder name) |
| `--private` | Create a private (encrypted) drive |
| `--password` | Prompts for the drive password (required for private drives); see [Password Options](#password-options) |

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

## Creating folders (`create-folder`)

The `create-folder` command creates a new folder inside a drive. It builds
the Folder metadata, wraps it in an ANS-104 DataItem and uploads it to Turbo.
A **private** drive's folder metadata is encrypted with **AES-256-GCM** under
the drive key.

```
ar-drive create-folder <drive-id> <name> [--parent <folder-id>] [--password]
```

| Option | Description |
|---|---|
| `<drive-id>` | The drive's UUID |
| `<name>` | The folder name |
| `--parent <folder-id>` | The parent folder's UUID; without it, the folder is created at the drive root |
| `--password` | Prompts for the drive password (required for private drives); see [Password Options](#password-options) |

`create-folder` always needs a wallet (to sign the DataItems). On success it
prints the new `Folder-Id`:

```
Created folder 'My Folder' (329b42e1-8dca-40cf-8a47-6e347daf9894) [private]
```

> **Note**: Like `create-drive`, `create-folder` makes live network requests
> and uploads a real transaction to Turbo.

## Creating snapshots (`create-snapshot`)

The `create-snapshot` command creates an ArFS snapshot of a drive. It fetches
all of the drive's transactions from the gateway, rolls them up into a
snapshot JSON body (`txSnapshots` array with each transaction's `gqlNode` and
`jsonMetadata`), wraps it in an ANS-104 DataItem and uploads it to Turbo. For
private drives the metadata is base64url-encoded.

```
ar-drive create-snapshot <drive-id> [--password]
```

| Option | Description |
|---|---|
| `<drive-id>` | The drive's UUID |
| `--password` | Prompts for the drive password (required for private drives); see [Password Options](#password-options) |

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

## Creating manifests (`create-manifest`)

The `create-manifest` command builds an Arweave path manifest for a folder's
files. It maps each file's path relative to the folder to its data
transaction id, so a gateway can serve the folder at
`arweave.net/{manifest-tx-id}/{path}`. No index or fallback is set — the
manifest is used purely to list a folder's contents. The manifest is uploaded
to Turbo as an ANS-104 DataItem.

```
ar-drive create-manifest <drive-id> [--folder <folder-id>] [--password]
```

| Option | Description |
|---|---|
| `<drive-id>` | The drive's UUID |
| `--folder <folder-id>` | The folder whose files are listed; without it, the drive root is used |
| `--password` | Prompts for the drive password (required for private drives); see [Password Options](#password-options) |

`create-manifest` always needs a wallet (to sign the DataItem). On success it
prints the manifest transaction id:

```
Created manifest '<tx-id>' for drive 5fe3137e-1a88-48f9-86ba-d201e52d3f26
```

> **Note**: Like `create-snapshot`, `create-manifest` makes live network
> requests and uploads a real transaction to Turbo.

## Renaming and moving (`rename`, `move`)

ArFS entities have a stable UUID across revisions. Renaming or moving a file or
folder creates a **new metadata revision with the same File-Id/Folder-Id** and
the updated `name` and/or `Parent-Folder-Id`; no data transaction is re-uploaded
for files. Readers pick the newest revision per entity UUID, so the change takes
effect for later reads.

> **Permanent and public:** Arweave is append-only storage. The previous
> metadata revision (old name and old parent) remains on Arweave forever and
> is publicly retrievable. Renaming or moving is **not** a deletion or
> privacy measure; for private drives only the ciphertext is stored.

```
ar-drive rename <drive-id|drive-name> <file-or-folder-id|name> <new-name> [--parent <folder-id>] [--password]
ar-drive move <drive-id|drive-name> <file-or-folder-id|name> <folder-id|folder-name> [--password]
```

| Option | Description |
|---|---|
| `<drive-id|drive-name>` | The drive's UUID or name |
| `<file-or-folder-id|name>` | The entity to rename/move (UUID, or unique name) |
| `<new-name>` | The new name (must not contain `/`) |
| `--parent <folder-id>` | For `rename`: optionally move the entity into this folder at the same time |
| `<folder-id|folder-name>` | For `move`: the destination folder (UUID or unique name) |
| `--password` | Prompts for the drive password (required for private drives); see [Password Options](#password-options) |

Both commands always need a wallet (to sign the new metadata DataItem). The
entity id stays the same. Existing names in the destination folder are
rejected; overwriting or deleting an existing entity is not supported.
Folders cannot be moved into themselves or their descendants. For private
drives the new metadata revision is encrypted with the drive/file key exactly
like the original.

After a rename/move, run `sync` to refresh the local drive-state cache so
`list-files`/`download` see the new name/parent.

> **Note**: Like the upload commands, `rename` and `move` make live network
> requests and upload a real metadata transaction to Turbo.

## Uploading files (`upload`)

The `upload` command uploads a file to a drive. It uploads the file's data as
a **data transaction**, then uploads the file's metadata (referencing the data
transaction id) as a **metadata transaction**. For a private drive both are
encrypted with the file key derived from the drive key and the file id.

```
ar-drive upload <drive-id> <path> [--parent <folder-id>] [--content-type <type>] [--file-id <id>] [--password]
```

| Option | Description |
|---|---|
| `<drive-id>` | The drive's UUID |
| `<path>` | The local file path to upload |
| `--parent <folder-id>` | The parent folder's UUID; without it, the file is uploaded to the drive root |
| `--content-type <type>` | The file's MIME type; inferred from the file extension if omitted |
| `--file-id <id>` | An existing File-Id to **update** in place (new revision with the same File-Id); without it, a new file is created |
| `--password` | Prompts for the drive password (required for private drives); see [Password Options](#password-options) |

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

## Uploading folders (`upload-folder`)

The `upload-folder` command recursively uploads a local directory to a drive.
It creates a folder for each subdirectory and uploads each file, preserving
the directory structure.

```
ar-drive upload-folder <drive-id> <path> [--parent <folder-id>] [--password]
```

| Option | Description |
|---|---|
| `<drive-id>` | The drive's UUID |
| `<path>` | The local directory to upload |
| `--parent <folder-id>` | The parent folder's UUID; without it, the folder is uploaded to the drive root |
| `--password` | Prompts for the drive password (required for private drives); see [Password Options](#password-options) |

`upload-folder` always needs a wallet (to sign the DataItems). On success it
prints the id of the created top-level folder:

```
Uploaded folder '/tmp/test-upload-folder' (f69a53c6-6898-46ca-b2be-092c273e681d) [private]
```

`ar-fuse` supports the same via `cp -r`: copying a directory into the mount
creates the folders (`mkdir`) and uploads the files (`create`/`write`/`release`).
