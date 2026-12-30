# ar-fuse

`ar-fuse` mounts an ArFS drive as a **FUSE filesystem**, so you can browse,
read and write a drive's files as if they were local. It is built only when
FUSE3 (`libfuse3-dev`) is available.

## Invocation

```
ar-fuse <command> [options]
```

## Commands

| Command | Description |
|---|---|
| `mount <drive-id\|drive-name> <mountpoint> [--password] [--buffer <dir>]` | Mounts an ArFS drive as a FUSE filesystem |
| `help` | Shows the help |
| `version` | Shows the version |

## Global Options (Wallet Source)

| Option | Description |
|---|---|
| `--mnemonic` | Prompts for a BIP-39 phrase with terminal echo disabled |
| `--mnemonic-file <path>` | Loads the wallet from the first line of a mnemonic file (must be owner-only, `0600`) |
| `--mnemonic-stdin` | Reads the mnemonic phrase from stdin |
| `--jwk <path>` | Loads the wallet from a JWK file |
| `--pem <path>` | Loads the wallet from a PEM file |
| `--gateway <host[:port]>` | Custom Arweave gateway (default: `turbo-gateway.com:443`) |

### Password Options

The drive password can be given as `--password` (prompts with terminal echo
disabled), `--password-file <path>` (owner-only `0600` regular file; first line
is read) or `--password-stdin` (pipe/secret manager). The sources are mutually
exclusive. An inline password value (`--password <pw>`) is rejected because
command-line arguments are visible in process listings and shell history.

### Non-interactive Examples (stdin and files)

The first line is read from stdin/files; CR/LF are trimmed. Keep secret files
owner-only (`0600`).

```bash
# Private drive: password from a file via stdin
ar-fuse mount "My Private Drive" /mnt/ardrive --jwk wallet.json \
    --password-stdin < ~/.config/ar-drive/test-drive.pw

# Private drive: password from a secret manager
pass show ar-drive/test-drive | ar-fuse mount "My Private Drive" /mnt/ardrive \
    --jwk wallet.json --password-stdin

# Private drive: password via --password-file (owner-only 0600 regular file)
ar-fuse mount "My Private Drive" /mnt/ardrive --jwk wallet.json \
    --password-file ~/.config/ar-drive/test-drive.pw

# Wallet mnemonic from a file via stdin (e.g. public drive by name)
ar-fuse mount "My Public Drive" /mnt/ardrive --mnemonic-stdin \
    < ~/.config/ar-tools/mnemonic.txt

# Wallet mnemonic from a file directly (owner-only 0600 regular file)
ar-fuse mount "My Public Drive" /mnt/ardrive \
    --mnemonic-file ~/.config/ar-tools/mnemonic.txt

# Wallet mnemonic from a secret manager
pass show ar-tools/mnemonic | ar-fuse mount "My Public Drive" /mnt/ardrive \
    --mnemonic-stdin
```

Avoid `echo`/`printf` of secrets directly in an interactive shell, because the
command ends up in the shell history. Do not combine an interactive
`--mnemonic` prompt with `--password-stdin` (both read stdin); use
`--jwk`/`--pem` or `--mnemonic-file` with `--password-stdin`, or supply the
mnemonic line first and the password line second when using both stdin options.

Unlike `ar-drive`/`ar-wallet`, `ar-fuse` does **not** fall back to the default
PEM file. A **public** drive needs no wallet at all, so you can mount it
without any wallet option. A **private** drive requires the owning wallet
(`--mnemonic`/`--jwk`/`--pem`) and the drive password.

## Examples

```bash
# Mount a public drive (no wallet needed)
ar-fuse mount 37d46929-9f13-4eaf-9037-c64ed2b63388 /mnt/ardrive

# Mount a private drive (wallet + password)
ar-fuse mount 0a8f3584-66d6-4f12-be10-95356efd0356 /mnt/ardrive \
    --jwk wallet.json --password

# Mount a private drive by name with a custom buffer directory
ar-fuse mount "My Drive" /mnt/ardrive --jwk wallet.json --password \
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

# Unmount when done (Ctrl-C also stops ar-fuse and unmounts cleanly)
fusermount3 -u /mnt/ardrive
```

## How it works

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
- **`rename`/`move`**: renaming or moving a file or folder uploads a new
  ArFS metadata revision with the same entity id and the updated name and/or
  `Parent-Folder-Id`; files keep their existing data transaction. The old
  revision remains on Arweave permanently. Destination names are never
  overwritten (the call fails with `EEXIST`), folders cannot be moved into
  their own descendants, and the drive root itself cannot be renamed/moved.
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
- **Arweave data is permanent and public**: there is no `unlink`/`rmdir`/
  `truncate`, and no overwrite/delete of already uploaded data. Every
  revision created by `mkdir`, writing/`cp`, or `rename` stays on Arweave
  forever and is publicly retrievable. For private drives only the ciphertext
  is stored; the encryption key/password is the only confidentiality
  boundary.

## Requirements

- FUSE3 (`libfuse3-dev`) must be installed to build `ar-fuse`.
- Mounting requires the `/dev/fuse` device and appropriate permissions (root,
  or `user_allow_other` in `/etc/fuse.conf`).
