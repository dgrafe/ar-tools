// SPDX-License-Identifier: GPL-3.0-or-later
//
// Copyright (C) 2026 Daniel Grafe <dgrafe@dgrafe.de>
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.

#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "arfs/Tags.h"

namespace artools {
namespace arfs {

/**
 * @brief ArFS entity data structures (ArFS v0.15).
 *
 * ArFS models a file system as a hierarchy of entities, each stored as one or
 * more Arweave transactions. The structs below mirror the ArFS metadata JSON
 * and the tags that identify each entity. See
 * https://docs.ar.io/build/advanced/arfs/entity-types/
 *
 * Every entity carries a stable UUID (Drive-Id, Folder-Id, File-Id) that is
 * shared across revisions. A rename, move or hide creates a new transaction
 * with the same UUID; clients keep the newest revision per UUID.
 */

/**
 * @brief A drive: the top-level grouping of folders and files.
 *
 * A drive is a single metadata transaction tagged Entity-Type=drive. Its
 * metadata JSON holds the drive name and the UUID of its root folder.
 */
struct DriveEntity {
  // Stable drive identifier (UUID), shared across renames.
  std::string driveId;
  // "public" or "private".
  std::string privacy;
  // Drive name from the metadata JSON.
  std::string name;
  // UUID of the drive's root folder.
  std::string rootFolderId;
  // Whether clients should hide the drive from end users (ArFS v0.14).
  bool isHidden = false;
  // Cipher used for private drives ("AES256-GCM"), empty for public drives.
  std::string cipher;
  // Base64url-encoded GCM IV, empty for public drives.
  std::string cipherIv;
  // Drive auth mode ("password"), empty for public drives.
  std::string driveAuthMode;
  // Drive signature type ("1" or "2", ArFS v0.15); empty for public drives.
  std::string signatureType;
  // How the drive key is derived (e.g. "argon2id-v1", ArFS v0.16); empty for
  // public drives or HKDF drives.
  std::string driveKeyDerivation;
  // The id of the drive key that encrypted this entity (ArFS v0.17); empty
  // when the original key was used.
  std::string driveKeyId;
  // Unix time (seconds) of the newest transaction.
  std::uint64_t unixTime = 0;
};

/**
 * @brief A folder: a logical grouping of other folders and files.
 *
 * A folder is a single metadata transaction tagged Entity-Type=folder. A
 * folder without a Parent-Folder-Id is the drive's root folder.
 */
struct FolderEntity {
  // Stable folder identifier (UUID), shared across renames.
  std::string folderId;
  // The drive this folder belongs to.
  std::string driveId;
  // UUID of the parent folder; empty for the drive root folder.
  std::string parentFolderId;
  // Folder name from the metadata JSON.
  std::string name;
  // Whether clients should hide the folder from end users (ArFS v0.14).
  bool isHidden = false;
  // Cipher used for private drives, empty for public drives.
  std::string cipher;
  // Base64url-encoded GCM IV, empty for public drives.
  std::string cipherIv;
  // Unix time (seconds) of the newest transaction.
  std::uint64_t unixTime = 0;
};

/**
 * @brief A file: uploaded data plus its metadata.
 *
 * A file is two transactions: a data transaction holding the file bytes, and
 * a metadata transaction tagged Entity-Type=file that names the file and
 * points to its data transaction via dataTxId.
 */
struct FileEntity {
  // Stable file identifier (UUID), shared across revisions.
  std::string fileId;
  // The drive this file belongs to.
  std::string driveId;
  // UUID of the parent folder.
  std::string parentFolderId;
  // File name with extension, e.g. "happyBirthday.jpg".
  std::string name;
  // Computed file size in bytes.
  std::uint64_t size = 0;
  // OS-reported last modified date, milliseconds since the Unix epoch.
  std::uint64_t lastModifiedDate = 0;
  // Transaction id of the stored data.
  std::string dataTxId;
  // MIME type of the data, e.g. "image/jpeg".
  std::string dataContentType;
  // Whether clients should hide the file from end users (ArFS v0.14).
  bool isHidden = false;
  // Address of the original owner of pinned data (ArFS v0.13), optional.
  std::string pinnedDataOwner;
  // "gzip" when the stored data is gzip (ArFS v0.15, optional).
  std::string dataContentEncoding;
  // ArNS names that point at the file (ArFS v0.14, optional).
  std::vector<std::string> assignedNames;
  // The file key the data transaction was encrypted with, when it differs
  // from the metadata's key (ArFS v0.17, optional).
  std::string dataKey;
  // Cipher used for private drives, empty for public drives.
  std::string cipher;
  // Base64url-encoded GCM IV, empty for public drives.
  std::string cipherIv;
  // Unix time (seconds) of the newest metadata transaction.
  std::uint64_t unixTime = 0;
};

/**
 * @brief A snapshot: a rollup of a drive's metadata over a block range.
 *
 * A snapshot is a single transaction tagged Entity-Type=snapshot. Its data is
 * a JSON object with a txSnapshots array, each entry carrying a gqlNode and a
 * jsonMetadata string. Snapshots let clients sync a drive faster.
 */
struct SnapshotEntity {
  // UUID of this snapshot entity.
  std::string snapshotId;
  // The drive this snapshot is associated with.
  std::string driveId;
  // Minimum block height searched for this snapshot.
  std::uint64_t blockStart = 0;
  // Maximum block height searched for this snapshot.
  std::uint64_t blockEnd = 0;
  // First block in which transaction data was found.
  std::uint64_t dataStart = 0;
  // Last block in which transaction data was found.
  std::uint64_t dataEnd = 0;
  // Unix time (seconds) of the snapshot transaction.
  std::uint64_t unixTime = 0;
};

/**
 * @brief A drive state: a drive's whole parsed state as one SQLite database.
 *
 * A drive state is a single transaction tagged Entity-Type=drive-state. Its
 * data is a SQLite database (application_id 0x41724453) holding the drive's
 * rows, optionally gzipped and, for private drives, AES-256-GCM encrypted
 * under the drive key. It is a cache; a client that cannot read one falls back
 * to syncing from snapshots and GraphQL.
 */
struct DriveStateEntity {
  // UUID of this drive state entity.
  std::string driveStateId;
  // The drive this state belongs to.
  std::string driveId;
  // Format version as major.minor, e.g. "0.2".
  std::string stateVersion;
  // Minimum block height covered (always 0).
  std::uint64_t blockStart = 0;
  // Highest block height the producer had synced.
  std::uint64_t blockEnd = 0;
  // First block with data, or -1 when the data holds only the drive row.
  std::int64_t dataStart = 0;
  // Last block with data, or -1 when the data holds only the drive row.
  std::int64_t dataEnd = 0;
  // Number of entities in the data (drive, folders, files, not revisions).
  std::uint64_t entityCount = 0;
  // Cipher used for private drives, empty for public drives.
  std::string cipher;
  // Base64url-encoded GCM IV, empty for public drives.
  std::string cipherIv;
  // Unix time (seconds) of the drive state transaction.
  std::uint64_t unixTime = 0;
};

/**
 * @brief A drive signature: a bridge for legacy private drive signatures.
 *
 * ArFS v0.15 introduces an updated signing scheme. A drive signature entity
 * (Entity-Type=drive-signature) stores the pre-v0.15 wallet signature for a
 * private drive, encrypted with the v0.15 scheme, so historical drive contents
 * remain accessible.
 */
struct DriveSignatureEntity {
  // UUID of the drive this signature unlocks.
  std::string driveId;
  // Signature format ("1").
  std::string signatureFormat;
  // Cipher used ("AES256-GCM").
  std::string cipher;
  // Base64url-encoded GCM IV.
  std::string cipherIv;
  // The encrypted type-1 signature (the transaction data).
  std::vector<std::uint8_t> data;
  // Unix time (seconds) of the transaction.
  std::uint64_t unixTime = 0;
};

} // namespace arfs
} // namespace artools
