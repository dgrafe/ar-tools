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

#include <string>

#include "arfs/DataItem.h"
#include "arfs/Entities.h"
#include "arfs/TurboUpload.h"
#include "crypto/pem.h"
#include "types.h"

namespace artools {
namespace arfs {

/**
 * @brief Writes ArFS entities (drives, folders, files) to Arweave via Turbo.
 *
 * Builds the ArFS metadata JSON, encrypts it for private drives, wraps it in
 * an ANS-104 DataItem and uploads it to a Turbo upload service.
 */
class ArfsWriter {
public:
  using BinaryContainer_t = artools::types::BinaryContainer_t;

  /**
   * @brief Constructs a writer against the default (production) Turbo endpoint.
   */
  ArfsWriter();

  /**
   * @brief Constructs a writer against a custom Turbo endpoint.
   *
   * @param host the upload service hostname
   * @param port the upload service port as a string
   */
  ArfsWriter(const types::Host &host, const types::Port &port);

  /**
   * @brief Creates a new drive (Drive entity + Root Folder entity).
   *
   * Builds the Drive and Root Folder metadata, encrypts them for a private
   * drive, wraps each in an ANS-104 DataItem and uploads both to Turbo.
   *
   * @param wallet   the owning wallet
   * @param name     the drive name (also the root folder name)
   * @param isPrivate whether the drive is private
   * @param password the drive password (required for private drives)
   * @return         the new Drive-Id
   * @throws std::runtime_error if signing or upload fails
   */
  std::string createDrive(const artools::crypto::PEM &wallet,
                          const std::string &name, bool isPrivate,
                          const std::string &password);

  /**
   * @brief Creates a new folder inside a drive.
   *
   * Builds the Folder metadata, encrypts it for a private drive, wraps it in
   * an ANS-104 DataItem and uploads it to Turbo.
   *
   * @param wallet         the owning wallet
   * @param driveId        the drive's UUID
   * @param name           the folder name
   * @param parentFolderId the parent folder's UUID; empty for a top-level
   *                       folder, which is placed under the drive root
   * @param rootFolderId   the drive's root folder UUID (used as the parent of
   *                       a top-level folder)
   * @param isPrivate      whether the drive is private
   * @param password       the drive password (required for private drives)
   * @return               the new Folder-Id
   * @throws std::runtime_error if signing or upload fails
   */
  std::string createFolder(const artools::crypto::PEM &wallet,
                           const types::DriveId &driveId,
                           const types::Name &name,
                           const types::ParentFolderId &parentFolderId,
                           const types::RootFolderId &rootFolderId,
                           bool isPrivate, const types::Password &password);

  /**
   * @brief Uploads a new revision of an existing folder.
   *
   * Uses the same Folder-Id as @p folder (a new ArFS revision) with the
   * updated name and/or Parent-Folder-Id. The folder metadata is encrypted
   * for a private drive exactly like createFolder(). Earlier revisions stay
   * on Arweave permanently and remain publicly verifiable.
   *
   * @param wallet    the owning wallet
   * @param driveId   the drive's UUID
   * @param folder    the folder entity with the same folderId and the
   *                  changed name/parentFolderId
   * @param isPrivate whether the drive is private
   * @param password  the drive password (required for private drives)
   * @return          the unchanged Folder-Id
   * @throws std::runtime_error if the folder id is empty or upload fails
   */
  std::string updateFolder(const artools::crypto::PEM &wallet,
                           const std::string &driveId,
                           const FolderEntity &folder, bool isPrivate,
                           const std::string &password);

  /**
   * @brief Creates a snapshot of a drive.
   *
   * Fetches all of the drive's transactions from the gateway, rolls them up
   * into a snapshot JSON body (txSnapshots array with each transaction's
   * gqlNode and jsonMetadata), wraps it in an ANS-104 DataItem and uploads it
   * to Turbo. For private drives the metadata is base64url-encoded.
   *
   * @param wallet   the owning wallet
   * @param driveId  the drive's UUID
   * @param host     the gateway hostname
   * @param port     the gateway port
   * @param password the drive password (for private drives)
   * @return         the new Snapshot-Id
   * @throws std::runtime_error if signing or upload fails
   */
  std::string createSnapshot(const artools::crypto::PEM &wallet,
                             const types::DriveId &driveId,
                             const types::Host &host, const types::Port &port,
                             const types::Password &password);

  /**
   * @brief Creates a file inside a drive.
   *
   * Uploads the file's data as a data transaction, then uploads the file's
   * metadata (with the data transaction id) as a metadata transaction. For a
   * private drive both are encrypted with the file key derived from the drive
   * key and the file id.
   *
   * When @p fileId is empty, a new File-Id is generated (a new file). When it
   * is given, the file is updated in place: a new revision with the same
   * File-Id is uploaded (the ArFS revision model), so readers pick up the
   * newest version.
   *
   * @param wallet         the owning wallet
   * @param driveId        the drive's UUID
   * @param parentFolderId the parent folder's UUID (empty for the drive root)
   * @param name           the file name
   * @param data           the file's data bytes
   * @param dataContentType the file's MIME type
   * @param isPrivate      whether the drive is private
   * @param password       the drive password (required for private drives)
   * @param fileId         optional existing File-Id to update; empty creates a
   *                       new file
   * @return               the File-Id (new or updated)
   * @throws std::runtime_error if signing or upload fails
   */
  std::string createFile(const artools::crypto::PEM &wallet,
                         const types::DriveId &driveId,
                         const types::ParentFolderId &parentFolderId,
                         const types::Name &name,
                         const BinaryContainer_t &data,
                         const types::DataContentType &dataContentType,
                         bool isPrivate, const types::Password &password,
                         const types::FileId &fileId = "",
                         const types::RootFolderId &rootFolderId = "");

  /**
   * @brief Uploads a new metadata revision of an existing file.
   *
   * Uses the same File-Id as @p file (a new ArFS revision) with the updated
   * name and/or Parent-Folder-Id. No new data transaction is uploaded: the
   * metadata still references the existing dataTxId. The metadata is
   * encrypted for a private drive with the file key derived from the File-Id.
   * Earlier revisions stay on Arweave permanently and remain publicly
   * verifiable.
   *
   * @param wallet    the owning wallet
   * @param driveId   the drive's UUID
   * @param file      the file entity with the same fileId and the changed
   *                  name/parentFolderId
   * @param isPrivate whether the drive is private
   * @param password  the drive password (required for private drives)
   * @return          the unchanged File-Id
   * @throws std::runtime_error if the file id/dataTxId is empty or upload
   *                            fails
   */
  std::string updateFile(const artools::crypto::PEM &wallet,
                         const std::string &driveId, const FileEntity &file,
                         bool isPrivate, const std::string &password);

  /**
   * @brief Creates an Arweave path manifest for a folder's files.
   *
   * Builds a manifest that maps each file's relative path (within the folder)
   * to its data transaction id, so a gateway can serve the folder's files at
   * arweave.net/{manifest-tx-id}/{path}. No index or fallback is set — the
   * manifest is used purely to list a folder's contents.
   *
   * @param wallet   the owning wallet
   * @param driveId  the drive's UUID
   * @param folderId the folder whose files are listed (empty for the drive
   *                 root)
   * @param host     the gateway hostname
   * @param port     the gateway port
   * @param password the drive password (for private drives)
   * @return         the manifest transaction id
   * @throws std::runtime_error if signing or upload fails
   */
  std::string createManifest(const artools::crypto::PEM &wallet,
                             const types::DriveId &driveId,
                             const types::FolderId &folderId,
                             const types::Host &host, const types::Port &port,
                             const types::Password &password);

  /**
   * @brief Recursively uploads a local directory to a drive.
   *
   * Walks the local directory, creating a folder for each subdirectory and
   * uploading each file via createFile. Returns the id of the top-level
   * folder created (or the parent folder if the directory is empty).
   *
   * @param wallet         the owning wallet
   * @param driveId        the drive's UUID
   * @param localPath      the local directory to upload
   * @param parentFolderId the parent folder's UUID (empty for the drive root)
   * @param rootFolderId   the drive's root folder UUID
   * @param isPrivate      whether the drive is private
   * @param password       the drive password (required for private drives)
   * @return               the id of the created top-level folder
   * @throws std::runtime_error if signing or upload fails
   */
  std::string uploadFolder(const artools::crypto::PEM &wallet,
                           const types::DriveId &driveId,
                           const types::LocalPath &localPath,
                           const types::ParentFolderId &parentFolderId,
                           const types::RootFolderId &rootFolderId,
                           bool isPrivate, const types::Password &password);

  /**
   * @brief Derives a MIME type from a file name's extension.
   *
   * Used to set the data transaction's Content-Type tag when uploading a file
   * without an explicit content type. Falls back to application/octet-stream
   * for unknown extensions.
   *
   * @param name the file name (with extension)
   * @return     the MIME type
   */
  static std::string contentTypeForName(const std::string &name);

private:
  TurboUpload _upload;
};

} // namespace arfs
} // namespace artools
