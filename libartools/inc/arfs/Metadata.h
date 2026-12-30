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

#include "Error.h"
#include "arfs/Entities.h"

namespace artools {
namespace arfs {

/**
 * @brief Serializes and parses ArFS entity metadata JSON.
 *
 * ArFS stores most of an entity's metadata as JSON in the transaction data
 * body, while the tags carry the identifiers needed for GraphQL queries. The
 * metadata JSON differs per entity type:
 *
 *   Drive:   {"name", "rootFolderId", "isHidden"}
 *   Folder:  {"name", "isHidden"}
 *   File:    {"name", "size", "lastModifiedDate", "dataTxId",
 *             "dataContentType", "isHidden", "pinnedDataOwner"}
 *
 * On a private drive the whole JSON is AES-256-GCM encrypted, so none of these
 * fields is readable without the drive key. The serializers here operate on
 * the plaintext JSON; encryption is handled by the privacy layer.
 *
 * See https://docs.ar.io/build/advanced/arfs/entity-types/
 */
class Metadata {
public:
  /**
   * @brief Serializes a drive entity's metadata JSON.
   *
   * @param drive the drive entity
   * @return      the JSON string
   */
  static std::string driveToJson(const DriveEntity &drive);

  /**
   * @brief Parses a drive entity's metadata JSON.
   *
   * Missing optional fields keep their default values. Unknown fields are
   * ignored.
   *
   * @param json the JSON string
   * @return     the parsed drive entity or a Parse error if the JSON is
   *             invalid or a required field is missing
   */
  static Result<DriveEntity> driveFromJson(const std::string &json);

  /**
   * @brief Serializes a folder entity's metadata JSON.
   *
   * @param folder the folder entity
   * @return       the JSON string
   */
  static std::string folderToJson(const FolderEntity &folder);

  /**
   * @brief Parses a folder entity's metadata JSON.
   *
   * @param json the JSON string
   * @return     the parsed folder entity or a Parse error if the JSON is
   *             invalid or a required field is missing
   */
  static Result<FolderEntity> folderFromJson(const std::string &json);

  /**
   * @brief Serializes a file entity's metadata JSON.
   *
   * @param file the file entity
   * @return     the JSON string
   */
  static std::string fileToJson(const FileEntity &file);

  /**
   * @brief Parses a file entity's metadata JSON.
   *
   * @param json the JSON string
   * @return     the parsed file entity or a Parse error if the JSON is
   *             invalid or a required field is missing
   */
  static Result<FileEntity> fileFromJson(const std::string &json);
};

} // namespace arfs
} // namespace artools
