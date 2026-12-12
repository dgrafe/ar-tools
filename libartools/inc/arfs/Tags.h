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
#include <utility>
#include <vector>

namespace artools {
namespace arfs {

/**
 * @brief ArFS transaction tag names and values (ArFS v0.15).
 *
 * ArFS stores its metadata in Arweave transaction header tags. This header
 * centralises the tag names and the fixed enum-like values so that entity
 * creation, GraphQL queries and parsing all agree on the exact strings.
 *
 * See https://docs.ar.io/build/advanced/arfs/entity-types/
 */
namespace tags {

// The ArFS version tag. Every ArFS metadata transaction carries it.
inline constexpr const char *kArfs = "ArFS";
// The current ArFS version implemented by this library.
inline constexpr const char *kArfsVersion = "0.15";

// Entity-Type values.
inline constexpr const char *kEntityType = "Entity-Type";
inline constexpr const char *kEntityDrive = "drive";
inline constexpr const char *kEntityFolder = "folder";
inline constexpr const char *kEntityFile = "file";
inline constexpr const char *kEntitySnapshot = "snapshot";
inline constexpr const char *kEntityDriveState = "drive-state";
inline constexpr const char *kEntityDriveSignature = "drive-signature";
// ArFS v0.17: the Drive Key entity introduced by password changes.
inline constexpr const char *kEntityDriveKey = "drive-key";
// ArFS v0.15 (experimental): the Publication entity (Arweave path manifest).
inline constexpr const char *kEntityPublication = "publication";

// Common tags.
inline constexpr const char *kDriveId = "Drive-Id";
inline constexpr const char *kFolderId = "Folder-Id";
inline constexpr const char *kFileId = "File-Id";
inline constexpr const char *kParentFolderId = "Parent-Folder-Id";
inline constexpr const char *kDrivePrivacy = "Drive-Privacy";
inline constexpr const char *kUnixTime = "Unix-Time";
inline constexpr const char *kContentType = "Content-Type";
inline constexpr const char *kCipher = "Cipher";
inline constexpr const char *kCipherIv = "Cipher-IV";
inline constexpr const char *kDriveAuthMode = "Drive-Auth-Mode";
inline constexpr const char *kSignatureType = "Signature-Type";
// ArFS v0.16: how the drive key is derived (e.g. "argon2id-v1").
inline constexpr const char *kDriveKeyDerivation = "Drive-Key-Derivation";
// ArFS v0.17: the id of the drive key that encrypted an entity.
inline constexpr const char *kDriveKeyId = "Drive-Key-Id";

// Snapshot tags.
inline constexpr const char *kSnapshotId = "Snapshot-Id";
inline constexpr const char *kBlockStart = "Block-Start";
inline constexpr const char *kBlockEnd = "Block-End";
inline constexpr const char *kDataStart = "Data-Start";
inline constexpr const char *kDataEnd = "Data-End";

// Drive State tags.
inline constexpr const char *kDriveStateId = "Drive-State-Id";
inline constexpr const char *kStateVersion = "State-Version";
inline constexpr const char *kEntityCount = "Entity-Count";

// Pin tags (ArFS v0.13).
inline constexpr const char *kArfsPin = "ArFS-Pin";
inline constexpr const char *kPinnedDataTx = "Pinned-Data-Tx";

// Drive-Signature tags (ArFS v0.15).
inline constexpr const char *kSignatureFormat = "Signature-Format";

// Publication tags (ArFS v0.15, experimental).
inline constexpr const char *kPublicationId = "Publication-Id";
inline constexpr const char *kPublicationScope = "Publication-Scope";
inline constexpr const char *kPublicationFileId = "Publication-File-Id";
inline constexpr const char *kPublicationKind = "Publication-Kind";
inline constexpr const char *kPublicationVersion = "Publication-Version";

// Content-Type values.
inline constexpr const char *kContentTypeJson = "application/json";
inline constexpr const char *kContentTypeOctetStream = "application/octet-stream";
inline constexpr const char *kContentTypeManifest =
    "application/x.arweave-manifest+json";

// Drive-Privacy values.
inline constexpr const char *kPrivacyPublic = "public";
inline constexpr const char *kPrivacyPrivate = "private";

// Cipher values.
inline constexpr const char *kCipherAes256Gcm = "AES256-GCM";
inline constexpr const char *kCipherAes256Ctr = "AES256-CTR";

// Drive-Auth-Mode value.
inline constexpr const char *kAuthModePassword = "password";

// Signature-Type values (ArFS v0.15).
inline constexpr const char *kSignatureType1 = "1";
inline constexpr const char *kSignatureType2 = "2";

// Signature-Format value for Drive-Signature entities.
inline constexpr const char *kSignatureFormat1 = "1";

// Drive-Key-Derivation value (ArFS v0.16).
inline constexpr const char *kDriveKeyDerivationArgon2idV1 = "argon2id-v1";

} // namespace tags

/**
 * @brief A single Arweave transaction tag.
 *
 * Tags are key-value pairs stored in the transaction header. ArFS tags may
 * appear in any order.
 */
using Tag = std::pair<std::string, std::string>;

/**
 * @brief Helpers for building and reading ArFS tag lists.
 *
 * ArFS tags are stored as an array of {"name", "value"} objects in GraphQL
 * responses and as key-value pairs in transaction headers. These helpers
 * provide a uniform way to set and query tags regardless of the underlying
 * representation.
 */
class Tags {
public:
  using TagList = std::vector<Tag>;

  /**
   * @brief Sets a tag, replacing any existing tag with the same name.
   *
   * @param tags the tag list to modify
   * @param name the tag name
   * @param value the tag value
   */
  static void set(TagList &tags, const std::string &name,
                  const std::string &value);

  /**
   * @brief Reads a tag value by name.
   *
   * @param tags the tag list to search
   * @param name the tag name
   * @return     the tag value, or an empty string if absent
   */
  static std::string get(const TagList &tags, const std::string &name);

  /**
   * @brief Checks whether a tag is present.
   *
   * @param tags the tag list to search
   * @param name the tag name
   * @return     true if a tag with the given name exists
   */
  static bool has(const TagList &tags, const std::string &name);

  /**
   * @brief Removes a tag by name.
   *
   * @param tags the tag list to modify
   * @param name the tag name
   */
  static void remove(TagList &tags, const std::string &name);
};

} // namespace arfs
} // namespace artools
