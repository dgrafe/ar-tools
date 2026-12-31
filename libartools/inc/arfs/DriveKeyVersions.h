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
#include <map>
#include <string>
#include <vector>

#include "types.h"

namespace artools {
namespace arfs {

/**
 * @brief A single key inside a Drive Key record.
 *
 * A Drive Key record lists every key the drive had before the one it
 * introduces. The original key always appears first, with id "original".
 */
struct DriveKeyEntry {
  // The key's id: "original" for the first key, or a Drive-Key-Id UUID.
  std::string id;
  // The 32-byte key, base64url without padding.
  std::string key;
};

/**
 * @brief A parsed Drive Key record.
 *
 * A Drive Key entity (ArFS v0.17) carries the drive's earlier keys, encrypted
 * under the new key. The record is a JSON object:
 *
 *   { "driveId": "<Drive-Id>", "keyId": "<Drive-Key-Id>",
 *     "keys": [ { "id": "original", "key": "<32 bytes, base64url>" }, ... ] }
 *
 * See https://github.com/ardriveapp/ardrive-web/blob/dev/docs/ArweaveFS.md
 */
struct DriveKeyRecord {
  // The drive's UUID (lowercase).
  std::string driveId;
  // The id of the key this entity introduces (lowercase).
  std::string keyId;
  // Every key the drive had before this one.
  std::vector<DriveKeyEntry> keys;
};

/**
 * @brief ArFS v0.17 drive key versions.
 *
 * A private drive's password can be changed. Each change gives the drive a new
 * key and writes a Drive Key entity that carries the drive's earlier keys,
 * encrypted under the new one. A reader with the newest password makes the
 * newest key, opens that entity, and so holds every key the drive ever had.
 *
 * Key derivation (byte for byte, || joins bytes):
 *
 *   K         = HKDF-SHA256(ikm  = stretched || signature,
 *                           salt = 32 zero bytes,
 *                           info = "ArDrive drive key version argon2id-v1" ||
 *                                  <Drive-Id, 16 bytes> ||
 *                                  <Drive-Key-Id, 16 bytes>), 32 bytes
 *   recordKey = HKDF-SHA256(ikm = K, salt = 32 zero bytes,
 *                           info = "ArDrive drive key record v1"), 32 bytes
 *   plain     = <length of the record's UTF-8 JSON, 4 bytes big-endian> ||
 *               <the JSON> || <zero bytes up to the next multiple of 1024>
 *   data      = AES-256-GCM(key = recordKey, iv = Cipher-IV, plain,
 *                           additional data = "ArDrive drive key record v1" ||
 *                           <Drive-Id, 16 bytes> || <Drive-Key-Id, 16 bytes>)
 *
 * where `stretched` and `signature` are as in argon2id-v1.
 */
class DriveKeyVersions {
public:
  using BinaryContainer_t = artools::types::BinaryContainer_t;

  // Maximum size of a Drive Key record's data (1 MiB).
  static constexpr std::size_t kMaxRecordSize = std::size_t{1024} * 1024;

  /**
   * @brief Derives the key that a Drive Key entity introduces.
   *
   * @param password     the drive password (UTF-8)
   * @param ownerAddress the owner's Arweave address (43 base64url chars)
   * @param signature    the wallet's Signature-Type 2 signature (raw bytes)
   * @param driveId      the drive's UUID
   * @param driveKeyId   the Drive-Key-Id UUID this entity introduces
   * @return             the 32-byte key K
   * @throws std::runtime_error if derivation fails
   */
  static BinaryContainer_t deriveKey(const types::Password &password,
                                     const types::OwnerAddress &ownerAddress,
                                     const BinaryContainer_t &signature,
                                     const types::DriveId &driveId,
                                     const types::DriveKeyId &driveKeyId);

  /**
   * @brief Decrypts and parses a Drive Key entity's data.
   *
   * @param key        the key K that introduces this entity
   * @param cipherIv   the Cipher-IV tag (base64url)
   * @param driveId    the drive's UUID
   * @param driveKeyId the Drive-Key-Id UUID this entity introduces
   * @param data       the encrypted record data (ciphertext || 16-byte tag)
   * @return           the parsed record
   * @throws std::runtime_error if decryption or parsing fails
   */
  static DriveKeyRecord decryptRecord(const BinaryContainer_t &key,
                                      const types::CipherIv &cipherIv,
                                      const types::DriveId &driveId,
                                      const types::DriveKeyId &driveKeyId,
                                      const BinaryContainer_t &data);
};

} // namespace arfs
} // namespace artools
