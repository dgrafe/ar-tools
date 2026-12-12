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

namespace artools {
namespace arfs {

/**
 * @brief Generates and validates RFC 4122 version 4 UUIDs.
 *
 * ArFS uses UUIDs (RFC 4122) as stable identifiers for drives, folders and
 * files. Every entity carries a UUID in its tags (Drive-Id, Folder-Id,
 * File-Id, Snapshot-Id, Drive-State-Id) and the drive's root folder is
 * referenced by its UUID in the drive metadata JSON.
 *
 * A version 4 UUID is 16 random bytes with the version nibble set to 4 and
 * the variant bits set to the RFC 4122 variant (10xx). It is rendered in the
 * canonical 8-4-4-4-12 hexadecimal form, e.g.
 * "12345678-9abc-4def-8123-456789abcdef".
 */
class UUID {
public:
  // Canonical UUID string length including hyphens.
  static constexpr std::size_t kStringLength = 36;
  // Raw UUID byte length.
  static constexpr std::size_t kByteLength = 16;

  /**
   * @brief Generates a new random version 4 UUID string.
   *
   * Uses OpenSSL's cryptographically secure random number generator
   * (RAND_bytes). The version nibble is set to 4 and the variant bits to the
   * RFC 4122 variant.
   *
   * @return the canonical UUID string, e.g. "12345678-9abc-4def-8123-456789abcdef"
   * @throws std::runtime_error if the random source fails
   */
  static std::string v4();

  /**
   * @brief Validates a UUID string.
   *
   * Accepts the canonical 8-4-4-4-12 form with hyphens. The version nibble
   * (the first hex digit of the third group) must be 4 and the variant bits
   * (the first hex digit of the fourth group) must be 8, 9, a or b.
   *
   * @param uuid the UUID string to validate
   * @return     true if the string is a valid version 4 UUID
   */
  static bool isValid(const std::string &uuid);

  /**
   * @brief Converts a canonical UUID string into its 16 raw bytes.
   *
   * Hyphens are ignored. This matches the ArFS reference implementation's
   * `uuid.parse()` helper, which is used when deriving drive keys from a
   * Drive-Id.
   *
   * @param uuid the canonical UUID string
   * @return     the 16 raw bytes
   */
  static std::vector<std::uint8_t> toBytes(const std::string &uuid);

  /**
   * @brief Formats 16 raw bytes into a canonical UUID string.
   *
   * The inverse of toBytes(). The version and variant nibbles are taken from
   * the bytes as-is; no validation is performed.
   *
   * @param bytes the 16 raw bytes
   * @return      the canonical UUID string
   */
  static std::string fromBytes(const std::vector<std::uint8_t> &bytes);
};

} // namespace arfs
} // namespace artools
