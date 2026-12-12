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

#include "types.h"

namespace artools {
namespace crypto {

/**
 * @brief AES-256-CTR decryption.
 *
 * ArFS uses AES-256-CTR for file data larger than 100 MiB and for legacy
 * folder/file metadata written by ArDrive web 2.15.0-2.19.1 (September-
 * October 2023). CTR has no authentication tag, so it proves nothing about a
 * key; a reader opens such an entity only if it decrypts to a JSON object.
 *
 * The 16-byte counter block of block `n` is the 12-byte IV followed by `n` as
 * a 32-bit big-endian integer, `n` starting at 0. A 16-byte Cipher-IV is not
 * used as the counter block.
 *
 * See https://github.com/ardriveapp/ardrive-web/blob/dev/docs/ArweaveFS.md
 */
class AESCTR {
public:
  using BinaryContainer_t = artools::types::BinaryContainer_t;

  // CTR IV length in bytes (12-byte IV + 4-byte counter).
  static constexpr std::size_t kIvLength = 12;

  /**
   * @brief Decrypts an AES-256-CTR ciphertext.
   *
   * @param key        the 32-byte AES key
   * @param iv         the 12-byte CTR IV
   * @param ciphertext the encrypted bytes
   * @return           the decrypted plaintext
   * @throws std::runtime_error if the key or IV length is wrong, or decryption
   *         fails
   */
  static std::string decrypt(const BinaryContainer_t &key,
                             const BinaryContainer_t &iv,
                             const BinaryContainer_t &ciphertext);
};

} // namespace crypto
} // namespace artools
