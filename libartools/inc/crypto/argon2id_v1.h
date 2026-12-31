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

#include "types.h"

namespace artools {
namespace crypto {

/**
 * @brief ArFS v0.16 "argon2id-v1" drive key derivation.
 *
 * ArFS v0.16 introduces the `Drive-Key-Derivation: argon2id-v1` tag. It makes
 * each password guess slow (Argon2id), so the password still protects the
 * drive if the wallet's signature can be forged. It requires Signature-Type 2.
 *
 * Byte for byte (|| joins bytes):
 *
 *   password  = UTF-8(NFC(<password>)), at least 1 byte
 *   salt      = SHA-256("ArDrive drive password v1" || <owner address, 32 decoded bytes>)
 *   stretched = Argon2id version 0x13 (password, salt, m = 65536 KiB, t = 3,
 *               p = 1), 32 bytes
 *   signature = <the wallet's Signature-Type 2 signature>
 *   D         = HKDF-SHA256(ikm  = stretched || signature,
 *                           salt = 32 zero bytes,
 *                           info = "ArDrive drive key argon2id-v1" ||
 *                                  <Drive-Id, 16 bytes>), 32 bytes
 *
 * Text in quotes is ASCII. The settings belong to the name: other settings
 * need a new name. A client computes `stretched` once for each password and
 * owner, and never stores it on disk.
 *
 * See https://github.com/ardriveapp/ardrive-web/blob/dev/docs/ArweaveFS.md
 */
class Argon2idV1 {
public:
  using BinaryContainer_t = artools::types::BinaryContainer_t;

  // Argon2id parameters fixed by the "argon2id-v1" name.
  static constexpr std::uint32_t kMemoryKiB = 65536;
  static constexpr std::uint32_t kIterations = 3;
  static constexpr std::uint32_t kParallelism = 1;
  static constexpr std::size_t kKeyLength = 32;

  /**
   * @brief Derives the 256-bit drive key with the argon2id-v1 scheme.
   *
   * @param password    the drive password (UTF-8)
   * @param ownerAddress the owner's Arweave address (43 base64url chars)
   * @param signature   the wallet's Signature-Type 2 signature (raw bytes)
   * @param driveId     the drive's UUID
   * @return            the 32-byte drive key
   * @throws std::runtime_error if Argon2id or HKDF fails
   */
  static BinaryContainer_t deriveKey(const types::Password &password,
                                     const types::OwnerAddress &ownerAddress,
                                     const BinaryContainer_t &signature,
                                     const types::DriveId &driveId);

  /**
   * @brief Computes the Argon2id "stretched" value for a password and owner.
   *
   * The stretched value is the Argon2id output over the password and the
   * owner-derived salt. It is shared by the argon2id-v1 drive key and the
   * drive key versions (v0.17), so it is exposed here. A client computes it
   * once per password and owner.
   *
   * @param password     the drive password (UTF-8)
   * @param ownerAddress the owner's Arweave address (43 base64url chars)
   * @return             the 32-byte stretched value
   * @throws std::runtime_error if Argon2id fails
   */
  static BinaryContainer_t stretch(const types::Password &password,
                                   const types::OwnerAddress &ownerAddress);
};

} // namespace crypto
} // namespace artools
