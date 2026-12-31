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

#include "crypto/argon2id_v1.h"

#include <stdexcept>

#include <argon2.h>

#include "arfs/UUID.h"
#include "crypto/base64url.h"
#include "crypto/hkdf.h"
#include "crypto/sha256.h"

namespace artools {
namespace crypto {

namespace {

// Computes SHA-256 over the concatenation of the given byte ranges.
std::vector<std::uint8_t> sha256Concat(
    const std::vector<std::uint8_t> &a, const std::vector<std::uint8_t> &b) {
  std::vector<std::uint8_t> input;
  input.reserve(a.size() + b.size());
  input.insert(input.end(), a.begin(), a.end());
  input.insert(input.end(), b.begin(), b.end());
  SHA256 sha(input.data(), input.size());
  auto hash = sha.getHash();
  return std::vector<std::uint8_t>(hash.begin(), hash.end());
}

} // namespace

Argon2idV1::BinaryContainer_t Argon2idV1::stretch(
    const types::Password &password, const types::OwnerAddress &ownerAddress) {
  const std::string &passwordStr = password.str();
  const std::string &ownerStr = ownerAddress.str();
  if (passwordStr.empty())
    throw std::runtime_error("Argon2idV1: password must not be empty");

  // 1. Decode the owner address (43 base64url chars) into its 32 bytes.
  artools::crypto::BASE64url::CodingDataType ownerBytes;
  if (!artools::crypto::BASE64url::decode(ownerStr, ownerBytes) ||
      ownerBytes.size() != 32)
    throw std::runtime_error("Argon2idV1: invalid owner address");

  // 2. salt = SHA-256("ArDrive drive password v1" || ownerAddress-32B).
  const std::string kSaltPrefix = "ArDrive drive password v1";
  std::vector<std::uint8_t> saltPrefix(kSaltPrefix.begin(), kSaltPrefix.end());
  auto salt = sha256Concat(saltPrefix, ownerBytes);

  // 3. stretched = Argon2id(password, salt, m=65536KiB, t=3, p=1), 32 bytes.
  std::vector<std::uint8_t> stretched(kKeyLength);
  int rc = argon2id_hash_raw(
      kIterations, kMemoryKiB, kParallelism, passwordStr.data(),
      passwordStr.size(), salt.data(), salt.size(), stretched.data(),
      stretched.size());
  if (rc != ARGON2_OK)
    throw std::runtime_error(std::string("Argon2idV1: Argon2id failed: ") +
                             argon2_error_message(rc));
  return stretched;
}

Argon2idV1::BinaryContainer_t Argon2idV1::deriveKey(
    const types::Password &password, const types::OwnerAddress &ownerAddress,
    const BinaryContainer_t &signature, const types::DriveId &driveId) {
  // 1-3. Compute the stretched value.
  auto stretched = stretch(password, ownerAddress);

  // 4. ikm = stretched || signature.
  BinaryContainer_t ikm;
  ikm.reserve(stretched.size() + signature.size());
  ikm.insert(ikm.end(), stretched.begin(), stretched.end());
  ikm.insert(ikm.end(), signature.begin(), signature.end());

  // 5. D = HKDF-SHA256(ikm, salt=32 zero bytes,
  //                    info="ArDrive drive key argon2id-v1" || Drive-Id-16B).
  BinaryContainer_t salt32(32, 0);
  const std::string kInfoPrefix = "ArDrive drive key argon2id-v1";
  BinaryContainer_t info(kInfoPrefix.begin(), kInfoPrefix.end());
  // Drive-Id as its 16 raw bytes.
  auto driveIdBytes = artools::arfs::UUID::toBytes(driveId.str());
  info.insert(info.end(), driveIdBytes.begin(), driveIdBytes.end());

  return artools::crypto::HKDF::derive(ikm, salt32, info, kKeyLength);
}

} // namespace crypto
} // namespace artools
