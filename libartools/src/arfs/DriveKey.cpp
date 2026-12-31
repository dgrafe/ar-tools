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

#include "arfs/DriveKey.h"

#include <stdexcept>

#include "arfs/ANS104.h"
#include "arfs/Tags.h"
#include "arfs/UUID.h"
#include "crypto/argon2id_v1.h"
#include "crypto/base64url.h"
#include "crypto/sha256.h"

namespace artools {
namespace arfs {

std::string signDriveKey(const artools::crypto::PEM &wallet,
                         const types::DriveId &driveId,
                         const types::SignatureType &signatureType) {
  // 1. Build the signing key: "drive" || driveIdBytes.
  artools::crypto::PEM::BinaryContainer_t signingKey;
  const std::string kDrivePrefix = "drive";
  signingKey.insert(signingKey.end(), kDrivePrefix.begin(), kDrivePrefix.end());
  auto driveIdBytes = artools::arfs::UUID::toBytes(driveId.str());
  signingKey.insert(signingKey.end(), driveIdBytes.begin(), driveIdBytes.end());

  // 2. Sign the signing key.
  std::string signature;
  if (signatureType.str() == "2") {
    auto owner = wallet.get_n();
    auto digest = ANS104::getSignatureData(
        "1", owner, {}, {}, {{"Action", "Drive-Signature-V2"}}, signingKey);
    if (!wallet.signRaw(digest, signature))
      throw std::runtime_error("DriveKey: wallet signing failed");
  } else {
    if (!wallet.signRaw(signingKey, signature))
      throw std::runtime_error("DriveKey: wallet signing failed");
  }
  return signature;
}

std::vector<artools::crypto::HKDF::BinaryContainer_t> deriveDriveKeys(
    const artools::crypto::PEM &wallet, const types::DriveId &driveId,
    const types::SignatureType &signatureType,
    const types::DriveKeyDerivation &driveKeyDerivation,
    const types::Password &password) {
  const std::string &passwordStr = password.str();
  const std::string &derivationStr = driveKeyDerivation.str();
  // 1. Sign the drive signing key.
  std::string signature = signDriveKey(wallet, driveId, signatureType);

  // Decode the base64url signature to raw bytes.
  artools::crypto::BASE64url::CodingDataType sigBytes;
  artools::crypto::BASE64url::decode(signature, sigBytes);

  // 3. Derive a key from a given password form and HKDF salt.
  //
  // Different ArFS client versions derive the drive key with different HKDF
  // salts:
  //   - newer clients (ArDrive Web) use a single null byte (Uint8List(1));
  //   - older clients use an empty salt (which HKDF replaces with 32 zero
  //     bytes).
  // Try both so drives made by either version can be opened.
  auto deriveWithPassword = [&](const std::string &pw,
                                const artools::crypto::HKDF::BinaryContainer_t
                                    &salt) {
    if (derivationStr == tags::kDriveKeyDerivationArgon2idV1) {
      // Argon2id-v1 requires Signature-Type 2.
      if (signatureType.str() != tags::kSignatureType2)
        throw std::runtime_error(
            "DriveKey: argon2id-v1 requires Signature-Type 2");
      // The owner address is the base64url-encoded SHA-256 of the RSA modulus.
      auto n = wallet.get_n();
      artools::crypto::SHA256 sha(n.data(), n.size());
      auto hash = sha.getHash();
      std::string ownerAddress;
      artools::crypto::BASE64url::encode(
          artools::crypto::BASE64url::CodingDataType(hash.begin(), hash.end()),
          ownerAddress);
      return artools::crypto::Argon2idV1::deriveKey(pw, ownerAddress, sigBytes,
                                                    driveId);
    }
    // Default: HKDF-SHA256(signature, salt, info=password).
    return artools::crypto::HKDF::derive(
        sigBytes, salt,
        artools::crypto::HKDF::BinaryContainer_t(pw.begin(), pw.end()), 32);
  };

  // The two candidate salts: 1 zero byte (newer) and empty (older).
  artools::crypto::HKDF::BinaryContainer_t salt1(1, 0);
  artools::crypto::HKDF::BinaryContainer_t saltEmpty;

  // Canonical password form first, for both salts.
  std::vector<artools::crypto::HKDF::BinaryContainer_t> keys;
  keys.push_back(deriveWithPassword(passwordStr, salt1));
  keys.push_back(deriveWithPassword(passwordStr, saltEmpty));

  // If the password has any non-ASCII byte, also try the double-encoded form.
  bool hasNonAscii = false;
  for (unsigned char c : passwordStr) {
    if (c >= 0x80) {
      hasNonAscii = true;
      break;
    }
  }
  if (hasNonAscii) {
    // Double-encode: read the UTF-8 bytes as one character per byte (Latin-1)
    // and encode that string as UTF-8 again.
    std::string doubleEncoded;
    for (unsigned char c : passwordStr) {
      if (c < 0x80) {
        doubleEncoded.push_back(static_cast<char>(c));
      } else {
        doubleEncoded.push_back(static_cast<char>(0xC0 | (c >> 6)));
        doubleEncoded.push_back(static_cast<char>(0x80 | (c & 0x3F)));
      }
    }
    if (doubleEncoded != passwordStr) {
      keys.push_back(deriveWithPassword(doubleEncoded, salt1));
      keys.push_back(deriveWithPassword(doubleEncoded, saltEmpty));
    }
  }

  return keys;
}

} // namespace arfs
} // namespace artools
