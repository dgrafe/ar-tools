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
#include <vector>

#include "types.h"
#include "crypto/hkdf.h"
#include "crypto/pem.h"

namespace artools {
namespace arfs {

/**
 * @brief Derives candidate 256-bit drive keys per the ArFS specification.
 *
 * The wallet signs the signing key "drive" || driveIdBytes. The signature
 * type determines the scheme:
 *   - "1" (or absent): SHA-256 hash then unsalted RSA-PSS (PEM::signRaw).
 *   - "2": an ANS-104 DataItem deep-hash of the signing key, signed with
 *     unsalted RSA-PSS.
 * The drive key is then derived per the Drive-Key-Derivation tag:
 *   - absent (HKDF): HKDF-SHA256(signature, salt="", info=password, 32).
 *   - "argon2id-v1" (ArFS v0.16): Argon2id over the password, then
 *     HKDF-SHA256(stretched || signature, salt=32×0,
 *                 info="ArDrive drive key argon2id-v1" || Drive-Id-16B).
 *
 * ardrive-core-js historically double-encodes the password (its UTF-8 bytes
 * read as one character per byte, then encoded as UTF-8 again). For a
 * non-ASCII password the two forms differ. A reader tries the canonical form
 * first and the double-encoded form second, so this returns both candidate
 * keys (the canonical one first).
 *
 * @param wallet             the owning wallet
 * @param driveId            the drive's UUID
 * @param signatureType      the drive's Signature-Type tag ("1" or "2")
 * @param driveKeyDerivation the drive's Drive-Key-Derivation tag (may be empty)
 * @param password           the drive password
 * @return                   the candidate drive keys (canonical first)
 * @throws std::runtime_error if signing or derivation fails
 */
std::vector<artools::crypto::HKDF::BinaryContainer_t> deriveDriveKeys(
    const artools::crypto::PEM &wallet, const types::DriveId &driveId,
    const types::SignatureType &signatureType,
    const types::DriveKeyDerivation &driveKeyDerivation,
    const types::Password &password);

/**
 * @brief Signs the ArFS drive signing key with the wallet.
 *
 * Builds the signing key "drive" || driveIdBytes and signs it with the
 * wallet's private key. The signature scheme depends on the Signature-Type:
 *   - "1" (or absent): SHA-256 hash then unsalted RSA-PSS (PEM::signRaw).
 *   - "2": an ANS-104 DataItem deep-hash of the signing key, signed with
 *     unsalted RSA-PSS.
 *
 * Extracted so both deriveDriveKeys() and the v0.15 upgrade path
 * (DriveReader::deriveLegacyDriveKey) share the same signing logic.
 *
 * @param wallet        the owning wallet
 * @param driveId       the drive's UUID
 * @param signatureType the drive's Signature-Type tag ("1" or "2")
 * @return              the base64url-encoded signature
 * @throws std::runtime_error if signing fails
 */
std::string signDriveKey(const artools::crypto::PEM &wallet,
                         const types::DriveId &driveId,
                         const types::SignatureType &signatureType);

} // namespace arfs
} // namespace artools
