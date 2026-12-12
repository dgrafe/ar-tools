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
#include <utility>
#include <vector>

#include "crypto/pem.h"
#include "types.h"

namespace artools {
namespace arfs {

/**
 * @brief An ANS-104 DataItem (Bundled Data v2.0).
 *
 * ANS-104 (https://github.com/ArweaveTeam/arweave-standards/blob/master/ans/ANS-104.md)
 * defines the binary DataItem format used for bundling Arweave transactions.
 * A DataItem is signed over its deepHash with RSA-PSS using a 478-byte salt
 * (matching the arbundles reference implementation), and its id is the
 * SHA-256 of the signature.
 *
 * This class builds, signs and serialises a DataItem so it can be uploaded to
 * a Turbo upload service.
 */
class DataItem {
public:
  using BinaryContainer_t = artools::types::BinaryContainer_t;
  // A single tag: {name, value}.
  using Tag = std::pair<std::string, std::string>;

  // ANS-104 signature type for Arweave (RSA-4096 / RSA-PSS-SHA256).
  static constexpr int kSignatureTypeArweave = 1;

  /**
   * @brief Builds and signs an ANS-104 DataItem.
   *
   * @param wallet the signing wallet (Arweave RSA key)
   * @param data   the data bytes
   * @param tags   the tags (name/value pairs)
   * @param target the target address (32 bytes, optional)
   * @param anchor the anchor bytes (32 bytes, optional)
   * @throws std::runtime_error if signing fails
   */
  DataItem(const artools::crypto::PEM &wallet, const BinaryContainer_t &data,
           const std::vector<Tag> &tags,
           const BinaryContainer_t &target = {},
           const BinaryContainer_t &anchor = {});

  /**
   * @brief Returns the serialised binary DataItem (for upload).
   * @return the binary bytes
   */
  const BinaryContainer_t &binary() const { return _binary; }

  /**
   * @brief Returns the DataItem id (SHA-256 of the signature, base64url).
   * @return the id
   */
  const std::string &id() const { return _id; }

  /**
   * @brief Returns the signature (base64url).
   * @return the signature
   */
  const std::string &signature() const { return _signature; }

  /**
   * @brief Returns the owner (base64url-encoded RSA modulus).
   * @return the owner
   */
  const std::string &owner() const { return _owner; }

private:
  BinaryContainer_t _binary;
  std::string _id;
  std::string _signature;
  std::string _owner;
};

} // namespace arfs
} // namespace artools
