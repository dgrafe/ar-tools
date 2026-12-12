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

#include "arfs/DataItem.h"

#include <stdexcept>

#include "arfs/ANS104.h"
#include "crypto/base64url.h"
#include "crypto/sha256.h"

namespace artools {
namespace arfs {

namespace {

// Appends a byte to a binary container.
void appendByte(DataItem::BinaryContainer_t &out, std::uint8_t b) {
  out.push_back(b);
}

// Appends a 64-bit little-endian value to a binary container (arbundles'
// longTo8ByteArray is little-endian).
void appendUint64LE(DataItem::BinaryContainer_t &out, std::uint64_t v) {
  for (int i = 0; i < 8; ++i)
    out.push_back(static_cast<std::uint8_t>((v >> (i * 8)) & 0xFF));
}

// Appends a 16-bit little-endian value to a binary container (arbundles'
// shortTo2ByteArray is little-endian).
void appendUint16LE(DataItem::BinaryContainer_t &out, std::uint16_t v) {
  out.push_back(static_cast<std::uint8_t>(v & 0xFF));
  out.push_back(static_cast<std::uint8_t>((v >> 8) & 0xFF));
}

// Appends a byte range to a binary container.
void appendRange(DataItem::BinaryContainer_t &out,
                 const DataItem::BinaryContainer_t &range) {
  out.insert(out.end(), range.begin(), range.end());
}

// Appends a string's bytes to a binary container.
void appendString(DataItem::BinaryContainer_t &out, const std::string &s) {
  out.insert(out.end(), s.begin(), s.end());
}

} // namespace

DataItem::DataItem(const artools::crypto::PEM &wallet,
                   const BinaryContainer_t &data, const std::vector<Tag> &tags,
                   const BinaryContainer_t &target,
                   const BinaryContainer_t &anchor) {
  // 1. Owner = the RSA modulus (raw bytes).
  auto owner = wallet.get_n();

  // 2. Compute the deepHash of the signature data (arbundles format). The
  //    tags are Avro-encoded (matching arbundles' signedTagBytes()).
  auto digest = ANS104::getSignatureData(
      std::to_string(kSignatureTypeArweave), owner, target, anchor, tags, data);

  // 3. Sign the digest with RSA-PSS and a 478-byte salt.
  if (!wallet.signDataItem(digest, _signature))
    throw std::runtime_error("DataItem: signing failed");

  // 4. Id = SHA-256 of the signature.
  artools::crypto::BASE64url::CodingDataType sigBytes;
  artools::crypto::BASE64url::decode(_signature, sigBytes);
  artools::crypto::SHA256 sha(sigBytes.data(), sigBytes.size());
  auto hash = sha.getHash();
  artools::crypto::BASE64url::encode(
      artools::crypto::BASE64url::CodingDataType(hash.begin(), hash.end()),
      _id);

  // 5. Owner as base64url.
  artools::crypto::BASE64url::encode(
      artools::crypto::BASE64url::CodingDataType(owner.begin(), owner.end()),
      _owner);

  // 6. Serialise the DataItem binary format.
  //    signature type (2B) || signature || owner || target (presence+32B) ||
  //    anchor (presence+32B) || number of tags (8B) || number of tag bytes
  //    (8B) || tags (Avro) || data.
  appendUint16LE(_binary, static_cast<std::uint16_t>(kSignatureTypeArweave));
  appendRange(_binary, sigBytes);
  appendRange(_binary, owner);

  // target: presence byte + 32 bytes.
  appendByte(_binary, target.empty() ? 0 : 1);
  if (!target.empty()) appendRange(_binary, target);

  // anchor: presence byte + 32 bytes.
  appendByte(_binary, anchor.empty() ? 0 : 1);
  if (!anchor.empty()) appendRange(_binary, anchor);

  // number of tags (8B LE).
  appendUint64LE(_binary, tags.size());

  // Serialise the tags (Avro) and record their byte length.
  auto tagBytes = ANS104::encodeTags(tags);
  appendUint64LE(_binary, tagBytes.size());
  appendRange(_binary, tagBytes);

  // data.
  appendRange(_binary, data);
}

} // namespace arfs
} // namespace artools
