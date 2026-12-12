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

#include <gtest/gtest.h>

#include <filesystem>

#include <arfs/DataItem.h>
#include <crypto/base64url.h>
#include <crypto/jwk.h>
#include <crypto/pem.h>
#include <crypto/sha256.h>

// Unit tests for the ANS-104 DataItem format.

extern std::string g_testBinDir;

namespace artools {
namespace arfs {

namespace {

// A deterministic test wallet (public, protects nothing).
constexpr const char *kTestWalletName = "arweave-keyfile.json";

std::string testWalletPath() {
  std::filesystem::path binDir =
      std::filesystem::path(g_testBinDir).parent_path();
  return (binDir / "fixtures" / kTestWalletName).string();
}

} // namespace

TEST(ArfsDataItem_tests, buildsAndSigns) {
  artools::crypto::JWK jwk(testWalletPath());
  artools::crypto::PEM wallet(jwk);

  DataItem::BinaryContainer_t data = {'h', 'e', 'l', 'l', 'o'};
  std::vector<DataItem::Tag> tags = {{"Content-Type", "text/plain"}};

  DataItem item(wallet, data, tags);

  // The id is 43 base64url characters (32 bytes, unpadded).
  EXPECT_EQ(item.id().size(), 43u);
  // The owner is the base64url-encoded RSA modulus.
  EXPECT_EQ(item.owner().size(), 683u);  // 512 bytes -> 683 base64url chars
  // The signature is non-empty.
  EXPECT_FALSE(item.signature().empty());
  // The binary is larger than the data (headers + signature + owner + tags).
  EXPECT_GT(item.binary().size(), data.size());
}

TEST(ArfsDataItem_tests, idIsSha256OfSignature) {
  artools::crypto::JWK jwk(testWalletPath());
  artools::crypto::PEM wallet(jwk);

  DataItem::BinaryContainer_t data = {'x'};
  std::vector<DataItem::Tag> tags;

  DataItem item(wallet, data, tags);

  // Decode the signature and compute SHA-256, then base64url-encode.
  artools::crypto::BASE64url::CodingDataType sigBytes;
  artools::crypto::BASE64url::decode(item.signature(), sigBytes);
  artools::crypto::SHA256 sha(sigBytes.data(), sigBytes.size());
  auto hash = sha.getHash();
  std::string expectedId;
  artools::crypto::BASE64url::encode(
      artools::crypto::BASE64url::CodingDataType(hash.begin(), hash.end()),
      expectedId);

  EXPECT_EQ(item.id(), expectedId);
}

TEST(ArfsDataItem_tests, binaryStartsWithSignatureType) {
  artools::crypto::JWK jwk(testWalletPath());
  artools::crypto::PEM wallet(jwk);

  DataItem::BinaryContainer_t data = {'y'};
  std::vector<DataItem::Tag> tags;

  DataItem item(wallet, data, tags);

  // The first 2 bytes are the signature type (1 = Arweave, little-endian,
  // matching arbundles' shortTo2ByteArray).
  ASSERT_GE(item.binary().size(), 2u);
  EXPECT_EQ(item.binary()[0], 1);
  EXPECT_EQ(item.binary()[1], 0);
}

} // namespace arfs
} // namespace artools
