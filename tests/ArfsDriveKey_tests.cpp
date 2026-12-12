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

#include <arfs/DriveKey.h>
#include <arfs/DriveKeyVersions.h>
#include <arfs/Tags.h>
#include <crypto/jwk.h>
#include <crypto/pem.h>

// Unit tests for the ArFS v0.17 drive key versions.

extern std::string g_testBinDir;

namespace artools {
namespace arfs {

namespace {

// The ArDrive test wallet (public, protects nothing). Known-answer vectors
// for the drive key were computed with it in ardrive-web's
// test/core/crypto/drive_key_derivation_test.dart.
constexpr const char *kTestWalletName = "ardrive-test-wallet.json";

// The drive id used by the known-answer vectors.
constexpr const char *kVectorDriveId = "6939b9e0-cc98-42cb-bae0-5888eca78885";

// Known-answer drive keys (hex) from ardrive-web's
// test/core/crypto/drive_key_derivation_test.dart, for the password
// "correct horse".
constexpr const char *kVectorV1 =
    "dc83e5411fd1324e2b4efd3d71f6eddb5245498ed35e34fa8b865dff09a82502";
constexpr const char *kVectorV2 =
    "c4f7943a1409e6381b5a03d1ca1308d42df14c474300de360bedd03b93b0cde9";

// Resolves the test wallet fixture path relative to the test binary.
std::string testWalletPath() {
  std::filesystem::path binDir =
      std::filesystem::path(g_testBinDir).parent_path();
  return (binDir / "fixtures" / kTestWalletName).string();
}

// Converts a hex string to bytes.
std::vector<std::uint8_t> hexToBytes(const std::string &hex) {
  std::vector<std::uint8_t> bytes;
  for (std::size_t i = 0; i < hex.size(); i += 2) {
    auto nibble = [](char c) -> unsigned char {
      if (c >= '0' && c <= '9') return c - '0';
      if (c >= 'a' && c <= 'f') return c - 'a' + 10;
      if (c >= 'A' && c <= 'F') return c - 'A' + 10;
      return 0;
    };
    bytes.push_back(static_cast<unsigned char>((nibble(hex[i]) << 4) |
                                               nibble(hex[i + 1])));
  }
  return bytes;
}

} // namespace

// --- deriveKey -------------------------------------------------------------

TEST(ArfsDriveKey_tests, deriveKey_isDeterministic) {
  std::string password = "correct horse battery staple";
  std::string ownerAddress = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
  DriveKeyVersions::BinaryContainer_t signature(32, 0x42);
  std::string driveId = "f27abc4b-ed6f-4108-a9f5-e545fc4ff55b";
  std::string driveKeyId = "12345678-9abc-4def-8123-456789abcdef";

  auto k1 = DriveKeyVersions::deriveKey(password, ownerAddress, signature,
                                        driveId, driveKeyId);
  auto k2 = DriveKeyVersions::deriveKey(password, ownerAddress, signature,
                                        driveId, driveKeyId);
  ASSERT_EQ(k1.size(), 32u);
  EXPECT_EQ(k1, k2);
}

TEST(ArfsDriveKey_tests, deriveKey_differentKeyIdDifferentKey) {
  std::string password = "pw";
  std::string ownerAddress = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
  DriveKeyVersions::BinaryContainer_t signature(32, 0x42);
  std::string driveId = "f27abc4b-ed6f-4108-a9f5-e545fc4ff55b";

  auto k1 = DriveKeyVersions::deriveKey(
      password, ownerAddress, signature, driveId,
      "12345678-9abc-4def-8123-456789abcdef");
  auto k2 = DriveKeyVersions::deriveKey(
      password, ownerAddress, signature, driveId,
      "22345678-9abc-4def-8123-456789abcdef");
  EXPECT_NE(k1, k2);
}

TEST(ArfsDriveKey_tests, deriveKey_differentPasswordDifferentKey) {
  std::string ownerAddress = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
  DriveKeyVersions::BinaryContainer_t signature(32, 0x42);
  std::string driveId = "f27abc4b-ed6f-4108-a9f5-e545fc4ff55b";
  std::string driveKeyId = "12345678-9abc-4def-8123-456789abcdef";

  auto k1 = DriveKeyVersions::deriveKey("pw1", ownerAddress, signature,
                                        driveId, driveKeyId);
  auto k2 = DriveKeyVersions::deriveKey("pw2", ownerAddress, signature,
                                        driveId, driveKeyId);
  EXPECT_NE(k1, k2);
}

// --- Tags ------------------------------------------------------------------

TEST(ArfsDriveKey_tests, tags) {
  EXPECT_STREQ(tags::kEntityDriveKey, "drive-key");
  EXPECT_STREQ(tags::kDriveKeyId, "Drive-Key-Id");
  EXPECT_STREQ(tags::kDriveKeyDerivation, "Drive-Key-Derivation");
  EXPECT_STREQ(tags::kDriveKeyDerivationArgon2idV1, "argon2id-v1");
}

// --- Known-answer vectors ---------------------------------------------------

TEST(ArfsDriveKey_tests, driveKey_matchesKnownAnswerV1) {
  artools::crypto::JWK jwk(testWalletPath());
  artools::crypto::PEM wallet(jwk);
  auto keys = deriveDriveKeys(wallet, kVectorDriveId, tags::kSignatureType1,
                              "", "correct horse");
  ASSERT_FALSE(keys.empty());
  auto expected = hexToBytes(kVectorV1);
  EXPECT_EQ(keys[0], expected);
}

TEST(ArfsDriveKey_tests, driveKey_matchesKnownAnswerV2) {
  artools::crypto::JWK jwk(testWalletPath());
  artools::crypto::PEM wallet(jwk);
  auto keys = deriveDriveKeys(wallet, kVectorDriveId, tags::kSignatureType2,
                              "", "correct horse");
  ASSERT_FALSE(keys.empty());
  auto expected = hexToBytes(kVectorV2);
  EXPECT_EQ(keys[0], expected);
}

} // namespace arfs
} // namespace artools
