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

#include <crypto/aesctr.h>
#include <crypto/argon2id_v1.h>

// Unit tests for the ArFS Phase 5 crypto additions: AES-256-CTR decryption
// and the argon2id-v1 drive key derivation.

namespace artools {
namespace crypto {

// --- AESCTR ----------------------------------------------------------------

TEST(ArfsCrypto_tests, aesctr_roundTrip) {
  // AES-CTR is symmetric: decrypting the "ciphertext" produced by encrypting
  // with the same key/IV returns the plaintext. We simulate encryption by
  // calling decrypt on the plaintext (CTR keystream is symmetric).
  AESCTR::BinaryContainer_t key(32, 0x11);
  AESCTR::BinaryContainer_t iv = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
                                  0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c};
  std::string plaintext = "hello arfs ctr";

  AESCTR::BinaryContainer_t pt(plaintext.begin(), plaintext.end());
  // Encrypt = decrypt in CTR mode.
  std::string ciphertext = AESCTR::decrypt(key, iv, pt);
  AESCTR::BinaryContainer_t ct(ciphertext.begin(), ciphertext.end());
  std::string decrypted = AESCTR::decrypt(key, iv, ct);
  EXPECT_EQ(decrypted, plaintext);
}

TEST(ArfsCrypto_tests, aesctr_wrongKeyFails) {
  AESCTR::BinaryContainer_t key(32, 0x11);
  AESCTR::BinaryContainer_t iv(12, 0x01);
  std::string plaintext = "data";
  AESCTR::BinaryContainer_t pt(plaintext.begin(), plaintext.end());
  std::string ciphertext = AESCTR::decrypt(key, iv, pt);

  AESCTR::BinaryContainer_t wrongKey(32, 0x22);
  AESCTR::BinaryContainer_t ct(ciphertext.begin(), ciphertext.end());
  std::string decrypted = AESCTR::decrypt(wrongKey, iv, ct);
  EXPECT_NE(decrypted, plaintext);
}

TEST(ArfsCrypto_tests, aesctr_wrongIvLengthThrows) {
  AESCTR::BinaryContainer_t key(32, 0x11);
  AESCTR::BinaryContainer_t badIv(16, 0x01); // 16-byte IV is not allowed
  AESCTR::BinaryContainer_t data = {0x01, 0x02};
  EXPECT_THROW(AESCTR::decrypt(key, badIv, data), std::runtime_error);
}

TEST(ArfsCrypto_tests, aesctr_wrongKeyLengthThrows) {
  AESCTR::BinaryContainer_t key(16, 0x11); // must be 32 bytes
  AESCTR::BinaryContainer_t iv(12, 0x01);
  AESCTR::BinaryContainer_t data = {0x01, 0x02};
  EXPECT_THROW(AESCTR::decrypt(key, iv, data), std::runtime_error);
}

// --- Argon2idV1 ------------------------------------------------------------

TEST(ArfsCrypto_tests, argon2idv1_derivesDeterministicKey) {
  std::string password = "correct horse battery staple";
  std::string ownerAddress = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
  // 32-byte signature.
  Argon2idV1::BinaryContainer_t signature(32, 0x42);
  std::string driveId = "f27abc4b-ed6f-4108-a9f5-e545fc4ff55b";

  auto key1 = Argon2idV1::deriveKey(password, ownerAddress, signature, driveId);
  auto key2 = Argon2idV1::deriveKey(password, ownerAddress, signature, driveId);
  ASSERT_EQ(key1.size(), 32u);
  EXPECT_EQ(key1, key2); // deterministic
}

TEST(ArfsCrypto_tests, argon2idv1_differentPasswordDifferentKey) {
  std::string ownerAddress = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
  Argon2idV1::BinaryContainer_t signature(32, 0x42);
  std::string driveId = "f27abc4b-ed6f-4108-a9f5-e545fc4ff55b";

  auto key1 = Argon2idV1::deriveKey("password1", ownerAddress, signature, driveId);
  auto key2 = Argon2idV1::deriveKey("password2", ownerAddress, signature, driveId);
  EXPECT_NE(key1, key2);
}

TEST(ArfsCrypto_tests, argon2idv1_emptyPasswordThrows) {
  std::string ownerAddress = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
  Argon2idV1::BinaryContainer_t signature(32, 0x42);
  std::string driveId = "f27abc4b-ed6f-4108-a9f5-e545fc4ff55b";
  EXPECT_THROW(Argon2idV1::deriveKey("", ownerAddress, signature, driveId),
               std::runtime_error);
}

TEST(ArfsCrypto_tests, argon2idv1_invalidOwnerAddressThrows) {
  std::string password = "pw";
  std::string badAddress = "not-a-valid-address";
  Argon2idV1::BinaryContainer_t signature(32, 0x42);
  std::string driveId = "f27abc4b-ed6f-4108-a9f5-e545fc4ff55b";
  EXPECT_THROW(Argon2idV1::deriveKey(password, badAddress, signature, driveId),
               std::runtime_error);
}

} // namespace crypto
} // namespace artools
