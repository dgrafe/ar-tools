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

#include "crypto/aesgcm.h"

#include <stdexcept>

#include <openssl/evp.h>

#include "CheckedInt.h"

namespace artools {
namespace crypto {

AESGCM::BinaryContainer_t AESGCM::encrypt(
    const BinaryContainer_t &key, const BinaryContainer_t &iv,
    const BinaryContainer_t &plaintext) {
  if (key.size() != 32)
    throw std::runtime_error("AESGCM: AES key must be 32 bytes");
  if (iv.size() != kIvLength)
    throw std::runtime_error("AESGCM: GCM IV must be 12 bytes");

  constexpr int kIvLen = static_cast<int>(kIvLength);
  constexpr int kTagLen = static_cast<int>(kTagLength);
  const int plaintextLen = detail::checkedIntSize(plaintext.size(), "AESGCM");

  EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
  if (ctx == nullptr)
    throw std::runtime_error("AESGCM: cipher context creation failed");

  BinaryContainer_t out;
  bool ok = false;
  do {
    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) !=
        1)
      break;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, kIvLen, nullptr) != 1)
      break;
    if (EVP_EncryptInit_ex(ctx, nullptr, nullptr, key.data(), iv.data()) != 1)
      break;

    // Encrypt the plaintext.
    out.resize(plaintext.size() + kTagLength);
    int outLen = 0;
    if (EVP_EncryptUpdate(ctx, out.data(), &outLen, plaintext.data(),
                          plaintextLen) != 1)
      break;
    int finalLen = 0;
    if (EVP_EncryptFinal_ex(ctx, out.data() + outLen, &finalLen) != 1) break;

    // Append the authentication tag. The buffer must be large enough to hold
    // the tag before writing it (resize to the full ciphertext+tag length).
    out.resize(outLen + finalLen + kTagLength);
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, kTagLen,
                            out.data() + outLen + finalLen) != 1)
      break;
    ok = true;
  } while (false);

  EVP_CIPHER_CTX_free(ctx);
  if (!ok) throw std::runtime_error("AESGCM: AES-GCM encryption failed");

  return out;
}

std::string AESGCM::decrypt(const BinaryContainer_t &key,
                            const BinaryContainer_t &iv,
                            const BinaryContainer_t &ciphertext) {
  return decryptWithAad(key, iv, {}, ciphertext);
}

std::string AESGCM::decryptWithAad(const BinaryContainer_t &key,
                                   const BinaryContainer_t &iv,
                                   const BinaryContainer_t &aad,
                                   const BinaryContainer_t &ciphertext) {

  if (key.size() != 32)
    throw std::runtime_error("AESGCM: AES key must be 32 bytes");
  if (iv.size() != kIvLength)
    throw std::runtime_error("AESGCM: GCM IV must be 12 bytes");
  if (ciphertext.size() < kTagLength)
    throw std::runtime_error("AESGCM: ciphertext too short (missing tag)");

  constexpr int kIvLen = static_cast<int>(kIvLength);
  constexpr int kTagLen = static_cast<int>(kTagLength);
  const std::size_t ctLen = ciphertext.size() - kTagLength;
  const int aadInputLen = detail::checkedIntSize(aad.size(), "AESGCM");
  const int ciphertextLen = detail::checkedIntSize(ctLen, "AESGCM");

  EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
  if (ctx == nullptr)
    throw std::runtime_error("AESGCM: cipher context creation failed");

  std::string plaintext;
  bool ok = false;
  do {
    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) !=
        1)
      break;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, kIvLen, nullptr) != 1)
      break;
    if (EVP_DecryptInit_ex(ctx, nullptr, nullptr, key.data(), iv.data()) != 1)
      break;

    // Provide the associated data (authenticated, not encrypted).
    if (!aad.empty()) {
      int aadLen = 0;
      if (EVP_DecryptUpdate(ctx, nullptr, &aadLen, aad.data(), aadInputLen) != 1)
        break;
    }

    // The tag is the last kTagLength bytes of the ciphertext.
    plaintext.resize(ctLen);
    int outLen = 0;
    if (EVP_DecryptUpdate(ctx,
                          reinterpret_cast<unsigned char *>(plaintext.data()),
                          &outLen, ciphertext.data(), ciphertextLen) != 1)
      break;
    plaintext.resize(outLen);

    const unsigned char *tag = ciphertext.data() + ctLen;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, kTagLen,
                            const_cast<unsigned char *>(tag)) != 1)
      break;

    int finalLen = 0;
    if (EVP_DecryptFinal_ex(ctx,
                            reinterpret_cast<unsigned char *>(
                                plaintext.data() + outLen),
                            &finalLen) != 1)
      break;
    plaintext.resize(outLen + finalLen);
    ok = true;
  } while (false);

  EVP_CIPHER_CTX_free(ctx);
  if (!ok)
    throw std::runtime_error("AESGCM: AES-GCM decryption failed");

  return plaintext;
}

} // namespace crypto
} // namespace artools