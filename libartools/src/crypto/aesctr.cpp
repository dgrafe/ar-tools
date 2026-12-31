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

#include "crypto/aesctr.h"

#include <algorithm>
#include <array>
#include <stdexcept>

#include <openssl/evp.h>

#include "CheckedInt.h"

namespace artools {
namespace crypto {

std::string AESCTR::decrypt(const BinaryContainer_t &key,
                            const BinaryContainer_t &iv,
                            const BinaryContainer_t &ciphertext) {
  if (key.size() != 32)
    throw std::runtime_error("AESCTR: AES key must be 32 bytes");
  if (iv.size() != kIvLength)
    throw std::runtime_error("AESCTR: CTR IV must be 12 bytes");

  // The 16-byte counter block of block n is the 12-byte IV followed by n as a
  // 32-bit big-endian integer, n starting at 0. Build the initial counter
  // block (n = 0) and pass it as the 16-byte IV to OpenSSL's CTR mode.
  std::array<unsigned char, 16> counterBlock{};
  std::copy(iv.begin(), iv.end(), counterBlock.begin());
  // Bytes 12-15 are already zero (n = 0).

  const int ciphertextLen = detail::checkedIntSize(ciphertext.size(), "AESCTR");

  EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
  if (ctx == nullptr)
    throw std::runtime_error("AESCTR: cipher context creation failed");

  std::string plaintext;
  bool ok = false;
  do {
    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_ctr(), nullptr, nullptr, nullptr) !=
        1)
      break;
    if (EVP_DecryptInit_ex(ctx, nullptr, nullptr, key.data(),
                           counterBlock.data()) != 1)
      break;

    plaintext.resize(ciphertext.size());
    int outLen = 0;
    if (EVP_DecryptUpdate(ctx,
                          reinterpret_cast<unsigned char *>(plaintext.data()),
                          &outLen, ciphertext.data(), ciphertextLen) != 1)
      break;
    plaintext.resize(outLen);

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
    throw std::runtime_error("AESCTR: AES-CTR decryption failed");

  return plaintext;
}

} // namespace crypto
} // namespace artools
