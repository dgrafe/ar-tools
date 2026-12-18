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

#include <array>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

#include "crypto/bip39.h"
#include "crypto/jwk.h"
#include "types.h"

namespace artools {
namespace crypto {

class JWK;
class PEM {
public:
  static constexpr auto PUB_EXP = "010001";
  static const auto MODULUS_BITS = 4096;
  // RSA-PSS salt length in bytes. Arweave uses a fixed 32-byte salt (matching
  // the SHA-256 digest length), which makes signatures deterministic.
  static const auto PSS_SALT_LENGTH = 32;
  using BinaryContainer_t = artools::types::BinaryContainer_t;
  using RSAKey_t = BIP39::RSAKey;

  // generate a new key pair
  PEM();
  // deterministically recover the key from a bip39 instance
  PEM(const BIP39 &bip39);
  // initialize from pem file
  PEM(const std::string &pathToPEM);
  // initialize from jwk
  PEM(const JWK &jwkInstance);

  // Wipes the private key material before the EVP_PKEY is released.
  ~PEM();

  bool exportAsFile(const std::string &pathToPEM);

  BinaryContainer_t get_e() const;
  BinaryContainer_t get_n() const;
  BinaryContainer_t get_d() const;
  BinaryContainer_t get_p() const;
  BinaryContainer_t get_q() const;
  BinaryContainer_t get_dp() const;
  BinaryContainer_t get_dq() const;
  BinaryContainer_t get_qi() const;

  std::string getPublicKeyAsHex();
  std::string getPrivateKeyAsHex();

  bool sign(const BinaryContainer_t &msg, std::string &sig) const;
  bool verify(const BinaryContainer_t &msg, const std::string &sig) const;

  /**
   * @brief Signs a message directly with RSA-PSS and SHA-256.
   *
   * Unlike sign(), this does NOT hash the message first. The message is
   * passed directly to EVP_PKEY_sign, which computes the SHA-256 digest
   * internally. This matches the ArFS drive-key derivation, where the
   * Drive-Id is signed without a preceding hash.
   *
   * @param msg the message bytes to sign
   * @param sig output parameter receiving the base64url-encoded signature
   * @return    true on success
   * @throws std::runtime_error on any OpenSSL signing failure
   */
  bool signRaw(const BinaryContainer_t &msg, std::string &sig) const;

  /**
   * @brief Signs a message with RSA-PSS and SHA-256, without hashing first.
   *
   * The message is passed directly to EVP_PKEY_sign, which computes the
   * SHA-256 digest internally. This matches arweave-js's `sign`, which passes
   * the data directly to WebCrypto's RSA-PSS. Some ArFS clients (e.g. ArDrive
   * Web) derive the drive key this way, while others hash the message first.
   *
   * @param msg the message bytes to sign
   * @param sig output parameter receiving the base64url-encoded signature
   * @return    true on success
   * @throws std::runtime_error on any OpenSSL signing failure
   */
  bool signRawNoHash(const BinaryContainer_t &msg, std::string &sig) const;

  /**
   * @brief Signs an ANS-104 DataItem digest with RSA-PSS and a 478-byte salt.
   *
   * ANS-104 DataItems are signed over their deepHash (48 bytes) with RSA-PSS
   * using a 478-byte salt, matching the reference implementation (arbundles).
   * This differs from Arweave transactions (32-byte salt) and the ArFS drive
   * key derivation (0-byte salt).
   *
   * @param digest the 48-byte deepHash digest to sign
   * @param sig    output parameter receiving the base64url-encoded signature
   * @return       true on success
   * @throws std::runtime_error on any OpenSSL signing failure
   */
  bool signDataItem(const BinaryContainer_t &digest, std::string &sig) const;

private:
  void generateKeyPair();
  void buildKeyFromRSAKey(const RSAKey_t &rsaKey);

  // Pimpl: the OpenSSL EVP_PKEY is held in an internal Impl struct defined in
  // pem.cpp, so no OpenSSL types leak into this public header. A shared_ptr
  // keeps PEM copyable (wallet.cpp copies a PEM).
  struct Impl;
  std::shared_ptr<Impl> _impl;
};
} // end of namespace crypto
} // end of namespace artools
