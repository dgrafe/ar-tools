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

#include "Commands.h"

#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <string>

#include <cli/Cli.h>
#include <cli/Options.h>
#include <crypto/bip39.h>
#include <crypto/jwk.h>
#include <crypto/pem.h>
#include <wallet.h>

namespace artools::arwallet {
namespace {

/**
 * @brief Parses --out <path> and --force from the argument list.
 *
 * @param argv the argument vector
 * @param argc the number of arguments
 * @param start index of the first option
 * @param outPath receives the --out path
 * @param force receives whether --force was given
 */
void parseOutOptions(char **argv, int argc, int start, std::string &outPath,
                     bool &force) {
  artools::cli::Options opts;
  opts.addValue("--out", "a file path");
  opts.addFlag("--force");
  opts.parse(argv, argc, artools::types::ArgumentStart(start));
  outPath = opts.value("--out");
  force = opts.has("--force");
  if (outPath.empty())
    throw std::runtime_error("--out is required");
}

/**
 * @brief Refuses to overwrite an existing file unless --force is given.
 * @return true if the caller may proceed, false if it should abort
 */
bool checkOverwrite(const std::string &outPath, bool force) {
  if (!force && std::filesystem::exists(outPath)) {
    artools::cli::printError("'" + outPath +
                              "' already exists (use --force to overwrite)");
    return false;
  }
  return true;
}


} // namespace

/**
 * @brief Creates a new wallet and saves it as a PEM file.
 */
int cmdCreatePem(char **argv, int argc, int start) {
  std::string outPath;
  bool force = false;
  parseOutOptions(argv, argc, start, outPath, force);
  if (!checkOverwrite(outPath, force)) return 1;

  artools::crypto::BIP39 bip39;
  auto wallet = artools::wallet::create(bip39);
  if (!wallet->getPEM().exportAsFile(outPath))
    throw std::runtime_error("Failed to export wallet to '" + outPath + "'");

  std::cout << "mnemonic: " << bip39.getMnemonicString() << '\n';
  std::cout << "address: " << wallet->getWalletAddress() << '\n';
  std::cout << "wallet saved to " << outPath << '\n';
  return 0;
}

/**
 * @brief Creates a new wallet and saves it as a JWK file.
 */
int cmdCreateJwk(char **argv, int argc, int start) {
  std::string outPath;
  bool force = false;
  parseOutOptions(argv, argc, start, outPath, force);
  if (!checkOverwrite(outPath, force)) return 1;

  artools::crypto::BIP39 bip39;
  auto wallet = artools::wallet::create(bip39);
  artools::crypto::JWK jwk(wallet->getPEM());
  if (!jwk.exportToFile(outPath))
    throw std::runtime_error("Failed to export wallet to '" + outPath + "'");

  std::cout << "mnemonic: " << bip39.getMnemonicString() << '\n';
  std::cout << "address: " << wallet->getWalletAddress() << '\n';
  std::cout << "wallet saved to " << outPath << '\n';
  return 0;
}

/**
 * @brief Creates a new wallet and prints its mnemonic and address (no --out).
 */
int cmdCreateMnemonic(int argc, int start) {
  if (start < argc)
    throw std::runtime_error("create-mnemonic takes no options");

  artools::crypto::BIP39 bip39;
  auto wallet = artools::wallet::create(bip39);
  std::cout << "mnemonic: " << bip39.getMnemonicString() << '\n';
  std::cout << "address: " << wallet->getWalletAddress() << '\n';
  return 0;
}

/**
 * @brief Converts a PEM file to a JWK file.
 */
int cmdPemToJwk(char **argv, int argc, int start) {
  artools::cli::Options opts;
  opts.addValue("--pem", "a file path");
  opts.addValue("--out", "a file path");
  opts.addFlag("--force");
  opts.parse(argv, argc, artools::types::ArgumentStart(start));
  std::string inPath = opts.value("--pem");
  std::string outPath = opts.value("--out");
  bool force = opts.has("--force");
  if (inPath.empty())
    throw std::runtime_error("--pem is required");
  if (outPath.empty())
    throw std::runtime_error("--out is required");
  if (!checkOverwrite(outPath, force)) return 1;

  artools::crypto::PEM pem(inPath);
  artools::crypto::JWK jwk(pem);
  if (!jwk.exportToFile(outPath))
    throw std::runtime_error("Failed to export JWK to '" + outPath + "'");

  std::cout << "converted " << inPath << " -> " << outPath << '\n';
  return 0;
}

/**
 * @brief Converts a JWK file to a PEM file.
 */
int cmdJwkToPem(char **argv, int argc, int start) {
  artools::cli::Options opts;
  opts.addValue("--jwk", "a file path");
  opts.addValue("--out", "a file path");
  opts.addFlag("--force");
  opts.parse(argv, argc, artools::types::ArgumentStart(start));
  std::string inPath = opts.value("--jwk");
  std::string outPath = opts.value("--out");
  bool force = opts.has("--force");
  if (inPath.empty())
    throw std::runtime_error("--jwk is required");
  if (outPath.empty())
    throw std::runtime_error("--out is required");
  if (!checkOverwrite(outPath, force)) return 1;

  artools::crypto::JWK jwk(inPath);
  artools::crypto::PEM pem(jwk);
  if (!pem.exportAsFile(outPath))
    throw std::runtime_error("Failed to export PEM to '" + outPath + "'");

  std::cout << "converted " << inPath << " -> " << outPath << '\n';
  return 0;
}

} // namespace artools::arwallet
