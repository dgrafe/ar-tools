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

#include "cli/WalletLoader.h"

#include <stdexcept>

#include "cli/Paths.h"
#include "cli/Secret.h"
#include "crypto/bip39.h"
#include "crypto/jwk.h"
#include "crypto/pem.h"

namespace artools {
namespace cli {

void addWalletSourceOptions(Options &options) {
  options.addFlag("--mnemonic");
  options.addValue("--mnemonic-file", "a file path");
  options.addFlag("--mnemonic-stdin");
  options.addValue("--jwk", "a file path");
  options.addValue("--pem", "a file path");
}

Result<artools::wallet::WalletInstance_t>
loadWalletResult(char **argv, int argc, int start,
                 const WalletLoadOptions &options) {
  try {
    Options opts;
    addWalletSourceOptions(opts);
    for (const auto &spec : options.extraOptions) opts.add(spec);
    opts.allowPositionals(options.allowPositionals);
    opts.parse(argv, argc, artools::types::ArgumentStart(start), "unknown global option");

    const int mnemonicSources =
        static_cast<int>(opts.has("--mnemonic")) +
        static_cast<int>(opts.has("--mnemonic-file")) +
        static_cast<int>(opts.has("--mnemonic-stdin"));
    if (mnemonicSources > 1)
      return makeError(
          ErrorCode::InvalidArgument,
          "choose only one of --mnemonic, --mnemonic-file, --mnemonic-stdin");

    artools::wallet::WalletInstance_t wallet;

    // Apply source options in order so the last one wins (as before).
    for (const auto &name : opts.order()) {
      if (name == "--mnemonic" || name == "--mnemonic-file" ||
          name == "--mnemonic-stdin") {
        SecretString phrase;
        if (name == "--mnemonic") {
          phrase = promptSecret("Enter mnemonic phrase: ");
        } else if (name == "--mnemonic-file") {
          phrase = readSecretFile(opts.value("--mnemonic-file"));
        } else {
          phrase = readSecretStdin();
        }
        artools::crypto::BIP39 bip39;
        if (!bip39.initFromMnemonicString(phrase.str()))
          return makeError(ErrorCode::InvalidArgument,
                           "Invalid mnemonic phrase");
        wallet = artools::wallet::create(artools::crypto::JWK(bip39));
      } else if (name == "--jwk") {
        artools::crypto::JWK jwk(opts.value("--jwk"));
        wallet = artools::wallet::create(jwk);
      } else if (name == "--pem") {
        artools::crypto::PEM pem(opts.value("--pem"));
        wallet = artools::wallet::create(pem);
      }
    }

    // No explicit source given: fall back to the default PEM file. If no
    // phrase was given with --mnemonic the prompt above already produced one;
    // wallet stays null only when no source option appeared at all.
    if (!wallet && options.fallbackToDefaultPem) {
      artools::crypto::PEM pem(defaultPemPath());
      wallet = artools::wallet::create(pem);
    }

    return wallet;
  } catch (const std::exception &e) {
    return makeError(ErrorCode::InvalidArgument, e.what());
  }
}

artools::wallet::WalletInstance_t
loadWallet(char **argv, int argc, int start,
           const WalletLoadOptions &options) {
  return unwrapOrThrow(loadWalletResult(argv, argc, start, options));
}

artools::wallet::WalletInstance_t
loadEffectiveWallet(const artools::wallet::WalletInstance_t &wallet) {
  if (wallet) return artools::wallet::create(wallet->getPEM());
  artools::crypto::PEM pem(defaultPemPath());
  return artools::wallet::create(pem);
}

} // namespace cli
} // namespace artools
