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

#include <string>
#include <vector>

#include "Error.h"
#include "cli/Options.h"
#include "wallet.h"

namespace artools {
namespace cli {

/**
 * @brief Configuration for the shared wallet loader.
 */
struct WalletLoadOptions {
  /// Fall back to ~/.ar-tools/wallet.pem when no source option is given.
  /// ar-wallet/ar-drive enable this; ar-fuse disables it so public drives
  /// need no wallet at all.
  bool fallbackToDefaultPem = true;

  /// Whether non-option arguments are tolerated while scanning for wallet
  /// options (ar-drive/ar-fuse accept positionals; ar-wallet rejects them).
  bool allowPositionals = true;

  /// Additional command-specific options accepted (and ignored) by the scan,
  /// so their values are not mistaken for wallet options.
  std::vector<Options::Spec> extraOptions;
};

/**
 * @brief Loads a wallet from the global wallet-source options.
 *
 * Recognizes --mnemonic (flag; prompts with echo disabled),
 * --mnemonic-file <path>, --mnemonic-stdin, --jwk <path> and --pem <path>.
 * Last source option wins; mnemonic sources are mutually exclusive.
 * If no source option is given and fallbackToDefaultPem is set, the default
 * PEM file (~/.ar-tools/wallet.pem) is loaded.
 *
 * @param argv           the argument vector
 * @param argc           the number of arguments
 * @param start          index of the first global option
 * @param options        loader behaviour
 * @return               the loaded wallet, or null if none was requested and
 *                       no fallback is configured
 * @throws std::runtime_error on unknown options, missing values or invalid
 *                            key material
 * @deprecated use loadWalletResult() instead
 */
[[deprecated("use loadWalletResult()")]]
artools::wallet::WalletInstance_t
loadWallet(char **argv, int argc, int start,
           const WalletLoadOptions &options = WalletLoadOptions{});

/**
 * @brief Loads a wallet from the global wallet-source options without
 *        throwing.
 *
 * Same behaviour as loadWallet(), but returns an InvalidArgument error for
 * unknown options, missing values or invalid key material.
 */
Result<artools::wallet::WalletInstance_t>
loadWalletResult(char **argv, int argc, int start,
                 const WalletLoadOptions &options = WalletLoadOptions{});

/**
 * @brief Returns a usable wallet, falling back to the default PEM file.
 *
 * If @p wallet is null, loads ~/.ar-tools/wallet.pem. Used by commands that
 * need a wallet to sign or decrypt even when no wallet option was given.
 */
artools::wallet::WalletInstance_t
loadEffectiveWallet(const artools::wallet::WalletInstance_t &wallet);

/**
 * @brief Registers the wallet-source options (--mnemonic/--jwk/--pem) on an
 *        Options parser.
 *
 * Command handlers call this so their own option parsing tolerates and
 * consumes the global wallet options that were already handled by loadWallet.
 */
void addWalletSourceOptions(Options &options);

} // namespace cli
} // namespace artools
