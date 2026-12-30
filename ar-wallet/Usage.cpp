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

#include "Usage.h"

#include <iostream>
#include <string>

namespace artools::arwallet {

/**
 * @brief Prints usage information.
 */
void printUsage(const char *prog) {
  std::cerr << "Usage: " << prog << " <command> [global options]\n\n"
            << "Commands:\n"
            << "  balance         print the wallet balance (AR + Turbo)\n"
            << "  address         print the wallet address\n"
            << "  send            send AR tokens to another wallet\n"
            << "  top-up-turbo    top up ArDrive Turbo credits with AR\n"
            << "  payment-addresses print the Turbo payment service's crypto "
               "receive addresses\n"
            << "  claim-payment   claim a payment made to a Turbo crypto "
               "address\n"
            << "  create-pem      create a new wallet and save it as PEM "
               "(--out <path>)\n"
            << "  create-jwk      create a new wallet and save it as JWK "
               "(--out <path>)\n"
            << "  create-mnemonic create a new wallet and print its mnemonic\n"
            << "  pem-to-jwk      convert a PEM file to JWK (--pem <in> "
               "--out <path>)\n"
            << "  jwk-to-pem      convert a JWK file to PEM (--jwk <in> "
               "--out <path>)\n"
            << "  help            show this help\n"
            << "  version         show the version\n\n"
            << "Global options (select the wallet source):\n"
            << "  --mnemonic              prompt for a BIP-39 mnemonic phrase "
               "(echo disabled)\n"
            << "  --mnemonic-file <path>  load wallet from a mnemonic file\n"
            << "  --mnemonic-stdin        read the mnemonic from stdin\n"
            << "  --jwk <path>            load wallet from a JWK file\n"
            << "  --pem <path>            load wallet from a PEM file (overrides "
               "the default)\n"
            << "  --force                 overwrite an existing file (with "
               "create-pem/create-jwk/pem-to-jwk/jwk-to-pem)\n"
            << "  --gateway <host[:port]> use a custom Arweave gateway "
               "(default: arweave.net:443)\n\n"
            << "If no wallet source is given, the default PEM file "
               "~/.ar-tools/wallet.pem is used.\n"
            << "Run '" << prog << " <command> --help' for command-specific "
               "help.\n";
}

/**
 * @brief Prints command-specific usage information.
 */
void printCommandUsage(const char *prog, const std::string &command) {
  if (command == "balance") {
    std::cerr << "Usage: " << prog << " balance [global options]\n"
              << "Prints the wallet balance in AR and the ArDrive Turbo "
                 "balance.\n";
  } else if (command == "address") {
    std::cerr << "Usage: " << prog << " address [global options]\n"
              << "Prints the wallet address.\n";
  } else if (command == "send") {
    std::cerr << "Usage: " << prog
              << " send --target <address> --quantity <amount> [global "
                 "options]\n"
              << "Sends AR tokens to another wallet address.\n"
              << "  --target <address>  recipient wallet address\n"
              << "  --quantity <amount> amount to send in AR (e.g. 1.5)\n"
              << "  --unit <unit>       optional unit: AR (default) or "
                 "winston\n";
  } else if (command == "top-up-turbo") {
    std::cerr << "Usage: " << prog
              << " top-up-turbo --quantity <amount> [global options]\n"
              << "Tops up the ArDrive Turbo (winc) credit balance with AR.\n"
              << "  --quantity <amount> amount to send in AR (e.g. 1.5)\n"
              << "  --unit <unit>       optional unit: AR (default) or "
                 "winston\n";
  } else if (command == "payment-addresses") {
    std::cerr << "Usage: " << prog << " payment-addresses [global options]\n"
              << "Prints the crypto receive addresses the Turbo payment "
                 "service accepts for top-ups.\n";
  } else if (command == "claim-payment") {
    std::cerr << "Usage: " << prog
              << " claim-payment --token <token> --tx-id <id> [global "
                 "options]\n"
              << "Claims a payment made to a Turbo crypto receive address.\n"
              << "  --token <token>  token type (e.g. arweave, base-usdc)\n"
              << "  --tx-id <id>     the transaction id of the payment\n";
  } else if (command == "create-pem") {
    std::cerr << "Usage: " << prog << " create-pem --out <path> [--force]\n"
              << "Creates a new wallet and saves it as a PEM file.\n"
              << "  --out <path>  destination file\n"
              << "  --force       overwrite an existing file\n";
  } else if (command == "create-jwk") {
    std::cerr << "Usage: " << prog << " create-jwk --out <path> [--force]\n"
              << "Creates a new wallet and saves it as a JWK file.\n"
              << "  --out <path>  destination file\n"
              << "  --force       overwrite an existing file\n";
  } else if (command == "create-mnemonic") {
    std::cerr << "Usage: " << prog << " create-mnemonic\n"
              << "Creates a new wallet and prints its mnemonic and address.\n";
  } else if (command == "pem-to-jwk") {
    std::cerr << "Usage: " << prog << " pem-to-jwk --pem <in> --out <path> "
                 "[--force]\n"
              << "Converts a PEM file to a JWK file.\n"
              << "  --pem <in>    source PEM file\n"
              << "  --out <path>  destination JWK file\n"
              << "  --force       overwrite an existing file\n";
  } else if (command == "jwk-to-pem") {
    std::cerr << "Usage: " << prog << " jwk-to-pem --jwk <in> --out <path> "
                 "[--force]\n"
              << "Converts a JWK file to a PEM file.\n"
              << "  --jwk <in>    source JWK file\n"
              << "  --out <path>  destination PEM file\n"
              << "  --force       overwrite an existing file\n";
  } else {
    printUsage(prog);
  }
}

} // namespace artools::arwallet
