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

#include <iostream>
#include <stdexcept>
#include <string>
#include <utility>

#include <cli/Cli.h>
#include <cli/Options.h>
#include <cli/WalletLoader.h>

#include "Commands.h"
#include "Usage.h"

namespace arwallet = artools::arwallet;

int main(int argc, char **argv) {

  if (argc < 2) {
    arwallet::printUsage(argv[0]);
    return artools::cli::kExitError;
  }

  const std::string command = argv[1];

  return artools::cli::runCli([&]() -> int {
    if (command == "help" || command == "-h" || command == "--help") {
      arwallet::printUsage(argv[0]);
      return artools::cli::kExitSuccess;
    }

    if (command == "version" || command == "--version") {
      artools::cli::printVersion();
      return artools::cli::kExitSuccess;
    }

    // Command-specific help: <command> --help / -h.
    if (argc >= 3 &&
        (std::string(argv[2]) == "--help" || std::string(argv[2]) == "-h")) {
      arwallet::printCommandUsage(argv[0], command);
      return artools::cli::kExitSuccess;
    }

    if (command == "create-pem")
      return arwallet::cmdCreatePem(argv, argc, 2);
    if (command == "create-jwk")
      return arwallet::cmdCreateJwk(argv, argc, 2);
    if (command == "create-mnemonic")
      return arwallet::cmdCreateMnemonic(argc, 2);
    if (command == "pem-to-jwk")
      return arwallet::cmdPemToJwk(argv, argc, 2);
    if (command == "jwk-to-pem")
      return arwallet::cmdJwkToPem(argv, argc, 2);
    if (command == "payment-addresses")
      return arwallet::cmdPaymentAddresses(argv, argc, 2);
    if (command == "claim-payment")
      return arwallet::cmdClaimPayment(argv, argc, 2);

    if (command != "balance" && command != "address" && command != "send" &&
        command != "top-up-turbo") {
      std::cerr << "Error: unknown command '" << command << "'\n";
      arwallet::printUsage(argv[0]);
      return artools::cli::kExitError;
    }

    // Global options follow the command. loadWallet falls back to the
    // default PEM file if no explicit source is given.
    artools::cli::WalletLoadOptions loadOpts;
    loadOpts.fallbackToDefaultPem = true;
    loadOpts.allowPositionals = false;
    loadOpts.extraOptions = {
        {"--gateway", artools::cli::Options::Value::Required, "a value"},
        {"--target", artools::cli::Options::Value::Required, "an address"},
        {"--quantity", artools::cli::Options::Value::Required, "an amount"},
        {"--unit", artools::cli::Options::Value::Required, "a value"},
    };
    auto walletResult =
        artools::cli::loadWalletResult(argv, argc, 2, loadOpts);
    if (!walletResult)
      return artools::cli::reportError(walletResult.error());
    auto wallet = std::move(*walletResult);

    // Extract a custom gateway if given (used by balance and send).
    std::string gateway;
    for (int i = 2; i < argc; ++i) {
      if (std::string(argv[i]) == "--gateway") {
        if (i + 1 >= argc)
          throw std::runtime_error("--gateway requires a value");
        gateway = argv[++i];
      }
    }

    if (command == "balance")
      return arwallet::cmdBalance(wallet, gateway);
    if (command == "send")
      return arwallet::cmdSend(wallet, argv, argc, 2);
    if (command == "top-up-turbo")
      return arwallet::cmdTopUpTurbo(wallet, argv, argc, 2);
    return arwallet::cmdAddress(wallet);
  });
}
