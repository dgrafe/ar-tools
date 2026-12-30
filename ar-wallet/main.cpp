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

#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <string>

#include <cli/Cli.h>
#include <cli/Options.h>
#include <cli/Paths.h>
#include <cli/Secret.h>
#include <cli/WalletLoader.h>
#include <crypto/bip39.h>
#include <crypto/jwk.h>
#include <crypto/pem.h>
#include <protocol/ClaimPayment.h>
#include <protocol/GetBalance.h>
#include <protocol/GetPaymentAddresses.h>
#include <protocol/GetPrice.h>
#include <protocol/GetTurboBalance.h>
#include <protocol/GetTxAnchor.h>
#include <protocol/TopUpTurbo.h>
#include <protocol/Transaction.h>
#include <wallet.h>

namespace {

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

/**
 * @brief Prints the wallet balance in AR and the ArDrive Turbo balance.
 *
 * Queries the on-chain AR balance (in AR) and the ArDrive Turbo credit
 * balance, printing both. If the Turbo balance cannot be determined (e.g. no
 * Turbo account or an invalid response), 0.0 credits is shown.
 *
 * @param wallet  the wallet whose balances are queried
 * @param gateway optional custom gateway ("host:port"); empty selects the
 *                default arweave.net:443
 */
int cmdBalance(const artools::wallet::WalletInstance_t &wallet,
               const std::string &gateway) {
  std::string host, port;
  if (!gateway.empty())
    artools::cli::parseGateway(gateway, host, port);

  // Query the on-chain AR balance. If the gateway is unreachable or returns
  // an error, report 0 AR instead of failing the whole command.
  double arBalance = 0.0;
  const auto arResult =
      gateway.empty()
          ? wallet->tryGetBalance(artools::wallet::Unit::AR)
          : artools::protocol::GetBalance::query(*wallet, host, port)
                .transform([](std::uint64_t winston) {
                  return static_cast<double>(winston) /
                         static_cast<double>(
                             artools::protocol::GetBalance::kWinstonPerAR);
                });
  if (arResult) arBalance = *arResult;
  std::cout << "AR balance: " << arBalance << " AR" << std::endl;

  double turboCredits = 0.0;
  try {
    // The Turbo balance is always served by payment.ardrive.io; a custom
    // gateway does not apply to it.
    artools::protocol::GetTurboBalance turbo(*wallet);
    turboCredits = turbo.getBalanceInCredits();
  } catch (const std::exception &) {
    // No Turbo account or invalid response: report 0.0 credits.
    turboCredits = 0.0;
  }
  std::cout << "Turbo balance: " << turboCredits << " credits" << std::endl;
  return 0;
}

/**
 * @brief Prints the wallet address.
 */
int cmdAddress(const artools::wallet::WalletInstance_t &wallet) {
  std::cout << wallet->getWalletAddress() << std::endl;
  return 0;
}

/**
 * @brief Sends AR tokens to another wallet address.
 *
 * Parses --target, --quantity and --unit, checks that the wallet balance
 * covers the amount plus the fee, fetches the current transaction anchor and
 * price from the network, builds a signed v2 token-transfer transaction and
 * submits it to the network.
 *
 * @param wallet  the sending wallet
 * @param argv    the argument vector
 * @param argc    the number of arguments
 * @param start   index of the first option
 * @return        0 on success, non-zero on failure
 */
int cmdSend(const artools::wallet::WalletInstance_t &wallet, char **argv,
            int argc, int start) {
  artools::cli::Options opts;
  opts.addValue("--target", "an address");
  opts.addValue("--quantity", "an amount");
  opts.addValue("--unit");
  opts.addValue("--gateway");
  artools::cli::addWalletSourceOptions(opts);
  opts.parse(argv, argc, start);

  std::string target = opts.value("--target");
  std::string quantityStr = opts.value("--quantity");
  std::string unit = opts.value("--unit", "AR");
  std::string host, port;
  if (opts.has("--gateway"))
    artools::cli::parseGateway(opts.value("--gateway"), host, port);

  if (target.empty())
    throw std::runtime_error("--target is required");
  if (quantityStr.empty())
    throw std::runtime_error("--quantity is required");

  // Convert the amount to Winston.
  std::uint64_t quantityWinston = 0;
  if (unit == "winston") {
    quantityWinston = std::stoull(quantityStr);
  } else if (unit == "AR") {
    double ar = std::stod(quantityStr);
    if (ar < 0)
      throw std::runtime_error("--quantity must not be negative");
    quantityWinston = static_cast<std::uint64_t>(
        ar * static_cast<double>(artools::protocol::Transaction::kWinstonPerAR));
  } else {
    throw std::runtime_error("--unit must be 'AR' or 'winston'");
  }

  // Fetch the replay-protection anchor and the transaction fee.
  artools::protocol::GetTxAnchor anchor;
  artools::protocol::GetPrice price(0, target);

  // Pre-check the balance before signing: report an insufficient balance
  // locally instead of letting the network reject the transaction.
  const std::uint64_t fee = price.getPrice();
  const std::uint64_t balance = wallet->getBalance();
  if (balance < quantityWinston + fee)
    throw std::runtime_error(
        "insufficient balance: " + std::to_string(balance) +
        " winston available, " + std::to_string(quantityWinston + fee) +
        " winston required (amount + fee)");

  // Build and submit the signed transaction.
  artools::protocol::Transaction tx(*wallet, target, quantityWinston, fee,
                                     anchor.getAnchor());
  const bool submitted =
      host.empty() ? tx.submit() : tx.submit(host, port);
  if (!submitted)
    throw std::runtime_error("Transaction submission failed");

  std::cout << "sent " << quantityWinston << " winston to " << target
            << std::endl;
  std::cout << "transaction id: " << tx.getId() << std::endl;
  return 0;
}

/**
 * @brief Tops up the ArDrive Turbo (winc) credit balance with AR.
 *
 * Parses --quantity and --unit (like send), then uses the TopUpTurbo helper
 * to send the amount to the Turbo payment service's Arweave address and claim
 * the resulting credits.
 *
 * @param wallet  the paying wallet
 * @param argv    the argument vector
 * @param argc    the number of arguments
 * @param start   index of the first option

 * @return        0 on success, non-zero on failure
 */
int cmdTopUpTurbo(const artools::wallet::WalletInstance_t &wallet, char **argv,
                  int argc, int start) {
  artools::cli::Options opts;
  opts.addValue("--quantity", "an amount");
  opts.addValue("--unit");
  opts.addValue("--gateway");
  artools::cli::addWalletSourceOptions(opts);
  opts.parse(argv, argc, start);

  std::string quantityStr = opts.value("--quantity");
  std::string unit = opts.value("--unit", "AR");
  std::string host, port;
  if (opts.has("--gateway"))
    artools::cli::parseGateway(opts.value("--gateway"), host, port);

  if (quantityStr.empty())
    throw std::runtime_error("--quantity is required");

  // Convert the amount to Winston.
  std::uint64_t quantityWinston = 0;
  if (unit == "winston") {
    quantityWinston = std::stoull(quantityStr);
  } else if (unit == "AR") {
    double ar = std::stod(quantityStr);
    if (ar < 0)
      throw std::runtime_error("--quantity must not be negative");
    quantityWinston = static_cast<std::uint64_t>(
        ar * static_cast<double>(artools::protocol::Transaction::kWinstonPerAR));
  } else {
    throw std::runtime_error("--unit must be 'AR' or 'winston'");
  }

  // Top up the Turbo balance: send AR to the Turbo address and claim the
  // credits. Resolve the Turbo Arweave receive address dynamically from the
  // payment service, then pre-check the balance before signing: the amount
  // plus the transaction fee must be covered.
  artools::protocol::GetPaymentAddresses info;
  if (!host.empty())
    info = artools::protocol::GetPaymentAddresses(host, port);
  const std::string turboAddress = info.getAddress("arweave");
  if (turboAddress.empty())
    throw std::runtime_error(
        "payment service did not advertise an arweave address");

  artools::protocol::GetPrice price(0, turboAddress);
  const std::uint64_t fee = price.getPrice();
  const std::uint64_t balance = wallet->getBalance();
  if (balance < quantityWinston + fee)
    throw std::runtime_error(
        "insufficient balance: " + std::to_string(balance) +
        " winston available, " + std::to_string(quantityWinston + fee) +
        " winston required (amount + fee)");

  artools::protocol::TopUpTurbo topUp(*wallet, quantityWinston);
  std::cout << "sent " << quantityWinston << " winston to "
            << topUp.getTurboAddress() << std::endl;
  std::cout << "transaction id: " << topUp.getTransactionId() << std::endl;
  std::cout << "claim: " << topUp.getMessage() << std::endl;
  return 0;
}

/**
 * @brief Prints the crypto receive addresses the Turbo payment service
 *        accepts for top-ups.
 *
 * Queries GET /v1/info on the Turbo payment service and prints the
 * token -> address mappings.
 *
 * @return 0 on success, non-zero on failure
 */
int cmdPaymentAddresses(char **argv, int argc, int start) {
  artools::cli::Options opts;
  opts.addValue("--gateway");
  artools::cli::addWalletSourceOptions(opts);
  opts.parse(argv, argc, start);

  std::string host, port;
  if (opts.has("--gateway"))
    artools::cli::parseGateway(opts.value("--gateway"), host, port);

  artools::protocol::GetPaymentAddresses info;
  if (!host.empty()) info = artools::protocol::GetPaymentAddresses(host, port);

  std::cout << "Turbo payment service receive addresses:" << std::endl;
  for (const auto &[token, address] : info.getAddresses()) {
    std::cout << "  " << token << ": " << address << std::endl;
  }
  if (!info.getGateway().empty())
    std::cout << "gateway: " << info.getGateway() << std::endl;
  return 0;
}

/**
 * @brief Claims a payment made to a Turbo crypto receive address.
 *
 * Posts the transaction id of a payment to the Turbo payment service so the
 * credits are credited. The token type and transaction id are required.
 *
 * @param argv the argument vector
 * @param argc the number of arguments
 * @param start index of the first option
 * @return     0 on success, non-zero on failure
 */
int cmdClaimPayment(char **argv, int argc, int start) {
  artools::cli::Options opts;
  opts.addValue("--token");
  opts.addValue("--tx-id");
  opts.addValue("--gateway");
  artools::cli::addWalletSourceOptions(opts);
  opts.parse(argv, argc, start);

  std::string token = opts.value("--token");
  std::string txId = opts.value("--tx-id");
  std::string host, port;
  if (opts.has("--gateway"))
    artools::cli::parseGateway(opts.value("--gateway"), host, port);

  if (token.empty())
    throw std::runtime_error("--token is required");
  if (txId.empty())
    throw std::runtime_error("--tx-id is required");

  artools::protocol::ClaimPayment claim(token, txId);
  if (!host.empty())
    claim = artools::protocol::ClaimPayment(token, txId, host, port);

  std::cout << "claim: " << claim.getMessage() << std::endl;
  if (!claim.isAccepted())
    return 1;
  return 0;
}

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
  opts.parse(argv, argc, start);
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

  std::cout << "mnemonic: " << bip39.getMnemonicString() << std::endl;
  std::cout << "address: " << wallet->getWalletAddress() << std::endl;
  std::cout << "wallet saved to " << outPath << std::endl;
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

  std::cout << "mnemonic: " << bip39.getMnemonicString() << std::endl;
  std::cout << "address: " << wallet->getWalletAddress() << std::endl;
  std::cout << "wallet saved to " << outPath << std::endl;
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
  std::cout << "mnemonic: " << bip39.getMnemonicString() << std::endl;
  std::cout << "address: " << wallet->getWalletAddress() << std::endl;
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
  opts.parse(argv, argc, start);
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

  std::cout << "converted " << inPath << " -> " << outPath << std::endl;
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
  opts.parse(argv, argc, start);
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

  std::cout << "converted " << inPath << " -> " << outPath << std::endl;
  return 0;
}

} // namespace

int main(int argc, char **argv) {

  if (argc < 2) {
    printUsage(argv[0]);
    return artools::cli::kExitError;
  }

  const std::string command = argv[1];

  return artools::cli::runCli([&]() -> int {
    if (command == "help" || command == "-h" || command == "--help") {
      printUsage(argv[0]);
      return artools::cli::kExitSuccess;
    }

    if (command == "version" || command == "--version") {
      artools::cli::printVersion();
      return artools::cli::kExitSuccess;
    }

    // Command-specific help: <command> --help / -h.
    if (argc >= 3 &&
        (std::string(argv[2]) == "--help" || std::string(argv[2]) == "-h")) {
      printCommandUsage(argv[0], command);
      return artools::cli::kExitSuccess;
    }

    if (command == "create-pem")
      return cmdCreatePem(argv, argc, 2);
    if (command == "create-jwk")
      return cmdCreateJwk(argv, argc, 2);
    if (command == "create-mnemonic")
      return cmdCreateMnemonic(argc, 2);
    if (command == "pem-to-jwk")
      return cmdPemToJwk(argv, argc, 2);
    if (command == "jwk-to-pem")
      return cmdJwkToPem(argv, argc, 2);
    if (command == "payment-addresses")
      return cmdPaymentAddresses(argv, argc, 2);
    if (command == "claim-payment")
      return cmdClaimPayment(argv, argc, 2);

    if (command != "balance" && command != "address" && command != "send" &&
        command != "top-up-turbo") {
      std::cerr << "Error: unknown command '" << command << "'\n";
      printUsage(argv[0]);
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
      return cmdBalance(wallet, gateway);
    if (command == "send")
      return cmdSend(wallet, argv, argc, 2);
    if (command == "top-up-turbo")
      return cmdTopUpTurbo(wallet, argv, argc, 2);
    return cmdAddress(wallet);
  });
}
