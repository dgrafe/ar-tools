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

#include <cstdint>
#include <iostream>
#include <stdexcept>
#include <string>

#include <cli/Cli.h>
#include <cli/Options.h>
#include <cli/WalletLoader.h>
#include <protocol/ClaimPayment.h>
#include <protocol/GetBalance.h>
#include <protocol/GetPaymentAddresses.h>
#include <protocol/GetPrice.h>
#include <protocol/GetTurboBalance.h>
#include <protocol/GetTxAnchor.h>
#include <protocol/TopUpTurbo.h>
#include <protocol/Transaction.h>
#include <wallet.h>

namespace artools::arwallet {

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
  std::cout << "AR balance: " << arBalance << " AR" << '\n';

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
  std::cout << "Turbo balance: " << turboCredits << " credits" << '\n';
  return 0;
}

/**
 * @brief Prints the wallet address.
 */
int cmdAddress(const artools::wallet::WalletInstance_t &wallet) {
  std::cout << wallet->getWalletAddress() << '\n';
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
  opts.parse(argv, argc, artools::types::ArgumentStart(start));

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
            << '\n';
  std::cout << "transaction id: " << tx.getId() << '\n';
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
  opts.parse(argv, argc, artools::types::ArgumentStart(start));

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
            << topUp.getTurboAddress() << '\n';
  std::cout << "transaction id: " << topUp.getTransactionId() << '\n';
  std::cout << "claim: " << topUp.getMessage() << '\n';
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
  opts.parse(argv, argc, artools::types::ArgumentStart(start));

  std::string host, port;
  if (opts.has("--gateway"))
    artools::cli::parseGateway(opts.value("--gateway"), host, port);

  artools::protocol::GetPaymentAddresses info;
  if (!host.empty()) info = artools::protocol::GetPaymentAddresses(host, port);

  std::cout << "Turbo payment service receive addresses:" << '\n';
  for (const auto &[token, address] : info.getAddresses()) {
    std::cout << "  " << token << ": " << address << '\n';
  }
  if (!info.getGateway().empty())
    std::cout << "gateway: " << info.getGateway() << '\n';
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
  opts.parse(argv, argc, artools::types::ArgumentStart(start));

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

  std::cout << "claim: " << claim.getMessage() << '\n';
  if (!claim.isAccepted())
    return 1;
  return 0;
}

} // namespace artools::arwallet
