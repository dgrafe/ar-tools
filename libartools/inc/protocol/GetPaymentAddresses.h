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

#include <map>
#include <string>

#include "transport/TLSClient.h"
#include "types.h"

namespace artools {
namespace protocol {

/**
 * @brief Queries the Turbo payment service for its crypto receive addresses.
 *
 * Issues a GET /v1/info request to the Turbo payment service
 * (payment.ardrive.io) over TLS. The response's "addresses" object maps each
 * supported token (arweave, ethereum, solana, base-usdc, ...) to the wallet
 * address that must be paid to top up Turbo credits.
 *
 * See https://docs.ar.io/apis/turbo/payment-service/payments/
 */
class GetPaymentAddresses {
public:
  using BinaryContainer_t = artools::types::BinaryContainer_t;

  static constexpr const char *kHost = "payment.ardrive.io";
  static constexpr const char *kPort = "443";

  /**
   * @brief Constructs a payment-address query against the default service.
   *
   * Uses the default Turbo payment service (payment.ardrive.io:443).
   *
   * @throws std::runtime_error if the request fails
   */
  GetPaymentAddresses();

  /**
   * @brief Constructs a payment-address query against a custom service.
   *
   * @param host the service hostname
   * @param port the service port as a string
   * @throws std::runtime_error if the request fails
   */
  GetPaymentAddresses(const std::string &host, const std::string &port);

  /**
   * @brief Returns the receive address for a token, or empty if unknown.
   *
   * @param token the token name (e.g. "arweave", "base-usdc")
   * @return      the receive address, or an empty string
   */
  std::string getAddress(const std::string &token) const;

  /**
   * @brief Returns all token -> address mappings.
   * @return a map of token name to receive address
   */
  const std::map<std::string, std::string> &getAddresses() const {
    return _addresses;
  }

  /**
   * @brief Returns the gateway URL advertised by the service.
   * @return the gateway URL (e.g. "https://turbo-gateway.com")
   */
  std::string getGateway() const { return _gateway; }

private:
  std::map<std::string, std::string> _addresses;
  std::string _gateway;
};

} // namespace protocol
} // namespace artools
