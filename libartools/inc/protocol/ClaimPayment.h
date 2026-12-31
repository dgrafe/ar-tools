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

#include "transport/TLSClient.h"
#include "types.h"

namespace artools {
namespace protocol {

/**
 * @brief Claims a payment made to one of the Turbo payment service's crypto
 *        receive addresses.
 *
 * After a user sends a payment (e.g. USDC on Base) to one of the addresses
 * advertised by GET /v1/info, the transaction id must be posted to the Turbo
 * payment service so the credits are credited. This class issues a
 * POST /v1/account/balance/{token} request with {"tx_id": "<id>"}.
 *
 * The service reads the transaction from the token's chain, verifies it pays
 * the service, prices it and credits the sender (or the address named in the
 * payment's credit-destination memo/tag).
 *
 * See https://docs.ar.io/apis/turbo/payment-service/payments/
 */
class ClaimPayment {
public:
  using BinaryContainer_t = artools::types::BinaryContainer_t;

  static constexpr const char *kHost = "payment.ardrive.io";
  static constexpr const char *kPort = "443";

  /**
   * @brief Constructs a payment claim against the default service.
   *
   * Uses the default Turbo payment service (payment.ardrive.io:443).
   *
   * @param token         the token type (e.g. "arweave", "base-usdc")
   * @param transactionId the transaction id of the payment
   * @throws std::runtime_error if the claim request fails
   */
  ClaimPayment(const types::PaymentToken &token, const types::TxId &transactionId);

  /**
   * @brief Constructs a payment claim against a custom service.
   *
   * @param token         the token type (e.g. "arweave", "base-usdc")
   * @param transactionId the transaction id of the payment
   * @param host          the service hostname
   * @param port          the service port as a string
   * @throws std::runtime_error if the claim request fails
   */
  ClaimPayment(const types::PaymentToken &token, const types::TxId &transactionId,
               const types::Host &host, const types::Port &port);

  /**
   * @brief Returns the service's response message.
   *
   * E.g. "Transaction credited" or "Transaction pending".
   *
   * @return the message from the claim response
   */
  std::string getMessage() const { return _message; }

  /**
   * @brief Returns whether the claim was accepted (HTTP 200 or 202).
   * @return true if the transaction was credited or is pending
   */
  bool isAccepted() const { return _accepted; }

  /**
   * @brief Builds the JSON body for the claim request.
   *
   * Extracted as a static helper so it can be unit-tested without a network
   * connection.
   *
   * @param transactionId the transaction id to claim
   * @return              the JSON body {"tx_id": "<id>"}
   */
  static std::string buildClaimBody(const std::string &transactionId);

  /**
   * @brief Parses the claim response message.
   *
   * Extracts the "message" field from the JSON response. Extracted as a
   * static helper so the parsing logic can be unit-tested without a network
   * connection.
   *
   * @param payload the JSON response body
   * @return        the message string (empty if absent)
   */
  static std::string parseMessage(const std::string &payload);

private:
  std::string _message;
  bool _accepted = false;
};

} // namespace protocol
} // namespace artools
