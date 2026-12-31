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

#include "protocol/GetBalance.h"

#include <cctype>
#include <stdexcept>

namespace artools {
namespace protocol {

GetBalance::GetBalance(const artools::wallet::WalletInstance &wallet)
    : GetBalance(wallet, kHost, kPort) {}

Result<std::uint64_t>
GetBalance::query(const artools::wallet::WalletInstance &wallet,
                  const std::string &host, const std::string &port) {
  try {
    // The wallet already carries its Arweave address.
    const std::string walletAddress = wallet.getWalletAddress();

    // Build the HTTP GET request for the wallet balance.
    artools::transport::TLSClient::HttpRequest request;
    request.host = host;
    request.path = "/wallet/" + walletAddress + "/balance";

    artools::transport::TLSClient client(host, port);
    const auto response = client.exchange(request);

    // Reject gateway error pages (4xx/5xx) instead of parsing them as a
    // balance, which would silently report 0.
    artools::transport::TLSClient::ensureHttpSuccess(response, "GetBalance");

    // Extract the payload (body) and parse it as an unsigned integer.
    const std::string &payload = response.body;
    if (payload.empty())
      return makeError(ErrorCode::Protocol,
                       "GetBalance: empty response payload");

    return parseBalance(payload);
  } catch (const std::exception &e) {
    return makeError(ErrorCode::Network,
                     std::string("GetBalance: ") + e.what());
  }
}

GetBalance::GetBalance(const artools::wallet::WalletInstance &wallet,
                       const std::string &host, const std::string &port) {
  _walletAddress = wallet.getWalletAddress();
  _balance = unwrapOrThrow(query(wallet, host, port));
}

std::uint64_t GetBalance::parseBalance(const std::string &payload) {
  std::uint64_t balance = 0;
  for (char c : payload) {
    if (!std::isdigit(static_cast<unsigned char>(c))) break;
    balance = balance * 10 + static_cast<std::uint64_t>(c - '0');
  }
  return balance;
}

double GetBalance::getBalance(Unit unit) const {
  // Each Unit enumerator carries the number of Winston per unit.
  std::uint64_t winstonPerUnit = static_cast<std::uint64_t>(unit);
  return static_cast<double>(_balance) /
         static_cast<double>(winstonPerUnit);
}

} // namespace protocol
} // namespace artools