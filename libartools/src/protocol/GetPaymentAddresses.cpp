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

#include "protocol/GetPaymentAddresses.h"

#include <stdexcept>

#include <rapidjson/document.h>

namespace artools {
namespace protocol {

GetPaymentAddresses::GetPaymentAddresses()
    : GetPaymentAddresses(kHost, kPort) {}

GetPaymentAddresses::GetPaymentAddresses(const std::string &host,
                                         const std::string &port) {
  // Build the HTTP GET request for the payment service info endpoint.
  std::string request =
      "GET /v1/info HTTP/1.1\r\n"
      "Host: " + host + "\r\n"
      "User-Agent: ar-tools/" ARTOOLS_VERSION "\r\n"
      "Accept: application/json\r\n"
      "Connection: close\r\n"
      "\r\n";

  // Send the request over TLS and read the full response.
  artools::transport::TLSClient client(host, port);
  BinaryContainer_t reqBin(request.begin(), request.end());
  client.write(reqBin);

  BinaryContainer_t response;
  client.read(response);

  // Reject gateway error pages (4xx/5xx) instead of parsing them as JSON.
  artools::transport::TLSClient::ensureHttpSuccess(response,
                                                   "GetPaymentAddresses");

  // Extract the payload (body) and parse the "addresses" object.
  std::string payload = artools::transport::TLSClient::extractPayload(response);
  if (payload.empty())
    throw std::runtime_error("GetPaymentAddresses: empty response payload");

  rapidjson::Document doc;
  if (doc.Parse(payload.c_str()).HasParseError() || !doc.IsObject())
    throw std::runtime_error("GetPaymentAddresses: invalid info response");

  if (doc.HasMember("gateway") && doc["gateway"].IsString())
    _gateway = doc["gateway"].GetString();

  if (doc.HasMember("addresses") && doc["addresses"].IsObject()) {
    const auto &addresses = doc["addresses"];
    for (auto it = addresses.MemberBegin(); it != addresses.MemberEnd(); ++it) {
      if (it->name.IsString() && it->value.IsString())
        _addresses[it->name.GetString()] = it->value.GetString();
    }
  }
}

std::string GetPaymentAddresses::getAddress(const std::string &token) const {
  auto it = _addresses.find(token);
  return it == _addresses.end() ? std::string() : it->second;
}

} // namespace protocol
} // namespace artools
