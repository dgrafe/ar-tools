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

#include "protocol/GetTxAnchor.h"

#include <stdexcept>

namespace artools {
namespace protocol {

GetTxAnchor::GetTxAnchor() : GetTxAnchor(kHost, kPort) {}

GetTxAnchor::GetTxAnchor(const std::string &host, const std::string &port) {

  // Build the HTTP GET request for the transaction anchor.
  artools::transport::TLSClient::HttpRequest request;
  request.host = host;
  request.path = "/tx_anchor";

  artools::transport::TLSClient client(host, port);
  const auto response = client.exchange(request);

  // Reject gateway error pages (4xx/5xx) instead of using them as an anchor.
  artools::transport::TLSClient::ensureHttpSuccess(response, "GetTxAnchor");

  // Extract the payload (body), which is the raw anchor string.
  _anchor = parseAnchor(response.body);
}

std::string GetTxAnchor::parseAnchor(const std::string &payload) {
  if (payload.empty())
    throw std::runtime_error("GetTxAnchor: empty response payload");
  return payload;
}

} // namespace protocol
} // namespace artools