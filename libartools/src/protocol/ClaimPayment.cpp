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

#include "protocol/ClaimPayment.h"

#include <stdexcept>

#include <rapidjson/document.h>
#include <rapidjson/stringbuffer.h>
#include <rapidjson/writer.h>

namespace artools {
namespace protocol {

ClaimPayment::ClaimPayment(const std::string &token,
                           const std::string &transactionId)
    : ClaimPayment(token, transactionId, kHost, kPort) {}

ClaimPayment::ClaimPayment(const std::string &token,
                           const std::string &transactionId,
                           const std::string &host,
                           const std::string &port) {
  // Build the JSON body and the HTTP POST request for the claim.
  artools::transport::TLSClient::HttpRequest request;
  request.method = "POST";
  request.host = host;
  request.path = "/v1/account/balance/" + token;
  request.contentType = "application/json";
  request.body = buildClaimBody(transactionId);

  artools::transport::TLSClient client(host, port);
  const auto response = client.exchange(request);

  // The claim may return 200 (credited) or 202 (pending); both are accepted.
  if (response.status != 200 && response.status != 202)
    artools::transport::TLSClient::ensureHttpSuccess(response, "ClaimPayment");

  _accepted = true;
  _message = parseMessage(response.body);
}

std::string ClaimPayment::buildClaimBody(const std::string &transactionId) {
  rapidjson::Document doc;
  doc.SetObject();
  rapidjson::Document::AllocatorType &alloc = doc.GetAllocator();
  doc.AddMember("tx_id",
                rapidjson::Value(transactionId.c_str(), alloc), alloc);
  rapidjson::StringBuffer buffer;
  rapidjson::Writer<rapidjson::StringBuffer> writer(buffer);
  doc.Accept(writer);
  return buffer.GetString();
}

std::string ClaimPayment::parseMessage(const std::string &payload) {
  rapidjson::Document doc;
  if (doc.Parse(payload.c_str()).HasParseError() || !doc.IsObject() ||
      !doc.HasMember("message") || !doc["message"].IsString())
    return "";
  return doc["message"].GetString();
}

} // namespace protocol
} // namespace artools
