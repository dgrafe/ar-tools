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

#include "arfs/TurboUpload.h"

#include <stdexcept>

#include <rapidjson/document.h>

#include "transport/TLSClient.h"

namespace artools {
namespace arfs {

TurboUpload::TurboUpload() : _host(kUploadHost), _port(kUploadPort) {}

TurboUpload::TurboUpload(const std::string &host, const std::string &port)
    : _host(host), _port(port) {}

std::string TurboUpload::upload(const DataItem &item) {
  // POST /v1/tx with the binary DataItem bytes as the body.
  const auto &binary = item.binary();
  std::string request =
      "POST /v1/tx HTTP/1.1\r\n"
      "Host: " + _host + "\r\n"
      "User-Agent: ar-tools/" ARTOOLS_VERSION "\r\n"
      "Accept: application/json\r\n"
      "Content-Type: application/octet-stream\r\n"
      "Content-Length: " + std::to_string(binary.size()) + "\r\n"
      "Connection: close\r\n"
      "\r\n";

  // Build the full request: headers + binary body.
  artools::types::BinaryContainer_t reqBin(request.begin(), request.end());
  reqBin.insert(reqBin.end(), binary.begin(), binary.end());

  artools::transport::TLSClient client(_host, _port);
  client.write(reqBin);

  artools::types::BinaryContainer_t response;
  client.read(response);

  artools::transport::TLSClient::ensureHttpSuccess(response, "TurboUpload");

  // The response is JSON with an "id" field.
  std::string payload =
      artools::transport::TLSClient::extractPayload(response);
  rapidjson::Document doc;
  if (doc.Parse(payload.c_str()).HasParseError() || !doc.IsObject() ||
      !doc.HasMember("id") || !doc["id"].IsString())
    throw std::runtime_error("TurboUpload: invalid upload response");

  return doc["id"].GetString();
}

std::string TurboUpload::upload(const artools::crypto::PEM &wallet,
                                const BinaryContainer_t &data,
                                const std::vector<DataItem::Tag> &tags) {
  DataItem item(wallet, data, tags);
  return upload(item);
}

} // namespace arfs
} // namespace artools
