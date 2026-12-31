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

TurboUpload::TurboUpload(const types::Host &host, const types::Port &port)
    : _host(host.str()), _port(port.str()) {}

std::string TurboUpload::upload(const DataItem &item) {
  // POST /v1/tx with the binary DataItem bytes as the body.
  const auto &binary = item.binary();
  artools::transport::TLSClient::HttpRequest request;
  request.method = "POST";
  request.host = _host;
  request.path = "/v1/tx";
  request.contentType = "application/octet-stream";
  if (!binary.empty())
    request.body.assign(reinterpret_cast<const char *>(binary.data()),
                        binary.size());

  artools::transport::TLSClient client(_host, _port);
  const auto response = client.exchange(request);

  artools::transport::TLSClient::ensureHttpSuccess(response, "TurboUpload");

  // The response is JSON with an "id" field.
  const std::string &payload = response.body;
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
