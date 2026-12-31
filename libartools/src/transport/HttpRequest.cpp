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

#include "transport/TLSClient.h"

#include <cstddef>
#include <stdexcept>
#include <string>

namespace artools {
namespace transport {

TLSClient::BinaryContainer_t
TLSClient::buildHttpRequest(const HttpRequest &request) {
  auto hasCrlf = [](const std::string &value) {
    return value.find('\r') != std::string::npos ||
           value.find('\n') != std::string::npos;
  };
  if (request.method.empty() || request.host.empty() || request.path.empty())
    throw std::runtime_error(
        "HTTP request requires non-empty method, host and path");
  if (request.method.find_first_of(" \t") != std::string::npos ||
      hasCrlf(request.method))
    throw std::runtime_error("Invalid HTTP request method");
  if (request.host.find_first_of(" \t") != std::string::npos ||
      hasCrlf(request.host))
    throw std::runtime_error("Invalid HTTP request host");
  if (request.path.find_first_of(" \t") != std::string::npos ||
      hasCrlf(request.path))
    throw std::runtime_error("Invalid HTTP request path");
  if (hasCrlf(request.accept) || hasCrlf(request.contentType))
    throw std::runtime_error("Invalid HTTP request header value");
  for (const auto &header : request.headers) {
    if (header.first.empty() || hasCrlf(header.first) ||
        header.first.find_first_of(" \t:") != std::string::npos ||
        hasCrlf(header.second))
      throw std::runtime_error("Invalid HTTP request header");
  }

  std::string raw;
  raw.reserve(request.path.size() + request.host.size() + request.body.size() +
              256);
  raw += request.method + " " + request.path + " HTTP/1.1\r\n";
  raw += "Host: " + request.host + "\r\n";
  raw += "User-Agent: ar-tools/" ARTOOLS_VERSION "\r\n";
  if (!request.accept.empty())
    raw += "Accept: " + request.accept + "\r\n";
  if (!request.contentType.empty())
    raw += "Content-Type: " + request.contentType + "\r\n";
  for (const auto &header : request.headers)
    raw += header.first + ": " + header.second + "\r\n";
  if (request.method == "POST" || request.method == "PUT" ||
      request.method == "PATCH" || !request.body.empty())
    raw += "Content-Length: " + std::to_string(request.body.size()) + "\r\n";
  raw += "Connection: close\r\n\r\n";
  raw += request.body;
  return BinaryContainer_t(raw.begin(), raw.end());
}

} // namespace transport
} // namespace artools
