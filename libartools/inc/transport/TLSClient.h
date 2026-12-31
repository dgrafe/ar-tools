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

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace artools {
namespace transport {
class TLSClient {

public:
  using BinaryContainer_t = std::vector<std::uint8_t>;
  static constexpr std::size_t SSL_RECORD_SIZE = 16384;
  static constexpr std::size_t kMaxResponseBytes = 256u * 1024u * 1024u;

  struct HttpHeader {
    std::string name;
    std::string value;
  };

  struct HttpRequest {
    std::string method = "GET";
    std::string host;
    std::string path = "/";
    std::string body;
    std::string contentType;
    std::string accept = "application/json";
    std::vector<std::pair<std::string, std::string>> headers;
  };

  struct HttpResponse {
    int status = 0;
    std::vector<HttpHeader> headers;
    std::string body;

    std::string header(const std::string &name) const;
    bool ok() const { return status >= 200 && status <= 299; }
  };

  struct HttpStreamResult {
    int status = 0;
    std::vector<HttpHeader> headers;
    std::size_t bodyBytes = 0;
  };

  using BodySink =
      std::function<void(const std::uint8_t *data, std::size_t size)>;

  TLSClient() = delete;
  TLSClient(const TLSClient &) = delete;
  TLSClient(TLSClient &&) = delete;
  ~TLSClient();

  TLSClient(const std::string address, const std::string port,
            std::chrono::milliseconds totalTimeout = std::chrono::minutes(5));
  TLSClient(const std::string address) : TLSClient(address, "443") {}

  std::size_t write(const BinaryContainer_t &data);
  std::size_t read(BinaryContainer_t &data,
                   std::size_t maxBytes = kMaxResponseBytes);

  /// Builds a complete HTTP/1.1 request from a structured request.
  static BinaryContainer_t buildHttpRequest(const HttpRequest &request);

  /// Sends a request and collects the decoded response body.
  HttpResponse exchange(const HttpRequest &request,
                        std::size_t maxBytes = kMaxResponseBytes);

  /// Sends a request and streams the decoded response body into sink without
  /// buffering the full body in memory.
  HttpStreamResult stream(const HttpRequest &request, const BodySink &sink,
                          std::size_t maxBytes = kMaxResponseBytes);

  /**
   * @brief Extracts the HTTP response body (payload) from a raw response.
   *
   * Splits the response at the first "\r\n\r\n" (end of headers), validates
   * the response framing, and decodes a chunked body if necessary. Throws
   * std::runtime_error for malformed or truncated responses.
   *
   * @param response the raw HTTP response bytes
   * @return         the payload (body) as a string
   */
  static std::string extractPayload(const BinaryContainer_t &response);

  /**
   * @brief Parses the HTTP status code from a raw response.
   *
   * Extracts the numeric code from the status line
   * ("HTTP/1.1 200 OK" -> 200).
   *
   * @param response the raw HTTP response bytes
   * @return         the status code, or 0 if the status line cannot be parsed
   */
  static int getHttpStatusCode(const BinaryContainer_t &response);

  /**
   * @brief Verifies that the response carries a 2xx status code.
   *
   * Without this check a gateway error page (4xx/5xx) would be parsed as a
   * payload and silently yield a wrong result (e.g. a balance of 0). Throws
   * std::runtime_error for any non-2xx status, including the response body
   * for context.
   *
   * @param response the raw HTTP response bytes
   * @param context caller identifier included in the error message
   * @throws std::runtime_error if the status is not 2xx or unparseable
   */
  static void ensureHttpSuccess(const BinaryContainer_t &response,
                                const std::string &context);

  static void ensureHttpSuccess(const HttpResponse &response,
                                const std::string &context);

private:
  // Pimpl: the OpenSSL SSL_CTX and SSL are held in an internal Impl struct
  // defined in TLSClient.cpp, so no OpenSSL types leak into this public
  // header.
  struct Impl;
  std::unique_ptr<Impl> _impl;
};
} // namespace transport
} // namespace artools
