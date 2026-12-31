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

/**
 * @brief Synchronous TLS 1.2+ HTTP/1.1 client with certificate verification.
 *
 * The client connects during construction, validates the peer certificate and
 * hostname (or IP SAN), enforces an overall deadline with a per-operation idle
 * timeout and supports both buffered and streaming HTTP exchanges.
 *
 * @details
 * The public class is a thin orchestration layer over focused internal
 * components in `libartools/src/transport/`:
 * - `Deadline` enforces the overall timeout (default 5 minutes) and a 30 second
 *   idle timeout per socket operation.
 * - `TcpSocket` (with POSIX and Win32 implementations selected at build time)
 *   owns the descriptor, performs a fail-fast non-blocking connect and applies
 *   per-operation timeouts.
 * - `TlsConnection` owns the OpenSSL context/SSL object, configures TLS 1.2+
 *   certificate/hostname/IP-SAN verification and SNI, and formats TLS/socket
 *   errors.
 * - `HttpRequest` validates and serialises requests; `HttpParser` validates
 *   response heads, framing and chunked bodies through `StreamResponseReader`.
 *
 * `stream()` and `exchange()` share `StreamResponseReader` plus a `BodySink`;
 * `exchange()` merely collects the sink output into a string. The raw `write()`
 * and `read()` compatibility methods reuse the same request builder, TLS layer
 * and response parser (raw `read()` returns the complete raw response bytes).
 *
 * Limits: response headers max 64 KiB; decoded body max 256 MiB by default
 * (`maxBytes`); raw `read()` limits the complete raw response size. Requests
 * send `Connection: close`, so one instance is intended for one exchange and
 * is neither copyable, movable nor thread-safe. Failures throw
 * `std::runtime_error`; there are no automatic retries or reconnects. See
 * `docs/library.md` for the module layout, timeout/lifecycle rules, framing
 * validation and platform-layer maintenance notes.
 */
class TLSClient {

public:
  using BinaryContainer_t = std::vector<std::uint8_t>;
  static constexpr std::size_t SSL_RECORD_SIZE = 16384;
  static constexpr std::size_t kMaxResponseBytes =
      std::size_t{256} * 1024 * 1024;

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

    /**
     * @brief Returns the value of the first header with the given name.
     *
     * Header names are matched case-insensitively against the stored
     * lowercase names.
     *
     * @param name the header name
     * @return     the header value, or an empty string if not present
     */
    std::string header(const std::string &name) const;

    /**
     * @brief Reports whether the response status is a 2xx success code.
     * @return true if status is in the range 200-299
     */
    bool ok() const { return status >= 200 && status <= 299; }
  };

  struct HttpStreamResult {
    int status = 0;
    std::vector<HttpHeader> headers;
    std::size_t bodyBytes = 0;
  };

  using BodySink =
      std::function<void(const std::uint8_t *data, std::size_t size)>;

  /**
   * @brief Default construction is disabled; use the connecting constructors.
   */
  TLSClient() = delete;

  /**
   * @brief Copy construction is disabled because TLS state is uniquely owned.
   */
  TLSClient(const TLSClient &) = delete;

  /**
   * @brief Move construction is disabled because TLS state is bound to a socket.
   */
  TLSClient(TLSClient &&) = delete;

  /**
   * @brief Closes the TLS connection with a best-effort shutdown.
   */
  ~TLSClient();

  /**
   * @brief Connects to a TLS endpoint and performs the TLS handshake.
   *
   * @param address      the hostname or IP address of the endpoint
   * @param port         the TCP port as a string
   * @param totalTimeout overall deadline for connect, handshake and I/O
   * @throws std::runtime_error if connecting, verification or handshake fails
   */
  TLSClient(const std::string &address, const std::string &port,
            std::chrono::milliseconds totalTimeout = std::chrono::minutes(5));

  /**
   * @brief Connects to port 443 on the given host.
   *
   * @param address the hostname or IP address of the endpoint
   * @throws std::runtime_error if connecting, verification or handshake fails
   */
  TLSClient(const std::string &address) : TLSClient(address, "443") {}

  /**
   * @brief Writes raw bytes to the TLS connection.
   *
   * @param data the bytes to send
   * @return     the number of bytes written
   * @throws std::runtime_error if writing fails or the deadline expires
   */
  std::size_t write(const BinaryContainer_t &data);

  /**
   * @brief Reads one complete raw HTTP response from the TLS connection.
   *
   * @param data     receives the raw response bytes
   * @param maxBytes maximum response size in bytes
   * @return         the number of response bytes stored in data
   * @throws std::runtime_error if the response is malformed, truncated,
   *         exceeds maxBytes or the deadline expires
   */
  std::size_t read(BinaryContainer_t &data,
                   std::size_t maxBytes = kMaxResponseBytes);

  /**
   * @brief Builds a complete HTTP/1.1 request from a structured request.
   *
   * @param request the request fields to serialise
   * @return        the raw request bytes
   * @throws std::runtime_error if the request contains invalid values
   */
  static BinaryContainer_t buildHttpRequest(const HttpRequest &request);

  /**
   * @brief Sends a request and collects the decoded response body.
   *
   * @param request  the HTTP request to send
   * @param maxBytes maximum decoded response body size in bytes
   * @return         the response status, headers and decoded body
   * @throws std::runtime_error if sending, parsing or size checks fail
   */
  HttpResponse exchange(const HttpRequest &request,
                        std::size_t maxBytes = kMaxResponseBytes);

  /**
   * @brief Sends a request and streams the decoded response body into a sink.
   *
   * The response body is delivered incrementally without buffering the full
   * body in memory.
   *
   * @param request  the HTTP request to send
   * @param sink     callback receiving decoded body chunks
   * @param maxBytes maximum decoded response body size in bytes
   * @return         the response status, headers and decoded body size
   * @throws std::runtime_error if sending, parsing, size checks or the sink
   *         fail
   */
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
   * @throws std::runtime_error if the response is malformed or truncated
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

  /**
   * @brief Verifies that a structured response carries a 2xx status code.
   *
   * @param response the structured HTTP response
   * @param context  caller identifier included in the error message
   * @throws std::runtime_error if the status is not 2xx
   */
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
