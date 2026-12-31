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

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <memory>
#include <stdexcept>
#include <string>
#include <utility>

#include "Deadline.h"
#include "HttpParser.h"
#include "TcpSocket.h"
#include "TlsConnection.h"

namespace artools {
namespace transport {

// TLSClient is a thin orchestration layer. Construction order is deliberate:
// Deadline validates the overall timeout first, TcpSocket::connect establishes
// the TCP connection with fail-fast timeout handling, and TlsConnection owns
// the descriptor and performs the verified TLS handshake. Request building
// lives in HttpRequest.cpp, response parsing and limits in HttpParser.*, and
// the platform-specific socket code is selected at build time by CMake.
struct TLSClient::Impl {
  Impl(const std::string &address, const std::string &port,
       std::chrono::milliseconds totalTimeout)
      : deadline(totalTimeout),
        connection(detail::TcpSocket::connect(address, port, deadline),
                   address, deadline) {}

  detail::Deadline deadline;
  detail::TlsConnection connection;
};

namespace {

// Raw read() only needs framing detection and rawConsumed tracking, not the
// decoded body, so it feeds the shared parser with a no-op sink.
void discardBody(const std::uint8_t *, std::size_t) {}

constexpr std::size_t kMaxExchangePreallocateBytes =
    std::size_t{1024} * 1024;

void sendRequest(detail::TlsConnection &connection,
                 detail::Deadline &deadline,
                 const TLSClient::HttpRequest &request) {
  const auto requestBytes = TLSClient::buildHttpRequest(request);
  connection.write(requestBytes.data(), requestBytes.size(), deadline);
}

void receiveResponse(detail::TlsConnection &connection,
                     detail::Deadline &deadline,
                     detail::StreamResponseReader &reader,
                     const TLSClient::BodySink &sink) {
  constexpr std::size_t kReadChunk = TLSClient::SSL_RECORD_SIZE;
  std::uint8_t buf[kReadChunk];
  bool complete = false;
  while (!complete) {
    const int size =
        connection.readSome(buf, sizeof(buf), deadline);
    if (size > 0)
      complete = reader.feed(buf, static_cast<std::size_t>(size), sink);
    else
      complete = reader.finish(sink);
  }
}

void appendResponseBody(std::string &body, const std::uint8_t *data,
                        std::size_t size, std::size_t maxBytes) {
  if (size > maxBytes - body.size())
    throw std::runtime_error(
        "TLS stream failed: HTTP response exceeds limit of " +
        std::to_string(maxBytes) + " bytes");
  const std::size_t needed = body.size() + size;
  if (needed > body.capacity()) {
    std::size_t target = needed;
    if (body.capacity() > 0) {
      const std::size_t doubled =
          body.capacity() > maxBytes / 2 ? maxBytes : body.capacity() * 2;
      target = std::max(target, doubled);
    }
    body.reserve(std::min(target, maxBytes));
  }
  body.append(reinterpret_cast<const char *>(data), size);
}

} // namespace

TLSClient::TLSClient(const std::string &address, const std::string &port,
                     std::chrono::milliseconds totalTimeout)
    : _impl(std::make_unique<Impl>(address, port, totalTimeout)) {}

TLSClient::~TLSClient() = default;

std::size_t TLSClient::write(const BinaryContainer_t &data) {
  return _impl->connection.write(data.data(), data.size(), _impl->deadline);
}

std::size_t TLSClient::read(BinaryContainer_t &data, std::size_t maxBytes) {
  if (maxBytes == 0)
    throw std::runtime_error("TLS read failed: maximum response size is zero");

  data.clear();
  detail::StreamResponseReader reader(maxBytes, "TLS read");
  constexpr std::size_t kReadChunk = SSL_RECORD_SIZE;
  std::uint8_t buf[kReadChunk];
  bool complete = false;

  while (!complete) {
    const int size = _impl->connection.readSome(buf, sizeof(buf),
                                                _impl->deadline);
    if (size > 0) {
      const std::size_t received = static_cast<std::size_t>(size);
      if (received > maxBytes - data.size())
        throw std::runtime_error(
            "TLS read failed: HTTP response exceeds limit of " +
            std::to_string(maxBytes) + " bytes");
      data.insert(data.end(), buf, buf + size);
      complete = reader.feed(buf, received, discardBody);
    } else {
      complete = reader.finish(discardBody);
    }
  }
  data.resize(reader.rawBytesConsumed());
  return data.size();
}

TLSClient::HttpStreamResult
TLSClient::stream(const HttpRequest &request, const BodySink &sink,
                  std::size_t maxBytes) {
  if (!sink)
    throw std::runtime_error("TLS stream failed: body sink is required");
  if (maxBytes == 0)
    throw std::runtime_error("TLS stream failed: maximum response size is zero");

  sendRequest(_impl->connection, _impl->deadline, request);
  detail::StreamResponseReader reader(maxBytes, "TLS stream");
  receiveResponse(_impl->connection, _impl->deadline, reader, sink);

  HttpStreamResult result;
  result.status = reader.head().status;
  result.headers = reader.head().headers;
  result.bodyBytes = reader.bodyBytes();
  return result;
}

TLSClient::HttpResponse TLSClient::exchange(const HttpRequest &request,
                                            std::size_t maxBytes) {
  if (maxBytes == 0)
    throw std::runtime_error("TLS stream failed: maximum response size is zero");

  sendRequest(_impl->connection, _impl->deadline, request);
  detail::StreamResponseReader reader(maxBytes, "TLS stream");
  std::string body;
  bool reserved = false;
  const BodySink sink = [&body, &reader, &reserved, maxBytes](
                            const std::uint8_t *data, std::size_t size) {
    if (!reserved) {
      reserved = true;
      const auto &head = reader.head();
      if (head.framing == detail::Framing::ContentLength) {
        const std::size_t reserveBytes =
            std::min(head.contentLength, kMaxExchangePreallocateBytes);
        if (reserveBytes > 0)
          body.reserve(reserveBytes);
      }
    }
    appendResponseBody(body, data, size, maxBytes);
  };
  receiveResponse(_impl->connection, _impl->deadline, reader, sink);

  HttpResponse response;
  response.status = reader.head().status;
  response.headers = reader.head().headers;
  response.body = std::move(body);
  return response;
}

} // namespace transport
} // namespace artools
