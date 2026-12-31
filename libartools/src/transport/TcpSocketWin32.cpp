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

#include "TcpSocket.h"

#include <algorithm>
#include <cstdint>
#include <limits>
#include <memory>
#include <stdexcept>
#include <string>

#include <winsock2.h>
#include <ws2tcpip.h>

namespace artools {
namespace transport {
namespace detail {

namespace {

class WinsockSession {
public:
  WinsockSession() {
    WSADATA data{};
    if (::WSAStartup(MAKEWORD(2, 2), &data) != 0)
      throw std::runtime_error("Connection failed: WSAStartup failed");
  }
  ~WinsockSession() { ::WSACleanup(); }
};

void ensureWinsock() {
  static WinsockSession session;
  (void)session;
}

std::string stripIpv6Brackets(const std::string &host) {
  if (host.size() >= 2 && host.front() == '[' && host.back() == ']')
    return host.substr(1, host.size() - 2);
  return host;
}

SOCKET handle(int fd) { return static_cast<SOCKET>(fd); }

void restoreBlocking(int fd) {
  u_long nonBlocking = 0;
  if (::ioctlsocket(handle(fd), FIONBIO, &nonBlocking) != 0)
    throw std::runtime_error(
        "Connection failed: restoring blocking mode failed: " +
        socketErrorText(WSAGetLastError()));
}

} // namespace

int lastSocketError() { return static_cast<int>(::WSAGetLastError()); }
void clearSocketError() { ::WSASetLastError(0); }
std::string socketErrorText(int error) {
  return error != 0 ? "Winsock error " + std::to_string(error)
                    : "no OS error";
}
bool isTimeoutSocketError(int error) {
  return error == WSAETIMEDOUT || error == WSAEWOULDBLOCK;
}

TcpSocket::~TcpSocket() { close(); }

TcpSocket::TcpSocket(TcpSocket &&other) noexcept : fd_(other.fd_) {
  other.fd_ = -1;
}

TcpSocket &TcpSocket::operator=(TcpSocket &&other) noexcept {
  if (this != &other) {
    close();
    fd_ = other.fd_;
    other.fd_ = -1;
  }
  return *this;
}

void TcpSocket::close() noexcept {
  if (fd_ >= 0) {
    ::closesocket(handle(fd_));
    fd_ = -1;
  }
}

void TcpSocket::setTimeouts(std::chrono::milliseconds timeout,
                            const char *what) const {
  if (fd_ < 0)
    throw std::runtime_error(std::string(what) +
                             " failed: invalid socket descriptor");
  const auto clamped = std::min<std::int64_t>(
      timeout.count(), std::numeric_limits<DWORD>::max() / 1000);
  DWORD tv = static_cast<DWORD>(clamped) * 1000;
  if (::setsockopt(handle(fd_), SOL_SOCKET, SO_RCVTIMEO,
                   reinterpret_cast<const char *>(&tv), sizeof(tv)) != 0)
    throw std::runtime_error(
        std::string(what) + " failed: setting receive timeout failed: " +
        socketErrorText(WSAGetLastError()));
  if (::setsockopt(handle(fd_), SOL_SOCKET, SO_SNDTIMEO,
                   reinterpret_cast<const char *>(&tv), sizeof(tv)) != 0)
    throw std::runtime_error(
        std::string(what) + " failed: setting send timeout failed: " +
        socketErrorText(WSAGetLastError()));
}

void TcpSocket::setNonBlockingBestEffort(bool enabled) noexcept {
  if (fd_ < 0)
    return;
  u_long mode = enabled ? 1 : 0;
  ::ioctlsocket(handle(fd_), FIONBIO, &mode);
}

TcpSocket TcpSocket::connect(const std::string &host, const std::string &port,
                             const Deadline &deadline) {
  if (host.empty() || port.empty())
    throw std::runtime_error(
        "Connection failed: host and port must not be empty");
  ensureWinsock();

  const std::string node = stripIpv6Brackets(host);
  addrinfo hints{};
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  hints.ai_protocol = IPPROTO_TCP;
  addrinfo *rawResults = nullptr;
  const int gai = ::getaddrinfo(node.c_str(), port.c_str(), &hints, &rawResults);
  if (gai != 0)
    throw std::runtime_error(std::string("Connection failed: ") +
                             gai_strerrorA(gai));
  std::unique_ptr<addrinfo, decltype(&::freeaddrinfo)> results(
      rawResults, &::freeaddrinfo);

  int lastError = 0;
  for (addrinfo *ai = rawResults; ai != nullptr; ai = ai->ai_next) {
    deadline.remaining("Connection");
    const SOCKET s = ::socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
    if (s == INVALID_SOCKET) {
      lastError = lastSocketError();
      continue;
    }
    const int fd = static_cast<int>(s);
    u_long nonBlocking = 1;
    if (::ioctlsocket(s, FIONBIO, &nonBlocking) != 0) {
      lastError = lastSocketError();
      ::closesocket(s);
      continue;
    }

    const int connectResult = ::connect(s, ai->ai_addr,
                                        static_cast<int>(ai->ai_addrlen));
    if (connectResult != 0) {
      const int connectError = lastSocketError();
      if (connectError != WSAEWOULDBLOCK &&
          connectError != WSAEINPROGRESS) {
        lastError = connectError;
        ::closesocket(s);
        continue;
      }
      fd_set writeSet;
      fd_set exceptSet;
      FD_ZERO(&writeSet);
      FD_ZERO(&exceptSet);
      FD_SET(s, &writeSet);
      FD_SET(s, &exceptSet);
      const auto remaining = deadline.remaining("Connection");
      timeval tv{};
      tv.tv_sec = static_cast<long>(remaining.count() / 1000);
      tv.tv_usec = static_cast<long>((remaining.count() % 1000) * 1000);
      const int selected = ::select(0, nullptr, &writeSet, &exceptSet, &tv);
      if (selected <= 0) {
        lastError = selected == 0 ? WSAETIMEDOUT : lastSocketError();
        ::closesocket(s);
        if (selected == 0)
          deadline.remaining("Connection");
        continue;
      }
      int soError = 0;
      int soErrorLen = sizeof(soError);
      if (::getsockopt(s, SOL_SOCKET, SO_ERROR,
                       reinterpret_cast<char *>(&soError), &soErrorLen) != 0)
        soError = lastSocketError();
      if (soError != 0) {
        lastError = soError;
        ::closesocket(s);
        continue;
      }
    }

    try {
      restoreBlocking(fd);
    } catch (...) {
      ::closesocket(s);
      throw;
    }
    return TcpSocket(fd);
  }

  if (lastError == 0)
    throw std::runtime_error("Connection failed: no usable address");
  throw std::runtime_error("Connection failed: " +
                           socketErrorText(lastError));
}

} // namespace detail
} // namespace transport
} // namespace artools
