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

#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <memory>
#include <netdb.h>
#include <poll.h>
#include <stdexcept>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

namespace artools {
namespace transport {
namespace detail {

namespace {

std::string stripIpv6Brackets(const std::string &host) {
  if (host.size() >= 2 && host.front() == '[' && host.back() == ']')
    return host.substr(1, host.size() - 2);
  return host;
}

void restoreBlocking(int fd, int flags) {
  if (fcntl(fd, F_SETFL, flags) < 0)
    throw std::runtime_error("Connection failed: restoring blocking mode failed: " +
                             socketErrorText(errno));
}

} // namespace

int lastSocketError() { return errno; }
void clearSocketError() { errno = 0; }
std::string socketErrorText(int error) {
  return error != 0 ? std::string(std::strerror(error))
                    : std::string("no OS error");
}
bool isTimeoutSocketError(int error) {
  return error == EAGAIN || error == EWOULDBLOCK;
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
    ::close(fd_);
    fd_ = -1;
  }
}

void TcpSocket::setTimeouts(std::chrono::milliseconds timeout,
                            const char *what) const {
  if (fd_ < 0)
    throw std::runtime_error(std::string(what) +
                             " failed: invalid socket descriptor");
  timeval tv{};
  tv.tv_sec = static_cast<time_t>(timeout.count() / 1000);
  tv.tv_usec = static_cast<suseconds_t>((timeout.count() % 1000) * 1000);
  if (::setsockopt(fd_, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) != 0)
    throw std::runtime_error(
        std::string(what) + " failed: setting receive timeout failed: " +
        socketErrorText(errno));
  if (::setsockopt(fd_, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)) != 0)
    throw std::runtime_error(
        std::string(what) + " failed: setting send timeout failed: " +
        socketErrorText(errno));
}

void TcpSocket::setNonBlockingBestEffort(bool enabled) noexcept {
  if (fd_ < 0)
    return;
  const int flags = fcntl(fd_, F_GETFL, 0);
  if (flags < 0)
    return;
  const int newFlags = enabled ? (flags | O_NONBLOCK) : (flags & ~O_NONBLOCK);
  fcntl(fd_, F_SETFL, newFlags);
}

TcpSocket TcpSocket::connect(const std::string &host, const std::string &port,
                             const Deadline &deadline) {
  if (host.empty() || port.empty())
    throw std::runtime_error(
        "Connection failed: host and port must not be empty");

  const std::string node = stripIpv6Brackets(host);
  addrinfo hints{};
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  hints.ai_protocol = IPPROTO_TCP;
  addrinfo *rawResults = nullptr;
  const int gai = ::getaddrinfo(node.c_str(), port.c_str(), &hints, &rawResults);
  if (gai != 0)
    throw std::runtime_error(std::string("Connection failed: ") +
                             gai_strerror(gai));
  std::unique_ptr<addrinfo, decltype(&::freeaddrinfo)> results(
      rawResults, &::freeaddrinfo);

  int lastError = 0;
  for (addrinfo *ai = rawResults; ai != nullptr; ai = ai->ai_next) {
    deadline.remaining("Connection");
    const int fd = ::socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
    if (fd < 0) {
      lastError = errno;
      continue;
    }
    const int originalFlags = fcntl(fd, F_GETFL, 0);
    if (originalFlags < 0 ||
        fcntl(fd, F_SETFL, originalFlags | O_NONBLOCK) < 0) {
      lastError = errno;
      ::close(fd);
      continue;
    }

    const int connectResult = ::connect(fd, ai->ai_addr, ai->ai_addrlen);
    if (connectResult != 0) {
      const int connectError = errno;
      if (connectError != EINPROGRESS) {
        lastError = connectError;
        ::close(fd);
        continue;
      }
      pollfd pfd{};
      pfd.fd = fd;
      pfd.events = POLLOUT;
      int pollResult = 0;
      for (;;) {
        const auto remaining = deadline.remaining("Connection");
        pollResult = ::poll(&pfd, 1, static_cast<int>(remaining.count()));
        if (pollResult < 0 && errno == EINTR)
          continue;
        break;
      }
      if (pollResult < 0) {
        lastError = errno;
        ::close(fd);
        continue;
      }
      if (pollResult == 0) {
        ::close(fd);
        deadline.remaining("Connection");
        lastError = ETIMEDOUT;
        continue;
      }
      int soError = 0;
      socklen_t soErrorLen = sizeof(soError);
      if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &soError, &soErrorLen) != 0)
        soError = errno;
      if (soError != 0) {
        lastError = soError;
        ::close(fd);
        continue;
      }
    }

    try {
      restoreBlocking(fd, originalFlags);
    } catch (...) {
      ::close(fd);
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
