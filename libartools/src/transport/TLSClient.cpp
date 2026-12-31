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

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <limits>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509_vfy.h>

// Socket-level timeouts (SO_RCVTIMEO/SO_SNDTIMEO) are POSIX; on Windows the
// equivalent is WSA's SO_RCVTIMEO with DWORD milliseconds, which is handled
// via the _WIN32 branch below.
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
using SocketTimeout_t = DWORD;
#else
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
using SocketTimeout_t = struct timeval;
#endif

#include "transport/TLSClient.h"

namespace artools {
namespace transport {

using TLSContext_t = std::shared_ptr<SSL_CTX>;
using TLSConnection_t = std::shared_ptr<SSL>;

struct TLSClient::Impl {
  TLSContext_t ctx;
  TLSConnection_t ssl;
  std::string hostname;
  int fd = -1;
  std::chrono::steady_clock::time_point deadline;
};

using Clock = std::chrono::steady_clock;
using TimePoint = Clock::time_point;

namespace {

constexpr char kHeaderSep[] = "\r\n\r\n";
constexpr char kCrlf[] = "\r\n";
constexpr std::size_t kHeaderSepLen = 4;
constexpr std::size_t kCrlfLen = 2;
constexpr std::size_t kMaxHeaderBytes = 64u * 1024u;
constexpr std::size_t kErrorBodyLimit = 512;
constexpr auto kIdleTimeout = std::chrono::seconds(30);

enum class Framing { CloseDelimited, ContentLength, Chunked };

struct ResponseHead {
  std::size_t bodyStart = 0;
  Framing framing = Framing::CloseDelimited;
  std::size_t contentLength = 0;
  int status = 0;
  std::vector<TLSClient::HttpHeader> headers;
};

std::string trimOws(std::string_view value) {
  std::size_t first = 0;
  while (first < value.size() &&
         (value[first] == ' ' || value[first] == '\t'))
    ++first;
  std::size_t last = value.size();
  while (last > first &&
         (value[last - 1] == ' ' || value[last - 1] == '\t'))
    --last;
  return std::string(value.substr(first, last - first));
}

std::string toLowerAscii(std::string value) {
  for (char &c : value)
    c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  return value;
}

std::string osErrorText(int error) {
#ifdef _WIN32
  return "Winsock error " + std::to_string(error);
#else
  return error != 0 ? std::string(std::strerror(error))
                    : std::string("no OS error");
#endif
}

int lastSocketError() {
#ifdef _WIN32
  return WSAGetLastError();
#else
  return errno;
#endif
}

std::string lastSocketErrorText() { return osErrorText(lastSocketError()); }

std::string openSslErrorText() {
  const unsigned long first = ERR_get_error();
  while (ERR_get_error() != 0) {
  }
  if (first == 0)
    return {};
  char buf[256];
  ERR_error_string_n(first, buf, sizeof(buf));
  return std::string(buf);
}

std::string formatSslError(int sslError, int savedErrno, const char *what) {
  std::string msg = std::string(what) + " failed: ";
  const std::string opensslErr = openSslErrorText();
  if (!opensslErr.empty())
    return msg + opensslErr;

  switch (sslError) {
  case SSL_ERROR_ZERO_RETURN:
    return msg + "connection closed by peer";
  case SSL_ERROR_SYSCALL:
#ifdef _WIN32
    if (savedErrno == WSAETIMEDOUT || savedErrno == WSAEWOULDBLOCK)
#else
    if (savedErrno == EAGAIN || savedErrno == EWOULDBLOCK)
#endif
      return msg + "timeout";
    if (savedErrno != 0)
      return msg + "socket-level I/O error (" + osErrorText(savedErrno) +
             ", errno " + std::to_string(savedErrno) + ")";
    return msg + "unexpected EOF or connection closed without close_notify";
  case SSL_ERROR_WANT_READ:
    return msg + "operation did not complete (WANT_READ; timeout?)";
  case SSL_ERROR_WANT_WRITE:
    return msg + "operation did not complete (WANT_WRITE; timeout?)";
  default:
    return msg + "SSL error " + std::to_string(sslError);
  }
}

std::string sslError(SSL *ssl, int ret, const char *what) {
  const int savedErrno = errno;
  const int sslErr = SSL_get_error(ssl, ret);
  return formatSslError(sslErr, savedErrno, what);
}

std::size_t parseDecimalSize(std::string_view value) {
  if (value.empty())
    throw std::runtime_error("invalid Content-Length header");
  std::size_t result = 0;
  for (char c : value) {
    if (!std::isdigit(static_cast<unsigned char>(c)))
      throw std::runtime_error("invalid Content-Length header");
    const std::size_t digit = static_cast<std::size_t>(c - '0');
    if (result > (std::numeric_limits<std::size_t>::max() - digit) / 10)
      throw std::runtime_error("Content-Length header overflows");
    result = result * 10 + digit;
  }
  return result;
}

std::size_t parseChunkSizeLine(std::string_view line) {
  const std::size_t ext = line.find(';');
  const std::string_view sizeText =
      ext == std::string_view::npos ? line : line.substr(0, ext);
  if (sizeText.empty())
    throw std::runtime_error("invalid chunk size in HTTP response");

  std::size_t result = 0;
  for (char c : sizeText) {
    int digit = -1;
    if (c >= '0' && c <= '9')
      digit = c - '0';
    else if (c >= 'a' && c <= 'f')
      digit = c - 'a' + 10;
    else if (c >= 'A' && c <= 'F')
      digit = c - 'A' + 10;
    if (digit < 0)
      throw std::runtime_error("invalid chunk size in HTTP response");
    const std::size_t d = static_cast<std::size_t>(digit);
    if (result > (std::numeric_limits<std::size_t>::max() - d) / 16)
      throw std::runtime_error("chunk size overflows");
    result = result * 16 + d;
  }
  return result;
}

std::string stripIpv6Brackets(const std::string &host) {
  if (host.size() >= 2 && host.front() == '[' && host.back() == ']')
    return host.substr(1, host.size() - 2);
  return host;
}

ResponseHead parseResponseHead(const TLSClient::BinaryContainer_t &response,
                               std::size_t sepPos) {
  if (response.size() < sepPos + kHeaderSepLen)
    throw std::runtime_error("invalid HTTP response: incomplete headers");

  auto findCrlf = [&](std::size_t from, std::size_t limit) -> std::size_t {
    if (from >= limit)
      return std::string::npos;
    auto begin = response.begin() + static_cast<std::ptrdiff_t>(from);
    auto end = response.begin() + static_cast<std::ptrdiff_t>(limit);
    auto it = std::search(begin, end, std::begin(kCrlf), std::end(kCrlf) - 1);
    if (it == end)
      return std::string::npos;
    return static_cast<std::size_t>(it - response.begin());
  };

  std::size_t statusEnd = findCrlf(0, sepPos);
  if (statusEnd == std::string::npos)
    statusEnd = sepPos;

  const std::string_view statusLine(
      reinterpret_cast<const char *>(response.data()), statusEnd);
  if (statusLine.size() < 12 || statusLine.substr(0, 5) != "HTTP/")
    throw std::runtime_error("invalid HTTP response: malformed status line");
  const std::size_t sp = statusLine.find(' ');
  if (sp == std::string_view::npos || sp + 4 > statusLine.size())
    throw std::runtime_error("invalid HTTP response: malformed status line");
  for (std::size_t i = 1; i <= 3; ++i) {
    if (!std::isdigit(
            static_cast<unsigned char>(statusLine[sp + i])))
      throw std::runtime_error(
          "invalid HTTP response: malformed status line");
  }
  if (sp + 4 < statusLine.size() && statusLine[sp + 4] != ' ')
    throw std::runtime_error("invalid HTTP response: malformed status line");
  const int status = (statusLine[sp + 1] - '0') * 100 +
                     (statusLine[sp + 2] - '0') * 10 +
                     (statusLine[sp + 3] - '0');
  if (status < 100 || status > 599)
    throw std::runtime_error("invalid HTTP response: invalid status code");

  ResponseHead head;
  head.bodyStart = sepPos + kHeaderSepLen;
  head.status = status;
  bool hasContentLength = false;
  bool hasTransferEncoding = false;
  bool chunked = false;
  std::vector<std::string> transferTokens;

  std::size_t pos = statusEnd == sepPos ? sepPos : statusEnd + kCrlfLen;
  while (pos < sepPos) {
    std::size_t lineEnd = findCrlf(pos, sepPos);
    const bool lastLine = lineEnd == std::string::npos;
    if (lastLine)
      lineEnd = sepPos;
    if (lineEnd == pos)
      throw std::runtime_error("invalid HTTP response: malformed header");

    const std::string_view line(
        reinterpret_cast<const char *>(response.data() + pos),
        lineEnd - pos);
    if (line.front() == ' ' || line.front() == '\t')
      throw std::runtime_error(
          "invalid HTTP response: folded header not supported");

    const std::size_t colon = line.find(':');
    if (colon == std::string_view::npos || colon == 0)
      throw std::runtime_error("invalid HTTP response: malformed header");
    const std::string name = toLowerAscii(std::string(line.substr(0, colon)));
    if (name.find(' ') != std::string::npos ||
        name.find('\t') != std::string::npos)
      throw std::runtime_error("invalid HTTP response: malformed header");
    const std::string value = trimOws(line.substr(colon + 1));
    head.headers.push_back({name, value});

    if (name == "content-length") {
      const std::size_t length = parseDecimalSize(value);
      if (hasContentLength && head.contentLength != length)
        throw std::runtime_error(
            "invalid HTTP response: conflicting Content-Length headers");
      hasContentLength = true;
      head.contentLength = length;
    } else if (name == "transfer-encoding") {
      hasTransferEncoding = true;
      std::size_t start = 0;
      for (;;) {
        const std::size_t comma = value.find(',', start);
        const std::string token = toLowerAscii(trimOws(
            std::string_view(value).substr(
                start, comma == std::string::npos ? std::string::npos
                                                  : comma - start)));
        if (token.empty())
          throw std::runtime_error(
              "invalid HTTP response: malformed Transfer-Encoding");
        transferTokens.push_back(token);
        if (comma == std::string::npos)
          break;
        start = comma + 1;
      }
    }
    pos = lastLine ? sepPos : lineEnd + kCrlfLen;
  }
  if (pos != sepPos)
    throw std::runtime_error("invalid HTTP response: malformed header block");

  if (hasTransferEncoding) {
    for (std::size_t i = 0; i < transferTokens.size(); ++i) {
      const std::string &token = transferTokens[i];
      if (token == "chunked") {
        if (chunked || i + 1 != transferTokens.size())
          throw std::runtime_error(
              "invalid HTTP response: malformed Transfer-Encoding");
        chunked = true;
      } else if (token != "identity") {
        throw std::runtime_error(
            "unsupported Transfer-Encoding in HTTP response: " + token);
      }
    }
    if (!chunked)
      throw std::runtime_error(
          "unsupported Transfer-Encoding in HTTP response");
  }
  if (hasContentLength && hasTransferEncoding)
    throw std::runtime_error(
        "invalid HTTP response: both Content-Length and Transfer-Encoding");

  if (chunked) {
    head.framing = Framing::Chunked;
  } else if (hasContentLength) {
    head.framing = Framing::ContentLength;
  } else {
    head.framing = Framing::CloseDelimited;
  }
  return head;
}

std::string decodeChunkedBody(const TLSClient::BinaryContainer_t &response,
                              std::size_t bodyStart) {
  std::string out;
  std::size_t pos = bodyStart;
  for (;;) {
    if (pos >= response.size())
      throw std::runtime_error("truncated chunked HTTP response");
    auto lineBegin = response.begin() + static_cast<std::ptrdiff_t>(pos);
    auto lineEndIt = std::search(lineBegin, response.end(), std::begin(kCrlf),
                                 std::end(kCrlf) - 1);
    if (lineEndIt == response.end())
      throw std::runtime_error("truncated chunked HTTP response");
    const std::size_t lineEnd =
        static_cast<std::size_t>(lineEndIt - response.begin());
    const std::size_t chunkSize = parseChunkSizeLine(std::string_view(
        reinterpret_cast<const char *>(response.data() + pos),
        lineEnd - pos));
    pos = lineEnd + kCrlfLen;
    if (chunkSize == 0) {
      for (;;) {
        if (pos >= response.size())
          throw std::runtime_error("truncated chunked HTTP response");
        auto trailerBegin =
            response.begin() + static_cast<std::ptrdiff_t>(pos);
        auto trailerEndIt = std::search(
            trailerBegin, response.end(), std::begin(kCrlf),
            std::end(kCrlf) - 1);
        if (trailerEndIt == response.end())
          throw std::runtime_error("truncated chunked HTTP response");
        const std::size_t trailerEnd =
            static_cast<std::size_t>(trailerEndIt - response.begin());
        if (trailerEnd == pos)
          return out;
        const std::string_view trailer(
            reinterpret_cast<const char *>(response.data() + pos),
            trailerEnd - pos);
        if (trailer.front() == ' ' || trailer.front() == '\t' ||
            trailer.find(':') == std::string_view::npos)
          throw std::runtime_error(
              "invalid trailer in chunked HTTP response");
        pos = trailerEnd + kCrlfLen;
      }
    }
    if (chunkSize > response.size() - pos)
      throw std::runtime_error("truncated chunked HTTP response");
    out.append(reinterpret_cast<const char *>(response.data() + pos),
               chunkSize);
    pos += chunkSize;
    if (response.size() - pos < kCrlfLen || response[pos] != '\r' ||
        response[pos + 1] != '\n')
      throw std::runtime_error(
          "invalid chunk delimiter in chunked HTTP response");
    pos += kCrlfLen;
  }
}

std::chrono::milliseconds remainingTime(TimePoint deadline, const char *what) {
  const auto now = Clock::now();
  if (now >= deadline)
    throw std::runtime_error(std::string(what) + " failed: timeout expired");
  const auto remainingUs =
      std::chrono::duration_cast<std::chrono::microseconds>(deadline - now);
  const auto remainingMs = (remainingUs.count() + 999) / 1000;
  if (remainingMs <= 0)
    throw std::runtime_error(std::string(what) + " failed: timeout expired");
  if (remainingMs > std::numeric_limits<int>::max())
    return std::chrono::milliseconds(std::numeric_limits<int>::max());
  return std::chrono::milliseconds(remainingMs);
}

void setSocketTimeout(int fd, std::chrono::milliseconds timeout,
                      const char *what) {
#ifdef _WIN32
  const auto clamped = std::min<std::int64_t>(
      timeout.count(), std::numeric_limits<DWORD>::max() / 1000);
  SocketTimeout_t tv = static_cast<DWORD>(clamped) * 1000;
#else
  SocketTimeout_t tv{};
  tv.tv_sec = static_cast<time_t>(timeout.count() / 1000);
  tv.tv_usec = static_cast<suseconds_t>((timeout.count() % 1000) * 1000);
#endif
  if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO,
                 reinterpret_cast<const char *>(&tv), sizeof(tv)) != 0)
    throw std::runtime_error(
        std::string(what) + " failed: setting receive timeout failed: " +
        lastSocketErrorText());
  if (setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO,
                 reinterpret_cast<const char *>(&tv), sizeof(tv)) != 0)
    throw std::runtime_error(
        std::string(what) + " failed: setting send timeout failed: " +
        lastSocketErrorText());
}

void prepareSocketIo(int fd, TimePoint deadline, const char *what) {
  if (fd < 0)
    throw std::runtime_error(std::string(what) +
                             " failed: invalid socket descriptor");
  auto timeout = remainingTime(deadline, what);
  if (timeout > kIdleTimeout)
    timeout = std::chrono::duration_cast<std::chrono::milliseconds>(
        kIdleTimeout);
  setSocketTimeout(fd, timeout, what);
}

#ifdef _WIN32
void closeSocketFd(int fd) { ::closesocket(static_cast<SOCKET>(fd)); }
#else
void closeSocketFd(int fd) { ::close(fd); }
#endif

int connectTcp(const std::string &address, const std::string &port,
               TimePoint deadline) {
  if (address.empty() || port.empty())
    throw std::runtime_error(
        "Connection failed: host and port must not be empty");

  const std::string host = stripIpv6Brackets(address);
  addrinfo hints{};
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  hints.ai_protocol = IPPROTO_TCP;
  addrinfo *rawResults = nullptr;
  const int gai = ::getaddrinfo(host.c_str(), port.c_str(), &hints, &rawResults);
  if (gai != 0)
    throw std::runtime_error(std::string("Connection failed: ") +
                             gai_strerror(gai));
  std::unique_ptr<addrinfo, decltype(&::freeaddrinfo)> results(
      rawResults, &::freeaddrinfo);

  int lastError = 0;
  for (addrinfo *ai = rawResults; ai != nullptr; ai = ai->ai_next) {
    remainingTime(deadline, "Connection");
    const int fd = ::socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
    if (fd < 0) {
      lastError = lastSocketError();
      continue;
    }

#ifdef _WIN32
    u_long nonBlocking = 1;
    if (::ioctlsocket(static_cast<SOCKET>(fd), FIONBIO, &nonBlocking) != 0) {
      lastError = lastSocketError();
      closeSocketFd(fd);
      continue;
    }
#else
    const int originalFlags = fcntl(fd, F_GETFL, 0);
    if (originalFlags < 0 ||
        fcntl(fd, F_SETFL, originalFlags | O_NONBLOCK) < 0) {
      lastError = errno;
      closeSocketFd(fd);
      continue;
    }
#endif

    const int connectResult = ::connect(fd, ai->ai_addr, ai->ai_addrlen);
    if (connectResult != 0) {
      const int connectError = lastSocketError();
#ifdef _WIN32
      if (connectError != WSAEWOULDBLOCK && connectError != WSAEINPROGRESS) {
        lastError = connectError;
        closeSocketFd(fd);
        continue;
      }
      fd_set writeSet;
      fd_set exceptSet;
      FD_ZERO(&writeSet);
      FD_ZERO(&exceptSet);
      FD_SET(static_cast<SOCKET>(fd), &writeSet);
      FD_SET(static_cast<SOCKET>(fd), &exceptSet);
      const auto remaining = remainingTime(deadline, "Connection");
      timeval tv{};
      tv.tv_sec = static_cast<long>(remaining.count() / 1000);
      tv.tv_usec = static_cast<long>((remaining.count() % 1000) * 1000);
      const int selected = ::select(0, nullptr, &writeSet, &exceptSet, &tv);
      if (selected <= 0) {
        lastError = selected == 0 ? static_cast<int>(WSAETIMEDOUT)
                                  : lastSocketError();
        closeSocketFd(fd);
        if (selected == 0) remainingTime(deadline, "Connection");
        continue;
      }
      int soError = 0;
      int soErrorLen = sizeof(soError);
      if (::getsockopt(static_cast<SOCKET>(fd), SOL_SOCKET, SO_ERROR,
                       reinterpret_cast<char *>(&soError), &soErrorLen) != 0)
        soError = lastSocketError();
      if (soError != 0) {
        lastError = soError;
        closeSocketFd(fd);
        continue;
      }
#else
      if (connectError != EINPROGRESS) {
        lastError = connectError;
        closeSocketFd(fd);
        continue;
      }
      pollfd pfd{};
      pfd.fd = fd;
      pfd.events = POLLOUT;
      int pollResult = 0;
      for (;;) {
        const auto remaining = remainingTime(deadline, "Connection");
        pollResult = ::poll(&pfd, 1, static_cast<int>(remaining.count()));
        if (pollResult < 0 && errno == EINTR)
          continue;
        break;
      }
      if (pollResult < 0) {
        lastError = errno;
        closeSocketFd(fd);
        continue;
      }
      if (pollResult == 0) {
        closeSocketFd(fd);
        remainingTime(deadline, "Connection");
        continue;
      }
      int soError = 0;
      socklen_t soErrorLen = sizeof(soError);
      if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &soError, &soErrorLen) != 0)
        soError = errno;
      if (soError != 0) {
        lastError = soError;
        closeSocketFd(fd);
        continue;
      }
#endif
    }

#ifdef _WIN32
    nonBlocking = 0;
    if (::ioctlsocket(static_cast<SOCKET>(fd), FIONBIO, &nonBlocking) != 0) {
      lastError = lastSocketError();
      closeSocketFd(fd);
      continue;
    }
#else
    if (fcntl(fd, F_SETFL, originalFlags) < 0) {
      lastError = errno;
      closeSocketFd(fd);
      continue;
    }
#endif
    return fd;
  }

  if (lastError == 0)
    throw std::runtime_error("Connection failed: no usable address");
  throw std::runtime_error("Connection failed: " + osErrorText(lastError));
}

BIO *createSocket(const std::string &address, const std::string &port,
                  TimePoint deadline) {
  const int fd = connectTcp(address, port, deadline);
  ERR_clear_error();
  BIO *bio = BIO_new_socket(fd, BIO_CLOSE);
  if (bio == nullptr) {
    closeSocketFd(fd);
    throw std::runtime_error("Creating socket BIO failed: " +
                             openSslErrorText());
  }
  return bio;
}

void shutdownBestEffort(SSL *ssl) {
  if (ssl == nullptr)
    return;
  BIO *bio = SSL_get_rbio(ssl);
  int fd = -1;
  if (bio != nullptr && BIO_get_fd(bio, &fd) >= 0 && fd >= 0) {
#ifdef _WIN32
    u_long mode = 1;
    ioctlsocket(static_cast<SOCKET>(fd), FIONBIO, &mode);
#else
    const int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) fcntl(fd, F_SETFL, flags | O_NONBLOCK);
#endif
  }
  ERR_clear_error();
  SSL_shutdown(ssl);
  ERR_clear_error();
}

} // namespace

TLSClient::TLSClient(const std::string address, const std::string port,
                     std::chrono::milliseconds totalTimeout)
    : _impl(std::make_unique<Impl>()) {
  if (totalTimeout.count() <= 0)
    throw std::runtime_error("Invalid TLS timeout: must be positive");
  _impl->hostname = address;
  _impl->deadline = Clock::now() + totalTimeout;
  BIO *conn = createSocket(address, port, _impl->deadline);
  if (BIO_get_fd(conn, &_impl->fd) < 0 || _impl->fd < 0) {
    BIO_free_all(conn);
    throw std::runtime_error("TLS setup failed: cannot get socket descriptor");
  }

  ERR_clear_error();
  _impl->ctx = TLSContext_t(SSL_CTX_new(TLS_client_method()), SSL_CTX_free);
  if (_impl->ctx == nullptr) {
    BIO_free_all(conn);
    throw std::runtime_error(std::string("Creating TLS context failed: ") +
                             openSslErrorText());
  }

  if (SSL_CTX_set_min_proto_version(_impl->ctx.get(), TLS1_2_VERSION) != 1) {
    BIO_free_all(conn);
    throw std::runtime_error(std::string("Setting TLS minimum version failed: ") +
                             openSslErrorText());
  }
  if (SSL_CTX_set_default_verify_paths(_impl->ctx.get()) != 1) {
    BIO_free_all(conn);
    throw std::runtime_error(
        std::string("Loading default CA trust store failed: ") +
        openSslErrorText());
  }
  SSL_CTX_set_verify(_impl->ctx.get(), SSL_VERIFY_PEER, nullptr);

  _impl->ssl = TLSConnection_t(SSL_new(_impl->ctx.get()), SSL_free);
  if (_impl->ssl == nullptr) {
    BIO_free_all(conn);
    throw std::runtime_error(std::string("Creating SSL object failed: ") +
                             openSslErrorText());
  }

  const std::string verifyHost = stripIpv6Brackets(_impl->hostname);
  X509_VERIFY_PARAM *verifyParam = SSL_get0_param(_impl->ssl.get());
  const bool isIpLiteral =
      verifyParam != nullptr &&
      X509_VERIFY_PARAM_set1_ip_asc(verifyParam, verifyHost.c_str()) == 1;
  if (!isIpLiteral) {
    if (SSL_set1_host(_impl->ssl.get(), verifyHost.c_str()) != 1) {
      BIO_free_all(conn);
      throw std::runtime_error(
          std::string("Setting hostname verification failed: ") +
          openSslErrorText());
    }
    if (SSL_set_tlsext_host_name(_impl->ssl.get(), verifyHost.c_str()) != 1) {
      BIO_free_all(conn);
      throw std::runtime_error(std::string("Setting SNI failed: ") +
                               openSslErrorText());
    }
  }

  try {
    prepareSocketIo(_impl->fd, _impl->deadline, "TLS handshake");
  } catch (...) {
    BIO_free_all(conn);
    throw;
  }

  SSL_set_connect_state(_impl->ssl.get());
  SSL_set_bio(_impl->ssl.get(), conn, conn);

  errno = 0;
  const int ret = SSL_connect(_impl->ssl.get());
  if (ret != 1)
    throw std::runtime_error(sslError(_impl->ssl.get(), ret, "TLS handshake"));
}

TLSClient::~TLSClient() { shutdownBestEffort(_impl->ssl.get()); }

std::size_t TLSClient::write(const BinaryContainer_t &data) {
  std::size_t total = 0;
  while (total < data.size()) {
    const std::size_t remaining = data.size() - total;
    const int chunk = static_cast<int>(std::min(
        remaining, static_cast<std::size_t>(std::numeric_limits<int>::max())));
    prepareSocketIo(_impl->fd, _impl->deadline, "TLS write");
    errno = 0;
    const int ret = SSL_write(_impl->ssl.get(), data.data() + total, chunk);
    if (ret <= 0)
      throw std::runtime_error(sslError(_impl->ssl.get(), ret, "TLS write"));
    total += static_cast<std::size_t>(ret);
  }
  return total;
}

std::size_t TLSClient::read(BinaryContainer_t &data, std::size_t maxBytes) {
  if (maxBytes == 0)
    throw std::runtime_error("TLS read failed: maximum response size is zero");

  data.clear();
  uint8_t buf[SSL_RECORD_SIZE];
  bool headersParsed = false;
  ResponseHead head;
  std::size_t headerSearchFrom = 0;

  enum class ChunkPhase { SizeLine, Data, Trailer };
  ChunkPhase chunkPhase = ChunkPhase::SizeLine;
  std::size_t parsePos = 0;
  std::size_t chunkRemaining = 0;
  bool complete = false;

  while (!complete) {
    prepareSocketIo(_impl->fd, _impl->deadline, "TLS read");
    errno = 0;
    const int size = SSL_read(_impl->ssl.get(), buf, sizeof(buf));
    if (size > 0) {
      const std::size_t received = static_cast<std::size_t>(size);
      if (received > maxBytes - data.size())
        throw std::runtime_error("TLS read failed: HTTP response exceeds limit of " +
                                 std::to_string(maxBytes) + " bytes");
      data.insert(data.end(), buf, buf + size);

      if (!headersParsed) {
        auto hdrStart =
            data.begin() + static_cast<std::ptrdiff_t>(headerSearchFrom);
        auto sep = std::search(hdrStart, data.end(), std::begin(kHeaderSep),
                               std::end(kHeaderSep) - 1);
        if (sep == data.end()) {
          if (data.size() > kMaxHeaderBytes)
            throw std::runtime_error(
                "TLS read failed: HTTP response headers exceed limit");
          headerSearchFrom = data.size() >= kHeaderSepLen - 1
                                 ? data.size() - (kHeaderSepLen - 1)
                                 : 0;
          continue;
        }
        const std::size_t sepPos =
            static_cast<std::size_t>(sep - data.begin());
        head = parseResponseHead(data, sepPos);
        headersParsed = true;
        parsePos = head.bodyStart;
        if (head.framing == Framing::ContentLength) {
          if (head.contentLength > maxBytes - head.bodyStart)
            throw std::runtime_error(
                "TLS read failed: HTTP response exceeds limit of " +
                std::to_string(maxBytes) + " bytes");
          data.reserve(head.bodyStart + head.contentLength);
        }
      }

      if (head.framing == Framing::ContentLength) {
        const std::size_t expected = head.bodyStart + head.contentLength;
        if (data.size() >= expected) {
          if (data.size() > expected) data.resize(expected);
          complete = true;
        }
      } else if (head.framing == Framing::Chunked) {
        for (;;) {
          if (chunkPhase == ChunkPhase::SizeLine) {
            auto lineBegin =
                data.begin() + static_cast<std::ptrdiff_t>(parsePos);
            auto lineEndIt =
                std::search(lineBegin, data.end(), std::begin(kCrlf),
                            std::end(kCrlf) - 1);
            if (lineEndIt == data.end())
              break;
            const std::size_t lineEnd =
                static_cast<std::size_t>(lineEndIt - data.begin());
            chunkRemaining = parseChunkSizeLine(std::string_view(
                reinterpret_cast<const char *>(data.data() + parsePos),
                lineEnd - parsePos));
            parsePos = lineEnd + kCrlfLen;
            const std::size_t budget = maxBytes - data.size();
            if (chunkRemaining > budget ||
                (budget >= chunkRemaining && budget - chunkRemaining < kCrlfLen))
              throw std::runtime_error(
                  "TLS read failed: HTTP response exceeds limit of " +
                  std::to_string(maxBytes) + " bytes");
            chunkPhase = chunkRemaining == 0 ? ChunkPhase::Trailer
                                             : ChunkPhase::Data;
          } else if (chunkPhase == ChunkPhase::Data) {
            if (data.size() - parsePos < chunkRemaining + kCrlfLen)
              break;
            if (data[parsePos + chunkRemaining] != '\r' ||
                data[parsePos + chunkRemaining + 1] != '\n')
              throw std::runtime_error(
                  "TLS read failed: invalid chunk delimiter in HTTP response");
            parsePos += chunkRemaining + kCrlfLen;
            chunkPhase = ChunkPhase::SizeLine;
          } else {
            auto lineBegin =
                data.begin() + static_cast<std::ptrdiff_t>(parsePos);
            auto lineEndIt =
                std::search(lineBegin, data.end(), std::begin(kCrlf),
                            std::end(kCrlf) - 1);
            if (lineEndIt == data.end())
              break;
            const std::size_t lineEnd =
                static_cast<std::size_t>(lineEndIt - data.begin());
            if (lineEnd == parsePos) {
              parsePos = lineEnd + kCrlfLen;
              complete = true;
              break;
            }
            const std::string_view trailer(
                reinterpret_cast<const char *>(data.data() + parsePos),
                lineEnd - parsePos);
            if (trailer.front() == ' ' || trailer.front() == '\t' ||
                trailer.find(':') == std::string_view::npos)
              throw std::runtime_error(
                  "TLS read failed: invalid trailer in chunked HTTP response");
            parsePos = lineEnd + kCrlfLen;
          }
        }
        if (complete && data.size() > parsePos)
          data.resize(parsePos);
      }
    } else {
      const int savedErrno = errno;
      const int sslErr = SSL_get_error(_impl->ssl.get(), size);
      if (sslErr == SSL_ERROR_ZERO_RETURN) {
        if (headersParsed && head.framing == Framing::CloseDelimited) {
          complete = true;
          break;
        }
        throw std::runtime_error(
            "TLS read failed: connection closed before complete HTTP response");
      }
      throw std::runtime_error(
          formatSslError(sslErr, savedErrno, "TLS read"));
    }
  }
  return data.size();
}

std::string TLSClient::HttpResponse::header(const std::string &name) const {
  const std::string key = toLowerAscii(name);
  for (const auto &h : headers) {
    if (h.name == key)
      return h.value;
  }
  return {};
}

TLSClient::BinaryContainer_t TLSClient::buildHttpRequest(
    const HttpRequest &request) {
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

TLSClient::HttpStreamResult
TLSClient::stream(const HttpRequest &request, const BodySink &sink,
                  std::size_t maxBytes) {
  if (!sink)
    throw std::runtime_error("TLS stream failed: body sink is required");
  if (maxBytes == 0)
    throw std::runtime_error("TLS stream failed: maximum response size is zero");

  write(buildHttpRequest(request));

  uint8_t buf[SSL_RECORD_SIZE];
  BinaryContainer_t headerBuf;
  bool headersParsed = false;
  ResponseHead head;
  std::size_t headerSearchFrom = 0;

  enum class Phase {
    CloseDelimited,
    ContentLength,
    ChunkedSize,
    ChunkedData,
    ChunkedTrailer
  };
  Phase phase = Phase::CloseDelimited;
  std::size_t contentRemaining = 0;
  std::size_t chunkRemaining = 0;
  std::string pending;
  std::size_t bodyBytes = 0;
  bool complete = false;

  auto throwTooLarge = [&]() {
    throw std::runtime_error(
        "TLS stream failed: HTTP response exceeds limit of " +
        std::to_string(maxBytes) + " bytes");
  };
  auto emit = [&](const uint8_t *data, std::size_t size) {
    if (size == 0)
      return;
    if (size > maxBytes - bodyBytes)
      throwTooLarge();
    sink(data, size);
    bodyBytes += size;
  };
  auto consumeChunked = [&]() {
    for (;;) {
      if (phase == Phase::ChunkedSize) {
        const std::size_t pos = pending.find("\r\n");
        if (pos == std::string::npos)
          break;
        chunkRemaining =
            parseChunkSizeLine(std::string_view(pending.data(), pos));
        pending.erase(0, pos + kCrlfLen);
        if (chunkRemaining > maxBytes - bodyBytes)
          throwTooLarge();
        phase = chunkRemaining == 0 ? Phase::ChunkedTrailer
                                    : Phase::ChunkedData;
      } else if (phase == Phase::ChunkedData) {
        if (pending.empty())
          break;
        const std::size_t take = std::min(chunkRemaining, pending.size());
        emit(reinterpret_cast<const uint8_t *>(pending.data()), take);
        pending.erase(0, take);
        chunkRemaining -= take;
        if (chunkRemaining != 0)
          break;
        if (pending.size() < kCrlfLen)
          break;
        if (pending[0] != '\r' || pending[1] != '\n')
          throw std::runtime_error(
              "TLS stream failed: invalid chunk delimiter in HTTP response");
        pending.erase(0, kCrlfLen);
        phase = Phase::ChunkedSize;
      } else if (phase == Phase::ChunkedTrailer) {
        const std::size_t trailerPos = pending.find("\r\n");
        if (trailerPos == std::string::npos)
          break;
        if (trailerPos == 0) {
          pending.erase(0, kCrlfLen);
          complete = true;
          break;
        }
        const std::string_view trailer(pending.data(), trailerPos);
        if (trailer.front() == ' ' || trailer.front() == '\t' ||
            trailer.find(':') == std::string_view::npos)
          throw std::runtime_error(
              "TLS stream failed: invalid trailer in chunked HTTP response");
        pending.erase(0, trailerPos + kCrlfLen);
      } else {
        break;
      }
    }
  };

  while (!complete) {
    prepareSocketIo(_impl->fd, _impl->deadline, "TLS stream");
    errno = 0;
    const int size = SSL_read(_impl->ssl.get(), buf, sizeof(buf));
    if (size > 0) {
      const std::size_t received = static_cast<std::size_t>(size);
      if (!headersParsed) {
        headerBuf.insert(headerBuf.end(), buf, buf + size);
        auto hdrStart =
            headerBuf.begin() + static_cast<std::ptrdiff_t>(headerSearchFrom);
        auto sep = std::search(hdrStart, headerBuf.end(),
                               std::begin(kHeaderSep),
                               std::end(kHeaderSep) - 1);
        if (sep == headerBuf.end()) {
          if (headerBuf.size() > kMaxHeaderBytes)
            throw std::runtime_error(
                "TLS stream failed: HTTP response headers exceed limit");
          headerSearchFrom = headerBuf.size() >= kHeaderSepLen - 1
                                 ? headerBuf.size() - (kHeaderSepLen - 1)
                                 : 0;
          continue;
        }
        const std::size_t sepPos =
            static_cast<std::size_t>(sep - headerBuf.begin());
        head = parseResponseHead(headerBuf, sepPos);
        headersParsed = true;
        const auto bodyBegin = headerBuf.begin() +
                               static_cast<std::ptrdiff_t>(head.bodyStart);
        if (head.framing == Framing::ContentLength) {
          phase = Phase::ContentLength;
          contentRemaining = head.contentLength;
          if (contentRemaining > maxBytes)
            throwTooLarge();
          const std::size_t available =
              static_cast<std::size_t>(headerBuf.end() - bodyBegin);
          const std::size_t take = std::min(contentRemaining, available);
          if (take > 0)
            emit(headerBuf.data() + head.bodyStart, take);
          contentRemaining -= take;
          if (contentRemaining == 0) complete = true;
        } else if (head.framing == Framing::Chunked) {
          phase = Phase::ChunkedSize;
          pending.assign(
              reinterpret_cast<const char *>(headerBuf.data() + head.bodyStart),
              headerBuf.size() - head.bodyStart);
          consumeChunked();
        } else {
          phase = Phase::CloseDelimited;
          emit(headerBuf.data() + head.bodyStart,
               headerBuf.size() - head.bodyStart);
        }
        headerBuf.clear();
        continue;
      }

      if (phase == Phase::ContentLength) {
        const std::size_t take = std::min(contentRemaining, received);
        emit(buf, take);
        contentRemaining -= take;
        if (contentRemaining == 0) complete = true;
      } else if (phase == Phase::ChunkedSize ||
                 phase == Phase::ChunkedData ||
                 phase == Phase::ChunkedTrailer) {
        pending.append(reinterpret_cast<const char *>(buf), received);
        consumeChunked();
      } else {
        emit(buf, received);
      }
    } else {
      const int savedErrno = errno;
      const int sslErr = SSL_get_error(_impl->ssl.get(), size);
      if (sslErr == SSL_ERROR_ZERO_RETURN) {
        if (headersParsed && phase == Phase::CloseDelimited) {
          complete = true;
          break;
        }
        throw std::runtime_error(
            "TLS stream failed: connection closed before complete HTTP response");
      }
      throw std::runtime_error(
          formatSslError(sslErr, savedErrno, "TLS stream"));
    }
  }

  HttpStreamResult result;
  result.status = head.status;
  result.headers = head.headers;
  result.bodyBytes = bodyBytes;
  return result;
}

TLSClient::HttpResponse TLSClient::exchange(const HttpRequest &request,
                                            std::size_t maxBytes) {
  std::string body;
  const HttpStreamResult streamed = stream(
      request,
      [&body](const std::uint8_t *data, std::size_t size) {
        body.append(reinterpret_cast<const char *>(data), size);
      },
      maxBytes);
  HttpResponse response;
  response.status = streamed.status;
  response.headers = streamed.headers;
  response.body = std::move(body);
  return response;
}

int TLSClient::getHttpStatusCode(const BinaryContainer_t &response) {
  auto lineEndIt =
      std::search(response.begin(), response.end(), std::begin(kCrlf),
                  std::end(kCrlf) - 1);
  if (lineEndIt == response.end())
    return 0;
  const std::size_t lineEnd =
      static_cast<std::size_t>(lineEndIt - response.begin());
  const std::string_view statusLine(
      reinterpret_cast<const char *>(response.data()), lineEnd);
  if (statusLine.size() < 12 || statusLine.substr(0, 5) != "HTTP/")
    return 0;
  const std::size_t sp = statusLine.find(' ');
  if (sp == std::string_view::npos || sp + 4 > statusLine.size())
    return 0;
  for (std::size_t i = 1; i <= 3; ++i) {
    if (!std::isdigit(static_cast<unsigned char>(statusLine[sp + i])))
      return 0;
  }
  if (sp + 4 < statusLine.size() && statusLine[sp + 4] != ' ')
    return 0;
  const int status = (statusLine[sp + 1] - '0') * 100 +
                     (statusLine[sp + 2] - '0') * 10 +
                     (statusLine[sp + 3] - '0');
  if (status < 100 || status > 599)
    return 0;
  return status;
}

std::string TLSClient::extractPayload(const BinaryContainer_t &response) {
  auto sep = std::search(response.begin(), response.end(),
                         std::begin(kHeaderSep), std::end(kHeaderSep) - 1);
  if (sep == response.end())
    throw std::runtime_error(
        "invalid HTTP response: missing header separator");
  const std::size_t sepPos = static_cast<std::size_t>(sep - response.begin());
  const ResponseHead head = parseResponseHead(response, sepPos);

  if (head.framing == Framing::Chunked)
    return decodeChunkedBody(response, head.bodyStart);
  if (head.framing == Framing::ContentLength) {
    if (response.size() - head.bodyStart < head.contentLength)
      throw std::runtime_error("invalid HTTP response: truncated body");
    return std::string(
        reinterpret_cast<const char *>(response.data() + head.bodyStart),
        head.contentLength);
  }
  return std::string(
      reinterpret_cast<const char *>(response.data() + head.bodyStart),
      response.size() - head.bodyStart);
}

void TLSClient::ensureHttpSuccess(const BinaryContainer_t &response,
                                  const std::string &context) {
  const int status = getHttpStatusCode(response);
  if (status < 200 || status > 299) {
    std::string detail;
    try {
      detail = extractPayload(response);
    } catch (const std::exception &) {
    }
    if (detail.size() > kErrorBodyLimit) {
      detail.resize(kErrorBodyLimit);
      detail += "...";
    }
    std::string message =
        context + ": HTTP request failed (status " +
        (status == 0 ? std::string("unparseable") : std::to_string(status)) +
        ")";
    if (!detail.empty()) message += ": " + detail;
    throw std::runtime_error(message);
  }
}

void TLSClient::ensureHttpSuccess(const HttpResponse &response,
                                  const std::string &context) {
  if (response.ok())
    return;
  std::string detail = response.body;
  if (detail.size() > kErrorBodyLimit) {
    detail.resize(kErrorBodyLimit);
    detail += "...";
  }
  std::string message =
      context + ": HTTP request failed (status " +
      (response.status == 0 ? std::string("unparseable")
                            : std::to_string(response.status)) +
      ")";
  if (!detail.empty()) message += ": " + detail;
  throw std::runtime_error(message);
}

} // namespace transport
} // namespace artools
