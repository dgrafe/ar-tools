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

#include <gtest/gtest.h>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#endif

#include <openssl/err.h>
#include <openssl/ssl.h>

#include <algorithm>
#include <chrono>
#include <cctype>
#include <csignal>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "transport/TLSClient.h"

using artools::transport::TLSClient;
using Binary = TLSClient::BinaryContainer_t;

extern std::string g_testBinDir;

namespace {

Binary toBinary(const std::string &text) {
  return Binary(text.begin(), text.end());
}

std::string fixturePath(const char *name) {
  const std::filesystem::path binDir =
      std::filesystem::path(g_testBinDir).parent_path();
  return (binDir / "fixtures" / "tls" / name).string();
}

#ifdef _WIN32
using SocketHandle = SOCKET;
using SocketLength = int;
constexpr SocketHandle kInvalidSocket = INVALID_SOCKET;
#else
using SocketHandle = int;
using SocketLength = socklen_t;
constexpr SocketHandle kInvalidSocket = -1;
#endif

void ensureSocketRuntime() {
#ifdef _WIN32
  static const int result = [] {
    WSADATA data{};
    return ::WSAStartup(MAKEWORD(2, 2), &data);
  }();
  if (result != 0)
    throw std::runtime_error("server: WSAStartup failed");
#endif
}

void closeSocket(SocketHandle fd) {
#ifdef _WIN32
  ::closesocket(fd);
#else
  ::close(fd);
#endif
}

void setEnvVar(const char *name, const char *value) {
#ifdef _WIN32
  if (_putenv_s(name, value) != 0)
    throw std::runtime_error("failed to set environment variable");
#else
  if (::setenv(name, value, 1) != 0)
    throw std::runtime_error("failed to set environment variable");
#endif
}

void clearEnvVar(const char *name) {
#ifdef _WIN32
  _putenv_s(name, "");
#else
  ::unsetenv(name);
#endif
}

bool waitReadable(SocketHandle fd, std::chrono::seconds timeoutSeconds) {
  fd_set readfds;
  FD_ZERO(&readfds);
  FD_SET(fd, &readfds);
  timeval timeout{static_cast<decltype(timeout.tv_sec)>(timeoutSeconds.count()), 0};
#ifdef _WIN32
  return ::select(0, &readfds, nullptr, nullptr, &timeout) > 0;
#else
  return ::select(fd + 1, &readfds, nullptr, nullptr, &timeout) > 0;
#endif
}

bool setSocketTimeout(SocketHandle fd, std::chrono::milliseconds timeoutMs,
                      int option) {
  const long long milliseconds = timeoutMs.count();
#ifdef _WIN32
  const DWORD timeout = static_cast<DWORD>(milliseconds);
  return ::setsockopt(fd, SOL_SOCKET, option,
                      reinterpret_cast<const char *>(&timeout),
                      static_cast<SocketLength>(sizeof(timeout))) == 0;
#else
  timeval timeout{};
  timeout.tv_sec = static_cast<decltype(timeout.tv_sec)>(milliseconds / 1000);
  timeout.tv_usec = static_cast<decltype(timeout.tv_usec)>(
                        milliseconds % 1000) * 1000;
  return ::setsockopt(fd, SOL_SOCKET, option, &timeout,
                      static_cast<SocketLength>(sizeof(timeout))) == 0;
#endif
}

class LocalTlsServer {
public:
  LocalTlsServer(std::string certPath, std::string keyPath,
                 std::vector<std::string> responseChunks,
                 bool cleanShutdown = true, int responseDelayMs = 0)
      : certPath_(std::move(certPath)),
        keyPath_(std::move(keyPath)),
        responseChunks_(std::move(responseChunks)),
        cleanShutdown_(cleanShutdown),
        responseDelayMs_(responseDelayMs) {
    ensureSocketRuntime();
    ctx_ = SSL_CTX_new(TLS_server_method());
    if (ctx_ == nullptr)
      throw std::runtime_error("server: SSL_CTX_new failed");
    if (SSL_CTX_use_certificate_chain_file(ctx_, certPath_.c_str()) != 1 ||
        SSL_CTX_use_PrivateKey_file(ctx_, keyPath_.c_str(),
                                    SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_check_private_key(ctx_) != 1) {
      SSL_CTX_free(ctx_);
      ctx_ = nullptr;
      throw std::runtime_error("server: loading certificate/key failed");
    }

    listenFd_ = ::socket(AF_INET, SOCK_STREAM, 0);
    if (listenFd_ == kInvalidSocket) {
      SSL_CTX_free(ctx_);
      ctx_ = nullptr;
      throw std::runtime_error("server: socket failed");
    }
    int yes = 1;
    ::setsockopt(listenFd_, SOL_SOCKET, SO_REUSEADDR,
                 reinterpret_cast<const char *>(&yes),
                 static_cast<SocketLength>(sizeof(yes)));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (::bind(listenFd_, reinterpret_cast<sockaddr *>(&addr),
               static_cast<SocketLength>(sizeof(addr))) != 0 ||
        ::listen(listenFd_, 1) != 0) {
      closeSocket(listenFd_);
      listenFd_ = kInvalidSocket;
      SSL_CTX_free(ctx_);
      ctx_ = nullptr;
      throw std::runtime_error("server: bind/listen failed");
    }
    SocketLength addrLen = sizeof(addr);
    if (::getsockname(listenFd_, reinterpret_cast<sockaddr *>(&addr),
                      &addrLen) != 0) {
      closeSocket(listenFd_);
      listenFd_ = kInvalidSocket;
      SSL_CTX_free(ctx_);
      ctx_ = nullptr;
      throw std::runtime_error("server: getsockname failed");
    }
    port_ = ntohs(addr.sin_port);
    thread_ = std::thread([this] { run(); });
  }

  ~LocalTlsServer() {
    finish();
    if (listenFd_ != kInvalidSocket) closeSocket(listenFd_);
    if (ctx_ != nullptr) SSL_CTX_free(ctx_);
  }

  LocalTlsServer(const LocalTlsServer &) = delete;
  LocalTlsServer &operator=(const LocalTlsServer &) = delete;

  int port() const { return port_; }
  void finish() {
    if (thread_.joinable()) thread_.join();
  }
  const std::string &request() const { return request_; }
  const std::string &sni() const { return sni_; }
  const std::string &error() const { return error_; }

private:
  void setError(const std::string &prefix) {
    const unsigned long err = ERR_get_error();
    char buf[256] = {0};
    if (err != 0) ERR_error_string_n(err, buf, sizeof(buf));
    error_ = prefix + ": " + buf;
  }

  void run() {
    if (!waitReadable(listenFd_, std::chrono::seconds(5))) {
      error_ = "accept timed out";
      return;
    }
    const SocketHandle clientFd = ::accept(listenFd_, nullptr, nullptr);
    if (clientFd == kInvalidSocket) {
      error_ = "accept failed";
      return;
    }
    if (!setSocketTimeout(clientFd, std::chrono::milliseconds(5000),
                          SO_RCVTIMEO) ||
        !setSocketTimeout(clientFd, std::chrono::milliseconds(5000),
                          SO_SNDTIMEO)) {
      closeSocket(clientFd);
      setError("setsockopt timeout failed");
      return;
    }

    SSL *ssl = SSL_new(ctx_);
    if (ssl == nullptr) {
      closeSocket(clientFd);
      setError("SSL_new failed");
      return;
    }
    BIO *bio = BIO_new_socket(static_cast<int>(clientFd), BIO_CLOSE);
    if (bio == nullptr) {
      SSL_free(ssl);
      closeSocket(clientFd);
      setError("BIO_new_socket failed");
      return;
    }
    SSL_set_bio(ssl, bio, bio);
    if (SSL_accept(ssl) != 1) {
      setError("SSL_accept failed");
      SSL_free(ssl);
      return;
    }
    if (const char *name =
            SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name))
      sni_ = name;

    if (!readRequest(ssl)) {
      setError("reading request failed");
      SSL_free(ssl);
      return;
    }
    if (responseDelayMs_ > 0)
      std::this_thread::sleep_for(
          std::chrono::milliseconds(responseDelayMs_));
    for (const std::string &chunk : responseChunks_) {
      if (!writeAll(ssl, chunk)) {
        setError("writing response failed");
        SSL_free(ssl);
        return;
      }
    }
    if (cleanShutdown_) SSL_shutdown(ssl);
    SSL_free(ssl);
  }

  bool readRequest(SSL *ssl) {
    char buf[4096];
    while (request_.find("\r\n\r\n") == std::string::npos &&
           request_.size() < std::size_t{1024} * 1024) {
      const int n = SSL_read(ssl, buf, sizeof(buf));
      if (n <= 0) return false;
      request_.append(buf, static_cast<std::size_t>(n));
    }
    const std::size_t headerEnd = request_.find("\r\n\r\n");
    if (headerEnd == std::string::npos) return false;
    const std::size_t bodyStart = headerEnd + 4;

    std::size_t contentLength = 0;
    std::string headers = request_.substr(0, headerEnd);
    for (char &c : headers)
      c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    const std::string key = "content-length:";
    const std::size_t pos = headers.find(key);
    if (pos != std::string::npos) {
      std::size_t i = pos + key.size();
      while (i < headers.size() &&
             (headers[i] == ' ' || headers[i] == '\t'))
        ++i;
      while (i < headers.size() &&
             std::isdigit(static_cast<unsigned char>(headers[i]))) {
        contentLength = contentLength * 10 +
                        static_cast<std::size_t>(headers[i] - '0');
        ++i;
      }
    }
    while (request_.size() - bodyStart < contentLength) {
      const int n = SSL_read(ssl, buf, sizeof(buf));
      if (n <= 0) return false;
      request_.append(buf, static_cast<std::size_t>(n));
    }
    return true;
  }

  static bool writeAll(SSL *ssl, const std::string &data) {
    std::size_t offset = 0;
    while (offset < data.size()) {
      const std::size_t remaining = data.size() - offset;
      const int chunk = static_cast<int>(
          std::min(remaining, static_cast<std::size_t>(1 << 20)));
      const int n = SSL_write(ssl, data.data() + offset, chunk);
      if (n <= 0) return false;
      offset += static_cast<std::size_t>(n);
    }
    return true;
  }

  std::string certPath_;
  std::string keyPath_;
  std::vector<std::string> responseChunks_;
  bool cleanShutdown_ = true;
  int responseDelayMs_ = 0;
  SSL_CTX *ctx_ = nullptr;
  SocketHandle listenFd_ = kInvalidSocket;
  int port_ = 0;
  std::thread thread_;
  std::string request_;
  std::string sni_;
  std::string error_;
};

TEST(TLSClientParsing, BuildHttpRequestCentralizedAndValidated) {
  TLSClient::HttpRequest request;
  request.method = "POST";
  request.host = "example.com";
  request.path = "/v1/test";
  request.contentType = "application/json";
  request.body = "abc";
  request.headers = {{"X-Test", "1"}};
  const std::string expected =
      "POST /v1/test HTTP/1.1\r\n"
      "Host: example.com\r\n"
      "User-Agent: ar-tools/" ARTOOLS_VERSION "\r\n"
      "Accept: application/json\r\n"
      "Content-Type: application/json\r\n"
      "X-Test: 1\r\n"
      "Content-Length: 3\r\n"
      "Connection: close\r\n"
      "\r\nabc";
  const Binary built = TLSClient::buildHttpRequest(request);
  EXPECT_EQ(std::string(built.begin(), built.end()), expected);

  TLSClient::HttpRequest badPath = request;
  badPath.path = "/x\r\nInjected: 1";
  EXPECT_THROW(TLSClient::buildHttpRequest(badPath), std::runtime_error);
  TLSClient::HttpRequest badHost = request;
  badHost.host = "example.com bad";
  EXPECT_THROW(TLSClient::buildHttpRequest(badHost), std::runtime_error);
  TLSClient::HttpRequest badHeader = request;
  badHeader.headers = {{"X-Test", "a\r\nInjected: 1"}};
  EXPECT_THROW(TLSClient::buildHttpRequest(badHeader), std::runtime_error);
}

class TlsTest : public ::testing::Test {
protected:
  void SetUp() override {
#ifdef SIGPIPE
    oldSigpipe_ = std::signal(SIGPIPE, SIG_IGN);
#endif
    const char *oldFile = std::getenv("SSL_CERT_FILE");
    if (oldFile != nullptr) {
      hadCertFile_ = true;
      oldCertFile_ = oldFile;
    }
    const std::string ca = fixturePath("ca.pem");
    setEnvVar("SSL_CERT_FILE", ca.c_str());
  }

  void TearDown() override {
    if (hadCertFile_) {
      setEnvVar("SSL_CERT_FILE", oldCertFile_.c_str());
    } else {
      clearEnvVar("SSL_CERT_FILE");
    }
#ifdef SIGPIPE
    if (oldSigpipe_ != SIG_ERR)
      std::signal(SIGPIPE, oldSigpipe_);
#endif
  }

  std::string localhostCert() { return fixturePath("server-localhost.pem"); }
  std::string localhostKey() { return fixturePath("server-localhost.key"); }
  std::string otherCert() { return fixturePath("server-other.pem"); }
  std::string otherKey() { return fixturePath("server-other.key"); }

private:
  bool hadCertFile_ = false;
  std::string oldCertFile_;
#ifdef SIGPIPE
  using SigHandler = void (*)(int);
  SigHandler oldSigpipe_ = SIG_DFL;
#endif
};

TEST(TLSClientParsing, ExtractPayloadContentLengthCaseInsensitive) {
  const Binary response = toBinary(
      "HTTP/1.1 200 OK\r\n"
      "CONTENT-LENGTH: 5\r\n"
      "\r\n"
      "helloEXTRA");
  EXPECT_EQ(TLSClient::extractPayload(response), "hello");
}

TEST(TLSClientParsing, ExtractPayloadChunkedWithTrailer) {
  const Binary response = toBinary(
      "HTTP/1.1 200 OK\r\n"
      "Transfer-Encoding: chunked\r\n"
      "\r\n"
      "4\r\nWiki\r\n"
      "5;ext=1\r\npedia\r\n"
      "0\r\nX-Trailer: value\r\n\r\n");
  EXPECT_EQ(TLSClient::extractPayload(response), "Wikipedia");
}

TEST(TLSClientParsing, RejectsMalformedResponses) {
  EXPECT_THROW(TLSClient::extractPayload(toBinary("no headers")),
               std::runtime_error);
  EXPECT_THROW(
      TLSClient::extractPayload(toBinary("GARBAGE 200 OK\r\nContent-Length: 0\r\n\r\n")),
      std::runtime_error);
  EXPECT_THROW(TLSClient::extractPayload(
                   toBinary("HTTP/1.1 200 OK\r\nContent-Length: abc\r\n\r\n")),
               std::runtime_error);
  EXPECT_THROW(TLSClient::extractPayload(toBinary(
                   "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n"
                   "Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n")),
               std::runtime_error);
  EXPECT_THROW(TLSClient::extractPayload(toBinary(
                   "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc")),
               std::runtime_error);
  EXPECT_THROW(TLSClient::extractPayload(toBinary(
                   "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                   "4\r\nWiki")),
               std::runtime_error);
  EXPECT_THROW(TLSClient::extractPayload(toBinary(
                   "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n")),
               std::runtime_error);
  EXPECT_THROW(TLSClient::extractPayload(toBinary(
                   "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                   "4\r\nWikiXX")),
               std::runtime_error);
}

TEST(TLSClientParsing, StatusCodeAndSuccess) {
  EXPECT_EQ(TLSClient::getHttpStatusCode(
                toBinary("HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")),
            204);
  EXPECT_EQ(TLSClient::getHttpStatusCode(
                toBinary("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")),
            200);
  EXPECT_EQ(TLSClient::getHttpStatusCode(toBinary("garbage 200\r\n\r\n")), 0);
  EXPECT_EQ(TLSClient::getHttpStatusCode(toBinary("HTTP/1.1 20 OK\r\n\r\n")), 0);
  EXPECT_NO_THROW(TLSClient::ensureHttpSuccess(
      toBinary("HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n"),
      "test"));
  EXPECT_THROW(TLSClient::ensureHttpSuccess(
                   toBinary("HTTP/1.1 404 Not Found\r\nContent-Length: 4\r\n\r\nnope"),
                   "test"),
               std::runtime_error);
  const std::string hugeBody(2000, 'x');
  const Binary errorResponse = toBinary(
      "HTTP/1.1 500 Error\r\nContent-Length: 2000\r\n\r\n" + hugeBody);
  try {
    TLSClient::ensureHttpSuccess(errorResponse, "test");
    FAIL() << "expected exception";
  } catch (const std::runtime_error &e) {
    const std::string message = e.what();
    EXPECT_NE(message.find("status 500"), std::string::npos);
    EXPECT_LT(message.size(), 700u);
  }
}

TEST_F(TlsTest, RequestResponseDnsVerificationAndSni) {
  LocalTlsServer server(localhostCert(), localhostKey(),
                        {"HTTP/1.1 200 OK\r\nContent-Le",
                         "ngth: 2\r\n\r\nok"});
  TLSClient client("localhost", std::to_string(server.port()));
  const std::string request =
      "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
  EXPECT_EQ(client.write(toBinary(request)), request.size());
  Binary response;
  EXPECT_EQ(client.read(response), 40u);
  EXPECT_EQ(TLSClient::getHttpStatusCode(response), 200);
  EXPECT_EQ(TLSClient::extractPayload(response), "ok");
  server.finish();
  EXPECT_EQ(server.request(), request);
  EXPECT_EQ(server.sni(), "localhost");
  EXPECT_TRUE(server.error().empty()) << server.error();
}

TEST_F(TlsTest, IpAddressVerificationAcceptsMatchingIpSan) {
  LocalTlsServer server(localhostCert(), localhostKey(),
                        {"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"});
  TLSClient client("127.0.0.1", std::to_string(server.port()));
  const std::string request =
      "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
  client.write(toBinary(request));
  Binary response;
  client.read(response);
  EXPECT_EQ(TLSClient::extractPayload(response), "ok");
  server.finish();
  EXPECT_TRUE(server.error().empty()) << server.error();
}

TEST_F(TlsTest, RejectsHostnameMismatch) {
  LocalTlsServer server(otherCert(), otherKey(),
                        {"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"});
  EXPECT_THROW(TLSClient("localhost", std::to_string(server.port())),
               std::runtime_error);
}

TEST_F(TlsTest, RejectsIpAddressMismatch) {
  LocalTlsServer server(otherCert(), otherKey(),
                        {"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"});
  EXPECT_THROW(TLSClient("127.0.0.1", std::to_string(server.port())),
               std::runtime_error);
}

TEST_F(TlsTest, ChunkedResponseAcrossReads) {
  LocalTlsServer server(localhostCert(), localhostKey(),
                        {"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
                         "4\r\nWiki\r\n", "5\r\npedia\r\n",
                         "0\r\nX-Test: 1\r\n\r\n"});
  TLSClient client("127.0.0.1", std::to_string(server.port()));
  client.write(toBinary(
      "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"));
  Binary response;
  client.read(response);
  EXPECT_EQ(TLSClient::extractPayload(response), "Wikipedia");
  server.finish();
  EXPECT_TRUE(server.error().empty()) << server.error();
}

TEST_F(TlsTest, RejectsOverlongChunkSizeLine) {
  const std::string overlongLine(9000, 'a');
  LocalTlsServer server(
      localhostCert(), localhostKey(),
      {"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
       overlongLine});
  TLSClient client("127.0.0.1", std::to_string(server.port()));
  TLSClient::HttpRequest request;
  request.host = "127.0.0.1";
  request.path = "/";
  EXPECT_THROW(client.exchange(request), std::runtime_error);
  server.finish();
}

TEST_F(TlsTest, RejectsOverlongChunkTrailerLine) {
  const std::string overlongLine(9000, 'x');
  LocalTlsServer server(
      localhostCert(), localhostKey(),
      {"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", "0\r\n",
       overlongLine});
  TLSClient client("127.0.0.1", std::to_string(server.port()));
  TLSClient::HttpRequest request;
  request.host = "127.0.0.1";
  request.path = "/";
  EXPECT_THROW(client.exchange(request), std::runtime_error);
  server.finish();
}

TEST_F(TlsTest, RejectsTruncatedContentLengthOnCleanClose) {
  LocalTlsServer server(localhostCert(), localhostKey(),
                        {"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc"},
                        true);
  TLSClient client("127.0.0.1", std::to_string(server.port()));
  client.write(toBinary(
      "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"));
  Binary response;
  EXPECT_THROW(client.read(response), std::runtime_error);
}

TEST_F(TlsTest, RejectsUnexpectedEofWithoutCloseNotify) {
  LocalTlsServer server(localhostCert(), localhostKey(),
                        {"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc"},
                        false);
  TLSClient client("127.0.0.1", std::to_string(server.port()));
  client.write(toBinary(
      "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"));
  Binary response;
  try {
    client.read(response);
    FAIL() << "expected truncated response error";
  } catch (const std::runtime_error &e) {
    EXPECT_NE(std::string(e.what()).find("TLS read failed"),
              std::string::npos);
  }
}

TEST_F(TlsTest, EnforcesResponseSizeLimit) {
  const std::string body(100, 'x');
  LocalTlsServer server(
      localhostCert(), localhostKey(),
      {"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n" + body});
  TLSClient client("127.0.0.1", std::to_string(server.port()));
  client.write(toBinary(
      "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"));
  Binary response;
  EXPECT_THROW(client.read(response, 32), std::runtime_error);
}

TEST_F(TlsTest, LargeResponseAndLargeRequest) {
  const std::string body(100000, 'a');
  const std::string responseText =
      "HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n" + body;
  std::vector<std::string> responseChunks;
  for (std::size_t off = 0; off < responseText.size(); off += 3000) {
    responseChunks.push_back(responseText.substr(off, 3000));
  }
  LocalTlsServer server(localhostCert(), localhostKey(),
                        std::move(responseChunks));
  TLSClient client("127.0.0.1", std::to_string(server.port()));
  const std::string requestBody(200000, 'b');
  const std::string request =
      "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: " +
      std::to_string(requestBody.size()) + "\r\nConnection: close\r\n\r\n" +
      requestBody;
  EXPECT_EQ(client.write(toBinary(request)), request.size());
  Binary response;
  EXPECT_EQ(client.read(response), responseText.size());
  EXPECT_EQ(TLSClient::extractPayload(response), body);
  server.finish();
  EXPECT_EQ(server.request(), request);
  EXPECT_TRUE(server.error().empty()) << server.error();
}

TEST_F(TlsTest, RejectsEmptyHostOrPort) {
  EXPECT_THROW(TLSClient("", "443"), std::runtime_error);
  EXPECT_THROW(TLSClient("localhost", ""), std::runtime_error);
}

TEST_F(TlsTest, ExchangeUsesCentralRequestBuilder) {
  LocalTlsServer server(
      localhostCert(), localhostKey(),
      {"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
       "Content-Length: 8\r\n\r\nexchange"});
  TLSClient client("127.0.0.1", std::to_string(server.port()));
  TLSClient::HttpRequest request;
  request.method = "POST";
  request.host = "127.0.0.1";
  request.path = "/api";
  request.contentType = "application/json";
  request.body = "{}";
  const auto response = client.exchange(request);
  EXPECT_TRUE(response.ok());
  EXPECT_EQ(response.status, 200);
  EXPECT_EQ(response.header("Content-Type"), "application/json");
  EXPECT_EQ(response.body, "exchange");
  server.finish();
  const Binary built = TLSClient::buildHttpRequest(request);
  EXPECT_EQ(server.request(), std::string(built.begin(), built.end()));
  EXPECT_TRUE(server.error().empty()) << server.error();
}

TEST_F(TlsTest, StreamDecodedChunkedBodyWithoutBuffering) {
  LocalTlsServer server(
      localhostCert(), localhostKey(),
      {"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
       "Transfer-Encoding: chunked\r\n\r\n",
       "5\r\nhello\r\n", "6\r\n world\r\n", "0\r\n\r\n"});
  TLSClient client("127.0.0.1", std::to_string(server.port()));
  TLSClient::HttpRequest request;
  request.host = "127.0.0.1";
  request.path = "/stream";
  std::string streamed;
  const auto result = client.stream(
      request, [&streamed](const std::uint8_t *data, std::size_t size) {
        streamed.append(reinterpret_cast<const char *>(data), size);
      });
  EXPECT_EQ(result.status, 200);
  EXPECT_EQ(result.bodyBytes, 11u);
  EXPECT_EQ(streamed, "hello world");
  bool hasContentType = false;
  for (const auto &h : result.headers) {
    if (h.name == "content-type" && h.value == "text/plain")
      hasContentType = true;
  }
  EXPECT_TRUE(hasContentType);
  server.finish();
  EXPECT_TRUE(server.error().empty()) << server.error();
}

TEST_F(TlsTest, ConnectionRefusedFailsFast) {
  ensureSocketRuntime();
  SocketHandle fd = ::socket(AF_INET, SOCK_STREAM, 0);
  ASSERT_NE(fd, kInvalidSocket);
  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = 0;
  ASSERT_EQ(::bind(fd, reinterpret_cast<sockaddr *>(&addr),
                   static_cast<SocketLength>(sizeof(addr))),
            0);
  SocketLength len = sizeof(addr);
  ASSERT_EQ(::getsockname(fd, reinterpret_cast<sockaddr *>(&addr), &len), 0);
  const int port = ntohs(addr.sin_port);
  closeSocket(fd);

  const auto start = std::chrono::steady_clock::now();
  bool failed = false;
  try {
    TLSClient client("127.0.0.1", std::to_string(port));
    (void)client;
  } catch (const std::runtime_error &e) {
    failed = true;
    EXPECT_NE(std::string(e.what()).find("Connection failed"),
              std::string::npos);
  }
  const auto elapsed = std::chrono::steady_clock::now() - start;
  EXPECT_TRUE(failed) << "expected connection failure";
  EXPECT_LT(elapsed, std::chrono::seconds(2));
}

TEST_F(TlsTest, EnforcesOverallDeadline) {
  LocalTlsServer server(
      localhostCert(), localhostKey(),
      {"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"}, true, 400);
  TLSClient client("127.0.0.1", std::to_string(server.port()),
                   std::chrono::milliseconds(150));
  TLSClient::HttpRequest request;
  request.host = "127.0.0.1";
  request.path = "/slow";
  const auto start = std::chrono::steady_clock::now();
  bool timedOut = false;
  try {
    client.exchange(request);
  } catch (const std::runtime_error &e) {
    timedOut = true;
    EXPECT_NE(std::string(e.what()).find("timeout"), std::string::npos)
        << e.what();
  }
  const auto elapsed = std::chrono::steady_clock::now() - start;
  EXPECT_TRUE(timedOut) << "expected timeout";
  EXPECT_GE(elapsed, std::chrono::milliseconds(100));
  EXPECT_LT(elapsed, std::chrono::seconds(2));
}

} // namespace
