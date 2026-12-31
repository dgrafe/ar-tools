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

#include "TlsConnection.h"

#include <algorithm>
#include <limits>
#include <memory>
#include <stdexcept>
#include <string>
#include <utility>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509_vfy.h>

namespace artools {
namespace transport {
namespace detail {

namespace {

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

std::string formatSslError(int sslError, int savedSocketError,
                           const char *what) {
  std::string msg = std::string(what) + " failed: ";
  const std::string opensslErr = openSslErrorText();
  if (!opensslErr.empty())
    return msg + opensslErr;

  switch (sslError) {
  case SSL_ERROR_ZERO_RETURN:
    return msg + "connection closed by peer";
  case SSL_ERROR_SYSCALL:
    if (isTimeoutSocketError(savedSocketError))
      return msg + "timeout";
    if (savedSocketError != 0)
      return msg + "socket-level I/O error (" +
             socketErrorText(savedSocketError) + ", errno " +
             std::to_string(savedSocketError) + ")";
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
  const int savedSocketError = lastSocketError();
  const int sslErr = SSL_get_error(ssl, ret);
  return formatSslError(sslErr, savedSocketError, what);
}

std::string stripIpv6Brackets(const std::string &host) {
  if (host.size() >= 2 && host.front() == '[' && host.back() == ']')
    return host.substr(1, host.size() - 2);
  return host;
}

std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)>
makeContext(const std::string &hostname) {
  ERR_clear_error();
  std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)> ctx(
      SSL_CTX_new(TLS_client_method()), &SSL_CTX_free);
  if (!ctx)
    throw std::runtime_error(std::string("Creating TLS context failed: ") +
                             openSslErrorText());

  if (SSL_CTX_set_min_proto_version(ctx.get(), TLS1_2_VERSION) != 1)
    throw std::runtime_error(std::string("Setting TLS minimum version failed: ") +
                             openSslErrorText());
  if (SSL_CTX_set_default_verify_paths(ctx.get()) != 1)
    throw std::runtime_error(
        std::string("Loading default CA trust store failed: ") +
        openSslErrorText());
  SSL_CTX_set_verify(ctx.get(), SSL_VERIFY_PEER, nullptr);
  (void)hostname;
  return ctx;
}

std::unique_ptr<SSL, decltype(&SSL_free)> makeSsl(SSL_CTX *ctx) {
  std::unique_ptr<SSL, decltype(&SSL_free)> ssl(SSL_new(ctx), &SSL_free);
  if (!ssl)
    throw std::runtime_error(std::string("Creating SSL object failed: ") +
                             openSslErrorText());
  return ssl;
}

void configureVerification(SSL *ssl, const std::string &hostname) {
  const std::string verifyHost = stripIpv6Brackets(hostname);
  X509_VERIFY_PARAM *verifyParam = SSL_get0_param(ssl);
  const bool isIpLiteral =
      verifyParam != nullptr &&
      X509_VERIFY_PARAM_set1_ip_asc(verifyParam, verifyHost.c_str()) == 1;
  if (isIpLiteral)
    return;
  if (SSL_set1_host(ssl, verifyHost.c_str()) != 1)
    throw std::runtime_error(
        std::string("Setting hostname verification failed: ") +
        openSslErrorText());
  if (SSL_set_tlsext_host_name(ssl, verifyHost.c_str()) != 1)
    throw std::runtime_error(std::string("Setting SNI failed: ") +
                             openSslErrorText());
}

} // namespace

struct TlsConnection::Impl {
  TcpSocket socket;
  std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)> ctx{nullptr,
                                                        &SSL_CTX_free};
  std::unique_ptr<SSL, decltype(&SSL_free)> ssl{nullptr, &SSL_free};
};

TlsConnection::TlsConnection(TcpSocket socket, const std::string &host,
                             const Deadline &deadline)
    : impl_(std::make_unique<Impl>()) {
  impl_->socket = std::move(socket);
  if (!impl_->socket.valid())
    throw std::runtime_error("TLS setup failed: invalid socket descriptor");

  impl_->ctx = makeContext(host);
  impl_->ssl = makeSsl(impl_->ctx.get());
  configureVerification(impl_->ssl.get(), host);

  BIO *bio = BIO_new_socket(impl_->socket.fd(), BIO_NOCLOSE);
  if (bio == nullptr)
    throw std::runtime_error(std::string("Creating socket BIO failed: ") +
                             openSslErrorText());
  SSL_set_bio(impl_->ssl.get(), bio, bio);
  SSL_set_connect_state(impl_->ssl.get());

  impl_->socket.setTimeouts(deadline.ioTimeout("TLS handshake"),
                            "TLS handshake");
  clearSocketError();
  const int ret = SSL_connect(impl_->ssl.get());
  if (ret != 1)
    throw std::runtime_error(sslError(impl_->ssl.get(), ret, "TLS handshake"));
}

TlsConnection::~TlsConnection() { shutdownBestEffort(); }

std::size_t TlsConnection::write(const std::uint8_t *data, std::size_t size,
                                 const Deadline &deadline) {
  std::size_t total = 0;
  while (total < size) {
    impl_->socket.setTimeouts(deadline.ioTimeout("TLS write"), "TLS write");
    const std::size_t remaining = size - total;
    const int chunk = static_cast<int>(std::min(
        remaining, static_cast<std::size_t>(std::numeric_limits<int>::max())));
    clearSocketError();
    const int ret = SSL_write(impl_->ssl.get(), data + total, chunk);
    if (ret <= 0)
      throw std::runtime_error(sslError(impl_->ssl.get(), ret, "TLS write"));
    total += static_cast<std::size_t>(ret);
  }
  return total;
}

int TlsConnection::readSome(std::uint8_t *buffer, std::size_t size,
                            const Deadline &deadline) {
  if (size == 0)
    return 0;
  impl_->socket.setTimeouts(deadline.ioTimeout("TLS read"), "TLS read");
  const int chunk = static_cast<int>(std::min(
      size, static_cast<std::size_t>(std::numeric_limits<int>::max())));
  clearSocketError();
  const int ret =
      SSL_read(impl_->ssl.get(), buffer, chunk);
  if (ret > 0)
    return ret;
  const int savedSocketError = lastSocketError();
  const int sslErr = SSL_get_error(impl_->ssl.get(), ret);
  if (sslErr == SSL_ERROR_ZERO_RETURN)
    return 0;
  throw std::runtime_error(formatSslError(sslErr, savedSocketError,
                                          "TLS read"));
}

void TlsConnection::shutdownBestEffort() noexcept {
  if (!impl_ || !impl_->ssl)
    return;
  impl_->socket.setNonBlockingBestEffort(true);
  ERR_clear_error();
  SSL_shutdown(impl_->ssl.get());
  ERR_clear_error();
}

} // namespace detail
} // namespace transport
} // namespace artools
