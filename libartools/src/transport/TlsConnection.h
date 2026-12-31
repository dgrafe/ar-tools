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

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>

#include "Deadline.h"
#include "TcpSocket.h"

namespace artools {
namespace transport {
namespace detail {

/**
 * @brief Owns a TLS connection and performs verified OpenSSL I/O.
 *
 * The connection takes ownership of an established TCP socket, configures
 * certificate and hostname verification (including IP SANs and SNI) and
 * performs a blocking TLS handshake. All OpenSSL objects are kept behind a
 * private implementation.
 */
class TlsConnection {
public:
  /**
   * @brief Wraps a connected socket and performs the TLS handshake.
   *
   * @param socket   connected TCP socket to take ownership of
   * @param host     hostname or IP literal used for verification and SNI
   * @param deadline deadline governing handshake and later I/O
   * @throws std::runtime_error if TLS setup, verification or handshake fails
   */
  TlsConnection(TcpSocket socket, const std::string &host,
                const Deadline &deadline);

  /**
   * @brief Closes the TLS connection with a best-effort shutdown.
   */
  ~TlsConnection();

  /**
   * @brief Copy construction is disabled because TLS state is uniquely owned.
   */
  TlsConnection(const TlsConnection &) = delete;

  /**
   * @brief Copy assignment is disabled because TLS state is uniquely owned.
   * @return nothing
   */
  TlsConnection &operator=(const TlsConnection &) = delete;

  /**
   * @brief Writes all bytes to the TLS connection.
   *
   * @param data     bytes to send
   * @param size     number of bytes to send
   * @param deadline deadline governing the write
   * @return         the number of bytes written
   * @throws std::runtime_error if writing fails or the deadline expires
   */
  std::size_t write(const std::uint8_t *data, std::size_t size,
                    const Deadline &deadline);

  /**
   * @brief Reads up to size bytes from the TLS connection.
   *
   * @param buffer   destination buffer
   * @param size     capacity of the destination buffer
   * @param deadline deadline governing the read
   * @return         the number of bytes read, or 0 on a clean TLS close
   * @throws std::runtime_error if reading fails or the deadline expires
   */
  int readSome(std::uint8_t *buffer, std::size_t size,
               const Deadline &deadline);

  /**
   * @brief Attempts a non-blocking SSL_shutdown without throwing.
   */
  void shutdownBestEffort() noexcept;

private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

} // namespace detail
} // namespace transport
} // namespace artools
