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
#include <string>

#include "Deadline.h"

namespace artools {
namespace transport {
namespace detail {

/**
 * @brief Returns the platform's last socket error code.
 * @return the value of errno on POSIX or WSAGetLastError() on Windows
 */
int lastSocketError();

/**
 * @brief Clears the platform's pending socket error state.
 */
void clearSocketError();

/**
 * @brief Formats a platform socket error code as text.
 * @param error the platform error code
 * @return      a human-readable error description
 */
std::string socketErrorText(int error);

/**
 * @brief Reports whether a socket error code represents a timeout.
 * @param error the platform error code
 * @return      true for timeout or non-blocking-would-block errors
 */
bool isTimeoutSocketError(int error);

/**
 * @brief RAII wrapper around a TCP socket descriptor.
 *
 * The wrapper is move-only, restores blocking mode after a non-blocking
 * connect and closes the descriptor automatically on destruction.
 */
class TcpSocket {
public:
  /**
   * @brief Constructs an empty, invalid socket handle.
   */
  TcpSocket() = default;

  /**
   * @brief Closes the socket descriptor if it is still open.
   */
  ~TcpSocket();

  /**
   * @brief Transfers ownership from another socket handle.
   * @param other the socket to move from
   */
  TcpSocket(TcpSocket &&other) noexcept;

  /**
   * @brief Closes the current socket and takes ownership from another handle.
   * @param other the socket to move from
   * @return      this socket
   */
  TcpSocket &operator=(TcpSocket &&other) noexcept;

  /**
   * @brief Copy construction is disabled because the socket is uniquely owned.
   */
  TcpSocket(const TcpSocket &) = delete;

  /**
   * @brief Copy assignment is disabled because the socket is uniquely owned.
   * @return nothing
   */
  TcpSocket &operator=(const TcpSocket &) = delete;

  /**
   * @brief Connects to a host and port, failing fast on errors or timeout.
   *
   * The connect is performed in non-blocking mode and waits with poll() or
   * select() until the connection succeeds, fails or the deadline expires.
   *
   * @param host     hostname or IPv4/IPv6 literal to connect to
   * @param port     TCP port as a string
   * @param deadline deadline governing connection establishment
   * @return         a connected socket in blocking mode
   * @throws std::runtime_error if resolution, connect or timeout handling
   *         fails
   */
  static TcpSocket connect(const std::string &host, const std::string &port,
                           const Deadline &deadline);

  /**
   * @brief Applies receive and send timeouts to the socket.
   *
   * @param timeout timeout in milliseconds
   * @param what    operation name used in error messages
   * @throws std::runtime_error if the descriptor is invalid or setsockopt
   *         fails
   */
  void setTimeouts(std::chrono::milliseconds timeout, const char *what) const;

  /**
   * @brief Enables or disables non-blocking mode without throwing.
   *
   * @param enabled true to enable non-blocking mode, false for blocking mode
   */
  void setNonBlockingBestEffort(bool enabled) noexcept;

  /**
   * @brief Closes the socket descriptor if it is open.
   */
  void close() noexcept;

  /**
   * @brief Returns the native socket descriptor.
   * @return the descriptor, or -1 if the socket is not open
   */
  int fd() const noexcept { return fd_; }

  /**
   * @brief Reports whether the socket holds an open descriptor.
   * @return true if the descriptor is valid
   */
  bool valid() const noexcept { return fd_ >= 0; }

private:
  /**
   * @brief Takes ownership of an already-open native descriptor.
   * @param fd the descriptor to wrap
   */
  explicit TcpSocket(int fd) : fd_(fd) {}
  int fd_ = -1;
};

} // namespace detail
} // namespace transport
} // namespace artools
