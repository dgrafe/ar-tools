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

#include <algorithm>
#include <chrono>
#include <limits>
#include <stdexcept>
#include <string>

namespace artools {
namespace transport {
namespace detail {

/**
 * @brief Tracks the overall deadline and per-operation idle timeout.
 *
 * All transport operations share one absolute steady-clock deadline. Each
 * socket operation additionally gets at most a 30 second idle timeout, capped
 * by the time remaining until the overall deadline.
 */
class Deadline {
public:
  using Clock = std::chrono::steady_clock;

  /**
   * @brief Starts a deadline relative to the current steady-clock time.
   *
   * @param total overall timeout for the complete operation
   * @throws std::runtime_error if total is zero or negative
   */
  explicit Deadline(std::chrono::milliseconds total)
      : deadline_(Clock::now() + total),
        idleTimeout_(std::chrono::seconds(30)) {
    if (total.count() <= 0)
      throw std::runtime_error("Invalid TLS timeout: must be positive");
  }

  /**
   * @brief Returns the time remaining until the overall deadline.
   *
   * @param what operation name used in the timeout error message
   * @return     remaining time rounded up to whole milliseconds
   * @throws std::runtime_error if the deadline has already expired
   */
  std::chrono::milliseconds remaining(const char *what) const {
    const auto now = Clock::now();
    if (now >= deadline_)
      throw std::runtime_error(std::string(what) + " failed: timeout expired");
    const auto remainingUs =
        std::chrono::duration_cast<std::chrono::microseconds>(deadline_ - now);
    const auto remainingMs = (remainingUs.count() + 999) / 1000;
    if (remainingMs <= 0)
      throw std::runtime_error(std::string(what) + " failed: timeout expired");
    if (remainingMs > std::numeric_limits<int>::max())
      return std::chrono::milliseconds(std::numeric_limits<int>::max());
    return std::chrono::milliseconds(remainingMs);
  }

  /**
   * @brief Returns the timeout for a single socket I/O operation.
   *
   * The returned timeout is capped by the idle timeout and by the remaining
   * overall deadline.
   *
   * @param what operation name used in the timeout error message
   * @return     timeout to apply to the next socket operation
   * @throws std::runtime_error if the deadline has already expired
   */
  std::chrono::milliseconds ioTimeout(const char *what) const {
    auto timeout = remaining(what);
    if (timeout > idleTimeout_)
      timeout = std::chrono::duration_cast<std::chrono::milliseconds>(
          idleTimeout_);
    return timeout;
  }

private:
  Clock::time_point deadline_;
  std::chrono::milliseconds idleTimeout_;
};

} // namespace detail
} // namespace transport
} // namespace artools
