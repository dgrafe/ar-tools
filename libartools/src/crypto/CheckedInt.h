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
#include <limits>
#include <stdexcept>
#include <string>

namespace artools {
namespace crypto {
namespace detail {

/**
 * @brief Converts a size to int for an OpenSSL API after a range check.
 *
 * OpenSSL length parameters are signed int. Reject values above INT_MAX
 * explicitly instead of relying on an implementation-defined narrowing
 * conversion.
 *
 * @param size number of bytes to pass to OpenSSL
 * @param what operation name used in the error message
 * @return     size as int
 * @throws std::runtime_error if size exceeds INT_MAX
 */
inline int checkedIntSize(std::size_t size, const char *what) {
  if (size > static_cast<std::size_t>(std::numeric_limits<int>::max()))
    throw std::runtime_error(std::string(what) +
                             ": input exceeds OpenSSL size limit");
  return static_cast<int>(size);
}

} // namespace detail
} // namespace crypto
} // namespace artools
