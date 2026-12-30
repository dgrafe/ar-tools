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

#include <expected>
#include <stdexcept>
#include <string>
#include <utility>

namespace artools {

/**
 * @brief Category of an operation failure.
 *
 * The categories are stable enough for callers (and the CLI) to map them to
 * exit codes or user-facing messages without inspecting the message text.
 */
enum class ErrorCode {
  Network,         // TLS/HTTP/gateway unreachable or failed
  Protocol,        // unexpected gateway response or invalid signature
  Parse,           // malformed JSON/Base64/tags/snapshot data
  Io,              // file or cache read/write failure
  NotFound,        // drive/file/address could not be found
  BadPassword,     // drive key could not be derived
  InvalidArgument, // invalid CLI option or argument
  Crypto,          // cryptographic operation failed
  Unknown,
};

/**
 * @brief Describes why an operation failed.
 */
struct Error {
  ErrorCode code = ErrorCode::Unknown;
  std::string message;
};

/**
 * @brief Result type used by non-throwing public APIs.
 *
 * Either holds a value of type T or an Error describing why the operation
 * failed.
 */
template <class T> using Result = std::expected<T, Error>;

inline std::unexpected<Error> makeError(ErrorCode code, std::string message) {
  return std::unexpected(Error{code, std::move(message)});
}

/**
 * @brief Throws a std::runtime_error carrying the error message if failed.
 *
 * Convenience bridge for legacy throwing call sites and deprecated wrappers.
 */
template <class T> T unwrapOrThrow(Result<T> result) {
  if (!result) throw std::runtime_error(result.error().message);
  return std::move(*result);
}

} // namespace artools
