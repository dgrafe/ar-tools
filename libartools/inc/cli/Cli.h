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

#include <functional>
#include <string>

#include "Error.h"

namespace artools {
namespace cli {

/// Process exit codes shared by all CLI tools.
constexpr int kExitSuccess = 0;
constexpr int kExitError = 1;
constexpr int kExitInvalidArgument = 2;
constexpr int kExitNetwork = 3;
constexpr int kExitProtocol = 4;
constexpr int kExitIo = 5;
constexpr int kExitBadPassword = 6;

/// Maps an error category to a stable process exit code.
int exitCodeFor(ErrorCode code);

/// Prints "Error: <message>" to stderr.
void printError(const std::string &message);

/// Prints "Error: <message>" to stderr and returns the matching exit code.
int reportError(const Error &error);

/// Prints the shared version line ("ar-tools <version>") to stdout.
void printVersion();

/**
 * @brief Runs a CLI command body with uniform error handling.
 *
 * Catches std::exception, prints "Error: <what>" to stderr and returns
 * kExitError. Otherwise returns the handler's exit code unchanged.
 */
int runCli(const std::function<int()> &fn);

/**
 * @brief Parses a --gateway argument into host and port.
 *
 * Accepts "host" (port defaults to 443) and "host:port".
 *
 * @param value the raw --gateway value
 * @param host  receives the hostname
 * @param port  receives the port as a string
 * @throws std::runtime_error if the value is empty or has an empty host/port
 */
void parseGateway(const std::string &value, std::string &host,
                  std::string &port);

} // namespace cli
} // namespace artools
