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

#include "cli/Cli.h"

#include <iostream>
#include <stdexcept>

namespace artools {
namespace cli {

int exitCodeFor(ErrorCode code) {
  switch (code) {
  case ErrorCode::InvalidArgument:
    return kExitInvalidArgument;
  case ErrorCode::Network:
    return kExitNetwork;
  case ErrorCode::Protocol:
    return kExitProtocol;
  case ErrorCode::Io:
    return kExitIo;
  case ErrorCode::BadPassword:
    return kExitBadPassword;
  default:
    return kExitError;
  }
}

void printError(const std::string &message) {
  std::cerr << "Error: " << message << '\n';
}

int reportError(const Error &error) {
  printError(error.message);
  return exitCodeFor(error.code);
}

void printVersion() {
  std::cout << "ar-tools " ARTOOLS_VERSION << std::endl;
}

int runCli(const std::function<int()> &fn) {
  try {
    return fn();
  } catch (const std::exception &e) {
    printError(e.what());
    return kExitError;
  }
}

void parseGateway(const std::string &value, std::string &host,
                  std::string &port) {
  if (value.empty())
    throw std::runtime_error("--gateway requires a hostname");

  const auto colon = value.rfind(':');
  if (colon == std::string::npos) {
    host = value;
    port = "443";
    return;
  }

  host = value.substr(0, colon);
  port = value.substr(colon + 1);
  if (host.empty() || port.empty())
    throw std::runtime_error("--gateway requires 'host[:port]'");
}

} // namespace cli
} // namespace artools
