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

#include <string>

namespace artools {
namespace cli {

/**
 * @brief Reads a line from stdin with terminal echo disabled.
 *
 * Secrets (mnemonic phrases, drive passwords) would otherwise remain in the
 * terminal scrollback/screen capture. This turns off ECHO around the read and
 * restores the original terminal attributes afterwards.
 *
 * @return the line read from stdin
 */
std::string readSecretLine();

/**
 * @brief Prints @p prompt and reads a secret line with echo disabled.
 *
 * @param prompt the prompt text (e.g. "Enter drive password: ")
 * @return       the line read from stdin
 */
std::string promptSecret(const std::string &prompt);

} // namespace cli
} // namespace artools
