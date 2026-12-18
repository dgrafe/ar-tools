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

#include "cli/Secret.h"

#include <iostream>

#include <termios.h>
#include <unistd.h>

namespace artools {
namespace cli {

std::string readSecretLine() {
  std::string line;

  termios saved{};
  const bool haveTty = isatty(STDIN_FILENO) == 1 &&
                       tcgetattr(STDIN_FILENO, &saved) == 0;
  if (haveTty) {
    termios masked = saved;
    masked.c_lflag &= ~static_cast<tcflag_t>(ECHO);
    tcsetattr(STDIN_FILENO, TCSAFLUSH, &masked);
  }

  std::getline(std::cin, line);

  if (haveTty) {
    tcsetattr(STDIN_FILENO, TCSAFLUSH, &saved);
    std::cout << std::endl; // terminate the masked line visually
  }

  return line;
}

std::string promptSecret(const std::string &prompt) {
  std::cout << prompt << std::flush;
  return readSecretLine();
}

} // namespace cli
} // namespace artools
