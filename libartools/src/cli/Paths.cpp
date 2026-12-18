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

#include "cli/Paths.h"

#include <cstdlib>

namespace artools {
namespace cli {

namespace {
constexpr const char *kArToolsDir = ".ar-tools";
constexpr const char *kPemName = "wallet.pem";
constexpr const char *kCacheDir = "cache";
constexpr const char *kFuseDir = "fuse";
} // namespace

std::filesystem::path homeDirectory() {
  const char *home = std::getenv("HOME");
  return home ? std::filesystem::path(home)
              : std::filesystem::current_path();
}

std::filesystem::path arToolsDirectory() {
  return homeDirectory() / kArToolsDir;
}

std::string defaultPemPath() {
  return (arToolsDirectory() / kPemName).string();
}

std::string defaultCacheDir() {
  return (arToolsDirectory() / kCacheDir).string();
}

std::string defaultCachePath(const std::string &driveId) {
  return (arToolsDirectory() / kCacheDir / (driveId + ".json")).string();
}

std::string defaultBufferDir(const std::string &driveId) {
  return (arToolsDirectory() / kFuseDir / driveId).string();
}

} // namespace cli
} // namespace artools
