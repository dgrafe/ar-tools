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

#include <filesystem>
#include <string>

namespace artools {
namespace cli {

/// Returns $HOME, falling back to the current working directory if unset.
std::filesystem::path homeDirectory();

/// Returns the ar-tools configuration directory (<home>/.ar-tools).
std::filesystem::path arToolsDirectory();

/// Returns the default wallet PEM file (<home>/.ar-tools/wallet.pem).
std::string defaultPemPath();

/// Returns the default cache directory (<home>/.ar-tools/cache).
std::string defaultCacheDir();

/// Returns the default drive-state cache file (<cache>/<drive-id>.json).
std::string defaultCachePath(const std::string &driveId);

/// Returns the default ar-fuse buffer directory (<home>/.ar-tools/fuse/<id>).
std::string defaultBufferDir(const std::string &driveId);

} // namespace cli
} // namespace artools
