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
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

#include <arfs/DriveReader.h>
#include <cli/Secret.h>
#include <crypto/pem.h>

namespace artools::arfuse {

// The filesystem context shared across FUSE callbacks.
struct FuseContext {
  // The drive's current state (folder tree + file metadata).
  artools::arfs::DriveState state;
  // The drive id (UUID).
  std::string driveId;
  // The drive password (for private drives); wiped on destruction.
  artools::cli::SecretString password;
  // The drive's signature type and key derivation (for fetchFileData).
  std::string signatureType;
  std::string driveKeyDerivation;
  // The owning wallet (for creating folders); null for public drives.
  std::unique_ptr<artools::crypto::PEM> wallet;
  // The reader used to fetch file data.
  std::unique_ptr<artools::arfs::DriveReader> reader;
  // Buffer directory for lazily-fetched file data.
  std::filesystem::path bufferDir;
  // Guards the buffer cache.
  std::mutex mutex;
  // Maps a file id to its cached buffer path (empty if not yet fetched).
  std::map<std::string, std::string> fileCache;
  // Pending upload data for files being copied in (path -> bytes).
  std::map<std::string, std::vector<char>> pendingUploads;
};

} // namespace artools::arfuse
