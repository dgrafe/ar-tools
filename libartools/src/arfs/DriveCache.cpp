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

#include "arfs/DriveCache.h"

#include <filesystem>

#include "arfs/DriveStateCache.h"
#include "arfs/Snapshot.h"

namespace artools {
namespace arfs {

namespace {

// Resolves to <cacheDir>/<drive-id>.json.
std::string defaultStateCachePath(const std::string &cacheDir,
                                  const std::string &driveId) {
  return (std::filesystem::path(cacheDir) / (driveId + ".json")).string();
}

// Resolves to <cacheDir>/<drive-id>.snapshot.json.
std::string snapshotCachePath(const std::string &cacheDir,
                              const std::string &driveId) {
  return (std::filesystem::path(cacheDir) / (driveId + ".snapshot.json"))
      .string();
}

} // namespace

DriveState loadOrSyncDrive(const artools::crypto::PEM *wallet,
                           const types::Host &host, const types::Port &port,
                           const types::DriveId &driveId,
                           const types::Password &password,
                           const types::CacheDir &cacheDir, bool sync,
                           const types::CachePath &stateCachePath) {
  const std::string &driveIdStr = driveId.str();
  const std::string &passwordStr = password.str();
  const std::string &cacheDirStr = cacheDir.str();
  const std::string &stateCachePathStr = stateCachePath.str();

  // Resolve the drive-state cache path (custom or default).
  std::string statePath =
      stateCachePathStr.empty()
          ? defaultStateCachePath(cacheDirStr, driveIdStr)
          : stateCachePathStr;

  // Try the drive-state cache first. A private drive's cache is encrypted
  // with the drive password, so pass it through when present. When sync is
  // requested, skip the cache and always fetch fresh from the gateway so the
  // cache reflects the latest on-chain state.
  DriveStateCache stateCache;
  auto state = stateCache.load(statePath, passwordStr);
  if (!sync && !state.drive.driveId.empty()) return state;

  // No cached state: fetch fresh from the gateway. Load the persisted
  // snapshot cache so the drive's history is seeded from a snapshot (if one
  // exists) and only the transactions after its Block-End are fetched.
  DriveReader reader;
  if (wallet)
    reader = DriveReader(*wallet, host, port);
  else
    reader = DriveReader(host, port);

  std::string snapPath = snapshotCachePath(cacheDirStr, driveIdStr);
  std::filesystem::create_directories(
      std::filesystem::path(snapPath).parent_path());
  SnapshotCache snapshotCache;
  snapshotCache.load(snapPath);
  state = reader.readDrive(&snapshotCache, driveIdStr, passwordStr);
  snapshotCache.save(snapPath);

  // Optionally persist the freshly-fetched state to the drive-state cache so
  // the next read is served from disk. A private drive's cache is encrypted
  // with the drive password so its metadata is not stored in plaintext.
  if (sync) {
    std::filesystem::create_directories(
        std::filesystem::path(statePath).parent_path());
    if (!state.drive.cipher.empty() && !passwordStr.empty())
      stateCache.save(statePath, state, passwordStr);
    else
      stateCache.save(statePath, state);
  }

  return state;
}

} // namespace arfs
} // namespace artools
