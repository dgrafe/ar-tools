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

#include "types.h"
#include "arfs/DriveReader.h"
#include "crypto/pem.h"

namespace artools {
namespace arfs {

/**
 * @brief Loads a drive's state, using the local caches when available.
 *
 * Shared by the CLI tools (ar-drive, ar-fuse) so they reuse the same
 * drive-state and snapshot caches instead of duplicating the logic.
 *
 * The drive-state cache (~/.ar-tools/cache/<drive-id>.json) is consulted
 * first; if it holds a state, that is returned immediately. Otherwise the
 * state is fetched fresh from the gateway, seeded from the snapshot cache
 * (~/.ar-tools/cache/<drive-id>.snapshot.json) so only the transactions after
 * the snapshot's Block-End are fetched. When @p sync is true, the freshly
 * fetched state is written back to the drive-state cache (a private drive's
 * cache is encrypted with the drive password).
 *
 * @param wallet   the owning wallet (may be null for public drives)
 * @param host     the gateway host
 * @param port     the gateway port
 * @param driveId  the drive's UUID
 * @param password the drive password (for private drives)
 * @param cacheDir the directory holding the drive-state and snapshot caches
 * @param sync     whether to write the freshly-fetched state back to the
 *                 drive-state cache
 * @param stateCachePath optional custom drive-state cache path; when empty,
 *                 the default <cacheDir>/<drive-id>.json is used
 * @return         the drive state
 * @throws std::runtime_error if the GraphQL request fails
 */
DriveState loadOrSyncDrive(const artools::crypto::PEM *wallet,
                           const types::Host &host, const types::Port &port,
                           const types::DriveId &driveId,
                           const types::Password &password,
                           const types::CacheDir &cacheDir, bool sync,
                           const types::CachePath &stateCachePath = "");

} // namespace arfs
} // namespace artools
