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

#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace artools {
namespace arfs {

/**
 * @brief A single ArFS entity revision as returned by the gateway.
 *
 * ArFS is append-only: every change to an entity is a new transaction with the
 * same UUID. A revision bundles the transaction's tags, its block height and
 * timestamp, and its metadata JSON (decrypted where applicable).
 */
struct EntityRevision {
  // Transaction id of this revision.
  std::string txId;
  // Block height of the transaction (orders revisions).
  std::uint64_t blockHeight = 0;
  // Block timestamp of the transaction (unix seconds).
  std::uint64_t timestamp = 0;
  // The entity's tags (name/value pairs).
  std::vector<std::pair<std::string, std::string>> tags;
  // The metadata JSON (plaintext for public drives, decrypted for private).
  std::string metadataJson;
};

} // namespace arfs
} // namespace artools
