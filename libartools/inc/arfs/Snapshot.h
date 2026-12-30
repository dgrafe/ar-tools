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
#include <map>
#include <string>
#include <vector>

#include "Error.h"
#include "arfs/Revisions.h"

namespace artools {
namespace arfs {

/**
 * @brief A single entry inside a snapshot's txSnapshots array.
 *
 * Each txSnapshot carries the GQL node of one ArFS transaction (its id, block
 * height/timestamp and tags) together with the correlated metadata JSON. The
 * metadata JSON is a string (not an object) and may be null for an entry that
 * has no metadata body.
 */
struct SnapshotEntry {
  // The transaction id (from gqlNode.id).
  std::string txId;
  // Block height of the transaction (from gqlNode.block.height).
  std::uint64_t blockHeight = 0;
  // Block timestamp of the transaction (from gqlNode.block.timestamp).
  std::uint64_t timestamp = 0;
  // The entity's tags (from gqlNode.tags).
  std::vector<std::pair<std::string, std::string>> tags;
  // The correlated metadata JSON (from jsonMetadata), or empty when null.
  std::string metadataJson;
};

/**
 * @brief A parsed ArFS snapshot.
 *
 * A snapshot is a single transaction tagged Entity-Type=snapshot whose data is
 * a JSON object with a txSnapshots array. It rolls up a drive's metadata over
 * a block range so a client can reconstitute the drive state faster.
 *
 * See https://docs.ar.io/build/advanced/arfs/entity-types/#snapshot
 */
struct Snapshot {
  // UUID of this snapshot entity.
  std::string snapshotId;
  // The drive this snapshot is associated with.
  std::string driveId;
  // Minimum block height searched for this snapshot.
  std::uint64_t blockStart = 0;
  // Maximum block height searched for this snapshot.
  std::uint64_t blockEnd = 0;
  // First block in which transaction data was found.
  std::uint64_t dataStart = 0;
  // Last block in which transaction data was found.
  std::uint64_t dataEnd = 0;
  // Unix time (seconds) of the snapshot transaction.
  std::uint64_t unixTime = 0;
  // The rolled-up entity entries.
  std::vector<SnapshotEntry> entries;
};

/**
 * @brief Parses ArFS snapshot data and holds snapshots in memory.
 *
 * Phase 4 of the ArFS implementation plan. This class parses a snapshot's JSON
 * data body into a Snapshot struct and keeps parsed snapshots in an in-memory
 * cache (no persistence). The cache lets a DriveReader skip re-fetching the
 * transactions a snapshot already covers.
 */
class SnapshotParser {
public:
  /**
   * @brief Parses a snapshot's JSON data body.
   *
   * The data body is a JSON object with a txSnapshots array. Each entry has a
   * gqlNode (id, block, tags) and a jsonMetadata string (or null).
   *
   * @param json the snapshot data JSON
   * @return     the parsed snapshot or a Parse error if the JSON is invalid
   *             or malformed
   */
  static Result<Snapshot> parse(const std::string &json);

  /**
   * @brief Converts a snapshot's entries into entity revisions.
   *
   * Each SnapshotEntry becomes an EntityRevision with its metadata JSON
   * pre-filled, so a DriveReader can feed them straight into buildState()
   * without re-fetching the transactions.
   *
   * @param snapshot the parsed snapshot
   * @return         the entity revisions
   */
  static std::vector<EntityRevision> toRevisions(const Snapshot &snapshot);
};

/**
 * @brief An in-memory cache of parsed snapshots, keyed by drive.
 *
 * Holds the newest snapshot per drive in memory. A DriveReader consults the
 * cache before querying the gateway. The cache can be persisted to and loaded
 * from a JSON file so a client can sync a drive incrementally across runs.
 */
class SnapshotCache {
public:
  /**
   * @brief Stores a snapshot for its drive, keeping only the newest.
   *
   * A snapshot is newer if its blockEnd is higher (or, on a tie, its unixTime
   * is higher).
   *
   * @param snapshot the snapshot to store
   */
  void put(const Snapshot &snapshot);

  /**
   * @brief Retrieves the newest cached snapshot for a drive.
   *
   * @param driveId the drive's UUID
   * @return        the newest snapshot, or nullptr if none is cached
   */
  const Snapshot *get(const std::string &driveId) const;

  /**
   * @brief Removes the cached snapshot for a drive.
   *
   * @param driveId the drive's UUID
   */
  void remove(const std::string &driveId);

  /**
   * @brief Clears the whole cache.
   */
  void clear();

  /**
   * @brief Returns the number of cached snapshots.
   */
  std::size_t size() const;

  /**
   * @brief Serializes the whole cache to a JSON string.
   *
   * The JSON is an object keyed by drive id, each value a snapshot with its
   * metadata and entries. This is the inverse of load().
   *
   * @return the JSON string
   */
  std::string toJson() const;

  /**
   * @brief Loads the cache from a JSON string produced by toJson().
   *
   * Replaces the current contents. Malformed entries are skipped.
   *
   * @param json the JSON string
   */
  void fromJson(const std::string &json);

  /**
   * @brief Saves the cache to a file.
   *
   * The file is serialized across processes with an exclusive flock, written
   * atomically (temp file + rename) and created with owner-only permissions
   * (0600).
   *
   * @param path the file path
   * @throws std::runtime_error if the file cannot be written
   */
  void save(const std::string &path) const;

  /**
   * @brief Loads the cache from a file.
   *
   * If the file does not exist or is malformed, the cache is left empty.
   *
   * @param path the file path
   */
  void load(const std::string &path);

private:
  std::map<std::string, Snapshot> _snapshots;
};

} // namespace arfs
} // namespace artools
