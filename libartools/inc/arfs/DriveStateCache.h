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

namespace artools {
namespace arfs {

/**
 * @brief A persistent cache of a drive's current state.
 *
 * Serializes a DriveState (the drive entity, its folders and files) to and
 * from a JSON file. This lets a client persist the result of a sync across
 * runs, so a later sync can start from the cached state instead of re-fetching
 * the whole drive.
 */
class DriveStateCache {
public:
  /**
   * @brief Serializes a drive state to a JSON string.
   *
   * @param state the drive state
   * @return      the JSON string
   */
  static std::string toJson(const DriveState &state);

  /**
   * @brief Parses a drive state from a JSON string produced by toJson().
   *
   * @param json the JSON string
   * @return     the parsed drive state
   */
  static DriveState fromJson(const std::string &json);

  /**
   * @brief Saves a drive state to a file.
   *
   * The file is serialized across processes with an exclusive flock, written
   * atomically (temp file + rename) and created with owner-only permissions
   * (0600).
   *
   * @param path  the file path
   * @param state the drive state
   * @throws std::runtime_error if the file cannot be written
   */
  static void save(const std::string &path, const DriveState &state);

  /**
   * @brief Saves a drive state to a file, encrypted with a password.
   *
   * The JSON is encrypted with AES-256-GCM under a key derived from the
   * password (Argon2id + HKDF-SHA256). This protects the plaintext metadata
   * of a private drive at rest. The file is written atomically with
   * owner-only permissions (0600).
   *
   * @param path     the file path
   * @param state    the drive state
   * @param password the password used to derive the encryption key
   * @throws std::runtime_error if the file cannot be written
   */
  static void save(const std::string &path, const DriveState &state,
                   const std::string &password);

  /**
   * @brief Loads a drive state from a file.
   *
   * If the file does not exist or is malformed, an empty drive state is
   * returned.
   *
   * @param path the file path
   * @return     the loaded drive state
   */
  static DriveState load(const std::string &path);

  /**
   * @brief Loads a drive state from an encrypted file.
   *
   * Decrypts the file with a key derived from the password. If the file does
   * not exist, is malformed, or the password is wrong, an empty drive state
   * is returned.
   *
   * @param path     the file path
   * @param password the password used to derive the encryption key
   * @return         the loaded drive state
   */
  static DriveState load(const types::CachePath &path,
                         const types::Password &password);
};

} // namespace arfs
} // namespace artools
