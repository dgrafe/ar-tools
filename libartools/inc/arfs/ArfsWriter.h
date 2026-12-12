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

#include "arfs/DataItem.h"
#include "arfs/TurboUpload.h"
#include "crypto/pem.h"
#include "types.h"

namespace artools {
namespace arfs {

/**
 * @brief Writes ArFS entities (drives, folders, files) to Arweave via Turbo.
 *
 * Builds the ArFS metadata JSON, encrypts it for private drives, wraps it in
 * an ANS-104 DataItem and uploads it to a Turbo upload service.
 */
class ArfsWriter {
public:
  using BinaryContainer_t = artools::types::BinaryContainer_t;

  /**
   * @brief Constructs a writer against the default (production) Turbo endpoint.
   */
  ArfsWriter();

  /**
   * @brief Constructs a writer against a custom Turbo endpoint.
   *
   * @param host the upload service hostname
   * @param port the upload service port as a string
   */
  ArfsWriter(const std::string &host, const std::string &port);

  /**
   * @brief Creates a new drive (Drive entity + Root Folder entity).
   *
   * Builds the Drive and Root Folder metadata, encrypts them for a private
   * drive, wraps each in an ANS-104 DataItem and uploads both to Turbo.
   *
   * @param wallet   the owning wallet
   * @param name     the drive name (also the root folder name)
   * @param isPrivate whether the drive is private
   * @param password the drive password (required for private drives)
   * @return         the new Drive-Id
   * @throws std::runtime_error if signing or upload fails
   */
  std::string createDrive(const artools::crypto::PEM &wallet,
                          const std::string &name, bool isPrivate,
                          const std::string &password);

private:
  TurboUpload _upload;
};

} // namespace arfs
} // namespace artools
