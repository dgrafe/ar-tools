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
#include "crypto/pem.h"
#include "types.h"

namespace artools {
namespace arfs {

/**
 * @brief Uploads ANS-104 DataItems to a Turbo upload service.
 *
 * Turbo (https://upload.ardrive.io) accepts ANS-104 DataItems and bundles
 * them permanently onto Arweave. Small uploads (up to ~105 KiB) are free
 * under the free-tier allowance.
 */
class TurboUpload {
public:
  using BinaryContainer_t = artools::types::BinaryContainer_t;

  // Turbo production upload endpoint.
  static constexpr const char *kUploadHost = "upload.ardrive.io";
  static constexpr const char *kUploadPort = "443";

  /**
   * @brief Constructs an uploader against the default (production) endpoint.
   */
  TurboUpload();

  /**
   * @brief Constructs an uploader against a custom endpoint.
   *
   * @param host the upload service hostname
   * @param port the upload service port as a string
   */
  TurboUpload(const std::string &host, const std::string &port);

  /**
   * @brief Uploads a signed DataItem to Turbo.
   *
   * POST /v1/tx with the binary DataItem bytes as the body.
   *
   * @param item the signed DataItem
   * @return     the DataItem id (base64url)
   * @throws std::runtime_error if the upload fails
   */
  std::string upload(const DataItem &item);

  /**
   * @brief Builds, signs and uploads a DataItem.
   *
   * @param wallet the signing wallet
   * @param data   the data bytes
   * @param tags   the tags
   * @return       the DataItem id (base64url)
   * @throws std::runtime_error if signing or upload fails
   */
  std::string upload(const artools::crypto::PEM &wallet,
                     const BinaryContainer_t &data,
                     const std::vector<DataItem::Tag> &tags);

private:
  std::string _host;
  std::string _port;
};

} // namespace arfs
} // namespace artools
