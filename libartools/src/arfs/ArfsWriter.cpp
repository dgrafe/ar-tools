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

#include "arfs/ArfsWriter.h"

#include <ctime>
#include <stdexcept>

#include <openssl/rand.h>

#include "arfs/DriveKey.h"
#include "arfs/Metadata.h"
#include "arfs/Tags.h"
#include "arfs/UUID.h"
#include "crypto/aesgcm.h"
#include "crypto/base64url.h"

namespace artools {
namespace arfs {

namespace {

// Returns the current Unix time in seconds.
std::uint64_t unixTime() {
  return static_cast<std::uint64_t>(std::time(nullptr));
}

// Generates a random 12-byte GCM IV and returns it base64url-encoded.
std::string randomIv() {
  artools::crypto::AESGCM::BinaryContainer_t iv(12);
  if (RAND_bytes(iv.data(), static_cast<int>(iv.size())) != 1)
    throw std::runtime_error("ArfsWriter: RAND_bytes failed");
  std::string ivB64;
  artools::crypto::BASE64url::encode(
      artools::crypto::BASE64url::CodingDataType(iv.begin(), iv.end()), ivB64);
  return ivB64;
}

// Encrypts a plaintext with AES-256-GCM under the given key and IV.
std::string encrypt(const artools::crypto::HKDF::BinaryContainer_t &key,
                    const std::string &ivB64, const std::string &plaintext) {
  artools::crypto::BASE64url::CodingDataType ivBytes;
  artools::crypto::BASE64url::decode(ivB64, ivBytes);
  artools::crypto::AESGCM::BinaryContainer_t plain(plaintext.begin(),
                                                   plaintext.end());
  auto cipher = artools::crypto::AESGCM::encrypt(key, ivBytes, plain);
  return std::string(cipher.begin(), cipher.end());
}

} // namespace

ArfsWriter::ArfsWriter() = default;

ArfsWriter::ArfsWriter(const std::string &host, const std::string &port)
    : _upload(host, port) {}

std::string ArfsWriter::createDrive(const artools::crypto::PEM &wallet,
                                    const std::string &name, bool isPrivate,
                                    const std::string &password) {
  // 1. Generate the Drive-Id and Root-Folder-Id.
  std::string driveId = UUID::v4();
  std::string rootFolderId = UUID::v4();

  // 2. Build the Drive metadata JSON.
  DriveEntity drive;
  drive.driveId = driveId;
  drive.name = name;
  drive.rootFolderId = rootFolderId;
  drive.privacy = isPrivate ? tags::kPrivacyPrivate : tags::kPrivacyPublic;
  std::string driveJson = Metadata::driveToJson(drive);

  // 3. Build the Root Folder metadata JSON.
  FolderEntity folder;
  folder.folderId = rootFolderId;
  folder.driveId = driveId;
  folder.name = name;
  std::string folderJson = Metadata::folderToJson(folder);

  // 4. Prepare the tags and data for each entity.
  std::vector<DataItem::Tag> driveTags = {
      {tags::kArfs, tags::kArfsVersion},
      {tags::kContentType, tags::kContentTypeJson},
      {tags::kDriveId, driveId},
      {tags::kDrivePrivacy, drive.privacy},
      {tags::kEntityType, tags::kEntityDrive},
      {tags::kUnixTime, std::to_string(unixTime())},
  };
  std::vector<DataItem::Tag> folderTags = {
      {tags::kArfs, tags::kArfsVersion},
      {tags::kContentType, tags::kContentTypeJson},
      {tags::kDriveId, driveId},
      {tags::kEntityType, tags::kEntityFolder},
      {tags::kFolderId, rootFolderId},
      {tags::kUnixTime, std::to_string(unixTime())},
  };

  std::string driveData = driveJson;
  std::string folderData = folderJson;

  // 5. For a private drive, derive the drive key and encrypt both metadata
  //    JSONs with AES-256-GCM.
  if (isPrivate) {
    if (password.empty())
      throw std::runtime_error("ArfsWriter: private drive needs a password");

    // Derive the drive key (Signature-Type 2, HKDF).
    auto driveKeys = deriveDriveKeys(wallet, driveId, tags::kSignatureType2,
                                     "", password);
    if (driveKeys.empty())
      throw std::runtime_error("ArfsWriter: drive key derivation failed");
    const auto &driveKey = driveKeys[0];

    // Encrypt the drive metadata.
    std::string driveIv = randomIv();
    driveData = encrypt(driveKey, driveIv, driveJson);
    driveTags.push_back({tags::kCipher, tags::kCipherAes256Gcm});
    driveTags.push_back({tags::kCipherIv, driveIv});
    driveTags.push_back({tags::kDriveAuthMode, "password"});
    driveTags.push_back({tags::kSignatureType, tags::kSignatureType2});
    // Encrypted metadata is binary.
    for (auto &t : driveTags)
      if (t.first == tags::kContentType) t.second = tags::kContentTypeOctetStream;

    // Encrypt the root folder metadata.
    std::string folderIv = randomIv();
    folderData = encrypt(driveKey, folderIv, folderJson);
    folderTags.push_back({tags::kCipher, tags::kCipherAes256Gcm});
    folderTags.push_back({tags::kCipherIv, folderIv});
    for (auto &t : folderTags)
      if (t.first == tags::kContentType) t.second = tags::kContentTypeOctetStream;
  }

  // 6. Wrap each entity in a DataItem and upload to Turbo.
  DataItem::BinaryContainer_t driveDataBytes(driveData.begin(),
                                             driveData.end());
  DataItem::BinaryContainer_t folderDataBytes(folderData.begin(),
                                              folderData.end());
  _upload.upload(wallet, driveDataBytes, driveTags);
  _upload.upload(wallet, folderDataBytes, folderTags);

  return driveId;
}

} // namespace arfs
} // namespace artools
