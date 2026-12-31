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

#include "arfs/DriveKeyVersions.h"

#include <cstring>
#include <stdexcept>

#include <rapidjson/document.h>

#include "arfs/UUID.h"
#include "crypto/aesgcm.h"
#include "crypto/argon2id_v1.h"
#include "crypto/base64url.h"
#include "crypto/hkdf.h"

namespace artools {
namespace arfs {

namespace {

// Appends a string's bytes to a binary container.
void appendString(DriveKeyVersions::BinaryContainer_t &out,
                  const std::string &s) {
  out.insert(out.end(), s.begin(), s.end());
}

// Appends a UUID's 16 raw bytes to a binary container.
void appendUuid(DriveKeyVersions::BinaryContainer_t &out,
                const std::string &uuid) {
  auto bytes = artools::arfs::UUID::toBytes(uuid);
  out.insert(out.end(), bytes.begin(), bytes.end());
}

} // namespace

DriveKeyVersions::BinaryContainer_t DriveKeyVersions::deriveKey(
    const types::Password &password, const types::OwnerAddress &ownerAddress,
    const BinaryContainer_t &signature, const types::DriveId &driveId,
    const types::DriveKeyId &driveKeyId) {
  // stretched = Argon2id(password, salt, m=65536KiB, t=3, p=1), 32 bytes.
  auto stretched = artools::crypto::Argon2idV1::stretch(password, ownerAddress);

  // ikm = stretched || signature.
  BinaryContainer_t ikm;
  ikm.reserve(stretched.size() + signature.size());
  ikm.insert(ikm.end(), stretched.begin(), stretched.end());
  ikm.insert(ikm.end(), signature.begin(), signature.end());

  // K = HKDF-SHA256(ikm, salt=32×0,
  //                 info="ArDrive drive key version argon2id-v1" ||
  //                 Drive-Id-16B || Drive-Key-Id-16B).
  BinaryContainer_t salt32(32, 0);
  const std::string kInfoPrefix = "ArDrive drive key version argon2id-v1";
  BinaryContainer_t info(kInfoPrefix.begin(), kInfoPrefix.end());
  appendUuid(info, driveId.str());
  appendUuid(info, driveKeyId.str());

  return artools::crypto::HKDF::derive(ikm, salt32, info, 32);
}

DriveKeyRecord DriveKeyVersions::decryptRecord(
    const BinaryContainer_t &key, const types::CipherIv &cipherIv,
    const types::DriveId &driveId, const types::DriveKeyId &driveKeyId,
    const BinaryContainer_t &data) {
  if (data.size() > kMaxRecordSize)
    throw std::runtime_error("DriveKeyVersions: record data exceeds 1 MiB");

  // recordKey = HKDF-SHA256(ikm = K, salt = 32×0,
  //                         info = "ArDrive drive key record v1").
  BinaryContainer_t salt32(32, 0);
  const std::string kRecordInfo = "ArDrive drive key record v1";
  BinaryContainer_t recordInfo(kRecordInfo.begin(), kRecordInfo.end());
  auto recordKey = artools::crypto::HKDF::derive(key, salt32, recordInfo, 32);

  // AAD = "ArDrive drive key record v1" || Drive-Id-16B || Drive-Key-Id-16B.
  BinaryContainer_t aad(kRecordInfo.begin(), kRecordInfo.end());
  appendUuid(aad, driveId.str());
  appendUuid(aad, driveKeyId.str());

  // Decode the IV.
  artools::crypto::BASE64url::CodingDataType ivBytes;
  artools::crypto::BASE64url::decode(cipherIv.str(), ivBytes);

  // Decrypt: plain = length(4B BE) || JSON || zeros.
  std::string plain = artools::crypto::AESGCM::decryptWithAad(
      recordKey, ivBytes, aad, data);
  if (plain.size() < 4)
    throw std::runtime_error("DriveKeyVersions: record too short");

  // Read the 4-byte big-endian JSON length.
  std::uint32_t jsonLen = (static_cast<std::uint8_t>(plain[0]) << 24) |
                          (static_cast<std::uint8_t>(plain[1]) << 16) |
                          (static_cast<std::uint8_t>(plain[2]) << 8) |
                          static_cast<std::uint8_t>(plain[3]);
  if (jsonLen > plain.size() - 4)
    throw std::runtime_error("DriveKeyVersions: invalid record length");

  std::string json = plain.substr(4, jsonLen);

  // Parse the JSON record.
  rapidjson::Document doc;
  if (doc.Parse(json.c_str()).HasParseError() || !doc.IsObject())
    throw std::runtime_error("DriveKeyVersions: invalid record JSON");

  DriveKeyRecord record;
  if (doc.HasMember("driveId") && doc["driveId"].IsString())
    record.driveId = doc["driveId"].GetString();
  if (doc.HasMember("keyId") && doc["keyId"].IsString())
    record.keyId = doc["keyId"].GetString();

  if (doc.HasMember("keys") && doc["keys"].IsArray()) {
    for (auto &k : doc["keys"].GetArray()) {
      if (!k.IsObject()) continue;
      DriveKeyEntry entry;
      if (k.HasMember("id") && k["id"].IsString())
        entry.id = k["id"].GetString();
      if (k.HasMember("key") && k["key"].IsString())
        entry.key = k["key"].GetString();
      if (!entry.id.empty() && !entry.key.empty())
        record.keys.push_back(std::move(entry));
    }
  }

  return record;
}

} // namespace arfs
} // namespace artools
