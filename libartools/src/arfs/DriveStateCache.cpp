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

#include "arfs/DriveStateCache.h"

#include <cstdio>
#include <filesystem>
#include <fstream>
#include <stdexcept>

#include <rapidjson/document.h>
#include <rapidjson/stringbuffer.h>
#include <rapidjson/writer.h>

#include <openssl/rand.h>

#include "crypto/aesgcm.h"
#include "crypto/base64url.h"
#include "crypto/hkdf.h"

namespace artools {
namespace arfs {

namespace {

// Derives a 32-byte cache encryption key from a password.
artools::crypto::HKDF::BinaryContainer_t cacheKey(
    const std::string &password) {
  // HKDF-SHA256 with the password as input key material and a fixed salt and
  // info string. (Argon2id is not used here because its salt is derived from
  // an Arweave owner address, which is not available in the cache layer.)
  artools::crypto::HKDF::BinaryContainer_t salt32(32, 0);
  const std::string kInfo = "ar-tools drive state cache v1";
  artools::crypto::HKDF::BinaryContainer_t info(kInfo.begin(), kInfo.end());
  artools::crypto::HKDF::BinaryContainer_t ikm(password.begin(),
                                               password.end());
  return artools::crypto::HKDF::derive(ikm, salt32, info, 32);
}

// Adds a string member to a JSON object.
void addString(rapidjson::Document &doc, rapidjson::Value &obj,
               const char *name, const std::string &value) {
  rapidjson::Document::AllocatorType &alloc = doc.GetAllocator();
  obj.AddMember(rapidjson::Value(name, alloc),
                rapidjson::Value(value.c_str(), alloc), alloc);
}

// Adds a uint64 member to a JSON object.
void addUint64(rapidjson::Document &doc, rapidjson::Value &obj,
               const char *name, std::uint64_t value) {
  rapidjson::Document::AllocatorType &alloc = doc.GetAllocator();
  obj.AddMember(rapidjson::Value(name, alloc), rapidjson::Value(value), alloc);
}

// Adds a bool member to a JSON object.
void addBool(rapidjson::Document &doc, rapidjson::Value &obj, const char *name,
             bool value) {
  rapidjson::Document::AllocatorType &alloc = doc.GetAllocator();
  obj.AddMember(rapidjson::Value(name, alloc), rapidjson::Value(value), alloc);
}

// Reads an optional string field.
std::string optString(const rapidjson::Value &obj, const char *name) {
  if (obj.HasMember(name) && obj[name].IsString()) return obj[name].GetString();
  return "";
}

// Reads an optional uint64 field.
std::uint64_t optUint64(const rapidjson::Value &obj, const char *name) {
  if (obj.HasMember(name) && obj[name].IsUint64()) return obj[name].GetUint64();
  return 0;
}

// Reads an optional bool field.
bool optBool(const rapidjson::Value &obj, const char *name) {
  if (obj.HasMember(name) && obj[name].IsBool()) return obj[name].GetBool();
  return false;
}

// Serializes a DriveEntity into a JSON object.
void driveToJson(rapidjson::Document &doc, rapidjson::Value &obj,
                 const DriveEntity &d) {
  addString(doc, obj, "driveId", d.driveId);
  addString(doc, obj, "privacy", d.privacy);
  addString(doc, obj, "name", d.name);
  addString(doc, obj, "rootFolderId", d.rootFolderId);
  addBool(doc, obj, "isHidden", d.isHidden);
  addString(doc, obj, "cipher", d.cipher);
  addString(doc, obj, "cipherIv", d.cipherIv);
  addString(doc, obj, "driveAuthMode", d.driveAuthMode);
  addString(doc, obj, "signatureType", d.signatureType);
  addString(doc, obj, "driveKeyDerivation", d.driveKeyDerivation);
  addString(doc, obj, "driveKeyId", d.driveKeyId);
  addUint64(doc, obj, "unixTime", d.unixTime);
}

// Parses a DriveEntity from a JSON object.
DriveEntity driveFromJson(const rapidjson::Value &obj) {
  DriveEntity d;
  d.driveId = optString(obj, "driveId");
  d.privacy = optString(obj, "privacy");
  d.name = optString(obj, "name");
  d.rootFolderId = optString(obj, "rootFolderId");
  d.isHidden = optBool(obj, "isHidden");
  d.cipher = optString(obj, "cipher");
  d.cipherIv = optString(obj, "cipherIv");
  d.driveAuthMode = optString(obj, "driveAuthMode");
  d.signatureType = optString(obj, "signatureType");
  d.driveKeyDerivation = optString(obj, "driveKeyDerivation");
  d.driveKeyId = optString(obj, "driveKeyId");
  d.unixTime = optUint64(obj, "unixTime");
  return d;
}

// Serializes a FolderEntity into a JSON object.
void folderToJson(rapidjson::Document &doc, rapidjson::Value &obj,
                  const FolderEntity &f) {
  addString(doc, obj, "folderId", f.folderId);
  addString(doc, obj, "driveId", f.driveId);
  addString(doc, obj, "parentFolderId", f.parentFolderId);
  addString(doc, obj, "name", f.name);
  addBool(doc, obj, "isHidden", f.isHidden);
  addString(doc, obj, "cipher", f.cipher);
  addString(doc, obj, "cipherIv", f.cipherIv);
  addUint64(doc, obj, "unixTime", f.unixTime);
}

// Parses a FolderEntity from a JSON object.
FolderEntity folderFromJson(const rapidjson::Value &obj) {
  FolderEntity f;
  f.folderId = optString(obj, "folderId");
  f.driveId = optString(obj, "driveId");
  f.parentFolderId = optString(obj, "parentFolderId");
  f.name = optString(obj, "name");
  f.isHidden = optBool(obj, "isHidden");
  f.cipher = optString(obj, "cipher");
  f.cipherIv = optString(obj, "cipherIv");
  f.unixTime = optUint64(obj, "unixTime");
  return f;
}

// Serializes a FileEntity into a JSON object.
void fileToJson(rapidjson::Document &doc, rapidjson::Value &obj,
                const FileEntity &f) {
  addString(doc, obj, "fileId", f.fileId);
  addString(doc, obj, "driveId", f.driveId);
  addString(doc, obj, "parentFolderId", f.parentFolderId);
  addString(doc, obj, "name", f.name);
  addUint64(doc, obj, "size", f.size);
  addUint64(doc, obj, "lastModifiedDate", f.lastModifiedDate);
  addString(doc, obj, "dataTxId", f.dataTxId);
  addString(doc, obj, "dataContentType", f.dataContentType);
  addBool(doc, obj, "isHidden", f.isHidden);
  addString(doc, obj, "pinnedDataOwner", f.pinnedDataOwner);
  addString(doc, obj, "dataContentEncoding", f.dataContentEncoding);
  addString(doc, obj, "dataKey", f.dataKey);
  addString(doc, obj, "cipher", f.cipher);
  addString(doc, obj, "cipherIv", f.cipherIv);
  addUint64(doc, obj, "unixTime", f.unixTime);
}

// Parses a FileEntity from a JSON object.
FileEntity fileFromJson(const rapidjson::Value &obj) {
  FileEntity f;
  f.fileId = optString(obj, "fileId");
  f.driveId = optString(obj, "driveId");
  f.parentFolderId = optString(obj, "parentFolderId");
  f.name = optString(obj, "name");
  f.size = optUint64(obj, "size");
  f.lastModifiedDate = optUint64(obj, "lastModifiedDate");
  f.dataTxId = optString(obj, "dataTxId");
  f.dataContentType = optString(obj, "dataContentType");
  f.isHidden = optBool(obj, "isHidden");
  f.pinnedDataOwner = optString(obj, "pinnedDataOwner");
  f.dataContentEncoding = optString(obj, "dataContentEncoding");
  f.dataKey = optString(obj, "dataKey");
  f.cipher = optString(obj, "cipher");
  f.cipherIv = optString(obj, "cipherIv");
  f.unixTime = optUint64(obj, "unixTime");
  return f;
}

} // namespace

std::string DriveStateCache::toJson(const DriveState &state) {
  rapidjson::Document doc;
  doc.SetObject();
  rapidjson::Document::AllocatorType &alloc = doc.GetAllocator();

  // Drive entity.
  rapidjson::Value driveObj(rapidjson::kObjectType);
  driveToJson(doc, driveObj, state.drive);
  doc.AddMember("drive", driveObj, alloc);

  // Folders keyed by folder id.
  rapidjson::Value folders(rapidjson::kObjectType);
  for (const auto &[id, folder] : state.folders) {
    rapidjson::Value f(rapidjson::kObjectType);
    folderToJson(doc, f, folder);
    folders.AddMember(rapidjson::Value(id.c_str(), alloc), f, alloc);
  }
  doc.AddMember("folders", folders, alloc);

  // Files keyed by file id.
  rapidjson::Value files(rapidjson::kObjectType);
  for (const auto &[id, file] : state.files) {
    rapidjson::Value f(rapidjson::kObjectType);
    fileToJson(doc, f, file);
    files.AddMember(rapidjson::Value(id.c_str(), alloc), f, alloc);
  }
  doc.AddMember("files", files, alloc);

  rapidjson::StringBuffer buffer;
  rapidjson::Writer<rapidjson::StringBuffer> writer(buffer);
  doc.Accept(writer);
  return buffer.GetString();
}

DriveState DriveStateCache::fromJson(const std::string &json) {
  DriveState state;
  rapidjson::Document doc;
  if (doc.Parse(json.c_str()).HasParseError() || !doc.IsObject()) return state;

  if (doc.HasMember("drive") && doc["drive"].IsObject())
    state.drive = driveFromJson(doc["drive"]);

  if (doc.HasMember("folders") && doc["folders"].IsObject()) {
    for (auto it = doc["folders"].MemberBegin();
         it != doc["folders"].MemberEnd(); ++it) {
      if (it->value.IsObject())
        state.folders[it->name.GetString()] = folderFromJson(it->value);
    }
  }

  if (doc.HasMember("files") && doc["files"].IsObject()) {
    for (auto it = doc["files"].MemberBegin(); it != doc["files"].MemberEnd();
         ++it) {
      if (it->value.IsObject())
        state.files[it->name.GetString()] = fileFromJson(it->value);
    }
  }

  return state;
}

void DriveStateCache::save(const std::string &path, const DriveState &state) {
  save(path, state, "");
}

void DriveStateCache::save(const std::string &path, const DriveState &state,
                           const std::string &password) {
  // Serialize the state. When a password is given, encrypt the JSON with
  // AES-256-GCM so private drive metadata is not stored in plaintext.
  std::string json = toJson(state);
  std::string payload = json;
  if (!password.empty()) {
    auto key = cacheKey(password);
    // Use a random 12-byte IV and prepend it to the ciphertext.
    artools::crypto::AESGCM::BinaryContainer_t iv(12);
    if (RAND_bytes(iv.data(), static_cast<int>(iv.size())) != 1)
      throw std::runtime_error("DriveStateCache: RAND_bytes failed");
    artools::crypto::AESGCM::BinaryContainer_t plain(json.begin(),
                                                     json.end());
    auto cipher = artools::crypto::AESGCM::encrypt(key, iv, plain);
    // Format: IV (12 bytes) || ciphertext || tag (16 bytes).
    payload.assign(iv.begin(), iv.end());
    payload.append(cipher.begin(), cipher.end());
  }

  // Write atomically: write to a temporary file in the same directory, then
  // rename it over the target. This avoids a partially-written cache file if
  // the process is interrupted. The cache may hold private drive metadata
  // (names, ids), so the file is created with owner-only permissions (0600).
  std::filesystem::path target(path);
  std::filesystem::path tmp = target;
  tmp += ".tmp";

  {
    std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
    if (!out)
      throw std::runtime_error("DriveStateCache: cannot open file: " +
                               tmp.string());
    out.write(payload.data(), static_cast<std::streamsize>(payload.size()));
    if (!out) {
      out.close();
      std::remove(tmp.c_str());
      throw std::runtime_error("DriveStateCache: write failed: " +
                               tmp.string());
    }
    out.close();
  }

  std::filesystem::permissions(
      tmp, std::filesystem::perms::owner_read |
               std::filesystem::perms::owner_write,
      std::filesystem::perm_options::replace);

  std::error_code ec;
  std::filesystem::rename(tmp, target, ec);
  if (ec) {
    std::remove(tmp.c_str());
    throw std::runtime_error("DriveStateCache: rename failed: " + path);
  }
}

DriveState DriveStateCache::load(const std::string &path) {
  return load(path, "");
}

DriveState DriveStateCache::load(const std::string &path,
                                 const std::string &password) {
  std::ifstream in(path, std::ios::binary);
  if (!in) return DriveState{}; // file does not exist
  std::string data((std::istreambuf_iterator<char>(in)),
                   std::istreambuf_iterator<char>());

  if (!password.empty() && data.size() >= 12 + 16) {
    // Encrypted format: IV (12 bytes) || ciphertext || tag (16 bytes).
    artools::crypto::AESGCM::BinaryContainer_t iv(data.begin(),
                                                  data.begin() + 12);
    artools::crypto::AESGCM::BinaryContainer_t cipher(
        data.begin() + 12, data.end());
    try {
      auto key = cacheKey(password);
      auto plain = artools::crypto::AESGCM::decrypt(key, iv, cipher);
      return fromJson(std::string(plain.begin(), plain.end()));
    } catch (const std::exception &) {
      // Wrong password or tampered data; return an empty state.
      return DriveState{};
    }
  }

  // Plaintext format.
  return fromJson(data);
}

} // namespace arfs
} // namespace artools
