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

#include <fstream>
#include <stdexcept>

#include <rapidjson/document.h>
#include <rapidjson/stringbuffer.h>
#include <rapidjson/writer.h>

namespace artools {
namespace arfs {

namespace {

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
  std::ofstream out(path, std::ios::binary);
  if (!out) throw std::runtime_error("DriveStateCache: cannot open file: " + path);
  out << toJson(state);
  if (!out) throw std::runtime_error("DriveStateCache: write failed: " + path);
}

DriveState DriveStateCache::load(const std::string &path) {
  std::ifstream in(path, std::ios::binary);
  if (!in) return DriveState{}; // file does not exist
  std::string json((std::istreambuf_iterator<char>(in)),
                   std::istreambuf_iterator<char>());
  return fromJson(json);
}

} // namespace arfs
} // namespace artools
