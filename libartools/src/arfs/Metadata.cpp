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

#include "arfs/Metadata.h"


#include <rapidjson/document.h>
#include <rapidjson/stringbuffer.h>
#include <rapidjson/writer.h>

namespace artools {
namespace arfs {

namespace {

// Reads a required string field, returning a Parse error if absent or not a
// string.
Result<std::string> requireString(const rapidjson::Value &obj,
                                  const char *name) {
  if (!obj.HasMember(name) || !obj[name].IsString())
    return makeError(ErrorCode::Parse,
                     std::string("Metadata: missing or invalid field '") +
                         name + "'");
  return std::string(obj[name].GetString());
}

// Reads an optional string field, returning the default if absent.
std::string optionalString(const rapidjson::Value &obj, const char *name,
                           const std::string &def = "") {
  if (obj.HasMember(name) && obj[name].IsString()) return obj[name].GetString();
  return def;
}

// Reads an optional boolean field, returning the default if absent.
bool optionalBool(const rapidjson::Value &obj, const char *name,
                  bool def = false) {
  if (obj.HasMember(name) && obj[name].IsBool()) return obj[name].GetBool();
  return def;
}

// Reads an optional unsigned integer field, returning the default if absent.
std::uint64_t optionalUint64(const rapidjson::Value &obj, const char *name,
                             std::uint64_t def = 0) {
  if (obj.HasMember(name) && obj[name].IsUint64()) return obj[name].GetUint64();
  return def;
}

// Adds a string member to a JSON object.
void addString(rapidjson::Document &doc, rapidjson::Value &obj,
               const char *name, const std::string &value) {
  rapidjson::Document::AllocatorType &alloc = doc.GetAllocator();
  obj.AddMember(rapidjson::Value(name, alloc),
                rapidjson::Value(value.c_str(), alloc), alloc);
}

// Adds a boolean member to a JSON object.
void addBool(rapidjson::Document &doc, rapidjson::Value &obj, const char *name,
             bool value) {
  rapidjson::Document::AllocatorType &alloc = doc.GetAllocator();
  obj.AddMember(rapidjson::Value(name, alloc), rapidjson::Value(value), alloc);
}

// Adds an unsigned integer member to a JSON object.
void addUint64(rapidjson::Document &doc, rapidjson::Value &obj,
               const char *name, std::uint64_t value) {
  rapidjson::Document::AllocatorType &alloc = doc.GetAllocator();
  obj.AddMember(rapidjson::Value(name, alloc), rapidjson::Value(value), alloc);
}

// Serializes a JSON object into a string.
std::string stringify(const rapidjson::Document &doc) {
  rapidjson::StringBuffer buffer;
  rapidjson::Writer<rapidjson::StringBuffer> writer(buffer);
  doc.Accept(writer);
  return buffer.GetString();
}

} // namespace

std::string Metadata::driveToJson(const DriveEntity &drive) {
  rapidjson::Document doc;
  doc.SetObject();
  addString(doc, doc, "name", drive.name);
  addString(doc, doc, "rootFolderId", drive.rootFolderId);
  // isHidden is only written when true, matching the ArDrive reference
  // implementation (@JsonKey(includeIfNull: false)).
  if (drive.isHidden) addBool(doc, doc, "isHidden", true);
  return stringify(doc);
}

Result<DriveEntity> Metadata::driveFromJson(const std::string &json) {
  rapidjson::Document doc;
  if (doc.Parse(json.c_str()).HasParseError() || !doc.IsObject())
    return makeError(ErrorCode::Parse, "Metadata: invalid drive JSON");

  auto name = requireString(doc, "name");
  if (!name) return std::unexpected(name.error());
  auto rootFolderId = requireString(doc, "rootFolderId");
  if (!rootFolderId) return std::unexpected(rootFolderId.error());

  DriveEntity drive;
  drive.name = std::move(*name);
  drive.rootFolderId = std::move(*rootFolderId);
  drive.isHidden = optionalBool(doc, "isHidden");
  return drive;
}

std::string Metadata::folderToJson(const FolderEntity &folder) {
  rapidjson::Document doc;
  doc.SetObject();
  addString(doc, doc, "name", folder.name);
  // isHidden is only written when true, matching the ArDrive reference
  // implementation (@JsonKey(includeIfNull: false)).
  if (folder.isHidden) addBool(doc, doc, "isHidden", true);
  return stringify(doc);
}

Result<FolderEntity> Metadata::folderFromJson(const std::string &json) {
  rapidjson::Document doc;
  if (doc.Parse(json.c_str()).HasParseError() || !doc.IsObject())
    return makeError(ErrorCode::Parse, "Metadata: invalid folder JSON");

  auto name = requireString(doc, "name");
  if (!name) return std::unexpected(name.error());

  FolderEntity folder;
  folder.name = std::move(*name);
  folder.isHidden = optionalBool(doc, "isHidden");
  return folder;
}

std::string Metadata::fileToJson(const FileEntity &file) {
  rapidjson::Document doc;
  doc.SetObject();
  addString(doc, doc, "name", file.name);
  addUint64(doc, doc, "size", file.size);
  addUint64(doc, doc, "lastModifiedDate", file.lastModifiedDate);
  addString(doc, doc, "dataTxId", file.dataTxId);
  addString(doc, doc, "dataContentType", file.dataContentType);
  // isHidden is only written when true, matching the ArDrive reference
  // implementation (@JsonKey(includeIfNull: false)).
  if (file.isHidden) addBool(doc, doc, "isHidden", true);
  if (!file.pinnedDataOwner.empty())
    addString(doc, doc, "pinnedDataOwner", file.pinnedDataOwner);
  if (!file.dataContentEncoding.empty())
    addString(doc, doc, "dataContentEncoding", file.dataContentEncoding);
  if (!file.dataKey.empty())
    addString(doc, doc, "dataKey", file.dataKey);
  if (!file.assignedNames.empty()) {
    rapidjson::Document::AllocatorType &alloc = doc.GetAllocator();
    rapidjson::Value names(rapidjson::kArrayType);
    for (const auto &n : file.assignedNames)
      names.PushBack(rapidjson::Value(n.c_str(), alloc), alloc);
    doc.AddMember("assignedNames", names, alloc);
  }
  return stringify(doc);
}

Result<FileEntity> Metadata::fileFromJson(const std::string &json) {
  rapidjson::Document doc;
  if (doc.Parse(json.c_str()).HasParseError() || !doc.IsObject())
    return makeError(ErrorCode::Parse, "Metadata: invalid file JSON");

  auto name = requireString(doc, "name");
  if (!name) return std::unexpected(name.error());
  auto dataTxId = requireString(doc, "dataTxId");
  if (!dataTxId) return std::unexpected(dataTxId.error());

  FileEntity file;
  file.name = std::move(*name);
  file.size = optionalUint64(doc, "size");
  file.lastModifiedDate = optionalUint64(doc, "lastModifiedDate");
  file.dataTxId = std::move(*dataTxId);
  file.dataContentType = optionalString(doc, "dataContentType");
  file.isHidden = optionalBool(doc, "isHidden");
  file.pinnedDataOwner = optionalString(doc, "pinnedDataOwner");
  file.dataContentEncoding = optionalString(doc, "dataContentEncoding");
  file.dataKey = optionalString(doc, "dataKey");
  if (doc.HasMember("assignedNames") && doc["assignedNames"].IsArray()) {
    for (auto &n : doc["assignedNames"].GetArray()) {
      if (n.IsString()) file.assignedNames.push_back(n.GetString());
    }
  }
  return file;
}

} // namespace arfs
} // namespace artools
