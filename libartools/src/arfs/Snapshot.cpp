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

#include "arfs/Snapshot.h"

#include <cstdlib>
#include <fstream>
#include <stdexcept>

#include <rapidjson/document.h>
#include <rapidjson/stringbuffer.h>
#include <rapidjson/writer.h>

#include "arfs/Tags.h"

#include "CacheFile.h"

namespace artools {
namespace arfs {

namespace {

// Reads a tag value from a rapidjson tag array.
std::string findTag(const rapidjson::Value &tags, const char *name) {
  if (!tags.IsArray()) return "";
  for (auto &tag : tags.GetArray()) {
    if (tag.IsObject() && tag.HasMember("name") && tag["name"].IsString() &&
        std::string(tag["name"].GetString()) == name &&
        tag.HasMember("value") && tag["value"].IsString()) {
      return tag["value"].GetString();
    }
  }
  return "";
}

// Reads an optional uint64 field.
std::uint64_t optionalUint64(const rapidjson::Value &obj, const char *name,
                             std::uint64_t def = 0) {
  if (obj.HasMember(name) && obj[name].IsUint64()) return obj[name].GetUint64();
  return def;
}

} // namespace

Result<Snapshot> SnapshotParser::parse(const std::string &json) {
  rapidjson::Document doc;
  if (doc.Parse(json.c_str()).HasParseError() || !doc.IsObject() &&
      !doc.IsArray())
    return makeError(ErrorCode::Parse,
                     "Snapshot: invalid snapshot data JSON");

  // The snapshot data is a JSON array of {gqlNode, jsonMetadata} objects.
  // docs.ar.io wraps it in an object with a "txSnapshots" field; ardrive-web
  // writes the array directly. Accept both.
  const rapidjson::Value *entries = nullptr;
  if (doc.IsArray()) {
    entries = &doc;
  } else if (doc.HasMember("txSnapshots") && doc["txSnapshots"].IsArray()) {
    entries = &doc["txSnapshots"];
  } else {
    return makeError(ErrorCode::Parse,
                     "Snapshot: invalid snapshot data JSON");
  }

  Snapshot snapshot;
  for (auto &entry : entries->GetArray()) {
    if (!entry.IsObject() || !entry.HasMember("gqlNode") ||
        !entry["gqlNode"].IsObject())
      continue;

    const auto &gqlNode = entry["gqlNode"];
    SnapshotEntry se;

    if (gqlNode.HasMember("id") && gqlNode["id"].IsString())
      se.txId = gqlNode["id"].GetString();

    if (gqlNode.HasMember("block") && gqlNode["block"].IsObject()) {
      se.blockHeight = optionalUint64(gqlNode["block"], "height");
      se.timestamp = optionalUint64(gqlNode["block"], "timestamp");
    }

    if (gqlNode.HasMember("tags") && gqlNode["tags"].IsArray()) {
      for (auto &tag : gqlNode["tags"].GetArray()) {
        if (tag.IsObject() && tag.HasMember("name") && tag["name"].IsString() &&
            tag.HasMember("value") && tag["value"].IsString()) {
          se.tags.emplace_back(tag["name"].GetString(),
                               tag["value"].GetString());
        }
      }
    }

    // Fall back to the Unix-Time tag when the snapshot entry has no block
    // timestamp (e.g. unmined/bundled transactions).
    if (se.timestamp == 0) {
      const std::string unixTag = Tags::get(se.tags, "Unix-Time");
      if (!unixTag.empty()) {
        char *end = nullptr;
        const unsigned long long value =
            std::strtoull(unixTag.c_str(), &end, 10);
        if (end != unixTag.c_str() && *end == '\0')
          se.timestamp = static_cast<std::uint64_t>(value);
      }
    }

    // jsonMetadata is a string, or null for an entry with no metadata body.
    if (entry.HasMember("jsonMetadata") && entry["jsonMetadata"].IsString())
      se.metadataJson = entry["jsonMetadata"].GetString();

    if (!se.txId.empty())
      snapshot.entries.push_back(std::move(se));
  }

  return snapshot;
}

std::vector<EntityRevision> SnapshotParser::toRevisions(
    const Snapshot &snapshot) {
  std::vector<EntityRevision> revisions;
  revisions.reserve(snapshot.entries.size());
  for (const auto &entry : snapshot.entries) {
    EntityRevision rev;
    rev.txId = entry.txId;
    rev.blockHeight = entry.blockHeight;
    rev.timestamp = entry.timestamp;
    rev.tags = entry.tags;
    rev.metadataJson = entry.metadataJson;
    revisions.push_back(std::move(rev));
  }
  return revisions;
}

void SnapshotCache::put(const Snapshot &snapshot) {
  auto it = _snapshots.find(snapshot.driveId);
  if (it == _snapshots.end()) {
    _snapshots[snapshot.driveId] = snapshot;
    return;
  }
  // Keep only the newest snapshot: higher blockEnd, then higher unixTime.
  const Snapshot &existing = it->second;
  if (snapshot.blockEnd > existing.blockEnd ||
      (snapshot.blockEnd == existing.blockEnd &&
       snapshot.unixTime > existing.unixTime)) {
    it->second = snapshot;
  }
}

const Snapshot *SnapshotCache::get(const std::string &driveId) const {
  auto it = _snapshots.find(driveId);
  return it != _snapshots.end() ? &it->second : nullptr;
}

void SnapshotCache::remove(const std::string &driveId) {
  _snapshots.erase(driveId);
}

void SnapshotCache::clear() { _snapshots.clear(); }

std::size_t SnapshotCache::size() const { return _snapshots.size(); }

std::string SnapshotCache::toJson() const {
  rapidjson::Document doc;
  doc.SetObject();
  rapidjson::Document::AllocatorType &alloc = doc.GetAllocator();

  for (const auto &[driveId, snap] : _snapshots) {
    rapidjson::Value snapObj(rapidjson::kObjectType);
    snapObj.AddMember("snapshotId",
                      rapidjson::Value(snap.snapshotId.c_str(), alloc), alloc);
    snapObj.AddMember("driveId",
                      rapidjson::Value(snap.driveId.c_str(), alloc), alloc);
    snapObj.AddMember("blockStart", snap.blockStart, alloc);
    snapObj.AddMember("blockEnd", snap.blockEnd, alloc);
    snapObj.AddMember("dataStart", snap.dataStart, alloc);
    snapObj.AddMember("dataEnd", snap.dataEnd, alloc);
    snapObj.AddMember("unixTime", snap.unixTime, alloc);

    rapidjson::Value entries(rapidjson::kArrayType);
    for (const auto &e : snap.entries) {
      rapidjson::Value entry(rapidjson::kObjectType);
      entry.AddMember("txId", rapidjson::Value(e.txId.c_str(), alloc), alloc);
      entry.AddMember("blockHeight", e.blockHeight, alloc);
      entry.AddMember("timestamp", e.timestamp, alloc);
      rapidjson::Value tags(rapidjson::kArrayType);
      for (const auto &[name, value] : e.tags) {
        rapidjson::Value tag(rapidjson::kObjectType);
        tag.AddMember("name", rapidjson::Value(name.c_str(), alloc), alloc);
        tag.AddMember("value", rapidjson::Value(value.c_str(), alloc), alloc);
        tags.PushBack(tag, alloc);
      }
      entry.AddMember("tags", tags, alloc);
      entry.AddMember("metadataJson",
                      rapidjson::Value(e.metadataJson.c_str(), alloc), alloc);
      entries.PushBack(entry, alloc);
    }
    snapObj.AddMember("entries", entries, alloc);

    doc.AddMember(rapidjson::Value(driveId.c_str(), alloc), snapObj, alloc);
  }

  rapidjson::StringBuffer buffer;
  rapidjson::Writer<rapidjson::StringBuffer> writer(buffer);
  doc.Accept(writer);
  return buffer.GetString();
}

void SnapshotCache::fromJson(const std::string &json) {
  _snapshots.clear();
  rapidjson::Document doc;
  if (doc.Parse(json.c_str()).HasParseError() || !doc.IsObject()) return;

  for (auto it = doc.MemberBegin(); it != doc.MemberEnd(); ++it) {
    if (!it->value.IsObject()) continue;
    const auto &v = it->value;
    Snapshot snap;
    if (v.HasMember("snapshotId") && v["snapshotId"].IsString())
      snap.snapshotId = v["snapshotId"].GetString();
    if (v.HasMember("driveId") && v["driveId"].IsString())
      snap.driveId = v["driveId"].GetString();
    if (v.HasMember("blockStart") && v["blockStart"].IsUint64())
      snap.blockStart = v["blockStart"].GetUint64();
    if (v.HasMember("blockEnd") && v["blockEnd"].IsUint64())
      snap.blockEnd = v["blockEnd"].GetUint64();
    if (v.HasMember("dataStart") && v["dataStart"].IsUint64())
      snap.dataStart = v["dataStart"].GetUint64();
    if (v.HasMember("dataEnd") && v["dataEnd"].IsUint64())
      snap.dataEnd = v["dataEnd"].GetUint64();
    if (v.HasMember("unixTime") && v["unixTime"].IsUint64())
      snap.unixTime = v["unixTime"].GetUint64();

    if (v.HasMember("entries") && v["entries"].IsArray()) {
      for (auto &e : v["entries"].GetArray()) {
        if (!e.IsObject()) continue;
        SnapshotEntry se;
        if (e.HasMember("txId") && e["txId"].IsString())
          se.txId = e["txId"].GetString();
        if (e.HasMember("blockHeight") && e["blockHeight"].IsUint64())
          se.blockHeight = e["blockHeight"].GetUint64();
        if (e.HasMember("timestamp") && e["timestamp"].IsUint64())
          se.timestamp = e["timestamp"].GetUint64();
        if (e.HasMember("tags") && e["tags"].IsArray()) {
          for (auto &t : e["tags"].GetArray()) {
            if (t.IsObject() && t.HasMember("name") && t["name"].IsString() &&
                t.HasMember("value") && t["value"].IsString()) {
              se.tags.emplace_back(t["name"].GetString(),
                                   t["value"].GetString());
            }
          }
        }
        if (e.HasMember("metadataJson") && e["metadataJson"].IsString())
          se.metadataJson = e["metadataJson"].GetString();
        if (!se.txId.empty()) snap.entries.push_back(std::move(se));
      }
    }

    if (!snap.driveId.empty()) _snapshots[snap.driveId] = std::move(snap);
  }
}

void SnapshotCache::save(const std::string &path) const {
  // Serialized with flock and written atomically to a per-process temp file
  // with owner-only permissions (0600); same guarantees as the drive-state
  // cache so ar-drive and ar-fuse can share the cache directory safely.
  detail::writeFileAtomic(path, toJson(), "SnapshotCache");
}

void SnapshotCache::load(const std::string &path) {
  std::ifstream in(path, std::ios::binary);
  if (!in) return; // file does not exist; leave cache empty
  std::string json((std::istreambuf_iterator<char>(in)),
                   std::istreambuf_iterator<char>());
  fromJson(json);
}

} // namespace arfs
} // namespace artools
