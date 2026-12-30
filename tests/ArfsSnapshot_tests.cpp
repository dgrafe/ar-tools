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

#include <gtest/gtest.h>

#include <cstdio>
#include <filesystem>
#include <fstream>
#include <sys/stat.h>

#include <arfs/DriveReader.h>
#include <arfs/Snapshot.h>
#include <arfs/Tags.h>

// Unit tests for the ArFS snapshot parsing and in-memory cache. These test
// the parsing and cache logic without any network access.

namespace artools {
namespace arfs {

namespace {
// 9p/drvfs mounts (e.g. /mnt/c under WSL) ignore chmod and report 0777 for
// every file. Only assert the cache mode when the filesystem enforces it.
bool permissionsEnforced(const std::string &path) {
  const std::string probe = path + ".permprobe";
  std::ofstream out(probe, std::ios::binary);
  if (!out) return false;
  out.close();
  std::filesystem::permissions(probe, std::filesystem::perms::owner_read |
                                          std::filesystem::perms::owner_write,
                               std::filesystem::perm_options::replace);
  struct stat st {};
  const bool enforced = ::stat(probe.c_str(), &st) == 0 &&
                        (st.st_mode & 0777) == 0600;
  std::remove(probe.c_str());
  return enforced;
}
} // namespace

// --- SnapshotParser ---------------------------------------------------------

TEST(ArfsSnapshot_tests, parse_extractsEntries) {
  std::string json = R"({
    "txSnapshots": [
      {
        "gqlNode": {
          "id": "tx1",
          "owner": {"address": "addr"},
          "block": {"height": 100, "timestamp": 1000},
          "tags": [
            {"name": "Entity-Type", "value": "drive"},
            {"name": "Drive-Id", "value": "d1"}
          ]
        },
        "jsonMetadata": "{\"name\":\"november\",\"rootFolderId\":\"root1\"}"
      },
      {
        "gqlNode": {
          "id": "tx2",
          "block": {"height": 101, "timestamp": 1001},
          "tags": [
            {"name": "Entity-Type", "value": "folder"},
            {"name": "Folder-Id", "value": "root1"}
          ]
        },
        "jsonMetadata": null
      }
    ]
  })";

  Snapshot snap = artools::unwrapOrThrow(SnapshotParser::parse(json));
  ASSERT_EQ(snap.entries.size(), 2u);

  EXPECT_EQ(snap.entries[0].txId, "tx1");
  EXPECT_EQ(snap.entries[0].blockHeight, 100u);
  EXPECT_EQ(snap.entries[0].timestamp, 1000u);
  EXPECT_EQ(Tags::get(snap.entries[0].tags, "Entity-Type"), "drive");
  EXPECT_EQ(snap.entries[0].metadataJson,
            "{\"name\":\"november\",\"rootFolderId\":\"root1\"}");

  // jsonMetadata null -> empty string.
  EXPECT_EQ(snap.entries[1].txId, "tx2");
  EXPECT_TRUE(snap.entries[1].metadataJson.empty());
}

TEST(ArfsSnapshot_tests, parse_acceptsDirectArrayFormat) {
  // ardrive-web writes the snapshot data as a direct JSON array, not wrapped
  // in a "txSnapshots" object.
  std::string json = R"([
    {
      "gqlNode": {
        "id": "tx1",
        "block": {"height": 100, "timestamp": 1000},
        "tags": [{"name": "Entity-Type", "value": "drive"}]
      },
      "jsonMetadata": "{\"name\":\"D\"}"
    }
  ])";

  Snapshot snap = artools::unwrapOrThrow(SnapshotParser::parse(json));
  ASSERT_EQ(snap.entries.size(), 1u);
  EXPECT_EQ(snap.entries[0].txId, "tx1");
  EXPECT_EQ(snap.entries[0].blockHeight, 100u);
  EXPECT_EQ(snap.entries[0].metadataJson, "{\"name\":\"D\"}");
}

TEST(ArfsSnapshot_tests, parse_invalidJsonReturnsError) {
  auto invalid = SnapshotParser::parse("not json");
  EXPECT_FALSE(invalid);
  EXPECT_EQ(invalid.error().code, artools::ErrorCode::Parse);
  auto empty = SnapshotParser::parse("{}");
  EXPECT_FALSE(empty);
  EXPECT_EQ(empty.error().code, artools::ErrorCode::Parse);
  auto badEntries = SnapshotParser::parse(R"({"txSnapshots":"x"})");
  EXPECT_FALSE(badEntries);
  EXPECT_EQ(badEntries.error().code, artools::ErrorCode::Parse);
}

TEST(ArfsSnapshot_tests, parse_skipsEntriesWithoutId) {
  std::string json = R"({
    "txSnapshots": [
      {"gqlNode": {"id": "tx1", "tags": []}, "jsonMetadata": null},
      {"gqlNode": {"tags": []}, "jsonMetadata": null}
    ]
  })";
  Snapshot snap = artools::unwrapOrThrow(SnapshotParser::parse(json));
  ASSERT_EQ(snap.entries.size(), 1u);
  EXPECT_EQ(snap.entries[0].txId, "tx1");
}

TEST(ArfsSnapshot_tests, toRevisions_preservesMetadata) {
  Snapshot snap;
  SnapshotEntry e;
  e.txId = "tx1";
  e.blockHeight = 100;
  e.timestamp = 1000;
  e.tags = {{"Entity-Type", "drive"}};
  e.metadataJson = R"({"name":"D"})";
  snap.entries.push_back(e);

  auto revs = SnapshotParser::toRevisions(snap);
  ASSERT_EQ(revs.size(), 1u);
  EXPECT_EQ(revs[0].txId, "tx1");
  EXPECT_EQ(revs[0].blockHeight, 100u);
  EXPECT_EQ(revs[0].metadataJson, R"({"name":"D"})");
  EXPECT_EQ(Tags::get(revs[0].tags, "Entity-Type"), "drive");
}

// --- SnapshotCache ----------------------------------------------------------

TEST(ArfsSnapshot_tests, cache_putAndGet) {
  SnapshotCache cache;
  Snapshot snap;
  snap.driveId = "d1";
  snap.blockEnd = 100;
  snap.unixTime = 1000;
  cache.put(snap);

  const Snapshot *got = cache.get("d1");
  ASSERT_NE(got, nullptr);
  EXPECT_EQ(got->blockEnd, 100u);
  EXPECT_EQ(cache.size(), 1u);
}

TEST(ArfsSnapshot_tests, cache_getMissingReturnsNull) {
  SnapshotCache cache;
  EXPECT_EQ(cache.get("missing"), nullptr);
}

TEST(ArfsSnapshot_tests, cache_keepsNewest) {
  SnapshotCache cache;

  Snapshot older;
  older.driveId = "d1";
  older.blockEnd = 100;
  older.unixTime = 1000;
  cache.put(older);

  Snapshot newer;
  newer.driveId = "d1";
  newer.blockEnd = 200;
  newer.unixTime = 2000;
  cache.put(newer);

  const Snapshot *got = cache.get("d1");
  ASSERT_NE(got, nullptr);
  EXPECT_EQ(got->blockEnd, 200u);
  EXPECT_EQ(cache.size(), 1u);
}

TEST(ArfsSnapshot_tests, cache_removeAndClear) {
  SnapshotCache cache;
  Snapshot snap;
  snap.driveId = "d1";
  cache.put(snap);
  EXPECT_EQ(cache.size(), 1u);

  cache.remove("d1");
  EXPECT_EQ(cache.get("d1"), nullptr);
  EXPECT_EQ(cache.size(), 0u);

  cache.put(snap);
  cache.clear();
  EXPECT_EQ(cache.size(), 0u);
}

TEST(ArfsSnapshot_tests, cache_toJsonFromJson_roundTrip) {
  SnapshotCache cache;
  Snapshot snap;
  snap.snapshotId = "s1";
  snap.driveId = "d1";
  snap.blockStart = 0;
  snap.blockEnd = 100;
  snap.dataStart = 10;
  snap.dataEnd = 90;
  snap.unixTime = 1000;

  SnapshotEntry e;
  e.txId = "tx1";
  e.blockHeight = 50;
  e.timestamp = 500;
  e.tags = {{"Entity-Type", "drive"}, {"Drive-Id", "d1"}};
  e.metadataJson = R"({"name":"D"})";
  snap.entries.push_back(e);
  cache.put(snap);

  std::string json = cache.toJson();
  SnapshotCache loaded;
  loaded.fromJson(json);

  ASSERT_EQ(loaded.size(), 1u);
  const Snapshot *got = loaded.get("d1");
  ASSERT_NE(got, nullptr);
  EXPECT_EQ(got->blockEnd, 100u);
  EXPECT_EQ(got->unixTime, 1000u);
  ASSERT_EQ(got->entries.size(), 1u);
  EXPECT_EQ(got->entries[0].txId, "tx1");
  EXPECT_EQ(got->entries[0].metadataJson, R"({"name":"D"})");
  EXPECT_EQ(Tags::get(got->entries[0].tags, "Entity-Type"), "drive");
}

TEST(ArfsSnapshot_tests, cache_saveLoad_file) {
  SnapshotCache cache;
  Snapshot snap;
  snap.driveId = "d1";
  snap.blockEnd = 200;
  cache.put(snap);

  std::string path = "test_cache_snapshot.json";
  cache.save(path);

  SnapshotCache loaded;
  loaded.load(path);
  ASSERT_EQ(loaded.size(), 1u);
  const Snapshot *got = loaded.get("d1");
  ASSERT_NE(got, nullptr);
  EXPECT_EQ(got->blockEnd, 200u);

  // Cache files hold metadata and must be owner-only (0600) where the
  // filesystem honors permissions.
  if (permissionsEnforced(path)) {
    struct stat st {};
    ASSERT_EQ(::stat(path.c_str(), &st), 0);
    EXPECT_EQ(st.st_mode & 0777, 0600);
  }

  std::remove(path.c_str());
  std::remove((path + ".lock").c_str());
}

TEST(ArfsSnapshot_tests, cache_loadMissingFileLeavesEmpty) {
  SnapshotCache cache;
  cache.load("nonexistent_cache_file.json");
  EXPECT_EQ(cache.size(), 0u);
}

// --- buildSnapshotQuery -----------------------------------------------------

TEST(ArfsSnapshot_tests, buildSnapshotQuery_filtersSnapshotType) {
  std::string q = DriveReader::buildSnapshotQuery("d1");
  EXPECT_NE(q.find("d1"), std::string::npos);
  EXPECT_NE(q.find("snapshot"), std::string::npos);
  EXPECT_NE(q.find("Entity-Type"), std::string::npos);
}

// --- Drive Signature -------------------------------------------------------

TEST(ArfsSnapshot_tests, driveSignature_entityTypeConstant) {
  EXPECT_STREQ(artools::arfs::tags::kEntityDriveSignature, "drive-signature");
  EXPECT_STREQ(artools::arfs::tags::kSignatureFormat, "Signature-Format");
  EXPECT_STREQ(artools::arfs::tags::kSignatureFormat1, "1");
}

} // namespace arfs
} // namespace artools
