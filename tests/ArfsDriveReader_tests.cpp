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

#include <arfs/DriveReader.h>
#include <arfs/Tags.h>

// Unit tests for the ArFS DriveReader: query construction, GraphQL parsing,
// drive-state reconstruction and data Cipher-IV resolution, all without any
// network access.

namespace artools {
namespace arfs {

namespace {

// Builds a GraphQL response payload with the given edges.
std::string makePayload(const std::string &edges, bool hasNextPage = false) {
  return R"({"data":{"transactions":{"edges":[)" + edges +
         R"(],"pageInfo":{"hasNextPage":)" +
         (hasNextPage ? "true" : "false") + "}}}}";
}

// Builds a single edge node with the given tags.
std::string makeNode(const std::string &txId, std::uint64_t height,
                     std::uint64_t timestamp,
                     const std::vector<std::pair<std::string, std::string>> &tags) {
  std::string tagJson;
  for (const auto &[name, value] : tags) {
    if (!tagJson.empty()) tagJson += ",";
    tagJson += R"({"name":")";
    tagJson += name;
    tagJson += R"(","value":")";
    tagJson += value;
    tagJson += "\"}";
  }
  std::string result = R"({"cursor":"c","node":{"id":")";
  result += txId;
  result += R"(","owner":{"address":"addr"},"block":{"timestamp":)";
  result += std::to_string(timestamp);
  result += R"(,"height":)";
  result += std::to_string(height);
  result += R"(},"tags":[)";
  result += tagJson;
  result += "]}}";
  return result;
}

} // namespace

// --- buildQuery -------------------------------------------------------------

TEST(ArfsDriveReader_tests, buildQuery_containsDriveId) {
  std::string q = DriveReader::buildQuery("f27abc4b-ed6f-4108-a9f5-e545fc4ff55b");
  EXPECT_NE(q.find("f27abc4b-ed6f-4108-a9f5-e545fc4ff55b"), std::string::npos);
  EXPECT_NE(q.find("Drive-Id"), std::string::npos);
  // The query fetches all entity types of a drive, so it filters only on the
  // Drive-Id tag, not on Entity-Type.
  EXPECT_EQ(q.find("Entity-Type"), std::string::npos);
}

TEST(ArfsDriveReader_tests, buildQuery_withCursor) {
  std::string q = DriveReader::buildQuery("driveid", "cursor123");
  EXPECT_NE(q.find("cursor123"), std::string::npos);
}

// --- parseRevisions ---------------------------------------------------------

TEST(ArfsDriveReader_tests, parseRevisions_extractsTagsAndBlock) {
  std::string payload = makePayload(makeNode(
      "tx1", 100, 1669053323,
      {{"Entity-Type", "drive"}, {"Drive-Id", "d1"}, {"Drive-Privacy", "public"}}));
  auto revs = DriveReader::parseRevisions(payload);
  ASSERT_TRUE(revs);
  ASSERT_EQ(revs->size(), 1u);
  EXPECT_EQ((*revs)[0].txId, "tx1");
  EXPECT_EQ((*revs)[0].blockHeight, 100u);
  EXPECT_EQ((*revs)[0].timestamp, 1669053323u);
  EXPECT_EQ(Tags::get((*revs)[0].tags, "Entity-Type"), "drive");
  EXPECT_EQ(Tags::get((*revs)[0].tags, "Drive-Id"), "d1");
}

TEST(ArfsDriveReader_tests, parseRevisions_invalidPayloadReturnsError) {
  auto invalid = DriveReader::parseRevisions("not json");
  EXPECT_FALSE(invalid);
  EXPECT_EQ(invalid.error().code, artools::ErrorCode::Parse);
  auto empty = DriveReader::parseRevisions("{}");
  EXPECT_FALSE(empty);
  EXPECT_EQ(empty.error().code, artools::ErrorCode::Parse);
}

TEST(ArfsDriveReader_tests, parseRevisions_unminedUsesUnixTimeFallback) {
  // Bundled/unmined transactions have block=null; the Unix-Time tag should
  // provide the fallback timestamp used to order revisions.
  std::string payload =
      R"({"data":{"transactions":{"edges":[{"cursor":"c","node":{)"
      R"("id":"tx1","owner":{"address":"addr"},"block":null,)"
      R"("tags":[{"name":"Entity-Type","value":"folder"},)"
      R"({"name":"Folder-Id","value":"f1"},)"
      R"({"name":"Unix-Time","value":"1798659220"}]}}],)"
      R"("pageInfo":{"hasNextPage":false}}}})";
  auto revs = DriveReader::parseRevisions(payload);
  ASSERT_TRUE(revs);
  ASSERT_EQ(revs->size(), 1u);
  EXPECT_EQ((*revs)[0].blockHeight, 0u);
  EXPECT_EQ((*revs)[0].timestamp, 1798659220u);
}

TEST(ArfsDriveReader_tests, parseRevisions_emptyEdges) {
  auto revs = DriveReader::parseRevisions(makePayload(""));
  ASSERT_TRUE(revs);
  EXPECT_TRUE(revs->empty());
}

// --- buildState -------------------------------------------------------------

TEST(ArfsDriveReader_tests, buildState_publicDrive) {
  // A public drive with a root folder and one file. The metadata JSON is
  // provided inline (no network fetch needed).
  std::vector<EntityRevision> revs;

  EntityRevision driveRev;
  driveRev.txId = "tx-drive";
  driveRev.blockHeight = 100;
  driveRev.timestamp = 1000;
  driveRev.tags = {{"Entity-Type", "drive"},
                   {"Drive-Id", "d1"},
                   {"Drive-Privacy", "public"}};
  driveRev.metadataJson = R"({"name":"My Drive","rootFolderId":"root1"})";
  revs.push_back(driveRev);

  EntityRevision folderRev;
  folderRev.txId = "tx-folder";
  folderRev.blockHeight = 101;
  folderRev.timestamp = 1001;
  folderRev.tags = {{"Entity-Type", "folder"},
                    {"Folder-Id", "root1"},
                    {"Drive-Id", "d1"}};
  folderRev.metadataJson = R"({"name":"Root"})";
  revs.push_back(folderRev);

  EntityRevision fileRev;
  fileRev.txId = "tx-file";
  fileRev.blockHeight = 102;
  fileRev.timestamp = 1002;
  fileRev.tags = {{"Entity-Type", "file"},
                  {"File-Id", "f1"},
                  {"Drive-Id", "d1"},
                  {"Parent-Folder-Id", "root1"}};
  fileRev.metadataJson =
      R"({"name":"a.txt","size":10,"lastModifiedDate":0,"dataTxId":"data1","dataContentType":"text/plain"})";
  revs.push_back(fileRev);

  DriveState state = DriveReader().buildState(revs, "d1");
  EXPECT_EQ(state.drive.name, "My Drive");
  EXPECT_EQ(state.drive.rootFolderId, "root1");
  EXPECT_EQ(state.drive.privacy, "public");
  ASSERT_EQ(state.folders.size(), 1u);
  EXPECT_EQ(state.folders["root1"].name, "Root");
  ASSERT_EQ(state.files.size(), 1u);
  EXPECT_EQ(state.files["f1"].name, "a.txt");
  EXPECT_EQ(state.files["f1"].dataTxId, "data1");
  EXPECT_EQ(state.files["f1"].parentFolderId, "root1");
}

TEST(ArfsDriveReader_tests, buildState_keepsNewestRevision) {
  // Two revisions of the same file; the newer block height wins.
  std::vector<EntityRevision> revs;

  EntityRevision driveRev;
  driveRev.txId = "tx-drive";
  driveRev.blockHeight = 100;
  driveRev.timestamp = 1000;
  driveRev.tags = {{"Entity-Type", "drive"},
                   {"Drive-Id", "d1"},
                   {"Drive-Privacy", "public"}};
  driveRev.metadataJson = R"({"name":"D","rootFolderId":"root1"})";
  revs.push_back(driveRev);

  EntityRevision oldFile;
  oldFile.txId = "tx-old";
  oldFile.blockHeight = 101;
  oldFile.timestamp = 1001;
  oldFile.tags = {{"Entity-Type", "file"},
                  {"File-Id", "f1"},
                  {"Drive-Id", "d1"},
                  {"Parent-Folder-Id", "root1"}};
  oldFile.metadataJson =
      R"({"name":"old.txt","size":1,"lastModifiedDate":0,"dataTxId":"data1","dataContentType":"text/plain"})";
  revs.push_back(oldFile);

  EntityRevision newFile;
  newFile.txId = "tx-new";
  newFile.blockHeight = 102;
  newFile.timestamp = 1002;
  newFile.tags = {{"Entity-Type", "file"},
                  {"File-Id", "f1"},
                  {"Drive-Id", "d1"},
                  {"Parent-Folder-Id", "root1"}};
  newFile.metadataJson =
      R"({"name":"new.txt","size":2,"lastModifiedDate":0,"dataTxId":"data2","dataContentType":"text/plain"})";
  revs.push_back(newFile);

  DriveState state = DriveReader().buildState(revs, "d1");
  ASSERT_EQ(state.files.size(), 1u);
  EXPECT_EQ(state.files["f1"].name, "new.txt");
  EXPECT_EQ(state.files["f1"].dataTxId, "data2");
}

TEST(ArfsDriveReader_tests, buildState_ignoresSnapshotsAndDriveState) {
  std::vector<EntityRevision> revs;

  EntityRevision driveRev;
  driveRev.txId = "tx-drive";
  driveRev.blockHeight = 100;
  driveRev.timestamp = 1000;
  driveRev.tags = {{"Entity-Type", "drive"},
                   {"Drive-Id", "d1"},
                   {"Drive-Privacy", "public"}};
  driveRev.metadataJson = R"({"name":"D","rootFolderId":"root1"})";
  revs.push_back(driveRev);

  EntityRevision snapRev;
  snapRev.txId = "tx-snap";
  snapRev.blockHeight = 103;
  snapRev.timestamp = 1003;
  snapRev.tags = {{"Entity-Type", "snapshot"},
                  {"Snapshot-Id", "s1"},
                  {"Drive-Id", "d1"}};
  revs.push_back(snapRev);

  EntityRevision dsRev;
  dsRev.txId = "tx-ds";
  dsRev.blockHeight = 104;
  dsRev.timestamp = 1004;
  dsRev.tags = {{"Entity-Type", "drive-state"},
                {"Drive-State-Id", "ds1"},
                {"Drive-Id", "d1"}};
  revs.push_back(dsRev);

  DriveState state = DriveReader().buildState(revs, "d1");
  EXPECT_EQ(state.drive.name, "D");
  EXPECT_TRUE(state.folders.empty());
  EXPECT_TRUE(state.files.empty());
}

// --- resolveDataCipherIv ----------------------------------------------------

TEST(ArfsDriveReader_tests, resolveDataCipherIv_prefersDataTxTag) {
  // The data transaction carries its own Cipher-IV, which differs from the
  // metadata-derived value. The data transaction's tag must win.
  std::map<std::string, std::string> dataTags = {
      {tags::kCipherIv, "0YZzdY5TRJCOdqWq"}};
  EXPECT_EQ(DriveReader::resolveDataCipherIv(dataTags, "OxPT7M87zpgB956Z"),
            "0YZzdY5TRJCOdqWq");
}

TEST(ArfsDriveReader_tests, resolveDataCipherIv_fallsBackToMetadata) {
  // When the data transaction has no Cipher-IV tag, the metadata-derived
  // value is used.
  std::map<std::string, std::string> dataTags;
  EXPECT_EQ(DriveReader::resolveDataCipherIv(dataTags, "OxPT7M87zpgB956Z"),
            "OxPT7M87zpgB956Z");
}

TEST(ArfsDriveReader_tests, resolveDataCipherIv_ignoresEmptyDataTag) {
  // An empty Cipher-IV tag on the data transaction is treated as absent.
  std::map<std::string, std::string> dataTags = {{tags::kCipherIv, ""}};
  EXPECT_EQ(DriveReader::resolveDataCipherIv(dataTags, "OxPT7M87zpgB956Z"),
            "OxPT7M87zpgB956Z");
}

} // namespace arfs
} // namespace artools
