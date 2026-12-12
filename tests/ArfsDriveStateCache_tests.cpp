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

#include <arfs/DriveStateCache.h>

// Unit tests for the DriveStateCache serialization.

namespace artools {
namespace arfs {

TEST(ArfsDriveStateCache_tests, toJsonFromJson_roundTrip) {
  DriveState state;
  state.drive.driveId = "d1";
  state.drive.name = "My Drive";
  state.drive.privacy = "private";
  state.drive.rootFolderId = "root1";
  state.drive.signatureType = "2";
  state.drive.driveKeyDerivation = "argon2id-v1";

  FolderEntity folder;
  folder.folderId = "root1";
  folder.driveId = "d1";
  folder.name = "Root";
  state.folders["root1"] = folder;

  FileEntity file;
  file.fileId = "f1";
  file.driveId = "d1";
  file.parentFolderId = "root1";
  file.name = "a.txt";
  file.size = 10;
  file.dataTxId = "data1";
  file.dataContentType = "text/plain";
  state.files["f1"] = file;

  std::string json = DriveStateCache::toJson(state);
  DriveState loaded = DriveStateCache::fromJson(json);

  EXPECT_EQ(loaded.drive.driveId, "d1");
  EXPECT_EQ(loaded.drive.name, "My Drive");
  EXPECT_EQ(loaded.drive.privacy, "private");
  EXPECT_EQ(loaded.drive.signatureType, "2");
  EXPECT_EQ(loaded.drive.driveKeyDerivation, "argon2id-v1");

  ASSERT_EQ(loaded.folders.size(), 1u);
  EXPECT_EQ(loaded.folders["root1"].name, "Root");

  ASSERT_EQ(loaded.files.size(), 1u);
  EXPECT_EQ(loaded.files["f1"].name, "a.txt");
  EXPECT_EQ(loaded.files["f1"].size, 10u);
  EXPECT_EQ(loaded.files["f1"].dataTxId, "data1");
  EXPECT_EQ(loaded.files["f1"].parentFolderId, "root1");
}

TEST(ArfsDriveStateCache_tests, saveLoad_file) {
  DriveState state;
  state.drive.driveId = "d1";
  state.drive.name = "D";

  std::string path = "test_drive_state_cache.json";
  DriveStateCache::save(path, state);

  DriveState loaded = DriveStateCache::load(path);
  EXPECT_EQ(loaded.drive.driveId, "d1");
  EXPECT_EQ(loaded.drive.name, "D");

  std::remove(path.c_str());
}

TEST(ArfsDriveStateCache_tests, loadMissingFileReturnsEmpty) {
  DriveState loaded = DriveStateCache::load("nonexistent_state.json");
  EXPECT_TRUE(loaded.drive.driveId.empty());
  EXPECT_TRUE(loaded.folders.empty());
  EXPECT_TRUE(loaded.files.empty());
}

} // namespace arfs
} // namespace artools
