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

#include <arfs/Entities.h>
#include <arfs/Metadata.h>
#include <arfs/Tags.h>
#include <arfs/UUID.h>

// Unit tests for the ArFS metadata building blocks: UUID generation, tag
// helpers, entity structs and metadata JSON serialization.

// --- UUID -------------------------------------------------------------------

TEST(ArfsUUID_tests, v4_generatesValidUuid) {
  std::string uuid = artools::arfs::UUID::v4();
  EXPECT_EQ(uuid.size(), artools::arfs::UUID::kStringLength);
  EXPECT_TRUE(artools::arfs::UUID::isValid(uuid));
}

TEST(ArfsUUID_tests, v4_generatesUniqueUuids) {
  std::string a = artools::arfs::UUID::v4();
  std::string b = artools::arfs::UUID::v4();
  EXPECT_NE(a, b);
}

TEST(ArfsUUID_tests, isValid_acceptsCanonical) {
  EXPECT_TRUE(artools::arfs::UUID::isValid("12345678-9abc-4def-8123-456789abcdef"));
  EXPECT_TRUE(artools::arfs::UUID::isValid("f27abc4b-ed6f-4108-a9f5-e545fc4ff55b"));
}

TEST(ArfsUUID_tests, isValid_rejectsMalformed) {
  // Wrong length.
  EXPECT_FALSE(artools::arfs::UUID::isValid("12345678-9abc-4def-8123-456789abcde"));
  // Wrong version nibble.
  EXPECT_FALSE(artools::arfs::UUID::isValid("12345678-9abc-3def-8123-456789abcdef"));
  // Wrong variant nibble.
  EXPECT_FALSE(artools::arfs::UUID::isValid("12345678-9abc-4def-7123-456789abcdef"));
  // Non-hex character.
  EXPECT_FALSE(artools::arfs::UUID::isValid("12345678-9abc-4def-8123-456789abcdeg"));
  // Missing hyphens.
  EXPECT_FALSE(artools::arfs::UUID::isValid("123456789abc4def8123456789abcdef"));
  // Empty.
  EXPECT_FALSE(artools::arfs::UUID::isValid(""));
}

TEST(ArfsUUID_tests, toBytes_roundTrip) {
  std::string uuid = "12345678-9abc-4def-8123-456789abcdef";
  auto bytes = artools::arfs::UUID::toBytes(uuid);
  ASSERT_EQ(bytes.size(), artools::arfs::UUID::kByteLength);
  EXPECT_EQ(artools::arfs::UUID::fromBytes(bytes), uuid);
}

TEST(ArfsUUID_tests, toBytes_knownValue) {
  // "12345678-9abc-4def-8123-456789abcdef" -> 16 bytes.
  auto bytes = artools::arfs::UUID::toBytes("12345678-9abc-4def-8123-456789abcdef");
  ASSERT_EQ(bytes.size(), 16u);
  EXPECT_EQ(bytes[0], 0x12);
  EXPECT_EQ(bytes[1], 0x34);
  EXPECT_EQ(bytes[6], 0x4d); // version nibble 4
  EXPECT_EQ(bytes[8], 0x81); // variant bits 10
  EXPECT_EQ(bytes[15], 0xef);
}

// --- Tags -------------------------------------------------------------------

TEST(ArfsTags_tests, set_addsNewTag) {
  artools::arfs::Tags::TagList tags;
  artools::arfs::Tags::set(tags, "Entity-Type", "drive");
  ASSERT_EQ(tags.size(), 1u);
  EXPECT_EQ(tags[0].first, "Entity-Type");
  EXPECT_EQ(tags[0].second, "drive");
}

TEST(ArfsTags_tests, set_replacesExistingTag) {
  artools::arfs::Tags::TagList tags;
  artools::arfs::Tags::set(tags, "Entity-Type", "drive");
  artools::arfs::Tags::set(tags, "Entity-Type", "folder");
  ASSERT_EQ(tags.size(), 1u);
  EXPECT_EQ(tags[0].second, "folder");
}

TEST(ArfsTags_tests, get_returnsValueOrEmpty) {
  artools::arfs::Tags::TagList tags;
  artools::arfs::Tags::set(tags, "Drive-Id", "abc");
  EXPECT_EQ(artools::arfs::Tags::get(tags, "Drive-Id"), "abc");
  EXPECT_EQ(artools::arfs::Tags::get(tags, "Missing"), "");
}

TEST(ArfsTags_tests, has_and_remove) {
  artools::arfs::Tags::TagList tags;
  artools::arfs::Tags::set(tags, "Drive-Id", "abc");
  EXPECT_TRUE(artools::arfs::Tags::has(tags, "Drive-Id"));
  artools::arfs::Tags::remove(tags, "Drive-Id");
  EXPECT_FALSE(artools::arfs::Tags::has(tags, "Drive-Id"));
  EXPECT_TRUE(tags.empty());
}

TEST(ArfsTags_tests, constants) {
  EXPECT_STREQ(artools::arfs::tags::kArfsVersion, "0.15");
  EXPECT_STREQ(artools::arfs::tags::kEntityDrive, "drive");
  EXPECT_STREQ(artools::arfs::tags::kEntityFolder, "folder");
  EXPECT_STREQ(artools::arfs::tags::kEntityFile, "file");
  EXPECT_STREQ(artools::arfs::tags::kEntitySnapshot, "snapshot");
  EXPECT_STREQ(artools::arfs::tags::kEntityDriveState, "drive-state");
  EXPECT_STREQ(artools::arfs::tags::kEntityDriveSignature, "drive-signature");
  EXPECT_STREQ(artools::arfs::tags::kPrivacyPublic, "public");
  EXPECT_STREQ(artools::arfs::tags::kPrivacyPrivate, "private");
  EXPECT_STREQ(artools::arfs::tags::kCipherAes256Gcm, "AES256-GCM");
}

TEST(ArfsTags_tests, constants_v016_v017) {
  // ArFS v0.16/v0.17 additions from the ardrive-web reference.
  EXPECT_STREQ(artools::arfs::tags::kEntityDriveKey, "drive-key");
  EXPECT_STREQ(artools::arfs::tags::kEntityPublication, "publication");
  EXPECT_STREQ(artools::arfs::tags::kDriveKeyDerivation, "Drive-Key-Derivation");
  EXPECT_STREQ(artools::arfs::tags::kDriveKeyId, "Drive-Key-Id");
  EXPECT_STREQ(artools::arfs::tags::kDriveKeyDerivationArgon2idV1, "argon2id-v1");
  EXPECT_STREQ(artools::arfs::tags::kPublicationId, "Publication-Id");
  EXPECT_STREQ(artools::arfs::tags::kContentTypeManifest,
               "application/x.arweave-manifest+json");
}

// --- Metadata JSON ----------------------------------------------------------

TEST(ArfsMetadata_tests, drive_roundTrip) {
  artools::arfs::DriveEntity drive;
  drive.name = "My Project";
  drive.rootFolderId = "f27abc4b-ed6f-4108-a9f5-e545fc4ff55b";
  drive.isHidden = true;

  std::string json = artools::arfs::Metadata::driveToJson(drive);
  auto parsed = artools::arfs::Metadata::driveFromJson(json);
  ASSERT_TRUE(parsed);
  EXPECT_EQ(parsed->name, "My Project");
  EXPECT_EQ(parsed->rootFolderId, "f27abc4b-ed6f-4108-a9f5-e545fc4ff55b");
  EXPECT_TRUE(parsed->isHidden);
}

TEST(ArfsMetadata_tests, drive_isHiddenDefaultsFalse) {
  std::string json = R"({"name":"D","rootFolderId":"f27abc4b-ed6f-4108-a9f5-e545fc4ff55b"})";
  auto parsed = artools::arfs::Metadata::driveFromJson(json);
  ASSERT_TRUE(parsed);
  EXPECT_FALSE(parsed->isHidden);
}

TEST(ArfsMetadata_tests, drive_missingNameReturnsError) {
  auto missing = artools::arfs::Metadata::driveFromJson("{}");
  EXPECT_FALSE(missing);
  EXPECT_EQ(missing.error().code, artools::ErrorCode::Parse);
  auto invalid = artools::arfs::Metadata::driveFromJson("not json");
  EXPECT_FALSE(invalid);
  EXPECT_EQ(invalid.error().code, artools::ErrorCode::Parse);
}

TEST(ArfsMetadata_tests, folder_roundTrip) {
  artools::arfs::FolderEntity folder;
  folder.name = "Documents";
  folder.isHidden = true;

  std::string json = artools::arfs::Metadata::folderToJson(folder);
  auto parsed = artools::arfs::Metadata::folderFromJson(json);
  ASSERT_TRUE(parsed);
  EXPECT_EQ(parsed->name, "Documents");
  EXPECT_TRUE(parsed->isHidden);
}

TEST(ArfsMetadata_tests, file_roundTrip) {
  artools::arfs::FileEntity file;
  file.name = "happyBirthday.jpg";
  file.size = 2048;
  file.lastModifiedDate = 1669053323000ULL;
  file.dataTxId = "bWCvIc3cOzwVgquD349HUVsn5Dd1_GIri8Dglok41Vg";
  file.dataContentType = "image/jpeg";
  file.isHidden = false;
  file.pinnedDataOwner = "hlWRbyJ6WUoErm3b0wqVgd1l3LTgaQeLBhB36v2HxgY";

  std::string json = artools::arfs::Metadata::fileToJson(file);
  auto parsed = artools::arfs::Metadata::fileFromJson(json);
  ASSERT_TRUE(parsed);
  EXPECT_EQ(parsed->name, "happyBirthday.jpg");
  EXPECT_EQ(parsed->size, 2048u);
  EXPECT_EQ(parsed->lastModifiedDate, 1669053323000ULL);
  EXPECT_EQ(parsed->dataTxId, "bWCvIc3cOzwVgquD349HUVsn5Dd1_GIri8Dglok41Vg");
  EXPECT_EQ(parsed->dataContentType, "image/jpeg");
  EXPECT_FALSE(parsed->isHidden);
  EXPECT_EQ(parsed->pinnedDataOwner,
            "hlWRbyJ6WUoErm3b0wqVgd1l3LTgaQeLBhB36v2HxgY");
}

TEST(ArfsMetadata_tests, file_omitsPinnedDataOwnerWhenEmpty) {
  artools::arfs::FileEntity file;
  file.name = "a.txt";
  file.dataTxId = "txid";
  std::string json = artools::arfs::Metadata::fileToJson(file);
  EXPECT_EQ(json.find("pinnedDataOwner"), std::string::npos);
}

TEST(ArfsMetadata_tests, file_missingDataTxIdReturnsError) {
  auto parsed =
      artools::arfs::Metadata::fileFromJson(R"({"name":"a.txt"})");
  EXPECT_FALSE(parsed);
  EXPECT_EQ(parsed.error().code, artools::ErrorCode::Parse);
}

TEST(ArfsMetadata_tests, file_v016_v017_fields) {
  // dataContentEncoding, assignedNames and dataKey (ArFS v0.15/v0.17).
  artools::arfs::FileEntity file;
  file.name = "a.txt";
  file.dataTxId = "txid";
  file.dataContentEncoding = "gzip";
  file.assignedNames = {"name1", "name2"};
  file.dataKey = "base64urlkey";

  std::string json = artools::arfs::Metadata::fileToJson(file);
  auto parsed = artools::arfs::Metadata::fileFromJson(json);
  ASSERT_TRUE(parsed);
  EXPECT_EQ(parsed->dataContentEncoding, "gzip");
  EXPECT_EQ(parsed->dataKey, "base64urlkey");
  ASSERT_EQ(parsed->assignedNames.size(), 2u);
  EXPECT_EQ(parsed->assignedNames[0], "name1");
  EXPECT_EQ(parsed->assignedNames[1], "name2");
}

TEST(ArfsMetadata_tests, file_omitsOptionalFieldsWhenEmpty) {
  artools::arfs::FileEntity file;
  file.name = "a.txt";
  file.dataTxId = "txid";
  std::string json = artools::arfs::Metadata::fileToJson(file);
  EXPECT_EQ(json.find("dataContentEncoding"), std::string::npos);
  EXPECT_EQ(json.find("dataKey"), std::string::npos);
  EXPECT_EQ(json.find("assignedNames"), std::string::npos);
}
