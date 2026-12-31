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

#include <algorithm>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <functional>
#include <map>
#include <set>
#include <stdexcept>

#include <openssl/rand.h>

#include <rapidjson/document.h>
#include <rapidjson/stringbuffer.h>
#include <rapidjson/writer.h>

#include "arfs/DriveKey.h"
#include "arfs/DriveReader.h"
#include "arfs/Metadata.h"
#include "arfs/Revisions.h"
#include "arfs/Tags.h"
#include "arfs/UUID.h"
#include "crypto/aesgcm.h"
#include "crypto/base64url.h"
#include "crypto/hkdf.h"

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
                    const types::CipherIv &ivB64,
                    const types::FileContent &plaintext) {
  const std::string &ivText = ivB64.str();
  const std::string &plainText = plaintext.str();
  artools::crypto::BASE64url::CodingDataType ivBytes;
  artools::crypto::BASE64url::decode(ivText, ivBytes);
  artools::crypto::AESGCM::BinaryContainer_t plain(plainText.begin(),
                                                   plainText.end());
  auto cipher = artools::crypto::AESGCM::encrypt(key, ivBytes, plain);
  return std::string(cipher.begin(), cipher.end());
}


// Uploads a folder metadata revision (new or update) to Turbo.
std::string uploadFolderRevision(TurboUpload &upload,
                                 const artools::crypto::PEM &wallet,
                                 const std::string &driveId,
                                 const FolderEntity &folder, bool isPrivate,
                                 const std::string &password) {
  std::string folderJson = Metadata::folderToJson(folder);

  std::vector<DataItem::Tag> folderTags = {
      {tags::kArfs, tags::kArfsVersion},
      {tags::kContentType, tags::kContentTypeJson},
      {tags::kDriveId, driveId},
      {tags::kEntityType, tags::kEntityFolder},
      {tags::kFolderId, folder.folderId},
      {tags::kUnixTime, std::to_string(unixTime())},
  };
  // Always set Parent-Folder-Id (the drive root for a top-level folder),
  // matching the ArDrive reference implementation.
  folderTags.push_back({tags::kParentFolderId, folder.parentFolderId});

  std::string folderData = folderJson;

  if (isPrivate) {
    if (password.empty())
      throw std::runtime_error("ArfsWriter: private drive needs a password");

    // Derive the drive key (Signature-Type 2, HKDF).
    auto driveKeys = deriveDriveKeys(wallet, driveId, tags::kSignatureType2,
                                     "", password);
    if (driveKeys.empty())
      throw std::runtime_error("ArfsWriter: drive key derivation failed");
    const auto &driveKey = driveKeys[0];

    std::string folderIv = randomIv();
    folderData = encrypt(driveKey, folderIv, folderJson);
    folderTags.push_back({tags::kCipher, tags::kCipherAes256Gcm});
    folderTags.push_back({tags::kCipherIv, folderIv});
    for (auto &t : folderTags)
      if (t.first == tags::kContentType) t.second = tags::kContentTypeOctetStream;
  }

  DataItem::BinaryContainer_t folderDataBytes(folderData.begin(),
                                              folderData.end());
  upload.upload(wallet, folderDataBytes, folderTags);

  return folder.folderId;
}

// Uploads a file metadata revision to Turbo. The data transaction is uploaded
// separately (the metadata only references its id). For a private drive, the
// metadata is encrypted with the file key F = HKDF(driveKey, salt=0x00,
// info=fileId). When the caller already derived the file key (createFile),
// it is passed in via precomputedFileKey.
std::string uploadFileMetadataRevision(
    TurboUpload &upload, const artools::crypto::PEM &wallet,
    const std::string &driveId, const FileEntity &file, bool isPrivate,
    const std::string &password,
    const artools::crypto::HKDF::BinaryContainer_t *precomputedFileKey) {
  std::string fileJson = Metadata::fileToJson(file);

  std::vector<DataItem::Tag> fileTags = {
      {tags::kArfs, tags::kArfsVersion},
      {tags::kContentType, tags::kContentTypeJson},
      {tags::kDriveId, driveId},
      {tags::kEntityType, tags::kEntityFile},
      {tags::kFileId, file.fileId},
      {tags::kUnixTime, std::to_string(unixTime())},
  };
  // Always set Parent-Folder-Id (the drive root for a top-level file),
  // matching the ArDrive reference implementation.
  fileTags.push_back({tags::kParentFolderId, file.parentFolderId});

  std::string fileData = fileJson;
  if (isPrivate) {
    if (password.empty())
      throw std::runtime_error("ArfsWriter: private drive needs a password");

    artools::crypto::HKDF::BinaryContainer_t derivedKey;
    const artools::crypto::HKDF::BinaryContainer_t *fileKey =
        precomputedFileKey;
    if (!fileKey) {
      auto driveKeys = deriveDriveKeys(wallet, driveId, tags::kSignatureType2,
                                       "", password);
      if (driveKeys.empty())
        throw std::runtime_error("ArfsWriter: drive key derivation failed");
      auto fileIdBytes = UUID::toBytes(file.fileId);
      artools::crypto::HKDF::BinaryContainer_t salt1(1, 0);
      derivedKey = artools::crypto::HKDF::derive(driveKeys[0], salt1,
                                                 fileIdBytes, 32);
      fileKey = &derivedKey;
    }

    std::string fileIv = randomIv();
    artools::crypto::BASE64url::CodingDataType ivBytes;
    artools::crypto::BASE64url::decode(fileIv, ivBytes);
    artools::crypto::AESGCM::BinaryContainer_t plain(fileJson.begin(),
                                                     fileJson.end());
    auto cipher =
        artools::crypto::AESGCM::encrypt(*fileKey, ivBytes, plain);
    fileData.assign(cipher.begin(), cipher.end());
    fileTags.push_back({tags::kCipher, tags::kCipherAes256Gcm});
    fileTags.push_back({tags::kCipherIv, fileIv});
    for (auto &t : fileTags)
      if (t.first == tags::kContentType) t.second = tags::kContentTypeOctetStream;
  }

  DataItem::BinaryContainer_t fileDataBytes(fileData.begin(), fileData.end());
  upload.upload(wallet, fileDataBytes, fileTags);

  return file.fileId;
}

} // namespace

ArfsWriter::ArfsWriter() = default;

ArfsWriter::ArfsWriter(const types::Host &host, const types::Port &port)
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

std::string ArfsWriter::createFolder(const artools::crypto::PEM &wallet,
                                     const types::DriveId &driveId,
                                     const types::Name &name,
                                     const types::ParentFolderId &parentFolderId,
                                     const types::RootFolderId &rootFolderId,
                                     bool isPrivate,
                                     const types::Password &password) {
  const std::string &driveIdStr = driveId.str();
  const std::string &nameStr = name.str();
  const std::string &parentStr = parentFolderId.str();
  const std::string &rootStr = rootFolderId.str();
  const std::string &passwordStr = password.str();
  // 1. Generate the Folder-Id and build the Folder metadata JSON.
  FolderEntity folder;
  folder.folderId = UUID::v4();
  folder.driveId = driveIdStr;
  // A top-level folder (no explicit parent) is placed under the drive root.
  folder.parentFolderId = parentStr.empty() ? rootStr : parentStr;
  folder.name = nameStr;

  // 2. Wrap the folder in a DataItem and upload it to Turbo.
  return uploadFolderRevision(_upload, wallet, driveIdStr, folder, isPrivate,
                              passwordStr);
}

std::string ArfsWriter::updateFolder(const artools::crypto::PEM &wallet,
                                     const std::string &driveId,
                                     const FolderEntity &folder,
                                     bool isPrivate,
                                     const std::string &password) {
  if (folder.folderId.empty() || driveId.empty())
    throw std::runtime_error("ArfsWriter: updateFolder requires a folder id");

  // Upload a new revision with the same Folder-Id. The caller has already
  // applied the new name and/or parent folder id to the entity.
  return uploadFolderRevision(_upload, wallet, driveId, folder, isPrivate,
                              password);
}

std::string ArfsWriter::createSnapshot(const artools::crypto::PEM &wallet,
                                       const types::DriveId &driveId,
                                       const types::Host &host,
                                       const types::Port &port,
                                       const types::Password &password) {
  const std::string &driveIdStr = driveId.str();
  // The snapshot stores the encrypted metadata as-is (base64url-encoded for
  // private drives), so the password is not needed to build it.
  (void)password;

  // 1. Fetch all of the drive's transactions from the gateway.
  DriveReader reader(wallet, host, port);
  auto revisions = reader.fetchAllRevisions(driveIdStr);
  if (revisions.empty())
    throw std::runtime_error("ArfsWriter: no transactions found for drive");

  // 2. Determine whether the drive is private (from the drive entity's tags)
  //    and compute the block range. Only mined transactions (blockHeight > 0)
  //    are included in the snapshot.
  bool isPrivate = false;
  std::uint64_t blockEnd = 0;
  std::uint64_t dataStart = 0;
  std::uint64_t dataEnd = 0;
  for (const auto &rev : revisions) {
    if (Tags::get(rev.tags, tags::kEntityType) == tags::kEntityDrive &&
        Tags::get(rev.tags, tags::kDrivePrivacy) == tags::kPrivacyPrivate)
      isPrivate = true;
    if (rev.blockHeight == 0) continue;  // not yet mined
    if (rev.blockHeight > blockEnd) blockEnd = rev.blockHeight;
    if (dataStart == 0 || rev.blockHeight < dataStart) dataStart = rev.blockHeight;
    if (rev.blockHeight > dataEnd) dataEnd = rev.blockHeight;
  }

  // 3. Build the snapshot JSON body (txSnapshots array).
  rapidjson::Document doc;
  doc.SetObject();
  rapidjson::Document::AllocatorType &alloc = doc.GetAllocator();
  rapidjson::Value txSnapshots(rapidjson::kArrayType);

  for (const auto &rev : revisions) {
    if (rev.blockHeight == 0) continue;  // skip not-yet-mined transactions
    rapidjson::Value entry(rapidjson::kObjectType);

    // gqlNode: id, owner.address, block.height/timestamp, tags.
    rapidjson::Value gqlNode(rapidjson::kObjectType);
    gqlNode.AddMember("id", rapidjson::Value(rev.txId.c_str(), alloc), alloc);

    rapidjson::Value owner(rapidjson::kObjectType);
    owner.AddMember("address", rapidjson::Value("", alloc), alloc);
    gqlNode.AddMember("owner", owner, alloc);

    rapidjson::Value block(rapidjson::kObjectType);
    block.AddMember("height", rev.blockHeight, alloc);
    block.AddMember("timestamp", rev.timestamp, alloc);
    gqlNode.AddMember("block", block, alloc);

    rapidjson::Value tags(rapidjson::kArrayType);
    for (const auto &[name, value] : rev.tags) {
      rapidjson::Value tag(rapidjson::kObjectType);
      tag.AddMember("name", rapidjson::Value(name.c_str(), alloc), alloc);
      tag.AddMember("value", rapidjson::Value(value.c_str(), alloc), alloc);
      tags.PushBack(tag, alloc);
    }
    gqlNode.AddMember("tags", tags, alloc);
    entry.AddMember("gqlNode", gqlNode, alloc);

    // jsonMetadata: the transaction's data body. For private drives it is
    // base64url-encoded (the raw ciphertext).
    std::string meta;
    try {
      meta = reader.fetchTxData(rev.txId, isPrivate);
    } catch (const std::exception &) {
      meta.clear();
    }
    if (isPrivate && !meta.empty()) {
      std::string metaB64;
      artools::crypto::BASE64url::encode(
          artools::crypto::BASE64url::CodingDataType(meta.begin(), meta.end()),
          metaB64);
      meta = metaB64;
    }
    entry.AddMember("jsonMetadata",
                    rapidjson::Value(meta.c_str(), alloc), alloc);

    txSnapshots.PushBack(entry, alloc);
  }
  doc.AddMember("txSnapshots", txSnapshots, alloc);

  rapidjson::StringBuffer buffer;
  rapidjson::Writer<rapidjson::StringBuffer> writer(buffer);
  doc.Accept(writer);
  std::string snapshotJson = buffer.GetString();

  // 4. Prepare the snapshot tags.
  std::string snapshotId = UUID::v4();
  std::vector<DataItem::Tag> snapshotTags = {
      {tags::kArfs, tags::kArfsVersion},
      {tags::kContentType, tags::kContentTypeJson},
      {tags::kDriveId, driveIdStr},
      {tags::kEntityType, tags::kEntitySnapshot},
      {tags::kSnapshotId, snapshotId},
      {tags::kBlockStart, "0"},
      {tags::kBlockEnd, std::to_string(blockEnd)},
      {tags::kDataStart, std::to_string(dataStart)},
      {tags::kDataEnd, std::to_string(dataEnd)},
      {tags::kUnixTime, std::to_string(unixTime())},
  };

  // 5. Wrap the snapshot in a DataItem and upload to Turbo.
  DataItem::BinaryContainer_t snapshotBytes(snapshotJson.begin(),
                                            snapshotJson.end());
  _upload.upload(wallet, snapshotBytes, snapshotTags);

  return snapshotId;
}

std::string ArfsWriter::createFile(const artools::crypto::PEM &wallet,
                                   const types::DriveId &driveId,
                                   const types::ParentFolderId &parentFolderId,
                                   const types::Name &name,
                                   const BinaryContainer_t &data,
                                   const types::DataContentType &dataContentType,
                                   bool isPrivate,
                                   const types::Password &password,
                                   const types::FileId &fileId,
                                   const types::RootFolderId &rootFolderId) {
  const std::string &driveIdStr = driveId.str();
  const std::string &parentStr = parentFolderId.str();
  const std::string &nameStr = name.str();
  const std::string &contentTypeStr = dataContentType.str();
  const std::string &passwordStr = password.str();
  const std::string &fileIdStr = fileId.str();
  const std::string &rootStr = rootFolderId.str();

  // 1. Use the given File-Id (update) or generate a new one (new file).
  std::string effectiveFileId = fileIdStr.empty() ? UUID::v4() : fileIdStr;

  // A top-level file (no explicit parent) is placed under the drive root,
  // matching the ArDrive reference implementation.
  std::string effectiveParentFolderId =
      parentStr.empty() ? rootStr : parentStr;

  // 2. Derive the file key for a private drive:
  //    F = HKDF-SHA256(driveKey, salt=1 zero byte, info=fileId-16B).
  artools::crypto::HKDF::BinaryContainer_t fileKey;
  if (isPrivate) {
    if (passwordStr.empty())
      throw std::runtime_error("ArfsWriter: private drive needs a password");
    auto driveKeys = deriveDriveKeys(wallet, driveId, tags::kSignatureType2,
                                     "", password);
    if (driveKeys.empty())
      throw std::runtime_error("ArfsWriter: drive key derivation failed");
    auto fileIdBytes = UUID::toBytes(effectiveFileId);
    artools::crypto::HKDF::BinaryContainer_t salt1(1, 0);
    fileKey = artools::crypto::HKDF::derive(driveKeys[0], salt1, fileIdBytes,
                                            32);
  }

  // 3. Upload the data transaction first (the metadata references its id).
  //    The data transaction carries the file's MIME type so the gateway can
  //    serve it correctly at arweave.net/{data tx id}.
  std::vector<DataItem::Tag> dataTags = {
      {tags::kContentType, contentTypeStr},
      {tags::kUnixTime, std::to_string(unixTime())},
  };
  BinaryContainer_t dataBytes = data;
  if (isPrivate) {
    std::string dataIv = randomIv();
    artools::crypto::BASE64url::CodingDataType ivBytes;
    artools::crypto::BASE64url::decode(dataIv, ivBytes);
    dataBytes = artools::crypto::AESGCM::encrypt(fileKey, ivBytes, data);
    dataTags.push_back({tags::kCipher, tags::kCipherAes256Gcm});
    dataTags.push_back({tags::kCipherIv, dataIv});
  }
  std::string dataTxId = _upload.upload(wallet, dataBytes, dataTags);

  // 4. Build and upload the file metadata revision.
  FileEntity file;
  file.fileId = effectiveFileId;
  file.driveId = driveIdStr;
  file.parentFolderId = effectiveParentFolderId;
  file.name = nameStr;
  file.size = data.size();
  file.lastModifiedDate = unixTime() * 1000;
  file.dataTxId = dataTxId;
  file.dataContentType = contentTypeStr;

  return uploadFileMetadataRevision(_upload, wallet, driveIdStr, file,
                                    isPrivate, passwordStr,
                                    isPrivate ? &fileKey : nullptr);
}

std::string ArfsWriter::updateFile(const artools::crypto::PEM &wallet,
                                   const std::string &driveId,
                                   const FileEntity &file, bool isPrivate,
                                   const std::string &password) {
  if (file.fileId.empty() || file.dataTxId.empty() || driveId.empty())
    throw std::runtime_error(
        "ArfsWriter: updateFile requires a file id and dataTxId");

  // Upload only a new metadata revision with the same File-Id; the existing
  // data transaction is reused via file.dataTxId.
  return uploadFileMetadataRevision(_upload, wallet, driveId, file, isPrivate,
                                    password, nullptr);
}

std::string ArfsWriter::contentTypeForName(const std::string &name) {
  auto dot = name.find_last_of('.');
  std::string ext = dot == std::string::npos ? "" : name.substr(dot + 1);
  if (ext == "txt") return "text/plain";
  if (ext == "json") return "application/json";
  if (ext == "png") return "image/png";
  if (ext == "jpg" || ext == "jpeg") return "image/jpeg";
  if (ext == "gif") return "image/gif";
  if (ext == "svg") return "image/svg+xml";
  if (ext == "pdf") return "application/pdf";
  if (ext == "html" || ext == "htm") return "text/html";
  if (ext == "css") return "text/css";
  if (ext == "js") return "application/javascript";
  if (ext == "xml") return "application/xml";
  if (ext == "zip") return "application/zip";
  if (ext == "mp3") return "audio/mpeg";
  if (ext == "mp4") return "video/mp4";
  if (ext == "webm") return "video/webm";
  return "application/octet-stream";
}

std::string ArfsWriter::createManifest(const artools::crypto::PEM &wallet,
                                       const types::DriveId &driveId,
                                       const types::FolderId &folderId,
                                       const types::Host &host,
                                       const types::Port &port,
                                       const types::Password &password) {
  const std::string &driveIdStr = driveId.str();
  const std::string &folderIdStr = folderId.str();
  const std::string &passwordStr = password.str();
  // 1. Load the drive state to get the files and their data transaction ids.
  DriveReader reader(wallet, host, port);
  auto state = reader.readDrive(driveIdStr, passwordStr);

  // The target folder: the given folder, or the drive root when empty.
  const std::string targetFolder =
      folderIdStr.empty() ? state.drive.rootFolderId : folderIdStr;

  // 2. Collect the files under the target folder (recursively). Build a map
  //    of folder id -> set of descendant folder ids so we can tell whether a
  //    file belongs to the target subtree.
  std::map<std::string, std::vector<std::string>> children;
  for (const auto &[id, f] : state.folders)
    children[f.parentFolderId].push_back(id);

  std::set<std::string> subtree;
  std::function<void(const std::string &)> collect = [&](const std::string &id) {
    subtree.insert(id);
    for (const auto &child : children[id]) collect(child);
  };
  collect(targetFolder);

  // 3. Build the path map: relative path (within the target folder) -> data
  //    transaction id.
  std::map<std::string, std::string> paths;
  for (const auto &[fileId, file] : state.files) {
    if (file.dataTxId.empty()) continue;
    if (subtree.count(file.parentFolderId) == 0) continue;

    // Build the relative path by walking up the folder tree until we reach
    // the target folder.
    std::vector<std::string> segments;
    std::string curFolder = file.parentFolderId;
    while (!curFolder.empty() && curFolder != targetFolder) {
      auto it = state.folders.find(curFolder);
      if (it == state.folders.end()) break;
      segments.push_back(it->second.name);
      curFolder = it->second.parentFolderId;
    }
    std::reverse(segments.begin(), segments.end());
    segments.push_back(file.name);

    std::string relPath;
    for (std::size_t i = 0; i < segments.size(); ++i) {
      if (i > 0) relPath += "/";
      relPath += segments[i];
    }
    paths[relPath] = file.dataTxId;
  }

  // 4. Build the manifest JSON (no index, no fallback — used purely to list
  //    a folder's contents).
  rapidjson::Document doc;
  doc.SetObject();
  rapidjson::Document::AllocatorType &alloc = doc.GetAllocator();
  doc.AddMember("manifest", rapidjson::Value("arweave/paths", alloc), alloc);
  doc.AddMember("version", rapidjson::Value("0.2.0", alloc), alloc);

  rapidjson::Value pathsObj(rapidjson::kObjectType);
  for (const auto &[relPath, txId] : paths) {
    rapidjson::Value entry(rapidjson::kObjectType);
    entry.AddMember("id", rapidjson::Value(txId.c_str(), alloc), alloc);
    pathsObj.AddMember(rapidjson::Value(relPath.c_str(), alloc), entry, alloc);
  }
  doc.AddMember("paths", pathsObj, alloc);

  rapidjson::StringBuffer buffer;
  rapidjson::Writer<rapidjson::StringBuffer> writer(buffer);
  doc.Accept(writer);
  std::string manifestJson = buffer.GetString();

  // 5. Upload the manifest as a DataItem with the manifest content type.
  std::vector<DataItem::Tag> manifestTags = {
      {tags::kContentType, tags::kContentTypeManifest},
      {tags::kUnixTime, std::to_string(unixTime())},
  };
  DataItem::BinaryContainer_t manifestBytes(manifestJson.begin(),
                                            manifestJson.end());
  return _upload.upload(wallet, manifestBytes, manifestTags);
}

std::string ArfsWriter::uploadFolder(const artools::crypto::PEM &wallet,
                                     const types::DriveId &driveId,
                                     const types::LocalPath &localPath,
                                     const types::ParentFolderId &parentFolderId,
                                     const types::RootFolderId &rootFolderId,
                                     bool isPrivate,
                                     const types::Password &password) {
  namespace fs = std::filesystem;
  const std::string &localPathStr = localPath.str();

  // 1. Create a folder for the local directory's name.
  std::string folderName = fs::path(localPathStr).filename().string();
  if (folderName.empty()) folderName = localPathStr;
  std::string folderId =
      createFolder(wallet, driveId, folderName, parentFolderId, rootFolderId,
                   isPrivate, password);

  // 2. Recursively walk the directory: create subfolders and upload files.
  for (const auto &entry : fs::directory_iterator(localPathStr)) {
    if (entry.is_directory()) {
      uploadFolder(wallet, driveId, entry.path().string(), folderId,
                   rootFolderId, isPrivate, password);
    } else if (entry.is_regular_file()) {
      // Read the file data.
      std::ifstream in(entry.path(), std::ios::binary);
      if (!in) continue;
      BinaryContainer_t data((std::istreambuf_iterator<char>(in)),
                             std::istreambuf_iterator<char>());
      createFile(wallet, driveId, folderId, entry.path().filename().string(),
                 data, contentTypeForName(entry.path().filename().string()),
                 isPrivate, password);
    }
  }

  return folderId;
}

} // namespace arfs
} // namespace artools
