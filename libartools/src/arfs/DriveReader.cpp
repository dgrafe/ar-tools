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

#include "arfs/DriveReader.h"

#include <algorithm>
#include <cstdlib>
#include <stdexcept>

#include <rapidjson/document.h>
#include <rapidjson/stringbuffer.h>
#include <rapidjson/writer.h>

#include "arfs/ANS104.h"
#include "arfs/DriveKey.h"
#include "arfs/DriveKeyVersions.h"
#include "arfs/Metadata.h"
#include "arfs/Snapshot.h"
#include "arfs/Tags.h"
#include "arfs/UUID.h"
#include "crypto/aesctr.h"
#include "crypto/aesgcm.h"
#include "crypto/argon2id_v1.h"
#include "crypto/base64url.h"
#include "crypto/hkdf.h"
#include "crypto/sha256.h"
#include "transport/TLSClient.h"

namespace artools {
namespace arfs {

namespace {

// Converts a UUID string into its 16 raw bytes (ArFS `uuid.parse()`).
std::vector<std::uint8_t> uuidToBytes(const std::string &uuid) {
  return UUID::toBytes(uuid);
}

// Extracts the redirect target from a 3xx response.
//
// arweave.net sends redirects as JSON in the response body; other gateways
// (e.g. turbo-gateway.com) send a standard HTTP Location header. This helper
// checks the header first, then falls back to the JSON body.
std::string extractLocation(const DriveReader::BinaryContainer_t &response) {
  // 1. Look for an HTTP "Location:" header in the response headers.
  std::string raw(response.begin(), response.end());
  auto headerEnd = raw.find("\r\n\r\n");
  std::string headers = headerEnd == std::string::npos ? raw
                                                       : raw.substr(0, headerEnd);
  std::size_t pos = 0;
  while (pos < headers.size()) {
    auto lineEnd = headers.find("\r\n", pos);
    if (lineEnd == std::string::npos) lineEnd = headers.size();
    std::string line = headers.substr(pos, lineEnd - pos);
    if (line.size() > 9 && (line[0] == 'L' || line[0] == 'l') &&
        (line[1] == 'o' || line[1] == 'O') &&
        (line[2] == 'c' || line[2] == 'C') &&
        (line[3] == 'a' || line[3] == 'A') &&
        (line[4] == 't' || line[4] == 'T') &&
        (line[5] == 'i' || line[5] == 'I') &&
        (line[6] == 'o' || line[6] == 'O') &&
        (line[7] == 'n' || line[7] == 'N') && line[8] == ':') {
      std::string value = line.substr(9);
      auto first = value.find_first_not_of(" \t");
      if (first != std::string::npos) value = value.substr(first);
      auto last = value.find_last_not_of(" \t\r");
      if (last != std::string::npos) value = value.substr(0, last + 1);
      if (!value.empty()) return value;
    }
    pos = lineEnd + 2;
  }

  // 2. Fall back to the JSON body format used by arweave.net.
  std::string payload =
      artools::transport::TLSClient::extractPayload(response);
  rapidjson::Document doc;
  if (doc.Parse(payload.c_str()).HasParseError() || !doc.IsObject() ||
      !doc.HasMember("location") || !doc["location"].IsString())
    return "";
  return doc["location"].GetString();
}

// Fetches a transaction's data body from the gateway, following redirects.
// Returns the raw payload (base64url-decoded for private drives).
std::string fetchTxDataRaw(const std::string &host, const std::string &port,
                           const std::string &txId, bool isPrivate) {
  std::string curHost = host;
  std::string curPort = port;
  std::string path = "/" + txId;
  std::string meta;

  for (int redirects = 0; redirects < 5; ++redirects) {
    std::string request =
        "GET " + path + " HTTP/1.1\r\n"
        "Host: " + curHost + "\r\n"
        "User-Agent: ar-tools/" ARTOOLS_VERSION "\r\n"
        "Accept: application/json\r\n"
        "Connection: close\r\n"
        "\r\n";

    artools::transport::TLSClient client(curHost, curPort);
    DriveReader::BinaryContainer_t reqBin(request.begin(), request.end());
    client.write(reqBin);

    DriveReader::BinaryContainer_t response;
    client.read(response);

    int status = artools::transport::TLSClient::getHttpStatusCode(response);
    if (status >= 300 && status < 400) {
      std::string loc = extractLocation(response);
      if (loc.empty()) break;
      // The location may be a full URL ("https://host:port/path"), a
      // protocol-relative URL ("//host:port/path"), or a path ("/path").
      std::string rest = loc;
      auto schemeEnd = loc.find("://");
      if (schemeEnd != std::string::npos) {
        rest = loc.substr(schemeEnd + 3);
      } else if (loc.rfind("//", 0) == 0) {
        rest = loc.substr(2);
      }
      if (!rest.empty() && rest[0] != '/') {
        auto pathStart = rest.find('/');
        std::string authority =
            pathStart == std::string::npos ? rest : rest.substr(0, pathStart);
        if (pathStart != std::string::npos) path = rest.substr(pathStart);
        // Split the authority into host[:port]. Reset the port when the
        // redirect target carries its own port; otherwise keep the default.
        auto colon = authority.rfind(':');
        if (colon != std::string::npos &&
            authority.find(']') == std::string::npos) {
          // host:port (IPv6 literals are bracketed, so a ':' outside '[]' is
          // a port separator).
          curHost = authority.substr(0, colon);
          curPort = authority.substr(colon + 1);
        } else {
          curHost = authority;
          curPort = port;  // reset to the caller's default port
        }
      } else {
        if (!rest.empty()) path = rest;
      }
      continue;
    }

    artools::transport::TLSClient::ensureHttpSuccess(response, "DriveReader");
    meta = artools::transport::TLSClient::extractPayload(response);
    break;
  }

  // The gateway returns transaction data as JSON with a base64url "data"
  // field when Accept: application/json is sent. For private drives the
  // encrypted metadata is in that field; decode it before decrypting. Other
  // gateways (e.g. turbo-gateway.com) return the raw binary data directly.
  if (isPrivate) {
    rapidjson::Document dataDoc;
    if (!dataDoc.Parse(meta.c_str()).HasParseError() && dataDoc.IsObject() &&
        dataDoc.HasMember("data") && dataDoc["data"].IsString()) {
      artools::crypto::BASE64url::CodingDataType dataBytes;
      artools::crypto::BASE64url::decode(dataDoc["data"].GetString(),
                                         dataBytes);
      meta.assign(dataBytes.begin(), dataBytes.end());
    }
    // Otherwise meta already holds the raw binary data.
  }
  return meta;
}

// Decrypts a private entity's metadata JSON with the drive key. Supports
// AES-256-GCM (authenticated) and AES-256-CTR (legacy, unauthenticated).
std::string decryptMetadata(const artools::crypto::HKDF::BinaryContainer_t &key,
                            const std::string &cipher,
                            const std::string &cipherIv,
                            const std::string &ciphertext) {
  artools::crypto::BASE64url::CodingDataType ivBytes;
  artools::crypto::BASE64url::decode(cipherIv, ivBytes);
  artools::crypto::AESGCM::BinaryContainer_t cipherBytes(ciphertext.begin(),
                                                         ciphertext.end());
  if (cipher == tags::kCipherAes256Ctr)
    return artools::crypto::AESCTR::decrypt(key, ivBytes, cipherBytes);
  return artools::crypto::AESGCM::decrypt(key, ivBytes, cipherBytes);
}

} // namespace

DriveReader::DriveReader() : DriveReader(kHost, kPort) {}

DriveReader::DriveReader(const std::string &host, const std::string &port)
    : _host(host), _port(port) {}

DriveReader::DriveReader(const artools::crypto::PEM &wallet)
    : DriveReader(wallet, kHost, kPort) {}

DriveReader::DriveReader(const artools::crypto::PEM &wallet,
                         const std::string &host, const std::string &port)
    : _host(host), _port(port), _wallet(wallet), _hasWallet(true) {}

std::string DriveReader::buildQuery(const std::string &driveId,
                                    const std::string &cursor,
                                    std::uint64_t minBlock) {
  rapidjson::Document doc;
  doc.SetObject();
  rapidjson::Document::AllocatorType &alloc = doc.GetAllocator();

  std::string query =
      "query { transactions(tags: [{ name: \"Drive-Id\", values: [\"" +
      driveId + "\"] }], first: " + std::to_string(kPageSize);
  if (minBlock > 0)
    query += ", block: { min: " + std::to_string(minBlock) + " }";
  if (!cursor.empty())
    query += ", after: \"" + cursor + "\"";
  query += ") { edges { cursor node { id owner { address } block { timestamp "
           "height } tags { name value } } } pageInfo { hasNextPage } } }";

  doc.AddMember("query", rapidjson::Value(query.c_str(), alloc), alloc);

  rapidjson::StringBuffer buffer;
  rapidjson::Writer<rapidjson::StringBuffer> writer(buffer);
  doc.Accept(writer);
  return buffer.GetString();
}

std::string DriveReader::buildSnapshotQuery(const std::string &driveId,
                                            const std::string &cursor) {
  rapidjson::Document doc;
  doc.SetObject();
  rapidjson::Document::AllocatorType &alloc = doc.GetAllocator();

  std::string query =
      "query { transactions(tags: [{ name: \"Drive-Id\", values: [\"" +
      driveId + "\"] }, { name: \"Entity-Type\", values: [\"snapshot\"] }], "
      "first: " + std::to_string(kPageSize);
  if (!cursor.empty())
    query += ", after: \"" + cursor + "\"";
  query += ") { edges { cursor node { id owner { address } block { timestamp "
           "height } tags { name value } } } pageInfo { hasNextPage } } }";

  doc.AddMember("query", rapidjson::Value(query.c_str(), alloc), alloc);

  rapidjson::StringBuffer buffer;
  rapidjson::Writer<rapidjson::StringBuffer> writer(buffer);
  doc.Accept(writer);
  return buffer.GetString();
}

Result<std::vector<EntityRevision>>
DriveReader::parseRevisions(const std::string &payload) {
  rapidjson::Document doc;
  if (doc.Parse(payload.c_str()).HasParseError() || !doc.IsObject() ||
      !doc.HasMember("data") || !doc["data"].IsObject() ||
      !doc["data"].HasMember("transactions") ||
      !doc["data"]["transactions"].IsObject() ||
      !doc["data"]["transactions"].HasMember("edges") ||
      !doc["data"]["transactions"]["edges"].IsArray())
    return makeError(ErrorCode::Parse,
                     "DriveReader: invalid GraphQL response");

  std::vector<EntityRevision> revisions;
  for (auto &edge : doc["data"]["transactions"]["edges"].GetArray()) {
    if (!edge.IsObject() || !edge.HasMember("node") ||
        !edge["node"].IsObject())
      continue;

    const auto &node = edge["node"];
    EntityRevision rev;
    if (node.HasMember("id") && node["id"].IsString())
      rev.txId = node["id"].GetString();

    if (node.HasMember("block") && node["block"].IsObject()) {
      if (node["block"].HasMember("height") &&
          node["block"]["height"].IsUint64())
        rev.blockHeight = node["block"]["height"].GetUint64();
      if (node["block"].HasMember("timestamp") &&
          node["block"]["timestamp"].IsUint64())
        rev.timestamp = node["block"]["timestamp"].GetUint64();
    }

    if (node.HasMember("tags") && node["tags"].IsArray()) {
      for (auto &tag : node["tags"].GetArray()) {
        if (tag.IsObject() && tag.HasMember("name") && tag["name"].IsString() &&
            tag.HasMember("value") && tag["value"].IsString()) {
          rev.tags.emplace_back(tag["name"].GetString(),
                                tag["value"].GetString());
        }
      }
    }

    // Transactions that are not mined yet (or bundled DataItems without a
    // block) still carry a Unix-Time tag. Use it as a fallback timestamp so
    // newer revisions (rename/move/update) still win over older ones.
    if (rev.timestamp == 0) {
      const std::string unixTag = Tags::get(rev.tags, tags::kUnixTime);
      if (!unixTag.empty()) {
        char *end = nullptr;
        const unsigned long long value =
            std::strtoull(unixTag.c_str(), &end, 10);
        if (end != unixTag.c_str() && *end == '\0')
          rev.timestamp = static_cast<std::uint64_t>(value);
      }
    }

    if (!rev.txId.empty())
      revisions.push_back(std::move(rev));
  }
  return revisions;
}

DriveState DriveReader::buildState(const std::vector<EntityRevision> &revisions,
                                   const std::string &driveId,
                                   const std::string &password) {
  DriveState state;

  // Derive the drive key once if this is a private drive and we have a wallet
  // and password. The drive's privacy, signature type and key derivation come
  // from the drive entity's tags, which we find first.
  std::string privacy;
  std::string signatureType;
  std::string driveKeyDerivation;
  std::string driveCipherIv;
  for (const auto &rev : revisions) {
    if (Tags::get(rev.tags, tags::kEntityType) == tags::kEntityDrive) {
      privacy = Tags::get(rev.tags, tags::kDrivePrivacy);
      signatureType = Tags::get(rev.tags, tags::kSignatureType);
      driveKeyDerivation = Tags::get(rev.tags, tags::kDriveKeyDerivation);
      driveCipherIv = Tags::get(rev.tags, tags::kCipherIv);
      break;
    }
  }

  std::vector<artools::crypto::HKDF::BinaryContainer_t> driveKeys;
  bool haveDriveKey = false;
  if (privacy == tags::kPrivacyPrivate && _hasWallet && !password.empty()) {
    driveKeys = deriveDriveKeys(_wallet, driveId, signatureType,
                                driveKeyDerivation, password);
    haveDriveKey = !driveKeys.empty();
  }

  // Group revisions by entity UUID, keeping the newest per entity. The newest
  // is the one with the highest block height, then the highest Unix-Time.
  auto isNewer = [](const EntityRevision &a, const EntityRevision &b) {
    if (a.blockHeight != b.blockHeight) return a.blockHeight > b.blockHeight;
    return a.timestamp > b.timestamp;
  };

  std::map<std::string, EntityRevision> newestByEntity;
  for (const auto &rev : revisions) {
    std::string entityType = Tags::get(rev.tags, tags::kEntityType);
    std::string entityId;
    if (entityType == tags::kEntityDrive)
      entityId = Tags::get(rev.tags, tags::kDriveId);
    else if (entityType == tags::kEntityFolder)
      entityId = Tags::get(rev.tags, tags::kFolderId);
    else if (entityType == tags::kEntityFile)
      entityId = Tags::get(rev.tags, tags::kFileId);
    else
      continue; // snapshots, drive-state, drive-signature are not part of the
                // current-state reconstruction.

    if (entityId.empty()) continue;

    auto it = newestByEntity.find(entityId);
    if (it == newestByEntity.end() || isNewer(rev, it->second))
      newestByEntity[entityId] = rev;
  }

  // Resolve each newest revision into an entity struct.
  for (const auto &[entityId, rev] : newestByEntity) {
    std::string entityType = Tags::get(rev.tags, tags::kEntityType);
    std::string cipher = Tags::get(rev.tags, tags::kCipher);
    std::string cipherIv = Tags::get(rev.tags, tags::kCipherIv);
    bool isPrivate = (privacy == tags::kPrivacyPrivate);

    // Fetch and decrypt the metadata JSON.
    std::string metaJson = rev.metadataJson;
    if (metaJson.empty()) {
      try {
        metaJson = fetchTxDataRaw(_host, _port, rev.txId, isPrivate);
      } catch (const std::exception &) {
        continue; // metadata not resolvable; skip this entity
      }
    } else if (isPrivate) {
      // The metadata came from a snapshot, whose jsonMetadata is the
      // base64url-encoded ciphertext (fetchTxData decodes it for us when it
      // fetches the transaction). Decode it here so decryptMetadata receives
      // the raw ciphertext bytes.
      artools::crypto::BASE64url::CodingDataType metaBytes;
      artools::crypto::BASE64url::decode(metaJson, metaBytes);
      metaJson.assign(metaBytes.begin(), metaBytes.end());
    }
    if (isPrivate && haveDriveKey && !cipherIv.empty()) {
      // Try each candidate drive key (canonical password form first, then the
      // double-encoded form for non-ASCII passwords).
      //
      // Drive and Folder metadata are encrypted with the drive key D. File
      // metadata is encrypted with the file key F = HKDF-SHA256(D, salt="",
      // info=fileId), so derive F from each candidate D for file entities.
      bool decrypted = false;
      for (const auto &key : driveKeys) {
        try {
          if (entityType == tags::kEntityFile) {
            // File key F = HKDF-SHA256(D, salt=1 zero byte, info=fileId-16B).
            auto fileIdBytes = UUID::toBytes(entityId);
            artools::crypto::HKDF::BinaryContainer_t salt1(1, 0);
            auto fileKey = artools::crypto::HKDF::derive(
                key, salt1, fileIdBytes, 32);
            metaJson = decryptMetadata(fileKey, cipher, cipherIv, metaJson);
          } else {
            metaJson = decryptMetadata(key, cipher, cipherIv, metaJson);
          }
          decrypted = true;
          break;
        } catch (const std::exception &) {
          // Wrong key; try the next candidate.
        }
      }
      if (!decrypted) continue; // wrong password or tampered data; skip
    }

    if (entityType == tags::kEntityDrive) {
      auto parsed = Metadata::driveFromJson(metaJson);
      if (!parsed) continue; // Malformed metadata; skip this entity.
      auto drive = std::move(*parsed);
      drive.driveId = entityId;
      drive.privacy = privacy;
      drive.cipher = cipher;
      drive.cipherIv = cipherIv;
      drive.driveAuthMode = Tags::get(rev.tags, tags::kDriveAuthMode);
      drive.signatureType = signatureType;
      drive.driveKeyDerivation = driveKeyDerivation;
      drive.driveKeyId = Tags::get(rev.tags, tags::kDriveKeyId);
      drive.unixTime = rev.timestamp;
      state.drive = std::move(drive);
    } else if (entityType == tags::kEntityFolder) {
      auto parsed = Metadata::folderFromJson(metaJson);
      if (!parsed) continue;
      auto folder = std::move(*parsed);
      folder.folderId = entityId;
      folder.driveId = driveId;
      folder.parentFolderId = Tags::get(rev.tags, tags::kParentFolderId);
      folder.cipher = cipher;
      folder.cipherIv = cipherIv;
      folder.unixTime = rev.timestamp;
      state.folders[entityId] = std::move(folder);
    } else if (entityType == tags::kEntityFile) {
      auto parsed = Metadata::fileFromJson(metaJson);
      if (!parsed) continue;
      auto file = std::move(*parsed);
      file.fileId = entityId;
      file.driveId = driveId;
      file.parentFolderId = Tags::get(rev.tags, tags::kParentFolderId);
      file.cipher = cipher;
      file.cipherIv = cipherIv;
      file.unixTime = rev.timestamp;
      state.files[entityId] = std::move(file);
    }
  }

  // Top-level folders and files (no Parent-Folder-Id tag) belong to the root
  // folder. Apply this after the loop so the drive's rootFolderId is known.
  for (auto &[id, folder] : state.folders) {
    if (folder.parentFolderId.empty() && id != state.drive.rootFolderId)
      folder.parentFolderId = state.drive.rootFolderId;
  }
  for (auto &[id, file] : state.files) {
    if (file.parentFolderId.empty())
      file.parentFolderId = state.drive.rootFolderId;
  }

  return state;
}

DriveState DriveReader::readDrive(const std::string &driveId,
                                  const std::string &password) {
  return readDrive(nullptr, driveId, password);
}

std::vector<EntityRevision> DriveReader::fetchAllRevisions(
    const std::string &driveId) {
  std::vector<EntityRevision> revisions;
  std::string cursor;
  for (;;) {
    std::string body = buildQuery(driveId, cursor);
    std::string request =
        "POST /graphql HTTP/1.1\r\n"
        "Host: " + _host + "\r\n"
        "User-Agent: ar-tools/" ARTOOLS_VERSION "\r\n"
        "Accept: application/json\r\n"
        "Content-Type: application/json\r\n"
        "Content-Length: " + std::to_string(body.size()) + "\r\n"
        "Connection: close\r\n"
        "\r\n" +
        body;

    artools::transport::TLSClient client(_host, _port);
    BinaryContainer_t reqBin(request.begin(), request.end());
    client.write(reqBin);

    BinaryContainer_t response;
    client.read(response);

    artools::transport::TLSClient::ensureHttpSuccess(response, "DriveReader");

    std::string payload =
        artools::transport::TLSClient::extractPayload(response);
    if (payload.empty())
      throw std::runtime_error("DriveReader: empty GraphQL response");

    auto page = unwrapOrThrow(parseRevisions(payload));
    revisions.insert(revisions.end(), page.begin(), page.end());

    // Check for a next page via the pageInfo cursor.
    rapidjson::Document doc;
    if (doc.Parse(payload.c_str()).HasParseError() || !doc.IsObject() ||
        !doc.HasMember("data") || !doc["data"].IsObject() ||
        !doc["data"].HasMember("transactions") ||
        !doc["data"]["transactions"].IsObject() ||
        !doc["data"]["transactions"].HasMember("pageInfo") ||
        !doc["data"]["transactions"]["pageInfo"].IsObject() ||
        !doc["data"]["transactions"]["pageInfo"].HasMember("hasNextPage") ||
        !doc["data"]["transactions"]["pageInfo"]["hasNextPage"].IsBool() ||
        !doc["data"]["transactions"]["pageInfo"]["hasNextPage"].GetBool())
      break;

    const auto &edges = doc["data"]["transactions"]["edges"];
    if (!edges.IsArray() || edges.Empty()) break;
    const auto &lastEdge = edges[edges.Size() - 1];
    if (!lastEdge.IsObject() || !lastEdge.HasMember("cursor") ||
        !lastEdge["cursor"].IsString())
      break;
    cursor = lastEdge["cursor"].GetString();
  }
  return revisions;
}

std::string DriveReader::fetchTxData(const std::string &txId, bool isPrivate) {
  return fetchTxDataRaw(_host, _port, txId, isPrivate);
}

Snapshot DriveReader::fetchSnapshot(const std::string &driveId) {
  // Find the newest snapshot entity (highest Block-End) via GraphQL.
  std::vector<EntityRevision> snapRevs;
  std::string cursor;
  for (;;) {
    std::string body = buildSnapshotQuery(driveId, cursor);
    std::string request =
        "POST /graphql HTTP/1.1\r\n"
        "Host: " + _host + "\r\n"
        "User-Agent: ar-tools/" ARTOOLS_VERSION "\r\n"
        "Accept: application/json\r\n"
        "Content-Type: application/json\r\n"
        "Content-Length: " + std::to_string(body.size()) + "\r\n"
        "Connection: close\r\n"
        "\r\n" +
        body;

    artools::transport::TLSClient client(_host, _port);
    BinaryContainer_t reqBin(request.begin(), request.end());
    client.write(reqBin);

    BinaryContainer_t response;
    client.read(response);

    artools::transport::TLSClient::ensureHttpSuccess(response, "DriveReader");

    std::string payload =
        artools::transport::TLSClient::extractPayload(response);
    if (payload.empty())
      throw std::runtime_error("DriveReader: empty GraphQL response");

    auto page = unwrapOrThrow(parseRevisions(payload));
    snapRevs.insert(snapRevs.end(), page.begin(), page.end());

    rapidjson::Document doc;
    if (doc.Parse(payload.c_str()).HasParseError() || !doc.IsObject() ||
        !doc.HasMember("data") || !doc["data"].IsObject() ||
        !doc["data"].HasMember("transactions") ||
        !doc["data"]["transactions"].IsObject() ||
        !doc["data"]["transactions"].HasMember("pageInfo") ||
        !doc["data"]["transactions"]["pageInfo"].IsObject() ||
        !doc["data"]["transactions"]["pageInfo"].HasMember("hasNextPage") ||
        !doc["data"]["transactions"]["pageInfo"]["hasNextPage"].IsBool() ||
        !doc["data"]["transactions"]["pageInfo"]["hasNextPage"].GetBool())
      break;

    const auto &edges = doc["data"]["transactions"]["edges"];
    if (!edges.IsArray() || edges.Empty()) break;
    const auto &lastEdge = edges[edges.Size() - 1];
    if (!lastEdge.IsObject() || !lastEdge.HasMember("cursor") ||
        !lastEdge["cursor"].IsString())
      break;
    cursor = lastEdge["cursor"].GetString();
  }

  // Pick the newest snapshot (highest Block-End, then highest Unix-Time).
  const EntityRevision *newest = nullptr;
  for (const auto &rev : snapRevs) {
    if (Tags::get(rev.tags, tags::kEntityType) != tags::kEntitySnapshot)
      continue;
    if (!newest || rev.blockHeight > newest->blockHeight ||
        (rev.blockHeight == newest->blockHeight &&
         rev.timestamp > newest->timestamp)) {
      newest = &rev;
    }
  }
  if (!newest) return Snapshot{};

  // Fetch the snapshot's data body and parse it.
  std::string data = fetchTxDataRaw(_host, _port, newest->txId, false);
  Snapshot snap = unwrapOrThrow(SnapshotParser::parse(data));
  snap.snapshotId = Tags::get(newest->tags, tags::kSnapshotId);
  snap.driveId = driveId;
  snap.blockStart = 0;
  // The Block-End tag is the highest block height covered by the snapshot's
  // rolled-up transactions. It is NOT the block height of the snapshot
  // transaction itself (which is always >= Block-End). Using the transaction
  // height here would overstate the covered range and cause readDrive() to
  // skip transactions between Block-End and the snapshot's own height.
  std::string blockEndStr = Tags::get(newest->tags, tags::kBlockEnd);
  snap.blockEnd = blockEndStr.empty()
                      ? newest->blockHeight
                      : std::strtoull(blockEndStr.c_str(), nullptr, 10);
  snap.unixTime = newest->timestamp;
  return snap;
}

DriveSignatureEntity DriveReader::readDriveSignature(
    const std::string &driveId) {
  // Find the newest drive-signature entity via GraphQL.
  std::vector<EntityRevision> sigRevs;
  std::string cursor;
  for (;;) {
    std::string body = buildQuery(driveId, cursor);
    std::string request =
        "POST /graphql HTTP/1.1\r\n"
        "Host: " + _host + "\r\n"
        "User-Agent: ar-tools/" ARTOOLS_VERSION "\r\n"
        "Accept: application/json\r\n"
        "Content-Type: application/json\r\n"
        "Content-Length: " + std::to_string(body.size()) + "\r\n"
        "Connection: close\r\n"
        "\r\n" +
        body;

    artools::transport::TLSClient client(_host, _port);
    BinaryContainer_t reqBin(request.begin(), request.end());
    client.write(reqBin);

    BinaryContainer_t response;
    client.read(response);

    artools::transport::TLSClient::ensureHttpSuccess(response, "DriveReader");

    std::string payload =
        artools::transport::TLSClient::extractPayload(response);
    if (payload.empty())
      throw std::runtime_error("DriveReader: empty GraphQL response");

    auto page = unwrapOrThrow(parseRevisions(payload));
    sigRevs.insert(sigRevs.end(), page.begin(), page.end());

    rapidjson::Document doc;
    if (doc.Parse(payload.c_str()).HasParseError() || !doc.IsObject() ||
        !doc.HasMember("data") || !doc["data"].IsObject() ||
        !doc["data"].HasMember("transactions") ||
        !doc["data"]["transactions"].IsObject() ||
        !doc["data"]["transactions"].HasMember("pageInfo") ||
        !doc["data"]["transactions"]["pageInfo"].IsObject() ||
        !doc["data"]["transactions"]["pageInfo"].HasMember("hasNextPage") ||
        !doc["data"]["transactions"]["pageInfo"]["hasNextPage"].IsBool() ||
        !doc["data"]["transactions"]["pageInfo"]["hasNextPage"].GetBool())
      break;

    const auto &edges = doc["data"]["transactions"]["edges"];
    if (!edges.IsArray() || edges.Empty()) break;
    const auto &lastEdge = edges[edges.Size() - 1];
    if (!lastEdge.IsObject() || !lastEdge.HasMember("cursor") ||
        !lastEdge["cursor"].IsString())
      break;
    cursor = lastEdge["cursor"].GetString();
  }

  // Pick the newest drive-signature entity (highest block height, then
  // highest Unix-Time).
  const EntityRevision *newest = nullptr;
  for (const auto &rev : sigRevs) {
    if (Tags::get(rev.tags, tags::kEntityType) !=
        tags::kEntityDriveSignature)
      continue;
    if (!newest || rev.blockHeight > newest->blockHeight ||
        (rev.blockHeight == newest->blockHeight &&
         rev.timestamp > newest->timestamp)) {
      newest = &rev;
    }
  }
  if (!newest) return DriveSignatureEntity{};

  // Fetch the encrypted signature data (base64url-decoded).
  std::string data = fetchTxDataRaw(_host, _port, newest->txId, true);

  DriveSignatureEntity sig;
  sig.driveId = driveId;
  sig.signatureFormat = Tags::get(newest->tags, tags::kSignatureFormat);
  sig.cipher = Tags::get(newest->tags, tags::kCipher);
  sig.cipherIv = Tags::get(newest->tags, tags::kCipherIv);
  sig.unixTime = newest->timestamp;
  sig.data.assign(data.begin(), data.end());
  return sig;
}

artools::crypto::HKDF::BinaryContainer_t DriveReader::deriveLegacyDriveKey(
    const std::string &driveId, const std::string &password) {
  if (!_hasWallet)
    throw std::runtime_error("DriveReader: no wallet for legacy drive key");

  // 1. Read the Drive Signature entity.
  DriveSignatureEntity sig = readDriveSignature(driveId);
  if (sig.data.empty() || sig.cipherIv.empty())
    throw std::runtime_error("DriveReader: no drive signature found");

  // 2. Derive the version 2 drive key. The wallet signs the signing key
  //    "drive" || driveIdBytes with a version 2 signature, then HKDF-SHA256
  //    with the password.
  std::string v2Signature = signDriveKey(_wallet, driveId, tags::kSignatureType2);

  artools::crypto::BASE64url::CodingDataType v2SigBytes;
  artools::crypto::BASE64url::decode(v2Signature, v2SigBytes);
  artools::crypto::HKDF::BinaryContainer_t salt1(1, 0);
  auto v2Key = artools::crypto::HKDF::derive(
      v2SigBytes, salt1,
      artools::crypto::HKDF::BinaryContainer_t(password.begin(),
                                               password.end()),
      32);

  // 3. Decrypt the Drive Signature entity with the version 2 key to recover
  //    the version 1 signature.
  artools::crypto::BASE64url::CodingDataType ivBytes;
  artools::crypto::BASE64url::decode(sig.cipherIv, ivBytes);
  artools::crypto::AESGCM::BinaryContainer_t cipherBytes(sig.data.begin(),
                                                         sig.data.end());
  std::string v1Signature =
      artools::crypto::AESGCM::decrypt(v2Key, ivBytes, cipherBytes);

  // 4. Decode the version 1 signature and derive the original drive key with
  //    HKDF-SHA256(signature, salt=1 zero byte, info=password).
  artools::crypto::BASE64url::CodingDataType v1SigBytes;
  artools::crypto::BASE64url::decode(v1Signature, v1SigBytes);
  return artools::crypto::HKDF::derive(
      v1SigBytes, salt1,
      artools::crypto::HKDF::BinaryContainer_t(password.begin(),
                                               password.end()),
      32);
}

std::map<std::string, artools::crypto::HKDF::BinaryContainer_t>
DriveReader::loadDriveKeyRing(const std::string &driveId,
                              const std::string &password) {
  std::map<std::string, artools::crypto::HKDF::BinaryContainer_t> ring;

  // Find all drive-key entities via GraphQL.
  std::vector<EntityRevision> keyRevs;
  std::string cursor;
  for (;;) {
    std::string body = buildQuery(driveId, cursor);
    std::string request =
        "POST /graphql HTTP/1.1\r\n"
        "Host: " + _host + "\r\n"
        "User-Agent: ar-tools/" ARTOOLS_VERSION "\r\n"
        "Accept: application/json\r\n"
        "Content-Type: application/json\r\n"
        "Content-Length: " + std::to_string(body.size()) + "\r\n"
        "Connection: close\r\n"
        "\r\n" +
        body;

    artools::transport::TLSClient client(_host, _port);
    BinaryContainer_t reqBin(request.begin(), request.end());
    client.write(reqBin);

    BinaryContainer_t response;
    client.read(response);

    artools::transport::TLSClient::ensureHttpSuccess(response, "DriveReader");

    std::string payload =
        artools::transport::TLSClient::extractPayload(response);
    if (payload.empty())
      throw std::runtime_error("DriveReader: empty GraphQL response");

    auto page = unwrapOrThrow(parseRevisions(payload));
    keyRevs.insert(keyRevs.end(), page.begin(), page.end());

    rapidjson::Document doc;
    if (doc.Parse(payload.c_str()).HasParseError() || !doc.IsObject() ||
        !doc.HasMember("data") || !doc["data"].IsObject() ||
        !doc["data"].HasMember("transactions") ||
        !doc["data"]["transactions"].IsObject() ||
        !doc["data"]["transactions"].HasMember("pageInfo") ||
        !doc["data"]["transactions"]["pageInfo"].IsObject() ||
        !doc["data"]["transactions"]["pageInfo"].HasMember("hasNextPage") ||
        !doc["data"]["transactions"]["pageInfo"]["hasNextPage"].IsBool() ||
        !doc["data"]["transactions"]["pageInfo"]["hasNextPage"].GetBool())
      break;

    const auto &edges = doc["data"]["transactions"]["edges"];
    if (!edges.IsArray() || edges.Empty()) break;
    const auto &lastEdge = edges[edges.Size() - 1];
    if (!lastEdge.IsObject() || !lastEdge.HasMember("cursor") ||
        !lastEdge["cursor"].IsString())
      break;
    cursor = lastEdge["cursor"].GetString();
  }

  // The wallet's Signature-Type 2 signature and owner address, shared by all
  // drive-key derivations.
  artools::crypto::PEM::BinaryContainer_t signingKey;
  const std::string kDrivePrefix = "drive";
  signingKey.insert(signingKey.end(), kDrivePrefix.begin(), kDrivePrefix.end());
  auto driveIdBytes = uuidToBytes(driveId);
  signingKey.insert(signingKey.end(), driveIdBytes.begin(), driveIdBytes.end());

  std::string signature;
  auto owner = _wallet.get_n();
  auto digest = ANS104::getSignatureData(
      "1", owner, {}, {}, {{"Action", "Drive-Signature-V2"}}, signingKey);
  if (!_wallet.signRaw(digest, signature))
    throw std::runtime_error("DriveReader: wallet signing failed");
  artools::crypto::BASE64url::CodingDataType sigBytes;
  artools::crypto::BASE64url::decode(signature, sigBytes);

  artools::crypto::SHA256 sha(owner.data(), owner.size());
  auto hash = sha.getHash();
  std::string ownerAddress;
  artools::crypto::BASE64url::encode(
      artools::crypto::BASE64url::CodingDataType(hash.begin(), hash.end()),
      ownerAddress);

  // Try the password on every drive-key entity. One that doesn't open is
  // ignored, as long as another does.
  for (const auto &rev : keyRevs) {
    if (Tags::get(rev.tags, tags::kEntityType) != tags::kEntityDriveKey)
      continue;
    std::string driveKeyId = Tags::get(rev.tags, tags::kDriveKeyId);
    std::string cipherIv = Tags::get(rev.tags, tags::kCipherIv);
    if (driveKeyId.empty() || cipherIv.empty()) continue;

    try {
      // Derive the key K that this entity introduces.
      auto k = DriveKeyVersions::deriveKey(password, ownerAddress, sigBytes,
                                           driveId, driveKeyId);
      // Fetch and decrypt the record.
      std::string data = fetchTxDataRaw(_host, _port, rev.txId, true);
      artools::crypto::HKDF::BinaryContainer_t dataBytes(data.begin(),
                                                         data.end());
      auto record = DriveKeyVersions::decryptRecord(k, cipherIv, driveId,
                                                    driveKeyId, dataBytes);

      // The key that opened this entity is the current key.
      ring[driveKeyId] = k;
      // Add every earlier key from the record.
      for (const auto &entry : record.keys) {
        artools::crypto::BASE64url::CodingDataType keyBytes;
        if (artools::crypto::BASE64url::decode(entry.key, keyBytes) &&
            keyBytes.size() == 32) {
          ring[entry.id] = keyBytes;
        }
      }
    } catch (const std::exception &) {
      // Wrong password or tampered data; try the next entity.
    }
  }

  return ring;
}

std::map<std::string, std::string>
DriveReader::fetchTxTags(const std::string &txId) {
  rapidjson::Document doc;
  doc.SetObject();
  rapidjson::Document::AllocatorType &alloc = doc.GetAllocator();

  std::string query =
      "query { transactions(ids: [\"" + txId +
      "\"]) { edges { node { id tags { name value } } } } }";
  doc.AddMember("query", rapidjson::Value(query.c_str(), alloc), alloc);

  rapidjson::StringBuffer buffer;
  rapidjson::Writer<rapidjson::StringBuffer> writer(buffer);
  doc.Accept(writer);
  std::string body = buffer.GetString();

  std::string request =
      "POST /graphql HTTP/1.1\r\n"
      "Host: " + _host + "\r\n"
      "User-Agent: ar-tools/" ARTOOLS_VERSION "\r\n"
      "Accept: application/json\r\n"
      "Content-Type: application/json\r\n"
      "Content-Length: " + std::to_string(body.size()) + "\r\n"
      "Connection: close\r\n"
      "\r\n" +
      body;

  artools::transport::TLSClient client(_host, _port);
  BinaryContainer_t reqBin(request.begin(), request.end());
  client.write(reqBin);

  BinaryContainer_t response;
  client.read(response);

  artools::transport::TLSClient::ensureHttpSuccess(response, "DriveReader");

  std::string payload =
      artools::transport::TLSClient::extractPayload(response);

  std::map<std::string, std::string> tags;
  rapidjson::Document resp;
  if (resp.Parse(payload.c_str()).HasParseError() || !resp.IsObject() ||
      !resp.HasMember("data") || !resp["data"].IsObject() ||
      !resp["data"].HasMember("transactions") ||
      !resp["data"]["transactions"].IsObject() ||
      !resp["data"]["transactions"].HasMember("edges") ||
      !resp["data"]["transactions"]["edges"].IsArray())
    return tags;

  for (auto &edge : resp["data"]["transactions"]["edges"].GetArray()) {
    if (!edge.IsObject() || !edge.HasMember("node") ||
        !edge["node"].IsObject())
      continue;
    const auto &node = edge["node"];
    if (!node.HasMember("tags") || !node["tags"].IsArray()) continue;
    for (auto &tag : node["tags"].GetArray()) {
      if (tag.IsObject() && tag.HasMember("name") && tag["name"].IsString() &&
          tag.HasMember("value") && tag["value"].IsString()) {
        tags[tag["name"].GetString()] = tag["value"].GetString();
      }
    }
  }
  return tags;
}

std::string DriveReader::resolveDataCipherIv(
    const std::map<std::string, std::string> &dataTags,
    const std::string &metadataCipherIv) {
  auto it = dataTags.find(tags::kCipherIv);
  if (it != dataTags.end() && !it->second.empty()) return it->second;
  return metadataCipherIv;
}

std::string DriveReader::fetchFileData(const std::string &driveId,
                                       const std::string &fileId,
                                       const std::string &dataTxId,
                                       const std::string &cipher,
                                       const std::string &cipherIv,
                                       const std::string &signatureType,
                                       const std::string &driveKeyDerivation,
                                       const std::string &password) {
  // Fetch the raw data transaction bytes.
  bool isPrivate = !cipher.empty();
  std::string data = fetchTxDataRaw(_host, _port, dataTxId, isPrivate);

  // Public files are returned as-is.
  if (!isPrivate) return data;

  if (!_hasWallet || password.empty())
    throw std::runtime_error(
        "DriveReader: private file needs a wallet and password");

  // The Cipher-IV of the data transaction is stored on the data transaction's
  // own tags, not on the file's metadata transaction. Prefer it over the
  // metadata-derived value passed in, falling back to the parameter when the
  // data transaction has no Cipher-IV tag (e.g. some older uploads).
  std::string dataCipherIv = cipherIv;
  try {
    auto dataTags = fetchTxTags(dataTxId);
    dataCipherIv = resolveDataCipherIv(dataTags, cipherIv);
  } catch (const std::exception &) {
    // Tag lookup failed; fall back to the metadata-derived Cipher-IV.
  }

  // Derive the file key: F = HKDF-SHA256(driveKey, salt=1 zero byte,
  // info=fileId-16B).
  artools::crypto::BASE64url::CodingDataType ivBytes;
  artools::crypto::BASE64url::decode(dataCipherIv, ivBytes);
  artools::crypto::AESGCM::BinaryContainer_t cipherBytes(data.begin(),
                                                         data.end());
  auto fileIdBytes = UUID::toBytes(fileId);
  artools::crypto::HKDF::BinaryContainer_t salt1(1, 0);

  // Try the drive's signature type first, then the other one. A file may have
  // been written under an earlier drive key (e.g. before the drive was
  // upgraded to Signature-Type 2).
  std::vector<std::string> sigTypes;
  sigTypes.push_back(signatureType.empty() ? tags::kSignatureType1
                                           : signatureType);
  if (signatureType == tags::kSignatureType2)
    sigTypes.push_back(tags::kSignatureType1);
  else if (signatureType != tags::kSignatureType1)
    sigTypes.push_back(tags::kSignatureType2);

  for (const auto &sigType : sigTypes) {
    auto driveKeys = deriveDriveKeys(_wallet, driveId, sigType,
                                     driveKeyDerivation, password);
    for (const auto &driveKey : driveKeys) {
      auto fileKey = artools::crypto::HKDF::derive(driveKey, salt1, fileIdBytes,
                                                   32);
      try {
        if (cipher == tags::kCipherAes256Ctr)
          return artools::crypto::AESCTR::decrypt(fileKey, ivBytes,
                                                  cipherBytes);
        return artools::crypto::AESGCM::decrypt(fileKey, ivBytes, cipherBytes);
      } catch (const std::exception &) {
        // Wrong key; try the next candidate.
      }
    }
  }

  // The direct keys did not open the file. This may be an upgraded V1 drive:
  // the file was written under the original (type 1) drive key, which is
  // stored encrypted in a drive-signature entity. Derive the original drive
  // key via the upgrade path and try it.
  try {
    auto legacyKey = deriveLegacyDriveKey(driveId, password);
    auto fileKey = artools::crypto::HKDF::derive(legacyKey, salt1, fileIdBytes,
                                                 32);
    if (cipher == tags::kCipherAes256Ctr)
      return artools::crypto::AESCTR::decrypt(fileKey, ivBytes, cipherBytes);
    return artools::crypto::AESGCM::decrypt(fileKey, ivBytes, cipherBytes);
  } catch (const std::exception &) {
    // No drive-signature entity or the legacy key did not open the file.
  }

  throw std::runtime_error("DriveReader: file decryption failed");
}

void DriveReader::fetchFileDataToStream(
    std::ostream &out, const std::string &driveId, const std::string &fileId,
    const std::string &dataTxId, const std::string &cipher,
    const std::string &cipherIv, const std::string &signatureType,
    const std::string &driveKeyDerivation, const std::string &password) {
  // Fetch and decrypt the file data, then write it to the stream in one pass.
  // The plaintext is produced by fetchFileData(); writing it directly to the
  // caller's stream avoids holding a second copy in the caller's memory.
  std::string data = fetchFileData(driveId, fileId, dataTxId, cipher, cipherIv,
                                   signatureType, driveKeyDerivation, password);
  out.write(data.data(), static_cast<std::streamsize>(data.size()));
  if (!out) throw std::runtime_error("DriveReader: write to stream failed");
}

DriveState DriveReader::readDrive(SnapshotCache *cache,
                                  const std::string &driveId,
                                  const std::string &password) {
  std::vector<EntityRevision> allRevisions;

  // 1. Seed the state from a snapshot if one is available.
  const Snapshot *cached = cache ? cache->get(driveId) : nullptr;
  if (cached) {
    auto seeded = SnapshotParser::toRevisions(*cached);
    allRevisions.insert(allRevisions.end(), seeded.begin(), seeded.end());
  }

  // 2. Fetch all transactions of the drive. When a snapshot was used, only
  //    transactions after its Block-End are needed; the snapshot already
  //    covers everything up to that height.
  std::string cursor;
  std::uint64_t minBlock = cached ? cached->blockEnd + 1 : 0;

  for (;;) {
    std::string body = buildQuery(driveId, cursor, minBlock);
    std::string request =
        "POST /graphql HTTP/1.1\r\n"
        "Host: " + _host + "\r\n"
        "User-Agent: ar-tools/" ARTOOLS_VERSION "\r\n"
        "Accept: application/json\r\n"
        "Content-Type: application/json\r\n"
        "Content-Length: " + std::to_string(body.size()) + "\r\n"
        "Connection: close\r\n"
        "\r\n" +
        body;

    artools::transport::TLSClient client(_host, _port);
    BinaryContainer_t reqBin(request.begin(), request.end());
    client.write(reqBin);

    BinaryContainer_t response;
    client.read(response);

    artools::transport::TLSClient::ensureHttpSuccess(response, "DriveReader");

    std::string payload =
        artools::transport::TLSClient::extractPayload(response);
    if (payload.empty())
      throw std::runtime_error("DriveReader: empty GraphQL response");

    auto page = unwrapOrThrow(parseRevisions(payload));
    // Skip revisions already covered by the snapshot.
    for (auto &rev : page) {
      if (rev.blockHeight >= minBlock) allRevisions.push_back(std::move(rev));
    }

    // Check for a next page via the pageInfo cursor.
    rapidjson::Document doc;
    if (doc.Parse(payload.c_str()).HasParseError() || !doc.IsObject() ||
        !doc.HasMember("data") || !doc["data"].IsObject() ||
        !doc["data"].HasMember("transactions") ||
        !doc["data"]["transactions"].IsObject() ||
        !doc["data"]["transactions"].HasMember("pageInfo") ||
        !doc["data"]["transactions"]["pageInfo"].IsObject() ||
        !doc["data"]["transactions"]["pageInfo"].HasMember("hasNextPage") ||
        !doc["data"]["transactions"]["pageInfo"]["hasNextPage"].IsBool() ||
        !doc["data"]["transactions"]["pageInfo"]["hasNextPage"].GetBool())
      break;

    const auto &edges = doc["data"]["transactions"]["edges"];
    if (!edges.IsArray() || edges.Empty()) break;
    const auto &lastEdge = edges[edges.Size() - 1];
    if (!lastEdge.IsObject() || !lastEdge.HasMember("cursor") ||
        !lastEdge["cursor"].IsString())
      break;
    cursor = lastEdge["cursor"].GetString();
  }

  // 3. Try to find a newer snapshot on the gateway and cache it for future
  //    reads. SnapshotCache::put keeps only the newest snapshot (higher
  //    Block-End), so a stale cached snapshot is replaced by a newer one.
  if (cache) {
    try {
      Snapshot snap = fetchSnapshot(driveId);
      if (!snap.entries.empty()) cache->put(snap);
    } catch (const std::exception &) {
      // No snapshot available; fall back to the full GraphQL sync.
    }
  }

  return buildState(allRevisions, driveId, password);
}

} // namespace arfs
} // namespace artools
