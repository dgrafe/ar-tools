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

#include "Commands.h"

#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include "Common.h"

#include <arfs/ArfsWriter.h>
#include <arfs/DriveCache.h>
#include <arfs/DriveReader.h>
#include <arfs/DriveStateCache.h>
#include <arfs/Snapshot.h>
#include <cli/Cli.h>
#include <cli/Options.h>
#include <cli/Paths.h>
#include <cli/Secret.h>
#include <cli/WalletLoader.h>
#include <wallet.h>

namespace artools::ardrive {

/**
 * @brief Creates a new ArFS drive (Drive + Root Folder) and uploads it to
 *        Turbo.
 *
 * @param wallet the wallet
 * @param argv   the argument vector
 * @param argc   the number of arguments
 * @param start  index of the first option
 * @return       0 on success, non-zero on failure
 */
int cmdCreateDrive(const artools::wallet::WalletInstance_t &wallet, char **argv,
                   int argc, int start) {
  if (start >= argc)
    throw std::runtime_error("create-drive requires a <name>");
  std::string name = argv[start++];

  artools::cli::Options opts;
  addDriveCommonOptions(opts, /*withOwner=*/false);
  opts.addFlag("--private");
  opts.parse(argv, argc, artools::types::ArgumentStart(start));

  bool isPrivate = opts.has("--private");
  auto driveOpts = parseDriveOptions(opts);

  // create-drive always needs a wallet (to sign the DataItems).
  auto effective = artools::cli::loadEffectiveWallet(wallet);

  // Build the writer against the gateway (or the default Turbo endpoint).
  auto writer = makeWriter(driveOpts.gateway);

  std::string driveId = writer.createDrive(effective->getPEM(), name,
                                           isPrivate, driveOpts.password);

  std::cout << "Created drive '" << name << "' (" << driveId << ")"
            << (isPrivate ? " [private]" : " [public]") << '\n';
  return 0;
}
/**
 * @brief Creates a new folder inside a drive.
 *
 * @param wallet the wallet
 * @param argv   the argument vector
 * @param argc   the number of arguments
 * @param start  index of the first option
 * @return       0 on success, non-zero on failure
 */
int cmdCreateFolder(const artools::wallet::WalletInstance_t &wallet,
                    char **argv, int argc, int start) {
  if (start >= argc)
    throw std::runtime_error("create-folder requires a <drive-id>");
  std::string driveId = argv[start++];
  if (start >= argc)
    throw std::runtime_error("create-folder requires a <name>");
  std::string name = argv[start++];

  artools::cli::Options opts;
  addDriveCommonOptions(opts, /*withOwner=*/false);
  opts.addValue("--parent", "a folder id");
  opts.parse(argv, argc, artools::types::ArgumentStart(start));

  std::string parentFolderId = opts.value("--parent");
  auto session = loadDrive(wallet, driveId, parseDriveOptions(opts));
  const auto &state = session.state;
  bool isPrivate = (state.drive.privacy == artools::arfs::tags::kPrivacyPrivate);

  auto writer = makeWriter(session.gateway);

  std::string folderId = writer.createFolder(
      session.effectiveWallet->getPEM(), driveId, name, parentFolderId,
      state.drive.rootFolderId, isPrivate, session.password);

  std::cout << "Created folder '" << name << "' (" << folderId << ")"
            << (isPrivate ? " [private]" : " [public]") << '\n';
  return 0;
}
/**
 * @brief Creates a snapshot of a drive.
 *
 * @param wallet the wallet
 * @param argv   the argument vector
 * @param argc   the number of arguments
 * @param start  index of the first option
 * @return       0 on success, non-zero on failure
 */
int cmdCreateSnapshot(const artools::wallet::WalletInstance_t &wallet,
                      char **argv, int argc, int start) {
  if (start >= argc)
    throw std::runtime_error("create-snapshot requires a <drive-id>");
  std::string driveId = argv[start++];

  artools::cli::Options opts;
  addDriveCommonOptions(opts, /*withOwner=*/false);
  opts.parse(argv, argc, artools::types::ArgumentStart(start));

  auto driveOpts = parseDriveOptions(opts);

  // create-snapshot always needs a wallet (to sign the DataItems).
  auto effective = artools::cli::loadEffectiveWallet(wallet);

  const auto endpoint = resolveGateway(driveOpts.gateway);
  auto writer = makeWriter(driveOpts.gateway);

  std::string snapshotId =
      writer.createSnapshot(effective->getPEM(), driveId, endpoint.host,
                            endpoint.port, driveOpts.password);

  std::cout << "Created snapshot '" << snapshotId << "' for drive " << driveId
            << '\n';
  return 0;
}
/**
 * @brief Creates an Arweave path manifest for a folder's files.
 *
 * @param wallet the wallet
 * @param argv   the argument vector
 * @param argc   the number of arguments
 * @param start  index of the first option
 * @return       0 on success, non-zero on failure
 */
int cmdCreateManifest(const artools::wallet::WalletInstance_t &wallet,
                      char **argv, int argc, int start) {
  if (start >= argc)
    throw std::runtime_error("create-manifest requires a <drive-id>");
  std::string driveId = argv[start++];

  artools::cli::Options opts;
  addDriveCommonOptions(opts, /*withOwner=*/false);
  opts.addValue("--folder", "a folder id");
  opts.parse(argv, argc, artools::types::ArgumentStart(start));

  std::string folderId = opts.value("--folder");
  auto driveOpts = parseDriveOptions(opts);

  // create-manifest always needs a wallet (to sign the DataItems).
  auto effective = artools::cli::loadEffectiveWallet(wallet);

  const auto endpoint = resolveGateway(driveOpts.gateway);
  auto writer = makeWriter(driveOpts.gateway);

  std::string manifestTxId =
      writer.createManifest(effective->getPEM(), driveId, folderId,
                            endpoint.host, endpoint.port, driveOpts.password);

  std::cout << "Created manifest '" << manifestTxId << "' for drive " << driveId
            << '\n';
  return 0;
}
/**
 * @brief Uploads a file to a drive.
 *
 * @param wallet the wallet
 * @param argv   the argument vector
 * @param argc   the number of arguments
 * @param start  index of the first option
 * @return       0 on success, non-zero on failure
 */
int cmdUpload(const artools::wallet::WalletInstance_t &wallet, char **argv,
              int argc, int start) {
  if (start >= argc)
    throw std::runtime_error("upload requires a <drive-id>");
  std::string driveId = argv[start++];
  if (start >= argc)
    throw std::runtime_error("upload requires a <path>");
  std::string path = argv[start++];

  artools::cli::Options opts;
  addDriveCommonOptions(opts, /*withOwner=*/false);
  opts.addValue("--parent", "a folder id");
  opts.addValue("--file-id", "a file id");
  opts.addValue("--content-type", "a value");
  opts.parse(argv, argc, artools::types::ArgumentStart(start));

  std::string parentFolderId = opts.value("--parent");
  std::string updateFileId = opts.value("--file-id");
  std::string contentType = opts.value("--content-type");
  auto session = loadDrive(wallet, driveId, parseDriveOptions(opts));
  const auto &state = session.state;
  bool isPrivate = (state.drive.privacy == artools::arfs::tags::kPrivacyPrivate);

  // Read the file data from disk.
  std::ifstream in(path, std::ios::binary);
  if (!in) throw std::runtime_error("cannot open file: " + path);
  artools::arfs::ArfsWriter::BinaryContainer_t data(
      (std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());

  // The file name is the basename of the path.
  auto slash = path.find_last_of('/');
  std::string name = slash == std::string::npos ? path : path.substr(slash + 1);

  // Default content type from the file extension.
  if (contentType.empty())
    contentType = artools::arfs::ArfsWriter::contentTypeForName(name);

  auto writer = makeWriter(session.gateway);

  std::string fileId = writer.createFile(
      session.effectiveWallet->getPEM(), driveId, parentFolderId, name, data,
      contentType, isPrivate, session.password, updateFileId,
      state.drive.rootFolderId);

  std::cout << "Uploaded file '" << name << "' (" << fileId << ")"
            << (isPrivate ? " [private]" : " [public]") << '\n';
  return 0;
}
/**
 * @brief Recursively uploads a local directory to a drive.
 *
 * @param wallet the wallet
 * @param argv   the argument vector
 * @param argc   the number of arguments
 * @param start  index of the first option
 * @return       0 on success, non-zero on failure
 */
int cmdUploadFolder(const artools::wallet::WalletInstance_t &wallet,
                    char **argv, int argc, int start) {
  if (start >= argc)
    throw std::runtime_error("upload-folder requires a <drive-id>");
  std::string driveId = argv[start++];
  if (start >= argc)
    throw std::runtime_error("upload-folder requires a <path>");
  std::string path = argv[start++];

  artools::cli::Options opts;
  addDriveCommonOptions(opts, /*withOwner=*/false);
  opts.addValue("--parent", "a folder id");
  opts.parse(argv, argc, artools::types::ArgumentStart(start));

  std::string parentFolderId = opts.value("--parent");
  auto session = loadDrive(wallet, driveId, parseDriveOptions(opts));
  const auto &state = session.state;
  bool isPrivate = (state.drive.privacy == artools::arfs::tags::kPrivacyPrivate);

  auto writer = makeWriter(session.gateway);

  std::string folderId = writer.uploadFolder(
      session.effectiveWallet->getPEM(), driveId, path, parentFolderId,
      state.drive.rootFolderId, isPrivate, session.password);

  std::cout << "Uploaded folder '" << path << "' (" << folderId << ")"
            << (isPrivate ? " [private]" : " [public]") << '\n';
  return 0;
}

// ---------------------------------------------------------------------------
// Rename / move helpers
// ---------------------------------------------------------------------------

enum class EntityKind { File, Folder };

struct ResolvedEntity {
  EntityKind kind;
  std::string id;
};

struct EntityCandidate {
  EntityKind kind;
  std::string id;
};

std::string kindName(EntityKind kind) {
  return kind == EntityKind::File ? "file" : "folder";
}

// Returns true if folderId is ancestorId itself or lies below it in the folder
// tree.
bool isFolderInSubtree(const artools::arfs::DriveState &state,
                       const artools::types::AncestorId &ancestorId,
                       const artools::types::FolderId &folderId) {
  const std::string &ancestorStr = ancestorId.str();
  std::string cur = folderId.str();
  while (!cur.empty()) {
    if (cur == ancestorStr) return true;
    auto it = state.folders.find(cur);
    if (it == state.folders.end()) return false;
    cur = it->second.parentFolderId;
  }
  return false;
}

// Resolves a folder argument (UUID or folder name) to a folder id. The drive
// root is accepted by its id or by the drive (root folder) name.
std::string resolveFolderTarget(const artools::arfs::DriveState &state,
                                const std::string &arg) {
  if (state.folders.count(arg) > 0) return arg;
  if (arg == state.drive.rootFolderId) return arg;

  std::vector<std::string> matches;
  for (const auto &[id, f] : state.folders) {
    if (f.name == arg) matches.push_back(id);
  }
  if (matches.size() == 1) return matches[0];
  if (matches.size() > 1) {
    std::string msg = "ambiguous folder name '" + arg + "': " +
                      std::to_string(matches.size()) +
                      " folders match. Use the folder's UUID instead:";
    for (const auto &id : matches) msg += "\n  " + id;
    throw std::runtime_error(msg);
  }
  throw std::runtime_error("folder not found: " + arg);
}

// Returns a folder's display name, falling back to the drive name for the
// root folder.
std::string folderDisplayName(const artools::arfs::DriveState &state,
                              const std::string &folderId) {
  if (folderId == state.drive.rootFolderId) return state.drive.name;
  auto it = state.folders.find(folderId);
  return it == state.folders.end() ? folderId : it->second.name;
}

// Resolves a file or folder reference (UUID or unique name) for rename/move.
ResolvedEntity resolveEntityForRename(const artools::arfs::DriveState &state,
                                      const std::string &arg) {
  if (state.files.count(arg) > 0) return {EntityKind::File, arg};
  if (state.folders.count(arg) > 0) return {EntityKind::Folder, arg};

  std::vector<EntityCandidate> candidates;
  for (const auto &[id, f] : state.files) {
    if (f.name == arg) candidates.push_back({EntityKind::File, id});
  }
  for (const auto &[id, f] : state.folders) {
    // The drive root folder cannot be renamed or moved as an entity.
    if (id != state.drive.rootFolderId && f.name == arg)
      candidates.push_back({EntityKind::Folder, id});
  }

  if (candidates.size() == 1) return {candidates[0].kind, candidates[0].id};
  if (candidates.size() > 1) {
    std::string msg = "ambiguous entity name '" + arg + "': " +
                      std::to_string(candidates.size()) +
                      " entities match. Use the UUID instead:";
    for (const auto &c : candidates)
      msg += "\n  " + c.id + "  (" + kindName(c.kind) + ")";
    throw std::runtime_error(msg);
  }
  throw std::runtime_error("file or folder not found: " + arg);
}

// Rejects a rename/move when another entity with the same name already exists
// in the destination folder. excludeId is the entity being renamed/moved.
void ensureNameAvailable(const artools::arfs::DriveState &state,
                         const std::string &parentFolderId,
                         const std::string &name,
                         const std::string &excludeId) {
  for (const auto &[id, f] : state.files) {
    if (id != excludeId && f.parentFolderId == parentFolderId &&
        f.name == name)
      throw std::runtime_error("a file named '" + name +
                               "' already exists in the target folder");
  }
  for (const auto &[id, f] : state.folders) {
    if (id != excludeId && f.parentFolderId == parentFolderId &&
        f.name == name)
      throw std::runtime_error("a folder named '" + name +
                               "' already exists in the target folder");
  }
}

// Uploads a new revision of a file or folder with the given name and parent
// folder. The entity id stays the same; the previous revisions remain on
// Arweave permanently.
void uploadEntityRevision(const artools::wallet::WalletInstance_t &effective,
                          const artools::types::Gateway &gateway,
                          const artools::types::DriveId &driveId,
                          const artools::arfs::DriveState &state,
                          const artools::types::Password &password,
                          EntityKind kind, const artools::types::EntityId &id,
                          const artools::types::ParentFolderId &newParentFolderId,
                          const artools::types::Name &newName) {
  const std::string &gatewayStr = gateway.str();
  const std::string &driveIdStr = driveId.str();
  const std::string &passwordStr = password.str();
  const std::string &idStr = id.str();
  const std::string &parentStr = newParentFolderId.str();
  const std::string &nameStr = newName.str();
  bool isPrivate =
      (state.drive.privacy == artools::arfs::tags::kPrivacyPrivate);

  auto writer = makeWriter(gatewayStr);

  if (kind == EntityKind::File) {
    auto file = state.files.at(idStr);
    file.parentFolderId = parentStr;
    file.name = nameStr;
    writer.updateFile(effective->getPEM(), driveIdStr, file, isPrivate,
                      passwordStr);
  } else {
    auto folder = state.folders.at(idStr);
    folder.parentFolderId = parentStr;
    folder.name = nameStr;
    writer.updateFolder(effective->getPEM(), driveIdStr, folder, isPrivate,
                        passwordStr);
  }
}

/**
 * @brief Renames (and optionally moves) a file or folder.
 */
int cmdRename(const artools::wallet::WalletInstance_t &wallet, char **argv,
              int argc, int start) {
  if (start >= argc)
    throw std::runtime_error("rename requires a <drive-id> or <drive-name>");
  std::string idOrName = argv[start++];
  if (start >= argc)
    throw std::runtime_error(
        "rename requires a <file-or-folder-id|name> and a <new-name>");
  std::string entityArg = argv[start++];
  if (start >= argc)
    throw std::runtime_error("rename requires a <new-name>");
  std::string newName = argv[start++];
  if (newName.empty() || newName.find('/') != std::string::npos)
    throw std::runtime_error("rename requires a non-empty name without '/'");

  artools::cli::Options opts;
  addDriveCommonOptions(opts, /*withOwner=*/false);
  opts.addValue("--parent", "a folder id");
  opts.parse(argv, argc, artools::types::ArgumentStart(start));

  std::string requestedParent = opts.value("--parent");
  auto session = openDrive(wallet, idOrName, parseDriveOptions(opts));
  const auto &state = session.state;
  const auto &effective = session.effectiveWallet;
  const auto &gateway = session.gateway;
  const auto &driveId = session.driveId;
  const auto &password = session.password;
  auto entity = resolveEntityForRename(state, entityArg);
  if (entity.kind == EntityKind::Folder &&
      entity.id == state.drive.rootFolderId)
    throw std::runtime_error("cannot rename the drive root folder");

  std::string oldName;
  std::string parentFolderId;
  if (entity.kind == EntityKind::File) {
    const auto &file = state.files.at(entity.id);
    oldName = file.name;
    parentFolderId = file.parentFolderId;
  } else {
    const auto &folder = state.folders.at(entity.id);
    oldName = folder.name;
    parentFolderId = folder.parentFolderId;
  }

  if (!requestedParent.empty()) {
    std::string newParent = resolveFolderTarget(state, requestedParent);
    if (entity.kind == EntityKind::Folder &&
        isFolderInSubtree(state, entity.id, newParent))
      throw std::runtime_error(
          "cannot move a folder into itself or one of its descendants");
    parentFolderId = newParent;
  }

  if (oldName == newName && parentFolderId ==
                                (entity.kind == EntityKind::File
                                     ? state.files.at(entity.id).parentFolderId
                                     : state.folders.at(entity.id)
                                           .parentFolderId)) {
    std::cout << "Nothing to rename: " << kindName(entity.kind) << " '"
              << newName << "' (" << entity.id << ") is already up to date."
              << '\n';
    return 0;
  }

  ensureNameAvailable(state, parentFolderId, newName, entity.id);
  uploadEntityRevision(effective, gateway, driveId, state, password,
                       entity.kind, entity.id, parentFolderId, newName);

  std::cout << "Renamed " << kindName(entity.kind) << " '" << oldName
            << "' -> '" << newName << "' (" << entity.id << ")";
  if (parentFolderId != (entity.kind == EntityKind::File
                             ? state.files.at(entity.id).parentFolderId
                             : state.folders.at(entity.id).parentFolderId))
    std::cout << " (moved to folder '"
              << folderDisplayName(state, parentFolderId) << "')";
  std::cout << '\n';
  return 0;
}

/**
 * @brief Moves a file or folder into another folder.
 */
int cmdMove(const artools::wallet::WalletInstance_t &wallet, char **argv,
            int argc, int start) {
  if (start >= argc)
    throw std::runtime_error("move requires a <drive-id> or <drive-name>");
  std::string idOrName = argv[start++];
  if (start >= argc)
    throw std::runtime_error(
        "move requires a <file-or-folder-id|name> and a target folder");
  std::string entityArg = argv[start++];
  if (start >= argc)
    throw std::runtime_error("move requires a <folder-id|folder-name>");
  std::string targetArg = argv[start++];

  artools::cli::Options opts;
  addDriveCommonOptions(opts, /*withOwner=*/false);
  opts.parse(argv, argc, artools::types::ArgumentStart(start));

  auto session = openDrive(wallet, idOrName, parseDriveOptions(opts));
  const auto &state = session.state;
  const auto &effective = session.effectiveWallet;
  const auto &gateway = session.gateway;
  const auto &driveId = session.driveId;
  const auto &password = session.password;
  auto entity = resolveEntityForRename(state, entityArg);
  if (entity.kind == EntityKind::Folder &&
      entity.id == state.drive.rootFolderId)
    throw std::runtime_error("cannot move the drive root folder");

  const std::string targetFolderId = resolveFolderTarget(state, targetArg);

  std::string name;
  std::string currentParentFolderId;
  if (entity.kind == EntityKind::File) {
    const auto &file = state.files.at(entity.id);
    name = file.name;
    currentParentFolderId = file.parentFolderId;
  } else {
    const auto &folder = state.folders.at(entity.id);
    name = folder.name;
    currentParentFolderId = folder.parentFolderId;
    if (isFolderInSubtree(state, entity.id, targetFolderId))
      throw std::runtime_error(
          "cannot move a folder into itself or one of its descendants");
  }

  if (currentParentFolderId == targetFolderId) {
    std::cout << "Nothing to move: " << kindName(entity.kind) << " '" << name
              << "' (" << entity.id << ") is already in folder '"
              << folderDisplayName(state, targetFolderId) << "'."
              << '\n';
    return 0;
  }

  ensureNameAvailable(state, targetFolderId, name, entity.id);
  uploadEntityRevision(effective, gateway, driveId, state, password,
                       entity.kind, entity.id, targetFolderId, name);

  std::cout << "Moved " << kindName(entity.kind) << " '" << name << "' ("
            << entity.id << ") to folder '"
            << folderDisplayName(state, targetFolderId) << "' ("
            << targetFolderId << ")" << '\n';
  return 0;
}

} // namespace artools::ardrive
