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
#include <vector>

#include "Common.h"

#include <arfs/ArfsWriter.h>
#include <arfs/DriveCache.h>
#include <arfs/DriveReader.h>
#include <arfs/DriveStateCache.h>
#include <arfs/Drives.h>
#include <arfs/UUID.h>
#include <cli/Cli.h>
#include <cli/Options.h>
#include <cli/Paths.h>
#include <cli/Secret.h>
#include <cli/WalletLoader.h>
#include <crypto/pem.h>
#include <wallet.h>

namespace artools::ardrive {

/**
 * @brief Lists the ArFS drives owned by the wallet.
 *
 * Parses --password and --gateway, then uses the arfs::Drives helper to list
 * the drives. Private drives are decrypted when a password is given.
 *
 * @param wallet the wallet whose drives are listed
 * @param argv   the argument vector
 * @param argc   the number of arguments
 * @param start  index of the first option
 * @return       0 on success, non-zero on failure
 */
int cmdListDrives(const artools::wallet::WalletInstance_t &wallet, char **argv,
                  int argc, int start) {
  artools::cli::Options opts;
  addDriveCommonOptions(opts, /*withOwner=*/true);
  opts.parse(argv, argc, artools::types::ArgumentStart(start));

  auto driveOpts = parseDriveOptions(opts);
  const std::string address =
      resolveOwnerAddress(wallet, driveOpts.owner);
  auto drives = makeDrives(wallet, driveOpts.gateway);

  // List the drives. Public drives are always listed; private drives are
  // decrypted (and named) only when a password is given. Without a password,
  // private drives appear as "(encrypted)".
  auto list = drives.listDrives(address, driveOpts.password);

  if (list.empty()) {
    std::cout << "No drives found." << '\n';
    return 0;
  }

  for (const auto &d : list) {
    std::cout << "Drive: " << displayDriveName(d) << '\n';
    std::cout << "  id:      " << d.driveId << '\n';
    std::cout << "  privacy: " << d.privacy << '\n';
    std::cout << "  tx:      " << d.txId << '\n';
  }
  return 0;
}
/**
 * @brief Shows a drive's metadata.
 *
 * @param wallet the wallet
 * @param argv   the argument vector
 * @param argc   the number of arguments
 * @param start  index of the first option
 * @return       0 on success, non-zero on failure
 */
int cmdDriveInfo(const artools::wallet::WalletInstance_t &wallet, char **argv,
                 int argc, int start) {
  if (start >= argc)
    throw std::runtime_error("drive-info requires a <drive-id> or <drive-name>");
  std::string idOrName = argv[start++];

  artools::cli::Options opts;
  addDriveCommonOptions(opts, /*withOwner=*/true);
  opts.parse(argv, argc, artools::types::ArgumentStart(start));
  auto session = openDrive(wallet, idOrName, parseDriveOptions(opts));

  const auto &state = session.state;
  const auto &d = state.drive;
  std::cout << "Drive: " << displayDriveName(d) << '\n';
  std::cout << "  id:                " << d.driveId << '\n';
  std::cout << "  privacy:           " << d.privacy << '\n';
  std::cout << "  rootFolderId:      " << d.rootFolderId << '\n';
  std::cout << "  signatureType:     "
            << (d.signatureType.empty() ? "(none)" : d.signatureType)
            << '\n';
  std::cout << "  driveKeyDerivation: "
            << (d.driveKeyDerivation.empty() ? "(hkdf)" : d.driveKeyDerivation)
            << '\n';
  std::cout << "  folders:           " << state.folders.size() << '\n';
  std::cout << "  files:             " << state.files.size() << '\n';
  return 0;
}
/**
 * @brief Recursively prints a folder and its children as a tree.
 *
 * Prints the folder at the given depth, then its subfolders and files (those
 * whose parentFolderId matches). Uses a depth-first traversal from the root
 * folder.
 *
 * @param state    the drive state
 * @param folderId the folder to print
 * @param depth    the current tree depth (for indentation)
 */
void printFolderTree(const artools::arfs::DriveState &state,
                     const std::string &folderId, int depth) {
  std::string indent(static_cast<std::size_t>(depth) * 2, ' ');

  // Print the folder itself (if it exists).
  auto folderIt = state.folders.find(folderId);
  if (folderIt != state.folders.end()) {
    const auto &folder = folderIt->second;
    std::cout << indent << "[dir]  " << folder.name << '\n';
    std::cout << indent << "         id: " << folderId << '\n';
  }

  // Print subfolders (children whose parentFolderId == folderId).
  for (const auto &[id, f] : state.folders) {
    if (f.parentFolderId == folderId) printFolderTree(state, id, depth + 1);
  }

  // Print files in this folder.
  for (const auto &[id, file] : state.files) {
    if (file.parentFolderId == folderId) {
      std::cout << indent << "[file] " << file.name << '\n';
      std::cout << indent << "         id: " << id << '\n';
      std::cout << indent << "         size: " << file.size << '\n';
      std::cout << indent << "         dataTxId: " << file.dataTxId << '\n';
    }
  }
}

/**
 * @brief Lists the files and folders of a drive.
 *
 * @param wallet the wallet
 * @param argv   the argument vector
 * @param argc   the number of arguments
 * @param start  index of the first option
 * @return       0 on success, non-zero on failure
 */
int cmdListFiles(const artools::wallet::WalletInstance_t &wallet, char **argv,
                 int argc, int start) {
  if (start >= argc)
    throw std::runtime_error("list-files requires a <drive-id> or <drive-name>");
  std::string idOrName = argv[start++];

  artools::cli::Options opts;
  addDriveCommonOptions(opts, /*withOwner=*/true);
  opts.parse(argv, argc, artools::types::ArgumentStart(start));
  auto session = openDrive(wallet, idOrName, parseDriveOptions(opts));
  const auto &state = session.state;

  if (state.folders.empty() && state.files.empty()) {
    std::cout << "No files or folders found." << '\n';
    return 0;
  }

  // Print the drive as a tree, starting at the root folder.
  printFolderTree(state, state.drive.rootFolderId, 0);
  return 0;
}

/**
 * @brief Downloads a file's data.
 *
 * @param wallet the wallet
 * @param argv   the argument vector
 * @param argc   the number of arguments
 * @param start  index of the first option
 * @return       0 on success, non-zero on failure
 */
int cmdDownload(const artools::wallet::WalletInstance_t &wallet, char **argv,
                int argc, int start) {
  if (start + 1 >= argc)
    throw std::runtime_error(
        "download requires <drive-id|drive-name> <file-id|file-name>");
  std::string idOrName = argv[start++];
  std::string fileArg = argv[start++];

  artools::cli::Options opts;
  addDriveCommonOptions(opts, /*withOwner=*/true);
  opts.addValue("--out", "a path");
  opts.addFlag("--stdout");
  opts.parse(argv, argc, artools::types::ArgumentStart(start));

  auto driveOpts = parseDriveOptions(opts);
  std::string outPath = opts.value("--out");
  bool toStdout = opts.has("--stdout");
  if (toStdout && !outPath.empty())
    throw std::runtime_error("--stdout and --out are mutually exclusive");

  auto session = openDrive(wallet, idOrName, std::move(driveOpts));
  const auto &state = session.state;
  const std::string &driveId = session.driveId;
  const std::string &password = session.password;

  // Resolve the file: the second argument is either a File-Id UUID or a file
  // name. A UUID is looked up directly; a name is matched against the files
  // of the drive.
  std::string fileId = fileArg;
  auto it = state.files.find(fileId);
  if (it == state.files.end() &&
      !artools::arfs::UUID::isValid(fileArg)) {
    // Collect every file whose name matches. If more than one file shares the
    // name, the reference is ambiguous: report all matches so the user can
    // pick the right one by UUID.
    std::vector<std::string> matches;
    for (const auto &[id, f] : state.files) {
      if (f.name == fileArg) matches.push_back(id);
    }
    if (matches.size() == 1) {
      fileId = matches[0];
      it = state.files.find(fileId);
    } else if (matches.size() > 1) {
      std::string msg = "ambiguous file name '";
      msg += fileArg;
      msg += "': ";
      msg += std::to_string(matches.size());
      msg += " files match. Use the file's UUID instead:";
      for (const auto &id : matches) {
        msg += "\n  ";
        msg += id;
        msg += "  ";
        msg += fileArg;
      }
      throw std::runtime_error(msg);
    }
  }
  if (it == state.files.end()) {
    // The file was not found. Show the available files to help the user.
    std::string msg = "file not found: ";
    msg += fileArg;
    if (!state.files.empty()) {
      msg += "\nAvailable files:";
      for (const auto &[id, f] : state.files) {
        msg += "\n  ";
        msg += id;
        msg += "  ";
        msg += f.name;
      }
    }
    throw std::runtime_error(msg);
  }
  const auto &file = it->second;

  // Fetch the file data transaction (always from the gateway). Use the
  // effective wallet (falling back to the default PEM) so a private file can
  // be decrypted even when no wallet option was given.
  auto reader = makeReader(session.effectiveWallet, session.gateway);

  if (toStdout) {
    // Stream the raw data to stdout so it can be piped or redirected. The
    // status message goes to stderr so it does not corrupt the data stream.
    reader.fetchFileDataToStream(
        std::cout, driveId, fileId, file.dataTxId, file.cipher, file.cipherIv,
        state.drive.signatureType, state.drive.driveKeyDerivation, password);
    if (!std::cout) throw std::runtime_error("write to stdout failed");
    std::cerr << "Downloaded " << file.name << " to stdout" << '\n';
    return 0;
  }

  // Resolve the output path: --out, or the file name.
  std::string path = outPath.empty() ? file.name : outPath;

  // Stream the decrypted data directly to the output file, so a large file is
  // not held in memory twice.
  std::ofstream out(path, std::ios::binary);
  if (!out) throw std::runtime_error("cannot open output file: " + path);
  reader.fetchFileDataToStream(
      out, driveId, fileId, file.dataTxId, file.cipher, file.cipherIv,
      state.drive.signatureType, state.drive.driveKeyDerivation, password);
  if (!out) throw std::runtime_error("write failed: " + path);
  out.close();

  std::cout << "Downloaded " << file.name << " to " << path << '\n';
  return 0;
}
/**
 * @brief Syncs a drive's state to a local cache.
 *
 * @param wallet the wallet
 * @param argv   the argument vector
 * @param argc   the number of arguments
 * @param start  index of the first option
 * @return       0 on success, non-zero on failure
 */
int cmdSync(const artools::wallet::WalletInstance_t &wallet, char **argv,
            int argc, int start) {
  if (start >= argc)
    throw std::runtime_error("sync requires a <drive-id> or <drive-name>");
  std::string idOrName = argv[start++];

  artools::cli::Options opts;
  addDriveCommonOptions(opts, /*withOwner=*/true);
  opts.addValue("--cache", "a path");
  opts.parse(argv, argc, artools::types::ArgumentStart(start));

  auto driveOpts = parseDriveOptions(opts);
  std::string cachePath = opts.value("--cache");

  // Resolve the drive id (accepts a UUID or a drive name).
  std::string driveId =
      resolveDriveId(wallet, driveOpts.gateway, driveOpts.password, idOrName,
                     driveOpts.owner);

  // Default cache path: ~/.ar-tools/cache/<drive-id>.json
  if (cachePath.empty()) cachePath = artools::cli::defaultCachePath(driveId);

  const auto endpoint = resolveGateway(driveOpts.gateway);
  std::string cacheDir = artools::cli::defaultCacheDir();

  // Use the effective wallet (falling back to the default PEM) so a private
  // drive can be synced even when no wallet option was given.
  auto effective = artools::cli::loadEffectiveWallet(wallet);
  artools::crypto::PEM walletPem = effective->getPEM();

  auto state = artools::arfs::loadOrSyncDrive(&walletPem, endpoint.host,
                                              endpoint.port, driveId,
                                              driveOpts.password, cacheDir,
                                              /*sync=*/true, cachePath);

  std::cout << "Synced drive " << driveId << ": " << state.folders.size()
            << " folders, " << state.files.size() << " files" << '\n';
  std::cout << "Cache: " << cachePath << '\n';
  return 0;
}

} // namespace artools::ardrive
