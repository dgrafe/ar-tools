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

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

#include <cli/Cli.h>
#include <cli/Options.h>
#include <cli/Paths.h>
#include <cli/Secret.h>
#include <cli/WalletLoader.h>
#include <arfs/ArfsWriter.h>
#include <arfs/DriveCache.h>
#include <arfs/DriveReader.h>
#include <arfs/DriveStateCache.h>
#include <arfs/Drives.h>
#include <arfs/Snapshot.h>
#include <arfs/UUID.h>
#include <crypto/bip39.h>
#include <crypto/jwk.h>
#include <crypto/pem.h>
#include <wallet.h>

namespace {

/**
 * @brief Prints usage information.
 */
void printUsage(const char *prog) {
  std::cerr << "Usage: " << prog << " <command> [global options]\n\n"
            << "Commands:\n"
            << "  list-drives     list the ArFS drives of the wallet\n"
            << "  drive-info      show a drive's metadata\n"
            << "  list-files      list the files and folders of a drive\n"
            << "  download        download a file's data\n"
            << "  sync            sync a drive's state to a local cache\n"
            << "  create-drive    create a new drive (public or private)\n"
            << "  create-folder   create a folder inside a drive\n"
            << "  create-snapshot create a snapshot of a drive\n"
            << "  create-manifest create a path manifest for a folder\n"
            << "  upload          upload a file to a drive\n"
            << "  rename          rename (and optionally move) a file or folder\n"
            << "  move            move a file or folder to another folder\n"
            << "  upload-folder   recursively upload a directory to a drive\n"
            << "  help            show this help\n"
            << "  version         show the version\n\n"
            << "Global options (select the wallet source):\n"
            << "  --mnemonic              prompt for a BIP-39 mnemonic phrase "
               "(echo disabled)\n"
            << "  --mnemonic-file <path>  load wallet from a mnemonic file\n"
            << "  --mnemonic-stdin        read the mnemonic from stdin\n"
            << "  --jwk <path>            load wallet from a JWK file\n"
            << "  --pem <path>            load wallet from a PEM file (overrides "
               "the default)\n"
            << "  --gateway <host[:port]> use a custom Arweave gateway "
               "(default: turbo-gateway.com:443)\n\n"
            << "If no wallet source is given, the default PEM file "
               "~/.ar-tools/wallet.pem is used.\n"
            << "Run '" << prog << " <command> --help' for command-specific "
               "help.\n";
}

/**
 * @brief Prints command-specific usage information.
 */
void printCommandUsage(const char *prog, const std::string &command) {
  if (command == "list-drives") {
    std::cerr << "Usage: " << prog << " list-drives [--password] "
                 "[global options]\n"
              << "Lists the ArFS drives owned by the wallet.\n"
              << "  --password       prompt for the drive password (echo "
                 "disabled)\n"
              << "  --password-file <path>  read the password from a file\n"
              << "  --password-stdin        read the password from stdin\n";
  } else if (command == "drive-info") {
    std::cerr << "Usage: " << prog << " drive-info <drive-id|drive-name> "
                 "[--password] [global options]\n"
              << "Shows a drive's metadata.\n"
              << "  <drive-id|drive-name>  the drive's UUID or name\n"
              << "  --password       prompt for the drive password (echo "
                 "disabled)\n"
              << "  --password-file <path>  read the password from a file\n"
              << "  --password-stdin        read the password from stdin\n";
  } else if (command == "list-files") {
    std::cerr << "Usage: " << prog << " list-files <drive-id|drive-name> "
                 "[--password] [global options]\n"
              << "Lists the files and folders of a drive.\n"
              << "  <drive-id|drive-name>  the drive's UUID or name\n"
              << "  --password       prompt for the drive password (echo "
                 "disabled)\n"
              << "  --password-file <path>  read the password from a file\n"
              << "  --password-stdin        read the password from stdin\n";
  } else if (command == "download") {
    std::cerr << "Usage: " << prog << " download <drive-id|drive-name> "
                 "<file-id|file-name> [--password] [--out <path>|--stdout] "
                 "[global options]\n"
              << "Downloads a file's data.\n"
              << "  <drive-id|drive-name>  the drive's UUID or name\n"
              << "  <file-id|file-name>    the file's UUID or name\n"
              << "  --password       prompt for the drive password (echo "
                 "disabled)\n"
              << "  --password-file <path>  read the password from a file\n"
              << "  --password-stdin        read the password from stdin\n"
              << "  --out <path>     output file path (default: the file name)\n"
              << "  --stdout         write the data to stdout (for piping); "
                 "mutually exclusive with --out\n";
  } else if (command == "sync") {
    std::cerr << "Usage: " << prog << " sync <drive-id|drive-name> "
                 "[--password] [--cache <path>] [global options]\n"
              << "Syncs a drive's state to a local cache.\n"
              << "  <drive-id|drive-name>  the drive's UUID or name\n"
              << "  --password       prompt for the drive password (echo "
                 "disabled)\n"
              << "  --password-file <path>  read the password from a file\n"
              << "  --password-stdin        read the password from stdin\n"
              << "  --cache <path>   cache file path (default: "
                 "~/.ar-tools/cache/<drive-id>.json)\n";
  } else if (command == "rename") {
    std::cerr << "Usage: " << prog
              << " rename <drive-id|drive-name> <file-or-folder-id|name> "
                 "<new-name> [--parent <folder-id>] [--password] "
                 "[global options]\n"
              << "Renames a file or folder via a new ArFS revision (same "
                 "entity id).\n"
              << "  --parent <folder-id>  optionally move it into another "
                 "folder\n"
              << "  --password       prompt for the drive password (echo "
                 "disabled)\n"
              << "  --password-file <path>  read the password from a file\n"
              << "  --password-stdin        read the password from stdin\n";
  } else if (command == "move") {
    std::cerr << "Usage: " << prog
              << " move <drive-id|drive-name> <file-or-folder-id|name> "
                 "<folder-id|folder-name> [--password] [global options]\n"
              << "Moves a file or folder to another folder via a new ArFS "
                 "revision.\n"
              << "  --password       prompt for the drive password (echo "
                 "disabled)\n"
              << "  --password-file <path>  read the password from a file\n"
              << "  --password-stdin        read the password from stdin\n";
  } else {
    printUsage(prog);
  }
}

/**
 * @brief Returns a drive's display name.
 *
 * A private drive whose name could not be decrypted (no password, or a wrong
 * one) is shown as "(encrypted)" rather than "(unnamed)", to make clear that
 * the name exists but is encrypted. A public drive without a name is shown as
 * "(unnamed)".
 *
 * @param name    the drive's name (empty if not resolvable)
 * @param privacy the drive's privacy ("public" or "private")
 * @return        the display name
 */
std::string displayDriveName(const std::string &name,
                             const std::string &privacy) {
  if (!name.empty()) return name;
  if (privacy == "private") return "(encrypted)";
  return "(unnamed)";
}

/**
 * @brief Returns a drive's display name (Drive overload).
 */
std::string displayDriveName(const artools::arfs::Drive &d) {
  return displayDriveName(d.name, d.privacy);
}

/**
 * @brief Returns a drive's display name (DriveEntity overload).
 */
std::string displayDriveName(const artools::arfs::DriveEntity &d) {
  return displayDriveName(d.name, d.privacy);
}

/**
 * @brief Registers the shared drive options on an Options parser.
 *
 * Adds --password (flag: prompts interactively), --password-file,
 * --password-stdin, --gateway, optionally --owner, and the global
 * wallet-source options so the command parser tolerates them.
 */
void addDriveCommonOptions(artools::cli::Options &opts, bool withOwner) {
  artools::cli::addPasswordOptions(opts);
  opts.addValue("--gateway");
  if (withOwner) opts.addValue("--owner", "an address");
  artools::cli::addWalletSourceOptions(opts);
}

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
  opts.parse(argv, argc, start);

  auto password =
      artools::cli::readPasswordOption(opts, "Enter drive password: ");
  std::string gateway = opts.value("--gateway");
  std::string owner = opts.value("--owner");

  // Determine the owner address. An explicit --owner is used directly (no
  // wallet needed, for public drives). Otherwise use the wallet's address,
  // falling back to the default PEM file if none was given.
  std::string address = owner;
  artools::wallet::WalletInstance_t effectiveWallet;
  const artools::wallet::WalletInstance_t *useWallet = &wallet;
  if (address.empty()) {
    if (!wallet) {
      artools::crypto::PEM pem(artools::cli::defaultPemPath());
      effectiveWallet = artools::wallet::create(pem);
      useWallet = &effectiveWallet;
    }
    address = (*useWallet)->getWalletAddress();
  }

  // Build the drives helper. With an explicit --owner, no wallet is needed
  // (public drives only). Otherwise use the wallet for private drives.
  artools::arfs::Drives drives;
  if (!gateway.empty()) {
    std::string host, port;
    artools::cli::parseGateway(gateway, host, port);
    if (wallet)
      drives = artools::arfs::Drives(wallet->getPEM(), host, port);
    else
      drives = artools::arfs::Drives(host, port);
  } else {
    if (wallet)
      drives = artools::arfs::Drives(wallet->getPEM());
    else
      drives = artools::arfs::Drives();
  }

  // List the drives. Public drives are always listed; private drives are
  // decrypted (and named) only when a password is given. Without a password,
  // private drives appear as "(encrypted)".
  auto list = drives.listDrives(address, password);

  if (list.empty()) {
    std::cout << "No drives found." << std::endl;
    return 0;
  }

  for (const auto &d : list) {
    std::cout << "Drive: " << displayDriveName(d) << std::endl;
    std::cout << "  id:      " << d.driveId << std::endl;
    std::cout << "  privacy: " << d.privacy << std::endl;
    std::cout << "  tx:      " << d.txId << std::endl;
  }
  return 0;
}

/**
 * @brief Builds a DriveReader for the wallet, optionally with a custom
 *        gateway.
 *
 * A null wallet is allowed: it produces a reader that can only read public
 * drives. Private drives need a wallet (see loadDriveState, which falls back
 * to the default PEM file when a private drive is detected).
 *
 * @param wallet  the wallet (may be null)
 * @param gateway the gateway value (may be empty)
 * @return        the DriveReader
 */
artools::arfs::DriveReader makeReader(
    const artools::wallet::WalletInstance_t &wallet,
    const std::string &gateway) {
  if (!gateway.empty()) {
    std::string host, port;
    artools::cli::parseGateway(gateway, host, port);
    if (wallet) return artools::arfs::DriveReader(wallet->getPEM(), host, port);
    return artools::arfs::DriveReader(host, port);
  }
  if (wallet) return artools::arfs::DriveReader(wallet->getPEM());
  return artools::arfs::DriveReader();
}

/**
 * @brief Resolves a drive identifier to a drive UUID.
 *
 * Accepts either a drive UUID directly, or a drive name. For a name, the
 * wallet's drives are listed and the first drive whose name matches is used.
 *
 * @param wallet   the wallet
 * @param gateway  the gateway value (may be empty)
 * @param password the drive password (for private drives)
 * @param idOrName the drive UUID or name
 * @param owner    an explicit owner address (for resolving public drive names
 *                 without a wallet; may be empty)
 * @return         the drive UUID
 * @throws std::runtime_error if the name cannot be resolved
 */
std::string resolveDriveId(const artools::wallet::WalletInstance_t &wallet,
                           const std::string &gateway,
                           const std::string &password,
                           const std::string &idOrName,
                           const std::string &owner = "") {
  // If it looks like a UUID, use it directly.
  if (artools::arfs::UUID::isValid(idOrName)) return idOrName;

  // Otherwise treat it as a drive name and look it up. Resolving a name
  // needs an owner address. Prefer an explicit --owner; otherwise use the
  // wallet's address (falling back to the default PEM file if none was given).
  std::string address = owner;
  artools::wallet::WalletInstance_t effectiveWallet;
  const artools::wallet::WalletInstance_t *useWallet = &wallet;
  if (address.empty()) {
    if (!wallet) {
      artools::crypto::PEM pem(artools::cli::defaultPemPath());
      effectiveWallet = artools::wallet::create(pem);
      useWallet = &effectiveWallet;
    }
    address = (*useWallet)->getWalletAddress();
  }

  artools::arfs::Drives drives;
  if (!gateway.empty()) {
    std::string host, port;
    artools::cli::parseGateway(gateway, host, port);
    if (wallet)
      drives = artools::arfs::Drives(wallet->getPEM(), host, port);
    else
      drives = artools::arfs::Drives(host, port);
  } else {
    if (wallet)
      drives = artools::arfs::Drives(wallet->getPEM());
    else
      drives = artools::arfs::Drives();
  }

  auto list = drives.listDrives(address, password);
  for (const auto &d : list) {
    if (d.name == idOrName) return d.driveId;
  }
  throw std::runtime_error("no drive found with name: " + idOrName);
}

/**
 * @brief Loads a drive's state, using the local cache when available.
 *
 * Reads the drive state from the cache file (~/.ar-tools/cache/<drive-id>.json)
 * if it exists. Otherwise it fetches the state fresh from the gateway. The
 * cache is not updated here; run `sync` to refresh it.
 *
 * @param wallet   the wallet
 * @param gateway  the gateway value (may be empty)
 * @param driveId  the drive's UUID
 * @param password the drive password (for private drives)
 * @return         the drive state
 */
artools::arfs::DriveState loadDriveState(
    const artools::wallet::WalletInstance_t &wallet,
    const std::string &gateway, const std::string &driveId,
    const std::string &password) {
  // Resolve the gateway host/port.
  std::string host = artools::arfs::DriveReader::kHost;
  std::string port = artools::arfs::DriveReader::kPort;
  if (!gateway.empty()) artools::cli::parseGateway(gateway, host, port);

  // Resolve the cache directory (~/.ar-tools/cache).
  std::string cacheDir = artools::cli::defaultCacheDir();

  // Use the wallet if given; otherwise fall back to the default PEM file so a
  // private drive can be read even when no wallet option was given.
  artools::crypto::PEM walletPem;
  artools::crypto::PEM fallbackPem;
  const artools::crypto::PEM *useWallet = nullptr;
  if (wallet) {
    walletPem = wallet->getPEM();
    useWallet = &walletPem;
  } else {
    fallbackPem = artools::crypto::PEM(artools::cli::defaultPemPath());
    useWallet = &fallbackPem;
  }

  return artools::arfs::loadOrSyncDrive(useWallet, host, port, driveId,
                                        password, cacheDir, /*sync=*/false);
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
  opts.parse(argv, argc, start);
  auto password =
      artools::cli::readPasswordOption(opts, "Enter drive password: ");
  std::string gateway = opts.value("--gateway");
  std::string owner = opts.value("--owner");

  // Resolve the drive id (accepts a UUID or a drive name).
  std::string driveId = resolveDriveId(wallet, gateway, password, idOrName,
                                       owner);

  auto state = loadDriveState(wallet, gateway, driveId, password);

  const auto &d = state.drive;
  std::cout << "Drive: " << displayDriveName(d) << std::endl;
  std::cout << "  id:                " << d.driveId << std::endl;
  std::cout << "  privacy:           " << d.privacy << std::endl;
  std::cout << "  rootFolderId:      " << d.rootFolderId << std::endl;
  std::cout << "  signatureType:     "
            << (d.signatureType.empty() ? "(none)" : d.signatureType)
            << std::endl;
  std::cout << "  driveKeyDerivation: "
            << (d.driveKeyDerivation.empty() ? "(hkdf)" : d.driveKeyDerivation)
            << std::endl;
  std::cout << "  folders:           " << state.folders.size() << std::endl;
  std::cout << "  files:             " << state.files.size() << std::endl;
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
    std::cout << indent << "[dir]  " << folder.name << std::endl;
    std::cout << indent << "         id: " << folderId << std::endl;
  }

  // Print subfolders (children whose parentFolderId == folderId).
  for (const auto &[id, f] : state.folders) {
    if (f.parentFolderId == folderId) printFolderTree(state, id, depth + 1);
  }

  // Print files in this folder.
  for (const auto &[id, file] : state.files) {
    if (file.parentFolderId == folderId) {
      std::cout << indent << "[file] " << file.name << std::endl;
      std::cout << indent << "         id: " << id << std::endl;
      std::cout << indent << "         size: " << file.size << std::endl;
      std::cout << indent << "         dataTxId: " << file.dataTxId << std::endl;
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
  opts.parse(argv, argc, start);
  auto password =
      artools::cli::readPasswordOption(opts, "Enter drive password: ");
  std::string gateway = opts.value("--gateway");
  std::string owner = opts.value("--owner");

  // Resolve the drive id (accepts a UUID or a drive name).
  std::string driveId = resolveDriveId(wallet, gateway, password, idOrName,
                                       owner);

  auto state = loadDriveState(wallet, gateway, driveId, password);

  if (state.folders.empty() && state.files.empty()) {
    std::cout << "No files or folders found." << std::endl;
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
  opts.parse(argv, argc, start);

  auto password =
      artools::cli::readPasswordOption(opts, "Enter drive password: ");
  std::string gateway = opts.value("--gateway");
  std::string owner = opts.value("--owner");
  std::string outPath = opts.value("--out");
  bool toStdout = opts.has("--stdout");
  if (toStdout && !outPath.empty())
    throw std::runtime_error("--stdout and --out are mutually exclusive");

  // Resolve the drive id (accepts a UUID or a drive name).
  std::string driveId = resolveDriveId(wallet, gateway, password, idOrName,
                                       owner);

  auto state = loadDriveState(wallet, gateway, driveId, password);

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
      std::string msg = "ambiguous file name '" + fileArg +
                        "': " + std::to_string(matches.size()) +
                        " files match. Use the file's UUID instead:";
      for (const auto &id : matches)
        msg += "\n  " + id + "  " + fileArg;
      throw std::runtime_error(msg);
    }
  }
  if (it == state.files.end()) {
    // The file was not found. Show the available files to help the user.
    std::string msg = "file not found: " + fileArg;
    if (!state.files.empty()) {
      msg += "\nAvailable files:";
      for (const auto &[id, f] : state.files)
        msg += "\n  " + id + "  " + f.name;
    }
    throw std::runtime_error(msg);
  }
  const auto &file = it->second;

  // Fetch the file data transaction (always from the gateway). Use the
  // effective wallet (falling back to the default PEM) so a private file can
  // be decrypted even when no wallet option was given.
  auto reader = makeReader(artools::cli::loadEffectiveWallet(wallet), gateway);

  if (toStdout) {
    // Stream the raw data to stdout so it can be piped or redirected. The
    // status message goes to stderr so it does not corrupt the data stream.
    reader.fetchFileDataToStream(
        std::cout, driveId, fileId, file.dataTxId, file.cipher, file.cipherIv,
        state.drive.signatureType, state.drive.driveKeyDerivation, password);
    if (!std::cout) throw std::runtime_error("write to stdout failed");
    std::cerr << "Downloaded " << file.name << " to stdout" << std::endl;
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

  std::cout << "Downloaded " << file.name << " to " << path << std::endl;
  return 0;
}

/**
 * @brief Resolves a drive identifier to a drive UUID.
 *
 * Accepts either a drive UUID directly, or a drive name. For a name, the
 * wallet's drives are listed and the first drive whose name matches is used.
 *
 * @param wallet   the wallet
 * @param gateway  the gateway value (may be empty)
 * @param password the drive password (for private drives)
 * @param idOrName the drive UUID or name
 * @return         the drive UUID
 * @throws std::runtime_error if the name cannot be resolved
 */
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
  opts.parse(argv, argc, start);

  auto password =
      artools::cli::readPasswordOption(opts, "Enter drive password: ");
  std::string gateway = opts.value("--gateway");
  std::string owner = opts.value("--owner");
  std::string cachePath = opts.value("--cache");

  // Resolve the drive id (accepts a UUID or a drive name).
  std::string driveId = resolveDriveId(wallet, gateway, password, idOrName,
                                       owner);

  // Default cache path: ~/.ar-tools/cache/<drive-id>.json
  if (cachePath.empty()) cachePath = artools::cli::defaultCachePath(driveId);

  // Resolve the gateway host/port and the cache directory.
  std::string host = artools::arfs::DriveReader::kHost;
  std::string port = artools::arfs::DriveReader::kPort;
  if (!gateway.empty()) artools::cli::parseGateway(gateway, host, port);
  std::string cacheDir = artools::cli::defaultCacheDir();

  // Use the effective wallet (falling back to the default PEM) so a private
  // drive can be synced even when no wallet option was given.
  artools::crypto::PEM walletPem;
  artools::crypto::PEM fallbackPem;
  const artools::crypto::PEM *useWallet = nullptr;
  auto eff = artools::cli::loadEffectiveWallet(wallet);
  if (eff) {
    walletPem = eff->getPEM();
    useWallet = &walletPem;
  } else {
    fallbackPem = artools::crypto::PEM(artools::cli::defaultPemPath());
    useWallet = &fallbackPem;
  }

  auto state = artools::arfs::loadOrSyncDrive(useWallet, host, port, driveId,
                                              password, cacheDir,
                                              /*sync=*/true, cachePath);

  std::cout << "Synced drive " << driveId << ": " << state.folders.size()
            << " folders, " << state.files.size() << " files" << std::endl;
  std::cout << "Cache: " << cachePath << std::endl;
  return 0;
}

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
  opts.addFlag("--private");
  artools::cli::addPasswordOptions(opts);
  opts.addValue("--gateway");
  artools::cli::addWalletSourceOptions(opts);
  opts.parse(argv, argc, start);

  bool isPrivate = opts.has("--private");
  auto password =
      artools::cli::readPasswordOption(opts, "Enter drive password: ");
  std::string gateway = opts.value("--gateway");

  // create-drive always needs a wallet (to sign the DataItems).
  auto effective = artools::cli::loadEffectiveWallet(wallet);

  // Build the writer against the gateway (or the default Turbo endpoint).
  artools::arfs::ArfsWriter writer;
  if (!gateway.empty()) {
    std::string host, port;
    artools::cli::parseGateway(gateway, host, port);
    writer = artools::arfs::ArfsWriter(host, port);
  }

  std::string driveId =
      writer.createDrive(effective->getPEM(), name, isPrivate, password);

  std::cout << "Created drive '" << name << "' (" << driveId << ")"
            << (isPrivate ? " [private]" : " [public]") << std::endl;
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
  opts.addValue("--parent", "a folder id");
  artools::cli::addPasswordOptions(opts);
  opts.addValue("--gateway");
  artools::cli::addWalletSourceOptions(opts);
  opts.parse(argv, argc, start);

  std::string parentFolderId = opts.value("--parent");
  auto password =
      artools::cli::readPasswordOption(opts, "Enter drive password: ");
  std::string gateway = opts.value("--gateway");

  // create-folder always needs a wallet (to sign the DataItems).
  auto effective = artools::cli::loadEffectiveWallet(wallet);

  // Determine whether the drive is private by loading its state.
  auto state = loadDriveState(effective, gateway, driveId, password);
  bool isPrivate = (state.drive.privacy == artools::arfs::tags::kPrivacyPrivate);

  // Build the writer against the gateway (or the default Turbo endpoint).
  artools::arfs::ArfsWriter writer;
  if (!gateway.empty()) {
    std::string host, port;
    artools::cli::parseGateway(gateway, host, port);
    writer = artools::arfs::ArfsWriter(host, port);
  }

  std::string folderId = writer.createFolder(
      effective->getPEM(), driveId, name, parentFolderId,
      state.drive.rootFolderId, isPrivate, password);

  std::cout << "Created folder '" << name << "' (" << folderId << ")"
            << (isPrivate ? " [private]" : " [public]") << std::endl;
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
  artools::cli::addPasswordOptions(opts);
  opts.addValue("--gateway");
  artools::cli::addWalletSourceOptions(opts);
  opts.parse(argv, argc, start);

  auto password =
      artools::cli::readPasswordOption(opts, "Enter drive password: ");
  std::string gateway = opts.value("--gateway");

  // create-snapshot always needs a wallet (to sign the DataItems).
  auto effective = artools::cli::loadEffectiveWallet(wallet);

  // Resolve the gateway host/port.
  std::string host = artools::arfs::DriveReader::kHost;
  std::string port = artools::arfs::DriveReader::kPort;
  if (!gateway.empty()) artools::cli::parseGateway(gateway, host, port);

  // Build the writer against the gateway (or the default Turbo endpoint).
  artools::arfs::ArfsWriter writer;
  if (!gateway.empty()) {
    std::string gwHost, gwPort;
    artools::cli::parseGateway(gateway, gwHost, gwPort);
    writer = artools::arfs::ArfsWriter(gwHost, gwPort);
  }

  std::string snapshotId = writer.createSnapshot(
      effective->getPEM(), driveId, host, port, password);

  std::cout << "Created snapshot '" << snapshotId << "' for drive " << driveId
            << std::endl;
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
  opts.addValue("--folder", "a folder id");
  artools::cli::addPasswordOptions(opts);
  opts.addValue("--gateway");
  artools::cli::addWalletSourceOptions(opts);
  opts.parse(argv, argc, start);

  std::string folderId = opts.value("--folder");
  auto password =
      artools::cli::readPasswordOption(opts, "Enter drive password: ");
  std::string gateway = opts.value("--gateway");

  // create-manifest always needs a wallet (to sign the DataItems).
  auto effective = artools::cli::loadEffectiveWallet(wallet);

  // Resolve the gateway host/port.
  std::string host = artools::arfs::DriveReader::kHost;
  std::string port = artools::arfs::DriveReader::kPort;
  if (!gateway.empty()) artools::cli::parseGateway(gateway, host, port);

  // Build the writer against the gateway (or the default Turbo endpoint).
  artools::arfs::ArfsWriter writer;
  if (!gateway.empty()) {
    std::string gwHost, gwPort;
    artools::cli::parseGateway(gateway, gwHost, gwPort);
    writer = artools::arfs::ArfsWriter(gwHost, gwPort);
  }

  std::string manifestTxId = writer.createManifest(
      effective->getPEM(), driveId, folderId, host, port, password);

  std::cout << "Created manifest '" << manifestTxId << "' for drive " << driveId
            << std::endl;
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
  opts.addValue("--parent", "a folder id");
  opts.addValue("--file-id", "a file id");
  opts.addValue("--content-type", "a value");
  artools::cli::addPasswordOptions(opts);
  opts.addValue("--gateway");
  artools::cli::addWalletSourceOptions(opts);
  opts.parse(argv, argc, start);

  std::string parentFolderId = opts.value("--parent");
  std::string updateFileId = opts.value("--file-id");
  std::string contentType = opts.value("--content-type");
  auto password =
      artools::cli::readPasswordOption(opts, "Enter drive password: ");
  std::string gateway = opts.value("--gateway");

  // upload always needs a wallet (to sign the DataItems).
  auto effective = artools::cli::loadEffectiveWallet(wallet);

  // Determine whether the drive is private by loading its state.
  auto state = loadDriveState(effective, gateway, driveId, password);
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

  // Build the writer against the gateway (or the default Turbo endpoint).
  artools::arfs::ArfsWriter writer;
  if (!gateway.empty()) {
    std::string gwHost, gwPort;
    artools::cli::parseGateway(gateway, gwHost, gwPort);
    writer = artools::arfs::ArfsWriter(gwHost, gwPort);
  }

  std::string fileId = writer.createFile(
      effective->getPEM(), driveId, parentFolderId, name, data, contentType,
      isPrivate, password, updateFileId, state.drive.rootFolderId);

  std::cout << "Uploaded file '" << name << "' (" << fileId << ")"
            << (isPrivate ? " [private]" : " [public]") << std::endl;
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
  opts.addValue("--parent", "a folder id");
  artools::cli::addPasswordOptions(opts);
  opts.addValue("--gateway");
  artools::cli::addWalletSourceOptions(opts);
  opts.parse(argv, argc, start);

  std::string parentFolderId = opts.value("--parent");
  auto password =
      artools::cli::readPasswordOption(opts, "Enter drive password: ");
  std::string gateway = opts.value("--gateway");

  // upload-folder always needs a wallet (to sign the DataItems).
  auto effective = artools::cli::loadEffectiveWallet(wallet);

  // Determine whether the drive is private by loading its state.
  auto state = loadDriveState(effective, gateway, driveId, password);
  bool isPrivate = (state.drive.privacy == artools::arfs::tags::kPrivacyPrivate);

  // Build the writer against the gateway (or the default Turbo endpoint).
  artools::arfs::ArfsWriter writer;
  if (!gateway.empty()) {
    std::string gwHost, gwPort;
    artools::cli::parseGateway(gateway, gwHost, gwPort);
    writer = artools::arfs::ArfsWriter(gwHost, gwPort);
  }

  std::string folderId = writer.uploadFolder(
      effective->getPEM(), driveId, path, parentFolderId,
      state.drive.rootFolderId, isPrivate, password);

  std::cout << "Uploaded folder '" << path << "' (" << folderId << ")"
            << (isPrivate ? " [private]" : " [public]") << std::endl;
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
                       const std::string &ancestorId,
                       const std::string &folderId) {
  std::string cur = folderId;
  while (!cur.empty()) {
    if (cur == ancestorId) return true;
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
                          const std::string &gateway,
                          const std::string &driveId,
                          const artools::arfs::DriveState &state,
                          const std::string &password, EntityKind kind,
                          const std::string &id,
                          const std::string &newParentFolderId,
                          const std::string &newName) {
  bool isPrivate =
      (state.drive.privacy == artools::arfs::tags::kPrivacyPrivate);

  artools::arfs::ArfsWriter writer;
  if (!gateway.empty()) {
    std::string gwHost, gwPort;
    artools::cli::parseGateway(gateway, gwHost, gwPort);
    writer = artools::arfs::ArfsWriter(gwHost, gwPort);
  }

  if (kind == EntityKind::File) {
    auto file = state.files.at(id);
    file.parentFolderId = newParentFolderId;
    file.name = newName;
    writer.updateFile(effective->getPEM(), driveId, file, isPrivate, password);
  } else {
    auto folder = state.folders.at(id);
    folder.parentFolderId = newParentFolderId;
    folder.name = newName;
    writer.updateFolder(effective->getPEM(), driveId, folder, isPrivate,
                        password);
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
  opts.addValue("--parent", "a folder id");
  artools::cli::addPasswordOptions(opts);
  opts.addValue("--gateway");
  artools::cli::addWalletSourceOptions(opts);
  opts.parse(argv, argc, start);

  std::string requestedParent = opts.value("--parent");
  auto password =
      artools::cli::readPasswordOption(opts, "Enter drive password: ");
  std::string gateway = opts.value("--gateway");

  std::string driveId =
      resolveDriveId(wallet, gateway, password, idOrName);

  auto effective = artools::cli::loadEffectiveWallet(wallet);
  auto state = loadDriveState(effective, gateway, driveId, password);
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
              << std::endl;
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
  std::cout << std::endl;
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
  artools::cli::addPasswordOptions(opts);
  opts.addValue("--gateway");
  artools::cli::addWalletSourceOptions(opts);
  opts.parse(argv, argc, start);

  auto password =
      artools::cli::readPasswordOption(opts, "Enter drive password: ");
  std::string gateway = opts.value("--gateway");

  std::string driveId =
      resolveDriveId(wallet, gateway, password, idOrName);

  auto effective = artools::cli::loadEffectiveWallet(wallet);
  auto state = loadDriveState(effective, gateway, driveId, password);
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
              << std::endl;
    return 0;
  }

  ensureNameAvailable(state, targetFolderId, name, entity.id);
  uploadEntityRevision(effective, gateway, driveId, state, password,
                       entity.kind, entity.id, targetFolderId, name);

  std::cout << "Moved " << kindName(entity.kind) << " '" << name << "' ("
            << entity.id << ") to folder '"
            << folderDisplayName(state, targetFolderId) << "' ("
            << targetFolderId << ")" << std::endl;
  return 0;
}

} // namespace

int main(int argc, char **argv) {

  if (argc < 2) {
    printUsage(argv[0]);
    return artools::cli::kExitError;
  }

  const std::string command = argv[1];

  return artools::cli::runCli([&]() -> int {
    if (command == "help" || command == "-h" || command == "--help") {
      printUsage(argv[0]);
      return artools::cli::kExitSuccess;
    }

    if (command == "version" || command == "--version") {
      artools::cli::printVersion();
      return artools::cli::kExitSuccess;
    }

    // Command-specific help: <command> --help / -h.
    if (argc >= 3 &&
        (std::string(argv[2]) == "--help" || std::string(argv[2]) == "-h")) {
      printCommandUsage(argv[0], command);
      return artools::cli::kExitSuccess;
    }

    // Global options follow the command. loadWallet falls back to the
    // default PEM file if no explicit source is given.
    artools::cli::WalletLoadOptions loadOpts;
    loadOpts.fallbackToDefaultPem = true;
    loadOpts.allowPositionals = true;
    loadOpts.extraOptions = {
        {"--password", artools::cli::Options::Value::None},
        {"--password-file", artools::cli::Options::Value::Required,
         "a file path"},
        {"--password-stdin", artools::cli::Options::Value::None},
        {"--gateway", artools::cli::Options::Value::Required, "a value"},
        {"--owner", artools::cli::Options::Value::Required, "an address"},
        {"--parent", artools::cli::Options::Value::Required, "a folder id"},
        {"--file-id", artools::cli::Options::Value::Required, "a file id"},
        {"--folder", artools::cli::Options::Value::Required, "a folder id"},
        {"--content-type", artools::cli::Options::Value::Required, "a value"},
        {"--private", artools::cli::Options::Value::None},
        {"--cache", artools::cli::Options::Value::Required, "a path"},
        {"--stdout", artools::cli::Options::Value::None},
    };
    auto walletResult =
        artools::cli::loadWalletResult(argv, argc, 2, loadOpts);
    if (!walletResult)
      return artools::cli::reportError(walletResult.error());
    auto wallet = std::move(*walletResult);

    if (command == "list-drives")
      return cmdListDrives(wallet, argv, argc, 2);
    if (command == "drive-info")
      return cmdDriveInfo(wallet, argv, argc, 2);
    if (command == "list-files")
      return cmdListFiles(wallet, argv, argc, 2);
    if (command == "download")
      return cmdDownload(wallet, argv, argc, 2);
    if (command == "sync")
      return cmdSync(wallet, argv, argc, 2);
    if (command == "create-drive")
      return cmdCreateDrive(wallet, argv, argc, 2);
    if (command == "create-folder")
      return cmdCreateFolder(wallet, argv, argc, 2);
    if (command == "create-snapshot")
      return cmdCreateSnapshot(wallet, argv, argc, 2);
    if (command == "create-manifest")
      return cmdCreateManifest(wallet, argv, argc, 2);
    if (command == "upload")
      return cmdUpload(wallet, argv, argc, 2);
    if (command == "upload-folder")
      return cmdUploadFolder(wallet, argv, argc, 2);
    if (command == "rename")
      return cmdRename(wallet, argv, argc, 2);
    if (command == "move")
      return cmdMove(wallet, argv, argc, 2);

    std::cerr << "Error: unknown command '" << command << "'\n";
    printUsage(argv[0]);
    return artools::cli::kExitError;
  });
}