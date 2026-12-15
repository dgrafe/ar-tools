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

// Terminal echo control for the interactive mnemonic prompt (POSIX termios).
#include <termios.h>
#include <unistd.h>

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

// Default location of the wallet PEM file for the calling user.
constexpr const char *kDefaultPemDir = ".ar-tools";
constexpr const char *kDefaultPemName = "wallet.pem";

/**
 * @brief Returns the default PEM file path for the calling user.
 *
 * Resolves to $HOME/.ar-tools/wallet.pem (falling back to the current
 * directory if $HOME is not set).
 */
std::string defaultPemPath() {
  const char *home = std::getenv("HOME");
  std::filesystem::path base =
      home ? std::filesystem::path(home) : std::filesystem::current_path();
  return (base / kDefaultPemDir / kDefaultPemName).string();
}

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
            << "  upload-folder   recursively upload a directory to a drive\n"
            << "  help            show this help\n"
            << "  version         show the version\n\n"
            << "Global options (select the wallet source):\n"
            << "  --mnemonic [\"<phrase>\"]  load wallet from a BIP-39 mnemonic "
               "phrase; without a phrase, prompt for it\n"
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
    std::cerr << "Usage: " << prog << " list-drives [--password <pw>] "
                 "[global options]\n"
              << "Lists the ArFS drives owned by the wallet.\n"
              << "  --password <pw>  password for deriving the drive key; "
                 "without a value, prompts interactively\n";
  } else if (command == "drive-info") {
    std::cerr << "Usage: " << prog << " drive-info <drive-id|drive-name> "
                 "[--password <pw>] [global options]\n"
              << "Shows a drive's metadata.\n"
              << "  <drive-id|drive-name>  the drive's UUID or name\n"
              << "  --password <pw>  password for private drives; without a "
                 "value, prompts interactively\n";
  } else if (command == "list-files") {
    std::cerr << "Usage: " << prog << " list-files <drive-id|drive-name> "
                 "[--password <pw>] [global options]\n"
              << "Lists the files and folders of a drive.\n"
              << "  <drive-id|drive-name>  the drive's UUID or name\n"
              << "  --password <pw>  password for private drives; without a "
                 "value, prompts interactively\n";
  } else if (command == "download") {
    std::cerr << "Usage: " << prog << " download <drive-id|drive-name> "
                 "<file-id|file-name> [--password <pw>] [--out <path>|--stdout] "
                 "[global options]\n"
              << "Downloads a file's data.\n"
              << "  <drive-id|drive-name>  the drive's UUID or name\n"
              << "  <file-id|file-name>    the file's UUID or name\n"
              << "  --password <pw>  password for private drives; without a "
                 "value, prompts interactively\n"
              << "  --out <path>     output file path (default: the file name)\n"
              << "  --stdout         write the data to stdout (for piping); "
                 "mutually exclusive with --out\n";
  } else if (command == "sync") {
    std::cerr << "Usage: " << prog << " sync <drive-id|drive-name> "
                 "[--password <pw>] [--cache <path>] [global options]\n"
              << "Syncs a drive's state to a local cache.\n"
              << "  <drive-id|drive-name>  the drive's UUID or name\n"
              << "  --password <pw>  password for private drives; without a "
                 "value, prompts interactively\n"
              << "  --cache <path>   cache file path (default: "
                 "~/.ar-tools/cache/<drive-id>.json)\n";
  } else {
    printUsage(prog);
  }
}

/**
 * @brief Reads a line from stdin with the terminal echo disabled.
 *
 * The mnemonic phrase is a secret: with echo enabled it would remain readable
 * in the terminal scrollback. This helper turns off ECHO around the read and
 * restores the original terminal attributes afterwards.
 *
 * @return the line read from stdin
 */
std::string readSecretLine() {
  std::string line;

  termios saved{};
  const bool haveTty = isatty(STDIN_FILENO) == 1 &&
                       tcgetattr(STDIN_FILENO, &saved) == 0;
  if (haveTty) {
    termios masked = saved;
    masked.c_lflag &= ~static_cast<tcflag_t>(ECHO);
    tcsetattr(STDIN_FILENO, TCSAFLUSH, &masked);
  }

  std::getline(std::cin, line);

  if (haveTty) {
    tcsetattr(STDIN_FILENO, TCSAFLUSH, &saved);
    std::cout << std::endl; // terminate the masked line visually
  }

  return line;
}

/**
 * @brief Parses a --gateway argument into host and port.
 *
 * Accepts "host" (port defaults to 443) and "host:port".
 *
 * @param value the raw --gateway value
 * @param host  receives the hostname
 * @param port  receives the port as a string
 * @throws std::runtime_error if the value is empty or has an empty host
 */
void parseGateway(const std::string &value, std::string &host,
                  std::string &port) {
  if (value.empty())
    throw std::runtime_error("--gateway requires a hostname");

  const auto colon = value.rfind(':');
  if (colon == std::string::npos) {
    host = value;
    port = "443";
    return;
  }

  host = value.substr(0, colon);
  port = value.substr(colon + 1);
  if (host.empty() || port.empty())
    throw std::runtime_error("--gateway requires 'host[:port]'");
}

/**
 * @brief Loads a wallet from the global source options.
 *
 * Scans the argument list (starting at @p start) for one of --mnemonic,
 * --jwk or --pem and builds the corresponding wallet. If none of these
 * options is present, the default PEM file (~/.ar-tools/wallet.pem) is used.
 *
 * @param argv the argument vector
 * @param argc the number of arguments
 * @param start index of the first global option
 * @return     the loaded wallet
 */
artools::wallet::WalletInstance_t loadWallet(char **argv, int argc, int start) {
  artools::wallet::WalletInstance_t wallet;

  for (int i = start; i < argc; ++i) {
    std::string opt = argv[i];
    if (opt == "--mnemonic") {
      std::string phrase;
      if (i + 1 < argc && argv[i + 1][0] != '-') {
        phrase = argv[++i];
      } else {
        // No phrase given: prompt for it interactively, with the terminal
        // echo disabled so the phrase does not end up in the scrollback.
        std::cout << "Enter mnemonic phrase: " << std::flush;
        phrase = readSecretLine();
      }
      artools::crypto::BIP39 bip39;
      if (!bip39.initFromMnemonicString(phrase))
        throw std::runtime_error("Invalid mnemonic phrase");
      wallet = artools::wallet::create(artools::crypto::JWK(bip39));
    } else if (opt == "--jwk") {
      if (i + 1 >= argc)
        throw std::runtime_error("--jwk requires a file path");
      artools::crypto::JWK jwk(argv[++i]);
      wallet = artools::wallet::create(jwk);
    } else if (opt == "--pem") {
      // --pem requires an explicit path and overrides the default.
      if (i + 1 >= argc || argv[i + 1][0] == '-')
        throw std::runtime_error("--pem requires a file path");
      artools::crypto::PEM pem(argv[++i]);
      wallet = artools::wallet::create(pem);
    } else if (opt == "--password") {
      // Command-specific option; may be given without a value (interactive
      // prompt). Skip the value if present.
      if (i + 1 < argc && argv[i + 1][0] != '-')
        ++i;
    } else if (opt == "--gateway") {
      // Command-specific option; skip it and its value here. It is parsed by
      // the command handler.
      if (i + 1 >= argc)
        throw std::runtime_error("--gateway requires a value");
      ++i;
    } else if (opt == "--owner") {
      // Command-specific option; skip it and its value here. It is parsed by
      // the command handler.
      if (i + 1 >= argc)
        throw std::runtime_error("--owner requires a value");
      ++i;
    } else if (opt == "--out" || opt == "--cache") {
      // Command-specific option; skip it and its value here. It is parsed by
      // the command handler.
      if (i + 1 >= argc)
        throw std::runtime_error(opt + " requires a value");
      ++i;
    } else if (opt == "--stdout") {
      // Command-specific option (download); no value. Parsed by the command
      // handler.
    } else if (opt == "--private") {
      // Command-specific option (create-drive); no value. Parsed by the
      // command handler.
    } else if (opt == "--file-id") {
      // Command-specific option (upload); skip its value here. It is parsed
      // by the command handler.
      if (i + 1 >= argc)
        throw std::runtime_error("--file-id requires a value");
      ++i;
    } else if (opt == "--folder") {
      // Command-specific option (create-manifest); skip its value here. It is
      // parsed by the command handler.
      if (i + 1 >= argc)
        throw std::runtime_error("--folder requires a value");
      ++i;
    } else if (opt == "--parent") {
      // Command-specific option (create-folder/upload/upload-folder); skip its
      // value here. It is parsed by the command handler.
      if (i + 1 >= argc)
        throw std::runtime_error("--parent requires a folder id");
      ++i;
    } else if (!opt.empty() && opt[0] == '-') {
      // Unknown option: report it.
      throw std::runtime_error("unknown global option '" + opt + "'");
    }
    // Otherwise it is a positional argument (e.g. a drive id or name); ignore
    // it here. It is consumed by the command handler.
  }

  // No explicit source given: return a null wallet. The caller falls back to
  // the default PEM file only when a private (encrypted) drive is detected.
  return wallet;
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
  std::string password;
  std::string gateway;
  std::string owner;

  for (int i = start; i < argc; ++i) {
    std::string opt = argv[i];
    if (opt == "--password") {
      if (i + 1 < argc && argv[i + 1][0] != '-') {
        password = argv[++i];
      } else {
        // No password given: prompt for it interactively, with the terminal
        // echo disabled so it does not end up in the scrollback or shell
        // history.
        std::cout << "Enter drive password: " << std::flush;
        password = readSecretLine();
      }
    } else if (opt == "--gateway") {
      if (i + 1 >= argc)
        throw std::runtime_error("--gateway requires a value");
      gateway = argv[++i];
    } else if (opt == "--owner") {
      if (i + 1 >= argc)
        throw std::runtime_error("--owner requires an address");
      owner = argv[++i];
    } else if (opt == "--mnemonic" || opt == "--jwk" || opt == "--pem") {
      // Global wallet-source options; skip them and their value here. They
      // are handled by loadWallet.
      if (opt == "--mnemonic") {
        // --mnemonic may be given without a value (interactive prompt).
        if (i + 1 < argc && argv[i + 1][0] != '-')
          ++i;
      } else {
        if (i + 1 >= argc)
          throw std::runtime_error(opt + " requires a file path");
        ++i;
      }
    } else {
      throw std::runtime_error("unknown option '" + opt + "'");
    }
  }

  // Determine the owner address. An explicit --owner is used directly (no
  // wallet needed, for public drives). Otherwise use the wallet's address,
  // falling back to the default PEM file if none was given.
  std::string address = owner;
  artools::wallet::WalletInstance_t effectiveWallet;
  const artools::wallet::WalletInstance_t *useWallet = &wallet;
  if (address.empty()) {
    if (!wallet) {
      artools::crypto::PEM pem(defaultPemPath());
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
    parseGateway(gateway, host, port);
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
 * @brief Parses the common --password and --gateway options.
 *
 * Scans the argument list (starting at @p start) for --password and --gateway.
 * --password may be given without a value (interactive prompt). Global
 * wallet-source options (--mnemonic/--jwk/--pem) are skipped.
 *
 * @param argv     the argument vector
 * @param argc     the number of arguments
 * @param start    index of the first option
 * @param password receives the password (may be empty)
 * @param gateway  receives the gateway value (may be empty)
 * @throws std::runtime_error on an unknown option
 */
void parseCommonOptions(char **argv, int argc, int start,
                        std::string &password, std::string &gateway,
                        std::string &owner) {
  for (int i = start; i < argc; ++i) {
    std::string opt = argv[i];
    if (opt == "--password") {
      if (i + 1 < argc && argv[i + 1][0] != '-') {
        password = argv[++i];
      } else {
        std::cout << "Enter drive password: " << std::flush;
        password = readSecretLine();
      }
    } else if (opt == "--gateway") {
      if (i + 1 >= argc)
        throw std::runtime_error("--gateway requires a value");
      gateway = argv[++i];
    } else if (opt == "--owner") {
      if (i + 1 >= argc)
        throw std::runtime_error("--owner requires an address");
      owner = argv[++i];
    } else if (opt == "--mnemonic" || opt == "--jwk" || opt == "--pem") {
      if (opt == "--mnemonic") {
        if (i + 1 < argc && argv[i + 1][0] != '-')
          ++i;
      } else {
        if (i + 1 >= argc)
          throw std::runtime_error(opt + " requires a file path");
        ++i;
      }
    } else if (opt == "--out" || opt == "--cache") {
      // Command-specific option; skip it and its value here. It is parsed by
      // the command handler.
      if (i + 1 >= argc)
        throw std::runtime_error(opt + " requires a value");
      ++i;
    } else if (opt == "--stdout") {
      // Command-specific option (download); no value. Parsed by the command
      // handler.
    } else {
      throw std::runtime_error("unknown option '" + opt + "'");
    }
  }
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
    parseGateway(gateway, host, port);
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
      artools::crypto::PEM pem(defaultPemPath());
      effectiveWallet = artools::wallet::create(pem);
      useWallet = &effectiveWallet;
    }
    address = (*useWallet)->getWalletAddress();
  }

  artools::arfs::Drives drives;
  if (!gateway.empty()) {
    std::string host, port;
    parseGateway(gateway, host, port);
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
 * @brief Returns a usable wallet, falling back to the default PEM file.
 *
 * If the given wallet is null (no --mnemonic/--jwk/--pem option was given),
 * loads the default PEM file (~/.ar-tools/wallet.pem). Used by commands that
 * need a wallet to decrypt a private drive's data.
 *
 * @param wallet the wallet (may be null)
 * @return       the wallet, or a wallet loaded from the default PEM file
 */
artools::wallet::WalletInstance_t effectiveWallet(
    const artools::wallet::WalletInstance_t &wallet) {
  if (wallet) return artools::wallet::create(wallet->getPEM());
  artools::crypto::PEM pem(defaultPemPath());
  return artools::wallet::create(pem);
}

/**
 * @brief Returns the default cache path for a drive.
 *
 * Resolves to ~/.ar-tools/cache/<drive-id>.json.
 *
 * @param driveId the drive's UUID
 * @return        the cache file path
 */
std::string defaultCachePath(const std::string &driveId) {
  const char *home = std::getenv("HOME");
  std::filesystem::path base =
      home ? std::filesystem::path(home) : std::filesystem::current_path();
  return (base / kDefaultPemDir / "cache" / (driveId + ".json")).string();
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
  if (!gateway.empty()) parseGateway(gateway, host, port);

  // Resolve the cache directory (~/.ar-tools/cache).
  const char *home = std::getenv("HOME");
  std::filesystem::path base =
      home ? std::filesystem::path(home) : std::filesystem::current_path();
  std::string cacheDir = (base / kDefaultPemDir / "cache").string();

  // Use the wallet if given; otherwise fall back to the default PEM file so a
  // private drive can be read even when no wallet option was given.
  artools::crypto::PEM walletPem;
  artools::crypto::PEM fallbackPem;
  const artools::crypto::PEM *useWallet = nullptr;
  if (wallet) {
    walletPem = wallet->getPEM();
    useWallet = &walletPem;
  } else {
    fallbackPem = artools::crypto::PEM(defaultPemPath());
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

  std::string password, gateway, owner;
  parseCommonOptions(argv, argc, start, password, gateway, owner);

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

  std::string password, gateway, owner;
  parseCommonOptions(argv, argc, start, password, gateway, owner);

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

  std::string password, gateway, outPath;
  bool toStdout = false;
  for (int i = start; i < argc; ++i) {
    std::string opt = argv[i];
    if (opt == "--out") {
      if (i + 1 >= argc)
        throw std::runtime_error("--out requires a path");
      outPath = argv[++i];
    } else if (opt == "--stdout") {
      toStdout = true;
    } else if (opt == "--password" || opt == "--gateway" ||
               opt == "--owner" || opt == "--mnemonic" || opt == "--jwk" ||
               opt == "--pem") {
      // Handled below via parseCommonOptions; skip the value.
      if (opt == "--mnemonic" || opt == "--password") {
        if (i + 1 < argc && argv[i + 1][0] != '-')
          ++i;
      } else {
        if (i + 1 >= argc)
          throw std::runtime_error(opt + " requires a value");
        ++i;
      }
    } else {
      throw std::runtime_error("unknown option '" + opt + "'");
    }
  }
  if (toStdout && !outPath.empty())
    throw std::runtime_error("--stdout and --out are mutually exclusive");

  // Re-parse password/gateway/owner from the original option range.
  std::string pw, gw, owner;
  parseCommonOptions(argv, argc, start, pw, gw, owner);
  password = pw;
  gateway = gw;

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
  auto reader = makeReader(effectiveWallet(wallet), gateway);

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

  std::string password, gateway, cachePath;
  for (int i = start; i < argc; ++i) {
    std::string opt = argv[i];
    if (opt == "--cache") {
      if (i + 1 >= argc)
        throw std::runtime_error("--cache requires a path");
      cachePath = argv[++i];
    } else if (opt == "--password" || opt == "--gateway" ||
               opt == "--owner" || opt == "--mnemonic" || opt == "--jwk" ||
               opt == "--pem") {
      // Skip the option's value (if present). --password may be given without
      // a value (interactive prompt).
      if (opt == "--mnemonic" || opt == "--password") {
        if (i + 1 < argc && argv[i + 1][0] != '-')
          ++i;
      } else {
        if (i + 1 >= argc)
          throw std::runtime_error(opt + " requires a value");
        ++i;
      }
    } else {
      throw std::runtime_error("unknown option '" + opt + "'");
    }
  }

  std::string pw, gw, owner;
  parseCommonOptions(argv, argc, start, pw, gw, owner);
  password = pw;
  gateway = gw;

  // Resolve the drive id (accepts a UUID or a drive name).
  std::string driveId = resolveDriveId(wallet, gateway, password, idOrName,
                                       owner);

  // Default cache path: ~/.ar-tools/cache/<drive-id>.json
  if (cachePath.empty()) cachePath = defaultCachePath(driveId);

  // Resolve the gateway host/port and the cache directory.
  std::string host = artools::arfs::DriveReader::kHost;
  std::string port = artools::arfs::DriveReader::kPort;
  if (!gateway.empty()) parseGateway(gateway, host, port);
  const char *home = std::getenv("HOME");
  std::filesystem::path base =
      home ? std::filesystem::path(home) : std::filesystem::current_path();
  std::string cacheDir = (base / kDefaultPemDir / "cache").string();

  // Use the effective wallet (falling back to the default PEM) so a private
  // drive can be synced even when no wallet option was given.
  artools::crypto::PEM walletPem;
  artools::crypto::PEM fallbackPem;
  const artools::crypto::PEM *useWallet = nullptr;
  auto eff = effectiveWallet(wallet);
  if (eff) {
    walletPem = eff->getPEM();
    useWallet = &walletPem;
  } else {
    fallbackPem = artools::crypto::PEM(defaultPemPath());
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

  std::string password, gateway;
  bool isPrivate = false;
  for (int i = start; i < argc; ++i) {
    std::string opt = argv[i];
    if (opt == "--private") {
      isPrivate = true;
    } else if (opt == "--password") {
      if (i + 1 < argc && argv[i + 1][0] != '-') {
        password = argv[++i];
      } else {
        std::cout << "Enter drive password: " << std::flush;
        password = readSecretLine();
      }
    } else if (opt == "--gateway") {
      if (i + 1 >= argc)
        throw std::runtime_error("--gateway requires a value");
      gateway = argv[++i];
    } else if (opt == "--mnemonic" || opt == "--jwk" || opt == "--pem") {
      if (opt == "--mnemonic") {
        if (i + 1 < argc && argv[i + 1][0] != '-') ++i;
      } else {
        if (i + 1 >= argc)
          throw std::runtime_error(opt + " requires a file path");
        ++i;
      }
    } else {
      throw std::runtime_error("unknown option '" + opt + "'");
    }
  }

  // create-drive always needs a wallet (to sign the DataItems).
  auto effective = effectiveWallet(wallet);

  // Build the writer against the gateway (or the default Turbo endpoint).
  artools::arfs::ArfsWriter writer;
  if (!gateway.empty()) {
    std::string host, port;
    parseGateway(gateway, host, port);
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

  std::string password, gateway, parentFolderId;
  for (int i = start; i < argc; ++i) {
    std::string opt = argv[i];
    if (opt == "--parent") {
      if (i + 1 >= argc)
        throw std::runtime_error("--parent requires a folder id");
      parentFolderId = argv[++i];
    } else if (opt == "--password") {
      if (i + 1 < argc && argv[i + 1][0] != '-') {
        password = argv[++i];
      } else {
        std::cout << "Enter drive password: " << std::flush;
        password = readSecretLine();
      }
    } else if (opt == "--gateway") {
      if (i + 1 >= argc)
        throw std::runtime_error("--gateway requires a value");
      gateway = argv[++i];
    } else if (opt == "--mnemonic" || opt == "--jwk" || opt == "--pem") {
      if (opt == "--mnemonic") {
        if (i + 1 < argc && argv[i + 1][0] != '-') ++i;
      } else {
        if (i + 1 >= argc)
          throw std::runtime_error(opt + " requires a file path");
        ++i;
      }
    } else {
      throw std::runtime_error("unknown option '" + opt + "'");
    }
  }

  // create-folder always needs a wallet (to sign the DataItems).
  auto effective = effectiveWallet(wallet);

  // Determine whether the drive is private by loading its state.
  auto state = loadDriveState(effective, gateway, driveId, password);
  bool isPrivate = (state.drive.privacy == artools::arfs::tags::kPrivacyPrivate);

  // Build the writer against the gateway (or the default Turbo endpoint).
  artools::arfs::ArfsWriter writer;
  if (!gateway.empty()) {
    std::string host, port;
    parseGateway(gateway, host, port);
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

  std::string password, gateway;
  for (int i = start; i < argc; ++i) {
    std::string opt = argv[i];
    if (opt == "--password") {
      if (i + 1 < argc && argv[i + 1][0] != '-') {
        password = argv[++i];
      } else {
        std::cout << "Enter drive password: " << std::flush;
        password = readSecretLine();
      }
    } else if (opt == "--gateway") {
      if (i + 1 >= argc)
        throw std::runtime_error("--gateway requires a value");
      gateway = argv[++i];
    } else if (opt == "--mnemonic" || opt == "--jwk" || opt == "--pem") {
      if (opt == "--mnemonic") {
        if (i + 1 < argc && argv[i + 1][0] != '-') ++i;
      } else {
        if (i + 1 >= argc)
          throw std::runtime_error(opt + " requires a file path");
        ++i;
      }
    } else {
      throw std::runtime_error("unknown option '" + opt + "'");
    }
  }

  // create-snapshot always needs a wallet (to sign the DataItems).
  auto effective = effectiveWallet(wallet);

  // Resolve the gateway host/port.
  std::string host = artools::arfs::DriveReader::kHost;
  std::string port = artools::arfs::DriveReader::kPort;
  if (!gateway.empty()) parseGateway(gateway, host, port);

  // Build the writer against the gateway (or the default Turbo endpoint).
  artools::arfs::ArfsWriter writer;
  if (!gateway.empty()) {
    std::string gwHost, gwPort;
    parseGateway(gateway, gwHost, gwPort);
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

  std::string password, gateway, folderId;
  for (int i = start; i < argc; ++i) {
    std::string opt = argv[i];
    if (opt == "--folder") {
      if (i + 1 >= argc)
        throw std::runtime_error("--folder requires a folder id");
      folderId = argv[++i];
    } else if (opt == "--password") {
      if (i + 1 < argc && argv[i + 1][0] != '-') {
        password = argv[++i];
      } else {
        std::cout << "Enter drive password: " << std::flush;
        password = readSecretLine();
      }
    } else if (opt == "--gateway") {
      if (i + 1 >= argc)
        throw std::runtime_error("--gateway requires a value");
      gateway = argv[++i];
    } else if (opt == "--mnemonic" || opt == "--jwk" || opt == "--pem") {
      if (opt == "--mnemonic") {
        if (i + 1 < argc && argv[i + 1][0] != '-') ++i;
      } else {
        if (i + 1 >= argc)
          throw std::runtime_error(opt + " requires a file path");
        ++i;
      }
    } else {
      throw std::runtime_error("unknown option '" + opt + "'");
    }
  }

  // create-manifest always needs a wallet (to sign the DataItems).
  auto effective = effectiveWallet(wallet);

  // Resolve the gateway host/port.
  std::string host = artools::arfs::DriveReader::kHost;
  std::string port = artools::arfs::DriveReader::kPort;
  if (!gateway.empty()) parseGateway(gateway, host, port);

  // Build the writer against the gateway (or the default Turbo endpoint).
  artools::arfs::ArfsWriter writer;
  if (!gateway.empty()) {
    std::string gwHost, gwPort;
    parseGateway(gateway, gwHost, gwPort);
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

  std::string password, gateway, parentFolderId, contentType, updateFileId;
  for (int i = start; i < argc; ++i) {
    std::string opt = argv[i];
    if (opt == "--parent") {
      if (i + 1 >= argc)
        throw std::runtime_error("--parent requires a folder id");
      parentFolderId = argv[++i];
    } else if (opt == "--file-id") {
      if (i + 1 >= argc)
        throw std::runtime_error("--file-id requires a file id");
      updateFileId = argv[++i];
    } else if (opt == "--content-type") {
      if (i + 1 >= argc)
        throw std::runtime_error("--content-type requires a value");
      contentType = argv[++i];
    } else if (opt == "--password") {
      if (i + 1 < argc && argv[i + 1][0] != '-') {
        password = argv[++i];
      } else {
        std::cout << "Enter drive password: " << std::flush;
        password = readSecretLine();
      }
    } else if (opt == "--gateway") {
      if (i + 1 >= argc)
        throw std::runtime_error("--gateway requires a value");
      gateway = argv[++i];
    } else if (opt == "--mnemonic" || opt == "--jwk" || opt == "--pem") {
      if (opt == "--mnemonic") {
        if (i + 1 < argc && argv[i + 1][0] != '-') ++i;
      } else {
        if (i + 1 >= argc)
          throw std::runtime_error(opt + " requires a file path");
        ++i;
      }
    } else {
      throw std::runtime_error("unknown option '" + opt + "'");
    }
  }

  // upload always needs a wallet (to sign the DataItems).
  auto effective = effectiveWallet(wallet);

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
    parseGateway(gateway, gwHost, gwPort);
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

  std::string password, gateway, parentFolderId;
  for (int i = start; i < argc; ++i) {
    std::string opt = argv[i];
    if (opt == "--parent") {
      if (i + 1 >= argc)
        throw std::runtime_error("--parent requires a folder id");
      parentFolderId = argv[++i];
    } else if (opt == "--password") {
      if (i + 1 < argc && argv[i + 1][0] != '-') {
        password = argv[++i];
      } else {
        std::cout << "Enter drive password: " << std::flush;
        password = readSecretLine();
      }
    } else if (opt == "--gateway") {
      if (i + 1 >= argc)
        throw std::runtime_error("--gateway requires a value");
      gateway = argv[++i];
    } else if (opt == "--mnemonic" || opt == "--jwk" || opt == "--pem") {
      if (opt == "--mnemonic") {
        if (i + 1 < argc && argv[i + 1][0] != '-') ++i;
      } else {
        if (i + 1 >= argc)
          throw std::runtime_error(opt + " requires a file path");
        ++i;
      }
    } else {
      throw std::runtime_error("unknown option '" + opt + "'");
    }
  }

  // upload-folder always needs a wallet (to sign the DataItems).
  auto effective = effectiveWallet(wallet);

  // Determine whether the drive is private by loading its state.
  auto state = loadDriveState(effective, gateway, driveId, password);
  bool isPrivate = (state.drive.privacy == artools::arfs::tags::kPrivacyPrivate);

  // Build the writer against the gateway (or the default Turbo endpoint).
  artools::arfs::ArfsWriter writer;
  if (!gateway.empty()) {
    std::string gwHost, gwPort;
    parseGateway(gateway, gwHost, gwPort);
    writer = artools::arfs::ArfsWriter(gwHost, gwPort);
  }

  std::string folderId = writer.uploadFolder(
      effective->getPEM(), driveId, path, parentFolderId,
      state.drive.rootFolderId, isPrivate, password);

  std::cout << "Uploaded folder '" << path << "' (" << folderId << ")"
            << (isPrivate ? " [private]" : " [public]") << std::endl;
  return 0;
}

} // namespace

int main(int argc, char **argv) {

  if (argc < 2) {
    printUsage(argv[0]);
    return 1;
  }

  const std::string command = argv[1];

  try {
    if (command == "help" || command == "-h" || command == "--help") {
      printUsage(argv[0]);
      return 0;
    }

    if (command == "version" || command == "--version") {
      std::cout << "ar-tools " ARTOOLS_VERSION << std::endl;
      return 0;
    }

    // Command-specific help: <command> --help / -h.
    if (argc >= 3 &&
        (std::string(argv[2]) == "--help" || std::string(argv[2]) == "-h")) {
      printCommandUsage(argv[0], command);
      return 0;
    }

    // Global options follow the command. loadWallet falls back to the
    // default PEM file if no explicit source is given.
    auto wallet = loadWallet(argv, argc, 2);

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

    std::cerr << "Error: unknown command '" << command << "'\n";
    printUsage(argv[0]);
    return 1;

  } catch (const std::exception &e) {
    std::cerr << "Error: " << e.what() << std::endl;
    return 1;
  }
}