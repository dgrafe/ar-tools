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

// ar-fuse: mount an ArFS drive as a FUSE filesystem.

// ar-fuse: mount an ArFS drive as a FUSE filesystem.
//
// Mounts a single ArDrive drive at a mountpoint. The drive's folder tree is
// built from its state (DriveReader::readDrive); file data is fetched lazily
// from the gateway on first access and cached in a local buffer directory, so
// subsequent reads are served from disk without network access.

#include "FuseOps.h"

#include <filesystem>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include <cli/Cli.h>
#include <cli/Options.h>
#include <cli/Paths.h>
#include <cli/Secret.h>
#include <cli/WalletLoader.h>
#include <arfs/DriveCache.h>
#include <arfs/DriveReader.h>
#include <arfs/DriveStateCache.h>
#include <arfs/Drives.h>
#include <arfs/UUID.h>
#include <crypto/pem.h>
#include <wallet.h>

#include "FuseContext.h"

namespace arfuse = artools::arfuse;

namespace {

void printUsage(const char *prog) {
  std::cerr << "Usage: " << prog << " <command> [options]\n\n"
            << "Commands:\n"
            << "  mount <drive-id|drive-name> <mountpoint> [--password|"
               "--password-file <path>|--password-stdin] [--buffer <dir>]\n"
            << "        mount an ArFS drive as a FUSE filesystem\n"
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
               "~/.ar-tools/wallet.pem is used.\n";
}

int cmdMount(const artools::wallet::WalletInstance_t &wallet, char **argv,
             int argc, int start) {
  if (start + 1 >= argc)
    throw std::runtime_error(
        "mount requires <drive-id|drive-name> <mountpoint>");
  std::string idOrName = argv[start++];
  std::string mountpoint = argv[start++];

  artools::cli::Options opts;
  artools::cli::addPasswordOptions(opts);
  opts.addValue("--gateway");
  opts.addValue("--buffer", "a path");
  artools::cli::addWalletSourceOptions(opts);
  opts.parse(argv, argc, artools::types::ArgumentStart(start));

  auto password =
      artools::cli::readPasswordOption(opts, "Enter drive password: ");
  std::string gateway = opts.value("--gateway");
  std::string bufferDir = opts.value("--buffer");

  // Resolve the gateway.
  std::string host = artools::arfs::DriveReader::kHost;
  std::string port = artools::arfs::DriveReader::kPort;
  if (!gateway.empty()) artools::cli::parseGateway(gateway, host, port);

  // Resolve the drive id (accepts a UUID or a drive name).
  std::string driveId = idOrName;
  if (!artools::arfs::UUID::isValid(idOrName)) {
    // A drive name needs to be resolved by listing the wallet's drives. This
    // requires a wallet; without one, only a UUID can be used.
    if (!wallet)
      throw std::runtime_error(
          "resolving a drive by name requires a wallet (--mnemonic/--jwk/--pem)");
    artools::arfs::Drives drives(wallet->getPEM(), host, port);
    auto list = drives.listDrives(wallet->getWalletAddress(), password);
    bool found = false;
    for (const auto &d : list) {
      if (d.name == idOrName) {
        driveId = d.driveId;
        found = true;
        break;
      }
    }
    if (!found) throw std::runtime_error("drive not found: " + idOrName);
  }

  // Read the drive state. A public drive needs no wallet; a private drive
  // needs the owning wallet and the password. The persisted drive-state cache
  // (shared with ar-drive at ~/.ar-tools/cache/<drive-id>.json) is used when
  // available; otherwise the state is fetched fresh from the gateway (a sync),
  // seeded from a snapshot (if one exists) so only the transactions after its
  // Block-End are fetched, and written back to the cache.
  artools::crypto::PEM walletPem;
  const artools::crypto::PEM *useWallet = nullptr;
  if (wallet) {
    walletPem = wallet->getPEM();
    useWallet = &walletPem;
  }
  std::string cacheDir = artools::cli::defaultCacheDir();
  auto state = artools::arfs::loadOrSyncDrive(useWallet, host, port, driveId,
                                              password, cacheDir,
                                              /*sync=*/true);

  // Default buffer directory: ~/.ar-tools/fuse/<drive-id>. It holds the
  // lazily-fetched file data.
  if (bufferDir.empty()) {
    bufferDir = artools::cli::defaultBufferDir(driveId);
  }
  std::filesystem::create_directories(bufferDir);

  // Set up the FUSE context.
  auto c = std::make_unique<arfuse::FuseContext>();
  c->state = std::move(state);
  c->driveId = driveId;
  c->password = std::move(password);
  c->signatureType = c->state.drive.signatureType;
  c->driveKeyDerivation = c->state.drive.driveKeyDerivation;
  // The owning wallet is kept for creating folders (mkdir).
  if (wallet) c->wallet = std::make_unique<artools::crypto::PEM>(wallet->getPEM());
  // The reader is used to fetch file data lazily on first access.
  if (wallet)
    c->reader = std::make_unique<artools::arfs::DriveReader>(wallet->getPEM(),
                                                             host, port);
  else
    c->reader = std::make_unique<artools::arfs::DriveReader>(host, port);
  c->bufferDir = bufferDir;

  std::cout << "Mounting drive " << driveId << " (" << c->state.drive.name
            << ") at " << mountpoint << '\n';
  std::cout << "Buffer: " << bufferDir << '\n';

  // Run the FUSE event loop. We use the low-level fuse_new/fuse_mount API so
  // we can pass our context as private_data. fuse_new parses only the option
  // arguments; the mountpoint is passed separately to fuse_mount.
  std::string fsname = "ar-fuse-" + driveId;
  std::string fuseOpts = "-ofsname=" + fsname;
  std::vector<char *> fuseArgs;
  std::string prog = "ar-fuse";
  fuseArgs.push_back(const_cast<char *>(prog.c_str()));
  fuseArgs.push_back(const_cast<char *>(fuseOpts.c_str()));

  struct fuse_args args = FUSE_ARGS_INIT(
      static_cast<int>(fuseArgs.size()), fuseArgs.data());
  fuse_operations ops = arfuse::makeOperations();
  struct fuse *fuse = fuse_new(&args, &ops, sizeof(fuse_operations), c.get());
  if (!fuse) {
    fuse_opt_free_args(&args);
    throw std::runtime_error("fuse_new failed");
  }
  int ret = fuse_mount(fuse, mountpoint.c_str());
  if (ret != 0) {
    fuse_destroy(fuse);
    fuse_opt_free_args(&args);
    throw std::runtime_error("fuse_mount failed");
  }
  struct fuse_session *session = fuse_get_session(fuse);
  if (!session) {
    fuse_unmount(fuse);
    fuse_destroy(fuse);
    fuse_opt_free_args(&args);
    throw std::runtime_error("fuse_get_session failed");
  }
  if (fuse_set_signal_handlers(session) != 0) {
    fuse_unmount(fuse);
    fuse_destroy(fuse);
    fuse_opt_free_args(&args);
    throw std::runtime_error("fuse_set_signal_handlers failed");
  }
  ret = fuse_loop(fuse);
  fuse_remove_signal_handlers(session);
  fuse_unmount(fuse);
  fuse_destroy(fuse);
  fuse_opt_free_args(&args);
  // libfuse reports a terminating signal as a positive return value;
  // after the clean unmount above, treat it as a normal shutdown.
  if (ret > 0) return artools::cli::kExitSuccess;
  return ret < 0 ? artools::cli::kExitError : ret;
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
      printUsage(argv[0]);
      return artools::cli::kExitSuccess;
    }

    // ar-fuse does NOT fall back to the default PEM file: a public drive
    // needs no wallet at all. If no wallet source option is given, a null
    // wallet is returned so the caller can decide.
    artools::cli::WalletLoadOptions loadOpts;
    loadOpts.fallbackToDefaultPem = false;
    loadOpts.allowPositionals = true;
    loadOpts.extraOptions = artools::cli::passwordOptionSpecs();
    loadOpts.extraOptions.push_back(
        {"--gateway", artools::cli::Options::Value::Required, "a value"});
    loadOpts.extraOptions.push_back(
        {"--buffer", artools::cli::Options::Value::Required, "a path"});
    auto walletResult =
        artools::cli::loadWalletResult(argv, argc, 2, loadOpts);
    if (!walletResult)
      return artools::cli::reportError(walletResult.error());
    auto wallet = std::move(*walletResult);

    if (command == "mount") return cmdMount(wallet, argv, argc, 2);

    std::cerr << "Error: unknown command '" << command << "'\n";
    printUsage(argv[0]);
    return artools::cli::kExitError;
  });
}
