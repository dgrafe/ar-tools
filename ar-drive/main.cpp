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

#include <iostream>
#include <string>
#include <utility>

#include <cli/Cli.h>
#include <cli/WalletLoader.h>

#include "Commands.h"
#include "Common.h"
#include "Usage.h"

namespace ardrive = artools::ardrive;

int main(int argc, char **argv) {

  if (argc < 2) {
    ardrive::printUsage(argv[0]);
    return artools::cli::kExitError;
  }

  const std::string command = argv[1];

  return artools::cli::runCli([&]() -> int {
    if (command == "help" || command == "-h" || command == "--help") {
      ardrive::printUsage(argv[0]);
      return artools::cli::kExitSuccess;
    }

    if (command == "version" || command == "--version") {
      artools::cli::printVersion();
      return artools::cli::kExitSuccess;
    }

    // Command-specific help: <command> --help / -h.
    if (argc >= 3 &&
        (std::string(argv[2]) == "--help" || std::string(argv[2]) == "-h")) {
      ardrive::printCommandUsage(argv[0], command);
      return artools::cli::kExitSuccess;
    }

    // Global options follow the command. loadWallet falls back to the
    // default PEM file if no explicit source is given.
    artools::cli::WalletLoadOptions loadOpts;
    loadOpts.fallbackToDefaultPem = true;
    loadOpts.allowPositionals = true;
    loadOpts.extraOptions = ardrive::driveScanSpecs();
    auto walletResult =
        artools::cli::loadWalletResult(argv, argc, 2, loadOpts);
    if (!walletResult)
      return artools::cli::reportError(walletResult.error());
    auto wallet = std::move(*walletResult);

    if (command == "list-drives")
      return ardrive::cmdListDrives(wallet, argv, argc, 2);
    if (command == "drive-info")
      return ardrive::cmdDriveInfo(wallet, argv, argc, 2);
    if (command == "list-files")
      return ardrive::cmdListFiles(wallet, argv, argc, 2);
    if (command == "download")
      return ardrive::cmdDownload(wallet, argv, argc, 2);
    if (command == "sync")
      return ardrive::cmdSync(wallet, argv, argc, 2);
    if (command == "create-drive")
      return ardrive::cmdCreateDrive(wallet, argv, argc, 2);
    if (command == "create-folder")
      return ardrive::cmdCreateFolder(wallet, argv, argc, 2);
    if (command == "create-snapshot")
      return ardrive::cmdCreateSnapshot(wallet, argv, argc, 2);
    if (command == "create-manifest")
      return ardrive::cmdCreateManifest(wallet, argv, argc, 2);
    if (command == "upload")
      return ardrive::cmdUpload(wallet, argv, argc, 2);
    if (command == "upload-folder")
      return ardrive::cmdUploadFolder(wallet, argv, argc, 2);
    if (command == "rename")
      return ardrive::cmdRename(wallet, argv, argc, 2);
    if (command == "move")
      return ardrive::cmdMove(wallet, argv, argc, 2);

    std::cerr << "Error: unknown command '" << command << "'\n";
    ardrive::printUsage(argv[0]);
    return artools::cli::kExitError;
  });
}