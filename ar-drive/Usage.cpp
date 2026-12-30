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

#include "Usage.h"

#include <iostream>
#include <string>

namespace artools::ardrive {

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

} // namespace artools::ardrive
