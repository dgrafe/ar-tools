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

#pragma once

#include <wallet.h>

namespace artools::ardrive {

int cmdListDrives(const artools::wallet::WalletInstance_t &wallet, char **argv,
                  int argc, int start);
int cmdDriveInfo(const artools::wallet::WalletInstance_t &wallet, char **argv,
                 int argc, int start);
int cmdListFiles(const artools::wallet::WalletInstance_t &wallet, char **argv,
                 int argc, int start);
int cmdDownload(const artools::wallet::WalletInstance_t &wallet, char **argv,
                int argc, int start);
int cmdSync(const artools::wallet::WalletInstance_t &wallet, char **argv,
            int argc, int start);
int cmdCreateDrive(const artools::wallet::WalletInstance_t &wallet, char **argv,
                   int argc, int start);
int cmdCreateFolder(const artools::wallet::WalletInstance_t &wallet,
                    char **argv, int argc, int start);
int cmdCreateSnapshot(const artools::wallet::WalletInstance_t &wallet,
                      char **argv, int argc, int start);
int cmdCreateManifest(const artools::wallet::WalletInstance_t &wallet,
                      char **argv, int argc, int start);
int cmdUpload(const artools::wallet::WalletInstance_t &wallet, char **argv,
              int argc, int start);
int cmdUploadFolder(const artools::wallet::WalletInstance_t &wallet,
                    char **argv, int argc, int start);
int cmdRename(const artools::wallet::WalletInstance_t &wallet, char **argv,
              int argc, int start);
int cmdMove(const artools::wallet::WalletInstance_t &wallet, char **argv,
            int argc, int start);

} // namespace artools::ardrive
