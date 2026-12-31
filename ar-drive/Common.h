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

#include <string>
#include <vector>

#include <types.h>
#include <arfs/ArfsWriter.h>
#include <arfs/DriveReader.h>
#include <arfs/Drives.h>
#include <arfs/Entities.h>
#include <cli/Options.h>
#include <cli/Secret.h>
#include <wallet.h>

namespace artools::ardrive {

struct GatewayEndpoint {
  std::string host;
  std::string port;
};

struct DriveOptions {
  artools::cli::SecretString password;
  std::string gateway;
  std::string owner;
};

struct DriveSession {
  std::string driveId;
  artools::cli::SecretString password;
  std::string gateway;
  artools::wallet::WalletInstance_t effectiveWallet;
  artools::arfs::DriveState state;
};

std::string displayDriveName(const artools::types::DriveName &name,
                             const artools::types::DrivePrivacy &privacy);
std::string displayDriveName(const artools::arfs::Drive &d);
std::string displayDriveName(const artools::arfs::DriveEntity &d);

void addDriveCommonOptions(artools::cli::Options &opts, bool withOwner);
std::vector<artools::cli::Options::Spec> driveScanSpecs();

GatewayEndpoint resolveGateway(const std::string &gateway);
artools::arfs::ArfsWriter makeWriter(const std::string &gateway);

artools::arfs::DriveReader makeReader(
    const artools::wallet::WalletInstance_t &wallet,
    const std::string &gateway);

artools::arfs::Drives makeDrives(
    const artools::wallet::WalletInstance_t &wallet,
    const std::string &gateway);

std::string resolveOwnerAddress(
    const artools::wallet::WalletInstance_t &wallet,
    const std::string &owner);

std::string resolveDriveId(const artools::wallet::WalletInstance_t &wallet,
                           const artools::types::Gateway &gateway,
                           const artools::types::Password &password,
                           const artools::types::NameOrId &idOrName,
                           const artools::types::OwnerAddress &owner = "");

artools::arfs::DriveState loadDriveState(
    const artools::wallet::WalletInstance_t &wallet,
    const artools::types::Gateway &gateway,
    const artools::types::DriveId &driveId,
    const artools::types::Password &password);

DriveOptions parseDriveOptions(artools::cli::Options &opts);

DriveSession openDrive(const artools::wallet::WalletInstance_t &wallet,
                       const std::string &idOrName, DriveOptions driveOpts);

DriveSession loadDrive(const artools::wallet::WalletInstance_t &wallet,
                       const std::string &driveId, DriveOptions driveOpts);

} // namespace artools::ardrive
