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

#include "Common.h"

#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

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
std::string displayDriveName(const artools::types::DriveName &name,
                             const artools::types::DrivePrivacy &privacy) {
  const std::string &nameStr = name.str();
  if (!nameStr.empty()) return nameStr;
  if (privacy.str() == "private") return "(encrypted)";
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

std::vector<artools::cli::Options::Spec> driveScanSpecs() {
  std::vector<artools::cli::Options::Spec> specs =
      artools::cli::passwordOptionSpecs();
  specs.insert(specs.end(),
               {
                   {"--gateway", artools::cli::Options::Value::Required,
                    "a value"},
                   {"--owner", artools::cli::Options::Value::Required,
                    "an address"},
                   {"--parent", artools::cli::Options::Value::Required,
                    "a folder id"},
                   {"--file-id", artools::cli::Options::Value::Required,
                    "a file id"},
                   {"--folder", artools::cli::Options::Value::Required,
                    "a folder id"},
                   {"--content-type", artools::cli::Options::Value::Required,
                    "a value"},
                   {"--private", artools::cli::Options::Value::None},
                   {"--cache", artools::cli::Options::Value::Required,
                    "a path"},
                   {"--out", artools::cli::Options::Value::Required,
                    "a path"},
                   {"--stdout", artools::cli::Options::Value::None},
               });
  return specs;
}

GatewayEndpoint resolveGateway(const std::string &gateway) {
  GatewayEndpoint endpoint{artools::arfs::DriveReader::kHost,
                           artools::arfs::DriveReader::kPort};
  if (!gateway.empty())
    artools::cli::parseGateway(gateway, endpoint.host, endpoint.port);
  return endpoint;
}

artools::arfs::ArfsWriter makeWriter(const std::string &gateway) {
  if (gateway.empty()) return artools::arfs::ArfsWriter();
  const auto endpoint = resolveGateway(gateway);
  return artools::arfs::ArfsWriter(endpoint.host, endpoint.port);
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
    const auto endpoint = resolveGateway(gateway);
    if (wallet)
      return artools::arfs::DriveReader(wallet->getPEM(), endpoint.host,
                                        endpoint.port);
    return artools::arfs::DriveReader(endpoint.host, endpoint.port);
  }
  if (wallet) return artools::arfs::DriveReader(wallet->getPEM());
  return artools::arfs::DriveReader();
}

artools::arfs::Drives makeDrives(
    const artools::wallet::WalletInstance_t &wallet,
    const std::string &gateway) {
  if (!gateway.empty()) {
    const auto endpoint = resolveGateway(gateway);
    if (wallet)
      return artools::arfs::Drives(wallet->getPEM(), endpoint.host,
                                   endpoint.port);
    return artools::arfs::Drives(endpoint.host, endpoint.port);
  }
  if (wallet) return artools::arfs::Drives(wallet->getPEM());
  return artools::arfs::Drives();
}

std::string resolveOwnerAddress(
    const artools::wallet::WalletInstance_t &wallet,
    const std::string &owner) {
  if (!owner.empty()) return owner;
  auto effective = artools::cli::loadEffectiveWallet(wallet);
  return effective->getWalletAddress();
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
                           const artools::types::Gateway &gateway,
                           const artools::types::Password &password,
                           const artools::types::NameOrId &idOrName,
                           const artools::types::OwnerAddress &owner) {
  const std::string &gatewayStr = gateway.str();
  const std::string &idName = idOrName.str();
  const std::string &ownerStr = owner.str();
  // If it looks like a UUID, use it directly.
  if (artools::arfs::UUID::isValid(idName)) return idName;

  const std::string address = resolveOwnerAddress(wallet, ownerStr);
  auto drives = makeDrives(wallet, gatewayStr);

  auto list = drives.listDrives(address, password);
  for (const auto &d : list) {
    if (d.name == idName) return d.driveId;
  }
  throw std::runtime_error("no drive found with name: " + idName);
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
    const artools::types::Gateway &gateway,
    const artools::types::DriveId &driveId,
    const artools::types::Password &password) {
  const auto endpoint = resolveGateway(gateway.str());
  std::string cacheDir = artools::cli::defaultCacheDir();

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

  return artools::arfs::loadOrSyncDrive(useWallet, endpoint.host, endpoint.port,
                                        driveId, password, cacheDir,
                                        /*sync=*/false);
}

DriveOptions parseDriveOptions(artools::cli::Options &opts) {
  DriveOptions result;
  result.password =
      artools::cli::readPasswordOption(opts, "Enter drive password: ");
  result.gateway = opts.value("--gateway");
  result.owner = opts.value("--owner");
  return result;
}

DriveSession openDrive(const artools::wallet::WalletInstance_t &wallet,
                       const std::string &idOrName, DriveOptions driveOpts) {
  DriveSession session;
  session.driveId =
      resolveDriveId(wallet, driveOpts.gateway, driveOpts.password, idOrName,
                     driveOpts.owner);
  session.password = std::move(driveOpts.password);
  session.gateway = std::move(driveOpts.gateway);
  session.effectiveWallet = artools::cli::loadEffectiveWallet(wallet);
  session.state = loadDriveState(session.effectiveWallet, session.gateway,
                                 session.driveId, session.password);
  return session;
}

DriveSession loadDrive(const artools::wallet::WalletInstance_t &wallet,
                       const std::string &driveId, DriveOptions driveOpts) {
  DriveSession session;
  session.driveId = driveId;
  session.password = std::move(driveOpts.password);
  session.gateway = std::move(driveOpts.gateway);
  session.effectiveWallet = artools::cli::loadEffectiveWallet(wallet);
  session.state = loadDriveState(session.effectiveWallet, session.gateway,
                                 session.driveId, session.password);
  return session;
}

} // namespace artools::ardrive
