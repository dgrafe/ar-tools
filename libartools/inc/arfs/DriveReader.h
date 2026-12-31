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

#include <cstdint>
#include <map>
#include <ostream>
#include <string>
#include <vector>

#include "Error.h"
#include "arfs/Entities.h"
#include "arfs/Revisions.h"
#include "arfs/Snapshot.h"
#include "crypto/hkdf.h"
#include "crypto/pem.h"
#include "types.h"

namespace artools {
namespace arfs {

/**
 * @brief The current state of a drive, reconstructed from its revisions.
 *
 * A drive's current state keeps the newest revision of each entity and follows
 * each Parent-Folder-Id to build the folder tree. This struct holds the
 * resolved entities.
 */
struct DriveState {
  // The drive entity (newest revision).
  DriveEntity drive;
  // All folders keyed by Folder-Id (newest revision each).
  std::map<std::string, FolderEntity> folders;
  // All files keyed by File-Id (newest revision each).
  std::map<std::string, FileEntity> files;
};

/**
 * @brief Reads and synchronises an ArFS drive from an Arweave gateway.
 *
 * Queries the gateway's GraphQL endpoint for all transactions tagged with a
 * given Drive-Id, groups them by entity UUID keeping only the newest revision
 * per entity, and reconstructs the drive's current state (Phase 3 of the ArFS
 * implementation plan).
 *
 * Private drives are decrypted with the owning wallet and the drive password,
 * using the ArFS drive-key derivation (wallet signature over the Drive-Id,
 * then HKDF-SHA256 with the password).
 *
 * See https://docs.ar.io/build/advanced/arfs/reading-data/
 */
class DriveReader {
public:
  using BinaryContainer_t = artools::types::BinaryContainer_t;

  static constexpr const char *kHost = "turbo-gateway.com";
  static constexpr const char *kPort = "443";
  // GraphQL pagination limit per request.
  static constexpr int kPageSize = 100;

  /**
   * @brief Constructs a reader against the default gateway.
   *
   * Without a wallet, private drives cannot be decrypted.
   */
  DriveReader();

  /**
   * @brief Constructs a reader against a custom gateway.
   *
   * @param host the gateway hostname
   * @param port the gateway port as a string
   */
  DriveReader(const types::Host &host, const types::Port &port);

  /**
   * @brief Constructs a reader with the owning wallet.
   *
   * The wallet's private key is used to derive drive keys for decrypting
   * private drive metadata.
   *
   * @param wallet the wallet that owns the drive
   */
  explicit DriveReader(const artools::crypto::PEM &wallet);

  /**
   * @brief Constructs a reader with the owning wallet against a custom
   *        gateway.
   *
   * @param wallet the wallet that owns the drive
   * @param host   the gateway hostname
   * @param port   the gateway port as a string
   */
  DriveReader(const artools::crypto::PEM &wallet, const types::Host &host,
              const types::Port &port);

  /**
   * @brief Reads the current state of a drive.
   *
   * Queries all transactions tagged with the given Drive-Id, keeps the newest
   * revision per entity, and reconstructs the folder tree. Private drives are
   * decrypted with the given password when a wallet was provided.
   *
   * When a snapshot is available (either cached or fetched from the gateway),
   * its entries are used to seed the state and only transactions after the
   * snapshot's Block-End are fetched, which avoids re-fetching the whole
   * drive history.
   *
   * @param driveId  the drive's UUID
   * @param password the password for private drives (optional)
   * @return         the reconstructed drive state
   * @throws std::runtime_error if the GraphQL request fails
   */
  DriveState readDrive(const std::string &driveId,
                       const std::string &password = "");

  /**
   * @brief Reads the current state of a drive, using the given snapshot cache.
   *
   * Like readDrive(), but consults the provided in-memory cache first. If a
   * snapshot for the drive is cached, its entries seed the state and only
   * transactions after the snapshot's Block-End are fetched. The cache is
   * updated with any snapshot found on the gateway.
   *
   * @param cache    the in-memory snapshot cache (may be null)
   * @param driveId  the drive's UUID
   * @param password the password for private drives (optional)
   * @return         the reconstructed drive state
   * @throws std::runtime_error if the GraphQL request fails
   */
  DriveState readDrive(SnapshotCache *cache, const std::string &driveId,
                       const std::string &password = "");

  /**
   * @brief Builds the GraphQL query body for the snapshot entities of a drive.
   *
   * Queries transactions tagged Entity-Type=snapshot for the given Drive-Id.
   * Extracted as a static helper so the query construction can be unit-tested
   * without a network connection.
   *
   * @param driveId the drive's UUID
   * @param cursor  pagination cursor, or empty for the first page
   * @return        the JSON query body
   */
  static std::string buildSnapshotQuery(const std::string &driveId,
                                        const std::string &cursor = "");

  /**
   * @brief Reads the newest Drive Signature entity of a drive.
   *
   * A Drive Signature (ArFS v0.15) stores a version 1 drive's wallet
   * signature, encrypted with the drive's version 2 key, so the drive key can
   * be made from a wallet that can only make version 2 signatures. This
   * fetches the newest drive-signature transaction and returns its encrypted
   * data.
   *
   * @param driveId the drive's UUID
   * @return        the parsed drive signature (data may be empty if none found)
   * @throws std::runtime_error if the GraphQL request fails
   */
  DriveSignatureEntity readDriveSignature(const std::string &driveId);

  /**
   * @brief Derives the original (version 1) drive key via a Drive Signature.
   *
   * ArFS v0.15 upgrade path: a wallet that can only make version 2 signatures
   * cannot derive the original drive key directly, because the drive was made
   * with a version 1 signature. A Drive Signature entity stores that version 1
   * signature, encrypted with the drive's version 2 key. This method:
   *
   *   1. Derives the version 2 drive key (with the wallet's version 2
   *      signature).
   *   2. Decrypts the Drive Signature entity with it to recover the version 1
   *      signature.
   *   3. Derives the original drive key from the version 1 signature and the
   *      password (HKDF-SHA256).
   *
   * @param driveId  the drive's UUID
   * @param password the drive password
   * @return         the original (version 1) drive key
   * @throws std::runtime_error if the signature cannot be decrypted or the key
   *         derivation fails
   */
  artools::crypto::HKDF::BinaryContainer_t deriveLegacyDriveKey(
      const types::DriveId &driveId, const types::Password &password);

  /**
   * @brief Loads the drive's key ring (ArFS v0.17).
   *
   * A private drive's password can be changed; each change writes a Drive Key
   * entity carrying the drive's earlier keys, encrypted under the new one.
   * This loads all of the drive's drive-key entities, tries the password on
   * each, and returns the ring of keys keyed by their id ("original" for the
   * first key, or a Drive-Key-Id UUID).
   *
   * @param driveId  the drive's UUID
   * @param password the drive password
   * @return         the key ring: id -> 32-byte key
   * @throws std::runtime_error if the GraphQL request fails
   */
  std::map<std::string, artools::crypto::HKDF::BinaryContainer_t>
  loadDriveKeyRing(const std::string &driveId, const std::string &password);

  /**
   * @brief Fetches and decrypts a file's data transaction.
   *
   * Downloads the data transaction referenced by a file's dataTxId and, for a
   * private file, decrypts it with the file key derived from the drive key and
   * the file's id.
   *
   * @param driveId             the drive's UUID
   * @param fileId              the file's UUID
   * @param dataTxId            the file's data transaction id
   * @param cipher              the file's Cipher tag (empty for public files)
   * @param cipherIv            the file's Cipher-IV tag (empty for public files)
   * @param signatureType       the drive's Signature-Type tag
   * @param driveKeyDerivation  the drive's Drive-Key-Derivation tag
   * @param password            the drive password (for private files)
   * @return                    the file's plaintext data
   * @throws std::runtime_error if the fetch or decryption fails
   */
  std::string fetchFileData(const types::DriveId &driveId,
                            const types::FileId &fileId,
                            const types::TxId &dataTxId,
                            const types::Cipher &cipher,
                            const types::CipherIv &cipherIv,
                            const types::SignatureType &signatureType,
                            const types::DriveKeyDerivation &driveKeyDerivation,
                            const types::Password &password);

  /**
   * @brief Fetches and decrypts a file's data transaction into a stream.
   *
   * Like fetchFileData(), but writes the plaintext to the given output stream
   * instead of returning it as a string. This lets a caller stream a large
   * file directly to disk (e.g. `download --out`) without holding the whole
   * file in memory. The decrypted data is written in one pass.
   *
   * @param out                 the output stream to write the plaintext to
   * @param driveId             the drive's UUID
   * @param fileId              the file's UUID
   * @param dataTxId            the file's data transaction id
   * @param cipher              the file's Cipher tag (empty for public files)
   * @param cipherIv            the file's Cipher-IV tag (empty for public files)
   * @param signatureType       the drive's Signature-Type tag
   * @param driveKeyDerivation  the drive's Drive-Key-Derivation tag
   * @param password            the drive password (for private files)
   * @throws std::runtime_error if the fetch or decryption fails
   */
  void fetchFileDataToStream(std::ostream &out,
                             const types::DriveId &driveId,
                             const types::FileId &fileId,
                             const types::TxId &dataTxId,
                             const types::Cipher &cipher,
                             const types::CipherIv &cipherIv,
                             const types::SignatureType &signatureType,
                             const types::DriveKeyDerivation &driveKeyDerivation,
                             const types::Password &password);

  /**
   * @brief Builds the GraphQL query body for all entities of a drive.
   *
   * Extracted as a static helper so the query construction can be unit-tested
   * without a network connection.
   *
   * @param driveId the drive's UUID
   * @param cursor  pagination cursor, or empty for the first page
   * @param minBlock optional minimum block height; when > 0, only
   *                 transactions at or above this height are requested
   * @return        the JSON query body
   */
  static std::string buildQuery(const std::string &driveId,
                                const std::string &cursor = "",
                                std::uint64_t minBlock = 0);

  /**
   * @brief Parses a GraphQL response into raw entity revisions.
   *
   * Extracted as a static helper so the parsing logic can be unit-tested
   * without a network connection.
   *
   * @param payload the GraphQL JSON response body
   * @return        the raw entity revisions or a Parse error if the payload is
   *                not valid GraphQL JSON
   */
  static Result<std::vector<EntityRevision>>
  parseRevisions(const std::string &payload);

  /**
   * @brief Reconstructs a drive's current state from its revisions.
   *
   * Keeps the newest revision per entity UUID (ordered by block height, then
   * Unix-Time) and resolves the metadata JSON into entity structs. Private
   * entities are decrypted with the given password when a wallet is present.
   *
   * @param revisions the raw entity revisions
   * @param driveId   the drive's UUID
   * @param password  the password for private drives (optional)
   * @return          the reconstructed drive state
   */
  DriveState buildState(const std::vector<EntityRevision> &revisions,
                        const std::string &driveId,
                        const std::string &password = "");

  /**
   * @brief Resolves the Cipher-IV to use for decrypting a file's data.
   *
   * The Cipher-IV of a file's data transaction is stored on the data
   * transaction's own tags, not on the file's metadata transaction. This
   * prefers the data transaction's Cipher-IV tag, falling back to the
   * metadata-derived value when the data transaction has no Cipher-IV tag
   * (e.g. some older uploads).
   *
   * Extracted as a static helper so the selection logic can be unit-tested
   * without a network connection.
   *
   * @param dataTags         the data transaction's tags (name -> value)
   * @param metadataCipherIv the Cipher-IV from the file's metadata
   * @return                 the Cipher-IV to use for decryption
   */
  static std::string resolveDataCipherIv(
      const std::map<std::string, std::string> &dataTags,
      const std::string &metadataCipherIv);

  /**
   * @brief Fetches all entity revisions of a drive from the gateway.
   *
   * Queries all transactions tagged with the given Drive-Id (paginated) and
   * returns them as raw entity revisions. Used by the write path to build a
   * snapshot.
   *
   * @param driveId the drive's UUID
   * @return        all entity revisions of the drive
   * @throws std::runtime_error if the GraphQL request fails
   */
  std::vector<EntityRevision> fetchAllRevisions(const std::string &driveId);

  /**
   * @brief Fetches a transaction's data body from the gateway.
   *
   * Follows redirects and, for private drives, base64url-decodes the JSON
   * "data" field so the returned bytes are the raw payload.
   *
   * @param txId     the transaction id
   * @param isPrivate whether the transaction is on a private drive
   * @return         the raw payload
   * @throws std::runtime_error if the fetch fails
   */
  std::string fetchTxData(const std::string &txId, bool isPrivate);

private:
  /**
   * @brief Fetches the newest snapshot of a drive from the gateway.
   *
   * Queries the gateway for the drive's snapshot entities, picks the newest
   * (highest Block-End), fetches its data body and parses it.
   *
   * @param driveId the drive's UUID
   * @return        the parsed snapshot (entries may be empty if none found)
   */
  Snapshot fetchSnapshot(const std::string &driveId);

  /**
   * @brief Fetches the tags of a single transaction from the gateway.
   *
   * Queries the gateway's GraphQL endpoint for the transaction with the given
   * id and returns its tags as a name/value map. Used to read the Cipher-IV
   * of a file's data transaction, which is stored on the data transaction
   * itself rather than on the file's metadata transaction.
   *
   * @param txId the transaction id
   * @return     the transaction's tags (name -> value)
   * @throws std::runtime_error if the GraphQL request fails
   */
  std::map<std::string, std::string> fetchTxTags(const std::string &txId);

  std::string _host;
  std::string _port;
  // Optional wallet for decrypting private drives.
  artools::crypto::PEM _wallet;
  bool _hasWallet = false;
};

} // namespace arfs
} // namespace artools
