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
//
// Mounts a single ArDrive drive at a mountpoint. The drive's folder tree is
// built from its state (DriveReader::readDrive); file data is fetched lazily
// from the gateway on first access and cached in a local buffer directory, so
// subsequent reads are served from disk without network access.

#define FUSE_USE_VERSION 30
#include <fuse3/fuse.h>

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <vector>

#include <termios.h>
#include <unistd.h>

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
#include <arfs/Tags.h>
#include <arfs/UUID.h>
#include <crypto/bip39.h>
#include <crypto/jwk.h>
#include <crypto/pem.h>
#include <wallet.h>

namespace {

// ---------------------------------------------------------------------------
// FUSE filesystem state
// ---------------------------------------------------------------------------

// The filesystem context shared across FUSE callbacks.
struct FuseContext {
  // The drive's current state (folder tree + file metadata).
  artools::arfs::DriveState state;
  // The drive id (UUID).
  std::string driveId;
  // The drive password (for private drives); wiped on destruction.
  artools::cli::SecretString password;
  // The drive's signature type and key derivation (for fetchFileData).
  std::string signatureType;
  std::string driveKeyDerivation;
  // The owning wallet (for creating folders); null for public drives.
  std::unique_ptr<artools::crypto::PEM> wallet;
  // The reader used to fetch file data.
  std::unique_ptr<artools::arfs::DriveReader> reader;
  // Buffer directory for lazily-fetched file data.
  std::filesystem::path bufferDir;
  // Guards the buffer cache.
  std::mutex mutex;
  // Maps a file id to its cached buffer path (empty if not yet fetched).
  std::map<std::string, std::string> fileCache;
  // Pending upload data for files being copied in (path -> bytes).
  std::map<std::string, std::vector<char>> pendingUploads;
};

// Returns the FuseContext from the FUSE private data.
FuseContext *ctx() {
  return static_cast<FuseContext *>(fuse_get_context()->private_data);
}

// Builds the full path for a file's buffer entry.
std::filesystem::path bufferPath(FuseContext *c, const std::string &fileId) {
  return c->bufferDir / (fileId + ".bin");
}

// ---------------------------------------------------------------------------
// FUSE operations
// ---------------------------------------------------------------------------

// getattr: report metadata for a path.
int opGetattr(const char *path, struct stat *st, struct fuse_file_info *) {
  memset(st, 0, sizeof(*st));
  FuseContext *c = ctx();
  std::string p = path;

  if (p == "/") {
    // The mount root is the drive itself.
    st->st_mode = S_IFDIR | 0755;
    st->st_nlink = 2;
    return 0;
  }

  // Strip the leading slash and split into components.
  std::string rel = p.substr(1);
  if (rel.empty()) {
    st->st_mode = S_IFDIR | 0755;
    st->st_nlink = 2;
    return 0;
  }

  // Find the entity by path. The drive root folder is the first component.
  // We resolve the path by walking the folder tree.
  std::vector<std::string> parts;
  std::size_t pos = 0;
  while (pos < rel.size()) {
    auto slash = rel.find('/', pos);
    if (slash == std::string::npos) {
      parts.push_back(rel.substr(pos));
      break;
    }
    parts.push_back(rel.substr(pos, slash - pos));
    pos = slash + 1;
  }

  // The first component must be the drive's root folder name.
  const std::string &rootName = c->state.drive.name;
  if (parts.empty() || parts[0] != rootName) return -ENOENT;

  // Walk the folder tree from the root folder.
  std::string currentFolder = c->state.drive.rootFolderId;
  for (std::size_t i = 1; i < parts.size(); ++i) {
    const std::string &name = parts[i];
    bool found = false;
    // Look for a subfolder with this name.
    for (const auto &[id, f] : c->state.folders) {
      if (f.parentFolderId == currentFolder && f.name == name) {
        currentFolder = id;
        found = true;
        break;
      }
    }
    if (found) {
      // If this is the last component, it's a directory.
      if (i == parts.size() - 1) {
        st->st_mode = S_IFDIR | 0755;
        st->st_nlink = 2;
        return 0;
      }
      continue;
    }
    // Look for a file with this name in the current folder.
    for (const auto &[id, f] : c->state.files) {
      if (f.parentFolderId == currentFolder && f.name == name) {
        if (i != parts.size() - 1) return -ENOENT;
        st->st_mode = S_IFREG | 0444;
        st->st_nlink = 1;
        st->st_size = static_cast<off_t>(f.size);
        return 0;
      }
    }
    // A file being copied in (pending upload) is visible as an empty file so
    // the copy can proceed; it is uploaded on release.
    {
      std::lock_guard<std::mutex> lock(c->mutex);
      if (c->pendingUploads.count(p) > 0) {
        if (i != parts.size() - 1) return -ENOENT;
        st->st_mode = S_IFREG | 0644;
        st->st_nlink = 1;
        st->st_size = static_cast<off_t>(c->pendingUploads[p].size());
        return 0;
      }
    }
    return -ENOENT;
  }

  // Reached the end: it's a directory.
  st->st_mode = S_IFDIR | 0755;
  st->st_nlink = 2;
  return 0;
}

// readdir: list the contents of a directory.
int opReaddir(const char *path, void *buf, fuse_fill_dir_t filler,
              off_t, struct fuse_file_info *, enum fuse_readdir_flags) {
  FuseContext *c = ctx();
  std::string p = path;

  filler(buf, ".", nullptr, 0, FUSE_FILL_DIR_PLUS);
  filler(buf, "..", nullptr, 0, FUSE_FILL_DIR_PLUS);

  // The root lists the drive name (a single directory).
  if (p == "/") {
    filler(buf, c->state.drive.name.c_str(), nullptr, 0, FUSE_FILL_DIR_PLUS);
    return 0;
  }

  // Resolve the path to a folder id.
  std::string rel = p.substr(1);
  std::vector<std::string> parts;
  std::size_t pos = 0;
  while (pos < rel.size()) {
    auto slash = rel.find('/', pos);
    if (slash == std::string::npos) {
      parts.push_back(rel.substr(pos));
      break;
    }
    parts.push_back(rel.substr(pos, slash - pos));
    pos = slash + 1;
  }

  const std::string &rootName = c->state.drive.name;
  if (parts.empty() || parts[0] != rootName) return -ENOENT;

  std::string currentFolder = c->state.drive.rootFolderId;
  for (std::size_t i = 1; i < parts.size(); ++i) {
    const std::string &name = parts[i];
    bool found = false;
    for (const auto &[id, f] : c->state.folders) {
      if (f.parentFolderId == currentFolder && f.name == name) {
        currentFolder = id;
        found = true;
        break;
      }
    }
    if (!found) return -ENOENT;
  }

  // List subfolders.
  for (const auto &[id, f] : c->state.folders) {
    if (f.parentFolderId == currentFolder)
      filler(buf, f.name.c_str(), nullptr, 0, FUSE_FILL_DIR_PLUS);
  }
  // List files.
  for (const auto &[id, f] : c->state.files) {
    if (f.parentFolderId == currentFolder)
      filler(buf, f.name.c_str(), nullptr, 0, FUSE_FILL_DIR_PLUS);
  }
  return 0;
}

// open: prepare a file for reading. We don't need to do anything here; the
// data is fetched lazily in read().
int opOpen(const char *, struct fuse_file_info *) { return 0; }

// read: return file data, fetching it lazily from the gateway on first access.
int opRead(const char *path, char *buf, std::size_t size, off_t offset,
           struct fuse_file_info *) {
  FuseContext *c = ctx();
  std::string p = path;

  // Resolve the path to a file id.
  std::string rel = p.substr(1);
  std::vector<std::string> parts;
  std::size_t pos = 0;
  while (pos < rel.size()) {
    auto slash = rel.find('/', pos);
    if (slash == std::string::npos) {
      parts.push_back(rel.substr(pos));
      break;
    }
    parts.push_back(rel.substr(pos, slash - pos));
    pos = slash + 1;
  }

  const std::string &rootName = c->state.drive.name;
  if (parts.empty() || parts[0] != rootName) return -ENOENT;

  std::string currentFolder = c->state.drive.rootFolderId;
  std::string fileId;
  for (std::size_t i = 1; i < parts.size(); ++i) {
    const std::string &name = parts[i];
    bool found = false;
    for (const auto &[id, f] : c->state.folders) {
      if (f.parentFolderId == currentFolder && f.name == name) {
        currentFolder = id;
        found = true;
        break;
      }
    }
    if (found) continue;
    // Look for a file.
    for (const auto &[id, f] : c->state.files) {
      if (f.parentFolderId == currentFolder && f.name == name) {
        if (i != parts.size() - 1) return -ENOENT;
        fileId = id;
        found = true;
        break;
      }
    }
    if (!found) return -ENOENT;
  }
  if (fileId.empty()) return -EISDIR;

  // Fetch the file data lazily (once) and cache it in the buffer directory.
  // The mutex is held across the whole fetch so concurrent reads of the same
  // file do not fetch it multiple times. A file is considered cached once its
  // fileCache entry exists, even if the file is empty (0 bytes).
  std::string data;
  {
    std::lock_guard<std::mutex> lock(c->mutex);
    auto it = c->fileCache.find(fileId);
    if (it != c->fileCache.end()) {
      // Already cached: read from the buffer file.
      std::ifstream in(bufferPath(c, fileId), std::ios::binary);
      if (in) {
        std::string cached((std::istreambuf_iterator<char>(in)),
                           std::istreambuf_iterator<char>());
        data = std::move(cached);
      } else {
        // The cache entry exists but the buffer file is missing (e.g. deleted
        // externally). Treat it as an I/O error rather than silently refetching.
        return -EIO;
      }
    } else {
      // Not cached yet: fetch from the gateway. Look up the file by id with
      // find() so a missing id returns -EIO instead of throwing.
      auto fit = c->state.files.find(fileId);
      if (fit == c->state.files.end()) return -EIO;
      const auto &file = fit->second;

      // Write to the buffer directory with owner-only permissions (0600):
      // private file data is plaintext on disk. Stream the decrypted data
      // directly to the buffer file so a large file is not held in memory
      // twice.
      std::filesystem::create_directories(c->bufferDir);
      std::ofstream out(bufferPath(c, fileId),
                        std::ios::binary | std::ios::trunc);
      if (!out) return -EIO;
      try {
        c->reader->fetchFileDataToStream(
            out, c->driveId, fileId, file.dataTxId, file.cipher, file.cipherIv,
            c->signatureType, c->driveKeyDerivation, c->password);
      } catch (const std::exception &) {
        return -EIO;
      }
      out.close();
      std::filesystem::permissions(
          bufferPath(c, fileId),
          std::filesystem::perms::owner_read |
              std::filesystem::perms::owner_write,
          std::filesystem::perm_options::replace);
      c->fileCache[fileId] = bufferPath(c, fileId).string();

      // Read the freshly-written buffer file into memory to serve the range.
      std::ifstream in(bufferPath(c, fileId), std::ios::binary);
      if (!in) return -EIO;
      data.assign((std::istreambuf_iterator<char>(in)),
                  std::istreambuf_iterator<char>());
    }
  }

  // Serve the requested range.
  if (offset >= static_cast<off_t>(data.size())) return 0;
  std::size_t available = data.size() - static_cast<std::size_t>(offset);
  std::size_t toCopy = std::min(size, available);
  memcpy(buf, data.data() + offset, toCopy);
  return static_cast<int>(toCopy);
}

// ---------------------------------------------------------------------------
// Rename / move helpers
// ---------------------------------------------------------------------------

enum class FuseEntityKind { Folder, File };

// Splits an absolute FUSE path into components and checks that the first
// component is the drive's root folder name.
bool splitFusePath(const std::string &path, const std::string &rootName,
                   std::vector<std::string> &parts) {
  parts.clear();
  if (path.empty() || path[0] != '/') return false;
  std::string rel = path.substr(1);
  if (rel.empty()) return false;
  std::size_t pos = 0;
  while (pos < rel.size()) {
    auto slash = rel.find('/', pos);
    if (slash == std::string::npos) {
      parts.push_back(rel.substr(pos));
      break;
    }
    if (slash > pos) parts.push_back(rel.substr(pos, slash - pos));
    pos = slash + 1;
  }
  return !parts.empty() && parts[0] == rootName;
}

// Resolves the first componentCount components after the drive root to a
// folder id. Returns an empty string if a component is not found.
std::string resolveFolderPath(const FuseContext *c,
                              const std::vector<std::string> &parts,
                              std::size_t componentCount) {
  std::string cur = c->state.drive.rootFolderId;
  for (std::size_t i = 1; i < componentCount; ++i) {
    bool found = false;
    for (const auto &[id, f] : c->state.folders) {
      if (f.parentFolderId == cur && f.name == parts[i]) {
        cur = id;
        found = true;
        break;
      }
    }
    if (!found) return "";
  }
  return cur;
}

// Looks up a child folder or file by name in a parent folder.
bool findChildEntity(const FuseContext *c, const std::string &parentFolderId,
                     const std::string &name, FuseEntityKind &kind,
                     std::string &id) {
  for (const auto &[fid, f] : c->state.folders) {
    if (f.parentFolderId == parentFolderId && f.name == name) {
      kind = FuseEntityKind::Folder;
      id = fid;
      return true;
    }
  }
  for (const auto &[fid, f] : c->state.files) {
    if (f.parentFolderId == parentFolderId && f.name == name) {
      kind = FuseEntityKind::File;
      id = fid;
      return true;
    }
  }
  return false;
}

// rename: rename or move a file or folder by uploading a new ArFS revision
// with the same entity id and the updated name / Parent-Folder-Id. Earlier
// revisions remain on Arweave permanently (Arweave is append-only storage).
int opRename(const char *fromPath, const char *toPath, unsigned int flags) {
  FuseContext *c = ctx();

  // A wallet is required to sign the new metadata revision.
  if (!c->wallet) return -EPERM;

  // Only plain rename and RENAME_NOREPLACE are supported. RENAME_EXCHANGE and
  // RENAME_WHITEOUT would require deleting/mutating entities, which ArFS and
  // Arweave do not allow.
  if ((flags & ~static_cast<unsigned int>(RENAME_NOREPLACE)) != 0)
    return -EINVAL;

  const std::string rootName = c->state.drive.name;
  std::vector<std::string> fromParts, toParts;
  if (!splitFusePath(fromPath, rootName, fromParts) ||
      !splitFusePath(toPath, rootName, toParts))
    return -ENOENT;

  // The drive root folder itself cannot be renamed or moved via FUSE.
  if (fromParts.size() < 2 || toParts.size() < 2) return -EINVAL;

  const std::string oldName = fromParts.back();
  const std::string newName = toParts.back();
  if (newName.empty() || newName == "." || newName == "..") return -EINVAL;

  const std::string fromParent =
      resolveFolderPath(c, fromParts, fromParts.size() - 1);
  if (fromParent.empty()) return -ENOENT;

  FuseEntityKind fromKind;
  std::string fromId;
  if (!findChildEntity(c, fromParent, oldName, fromKind, fromId))
    return -ENOENT;

  const std::string toParent =
      resolveFolderPath(c, toParts, toParts.size() - 1);
  if (toParent.empty()) return -ENOENT;

  // Renaming/moving onto an existing entity is rejected: replacing would mean
  // hiding/removing the existing entity, and uploaded Arweave data can never
  // be deleted anyway.
  FuseEntityKind dstKind;
  std::string dstId;
  if (findChildEntity(c, toParent, newName, dstKind, dstId)) {
    if (dstId == fromId) return 0;  // same path/entity: no-op
    return -EEXIST;
  }

  // A folder cannot be moved into itself or one of its descendants.
  if (fromKind == FuseEntityKind::Folder) {
    std::string cur = toParent;
    while (!cur.empty()) {
      if (cur == fromId) return -EINVAL;
      auto it = c->state.folders.find(cur);
      if (it == c->state.folders.end()) break;
      cur = it->second.parentFolderId;
    }
  }

  if (fromParent == toParent && oldName == newName) return 0;

  try {
    bool isPrivate =
        (c->state.drive.privacy == artools::arfs::tags::kPrivacyPrivate);
    artools::arfs::ArfsWriter writer;
    if (fromKind == FuseEntityKind::Folder) {
      auto folder = c->state.folders.at(fromId);
      folder.parentFolderId = toParent;
      folder.name = newName;
      writer.updateFolder(*c->wallet, c->driveId, folder, isPrivate,
                          c->password);
      c->state.folders[fromId] = std::move(folder);
    } else {
      auto file = c->state.files.at(fromId);
      file.parentFolderId = toParent;
      file.name = newName;
      writer.updateFile(*c->wallet, c->driveId, file, isPrivate, c->password);
      c->state.files[fromId] = std::move(file);
    }
  } catch (const std::exception &e) {
    std::cerr << "ar-fuse: rename '" << oldName << "' -> '" << newName
              << "' failed: " << e.what() << std::endl;
    return -EIO;
  }

  return 0;
}

// mkdir: create a folder inside the drive.// mkdir: create a folder inside the drive.
int opMkdir(const char *path, mode_t) {
  FuseContext *c = ctx();
  std::string p = path;

  // A wallet is required to sign the folder's DataItem.
  if (!c->wallet)
    return -EPERM;  // public drive: no wallet to sign with

  // Strip the leading slash and split into components.
  std::string rel = p.substr(1);
  if (rel.empty()) return -EINVAL;
  std::vector<std::string> parts;
  std::size_t pos = 0;
  while (pos < rel.size()) {
    auto slash = rel.find('/', pos);
    if (slash == std::string::npos) {
      parts.push_back(rel.substr(pos));
      break;
    }
    parts.push_back(rel.substr(pos, slash - pos));
    pos = slash + 1;
  }

  // The first component must be the drive's root folder name.
  const std::string &rootName = c->state.drive.name;
  if (parts.empty() || parts[0] != rootName) return -ENOENT;

  // The new folder name is the last component.
  const std::string &newName = parts.back();
  if (newName.empty()) return -EINVAL;

  // Resolve the parent folder id by walking the path up to the second-to-last
  // component. The parent of a top-level folder is the drive root.
  std::string parentFolderId = c->state.drive.rootFolderId;
  for (std::size_t i = 1; i + 1 < parts.size(); ++i) {
    const std::string &name = parts[i];
    bool found = false;
    for (const auto &[id, f] : c->state.folders) {
      if (f.parentFolderId == parentFolderId && f.name == name) {
        parentFolderId = id;
        found = true;
        break;
      }
    }
    if (!found) return -ENOENT;
  }

  // Check the folder does not already exist in the parent.
  for (const auto &[id, f] : c->state.folders) {
    if (f.parentFolderId == parentFolderId && f.name == newName)
      return -EEXIST;
  }

  // Create the folder via the ArFS writer.
  try {
    bool isPrivate =
        (c->state.drive.privacy == artools::arfs::tags::kPrivacyPrivate);
    artools::arfs::ArfsWriter writer;
    std::string folderId = writer.createFolder(
        *c->wallet, c->driveId, newName, parentFolderId,
        c->state.drive.rootFolderId, isPrivate, c->password);

    // Update the in-memory state so the new folder is visible immediately.
    artools::arfs::FolderEntity folder;
    folder.folderId = folderId;
    folder.driveId = c->driveId;
    folder.parentFolderId = parentFolderId;
    folder.name = newName;
    folder.isHidden = false;
    folder.cipher = isPrivate ? artools::arfs::tags::kCipherAes256Gcm : "";
    folder.unixTime = static_cast<std::uint64_t>(std::time(nullptr));
    c->state.folders[folderId] = std::move(folder);
  } catch (const std::exception &) {
    return -EIO;
  }

  return 0;
}

// create: called when a file is created (e.g. copied into the mount). We
// buffer the data and upload it on release. Dynamic extension is not
// supported: writes must be sequential from offset 0.
int opCreate(const char *path, mode_t, struct fuse_file_info *) {
  FuseContext *c = ctx();
  std::string p = path;

  // A wallet is required to sign the file's DataItems.
  if (!c->wallet) return -EPERM;

  std::lock_guard<std::mutex> lock(c->mutex);
  c->pendingUploads[p] = {};
  return 0;
}

// write: buffer the data for a file being copied in. Only sequential writes
// from the current end are supported (no random access / extension).
int opWrite(const char *path, const char *buf, size_t size, off_t offset,
            struct fuse_file_info *) {
  FuseContext *c = ctx();
  std::string p = path;

  std::lock_guard<std::mutex> lock(c->mutex);
  auto it = c->pendingUploads.find(p);
  if (it == c->pendingUploads.end()) return -ENOENT;

  // Reject non-sequential writes (dynamic extension is not supported).
  if (offset != static_cast<off_t>(it->second.size())) return -EINVAL;

  it->second.insert(it->second.end(), buf, buf + size);
  return static_cast<int>(size);
}

// release: called when a file is closed. If data was buffered (a file was
// copied in), upload it to the drive.
int opRelease(const char *path, struct fuse_file_info *) {
  FuseContext *c = ctx();
  std::string p = path;

  std::vector<char> data;
  {
    std::lock_guard<std::mutex> lock(c->mutex);
    auto it = c->pendingUploads.find(p);
    if (it == c->pendingUploads.end()) return 0;  // not a copy-in
    data = std::move(it->second);
    c->pendingUploads.erase(it);
  }

  // Nothing was written (e.g. an empty file or a failed copy).
  if (data.empty()) return 0;

  // Resolve the parent folder id and the file name from the path.
  std::string rel = p.substr(1);
  if (rel.empty()) return -EINVAL;
  std::vector<std::string> parts;
  std::size_t pos = 0;
  while (pos < rel.size()) {
    auto slash = rel.find('/', pos);
    if (slash == std::string::npos) {
      parts.push_back(rel.substr(pos));
      break;
    }
    parts.push_back(rel.substr(pos, slash - pos));
    pos = slash + 1;
  }

  const std::string &rootName = c->state.drive.name;
  if (parts.empty() || parts[0] != rootName) return -ENOENT;
  const std::string &name = parts.back();
  if (name.empty()) return -EINVAL;

  // Resolve the parent folder id by walking the path up to the second-to-last
  // component. The parent of a top-level file is the drive root.
  std::string parentFolderId = c->state.drive.rootFolderId;
  for (std::size_t i = 1; i + 1 < parts.size(); ++i) {
    const std::string &folderName = parts[i];
    bool found = false;
    for (const auto &[id, f] : c->state.folders) {
      if (f.parentFolderId == parentFolderId && f.name == folderName) {
        parentFolderId = id;
        found = true;
        break;
      }
    }
    if (!found) return -ENOENT;
  }

  // Upload the file via the ArFS writer. If a file with the same name already
  // exists in the parent folder, update it in place (same File-Id, new
  // revision); otherwise create a new file.
  try {
    bool isPrivate =
        (c->state.drive.privacy == artools::arfs::tags::kPrivacyPrivate);
    artools::arfs::ArfsWriter writer;
    artools::arfs::ArfsWriter::BinaryContainer_t bytes(data.begin(),
                                                       data.end());
    std::string existingFileId;
    for (const auto &[id, f] : c->state.files) {
      if (f.parentFolderId == parentFolderId && f.name == name) {
        existingFileId = id;
        break;
      }
    }
    std::string fileId = writer.createFile(
        *c->wallet, c->driveId, parentFolderId, name, bytes,
        artools::arfs::ArfsWriter::contentTypeForName(name), isPrivate,
        c->password, existingFileId);

    // Update the in-memory state so the new file is visible immediately.
    artools::arfs::FileEntity file;
    file.fileId = fileId;
    file.driveId = c->driveId;
    file.parentFolderId = parentFolderId;
    file.name = name;
    file.size = data.size();
    file.lastModifiedDate =
        static_cast<std::uint64_t>(std::time(nullptr)) * 1000;
    file.dataTxId = "";
    file.dataContentType = "application/octet-stream";
    file.cipher = isPrivate ? artools::arfs::tags::kCipherAes256Gcm : "";
    file.unixTime = static_cast<std::uint64_t>(std::time(nullptr));
    c->state.files[fileId] = std::move(file);
  } catch (const std::exception &e) {
    // Report the underlying cause (e.g. insufficient Turbo credits) so the
    // user knows why the copy failed, and return ENOSPC ("no space left") to
    // signal that the upload could not be completed.
    std::cerr << "ar-fuse: upload of '" << name << "' failed: " << e.what()
              << std::endl;
    return -ENOSPC;
  }

  return 0;
}

// ---------------------------------------------------------------------------
// FUSE operations table
// ---------------------------------------------------------------------------

fuse_operations makeOperations() {
  fuse_operations ops{};
  ops.getattr = opGetattr;
  ops.readdir = opReaddir;
  ops.open = opOpen;
  ops.read = opRead;
  ops.mkdir = opMkdir;
  ops.rename = opRename;
  ops.create = opCreate;
  ops.write = opWrite;
  ops.release = opRelease;
  return ops;
}

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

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
  opts.parse(argv, argc, start);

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
  auto c = std::make_unique<FuseContext>();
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
            << ") at " << mountpoint << std::endl;
  std::cout << "Buffer: " << bufferDir << std::endl;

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
  fuse_operations ops = makeOperations();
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
  ret = fuse_loop(fuse);
  fuse_unmount(fuse);
  fuse_destroy(fuse);
  fuse_opt_free_args(&args);
  return ret;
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

    // ar-fuse does NOT fall back to the default PEM file: a public drive
    // needs no wallet at all. If no wallet source option is given, a null
    // wallet is returned so the caller can decide.
    artools::cli::WalletLoadOptions loadOpts;
    loadOpts.fallbackToDefaultPem = false;
    loadOpts.allowPositionals = true;
    loadOpts.extraOptions = {
        {"--password", artools::cli::Options::Value::None},
        {"--password-file", artools::cli::Options::Value::Required,
         "a file path"},
        {"--password-stdin", artools::cli::Options::Value::None},
        {"--gateway", artools::cli::Options::Value::Required, "a value"},
        {"--buffer", artools::cli::Options::Value::Required, "a path"},
    };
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
