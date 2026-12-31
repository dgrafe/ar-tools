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

#include "CacheFile.h"

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <stdexcept>
#include <string>

#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

namespace artools {
namespace arfs {
namespace detail {

namespace {

// Closes a file descriptor on scope exit.
class ScopedFd {
public:
  explicit ScopedFd(int fd) : _fd(fd) {}
  ~ScopedFd() {
    if (_fd >= 0) ::close(_fd);
  }
  ScopedFd(const ScopedFd &) = delete;
  ScopedFd &operator=(const ScopedFd &) = delete;

  int get() const { return _fd; }

  void close() {
    if (_fd >= 0) {
      ::close(_fd);
      _fd = -1;
    }
  }

private:
  int _fd;
};

// Removes a temporary file on scope exit unless dismissed.
class TempFileGuard {
public:
  explicit TempFileGuard(std::string path) : _path(std::move(path)) {}
  ~TempFileGuard() {
    if (!_dismissed) ::unlink(_path.c_str());
  }
  TempFileGuard(const TempFileGuard &) = delete;
  TempFileGuard &operator=(const TempFileGuard &) = delete;

  void dismiss() { _dismissed = true; }

private:
  std::string _path;
  bool _dismissed = false;
};

std::string errorMessage(const std::string &context, const std::string &what,
                         const std::string &path) {
  return context + ": " + what + ": " + path + ": " + std::strerror(errno);
}

// Best-effort fsync of the parent directory so the rename is durable.
void syncParentDirectory(const std::filesystem::path &target) {
  std::filesystem::path dir = target.parent_path();
  if (dir.empty()) dir = ".";
  int fd = ::open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (fd < 0) return;
  ::fsync(fd);
  ::close(fd);
}

} // namespace

void writeFileAtomic(const types::FilePath &path,
                     const types::FileContent &data,
                     const types::ErrorContext &context) {
  const std::string &pathStr = path.str();
  const std::string &dataStr = data.str();
  const std::string &contextStr = context.str();
  // Serialize concurrent writers across processes with an exclusive flock on
  // a sidecar lock file. The lock is held until the rename has completed.
  const std::string lockPath = pathStr + ".lock";
  ScopedFd lockFd(::open(lockPath.c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0600));
  if (lockFd.get() < 0)
    throw std::runtime_error(errorMessage(contextStr, "cannot open lock file",
                                          lockPath));

  while (::flock(lockFd.get(), LOCK_EX) != 0) {
    if (errno == EINTR) continue;
    throw std::runtime_error(errorMessage(contextStr, "cannot lock file",
                                          lockPath));
  }

  // Write to a per-process temporary file in the same directory so the
  // rename is atomic. O_TRUNC reuses a stale temp file from a crashed process
  // with the same pid; the mode is applied at creation and re-asserted via
  // fchmod so the payload is never readable by group/others.
  const std::string tmpPath = pathStr + ".tmp." + std::to_string(::getpid());
  const int flags = O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC;
  ScopedFd tmpFd(::open(tmpPath.c_str(), flags, 0600));
  if (tmpFd.get() < 0)
    throw std::runtime_error(errorMessage(contextStr, "cannot open file",
                                          tmpPath));
  TempFileGuard cleanup(tmpPath);

  if (::fchmod(tmpFd.get(), 0600) != 0)
    throw std::runtime_error(errorMessage(contextStr, "cannot set permissions",
                                          tmpPath));

  std::size_t offset = 0;
  while (offset < dataStr.size()) {
    const ssize_t written =
        ::write(tmpFd.get(), dataStr.data() + offset, dataStr.size() - offset);
    if (written < 0) {
      if (errno == EINTR) continue;
      throw std::runtime_error(errorMessage(contextStr, "write failed", tmpPath));
    }
    offset += static_cast<std::size_t>(written);
  }

  if (::fsync(tmpFd.get()) != 0)
    throw std::runtime_error(errorMessage(contextStr, "fsync failed", tmpPath));
  tmpFd.close();

  if (::rename(tmpPath.c_str(), pathStr.c_str()) != 0)
    throw std::runtime_error(errorMessage(contextStr, "rename failed", pathStr));

  cleanup.dismiss();
  syncParentDirectory(std::filesystem::path(pathStr));
}

} // namespace detail
} // namespace arfs
} // namespace artools
