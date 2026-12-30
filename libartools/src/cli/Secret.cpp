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

#include "cli/Secret.h"

#include <cerrno>
#include <cstring>
#include <iostream>
#include <stdexcept>
#include <utility>

#include <fcntl.h>
#include <sys/stat.h>
#include <termios.h>
#include <unistd.h>

#include <openssl/crypto.h>

#include "cli/Options.h"

namespace artools {
namespace cli {

namespace {

constexpr std::size_t kMaxSecretFileSize = 4096;

// Restores the terminal attributes when it goes out of scope (RAII).
class TerminalEchoGuard {
public:
  TerminalEchoGuard() {
    if (isatty(STDIN_FILENO) != 1 || tcgetattr(STDIN_FILENO, &_saved) != 0)
      return;
    termios masked = _saved;
    masked.c_lflag &= ~static_cast<tcflag_t>(ECHO | ECHOCTL);
    if (tcsetattr(STDIN_FILENO, TCSAFLUSH, &masked) == 0) _active = true;
  }

  ~TerminalEchoGuard() {
    if (_active) tcsetattr(STDIN_FILENO, TCSAFLUSH, &_saved);
  }

  TerminalEchoGuard(const TerminalEchoGuard &) = delete;
  TerminalEchoGuard &operator=(const TerminalEchoGuard &) = delete;

  bool active() const { return _active; }

private:
  termios _saved{};
  bool _active = false;
};

class ScopedFd {
public:
  explicit ScopedFd(int fd) : _fd(fd) {}
  ~ScopedFd() {
    if (_fd >= 0) ::close(_fd);
  }
  ScopedFd(const ScopedFd &) = delete;
  ScopedFd &operator=(const ScopedFd &) = delete;
  int get() const { return _fd; }

private:
  int _fd;
};

std::string stripLineEnding(std::string line) {
  if (!line.empty() && line.back() == '\n') line.pop_back();
  if (!line.empty() && line.back() == '\r') line.pop_back();
  return line;
}

} // namespace

SecretString::SecretString(std::string value) : _value(std::move(value)) {}

SecretString::~SecretString() { clear(); }

SecretString::SecretString(SecretString &&other) noexcept
    : _value(std::move(other._value)) {
  // Wipe any residue left in the moved-from storage (e.g. SSO buffers).
  if (!other._value.empty()) wipeSecret(other._value);
}

SecretString &SecretString::operator=(SecretString &&other) noexcept {
  if (this == &other) return *this;
  clear();
  _value = std::move(other._value);
  if (!other._value.empty()) wipeSecret(other._value);
  return *this;
}

void SecretString::clear() { wipeSecret(_value); }

void wipeSecret(std::string &value) {
  if (!value.empty())
    OPENSSL_cleanse(value.data(), value.size());
  value.clear();
}

SecretString readSecretLine() {
  std::string line;
  {
    TerminalEchoGuard guard;
    std::getline(std::cin, line);
    if (guard.active())
      std::cout << std::endl; // terminate the masked line visually
  }
  return SecretString(stripLineEnding(std::move(line)));
}

SecretString promptSecret(const std::string &prompt) {
  std::cout << prompt << std::flush;
  return readSecretLine();
}

SecretString readSecretFile(const std::string &path) {
  if (path.empty()) throw std::runtime_error("secret file path is empty");

  ScopedFd fd(::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW));
  if (fd.get() < 0)
    throw std::runtime_error("cannot open secret file '" + path +
                             "': " + std::strerror(errno));

  struct stat st {};
  if (::fstat(fd.get(), &st) != 0)
    throw std::runtime_error("cannot stat secret file '" + path +
                             "': " + std::strerror(errno));
  if (!S_ISREG(st.st_mode))
    throw std::runtime_error("secret file is not a regular file: " + path);
  if (st.st_uid != ::geteuid())
    throw std::runtime_error(
        "secret file must be owned by the current user: " + path);
  if ((st.st_mode & (S_IRWXG | S_IRWXO)) != 0)
    throw std::runtime_error(
        "secret file must be owner-only (chmod 600): " + path);

  std::string data;
  char buffer[1024];
  while (true) {
    const ssize_t n = ::read(fd.get(), buffer, sizeof(buffer));
    if (n < 0) {
      if (errno == EINTR) continue;
      throw std::runtime_error("cannot read secret file '" + path +
                               "': " + std::strerror(errno));
    }
    if (n == 0) break;
    if (data.size() + static_cast<std::size_t>(n) > kMaxSecretFileSize) {
      OPENSSL_cleanse(buffer, sizeof(buffer));
      OPENSSL_cleanse(data.data(), data.size());
      throw std::runtime_error("secret file is too large: " + path);
    }
    data.append(buffer, static_cast<std::size_t>(n));
    // Stop after the first line; trailing lines are ignored.
    if (data.find('\n') != std::string::npos) break;
  }
  OPENSSL_cleanse(buffer, sizeof(buffer));

  const auto newline = data.find('\n');
  if (newline != std::string::npos) data.resize(newline);
  if (!data.empty() && data.back() == '\r') data.pop_back();
  if (data.empty()) {
    wipeSecret(data);
    throw std::runtime_error("secret file is empty: " + path);
  }
  return SecretString(std::move(data));
}

SecretString readSecretStdin() {
  SecretString secret = readSecretLine();
  if (secret.empty())
    throw std::runtime_error("no secret provided on stdin");
  return secret;
}

std::vector<Options::Spec> passwordOptionSpecs() {
  return {
      {"--password", Options::Value::None},
      {"--password-file", Options::Value::Required, "a file path"},
      {"--password-stdin", Options::Value::None},
  };
}

void addPasswordOptions(Options &options) {
  for (const auto &spec : passwordOptionSpecs()) options.add(spec);
}

SecretString readPasswordOption(Options &options, const std::string &prompt) {
  const bool hasPassword = options.has("--password");
  const bool hasFile = options.has("--password-file");
  const bool hasStdin = options.has("--password-stdin");
  const int sources = static_cast<int>(hasPassword) +
                      static_cast<int>(hasFile) +
                      static_cast<int>(hasStdin);
  if (sources > 1)
    throw std::runtime_error(
        "choose only one of --password, --password-file, --password-stdin");
  if (hasFile) return readSecretFile(options.value("--password-file"));
  if (hasStdin) return readSecretStdin();
  if (hasPassword) return promptSecret(prompt);
  return SecretString();
}

} // namespace cli
} // namespace artools
