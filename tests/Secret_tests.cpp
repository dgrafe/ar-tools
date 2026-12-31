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

#include <gtest/gtest.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <sstream>
#include <stdexcept>
#include <string>

#include <sys/stat.h>
#include <unistd.h>

#include "cli/Options.h"
#include "cli/Secret.h"

using namespace artools::cli;

namespace {

class TempFile {
public:
  TempFile() {
    char tmpl[] = "/tmp/artools-secret-XXXXXX";
    _fd = ::mkstemp(tmpl);
    if (_fd < 0) throw std::runtime_error("mkstemp failed");
    _path = tmpl;
    ::close(_fd);
    _fd = -1;
  }

  ~TempFile() {
    if (_fd >= 0) ::close(_fd);
    if (!_path.empty()) ::unlink(_path.c_str());
  }

  const std::string &path() const { return _path; }

  void write(const std::string &content) {
    std::ofstream out(_path, std::ios::binary | std::ios::trunc);
    out.write(content.data(), static_cast<std::streamsize>(content.size()));
  }

  void chmod(mode_t mode) { ASSERT_EQ(::chmod(_path.c_str(), mode), 0); }

private:
  std::string _path;
  int _fd = -1;
};

} // namespace

TEST(SecretString, WipesAndClears) {
  SecretString secret(std::string("hunter2"));
  EXPECT_EQ(secret.str(), "hunter2");
  EXPECT_FALSE(secret.empty());
  secret.clear();
  EXPECT_TRUE(secret.empty());
  EXPECT_EQ(secret.str(), "");
}

TEST(SecretString, MoveTransfersValue) {
  SecretString source(std::string("s3cr3t"));
  SecretString target(std::move(source));
  EXPECT_EQ(target.str(), "s3cr3t");
  // SecretString's move constructor wipes and clears the moved-from value.
  EXPECT_TRUE(source.empty()); // NOLINT(bugprone-use-after-move)
}

TEST(SecretString, WipeSecretClearsString) {
  std::string value = "top-secret";
  wipeSecret(value);
  EXPECT_TRUE(value.empty());
}

TEST(SecretFile, ReadsFirstLineAndTrimsCrLf) {
  TempFile file;
  file.write("correct horse\r\nsecond-line\n");
  file.chmod(0600);
  EXPECT_EQ(readSecretFile(file.path()).str(), "correct horse");
}

TEST(SecretFile, ReadsFileWithoutTrailingNewline) {
  TempFile file;
  file.write("no-newline");
  file.chmod(0600);
  EXPECT_EQ(readSecretFile(file.path()).str(), "no-newline");
}

TEST(SecretFile, RejectsGroupOrOtherReadableFile) {
  TempFile file;
  file.write("secret\n");
  file.chmod(0644);
  EXPECT_THROW(readSecretFile(file.path()), std::runtime_error);
}

TEST(SecretFile, RejectsEmptyFile) {
  TempFile file;
  file.write("\n");
  file.chmod(0600);
  EXPECT_THROW(readSecretFile(file.path()), std::runtime_error);
}

TEST(SecretFile, RejectsSymlink) {
  TempFile file;
  file.write("secret\n");
  file.chmod(0600);
  const std::string link = file.path() + ".link";
  ASSERT_EQ(::symlink(file.path().c_str(), link.c_str()), 0);
  EXPECT_THROW(readSecretFile(link), std::runtime_error);
  ::unlink(link.c_str());
}

TEST(SecretFile, RejectsMissingFile) {
  EXPECT_THROW(readSecretFile("/nonexistent/artools-secret"), std::runtime_error);
}

TEST(SecretStdin, ReadsLineAndTrimsLineEnding) {
  std::istringstream input("stdin-secret\r\n");
  auto *old = std::cin.rdbuf(input.rdbuf());
  SecretString secret = readSecretStdin();
  std::cin.rdbuf(old);
  EXPECT_EQ(secret.str(), "stdin-secret");
}

TEST(SecretStdin, RejectsEmptyInput) {
  std::istringstream input("\n");
  auto *old = std::cin.rdbuf(input.rdbuf());
  EXPECT_THROW(readSecretStdin(), std::runtime_error);
  std::cin.rdbuf(old);
}

TEST(PasswordOption, ReadsFromFile) {
  TempFile file;
  file.write("file-password\n");
  file.chmod(0600);
  char arg0[] = "ar-drive";
  char arg1[] = "--password-file";
  char *argv[] = {arg0, arg1, const_cast<char *>(file.path().c_str())};
  Options opts;
  addPasswordOptions(opts);
  opts.parse(argv, 3, artools::types::ArgumentStart(1));
  EXPECT_EQ(readPasswordOption(opts, "prompt: ").str(), "file-password");
}

TEST(PasswordOption, ReadsFromStdin) {
  std::istringstream input("stdin-password\n");
  auto *old = std::cin.rdbuf(input.rdbuf());
  char arg0[] = "ar-drive";
  char arg1[] = "--password-stdin";
  char *argv[] = {arg0, arg1};
  Options opts;
  addPasswordOptions(opts);
  opts.parse(argv, 2, artools::types::ArgumentStart(1));
  SecretString password = readPasswordOption(opts, "prompt: ");
  std::cin.rdbuf(old);
  EXPECT_EQ(password.str(), "stdin-password");
}

TEST(PasswordOption, RejectsConflictingSources) {
  TempFile file;
  file.write("pw\n");
  file.chmod(0600);
  char arg0[] = "ar-drive";
  char arg1[] = "--password-file";
  char *argv[] = {arg0, arg1, const_cast<char *>(file.path().c_str()),
                  const_cast<char *>("--password-stdin")};
  Options opts;
  addPasswordOptions(opts);
  opts.parse(argv, 4, artools::types::ArgumentStart(1));
  EXPECT_THROW(readPasswordOption(opts, "prompt: "), std::runtime_error);
}

TEST(PasswordOption, AbsentReturnsEmpty) {
  char arg0[] = "ar-drive";
  char *argv[] = {arg0};
  Options opts;
  addPasswordOptions(opts);
  opts.parse(argv, 1, artools::types::ArgumentStart(1));
  EXPECT_TRUE(readPasswordOption(opts, "prompt: ").empty());
}

TEST(PasswordOption, PromptsWhenFlagGiven) {
  std::istringstream input("prompted-password\n");
  auto *old = std::cin.rdbuf(input.rdbuf());
  char arg0[] = "ar-drive";
  char arg1[] = "--password";
  char *argv[] = {arg0, arg1};
  Options opts;
  addPasswordOptions(opts);
  opts.parse(argv, 2, artools::types::ArgumentStart(1));
  SecretString password = readPasswordOption(opts, "prompt: ");
  std::cin.rdbuf(old);
  EXPECT_EQ(password.str(), "prompted-password");
}

TEST(PasswordOption, RejectsInlinePasswordValue) {
  char arg0[] = "ar-drive";
  char arg1[] = "--password";
  char arg2[] = "inline-secret";
  char *argv[] = {arg0, arg1, arg2};
  Options opts;
  addPasswordOptions(opts);
  EXPECT_THROW(opts.parse(argv, 3, artools::types::ArgumentStart(1)), std::runtime_error);
}
