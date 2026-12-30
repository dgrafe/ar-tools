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
#include <string_view>
#include <vector>

#include "cli/Options.h"

namespace artools {
namespace cli {

/**
 * @brief An owned secret string that is wiped on destruction.
 *
 * Wraps a std::string and calls OPENSSL_cleanse() in the destructor and on
 * move-assignment, so secrets (passwords, mnemonics) do not linger in heap
 * memory longer than necessary. Non-copyable; use str()/view() to pass the
 * secret to APIs that take a const string reference.
 */
class SecretString {
public:
  SecretString() = default;
  explicit SecretString(std::string value);
  ~SecretString();

  SecretString(const SecretString &) = delete;
  SecretString &operator=(const SecretString &) = delete;
  SecretString(SecretString &&other) noexcept;
  SecretString &operator=(SecretString &&other) noexcept;

  const std::string &str() const { return _value; }
  std::string_view view() const { return _value; }
  bool empty() const { return _value.empty(); }

  /// Explicit support for passing a secret to APIs taking const std::string&.
  operator const std::string &() const { return _value; }

  /// Wipes and clears the secret.
  void clear();

private:
  std::string _value;
};

/**
 * @brief Overwrites a string's contents with OPENSSL_cleanse() and clears it.
 */
void wipeSecret(std::string &value);

/**
 * @brief Reads a line from stdin with terminal echo disabled.
 *
 * Secrets (mnemonic phrases, drive passwords) would otherwise remain in the
 * terminal scrollback/screen capture. This turns off ECHO/ECHOCTL around the
 * read and restores the original terminal attributes via an RAII guard, even
 * on exceptions. The returned SecretString is wiped when destroyed.
 *
 * @return the line read from stdin
 */
SecretString readSecretLine();

/**
 * @brief Prints @p prompt and reads a secret line with echo disabled.
 *
 * @param prompt the prompt text (e.g. "Enter drive password: ")
 * @return       the secret read from stdin
 */
SecretString promptSecret(const std::string &prompt);

/**
 * @brief Reads a secret from a file (first line, CR/LF trimmed).
 *
 * The file must be a regular, non-symlink file owned by the current user with
 * owner-only permissions (no group/other access). A maximum of 4 KiB is read.
 *
 * @param path the file path
 * @return     the secret
 * @throws std::runtime_error if the file cannot be opened/read, is not
 *                            owner-only, or is empty
 */
SecretString readSecretFile(const std::string &path);

/**
 * @brief Reads a secret from stdin (for --*-stdin, e.g. a pipe or secret
 *        manager). Echo is disabled when stdin is a terminal.
 *
 * @return the secret
 * @throws std::runtime_error if no non-empty secret was provided
 */
SecretString readSecretStdin();

/**
 * @brief Returns the option specs for the shared password options.
 *
 * Used both to register the options on a command parser and to let the wallet
 * scan tolerate them in argv.
 */
std::vector<Options::Spec> passwordOptionSpecs();

/**
 * @brief Registers the shared password options on an Options parser.
 *
 * Adds --password (flag: prompts interactively with echo disabled),
 * --password-file <path> and --password-stdin.
 */
void addPasswordOptions(Options &options);

/**
 * @brief Resolves the drive password from --password/--password-file/
 *        --password-stdin.
 *
 * More than one source is rejected. --password prompts interactively with
 * terminal echo disabled. Passing a password as an option value is rejected by
 * the parser, because command-line arguments are visible in ps and shell
 * history.
 *
 * @param options the parsed options
 * @param prompt  prompt text for interactive input
 * @return        the password (empty if no password option was given)
 * @throws std::runtime_error on conflicting sources or unreadable files
 */
SecretString readPasswordOption(Options &options, const std::string &prompt);

} // namespace cli
} // namespace artools
