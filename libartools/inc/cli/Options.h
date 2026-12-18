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

#include <map>
#include <set>
#include <string>
#include <vector>

namespace artools {
namespace cli {

/**
 * @brief A small, declarative command-line option parser.
 *
 * Options are registered with their value requirement and then parsed from an
 * argv range. Supported option forms:
 *   - flags:            --force
 *   - required values:  --out <path>
 *   - optional values:  --password [<pw>] (a value is consumed when the next
 *                       argument does not start with '-')
 *
 * Parsing errors are reported as std::runtime_error with the same wording the
 * CLI tools have always used ("--out requires a file path", "unknown option
 * '--foo'"), so the behaviour is consistent across ar-wallet, ar-drive and
 * ar-fuse.
 */
class Options {
public:
  enum class Value {
    None,     // flag without a value
    Required, // must be followed by a value
    Optional, // value is consumed if the next argument does not start with '-'
  };

  /**
   * @brief Describes one option (name + value requirement).
   *
   * Public so callers can pass extra command-specific options to the shared
   * wallet loader.
   */
  struct Spec {
    std::string name;
    Value value = Value::None;
    std::string valueHint = "a value";
  };

  /// Registers a pre-built Spec.
  Options &add(const Spec &spec);

  /// Registers a flag option (e.g. --force).
  Options &addFlag(const std::string &name);

  /// Registers an option that requires a value.
  Options &addValue(const std::string &name,
                    const std::string &valueHint = "a value");

  /// Registers an option whose value is optional.
  Options &addOptionalValue(const std::string &name,
                            const std::string &valueHint = "a value");

  /// Allows or rejects non-option arguments (default: reject).
  Options &allowPositionals(bool allow = true);

  /**
   * @brief Parses argv[start..argc).
   *
   * @param argv         the argument vector
   * @param argc         the number of arguments
   * @param start        index of the first option
   * @param unknownLabel prefix used in unknown-option errors (default
   *                     "unknown option"; the wallet loader uses
   *                     "unknown global option")
   * @throws std::runtime_error on unknown options or missing values
   */
  void parse(char **argv, int argc, int start,
             const std::string &unknownLabel = "unknown option");

  /// Returns true if the option was present (with or without a value).
  bool has(const std::string &name) const;

  /// Returns true if the option was present with a value.
  bool hasValue(const std::string &name) const;

  /// Returns the option's value, or @p fallback when absent/without value.
  std::string value(const std::string &name,
                    const std::string &fallback = "") const;

  /**
   * @brief Returns the option's value, prompting for a secret if needed.
   *
   * If the option is absent an empty string is returned. If the option was
   * given without a value, @p prompt is printed and a line is read from stdin
   * with terminal echo disabled. This is used for --password.
   */
  std::string valueOrPrompt(const std::string &name,
                            const std::string &prompt) const;

  /// Non-option arguments in order of appearance.
  const std::vector<std::string> &positionals() const { return _positionals; }

  /// Option names in order of appearance (used for last-one-wins semantics).
  const std::vector<std::string> &order() const { return _order; }

private:
  std::map<std::string, Spec> _specs;
  std::set<std::string> _present;
  std::set<std::string> _withValue;
  std::map<std::string, std::string> _values;
  std::vector<std::string> _positionals;
  std::vector<std::string> _order;
  bool _allowPositionals = false;
};

} // namespace cli
} // namespace artools
