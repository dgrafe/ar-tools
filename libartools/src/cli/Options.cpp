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

#include "cli/Options.h"

#include <stdexcept>

#include "cli/Secret.h"

namespace artools {
namespace cli {

Options &Options::add(const Spec &spec) {
  _specs[spec.name] = spec;
  return *this;
}

Options &Options::addFlag(const std::string &name) {
  return add(Spec{name, Value::None, ""});
}

Options &Options::addValue(const std::string &name,
                           const std::string &valueHint) {
  return add(Spec{name, Value::Required, valueHint});
}

Options &Options::addOptionalValue(const std::string &name,
                                   const std::string &valueHint) {
  return add(Spec{name, Value::Optional, valueHint});
}

Options &Options::allowPositionals(bool allow) {
  _allowPositionals = allow;
  return *this;
}

void Options::parse(char **argv, int argc, int start,
                    const std::string &unknownLabel) {
  for (int i = start; i < argc; ++i) {
    const std::string arg = argv[i];
    auto it = _specs.find(arg);
    if (it != _specs.end()) {
      const Spec &spec = it->second;
      _present.insert(spec.name);
      _order.push_back(spec.name);

      if (spec.value == Value::Required) {
        if (i + 1 >= argc)
          throw std::runtime_error(spec.name + " requires " + spec.valueHint);
        _values[spec.name] = argv[++i];
        _withValue.insert(spec.name);
      } else if (spec.value == Value::Optional) {
        if (i + 1 < argc && argv[i + 1][0] != '-') {
          _values[spec.name] = argv[++i];
          _withValue.insert(spec.name);
        }
      }
      continue;
    }

    if (!arg.empty() && arg[0] == '-') {
      throw std::runtime_error(unknownLabel + " '" + arg + "'");
    }
    if (!_allowPositionals) {
      throw std::runtime_error(unknownLabel + " '" + arg + "'");
    }
    _positionals.push_back(arg);
  }
}

bool Options::has(const std::string &name) const {
  return _present.find(name) != _present.end();
}

bool Options::hasValue(const std::string &name) const {
  return _withValue.find(name) != _withValue.end();
}

std::string Options::value(const std::string &name,
                           const std::string &fallback) const {
  auto it = _values.find(name);
  return it == _values.end() ? fallback : it->second;
}

std::string Options::valueOrPrompt(const std::string &name,
                                   const std::string &prompt) const {
  if (hasValue(name)) return value(name);
  if (has(name)) return promptSecret(prompt);
  return "";
}

} // namespace cli
} // namespace artools
