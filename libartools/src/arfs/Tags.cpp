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

#include "arfs/Tags.h"

#include <algorithm>

namespace artools {
namespace arfs {

void Tags::set(TagList &tags, const std::string &name,
               const std::string &value) {
  auto it = std::find_if(tags.begin(), tags.end(),
                         [&](const Tag &t) { return t.first == name; });
  if (it != tags.end()) {
    it->second = value;
  } else {
    tags.emplace_back(name, value);
  }
}

std::string Tags::get(const TagList &tags, const std::string &name) {
  auto it = std::find_if(tags.begin(), tags.end(),
                         [&](const Tag &t) { return t.first == name; });
  return it != tags.end() ? it->second : std::string();
}

bool Tags::has(const TagList &tags, const std::string &name) {
  return std::any_of(tags.begin(), tags.end(),
                     [&](const Tag &t) { return t.first == name; });
}

void Tags::remove(TagList &tags, const std::string &name) {
  tags.erase(std::remove_if(tags.begin(), tags.end(),
                            [&](const Tag &t) { return t.first == name; }),
             tags.end());
}

} // namespace arfs
} // namespace artools
