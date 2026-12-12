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

#include "arfs/UUID.h"

#include <cctype>
#include <cstdio>
#include <stdexcept>

#include <openssl/rand.h>

namespace artools {
namespace arfs {

namespace {

// Maps a nibble (0-15) to its lowercase hex character.
char hexChar(unsigned int nibble) {
  static const char *kHex = "0123456789abcdef";
  return kHex[nibble & 0x0f];
}

// Maps a hex character to its nibble value, or -1 if not a hex digit.
int hexValue(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

} // namespace

std::string UUID::v4() {
  std::vector<std::uint8_t> bytes(kByteLength);
  if (RAND_bytes(bytes.data(), static_cast<int>(bytes.size())) != 1)
    throw std::runtime_error("UUID: RAND_bytes failed");

  // Set the version nibble (bits 12-15 of the 16 bytes, i.e. the high nibble
  // of byte 6) to 4.
  bytes[6] = static_cast<std::uint8_t>((bytes[6] & 0x0f) | 0x40);
  // Set the variant bits (the high two bits of byte 8) to 10 (RFC 4122).
  bytes[8] = static_cast<std::uint8_t>((bytes[8] & 0x3f) | 0x80);

  return fromBytes(bytes);
}

bool UUID::isValid(const std::string &uuid) {
  if (uuid.size() != kStringLength) return false;

  // Expected hyphen positions: 8, 13, 18, 23.
  static const int kHyphenPositions[] = {8, 13, 18, 23};
  int hexCount = 0;
  for (std::size_t i = 0; i < uuid.size(); ++i) {
    char c = uuid[i];
    bool isHyphenPos = false;
    for (int p : kHyphenPositions) {
      if (static_cast<int>(i) == p) {
        isHyphenPos = true;
        break;
      }
    }
    if (isHyphenPos) {
      if (c != '-') return false;
    } else {
      if (hexValue(c) < 0) return false;
      ++hexCount;
    }
  }
  if (hexCount != 32) return false;

  // Version nibble: first hex digit of the third group (index 14).
  int version = hexValue(uuid[14]);
  if (version != 4) return false;
  // Variant nibble: first hex digit of the fourth group (index 19).
  int variant = hexValue(uuid[19]);
  if (variant < 8 || variant > 11) return false; // 8, 9, a, b
  return true;
}

std::vector<std::uint8_t> UUID::toBytes(const std::string &uuid) {
  std::vector<std::uint8_t> bytes;
  bytes.reserve(kByteLength);
  int hexCount = 0;
  for (char c : uuid) {
    if (c == '-') continue;
    int v = hexValue(c);
    if (v < 0) continue;
    if (hexCount % 2 == 0)
      bytes.push_back(static_cast<std::uint8_t>(v << 4));
    else
      bytes.back() |= static_cast<std::uint8_t>(v);
    ++hexCount;
  }
  return bytes;
}

std::string UUID::fromBytes(const std::vector<std::uint8_t> &bytes) {
  if (bytes.size() != kByteLength)
    throw std::runtime_error("UUID: expected 16 bytes");

  std::string out;
  out.reserve(kStringLength);
  for (std::size_t i = 0; i < bytes.size(); ++i) {
    // Insert hyphens after groups of 4, 2, 2 and 2 bytes.
    if (i == 4 || i == 6 || i == 8 || i == 10) out.push_back('-');
    out.push_back(hexChar(bytes[i] >> 4));
    out.push_back(hexChar(bytes[i] & 0x0f));
  }
  return out;
}

} // namespace arfs
} // namespace artools
