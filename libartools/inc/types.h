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

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <type_traits>
#include <utility>
#include <vector>

namespace artools {
namespace types {
static const auto DigestLength = 64;
using RootSeed_t = std::array<std::uint8_t, DigestLength>;

using BinaryContainer_t = std::vector<std::uint8_t>;


/**
 * @brief Lightweight domain-specific string wrapper.
 *
 * Distinct Tag instantiations prevent accidentally swapping parameters of the
 * same underlying type while retaining implicit conversion from string values
 * for source compatibility at call sites.
 */
template <typename Tag> class StrongString {
public:
  StrongString() = default;
  StrongString(const std::string &value) : value_(value) {}
  StrongString(std::string &&value) : value_(std::move(value)) {}
  StrongString(const char *value) : value_(value != nullptr ? value : "") {}
  template <typename T,
            typename = std::enable_if_t<
                std::is_constructible_v<std::string, const T &> &&
                !std::is_same_v<std::decay_t<T>, StrongString<Tag>>>>
  StrongString(const T &value) : value_(value) {}

  const std::string &str() const & { return value_; }
  std::string &str() & { return value_; }
  operator const std::string &() const & { return value_; }
  const char *c_str() const { return value_.c_str(); }
  std::size_t size() const { return value_.size(); }
  bool empty() const { return value_.empty(); }

private:
  std::string value_;
};

/**
 * @brief Lightweight domain-specific byte-container wrapper.
 */
template <typename Tag> class StrongBytes {
public:
  StrongBytes() = default;
  StrongBytes(const std::vector<std::uint8_t> &value) : value_(value) {}
  StrongBytes(std::vector<std::uint8_t> &&value) : value_(std::move(value)) {}

  const std::vector<std::uint8_t> &bytes() const & { return value_; }
  std::vector<std::uint8_t> &bytes() & { return value_; }
  operator const std::vector<std::uint8_t> &() const & { return value_; }
  const std::uint8_t *data() const { return value_.data(); }
  std::size_t size() const { return value_.size(); }
  bool empty() const { return value_.empty(); }

private:
  std::vector<std::uint8_t> value_;
};

/** @brief Integer wrapper used to distinguish argument-start indices. */
class ArgumentStart {
public:
  explicit ArgumentStart(int value) : value_(value) {}
  int value() const { return value_; }

private:
  int value_;
};

struct HostTag; using Host = StrongString<HostTag>;
struct PortTag; using Port = StrongString<PortTag>;
struct DriveIdTag; using DriveId = StrongString<DriveIdTag>;
struct FolderIdTag; using FolderId = StrongString<FolderIdTag>;
struct ParentFolderIdTag; using ParentFolderId = StrongString<ParentFolderIdTag>;
struct RootFolderIdTag; using RootFolderId = StrongString<RootFolderIdTag>;
struct FileIdTag; using FileId = StrongString<FileIdTag>;
struct DriveKeyIdTag; using DriveKeyId = StrongString<DriveKeyIdTag>;
struct TxIdTag; using TxId = StrongString<TxIdTag>;
struct WalletAddressTag; using WalletAddress = StrongString<WalletAddressTag>;
struct OwnerAddressTag; using OwnerAddress = StrongString<OwnerAddressTag>;
struct PasswordTag; using Password = StrongString<PasswordTag>;
struct MnemonicTag; using Mnemonic = StrongString<MnemonicTag>;
struct CipherTag; using Cipher = StrongString<CipherTag>;
struct CipherIvTag; using CipherIv = StrongString<CipherIvTag>;
struct CipherTextTag; using CipherText = StrongString<CipherTextTag>;
struct SignatureTypeTag; using SignatureType = StrongString<SignatureTypeTag>;
struct DriveKeyDerivationTag; using DriveKeyDerivation = StrongString<DriveKeyDerivationTag>;
struct DriveNameTag; using DriveName = StrongString<DriveNameTag>;
struct DrivePrivacyTag; using DrivePrivacy = StrongString<DrivePrivacyTag>;
struct NameTag; using Name = StrongString<NameTag>;
struct LocalPathTag; using LocalPath = StrongString<LocalPathTag>;
struct DataContentTypeTag; using DataContentType = StrongString<DataContentTypeTag>;
struct FilePathTag; using FilePath = StrongString<FilePathTag>;
struct CacheDirTag; using CacheDir = StrongString<CacheDirTag>;
struct CachePathTag; using CachePath = StrongString<CachePathTag>;
struct FileContentTag; using FileContent = StrongString<FileContentTag>;
struct ErrorContextTag; using ErrorContext = StrongString<ErrorContextTag>;
struct GatewayTag; using Gateway = StrongString<GatewayTag>;
struct NameOrIdTag; using NameOrId = StrongString<NameOrIdTag>;
struct PaymentTokenTag; using PaymentToken = StrongString<PaymentTokenTag>;
struct OptionNameTag; using OptionName = StrongString<OptionNameTag>;
struct OptionFallbackTag; using OptionFallback = StrongString<OptionFallbackTag>;
struct ArgumentLabelTag; using ArgumentLabel = StrongString<ArgumentLabelTag>;
struct AncestorIdTag; using AncestorId = StrongString<AncestorIdTag>;
struct EntityIdTag; using EntityId = StrongString<EntityIdTag>;
struct CursorTag; using Cursor = StrongString<CursorTag>;
struct HkdfIkmTag; using HkdfIkm = StrongBytes<HkdfIkmTag>;
struct HkdfSaltTag; using HkdfSalt = StrongBytes<HkdfSaltTag>;
struct HkdfInfoTag; using HkdfInfo = StrongBytes<HkdfInfoTag>;
struct HkdfIkmTextTag; using HkdfIkmText = StrongString<HkdfIkmTextTag>;
struct HkdfSaltTextTag; using HkdfSaltText = StrongString<HkdfSaltTextTag>;
struct HkdfInfoTextTag; using HkdfInfoText = StrongString<HkdfInfoTextTag>;

} // namespace types
} // namespace artools