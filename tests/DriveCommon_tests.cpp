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

#include <stdexcept>
#include <string>

#include <arfs/DriveReader.h>
#include <arfs/Drives.h>

#include "Common.h"

using namespace artools::ardrive;

TEST(DisplayDriveName, UsesNameWhenPresent) {
  EXPECT_EQ(displayDriveName("My Drive", "private"), "My Drive");
  EXPECT_EQ(displayDriveName("Public", "public"), "Public");
}

TEST(DisplayDriveName, HandlesEncryptedAndUnnamed) {
  EXPECT_EQ(displayDriveName("", "private"), "(encrypted)");
  EXPECT_EQ(displayDriveName("", "public"), "(unnamed)");
}

TEST(DisplayDriveName, OverloadsUseSameFallback) {
  artools::arfs::Drive drive;
  drive.privacy = "private";
  EXPECT_EQ(displayDriveName(drive), "(encrypted)");
  drive.name = "Drive";
  EXPECT_EQ(displayDriveName(drive), "Drive");

  artools::arfs::DriveEntity entity;
  entity.privacy = "public";
  EXPECT_EQ(displayDriveName(entity), "(unnamed)");
  entity.name = "Entity";
  EXPECT_EQ(displayDriveName(entity), "Entity");
}

TEST(ResolveGateway, EmptyUsesDefaults) {
  const auto endpoint = resolveGateway("");
  EXPECT_EQ(endpoint.host, artools::arfs::DriveReader::kHost);
  EXPECT_EQ(endpoint.port, artools::arfs::DriveReader::kPort);
}

TEST(ResolveGateway, ParsesHostAndPort) {
  const auto endpoint = resolveGateway("example.com:8443");
  EXPECT_EQ(endpoint.host, "example.com");
  EXPECT_EQ(endpoint.port, "8443");
}

TEST(ResolveGateway, DefaultsPortTo443) {
  const auto endpoint = resolveGateway("example.com");
  EXPECT_EQ(endpoint.host, "example.com");
  EXPECT_EQ(endpoint.port, "443");
}

TEST(ResolveGateway, RejectsInvalidValue) {
  EXPECT_THROW(resolveGateway(":443"), std::runtime_error);
  EXPECT_THROW(resolveGateway("host:"), std::runtime_error);
}

TEST(DriveScanSpecs, ContainsSharedAndCommandOptions) {
  const auto specs = driveScanSpecs();
  auto find_spec = [&](const std::string &name)
      -> const artools::cli::Options::Spec * {
    for (const auto &spec : specs)
      if (spec.name == name) return &spec;
    return nullptr;
  };

  const auto *password = find_spec("--password");
  ASSERT_NE(password, nullptr);
  EXPECT_EQ(password->value, artools::cli::Options::Value::None);

  const auto *password_file = find_spec("--password-file");
  ASSERT_NE(password_file, nullptr);
  EXPECT_EQ(password_file->value, artools::cli::Options::Value::Required);

  const auto *out = find_spec("--out");
  ASSERT_NE(out, nullptr);
  EXPECT_EQ(out->value, artools::cli::Options::Value::Required);

  for (const char *name : {"--password-stdin", "--gateway", "--owner",
                           "--parent", "--file-id", "--folder",
                           "--content-type", "--private", "--cache",
                           "--stdout"}) {
    EXPECT_NE(find_spec(name), nullptr) << name;
  }
}
