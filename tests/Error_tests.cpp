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

#include <Error.h>
#include <cli/Cli.h>

#include <stdexcept>
#include <string>

namespace {

TEST(Error_tests, resultHoldsValue) {
  artools::Result<int> result = 42;
  ASSERT_TRUE(result);
  EXPECT_EQ(*result, 42);
}

TEST(Error_tests, resultHoldsError) {
  auto result = artools::Result<int>(
      artools::makeError(artools::ErrorCode::Parse, "bad json"));
  ASSERT_FALSE(result);
  EXPECT_EQ(result.error().code, artools::ErrorCode::Parse);
  EXPECT_EQ(result.error().message, "bad json");
}

TEST(Error_tests, unwrapOrThrowReturnsValue) {
  artools::Result<std::string> result = std::string("ok");
  EXPECT_EQ(artools::unwrapOrThrow(std::move(result)), "ok");
}

TEST(Error_tests, unwrapOrThrowThrowsWithMessage) {
  auto result = artools::Result<int>(
      artools::makeError(artools::ErrorCode::Io, "disk full"));
  try {
    artools::unwrapOrThrow(std::move(result));
    FAIL() << "expected std::runtime_error";
  } catch (const std::runtime_error &e) {
    EXPECT_STREQ(e.what(), "disk full");
  }
}

TEST(Error_tests, exitCodeForMapsCategories) {
  using artools::ErrorCode;
  using namespace artools::cli;
  EXPECT_EQ(exitCodeFor(ErrorCode::InvalidArgument), kExitInvalidArgument);
  EXPECT_EQ(exitCodeFor(ErrorCode::Network), kExitNetwork);
  EXPECT_EQ(exitCodeFor(ErrorCode::Protocol), kExitProtocol);
  EXPECT_EQ(exitCodeFor(ErrorCode::Io), kExitIo);
  EXPECT_EQ(exitCodeFor(ErrorCode::BadPassword), kExitBadPassword);
  EXPECT_EQ(exitCodeFor(ErrorCode::Parse), kExitError);
  EXPECT_EQ(exitCodeFor(ErrorCode::Unknown), kExitError);
}

} // namespace
