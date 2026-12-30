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

#include <wallet.h>

namespace artools::arwallet {

int cmdBalance(const artools::wallet::WalletInstance_t &wallet,
               const std::string &gateway);
int cmdAddress(const artools::wallet::WalletInstance_t &wallet);
int cmdSend(const artools::wallet::WalletInstance_t &wallet, char **argv,
            int argc, int start);
int cmdTopUpTurbo(const artools::wallet::WalletInstance_t &wallet, char **argv,
                  int argc, int start);
int cmdPaymentAddresses(char **argv, int argc, int start);
int cmdClaimPayment(char **argv, int argc, int start);
int cmdCreatePem(char **argv, int argc, int start);
int cmdCreateJwk(char **argv, int argc, int start);
int cmdCreateMnemonic(int argc, int start);
int cmdPemToJwk(char **argv, int argc, int start);
int cmdJwkToPem(char **argv, int argc, int start);

} // namespace artools::arwallet
