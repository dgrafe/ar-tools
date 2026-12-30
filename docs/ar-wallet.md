# ar-wallet

`ar-wallet` is a command-line utility for managing Arweave wallets.

## Invocation

```
ar-wallet <command> [global options]
```

## Commands

| Command | Description |
|---|---|
| `balance` | Prints the wallet balance in AR and ArDrive Turbo credits |
| `address` | Prints the wallet address |
| `send --target <addr> --quantity <amt> [--unit <unit>]` | Sends AR tokens to another wallet |
| `top-up-turbo --quantity <amt> [--unit <unit>]` | Tops up ArDrive Turbo credits with AR |
| `payment-addresses` | Prints the Turbo payment service's crypto receive addresses |
| `claim-payment --token <token> --tx-id <id>` | Claims a payment made to a Turbo crypto address |
| `create-pem --out <path> [--force]` | Creates a new wallet and saves it as PEM |
| `create-jwk --out <path> [--force]` | Creates a new wallet and saves it as JWK |
| `create-mnemonic` | Creates a new wallet and prints mnemonic + address |
| `pem-to-jwk --pem <in> --out <path> [--force]` | Converts PEM → JWK |
| `jwk-to-pem --jwk <in> --out <path> [--force]` | Converts JWK → PEM |
| `help` | Shows the help |
| `version` | Shows the version |

Each command provides command-specific help: `ar-wallet <command> --help`.

## Global Options (Wallet Source)

| Option | Description |
|---|---|
| `--mnemonic` | Prompts for a BIP-39 phrase with terminal echo disabled |
| `--mnemonic-file <path>` | Loads the wallet from the first line of a mnemonic file (must be owner-only, `0600`) |
| `--mnemonic-stdin` | Reads the mnemonic phrase from stdin |
| `--jwk <path>` | Loads the wallet from a JWK file |
| `--pem <path>` | Loads the wallet from a PEM file (overrides the default) |
| `--force` | Overwrites an existing output file (with `create-pem`, `create-jwk`, `pem-to-jwk`, `jwk-to-pem`) |
| `--gateway <host[:port]>` | Uses a custom Arweave gateway for network queries (`balance`, `send`); default: `arweave.net:443` |

Passing a phrase as an option value (`--mnemonic "<phrase>"`) is rejected
because it is visible in process listings and shell history; use interactive
input, a `0600` file via `--mnemonic-file`, or `--mnemonic-stdin`. The three
mnemonic sources are mutually exclusive.

If **no** source is given, the default wallet at `~/.ar-tools/wallet.pem` is
used.

### Non-interactive Examples (stdin and files)

The mnemonic is read from the first line; CR/LF are trimmed. Keep secret files
owner-only (`0600`).

```bash
# Mnemonic from a file via stdin (file should be 0600)
ar-wallet address --mnemonic-stdin < ~/.config/ar-tools/mnemonic.txt

# Mnemonic from a secret manager
pass show ar-tools/mnemonic | ar-wallet balance --mnemonic-stdin

# Mnemonic via --mnemonic-file (regular, non-symlink, owner-only 0600)
ar-wallet address --mnemonic-file ~/.config/ar-tools/mnemonic.txt
```

Avoid `echo`/`printf` of secrets directly in an interactive shell, because the
command ends up in the shell history; use a `0600` file, a pipe from your secret
manager, or the interactive `--mnemonic` prompt. The mnemonic sources are
mutually exclusive; pass at most one of `--mnemonic`, `--mnemonic-file` and
`--mnemonic-stdin`.

## Examples

```bash
# Create a new wallet as PEM (prints mnemonic + address)
ar-wallet create-pem --out ~/.ar-tools/wallet.pem

# Create a new wallet as JWK
ar-wallet create-jwk --out wallet.json

# Generate a mnemonic only (with address)
ar-wallet create-mnemonic

# Show the wallet address (default wallet)
ar-wallet address

# Query the balance (default wallet)
ar-wallet balance

# Query the balance of a wallet from a JWK file
ar-wallet balance --jwk wallet.json

# Query the balance via a custom gateway
ar-wallet balance --gateway arweave.net:443

# Send 1.5 AR to another wallet (default wallet)
ar-wallet send --target <address> --quantity 1.5

# Send 1000000000000 Winston to another wallet
ar-wallet send --target <address> --quantity 1000000000000 --unit winston

# Send AR using a specific wallet source
ar-wallet send --target <address> --quantity 0.5 --pem wallet.pem

# Send AR via a custom gateway
ar-wallet send --target <address> --quantity 0.5 --gateway arweave.net:443

# Top up 1 AR of ArDrive Turbo credits (default wallet)
ar-wallet top-up-turbo --quantity 1.1

# Top up 500000000000 Winston of Turbo credits
ar-wallet top-up-turbo --quantity 500000000000 --unit winston

# Show the Turbo payment service's crypto receive addresses
ar-wallet payment-addresses

# Claim a payment made to a Turbo crypto address (e.g. USDC on Base)
ar-wallet claim-payment --token base-usdc --tx-id <transaction-id>

# Load a wallet from a mnemonic (interactive input)
ar-wallet address --mnemonic

# Convert PEM to JWK
ar-wallet pem-to-jwk --pem wallet.pem --out wallet.json

# Convert JWK to PEM (overwrite an existing file)
ar-wallet jwk-to-pem --jwk wallet.json --out wallet.pem --force
```

## Querying Balances (`balance`)

The `balance` command prints two balances for the wallet:

1. **AR balance** — the on-chain AR balance, queried via
   `GET /wallet/<address>/balance` on `arweave.net` (or a custom gateway via
   `--gateway`). If the gateway is unreachable or returns an error, `0 AR` is
   shown.
2. **Turbo balance** — the ArDrive Turbo (winc) credit balance, queried via
   `GET /v1/account/balance/arweave?address=<address>` on
   `payment.ardrive.io`. The value is shown in credits (10^12 winc = 1
   credit). If the wallet has no Turbo account or the response is invalid,
   `0.0` credits is shown.

```
ar-wallet balance [global options]
```

Example output:

```
AR balance: 1.23456 AR
Turbo balance: 0.412620266518 credits
```

## Sending Tokens (`send`)

The `send` command transfers AR tokens to another wallet address. It performs
the following steps automatically:

1. Fetches the current transaction anchor (`GET /tx_anchor`) for replay
   protection.
2. Fetches the current transaction fee (`GET /price/0/<target>`) for a pure
   token transfer with no data.
3. Builds a signed **v2** token-transfer transaction and submits it to the
   network (`POST /tx`).

The transaction is signed per the Arweave specification: a merkle root
(`deepHash`) of the SHA-384 hashes of the transaction fields is computed and
signed with **RSA-PSS using SHA-256** (fixed 32-byte salt). The transaction
`id` is the SHA-256 hash of the signature.

```
ar-wallet send --target <address> --quantity <amount> [--unit <unit>]
```

| Option | Description |
|---|---|
| `--target <address>` | Recipient wallet address (required) |
| `--quantity <amount>` | Amount to send (required) |
| `--unit <unit>` | `AR` (default) or `winston` |
| `--gateway <host[:port]>` | Custom Arweave gateway (default: `arweave.net:443`) |

> **Note**: `send` makes live network requests and submits a real transaction.
> It requires the wallet to hold sufficient balance to cover the amount plus
> the transaction fee.

## Topping up Turbo credits

The ArDrive Turbo (winc) credit balance can be topped up in **two ways**:

1. **Convert existing AR tokens** — send AR from an Arweave wallet to the
   Turbo payment service's Arweave address (`top-up-turbo`).
2. **Claim a crypto transaction** — send a supported crypto token (e.g. USDC
   on Base) to one of the Turbo payment service's receive addresses, then
   claim the transaction (`claim-payment`).

Both paths credit the sender's Turbo account. The receive addresses are
advertised dynamically by the payment service via `GET /v1/info` and can be
shown with `payment-addresses`.

### Option 1: Convert existing AR tokens (`top-up-turbo`)

The `top-up-turbo` command converts AR from the wallet into Turbo credits. It
resolves the Turbo Arweave receive address dynamically from the payment
service, sends the given amount to it, and claims the resulting credits (see
[`protocol::TopUpTurbo`](library.md#topping-up-turbo-credits-protocoltopupturbo)).

```
ar-wallet top-up-turbo --quantity <amount> [--unit <unit>]
```

| Option | Description |
|---|---|
| `--quantity <amount>` | Amount to top up (required) |
| `--unit <unit>` | `AR` (default) or `winston` |
| `--gateway <host[:port]>` | Custom Arweave gateway (default: `arweave.net:443`) |

> **Note**: `top-up-turbo` makes live network requests, submits a real
> transaction and claims the credits. It requires the wallet to hold
> sufficient balance to cover the amount plus the transaction fee.

### Option 2: Claim a crypto transaction (`claim-payment`)

The `claim-payment` command claims a payment that was sent to one of the
Turbo payment service's crypto receive addresses. After sending a supported
token (e.g. USDC on Base) to the advertised address, the transaction id is
posted to the payment service so the credits are credited.

```
ar-wallet claim-payment --token <token> --tx-id <id>
```

| Option | Description |
|---|---|
| `--token <token>` | Token type (e.g. `arweave`, `base-usdc`, `ethereum`, `solana`) |
| `--tx-id <id>` | The transaction id of the payment (required) |
| `--gateway <host[:port]>` | Custom Turbo payment service (default: `payment.ardrive.io:443`) |

The service reads the transaction from the token's chain, verifies it pays
the service, prices it and credits the sender (or the address named in the
payment's credit-destination memo/tag). The claim is accepted when the
service returns HTTP 200 ("Transaction credited") or 202 ("Transaction
pending").

### Example: Top up with USDC on Base

1. **Show the receive addresses** to find the Base USDC address:

   ```
   ar-wallet payment-addresses
   ```

   Output (excerpt):

   ```
   base-usdc: 0x6A0A10FFD285c971B841bee8892878c0d583Bf67
   ```

2. **Send USDC on Base** to the advertised `base-usdc` address from a wallet
   that holds USDC on Base. The transaction must contain exactly one
   `transfer`/`transferChecked` of the USDC mint into the associated token
   account derived from the Turbo address, and the recipient's balance delta
   must equal the instruction amount.

3. **Claim the transaction** by posting its id to the payment service:

   ```
   ar-wallet claim-payment --token base-usdc --tx-id <transaction-id>
   ```

   Output:

   ```
   claim: Transaction credited
   ```

4. **Verify the balance**:

   ```
   ar-wallet balance
   ```

   ```
   AR balance: 1.23456 AR
   Turbo balance: 0.412620266518 credits
   ```

##### On-chain credit destination

When you send a crypto payment to a Turbo receive address, the credits are
credited to the **sender** of the payment by default. To credit a **different**
Turbo account (e.g. an Arweave wallet), the transaction itself must carry the
target Arweave address as extra on-chain data. The exact mechanism depends on
the chain:

**1. Solana (`solana` / `solana-usdc`) — via the SPL Memo**

- **On-chain embedding:** Add an instruction of the SPL Memo program to the
  Solana transaction with the exact text
  `turboCreditDestinationAddress=<your_arweave_address>`.
- **Evaluation by Turbo:** The payment service loads the full transaction from
  the Solana RPC, parses the instructions and extracts the Arweave address
  behind `turboCreditDestinationAddress=` with a regex/parser.
- **Validation & credit:** The service checks that the string is a valid
  Arweave address (a 43-character base64url string) and credits the Winston
  credits directly to that Arweave account. If the memo is missing, the
  credits land on the Turbo account of the Solana sender address instead.

**2. EVM chains (`base-usdc`, `base-eth`, `ethereum`, `polygon`) — via calldata**

- **Appending to the transaction data (`data`):** On EVM-compatible networks
  the mapping works analogously via the `data` field (calldata) of the
  transaction.
- **Native transfers (ETH / POL):** For a native coin transfer to the Turbo
  treasury address, the target address
  (`turboCreditDestinationAddress=<your_arweave_address>`, or the hex-encoded
  address depending on the SDK version) is written directly into the `data`
  field of the transaction.
- **ERC-20 token transfers (e.g. USDC on Base):** Since the `data` field
  already contains the `transfer(address,uint256)` function call, the Turbo
  SDK appends the UTF-8-encoded string
  `turboCreditDestinationAddress=<your_arweave_address>` as extra bytes at the
  **end** of the regular ERC-20 calldata. EVM token contracts ignore excess
  calldata bytes on `transfer`, but the Turbo payment service reads them when
  verifying the `tx_id`.

> **Important**: The `claim-payment` command posts the transaction id to the
> payment service, but it **cannot** change the credit destination. The
> destination is determined solely by the transaction itself (the sender, or
> the address named in the memo/calldata). Always include the
> `turboCreditDestinationAddress=<your_arweave_address>` data in the payment
> transaction so the credits land on the intended Arweave wallet.
