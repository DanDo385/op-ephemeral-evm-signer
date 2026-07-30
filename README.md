# op-ephemeral-evm-signer

A narrowly scoped Ethereum transaction-signing demo:

```text
1Password vault -> op read -> stdin pipe -> local signer RAM -> signed transaction JSON
```

The private key is never stored in this repository, a `.env`, a plaintext keyfile, a command-line argument, or the output JSON. The signer emits only the derived address, signed raw transaction, and transaction hash.

![Terminal walkthrough of Sepolia EIP-1559 review](public/gif/preview.gif)

[Short walkthrough](https://www.youtube.com/watch?v=DSN4aAzx74M) · [Detailed walkthrough](https://www.youtube.com/watch?v=WluddGimj2k) · [Source](https://github.com/DanDo385/op-ephemeral-evm-signer)

## Security claim, precisely

This project demonstrates **no plaintext private-key file on the host**.

It does **not** demonstrate non-exportable custody or hardware-wallet security. `op read` releases the key to a local process pipeline, so key material exists transiently in RAM and inside library-managed allocations. Python cannot guarantee complete memory zeroization. Use a demo-only Sepolia key with no meaningful value.

Not mitigated:
- a compromised host or malicious local process
- process-memory inspection, crash/core dumps, swap, or forensic recovery
- a malicious transaction JSON file
- approval UX, hardware confirmation, or blind-signing risk
- accidental broadcast: this project creates a signed payload but does not broadcast it

For key material that never reaches host memory, use the companion `airgap-tx-signer` hardware path or an external signer such as AWS KMS with an `ECC_SECG_P256K1` key.

## Prerequisites

- macOS/Linux shell
- Python 3.11+
- 1Password CLI `op`, signed in
- A dedicated **testnet-only** EVM private key stored as a concealed 1Password field

## Setup

```bash
cd ~/Code/op-ephemeral-evm-signer
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
```

Set only a secret reference, never the key itself. Create a local locator from the tracked example:

```bash
cp config/1password-reference.env.example config/1password-reference.env
# Replace the placeholder with your own stable op://<vault-id>/<item-id>/password reference.
source config/1password-reference.env
```

`OP_EVM_PRIVATE_KEY_REF` contains an item path, not a secret. The real locator is Git-ignored to keep personal vault and item identifiers out of the public repository. Do **not** use `op run --env-file` with this file: that would resolve the reference into an environment variable, while this project needs the reference so its wrapper can pipe `op read` directly into signer stdin.

## Review, then sign an unsigned Sepolia transaction

Review the exact non-secret JSON first. This command validates the Sepolia/type-2 boundary and never reads a private key:

```bash
.venv/bin/python bin/op-evm-sign --review --tx-json examples/sepolia-transfer.json
```

Only after the displayed destination, value, nonce, gas limit, fee caps, calldata, and access list are acceptable should you sign. The signer rejects fields outside its reviewed EIP-1559 schema before reading a key.

```bash
bin/sign-with-1password --tx-json examples/sepolia-transfer.json
```

The wrapper runs this data flow:

```bash
OP_CACHE=false op read "$OP_EVM_PRIVATE_KEY_REF" |
  .venv/bin/python bin/op-evm-sign --tx-json examples/sepolia-transfer.json
```

The signer validates the transaction before reading the key and accepts only Sepolia EIP-1559 transactions (`chainId: 11155111`, `type: 2`). It prints JSON with `from`, `rawTransaction`, and `transactionHash`. It does not send the transaction to an RPC endpoint. Broadcast must be a separately reviewed action.

## Test

```bash
make test
```

The suite verifies that:
- a generated ephemeral key supplied on stdin signs an EIP-1559 transaction;
- the output never includes that key;
- the 1Password wrapper invokes `op read` with `OP_CACHE=false` and passes a non-secret `op://` reference only;
- review mode renders calldata and access-list contents without consuming stdin;
- non-Sepolia, non-type-2, non-integer, and unsupported-field payloads are rejected before key access;
- empty stdin is rejected after a valid transaction preflight.

## Evidence walkthrough

The media kit is a deterministic pseudo-terminal replay of asserted local CLI commands. It captures the real review and validation paths without accessing a private key, signing, invoking an RPC endpoint, or broadcasting a transaction.

![Zero-value Sepolia transaction review](public/screenshots/03-zero-value-review.png)

![Calldata and access-list inspection](public/screenshots/04-calldata-access-list-review.png)

![Unsupported field rejected before key access](public/screenshots/05-pre-key-rejection.png)

![Regression suite](public/screenshots/06-regression-suite.png)

## Project layout

```text
bin/op-evm-sign          stdin-only EIP-1559 signer
bin/sign-with-1password  1Password `op read` pipe wrapper
examples/                non-secret unsigned transaction samples
public/screenshots/      asserted terminal evidence states
public/gif/preview.gif   rotating README preview
public/demos/            short and detailed walkthrough MP4s
public/media.json        capture provenance and verified YouTube URLs
tests/                   behavior and integration-boundary tests
```

## Portfolio framing

> Built a 1Password-backed, stdin-only Ethereum signing pipeline that eliminates plaintext keyfiles and secret-bearing CLI arguments. Documented the remaining RAM-level exposure and separated signing from broadcasting.

That is a credible security-automation story. Do not call it a hardware wallet, HSM, or non-exportable signer.
