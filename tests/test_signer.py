import json
import secrets
import subprocess
import sys
from pathlib import Path

from eth_account import Account

ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT / "bin" / "op-evm-sign"
WRAPPER = ROOT / "bin" / "sign-with-1password"
TEST_KEY = "0x" + secrets.token_hex(32)


def base_tx(**overrides):
    tx = {
        "chainId": 11155111,
        "nonce": 0,
        "to": "0x000000000000000000000000000000000000dEaD",
        "value": 1,
        "gas": 21000,
        "maxFeePerGas": 2_000_000_000,
        "maxPriorityFeePerGas": 1_000_000_000,
        "type": 2,
    }
    tx.update(overrides)
    return tx


def write_tx(tmp_path, name, tx):
    path = tmp_path / name
    path.write_text(json.dumps(tx), encoding="utf-8")
    return path


def run_signer(tx_path, *, review=False, stdin=""):
    cmd = [sys.executable, str(CLI), "--tx-json", str(tx_path)]
    if review:
        cmd.insert(2, "--review")
    return subprocess.run(
        cmd,
        input=stdin,
        text=True,
        capture_output=True,
        check=False,
    )


def test_signs_eip1559_transaction_from_stdin_without_echoing_private_key(tmp_path):
    tx_path = write_tx(tmp_path, "unsigned-tx.json", base_tx())

    result = run_signer(tx_path, stdin=TEST_KEY + "\n")

    assert result.returncode == 0, result.stderr
    assert TEST_KEY not in result.stdout
    payload = json.loads(result.stdout)
    assert Account.recover_transaction(payload["rawTransaction"]) == payload["from"]
    assert payload["rawTransaction"].startswith("0x02")
    assert len(payload["transactionHash"]) == 66


def test_accepts_uppercase_0x_private_key_prefix(tmp_path):
    tx_path = write_tx(tmp_path, "unsigned-tx.json", base_tx(value=0))
    key = "0X" + secrets.token_hex(32)

    result = run_signer(tx_path, stdin=key + "\n")

    assert result.returncode == 0, result.stderr
    assert key not in result.stdout
    payload = json.loads(result.stdout)
    assert Account.recover_transaction(payload["rawTransaction"]) == payload["from"]


def test_1password_wrapper_pipes_key_without_passing_it_as_an_argument(tmp_path):
    tx_path = write_tx(tmp_path, "unsigned-tx.json", base_tx())
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    invocation_log = tmp_path / "op-invocation.txt"
    fake_op = fake_bin / "op"
    fake_op.write_text(
        "#!/bin/sh\n"
        'printf \'%s|%s\\n\' "$OP_CACHE" "$*" > "$OP_TEST_LOG"\n'
        f"printf '%s\\n' '{TEST_KEY}'\n",
        encoding="utf-8",
    )
    fake_op.chmod(0o755)

    result = subprocess.run(
        [str(WRAPPER), "--tx-json", str(tx_path)],
        text=True,
        capture_output=True,
        check=False,
        env={
            "PATH": f"{fake_bin}:/usr/bin:/bin",
            "OP_EVM_PRIVATE_KEY_REF": "op://Dev/demo-key/credential",
            "OP_TEST_LOG": str(invocation_log),
        },
    )

    assert result.returncode == 0, result.stderr
    assert invocation_log.read_text(encoding="utf-8").strip() == "false|read op://Dev/demo-key/credential"
    assert TEST_KEY not in result.stdout


def test_1password_wrapper_review_does_not_invoke_op(tmp_path):
    tx_path = write_tx(tmp_path, "unsigned-tx.json", base_tx(value=0))
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    invocation_log = tmp_path / "op-invocation.txt"
    fake_op = fake_bin / "op"
    fake_op.write_text(
        "#!/bin/sh\n"
        'printf \'OP_INVOKED %s\\n\' "$*" > "$OP_TEST_LOG"\n'
        "printf '0x%s\\n' 'aa'$(printf 'aa%.0s' {1..31})\n",
        encoding="utf-8",
    )
    fake_op.chmod(0o755)

    result = subprocess.run(
        [str(WRAPPER), "--review", "--tx-json", str(tx_path)],
        text=True,
        capture_output=True,
        check=False,
        env={
            "PATH": f"{fake_bin}:/usr/bin:/bin",
            "OP_EVM_PRIVATE_KEY_REF": "op://Dev/demo-key/credential",
            "OP_TEST_LOG": str(invocation_log),
        },
    )

    assert result.returncode == 0, result.stderr
    assert "Sepolia EIP-1559 transaction review" in result.stdout
    assert not invocation_log.exists()
    assert "OP_INVOKED" not in result.stderr


def test_review_renders_a_sepolia_transaction_without_reading_private_key(tmp_path):
    tx_path = write_tx(
        tmp_path,
        "unsigned-tx.json",
        base_tx(
            nonce=7,
            value=0,
            data="0xdeadbeef",
            accessList=[
                {
                    "address": "0x0000000000000000000000000000000000000001",
                    "storageKeys": [],
                }
            ],
        ),
    )

    result = run_signer(tx_path, review=True, stdin="review-stdin-sentinel")

    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines() == [
        "Sepolia EIP-1559 transaction review",
        "chainId: 11155111",
        "type: 2",
        "to: 0x000000000000000000000000000000000000dEaD",
        "value: 0 wei",
        "nonce: 7",
        "gas: 21000",
        "maxFeePerGas: 2000000000 wei",
        "maxPriorityFeePerGas: 1000000000 wei",
        "data: 0xdeadbeef",
        'accessList: [{"address": "0x0000000000000000000000000000000000000001", "storageKeys": []}]',
    ]
    assert "review-stdin-sentinel" not in result.stdout
    assert "review-stdin-sentinel" not in result.stderr
    assert "private key from standard input" not in result.stderr.lower()


def test_rejects_unknown_transaction_fields_before_reading_private_key(tmp_path):
    tx_path = write_tx(tmp_path, "unknown-field-tx.json", base_tx(value=0, gasPrice=1))

    result = run_signer(tx_path, stdin="")

    assert result.returncode != 0
    assert "unsupported transaction fields: gasprice" in result.stderr.lower()
    assert "private key from standard input" not in result.stderr.lower()
    assert "traceback" not in result.stderr.lower()


def test_rejects_non_sepolia_chain_before_reading_private_key(tmp_path):
    tx_path = write_tx(tmp_path, "mainnet-shaped-tx.json", base_tx(chainId=1, value=0))

    result = run_signer(tx_path, stdin="")

    assert result.returncode != 0
    assert "refuses chainid 1" in result.stderr.lower()
    assert "private key from standard input" not in result.stderr.lower()


def test_rejects_legacy_transaction_before_reading_private_key(tmp_path):
    tx = {
        "chainId": 11155111,
        "nonce": 0,
        "to": "0x000000000000000000000000000000000000dEaD",
        "value": 0,
        "gas": 21000,
        "gasPrice": 2_000_000_000,
    }
    tx_path = write_tx(tmp_path, "legacy-sepolia-tx.json", tx)

    result = run_signer(tx_path, stdin="")

    assert result.returncode != 0
    assert "unsupported transaction fields: gasprice" in result.stderr.lower()
    assert "private key from standard input" not in result.stderr.lower()


def test_rejects_float_chain_or_type_before_reading_private_key(tmp_path):
    for field, value in (("chainId", 11155111.0), ("type", 2.0)):
        tx = base_tx(value=0)
        tx[field] = value
        tx_path = write_tx(tmp_path, f"float-{field}-tx.json", tx)

        result = run_signer(tx_path, stdin="")

        assert result.returncode != 0
        assert "private key from standard input" not in result.stderr.lower()
        assert "traceback" not in result.stderr.lower()


def test_rejects_empty_stdin_key(tmp_path):
    tx_path = write_tx(tmp_path, "unsigned-tx.json", base_tx(value=0))

    result = run_signer(tx_path, stdin="\n")

    assert result.returncode != 0
    assert "private key from standard input" in result.stderr.lower()


def test_rejects_missing_to_before_key_for_review_and_sign(tmp_path):
    tx = base_tx(value=0)
    del tx["to"]
    tx_path = write_tx(tmp_path, "missing-to.json", tx)

    for review in (False, True):
        result = run_signer(tx_path, review=review, stdin=TEST_KEY + "\n" if not review else "")
        assert result.returncode == 2
        assert "missing required transaction fields: to" in result.stderr.lower()
        assert "traceback" not in result.stderr.lower()
        assert "private key from standard input" not in result.stderr.lower()


def test_rejects_null_to_contract_creation(tmp_path):
    tx_path = write_tx(tmp_path, "null-to.json", base_tx(to=None, value=0))

    result = run_signer(tx_path, stdin=TEST_KEY + "\n")

    assert result.returncode == 2
    assert "to must be a 20-byte 0x-prefixed address" in result.stderr.lower()
    assert "private key from standard input" not in result.stderr.lower()


def test_rejects_float_value_before_key(tmp_path):
    tx_path = write_tx(tmp_path, "float-value.json", base_tx(value=1.5))

    result = run_signer(tx_path, stdin=TEST_KEY + "\n")

    assert result.returncode == 2
    assert "value must be a non-negative integer" in result.stderr.lower()
    assert "private key from standard input" not in result.stderr.lower()
    assert "traceback" not in result.stderr.lower()


def test_rejects_hex_string_value_before_key(tmp_path):
    tx_path = write_tx(tmp_path, "hex-value.json", base_tx(value="0x1"))

    result = run_signer(tx_path, stdin="")

    assert result.returncode == 2
    assert "value must be a non-negative integer" in result.stderr.lower()
    assert "private key from standard input" not in result.stderr.lower()


def test_rejects_zero_gas_before_key(tmp_path):
    tx_path = write_tx(tmp_path, "zero-gas.json", base_tx(gas=0, value=0))

    result = run_signer(tx_path, stdin="")

    assert result.returncode == 2
    assert "gas must be a positive integer" in result.stderr.lower()
    assert "private key from standard input" not in result.stderr.lower()


def test_rejects_non_0x_data_before_key(tmp_path):
    tx_path = write_tx(tmp_path, "bad-data.json", base_tx(data="deadbeef", value=0))

    result = run_signer(tx_path, stdin="")

    assert result.returncode == 2
    assert "data must be 0x-prefixed" in result.stderr.lower()
    assert "private key from standard input" not in result.stderr.lower()


def test_rejects_bad_access_list_before_key(tmp_path):
    tx_path = write_tx(
        tmp_path,
        "bad-access-list.json",
        base_tx(value=0, accessList=[{"address": "not-an-address", "storageKeys": []}]),
    )

    result = run_signer(tx_path, stdin="")

    assert result.returncode == 2
    assert "accesslist[0].address" in result.stderr.lower()
    assert "private key from standard input" not in result.stderr.lower()


def test_rejects_short_private_key_cleanly(tmp_path):
    tx_path = write_tx(tmp_path, "unsigned-tx.json", base_tx(value=0))

    result = run_signer(tx_path, stdin="0xab\n")

    assert result.returncode == 2
    assert "private key must be 32 bytes" in result.stderr.lower()
    assert "traceback" not in result.stderr.lower()
