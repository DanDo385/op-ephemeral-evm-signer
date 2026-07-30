import json
import secrets
import subprocess
import sys
from pathlib import Path

from eth_account import Account

ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT / "bin" / "op-evm-sign"
TEST_KEY = "0x" + secrets.token_hex(32)


def test_signs_eip1559_transaction_from_stdin_without_echoing_private_key(tmp_path):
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
    tx_path = tmp_path / "unsigned-tx.json"
    tx_path.write_text(json.dumps(tx), encoding="utf-8")

    result = subprocess.run(
        [sys.executable, str(CLI), "--tx-json", str(tx_path)],
        input=TEST_KEY + "\n",
        text=True,
        capture_output=True,
        check=False,
    )

    assert result.returncode == 0, result.stderr
    assert TEST_KEY not in result.stdout
    payload = json.loads(result.stdout)
    assert Account.recover_transaction(payload["rawTransaction"]) == payload["from"]
    assert payload["rawTransaction"].startswith("0x02")
    assert len(payload["transactionHash"]) == 66


def test_1password_wrapper_pipes_key_without_passing_it_as_an_argument(tmp_path):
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
    tx_path = tmp_path / "unsigned-tx.json"
    tx_path.write_text(json.dumps(tx), encoding="utf-8")
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    invocation_log = tmp_path / "op-invocation.txt"
    fake_op = fake_bin / "op"
    fake_op.write_text(
        "#!/bin/sh\n"
        "printf '%s|%s\\n' \"$OP_CACHE\" \"$*\" > \"$OP_TEST_LOG\"\n"
        f"printf '%s\\n' '{TEST_KEY}'\n",
        encoding="utf-8",
    )
    fake_op.chmod(0o755)

    result = subprocess.run(
        [str(ROOT / "bin" / "sign-with-1password"), "--tx-json", str(tx_path)],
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


def test_review_renders_a_sepolia_transaction_without_reading_private_key(tmp_path):
    tx_path = tmp_path / "unsigned-tx.json"
    tx_path.write_text(
        json.dumps(
            {
                "chainId": 11155111,
                "nonce": 7,
                "to": "0x000000000000000000000000000000000000dEaD",
                "value": 0,
                "gas": 21000,
                "maxFeePerGas": 2_000_000_000,
                "maxPriorityFeePerGas": 1_000_000_000,
                "data": "0xdeadbeef",
                "accessList": [
                    {
                        "address": "0x0000000000000000000000000000000000000001",
                        "storageKeys": [],
                    }
                ],
                "type": 2,
            }
        ),
        encoding="utf-8",
    )

    result = subprocess.run(
        [sys.executable, str(CLI), "--review", "--tx-json", str(tx_path)],
        input="review-stdin-sentinel",
        text=True,
        capture_output=True,
        check=False,
    )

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
        "accessList: [{\"address\": \"0x0000000000000000000000000000000000000001\", \"storageKeys\": []}]",
    ]
    assert "review-stdin-sentinel" not in result.stdout
    assert "review-stdin-sentinel" not in result.stderr
    assert "private key from standard input" not in result.stderr.lower()


def test_rejects_unknown_transaction_fields_before_reading_private_key(tmp_path):
    tx = {
        "chainId": 11155111,
        "nonce": 0,
        "to": "0x000000000000000000000000000000000000dEaD",
        "value": 0,
        "gas": 21000,
        "maxFeePerGas": 2_000_000_000,
        "maxPriorityFeePerGas": 1_000_000_000,
        "type": 2,
        "gasPrice": 1,
    }
    tx_path = tmp_path / "unknown-field-tx.json"
    tx_path.write_text(json.dumps(tx), encoding="utf-8")

    result = subprocess.run(
        [sys.executable, str(CLI), "--tx-json", str(tx_path)],
        input="",
        text=True,
        capture_output=True,
        check=False,
    )

    assert result.returncode != 0
    assert "unsupported transaction fields: gasprice" in result.stderr.lower()
    assert "private key from standard input" not in result.stderr.lower()


def test_rejects_non_sepolia_chain_before_reading_private_key(tmp_path):
    tx_path = tmp_path / "mainnet-shaped-tx.json"
    tx_path.write_text(
        json.dumps(
            {
                "chainId": 1,
                "nonce": 0,
                "to": "0x000000000000000000000000000000000000dEaD",
                "value": 0,
                "gas": 21000,
                "maxFeePerGas": 2_000_000_000,
                "maxPriorityFeePerGas": 1_000_000_000,
                "type": 2,
            }
        ),
        encoding="utf-8",
    )

    result = subprocess.run(
        [sys.executable, str(CLI), "--tx-json", str(tx_path)],
        input="",
        text=True,
        capture_output=True,
        check=False,
    )

    assert result.returncode != 0
    assert "refuses chainid 1" in result.stderr.lower()
    assert "private key from standard input" not in result.stderr.lower()


def test_rejects_legacy_transaction_before_reading_private_key(tmp_path):
    tx_path = tmp_path / "legacy-sepolia-tx.json"
    tx_path.write_text(
        json.dumps(
            {
                "chainId": 11155111,
                "nonce": 0,
                "to": "0x000000000000000000000000000000000000dEaD",
                "value": 0,
                "gas": 21000,
                "gasPrice": 2_000_000_000,
            }
        ),
        encoding="utf-8",
    )

    result = subprocess.run(
        [sys.executable, str(CLI), "--tx-json", str(tx_path)],
        input="",
        text=True,
        capture_output=True,
        check=False,
    )

    assert result.returncode != 0
    assert "unsupported transaction fields: gasprice" in result.stderr.lower()
    assert "private key from standard input" not in result.stderr.lower()


def test_rejects_float_chain_or_type_before_reading_private_key(tmp_path):
    for field, value in (("chainId", 11155111.0), ("type", 2.0)):
        tx = {
            "chainId": 11155111,
            "nonce": 0,
            "to": "0x000000000000000000000000000000000000dEaD",
            "value": 0,
            "gas": 21000,
            "maxFeePerGas": 2_000_000_000,
            "maxPriorityFeePerGas": 1_000_000_000,
            "type": 2,
        }
        tx[field] = value
        tx_path = tmp_path / f"float-{field}-tx.json"
        tx_path.write_text(json.dumps(tx), encoding="utf-8")

        result = subprocess.run(
            [sys.executable, str(CLI), "--tx-json", str(tx_path)],
            input="",
            text=True,
            capture_output=True,
            check=False,
        )

        assert result.returncode != 0
        assert "private key from standard input" not in result.stderr.lower()


def test_rejects_empty_stdin_key(tmp_path):
    tx_path = tmp_path / "unsigned-tx.json"
    tx_path.write_text(
        json.dumps(
            {
                "chainId": 11155111,
                "nonce": 0,
                "to": "0x000000000000000000000000000000000000dEaD",
                "value": 0,
                "gas": 21000,
                "maxFeePerGas": 2_000_000_000,
                "maxPriorityFeePerGas": 1_000_000_000,
                "type": 2,
            }
        ),
        encoding="utf-8",
    )

    result = subprocess.run(
        [sys.executable, str(CLI), "--tx-json", str(tx_path)],
        input="\n",
        text=True,
        capture_output=True,
        check=False,
    )

    assert result.returncode != 0
    assert "private key from standard input" in result.stderr.lower()
