from __future__ import annotations

import base64
import time
from dataclasses import dataclass
from hashlib import sha256
from typing import Any

import httpx
from solders.hash import Hash
from solders.instruction import AccountMeta, Instruction
from solders.message import Message
from solders.pubkey import Pubkey
from solders.signature import Signature
from solders.transaction import Transaction

SYSTEM_PROGRAM = "11111111111111111111111111111111"
RECENT_BLOCKHASHES_SYSVAR = "SysvarRecentB1ockHashes11111111111111111111"
LAMPORTS_PER_SOL = 1_000_000_000


class TransactionFailed(RuntimeError):
    """A submitted transaction was rejected by the Solana runtime."""


def b58decode(value: str) -> bytes:
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    indexes = {character: index for index, character in enumerate(alphabet)}
    number = 0
    for character in value:
        if character not in indexes:
            raise ValueError("Invalid base58 value")
        number = number * 58 + indexes[character]
    encoded = number.to_bytes((number.bit_length() + 7) // 8, "big")
    return b"\x00" * (len(value) - len(value.lstrip("1"))) + encoded


def b58encode(value: bytes) -> str:
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    zeros = len(value) - len(value.lstrip(b"\x00"))
    number = int.from_bytes(value, "big")
    encoded = ""
    while number:
        number, remainder = divmod(number, 58)
        encoded = alphabet[remainder] + encoded
    return "1" * zeros + encoded


def build_unsigned_transfer(
    fee_payer: str,
    nonce_account: str,
    destination: str,
    nonce_value: str,
    amount_lamports: int,
) -> tuple[bytes, bytes]:
    if not 0 < amount_lamports <= 0xFFFF_FFFF_FFFF_FFFF:
        raise ValueError("Transfer amount must fit a positive u64 lamport value")
    try:
        payer = Pubkey.from_string(fee_payer)
        nonce = Pubkey.from_string(nonce_account)
        receiver = Pubkey.from_string(destination)
        recent_blockhashes = Pubkey.from_string(RECENT_BLOCKHASHES_SYSVAR)
        system_program = Pubkey.from_string(SYSTEM_PROGRAM)
        blockhash = Hash.from_string(nonce_value)
    except ValueError as error:
        raise ValueError("Invalid Solana public key or durable nonce value") from error
    if len({payer, nonce, receiver, recent_blockhashes, system_program}) != 5:
        raise ValueError("Fee payer, nonce, and destination addresses must be distinct")

    advance_nonce = Instruction(
        system_program,
        (4).to_bytes(4, "little"),
        [
            AccountMeta(nonce, is_signer=False, is_writable=True),
            AccountMeta(recent_blockhashes, is_signer=False, is_writable=False),
            AccountMeta(payer, is_signer=True, is_writable=False),
        ],
    )
    transfer = Instruction(
        system_program,
        (2).to_bytes(4, "little") + amount_lamports.to_bytes(8, "little"),
        [
            AccountMeta(payer, is_signer=True, is_writable=True),
            AccountMeta(receiver, is_signer=False, is_writable=True),
        ],
    )
    message = Message.new_with_blockhash([advance_nonce, transfer], payer, blockhash)
    unsigned_transaction = Transaction.new_unsigned(message)
    return bytes(unsigned_transaction), bytes(message)


@dataclass(frozen=True)
class NonceSnapshot:
    value: str
    authority: str


class SolanaRpc:
    def __init__(self, rpc_url: str, timeout_seconds: float = 15.0) -> None:
        self._url = rpc_url
        self._client = httpx.Client(timeout=timeout_seconds)
        self._request_id = 0

    def close(self) -> None:
        self._client.close()

    def call(self, method: str, params: list[Any]) -> Any:
        self._request_id += 1
        response = self._client.post(
            self._url,
            json={
                "jsonrpc": "2.0",
                "id": self._request_id,
                "method": method,
                "params": params,
            },
        )
        response.raise_for_status()
        payload = response.json()
        if "error" in payload:
            raise RuntimeError(f"Solana RPC {method} failed: {payload['error']}")
        return payload["result"]

    def read_nonce(self, account: str) -> NonceSnapshot:
        result = self.call(
            "getAccountInfo",
            [account, {"encoding": "jsonParsed", "commitment": "confirmed"}],
        )
        value = result["value"]
        if value is None:
            raise RuntimeError("Configured durable nonce account does not exist")
        if value["owner"] != SYSTEM_PROGRAM:
            raise RuntimeError("Configured nonce account is not owned by the System Program")
        parsed = value["data"]["parsed"]
        if parsed.get("type") != "initialized":
            raise RuntimeError("Configured account is not an initialized durable nonce account")
        info = parsed["info"]
        return NonceSnapshot(value=info["blockhash"], authority=info["authority"])

    def simulate(self, transaction: bytes) -> dict[str, Any]:
        result = self.call(
            "simulateTransaction",
            [
                base64.b64encode(transaction).decode("ascii"),
                {
                    "encoding": "base64",
                    "sigVerify": False,
                    "replaceRecentBlockhash": False,
                    "commitment": "confirmed",
                },
            ],
        )
        value = result["value"]
        if value["err"] is not None:
            raise RuntimeError(f"Solana transaction simulation failed: {value['err']}")
        return {
            "context_slot": result.get("context", {}).get("slot"),
            "fee_lamports": value.get("fee"),
            "logs": value.get("logs") or [],
            "pre_balances": value.get("preBalances") or [],
            "post_balances": value.get("postBalances") or [],
        }

    def broadcast(self, signed_transaction: bytes, expected_signature: str) -> str:
        result = self.call(
            "sendTransaction",
            [
                base64.b64encode(signed_transaction).decode("ascii"),
                {
                    "encoding": "base64",
                    "skipPreflight": False,
                    "preflightCommitment": "confirmed",
                    "maxRetries": 0,
                },
            ],
        )
        if result != expected_signature:
            raise RuntimeError("RPC returned a signature that differs from the signed transaction")
        return result

    def signature_status(self, signature: str) -> dict[str, Any] | None:
        result = self.call(
            "getSignatureStatuses",
            [[signature], {"searchTransactionHistory": True}],
        )
        status = result["value"][0]
        if status and status["err"] is not None:
            raise TransactionFailed(f"Solana transaction failed: {status['err']}")
        return status

    def wait_for_finality(self, signature: str, timeout_seconds: int) -> bool:
        deadline = time.monotonic() + timeout_seconds
        while time.monotonic() < deadline:
            status = self.signature_status(signature)
            if status and status.get("confirmationStatus") == "finalized":
                return True
            time.sleep(1)
        return False


class AwsKmsEd25519Signer:
    def __init__(self, region: str, key_id: str, expected_public_key: str) -> None:
        if not key_id:
            raise ValueError("AWS_KMS_KEY_ID is required")
        import boto3
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

        self._kms = boto3.client("kms", region_name=region)
        self._key_id = key_id
        details = self._kms.get_public_key(KeyId=key_id)
        if details["KeySpec"] != "ECC_NIST_EDWARDS25519":
            raise ValueError("AWS KMS key must use ECC_NIST_EDWARDS25519")
        if details["KeyUsage"] != "SIGN_VERIFY":
            raise ValueError("AWS KMS key must have SIGN_VERIFY usage")
        public_key = serialization.load_der_public_key(details["PublicKey"])
        if not isinstance(public_key, Ed25519PublicKey):
            raise TypeError("AWS KMS key did not return an Ed25519 public key")
        raw_public_key = public_key.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        self.public_key = b58encode(raw_public_key)
        if self.public_key != expected_public_key:
            raise ValueError("SOLANA_FEE_PAYER does not match the AWS KMS public key")

    def sign_message(self, message: bytes) -> bytes:
        response = self._kms.sign(
            KeyId=self._key_id,
            Message=message,
            MessageType="RAW",
            SigningAlgorithm="ED25519_SHA_512",
        )
        signature = response["Signature"]
        if len(signature) != 64:
            raise RuntimeError("AWS KMS returned an invalid Ed25519 signature length")
        return signature


def transaction_signature(signed_transaction: bytes) -> str:
    signature_count, offset = _read_shortvec(signed_transaction)
    if signature_count != 1 or len(signed_transaction) < offset + 64:
        raise ValueError("Expected a Solana transaction with exactly one signature")
    return b58encode(signed_transaction[offset : offset + 64])


def attach_signature(unsigned_transaction: bytes, signature: bytes) -> bytes:
    if len(signature) != 64:
        raise ValueError("Ed25519 signature must be 64 bytes")
    transaction = Transaction.from_bytes(unsigned_transaction)
    if len(transaction.signatures) != 1 or transaction.signatures[0] != Signature.default():
        raise ValueError("Expected an unsigned transaction with one empty signature slot")
    signed = Transaction.populate(
        transaction.message,
        [Signature.from_bytes(signature)],
    )
    return bytes(signed)


def _read_shortvec(value: bytes) -> tuple[int, int]:
    result = 0
    shift = 0
    offset = 0
    while offset < len(value):
        byte = value[offset]
        offset += 1
        result |= (byte & 0x7F) << shift
        if byte & 0x80 == 0:
            return result, offset
        shift += 7
        if shift > 14:
            break
    raise ValueError("Invalid Solana short-vector encoding")


def tx_payload_hash(unsigned_transaction: bytes) -> str:
    return sha256(unsigned_transaction).hexdigest()
