from __future__ import annotations

from solders.signature import Signature
from solders.transaction import Transaction

from hitl_agent.solana import (
    RECENT_BLOCKHASHES_SYSVAR,
    SYSTEM_PROGRAM,
    attach_signature,
    b58decode,
    b58encode,
    build_unsigned_transfer,
    transaction_signature,
    tx_payload_hash,
)


def test_base58_preserves_leading_zero_bytes() -> None:
    value = b"\x00\x00" + bytes(range(1, 32))
    assert b58decode(b58encode(value)) == value
    assert len(b58decode(SYSTEM_PROGRAM)) == 32
    assert len(b58decode(RECENT_BLOCKHASHES_SYSVAR)) == 32


def test_unsigned_transaction_binds_nonce_and_transfer_amount() -> None:
    payer = b58encode(bytes(range(1, 33)))
    nonce_account = "Vote111111111111111111111111111111111111111"
    destination = "Stake11111111111111111111111111111111111111"
    nonce_value = "11111111111111111111111111111111"
    amount = 123456

    unsigned, message = build_unsigned_transfer(
        payer,
        nonce_account,
        destination,
        nonce_value,
        amount,
    )

    assert unsigned[0] == 1
    assert unsigned[1:65] == bytes(64)
    assert unsigned[65:] == message
    assert amount.to_bytes(8, "little") in message
    assert len(tx_payload_hash(unsigned)) == 64
    assert Transaction.from_bytes(unsigned).message.instructions[0].data == (4).to_bytes(4, "little")
    assert Transaction.from_bytes(unsigned).message.instructions[1].data[4:] == amount.to_bytes(
        8, "little"
    )

    signature = bytes(range(64))
    signed = attach_signature(unsigned, signature)
    assert Transaction.from_bytes(signed).signatures[0] == Signature.from_bytes(signature)


def test_transaction_signature_reads_the_signature_slot() -> None:
    signature = bytes(range(64))
    transaction = b"\x01" + signature + b"message"
    assert b58decode(transaction_signature(transaction)) == signature
