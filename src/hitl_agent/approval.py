from __future__ import annotations

import base64
import json
from datetime import UTC, datetime
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from hitl_agent.solana import b58decode


def canonical_statement(statement: dict[str, str]) -> bytes:
    return json.dumps(
        statement,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def verify_approval(
    *,
    statement: dict[str, str],
    signature_base64: str,
    public_key_base58: str,
    intent: dict[str, Any],
) -> None:
    expected_expiry = intent["expires_at"].astimezone(UTC).isoformat()
    expected = {
        "intent_id": str(intent["intent_id"]),
        "decision": statement.get("decision", ""),
        "tx_payload_hash": intent["tx_payload_hash"],
        "expires_at": expected_expiry,
    }
    if statement != expected:
        raise ValueError("Approval statement does not match the stored intent")
    if statement["decision"] not in {"approve", "reject"}:
        raise ValueError("Approval decision must be 'approve' or 'reject'")
    if datetime.now(UTC) >= intent["expires_at"]:
        raise ValueError("Approval has expired")

    try:
        public_key = b58decode(public_key_base58)
        signature = base64.b64decode(signature_base64, validate=True)
        if len(public_key) != 32 or len(signature) != 64:
            raise ValueError
        Ed25519PublicKey.from_public_bytes(public_key).verify(
            signature,
            canonical_statement(statement),
        )
    except (ValueError, InvalidSignature) as error:
        raise ValueError("Approval signature is invalid") from error
